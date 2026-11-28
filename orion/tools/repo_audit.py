"""Local repository audit: secret patterns, dependency manifests, safe
configuration checks. Read-only; never follows symlinks (so it cannot leave
the authorized folder); never contacts the network.

Honest limits are returned in `not_tested` so reports can state them.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from ..assessment.tasks import CancelToken
from ..security.redaction import SECRET_PATTERNS, _ASSIGNMENT, redact_text

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", ".mypy_cache", ".pytest_cache",
             ".tox", "dist", "build", ".idea", ".vscode"}
MAX_FILES = 20_000
MAX_BYTES = 1_000_000
MAX_LINE = 2_000
MAX_PER_RULE = 100
PLACEHOLDER = re.compile(r"(?i)example|sample|dummy|changeme|your[_-]|xxxx|<.*>|\$\{|%\(|placeholder|test|fake|redacted|\*\*\*")
SENSITIVE_NAMES = {".env", ".htpasswd", ".pgpass", ".netrc", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
SENSITIVE_SUFFIX = (".pfx", ".p12", ".jks", ".keystore")
SAFE_ENV_SUFFIX = (".example", ".sample", ".template", ".dist")


@dataclass
class RawFinding:
    rule_id: str
    asset: str               # path relative to the audited root
    description: str
    severity: str
    confidence: str
    status: str
    evidence_summary: str
    evidence_data: Dict[str, Any] = field(default_factory=dict)
    key: str = ""            # stable discriminator for the fingerprint


@dataclass
class AuditResult:
    root: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: int = 0
    not_tested: List[str] = field(default_factory=list)
    truncated: bool = False


def _fp(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:10]


def audit_repository(root: str, token: CancelToken, sink: Callable[[RawFinding], None],
                     progress: Optional[Callable[[str], None]] = None) -> AuditResult:
    res = AuditResult(root)
    per_rule: Dict[str, int] = {}

    def emit(f: RawFinding) -> None:
        n = per_rule.get(f.rule_id, 0)
        if n >= MAX_PER_RULE:
            res.truncated = True
            return
        per_rule[f.rule_id] = n + 1
        res.findings += 1
        sink(f)

    if not os.path.isdir(root):
        raise FileNotFoundError(f"not a directory: {root}")
    res.not_tested = [
        "Known-vulnerable package versions (no offline advisory database is installed)",
        "Secrets in git history (only current working-tree files are read)",
        "Binary files, files over 1 MB, symbolic links and generated/vendor folders",
    ]
    for dirpath, dirnames, filenames in os.walk(root):
        token.check()
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d))]
        files = set(filenames)
        for name in sorted(filenames):
            token.check()
            if res.files_scanned >= MAX_FILES:
                res.truncated = True
                res.not_tested.append(f"Scan stopped after {MAX_FILES} files")
                return res
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            if os.path.islink(path):
                res.files_skipped += 1
                continue
            _check_filename(name, rel, emit)
            try:
                st = os.stat(path)
                if os.name != "nt" and st.st_mode & 0o002:
                    emit(RawFinding("world_writable", rel, f"{rel} is writable by all local users", "low", "high",
                                    "confirmed", "file mode is world-writable", {"mode": oct(st.st_mode & 0o777)}, rel))
                if st.st_size > MAX_BYTES:
                    res.files_skipped += 1
                    continue
                with open(path, "rb") as fh:
                    raw = fh.read()
            except OSError:
                res.files_skipped += 1
                continue
            if b"\0" in raw[:2048]:
                res.files_skipped += 1
                continue
            text = raw.decode("utf-8", "replace")
            res.files_scanned += 1
            _scan_secrets(text, rel, emit)
            _check_manifest(name, text, rel, files, emit)
            _check_config(name, text, rel, emit)
        if progress:
            progress(f"scanned {res.files_scanned} files, {res.findings} findings")
    return res


# -- individual checks --------------------------------------------------------
def _check_filename(name: str, rel: str, emit) -> None:
    low = name.lower()
    sensitive = (low in SENSITIVE_NAMES or low.endswith(SENSITIVE_SUFFIX)
                 or (low.startswith(".env.") and not low.endswith(SAFE_ENV_SUFFIX)))
    if sensitive:
        emit(RawFinding("sensitive_file", rel, f"{rel} is a file type that commonly holds credentials",
                        "medium", "medium", "potential", "sensitive file name present (contents not stored)",
                        {"name": name}, rel))


def _scan_secrets(text: str, rel: str, emit) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > MAX_LINE:
            continue
        for rule, pattern in SECRET_PATTERNS:
            for m in pattern.finditer(line):
                value = m.group(0)
                if PLACEHOLDER.search(value):
                    continue
                emit(RawFinding(f"secret_{rule}", rel, f"{rel}:{lineno} matches the {rule.replace('_', ' ')} pattern",
                                "high" if rule != "google_api_key" else "medium", "medium", "potential",
                                "secret-shaped value found (liveness not tested)",
                                {"file": rel, "line": lineno, "preview": redact_text(line.strip())[:160]},
                                f"{lineno // 1000}:{_fp(value)}"))
        m = _ASSIGNMENT.search(line)
        if m and not PLACEHOLDER.search(m.group(3)) and _looks_secret(m.group(3)):
            emit(RawFinding("secret_generic_assignment", rel,
                            f"{rel}:{lineno} assigns a literal value to a credential-like name", "medium", "low",
                            "potential", "credential-like assignment (may be a placeholder or test value)",
                            {"file": rel, "line": lineno, "preview": redact_text(line.strip())[:160]},
                            _fp(rel, m.group(3))))


def _looks_secret(value: str) -> bool:
    classes = sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    return len(value) >= 8 and classes >= 2 and not value.lower() in {"password", "passw0rd", "secret"}


def _check_manifest(name: str, text: str, rel: str, siblings: set, emit) -> None:
    low = name.lower()
    if re.fullmatch(r"requirements[\w.-]*\.txt", low):
        unpinned: List[str] = []
        for line in text.splitlines():
            s = line.split("#", 1)[0].strip()
            if not s:
                continue
            if re.match(r"--?(?:extra-)?index-url\s+http://|--trusted-host", s):
                emit(RawFinding("insecure_package_index", rel, f"{rel} configures an insecure package index",
                                "medium", "high", "confirmed", "plain-HTTP index or --trusted-host option present",
                                {"file": rel, "line_text": s[:120]}, _fp(rel, s)))
                continue
            if s.startswith("-") or "://" in s or "@" in s.split(";")[0]:
                continue
            if "==" not in s:
                unpinned.append(re.split(r"[<>=!~;\[ ]", s, 1)[0])
        if unpinned:
            emit(RawFinding("unpinned_python_deps", rel, f"{len(unpinned)} dependencies in {rel} are not pinned with ==",
                            "low", "high", "confirmed", f"{len(unpinned)} unpinned requirement lines",
                            {"file": rel, "count": len(unpinned), "examples": unpinned[:5]}, rel))
    elif low == "package.json":
        try:
            data = json.loads(text)
        except ValueError:
            return
        deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
        if not isinstance(deps, dict):
            return
        for pkg, ver in deps.items():
            v = str(ver).strip().lower()
            if v in ("", "*", "x", "latest"):
                emit(RawFinding("npm_wildcard_version", rel, f"{pkg} uses a wildcard version in {rel}", "medium",
                                "high", "confirmed", f"{pkg}: '{ver}'", {"file": rel, "package": pkg}, f"{rel}:{pkg}"))
            elif "://" in v or v.startswith(("git", "github:")):
                emit(RawFinding("npm_url_dependency", rel, f"{pkg} is fetched from a URL/git ref in {rel}", "low",
                                "high", "confirmed", f"{pkg}: url dependency", {"file": rel, "package": pkg}, f"{rel}:{pkg}"))
        if deps and not siblings & {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"}:
            emit(RawFinding("missing_lockfile", rel, f"{rel} has dependencies but no lock file beside it", "low",
                            "high", "confirmed", "no package-lock.json / yarn.lock / pnpm-lock.yaml", {"file": rel}, rel))
    elif low == "pipfile" and "pipfile.lock" not in {s.lower() for s in siblings}:
        emit(RawFinding("missing_lockfile", rel, f"{rel} has no Pipfile.lock beside it", "low", "high",
                        "confirmed", "Pipfile.lock absent", {"file": rel}, rel))
    elif low == "pyproject.toml" and "[tool.poetry]" in text and "poetry.lock" not in siblings:
        emit(RawFinding("missing_lockfile", rel, f"{rel} uses Poetry but has no poetry.lock", "low", "high",
                        "confirmed", "poetry.lock absent", {"file": rel}, rel))


def _check_config(name: str, text: str, rel: str, emit) -> None:
    low = name.lower()
    if low.endswith(".py") and re.match(r"(settings|config)", low):
        for lineno, line in enumerate(text.splitlines(), 1):
            if re.match(r"\s*DEBUG\s*=\s*True\b", line):
                emit(RawFinding("debug_enabled", rel, f"{rel}:{lineno} sets DEBUG = True", "low", "medium",
                                "potential", "DEBUG literal True (may be a development-only file)",
                                {"file": rel, "line": lineno}, rel))
                break
    if low == "dockerfile" or low.startswith("dockerfile."):
        if not re.search(r"(?im)^\s*USER\s+\S+", text):
            emit(RawFinding("docker_root_user", rel, f"{rel} has no USER instruction", "low", "high", "confirmed",
                            "no USER instruction found", {"file": rel}, rel))
