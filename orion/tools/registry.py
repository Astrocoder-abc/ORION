"""Registry of external tools. Detecting an executable is not the same as
having run it: `verified` is True only if the version command exited cleanly."""
from __future__ import annotations

import platform
import shutil
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .adapter import run_process


@dataclass
class ToolSpec:
    name: str
    executables: List[str]
    version_args: List[str]
    platforms: List[str]
    license: str
    permissions: str
    tasks: List[str]
    limits: str
    output_format: str
    adapter: bool = False  # does Orion have an execution adapter for it?


@dataclass
class ToolStatus:
    spec: ToolSpec
    installed: bool = False
    path: str = ""
    version: str = ""
    verified: bool = False
    error: str = ""
    checked_at: float = 0.0

    def summary(self) -> str:
        if not self.installed:
            return "not installed"
        state = f"v{self.version}" if self.version else "version unknown"
        return f"installed, {state}" + ("" if self.verified else ", not verified")


BUILTIN = ToolSpec("repo_audit", [], [], ["Windows", "Linux", "Darwin"], "Orion (built in)",
                   "read access to the audited folder", ["dependency manifests", "secret patterns", "safe config checks"],
                   "20,000 files, 1 MB per file", "structured findings", adapter=True)

SPECS: List[ToolSpec] = [
    BUILTIN,
    ToolSpec("nmap", ["nmap"], ["--version"], ["Windows", "Linux"], "Nmap Public Source License",
             "network access to authorized targets", ["port and service discovery"],
             "TCP connect scan, top 100 ports, 256 hosts, 10 min", "XML", adapter=True),
    ToolSpec("nuclei", ["nuclei"], ["-version"], ["Windows", "Linux"], "MIT", "network access",
             ["template-based checks"], "no adapter yet", "JSONL"),
    ToolSpec("zap", ["zap.sh", "zap.bat", "zaproxy"], ["-version"], ["Windows", "Linux"], "Apache-2.0",
             "network access", ["web application scanning"], "no adapter yet", "JSON/XML"),
    ToolSpec("tshark", ["tshark"], ["--version"], ["Windows", "Linux"], "GPL-2.0", "packet capture rights",
             ["packet-capture analysis"], "no adapter yet", "text/JSON"),
    ToolSpec("john", ["john"], ["--version"], ["Windows", "Linux"], "GPL-2.0", "none for synthetic hashes",
             ["hash auditing (authorized datasets only)"], "no adapter yet", "text"),
    ToolSpec("hashcat", ["hashcat"], ["--version"], ["Windows", "Linux"], "MIT", "GPU/CPU compute",
             ["hash auditing (authorized datasets only)"], "no adapter yet", "text"),
]


class ToolRegistry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._status: Dict[str, ToolStatus] = {s.name: ToolStatus(s) for s in SPECS}
        self._os = platform.system()

    def detect_all(self) -> List[ToolStatus]:
        for spec in SPECS:
            self.detect(spec.name)
        return self.snapshot()

    def detect(self, name: str) -> ToolStatus:
        spec = self._status[name].spec
        st = ToolStatus(spec, checked_at=time.time())
        if spec is BUILTIN:
            st.installed, st.verified, st.version = True, True, "built-in"
        elif self._os not in spec.platforms:
            st.error = f"not supported on {self._os}"
        else:
            for exe in spec.executables:
                path = shutil.which(exe)
                if path:
                    st.installed, st.path = True, path
                    res = run_process([path] + spec.version_args, timeout=8, max_output=20_000)
                    if res.ok:
                        first = (res.stdout or res.stderr).strip().splitlines()
                        st.version, st.verified = (first[0][:80] if first else ""), True
                    else:
                        st.error = res.error or f"version check failed (exit {res.returncode})"
                    break
        with self._lock:
            self._status[name] = st
        return st

    def get(self, name: str) -> Optional[ToolStatus]:
        with self._lock:
            return self._status.get(name)

    def snapshot(self) -> List[ToolStatus]:
        with self._lock:
            return list(self._status.values())
