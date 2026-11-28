"""Secret redaction. Used by the audit log, evidence store and reports so that
secret values never reach logs or reports in clear text."""
from __future__ import annotations

import re
from typing import Any

# (rule name, compiled regex matching the secret value itself)
SECRET_PATTERNS = [
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
]
_ASSIGNMENT = re.compile(
    r"""(?ix)(\b(?:pass(?:word|wd)?|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)\b\s*[:=]\s*)(['"])([^'"\s]{6,})\2"""
)


def mask(value: str, keep: int = 4) -> str:
    """Show a short prefix and the length only."""
    if len(value) <= keep + 2:
        return "[redacted]"
    return f"{value[:keep]}…[{len(value)} chars]"


def redact_text(text: str) -> str:
    for name, pattern in SECRET_PATTERNS:
        text = pattern.sub(lambda m, n=name: f"<{n}:{mask(m.group(0))}>", text)
    return _ASSIGNMENT.sub(lambda m: f"{m.group(1)}{m.group(2)}<redacted>{m.group(2)}", text)


def redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: redact_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(v) for v in value]
    return value
