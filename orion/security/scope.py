"""Scope definition and target matching. Pure logic: no UI, AI or tool code.

Rules enforced here:
* Exclusions always win over authorized targets.
* Hostnames are never resolved: a hostname in scope does not authorize the
  IP it points to, and an authorized IP does not authorize a hostname.
* Wildcard `*.example.com` covers sub-domains, not the apex domain.
* Filesystem targets are matched on resolved paths (symlinks/.. collapsed).
"""
from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

DEFAULT_CATEGORIES = ["local_audit", "discovery"]
ALL_CATEGORIES = ["local_audit", "discovery", "web_checks", "active_testing",
                  "exploit_validation", "authentication_testing", "password_audit"]


class ScopeError(ValueError):
    pass


@dataclass(frozen=True)
class Target:
    kind: str  # path | ip | network | host | wildcard
    value: str

    def __str__(self) -> str:
        return self.value if self.kind != "path" else f"path:{self.value}"


_HOST = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def _norm_path(raw: str) -> str:
    return os.path.normcase(str(Path(raw).expanduser().resolve()))


def parse_target(raw: str) -> Target:
    s = (raw or "").strip().strip("\"'")
    if not s:
        raise ScopeError("empty target")
    if s.lower().startswith("path:"):
        s = s[5:].strip().strip("\"'")
        if not s:
            raise ScopeError("empty path")
        return Target("path", _norm_path(s))
    if "://" in s:
        host = urlparse(s).hostname
        if not host:
            raise ScopeError(f"cannot find a host in URL: {s}")
        s = host
    elif s.startswith(("/", ".", "~")) or re.match(r"^[A-Za-z]:[\\/]", s) or "\\" in s:
        return Target("path", _norm_path(s))
    try:
        net = ipaddress.ip_network(s, strict=False)
        if "/" in s and net.num_addresses > 1:
            return Target("network", str(net))
        return Target("ip", str(net.network_address))
    except ValueError:
        pass
    if os.path.isdir(s):
        return Target("path", _norm_path(s))
    low = s.lower().rstrip(".")
    if low.startswith("*."):
        if not _HOST.match(low[2:]):
            raise ScopeError(f"invalid wildcard: {s}")
        return Target("wildcard", low)
    if _HOST.match(low):
        return Target("host", low)
    raise ScopeError(f"not a recognisable target: {s}")


def _path_within(child: str, parent: str) -> bool:
    try:
        return os.path.commonpath([child, parent]) == parent
    except ValueError:  # different drives
        return False


def _entry_matches(entry: Target, t: Target) -> bool:
    if entry.kind == "path":
        return t.kind == "path" and _path_within(t.value, entry.value)
    if entry.kind in ("ip", "network"):
        if t.kind not in ("ip", "network"):
            return False
        a, b = ipaddress.ip_network(entry.value), ipaddress.ip_network(t.value)
        return a.version == b.version and b.subnet_of(a)
    if entry.kind == "host":
        return t.kind == "host" and t.value == entry.value
    if entry.kind == "wildcard":
        suffix = entry.value[1:]  # ".example.com"
        return t.kind in ("host", "wildcard") and t.value.endswith(suffix) and t.value != suffix[1:]
    return False


@dataclass
class ScopeDecision:
    in_scope: bool
    reason: str


@dataclass
class Scope:
    objective: str = ""
    authorized: List[str] = field(default_factory=list)
    excluded: List[str] = field(default_factory=list)
    categories: List[str] = field(default_factory=lambda: list(DEFAULT_CATEGORIES))
    prohibited: List[str] = field(default_factory=list)       # action names never allowed
    required_approvals: List[str] = field(default_factory=list)  # extra actions needing approval
    window_start: Optional[str] = None  # ISO datetime
    window_end: Optional[str] = None
    max_actions_per_minute: int = 30

    # -- editing ---------------------------------------------------------
    def add_target(self, raw: str) -> Target:
        t = parse_target(raw)
        if str(t) not in self.authorized:
            self.authorized.append(str(t))
        return t

    def exclude_target(self, raw: str) -> Target:
        t = parse_target(raw)
        if str(t) not in self.excluded:
            self.excluded.append(str(t))
        return t

    def remove_target(self, raw: str) -> bool:
        key = str(parse_target(raw))
        before = len(self.authorized) + len(self.excluded)
        self.authorized = [x for x in self.authorized if x != key]
        self.excluded = [x for x in self.excluded if x != key]
        return len(self.authorized) + len(self.excluded) < before

    # -- decisions -------------------------------------------------------
    def contains(self, raw: str) -> ScopeDecision:
        try:
            t = parse_target(raw)
        except ScopeError as exc:
            return ScopeDecision(False, str(exc))
        for e in self.excluded:
            if _entry_matches(parse_target(e), t):
                return ScopeDecision(False, f"{t} is explicitly excluded ({e})")
        for a in self.authorized:
            if _entry_matches(parse_target(a), t):
                return ScopeDecision(True, f"{t} is within authorized target {a}")
        return ScopeDecision(False, f"{t} is not within the authorized targets")

    def in_window(self, now: Optional[datetime] = None) -> Tuple[bool, str]:
        now = now or datetime.now()
        if self.window_start and now < datetime.fromisoformat(self.window_start):
            return False, f"testing window has not started ({self.window_start})"
        if self.window_end and now > datetime.fromisoformat(self.window_end):
            return False, f"testing window ended ({self.window_end})"
        return True, ""

    def path_targets(self) -> List[str]:
        return [parse_target(a).value for a in self.authorized if parse_target(a).kind == "path"]

    def network_targets(self) -> List[str]:
        return [a for a in self.authorized if parse_target(a).kind in ("ip", "network", "host")]

    # -- persistence -----------------------------------------------------
    def to_dict(self) -> Dict:
        return dict(self.__dict__)

    @classmethod
    def from_dict(cls, data: Dict) -> "Scope":
        known = set(cls().__dict__)
        return cls(**{k: v for k, v in data.items() if k in known})
