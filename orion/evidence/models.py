"""Evidence model: Asset -> Observation -> Finding -> Validation -> Retest.

Validation status is deliberately not a boolean. A scanner or pattern match
produces POTENTIAL; only a direct, reproducible check may produce CONFIRMED.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field, fields
from enum import Enum
from typing import Any, Dict, List


class Status(str, Enum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    INCONCLUSIVE = "inconclusive"
    NOT_TESTED = "not_tested"
    TESTED_NO_ISSUE = "tested_no_issue"
    NOT_REPRODUCED = "not_reproduced"
    REMEDIATED = "remediated"
    RETESTED_VERIFIED = "retested_verified"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def _from(cls, data: Dict[str, Any]):
    known = {f.name for f in fields(cls)}
    return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Observation:
    assessment_id: str
    source: str            # tool or check that produced it, e.g. "repo_audit:secrets"
    asset: str             # host, path, service...
    summary: str
    data: Dict[str, Any] = field(default_factory=dict)  # already redacted
    id: str = field(default_factory=lambda: "O-" + uuid.uuid4().hex[:8])
    timestamp: str = field(default_factory=now)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Observation":
        return _from(cls, d)


@dataclass
class Finding:
    assessment_id: str
    rule_id: str
    title: str
    description: str
    asset: str
    discovery_method: str
    severity: str
    confidence: str
    status: str
    impact: str
    remediation: str
    fingerprint: str
    evidence_ids: List[str] = field(default_factory=list)
    id: str = ""
    first_seen: str = field(default_factory=now)
    last_seen: str = field(default_factory=now)
    retests: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Finding":
        return _from(cls, d)
