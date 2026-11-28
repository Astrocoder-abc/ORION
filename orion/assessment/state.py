from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Dict, Optional

from ..security.scope import Scope

STATUSES = ("draft", "authorized", "running", "completed", "partial", "stopped")


@dataclass
class Assessment:
    id: str
    objective: str
    scope: Scope = field(default_factory=Scope)
    created: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S"))
    authorized_at: Optional[str] = None
    authorized_via: Optional[str] = None  # "typed" | "ui"
    status: str = "draft"

    @staticmethod
    def new_id() -> str:
        return time.strftime("A-%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:4]

    @property
    def authorized(self) -> bool:
        return self.authorized_at is not None

    def to_dict(self) -> Dict:
        d = dict(self.__dict__)
        d["scope"] = self.scope.to_dict()
        return d

    @classmethod
    def from_dict(cls, data: Dict) -> "Assessment":
        data = dict(data)
        data["scope"] = Scope.from_dict(data.get("scope", {}))
        known = {"id", "objective", "scope", "created", "authorized_at", "authorized_via", "status"}
        return cls(**{k: v for k, v in data.items() if k in known})
