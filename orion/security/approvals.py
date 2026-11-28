"""Approval queue for consequential actions. The AI and remote agents can
create requests but can never resolve them."""
from __future__ import annotations

import itertools
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

HUMAN_SOURCES = {"typed", "voice", "ui"}
TTL_SECONDS = 600


@dataclass
class Approval:
    id: str
    action: str
    target: str
    description: str
    requested_by: str
    created: float = field(default_factory=time.time)
    state: str = "pending"  # pending | approved | denied | expired
    runner: Optional[Callable[[], str]] = None
    resolved_by: str = ""

    def expired(self) -> bool:
        return self.state == "pending" and time.time() - self.created > TTL_SECONDS


class ApprovalManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._items: List[Approval] = []
        self._ids = itertools.count(1)

    def create(self, action: str, target: str, description: str, requested_by: str,
               runner: Callable[[], str]) -> Approval:
        with self._lock:
            ap = Approval(f"AP-{next(self._ids)}", action, target, description, requested_by, runner=runner)
            self._items.append(ap)
            return ap

    def pending(self) -> List[Approval]:
        with self._lock:
            for ap in self._items:
                if ap.expired():
                    ap.state = "expired"
            return [a for a in self._items if a.state == "pending"]

    def get(self, approval_id: Optional[str]) -> Optional[Approval]:
        pend = self.pending()
        if approval_id:
            wanted = approval_id.upper() if approval_id.upper().startswith("AP-") else f"AP-{approval_id}"
            return next((a for a in pend if a.id == wanted), None)
        return pend[-1] if len(pend) == 1 else None

    def resolve(self, approval_id: Optional[str], approve: bool, source: str) -> Tuple[bool, str]:
        if source not in HUMAN_SOURCES:
            return False, f"Approvals can only be resolved by the user (source '{source}' refused)."
        ap = self.get(approval_id)
        if ap is None:
            pend = self.pending()
            if not pend:
                return False, "There is nothing waiting for approval."
            return False, "Several approvals are pending; say which one, e.g. 'approve AP-2'."
        with self._lock:
            ap.state = "approved" if approve else "denied"
            ap.resolved_by = source
        if not approve:
            return True, f"{ap.id} denied: {ap.description}"
        try:
            return True, ap.runner() if ap.runner else "Approved."
        except Exception as exc:  # never let a runner crash the caller
            return False, f"{ap.id} approved but could not start: {exc}"

    def deny_all(self, source: str = "system") -> int:
        with self._lock:
            n = 0
            for ap in self._items:
                if ap.state == "pending":
                    ap.state = "denied"
                    ap.resolved_by = source
                    n += 1
            return n
