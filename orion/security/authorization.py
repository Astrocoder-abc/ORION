"""The single enforcement point. Typed commands, voice, the UI and any AI
planner all call `evaluate`; nothing runs without an allowed decision, and
unknown actions are refused (there is no generic 'run this command' action)."""
from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Deque, Dict, List, Optional

from ..assessment.state import Assessment
from .audit import AuditLog
from .emergency_stop import EmergencyStop


@dataclass(frozen=True)
class ActionPolicy:
    category: str
    risk: int             # 1 read-only local .. 5 potentially disruptive
    needs_target: bool
    needs_approval: bool
    description: str


POLICIES: Dict[str, ActionPolicy] = {
    "repo_audit": ActionPolicy("local_audit", 1, True, False, "read-only local repository audit"),
    "discover": ActionPolicy("discovery", 3, True, True, "active TCP port and service discovery"),
}


@dataclass
class ActionRequest:
    assessment_id: str
    action: str
    target: Optional[str] = None
    params: Dict = field(default_factory=dict)
    source: str = "typed"   # typed | voice | ui | ai | agent


@dataclass
class Decision:
    allowed: bool
    needs_approval: bool = False
    code: str = "ok"
    reason: str = ""


class AuthorizationEngine:
    def __init__(self, get_assessment: Callable[[str], Optional[Assessment]],
                 estop: EmergencyStop, audit: AuditLog) -> None:
        self._get = get_assessment
        self._estop = estop
        self._audit = audit
        self._lock = threading.Lock()
        self._executions: Dict[str, Deque[float]] = {}

    def _deny(self, req: ActionRequest, code: str, reason: str) -> Decision:
        return Decision(False, False, code, reason)

    def evaluate(self, req: ActionRequest) -> Decision:
        """Pure decision (no side effects). `check` adds auditing."""
        if self._estop.active:
            return self._deny(req, "emergency_stop", f"emergency stop is active ({self._estop.reason})")
        policy = POLICIES.get(req.action)
        if policy is None:
            return self._deny(req, "unknown_action", f"'{req.action}' is not a permitted action")
        a = self._get(req.assessment_id)
        if a is None:
            return self._deny(req, "no_assessment", "no such assessment")
        if not a.authorized:
            return self._deny(req, "not_authorized", "the assessment has not been confirmed as authorized")
        scope = a.scope
        if req.action in scope.prohibited:
            return self._deny(req, "prohibited", f"'{req.action}' is prohibited by this assessment's scope")
        if policy.category not in scope.categories:
            return self._deny(req, "category_not_permitted",
                              f"test category '{policy.category}' is not permitted for this assessment")
        ok, why = scope.in_window()
        if not ok:
            return self._deny(req, "outside_window", why)
        if policy.needs_target:
            if not req.target:
                return self._deny(req, "no_target", "this action needs a target")
            d = scope.contains(req.target)
            if not d.in_scope:
                return self._deny(req, "out_of_scope", d.reason)
        with self._lock:
            q = self._executions.get(req.assessment_id, deque())
            recent = [t for t in q if time.time() - t < 60]
        if len(recent) >= scope.max_actions_per_minute:
            return self._deny(req, "rate_limited", "action rate limit reached; wait a minute")
        needs = policy.needs_approval or req.action in scope.required_approvals
        return Decision(True, needs, "ok", "approval required" if needs else "permitted")

    def check(self, req: ActionRequest) -> Decision:
        d = self.evaluate(req)
        self._audit.log("authorize", action=req.action, target=req.target, source=req.source,
                        assessment=req.assessment_id, allowed=d.allowed, approval=d.needs_approval,
                        code=d.code, reason=d.reason)
        return d

    def note_execution(self, assessment_id: str) -> None:
        with self._lock:
            self._executions.setdefault(assessment_id, deque()).append(time.time())
