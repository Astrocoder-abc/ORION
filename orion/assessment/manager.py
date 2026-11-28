"""Assessment lifecycle: create, scope, authorize, plan, run, retest.

Every operation goes through AuthorizationEngine twice: once when requested
and again just before execution (scope or emergency state may have changed
while an approval was pending).
"""
from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from ..core.events import EventBus
from ..evidence.models import Finding, Observation, Status, now
from ..evidence.store import EvidenceStore
from ..security.approvals import ApprovalManager
from ..security.audit import AuditLog
from ..security.authorization import POLICIES, ActionRequest, AuthorizationEngine, Decision
from ..security.emergency_stop import EmergencyStop
from ..security.scope import ScopeError, parse_target
from ..tools import nmap_adapter
from ..tools.registry import ToolRegistry
from ..tools.repo_audit import RawFinding, audit_repository
from .knowledge import rule_text
from .state import Assessment
from .tasks import CancelToken, Cancelled, TaskManager

log = logging.getLogger("orion.assessment")


@dataclass
class ActionOutcome:
    ok: bool
    message: str
    pending_approval: Optional[str] = None


@dataclass
class PlanStep:
    action: str
    target: str
    decision: Decision
    note: str = ""


class AssessmentManager:
    def __init__(self, store: EvidenceStore, tasks: TaskManager, approvals: ApprovalManager, audit: AuditLog,
                 estop: EmergencyStop, registry: ToolRegistry, bus: EventBus,
                 notify: Optional[Callable[[str], None]] = None) -> None:
        self.store, self.tasks, self.approvals, self.audit = store, tasks, approvals, audit
        self.estop, self.registry, self.bus = estop, registry, bus
        self.notify = notify or (lambda _m: None)
        self.auth = AuthorizationEngine(self.get, estop, audit)
        self.current_id: Optional[str] = None
        latest = store.list_assessments()
        if latest:
            self.current_id = latest[0].id

    # -- access ----------------------------------------------------------
    def get(self, aid: str) -> Optional[Assessment]:
        return self.store.load_assessment(aid)

    @property
    def current(self) -> Optional[Assessment]:
        return self.get(self.current_id) if self.current_id else None

    def _save(self, a: Assessment) -> None:
        self.store.save_assessment(a)
        self.bus.emit("assessment")

    # -- lifecycle -------------------------------------------------------
    def create(self, objective: str) -> Assessment:
        a = Assessment(Assessment.new_id(), objective.strip() or "Untitled assessment")
        a.scope.objective = a.objective
        self._save(a)
        self.current_id = a.id
        self.store.add_timeline(a.id, f"Assessment created: {a.objective}")
        self.audit.log("assessment_created", assessment=a.id, objective=a.objective)
        return a

    def add_target(self, raw: str, exclude: bool = False) -> Tuple[bool, str]:
        a = self.current
        if a is None:
            return False, "No assessment yet. Create one with: new assessment <objective>"
        try:
            t = a.scope.exclude_target(raw) if exclude else a.scope.add_target(raw)
        except ScopeError as exc:
            return False, str(exc)
        if a.authorized:   # scope changed after attestation: require a fresh confirmation
            a.authorized_at = a.authorized_via = None
            a.status = "draft"
        self._save(a)
        self.store.add_timeline(a.id, f"Scope {'exclusion' if exclude else 'target'} added: {t}")
        self.audit.log("scope_change", assessment=a.id, target=str(t), excluded=exclude)
        return True, f"{'Excluded' if exclude else 'Authorized target added'}: {t}" + \
            ("  (re-confirm authorization before running anything)" if a.authorized_at is None and a.scope.authorized else "")

    def attest(self, source: str) -> Tuple[bool, str]:
        """The user's explicit statement that they are authorized to test the scope."""
        a = self.current
        if a is None:
            return False, "No assessment to authorize."
        if source not in ("typed", "ui"):
            return False, "Authorization must be confirmed by typing or in the interface, not by voice."
        if not a.scope.authorized:
            return False, "Add at least one authorized target first (scope add <target>)."
        a.authorized_at, a.authorized_via, a.status = now(), source, "authorized"
        self._save(a)
        self.store.add_timeline(a.id, f"Authorization confirmed by user ({source})")
        self.audit.log("authorization_confirmed", assessment=a.id, via=source, targets=a.scope.authorized,
                       excluded=a.scope.excluded)
        return True, "Authorization recorded for the targets in scope."

    # -- planning --------------------------------------------------------
    def plan(self, source: str = "typed") -> List[PlanStep]:
        """Deterministic plan from the scope. Shows what authorization would say; runs nothing."""
        a = self.current
        steps: List[PlanStep] = []
        if a is None:
            return steps
        for p in a.scope.path_targets():
            steps.append(self._step(a, "repo_audit", p, source))
        for t in a.scope.network_targets():
            steps.append(self._step(a, "discover", t, source))
        return steps

    def _step(self, a: Assessment, action: str, target: str, source: str) -> PlanStep:
        d = self.auth.evaluate(ActionRequest(a.id, action, target, {}, source))
        return PlanStep(action, target, d, POLICIES[action].description)

    def simulate(self, action: str, target: Optional[str], source: str = "typed") -> str:
        a = self.current
        if a is None:
            return "No assessment: nothing to simulate."
        target = target or self._default_target(a, action)
        d = self.auth.evaluate(ActionRequest(a.id, action, target, {}, source))
        desc = POLICIES[action].description if action in POLICIES else action
        if not d.allowed:
            return f"Would be refused: {d.reason}."
        extra = " It would wait for your approval first." if d.needs_approval else ""
        return f"Would run {desc} on {target}. Nothing has been touched.{extra}"

    def _default_target(self, a: Assessment, action: str) -> Optional[str]:
        if action == "repo_audit":
            paths = a.scope.path_targets()
            return paths[0] if len(paths) == 1 else None
        nets = a.scope.network_targets()
        return nets[0] if len(nets) == 1 else None

    # -- running ---------------------------------------------------------
    def request_action(self, action: str, target: Optional[str], source: str = "typed",
                       params: Optional[dict] = None) -> ActionOutcome:
        a = self.current
        if a is None:
            return ActionOutcome(False, "No assessment. Create one with: new assessment <objective>")
        if target is None:
            target = self._default_target(a, action)
            if target is None:
                return ActionOutcome(False, "Which target? There is not exactly one suitable target in scope.")
        req = ActionRequest(a.id, action, target, params or {}, source)
        d = self.auth.check(req)
        if not d.allowed:
            return ActionOutcome(False, f"Refused: {d.reason}.")
        if d.needs_approval:
            desc = f"{POLICIES[action].description} on {target}"
            ap = self.approvals.create(action, target, desc, source, lambda r=req: self._start(r))
            self.audit.log("approval_requested", id=ap.id, action=action, target=target, source=source)
            self.bus.emit("approvals")
            return ActionOutcome(True, f"{ap.id} needs your approval: {desc}. Say or type 'approve' (or 'deny').",
                                 pending_approval=ap.id)
        return ActionOutcome(True, self._start(req))

    def _start(self, req: ActionRequest) -> str:
        d = self.auth.check(req)   # re-check at the moment of execution
        if not d.allowed:
            return f"Not started: {d.reason}."
        a = self.get(req.assessment_id)
        a.status = "running"
        self._save(a)
        self.auth.note_execution(req.assessment_id)
        label = f"{req.action} {req.target}"
        task = self.tasks.submit(label, lambda tok, prog: self._execute(req, tok, prog),
                                 on_finish=lambda t: self._finished(req, t))
        self.store.add_timeline(req.assessment_id, f"Started {label} ({task.id}, via {req.source})")
        self.audit.log("action_started", task=task.id, action=req.action, target=req.target, source=req.source)
        return f"Started {label} as {task.id}."

    def _finished(self, req: ActionRequest, task) -> None:
        a = self.get(req.assessment_id)
        if a is None:
            return
        checks = self.store.checks(a.id)
        bad = any(c["status"] in ("failed", "cancelled") for c in checks)
        if not self.tasks.active():
            a.status = "partial" if bad else "completed"
            self._save(a)
        self.store.add_timeline(a.id, f"{req.action} {req.target}: {task.state}. {task.message}")
        self.audit.log("action_finished", task=task.id, state=task.state, message=task.message)
        self.bus.emit("findings")
        self.notify(f"{req.action} on {req.target} {task.state}. {task.message}")

    def _execute(self, req: ActionRequest, token: CancelToken, progress: Callable[[str], None]) -> str:
        if req.action == "repo_audit":
            return self._run_repo_audit(req, token, progress)
        if req.action == "discover":
            return self._run_discover(req, token, progress)
        raise RuntimeError(f"no executor for {req.action}")

    # -- executors -------------------------------------------------------
    def _record(self, aid: str, raw: RawFinding, method: str) -> None:
        obs = self.store.add_observation(Observation(aid, method, raw.asset, raw.evidence_summary, raw.evidence_data))
        title, _sev, impact, fix = rule_text(raw.rule_id)
        self.store.upsert_finding(Finding(
            assessment_id=aid, rule_id=raw.rule_id, title=title, description=raw.description, asset=raw.asset,
            discovery_method=method, severity=raw.severity, confidence=raw.confidence, status=raw.status,
            impact=impact, remediation=fix, fingerprint=f"{raw.rule_id}|{raw.asset}|{raw.key}", evidence_ids=[obs.id]))

    def _run_repo_audit(self, req, token, progress) -> str:
        aid, root = req.assessment_id, parse_target(req.target).value
        findings_before = len(self.store.findings(aid))
        sink = lambda raw: self._record(aid, raw, "repo_audit")
        try:
            res = audit_repository(root, token, sink, progress)
        except Cancelled:
            self.store.add_check(aid, "repository audit", "cancelled",
                                 "stopped before completion; results so far are partial", "repo_audit", "built-in", root)
            raise
        except Exception as exc:
            self.store.add_check(aid, "repository audit", "failed", str(exc), "repo_audit", "built-in", root)
            raise
        new = len(self.store.findings(aid)) - findings_before
        self.store.add_check(aid, "repository audit", "completed",
                             f"{res.files_scanned} files read, {res.files_skipped} skipped, {res.findings} observations"
                             + (" (per-rule cap reached)" if res.truncated else ""), "repo_audit", "built-in", root)
        for item in res.not_tested:
            self.store.add_check(aid, item, "not_tested", "outside the scope of this check", "repo_audit", "built-in", root)
        return f"{res.files_scanned} files scanned; {new} new findings ({res.findings} observations)."

    def _expand_hosts(self, a: Assessment, target: str) -> List[str]:
        t = parse_target(target)
        if t.kind in ("ip", "host"):
            return [t.value]
        if t.kind == "network":
            net = ipaddress.ip_network(t.value)
            if net.num_addresses > 4096:
                raise ValueError("network too large; use /24 or smaller")
            hosts = [str(h) for h in net.hosts() if a.scope.contains(str(h)).in_scope]
            return hosts[: nmap_adapter.MAX_HOSTS + 1]
        raise ValueError("unsupported target type for discovery")

    def _run_discover(self, req, token, progress) -> str:
        aid = req.assessment_id
        a = self.get(aid)
        status = self.registry.detect("nmap")
        if not (status.installed and status.verified):
            self.store.add_check(aid, "service discovery", "not_tested",
                                 status.error or "nmap is not installed", "nmap", "", req.target)
            raise RuntimeError("nmap is not installed or did not run; discovery was not performed")
        hosts = self._expand_hosts(a, req.target)
        if not hosts:
            raise RuntimeError("no hosts of that range are inside the authorized scope")
        if len(hosts) > nmap_adapter.MAX_HOSTS:
            raise RuntimeError(f"more than {nmap_adapter.MAX_HOSTS} hosts; narrow the target")
        progress(f"scanning {len(hosts)} host(s)")
        res = nmap_adapter.run_nmap(status.path, hosts, req.params.get("ports"), token)
        if res.cancelled:
            self.store.add_check(aid, "service discovery", "cancelled", "nmap was killed on request", "nmap", status.version, req.target)
            raise Cancelled()
        if not res.ok:
            why = "timed out" if res.timed_out else (res.error or res.stderr.strip()[:200] or f"exit {res.returncode}")
            self.store.add_check(aid, "service discovery", "failed", why, "nmap", status.version, req.target)
            raise RuntimeError(f"nmap failed: {why}")
        artifact = self.store.save_artifact(aid, f"nmap-{now().replace(':', '')}.xml", res.stdout)
        results = nmap_adapter.parse_xml(res.stdout)
        open_ports = 0
        for h in results:
            opens = [p for p in h.ports if p.state == "open"]
            open_ports += len(opens)
            self.store.add_observation(Observation(aid, "nmap", h.address, f"{len(opens)} open TCP ports",
                                                   {"hostname": h.hostname, "status": h.status, "artifact": artifact,
                                                    "ports": [(p.port, p.service) for p in opens]}))
            for p in opens:
                asset = f"{h.address}:{p.port}/tcp"
                obs = self.store.add_observation(Observation(aid, "nmap", asset, f"open port, service guess: {p.service or 'unknown'}",
                                                             {"artifact": artifact}))
                if p.port in nmap_adapter.RISKY_PORTS:
                    label = nmap_adapter.RISKY_PORTS[p.port]
                    title, _s, impact, fix = rule_text("exposed_service")
                    self.store.upsert_finding(Finding(
                        aid, "exposed_service", f"{title}: {label}",
                        f"{label} answered on {asset}. Reachability alone does not show a misconfiguration.",
                        asset, "nmap", "medium", "medium", Status.POTENTIAL.value, impact, fix,
                        f"exposed_service|{asset}", [obs.id]))
        self.store.add_check(aid, "service discovery", "completed",
                             f"{len(results)} host(s) answered, {open_ports} open ports (top 100 TCP ports only)",
                             "nmap", status.version, req.target)
        self.store.add_check(aid, "UDP, full-port, service version and vulnerability checks", "not_tested",
                             "this adapter runs a TCP connect scan of common ports only", "nmap", status.version, req.target)
        return f"{len(results)} hosts answered, {open_ports} open ports."

    # -- retest ------------------------------------------------------------
    def retest(self, source: str = "typed") -> ActionOutcome:
        """Re-run local audits and record whether earlier findings reproduce."""
        a = self.current
        if a is None:
            return ActionOutcome(False, "No assessment.")
        paths = a.scope.path_targets()
        if not paths:
            return ActionOutcome(False, "Retest currently supports repository audits only; no path target in scope.")
        before = {f.fingerprint for f in self.store.findings(a.id)}
        msgs = []
        for p in paths:
            req = ActionRequest(a.id, "repo_audit", p, {"retest": True}, source)
            d = self.auth.check(req)
            if not d.allowed:
                return ActionOutcome(False, f"Refused: {d.reason}.")
            self.auth.note_execution(a.id)

            def job(tok, prog, req=req, before=before):
                seen = set()

                def sink(raw: RawFinding):
                    seen.add(f"{raw.rule_id}|{raw.asset}|{raw.key}")
                    self._record(a.id, raw, "repo_audit")
                try:
                    audit_repository(parse_target(req.target).value, tok, sink, prog)
                except Cancelled:
                    self.store.add_check(a.id, "retest", "cancelled", "partial; no finding was marked verified", "repo_audit", "built-in", req.target)
                    raise
                self._apply_retest(a.id, seen)
                self.store.add_check(a.id, "retest of repository audit", "completed", f"{len(seen)} observations reproduced",
                                     "repo_audit", "built-in", req.target)
                return f"retest done; {len(seen)} issues still present."
            t = self.tasks.submit(f"retest {p}", job, on_finish=lambda task, r=req: self._finished(r, task))
            msgs.append(t.id)
        self.store.add_timeline(a.id, "Retest started")
        return ActionOutcome(True, f"Retest started ({', '.join(msgs)}).")

    def _apply_retest(self, aid: str, seen: set) -> None:
        """Only findings produced by the repository audit are judged by an audit retest."""
        stamp = now()
        for f in self.store.findings(aid):
            if f.discovery_method != "repo_audit":
                continue
            reproduced = f.fingerprint in seen
            if not reproduced and f.status in (Status.REMEDIATED.value, Status.RETESTED_VERIFIED.value):
                continue
            f.retests.append({"at": stamp, "result": "reproduced" if reproduced else "not_reproduced"})
            if reproduced:
                f.last_seen = stamp
                if f.status in (Status.REMEDIATED.value, Status.RETESTED_VERIFIED.value):
                    f.status = Status.POTENTIAL.value   # regression: reopen
            else:
                f.status = Status.RETESTED_VERIFIED.value
            self.store.update_finding(f)
