"""Security commands. Each one calls the assessment layer, which calls the
authorization engine. This file contains no enforcement of its own."""
from __future__ import annotations

import re
import time
from collections import Counter
from typing import Optional

from .commands import CommandProcessor, CommandResult
from .evidence.models import SEVERITY_ORDER

_NUM = {"zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8,
        "nine": 9, "ten": 10, "eleven": 11, "twelve": 12}
SIM_TTL = 120


def parse_finding_id(text: str) -> Optional[str]:
    t = text.strip().lower().replace("number", "").strip()
    m = re.fullmatch(r"(?:f[- ]?)?(\d+)", t)
    if m:
        return f"F-{int(m.group(1)):04d}"
    return f"F-{_NUM[t]:04d}" if t in _NUM else None


def register_security(proc: CommandProcessor, app) -> None:
    am = app.assessments
    state = {"sim": None}   # (command text, source, timestamp)

    def need_assessment() -> Optional[CommandResult]:
        return None if am.current else CommandResult(False, "No assessment yet. Use: new assessment <objective>")

    def new_assessment(args, source):
        if not args:
            return CommandResult(False, "Give an objective, e.g. new assessment audit my project for exposed secrets")
        a = am.create(args)
        return CommandResult(True, f"Assessment {a.id} created.\nNext: scope add <path|ip|cidr|host>, then confirm authorization.",
                             "Assessment created. Add a target to the scope next.")

    def scope_add(args, source):
        ok, msg = am.add_target(args)
        return CommandResult(ok, msg, "Target added." if ok else "I couldn't add that target.")

    def scope_exclude(args, source):
        ok, msg = am.add_target(args, exclude=True)
        return CommandResult(ok, msg, "Excluded." if ok else "I couldn't exclude that.")

    def scope_remove(args, source):
        a = am.current
        if a is None:
            return need_assessment()
        try:
            removed = a.scope.remove_target(args)
        except ValueError as exc:
            return CommandResult(False, str(exc))
        if removed:
            a.authorized_at = a.authorized_via = None
            a.status = "draft"
            am._save(a)
        return CommandResult(removed, "Removed; re-confirm authorization." if removed else "That target is not in the scope.")

    def scope_show(args, source):
        a = am.current
        if a is None:
            return need_assessment()
        s = a.scope
        auth = f"confirmed {a.authorized_at} via {a.authorized_via}" if a.authorized else "NOT confirmed"
        text = (f"{a.id}: {a.objective}\nStatus: {a.status}\nAuthorization: {auth}\n"
                f"Authorized: {', '.join(s.authorized) or '(none)'}\nExcluded: {', '.join(s.excluded) or '(none)'}\n"
                f"Categories: {', '.join(s.categories)}\nRate limit: {s.max_actions_per_minute} actions/min")
        return CommandResult(True, text, f"The assessment has {len(s.authorized)} authorized targets. "
                             f"Authorization is {'confirmed' if a.authorized else 'not confirmed'}.")

    def confirm_auth(args, source):
        ok, msg = am.attest(source)
        return CommandResult(ok, msg, msg if not ok else "Authorization recorded.")

    def plan(args, source):
        if (r := need_assessment()):
            return r
        steps = am.plan(source)
        if not steps:
            return CommandResult(False, "The scope has no targets to plan for.")
        lines = []
        for s in steps:
            tag = "refused: " + s.decision.reason if not s.decision.allowed else ("needs approval" if s.decision.needs_approval else "ready")
            lines.append(f"  {s.action:<11} {s.target}  [{tag}]")
        return CommandResult(True, "Plan (nothing has run):\n" + "\n".join(lines),
                             f"The plan has {len(steps)} steps. Nothing has run.")

    def start_assessment(args, source):
        if (r := need_assessment()):
            return r
        steps = am.plan(source)
        if not steps:
            return CommandResult(False, "The scope has no targets to run.")
        msgs, started = [], 0
        for s in steps:
            out = am.request_action(s.action, s.target, source)
            msgs.append(f"  {s.action} {s.target}: {out.message}")
            started += out.ok
        return CommandResult(True, "\n".join(msgs), f"{started} of {len(steps)} steps started or awaiting approval.")

    def audit(args, source):
        out = am.request_action("repo_audit", args or None, source)
        return CommandResult(out.ok, out.message, out.message if not out.ok else "Audit started.")

    def discover(args, source):
        m = re.match(r"(\S+)(?:\s+ports?\s+(\S+))?$", args.strip())
        if not m:
            out = am.request_action("discover", None, source)
        else:
            out = am.request_action("discover", m.group(1), source, {"ports": m.group(2)} if m.group(2) else {})
        return CommandResult(out.ok, out.message, "Discovery needs your approval." if out.pending_approval else out.message)

    def approve(args, source):
        ok, msg = app.approvals.resolve(args or None, True, source)
        app.bus.emit("approvals")
        return CommandResult(ok, msg, msg if not ok else "Approved.")

    def deny(args, source):
        ok, msg = app.approvals.resolve(args or None, False, source)
        app.bus.emit("approvals")
        return CommandResult(ok, msg, "Denied." if ok else msg)

    def pending(args, source):
        items = app.approvals.pending()
        if not items:
            return CommandResult(True, "Nothing is waiting for approval.")
        return CommandResult(True, "\n".join(f"{a.id}: {a.description} (requested via {a.requested_by})" for a in items),
                             f"{len(items)} approvals are waiting.")

    def findings(args, source):
        a = am.current
        if a is None:
            return need_assessment()
        fs = sorted(app.store.findings(a.id), key=lambda f: (SEVERITY_ORDER.index(f.severity), f.id))
        if not fs:
            ran = any(c["status"] == "completed" for c in app.store.checks(a.id))
            msg = "No findings recorded." + ("" if ran else " No check has completed yet, so this says nothing about the targets.")
            return CommandResult(True, msg, msg)
        lines = [f"  {f.id}  {f.severity:<8} {f.status.replace('_', ' '):<16} {f.title}  ({f.asset})" for f in fs[:60]]
        if len(fs) > 60:
            lines.append(f"  … {len(fs) - 60} more (see the Findings tab or the report)")
        sev = Counter(f.severity for f in fs)
        pot = sum(f.status == "potential" for f in fs)
        spoken = f"{len(fs)} findings: " + ", ".join(f"{sev[s]} {s}" for s in SEVERITY_ORDER if sev[s]) + \
                 (f". {pot} are potential and not yet validated." if pot else ".")
        return CommandResult(True, "\n".join(lines), spoken)

    def explain(args, source):
        a = am.current
        if a is None:
            return need_assessment()
        fid = parse_finding_id(args)
        if not fid or not app.store.get_finding(a.id, fid):
            return CommandResult(False, "Which finding? Try: explain finding 1")
        text = app.explain(fid)
        first = text.split("\n")[0]
        return CommandResult(True, text, first)

    def report(args, source):
        a = am.current
        if a is None:
            return need_assessment()
        md, js = app.generate_report()
        return CommandResult(True, f"Report written:\n  {md}\n  {js}", "The report has been generated.")

    def tools(args, source):
        sts = app.registry.detect_all()
        lines = [f"  {s.spec.name:<11} {s.summary():<34} adapter: {'yes' if s.spec.adapter else 'no'}  "
                 f"license: {s.spec.license}" + (f"  [{s.error}]" if s.error else "") for s in sts]
        ok = sum(s.installed for s in sts)
        app.bus.emit("tools")
        return CommandResult(True, "\n".join(lines), f"{ok} of {len(sts)} tools are available.")

    def stop_task(args, source):
        active = app.tasks.cancel_all()
        if not active:
            return CommandResult(True, "No task is running.")
        stopped, running = app.tasks.wait_for(active, 3)
        msg = f"Cancellation requested for {len(active)} task(s): {len(stopped)} stopped"
        msg += f", {len(running)} still stopping ({', '.join(t.id for t in running)})." if running else "."
        return CommandResult(True, msg, msg)

    def tasks_cmd(args, source):
        ts = app.tasks.list()[-15:]
        if not ts:
            return CommandResult(True, "No tasks have run.")
        return CommandResult(True, "\n".join(f"  {t.id} {t.state:<10} {t.name}  {t.message}" for t in ts),
                             f"{len(app.tasks.active())} tasks are active.")

    def estop(args, source):
        msg = app.emergency_stop(f"requested via {source}")
        return CommandResult(True, msg, msg)

    def resume(args, source):
        app.estop.clear()
        app.audit.log("emergency_stop_cleared", source=source)
        app.bus.emit("estop")
        return CommandResult(True, "Emergency stop cleared. New operations are allowed again.", "Operations resumed.")

    def retest(args, source):
        out = am.retest(source)
        return CommandResult(out.ok, out.message, out.message)

    def simulate(args, source):
        m = re.match(r"(?:an?\s+)?(audit(?:\s+(?:repository|folder|the project|this project))?|discover(?:y)?)\s*(.*)$", args.strip(), re.I)
        if not m:
            return CommandResult(False, "I can simulate 'audit …' or 'discover …'. Example: simulate audit repository C:\\code\\app")
        verb = m.group(1).lower()
        action = "repo_audit" if verb.startswith("audit") else "discover"
        target = m.group(2).strip() or None
        if action == "repo_audit" and target and re.match(r"(?i)(repository|folder)\s+", target):
            target = re.sub(r"(?i)^(repository|folder)\s+", "", target)
        text = am.simulate(action, target, source)
        cmd = ("audit " if action == "repo_audit" else "discover ") + (target or "")
        state["sim"] = (cmd.strip(), source, time.time()) if not text.startswith("Would be refused") else None
        return CommandResult(True, text + ("  Say 'go ahead' to run it for real." if state["sim"] else ""), text)

    def go_ahead(args, source):
        sim = state["sim"]
        state["sim"] = None
        if not sim or time.time() - sim[2] > SIM_TTL:
            return CommandResult(False, "There is no recent simulation to run.")
        return proc.execute(sim[0], source)   # still passes authorization and approval

    def audit_log(args, source):
        rows = app.audit.recent(10)
        if not rows:
            return CommandResult(True, "The audit trail is empty.")
        return CommandResult(True, "\n".join(f"  {r.get('ts')} {r.get('event')} " + " ".join(
            f"{k}={v}" for k, v in r.items() if k not in ("ts", "event"))[:150] for r in rows), "Showing the latest audit entries.")

    r = proc.register
    r("new assessment", ("new assessment", "create assessment", "start new assessment"), "new assessment <objective>", new_assessment, True)
    r("scope add", ("scope add", "add target", "authorize target"), "scope add <path|ip|cidr|host>", scope_add, True)
    r("scope exclude", ("scope exclude", "exclude target"), "scope exclude <target>", scope_exclude, True)
    r("scope remove", ("scope remove", "remove target"), "scope remove <target>", scope_remove, True)
    r("scope show", ("scope show", "show scope", "show the scope"), "show assessment and scope", scope_show)
    r("confirm authorization", ("confirm authorization", "confirm authorisation"),
      "state that you are authorized to test the scope (typed or UI only)", confirm_auth)
    r("plan", ("plan", "show plan", "show the plan"), "preview checks and authorization decisions", plan)
    r("start assessment", ("start assessment", "run assessment", "run the plan"), "run every permitted planned check", start_assessment)
    r("audit", ("audit repository", "audit folder", "audit the project", "audit this project", "audit"),
      "audit repository [path]", audit, True)
    r("discover", ("discover", "network discovery", "discover services"), "discover <host|cidr> [ports 22,80]", discover, True)
    r("approve", ("approve", "yes approve"), "approve a pending action [AP-n]", approve, True)
    r("deny", ("deny", "reject"), "deny a pending action [AP-n]", deny, True)
    r("pending approvals", ("pending approvals", "show approvals", "what needs approval"), "list approvals", pending)
    r("findings", ("findings", "show findings", "show the latest findings", "latest findings"), "list findings", findings)
    r("explain finding", ("explain finding", "explain this finding", "explain"), "explain finding <n>", explain, True)
    r("report", ("generate report", "generate the assessment report", "report", "make report"), "write Markdown and JSON report", report)
    r("tools", ("tools", "check available security tools", "check tools", "list tools"), "detect security tools", tools)
    r("stop task", ("stop the current task", "stop task", "cancel task", "cancel the current task"), "cancel running tasks", stop_task)
    r("tasks", ("tasks", "show tasks"), "list tasks", tasks_cmd)
    r("emergency stop", ("emergency stop", "abort everything", "stop everything"), "block new actions and cancel tasks", estop)
    r("resume operations", ("resume operations", "clear emergency stop"), "allow actions again after an emergency stop", resume)
    r("retest", ("retest", "retest findings"), "re-run local audits and compare", retest)
    r("simulate", ("simulate", "preview", "dry run"), "simulate audit|discover <target>", simulate, True)
    r("go ahead", ("go ahead", "do it for real"), "run the last simulated command", go_ahead)
    r("audit log", ("audit log", "show audit log", "audit trail"), "latest audit entries", audit_log)
