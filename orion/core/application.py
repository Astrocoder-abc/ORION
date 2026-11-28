"""Orion core: owns configuration, health, voice and the command pipeline,
plus the security engine (scope, authorization, approvals, audit), task
manager, evidence store, tool registry, AI provider and reporting."""
from __future__ import annotations

import logging
import platform
import threading
import time
from pathlib import Path
from typing import List, Optional, Tuple

from .. import __version__
from ..ai.provider import OpenAICompatProvider, Provider, RulesProvider
from ..assessment.manager import AssessmentManager
from ..assessment.tasks import TaskManager
from ..commands import CommandProcessor, CommandResult, register_builtin
from ..commands_security import register_security
from ..evidence.store import EvidenceStore
from ..reporting.generator import write_reports
from ..security.approvals import ApprovalManager
from ..security.audit import AuditLog
from ..security.emergency_stop import EmergencyStop
from ..tools.registry import ToolRegistry
from ..voice.manager import VoiceManager
from ..voice.tts import Speaker
from . import health as H
from .config import Config, default_data_dir
from .events import EventBus
from .health import HealthRegistry
from .logging_system import setup_logging


class Application:
    def __init__(self, data_dir: Optional[Path] = None) -> None:
        self.started_at = time.time()
        self.data_dir = Path(data_dir) if data_dir else default_data_dir()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.log = setup_logging(self.data_dir / "logs")
        self.config = Config.load(self.data_dir / "config.json")
        self.bus = EventBus()
        self.health = HealthRegistry(self.bus)
        # voice
        self._speaking = threading.Event()
        self.speaker = Speaker(self.health, self._speaking, self.config.speech_muted)
        self.voice = VoiceManager(self.config, self.bus, self.health,
                                  lambda text: self.submit_command(text, "voice"), self._speaking)
        # security + assessment
        self.audit = AuditLog(self.data_dir / "audit.jsonl")
        self.store = EvidenceStore(self.data_dir)
        self.estop = EmergencyStop()
        self.tasks = TaskManager(self.bus)
        self.approvals = ApprovalManager()
        self.registry = ToolRegistry()
        self.assessments = AssessmentManager(self.store, self.tasks, self.approvals, self.audit, self.estop,
                                             self.registry, self.bus, notify=self._notify)
        self.ai: Provider = RulesProvider()
        self.reports_dir = self.data_dir / "reports"
        # commands
        self.commands = CommandProcessor()
        register_builtin(self.commands, self)
        register_security(self.commands, self)

    # -- lifecycle -------------------------------------------------------
    def start(self) -> None:
        self.health.set("core", H.OK, f"Orion {__version__} initialised")
        self.health.set("security", H.OK, "scope engine, approvals and audit trail active")
        self._init_tools()
        self._init_ai()
        self.speaker.initialize()   # optional
        self.voice.initialize()     # optional
        self.audit.log("app_started", version=__version__)
        self.log.info("Orion started")

    def _init_tools(self) -> None:
        sts = self.registry.detect_all()
        found = [s.spec.name for s in sts if s.installed and s.spec.name != "repo_audit"]
        self.health.set("tools", H.OK, f"{len(found)} external tools detected" + (f": {', '.join(found)}" if found else
                                                                                   " (built-in repo audit available)"))

    def _init_ai(self) -> None:
        cfg = self.config
        if cfg.ai_provider == "local" and cfg.ai_model:
            prov = OpenAICompatProvider(cfg.ai_base_url, cfg.ai_model)
            if prov.available():
                self.ai = prov
                self.health.set("ai", H.OK, f"local model {cfg.ai_model} (advisory only)")
                return
            self.health.set("ai", H.UNAVAILABLE, "local model not reachable; using built-in rules")
            return
        self.health.set("ai", H.OK, "built-in rules (no AI model needed)")

    def shutdown(self) -> None:
        self.tasks.shutdown()
        self.voice.shutdown()
        self.speaker.shutdown()
        self.config.save()
        self.audit.log("app_stopped")
        self.store.close()
        self.log.info("Orion stopped")

    # -- commands --------------------------------------------------------
    def submit_command(self, text: str, source: str = "typed") -> CommandResult:
        text = text.strip()
        if not text:
            return CommandResult(True, "")
        self.bus.emit("console", text=text, level="user", source=source)
        result = self.commands.execute(text, source)
        if result.message:
            self.bus.emit("console", text=result.message, level="info" if result.ok else "warn")
        if source == "voice" or self.config.speak_typed_replies:
            self.speaker.say(result.speak if result.speak is not None else result.message)
        return result

    def _notify(self, message: str) -> None:
        """Background results (task finished, etc.): show and speak."""
        self.bus.emit("console", text=message, level="info")
        self.speaker.say(message)

    # -- settings --------------------------------------------------------
    def set_muted(self, muted: bool) -> None:
        self.config.speech_muted = muted
        self.speaker.muted = muted
        if muted:
            self.speaker.interrupt()
        self.config.save()
        self.bus.emit("speech", muted=muted)

    def set_minimal(self, minimal: bool) -> None:
        self.config.minimal_mode = minimal
        self.config.save()
        self.bus.emit("mode", minimal=minimal)

    # -- safety ----------------------------------------------------------
    def emergency_stop(self, reason: str = "user request") -> str:
        """Block new actions, deny pending approvals, request cancellation, and
        report honestly how many tasks actually stopped."""
        self.estop.trigger(reason)
        denied = self.approvals.deny_all("emergency_stop")
        active = self.tasks.cancel_all()
        self.speaker.interrupt()
        stopped, running = self.tasks.wait_for(active, 3)
        self.audit.log("emergency_stop", reason=reason, tasks=len(active), stopped=len(stopped),
                       still_running=[t.id for t in running], approvals_denied=denied)
        self.bus.emit("estop")
        self.bus.emit("approvals")
        msg = f"EMERGENCY STOP active. New actions are blocked; {denied} pending approvals denied. "
        if not active:
            msg += "No tasks were running."
        else:
            msg += f"{len(stopped)} of {len(active)} running tasks stopped."
            if running:
                msg += f" Still shutting down: {', '.join(t.name for t in running)}. Check Tasks; they may need to finish."
        return msg

    # -- findings, reports -----------------------------------------------
    def explain(self, finding_id: str) -> str:
        a = self.assessments.current
        f = self.store.get_finding(a.id, finding_id) if a else None
        if f is None:
            return "No such finding."
        evidence = self.store.get_observations(a.id, f.evidence_ids)
        try:
            return self.ai.explain(f, evidence)
        except Exception as exc:
            self.log.warning("AI provider failed (%s); using rules", exc)
            return RulesProvider().explain(f, evidence) + f"\n(AI provider unavailable: {exc})"

    def explain_async(self, finding_id: str) -> None:
        def work():
            self.bus.emit("finding_detail", id=finding_id, text=self.explain(finding_id))
        threading.Thread(target=work, name="orion-explain", daemon=True).start()

    def generate_report(self) -> Tuple[Path, Path]:
        a = self.assessments.current
        if a is None:
            raise RuntimeError("no assessment")
        md, js = write_reports(self.store, a.id, self.registry, self.reports_dir)
        self.audit.log("report_generated", assessment=a.id, markdown=str(md))
        self.store.add_timeline(a.id, f"Report generated: {md.name}")
        self.bus.emit("reports")
        return md, js

    def list_reports(self) -> List[Path]:
        return sorted(self.reports_dir.glob("*.md"), reverse=True) if self.reports_dir.exists() else []

    def redetect_tools_async(self) -> None:
        def work():
            self.registry.detect_all()
            self.bus.emit("tools")
        threading.Thread(target=work, name="orion-tools", daemon=True).start()

    # -- reporting -------------------------------------------------------
    def status_report(self) -> str:
        up = int(time.time() - self.started_at)
        lines = [
            f"Orion {__version__}  |  up {up // 3600}:{up % 3600 // 60:02d}:{up % 60:02d}",
            f"Platform: {platform.platform()}  |  Python {platform.python_version()}",
            "Components:",
        ]
        for c in self.health.snapshot():
            lines.append(f"  {c.name:<9} {c.state:<12} {c.detail}")
        a = self.assessments.current
        lines.append("Assessment:")
        if a is None:
            lines.append("  none yet (new assessment <objective>)")
        else:
            fs = self.store.findings(a.id)
            lines.append(f"  {a.id}  {a.status}  authorization {'confirmed' if a.authorized else 'NOT confirmed'}")
            lines.append(f"  {len(a.scope.authorized)} targets, {len(fs)} findings "
                         f"({sum(f.status == 'confirmed' for f in fs)} confirmed, {sum(f.status == 'potential' for f in fs)} potential)")
        lines.append(f"  {len(self.tasks.active())} active tasks, {len(self.approvals.pending())} pending approvals"
                     + ("  |  EMERGENCY STOP ACTIVE" if self.estop.active else ""))
        try:
            import psutil
            lines.append(f"CPU {psutil.cpu_percent(interval=None):.0f}%  |  Memory {psutil.virtual_memory().percent:.0f}%")
        except Exception:
            lines.append("Resource monitor: unavailable (pip install psutil)")
        return "\n".join(lines)

    def status_speech(self) -> str:
        items = self.health.snapshot()
        bad = [c.name for c in items if c.state != H.OK]
        text = f"All {len(items)} components are ready." if not bad else \
            f"{len(bad)} component{'s' if len(bad) > 1 else ''} unavailable: {', '.join(bad)}."
        if self.estop.active:
            text += " Emergency stop is active."
        if self.approvals.pending():
            text += f" {len(self.approvals.pending())} actions are waiting for approval."
        return text
