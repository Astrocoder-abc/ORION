"""One command pipeline shared by typed, spoken and UI input.

Handlers are `handler(args, source) -> CommandResult`. `source` is
'typed' | 'voice' | 'ui' so sensitive steps (authorization) can refuse voice.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, List, Optional, Tuple

log = logging.getLogger("orion.commands")


@dataclass
class CommandResult:
    ok: bool
    message: str
    speak: Optional[str] = None  # shorter text for speech; defaults to message


Handler = Callable[[str, str], CommandResult]


@dataclass
class Command:
    name: str
    phrases: Tuple[str, ...]
    description: str
    handler: Handler
    takes_args: bool = False


_WAKE = re.compile(r"^(?:(?:hey|hi|ok|okay)\s+)?orion\b[\s,:]*", re.I)
_POLITE = re.compile(r"^(?:please|can you|could you)\s+", re.I)


def strip_prefix(text: str) -> str:
    return _POLITE.sub("", _WAKE.sub("", text.strip(), count=1)).strip()


def normalize(text: str) -> str:
    t = re.sub(r"[^\w\s]", " ", text.lower())
    return strip_prefix(" ".join(t.split()))


class CommandProcessor:
    def __init__(self) -> None:
        self._commands: List[Command] = []

    def register(self, name: str, phrases: Tuple[str, ...], description: str, handler: Handler,
                 takes_args: bool = False) -> None:
        self._commands.append(Command(name, tuple(p.lower() for p in phrases), description, handler, takes_args))

    @property
    def commands(self) -> List[Command]:
        return list(self._commands)

    def match(self, text: str) -> Optional[Tuple[Command, str]]:
        raw = strip_prefix(text)
        norm = normalize(text)
        best: Optional[Tuple[Command, str]] = None
        best_score = 0
        for cmd in self._commands:
            for phrase in cmd.phrases:
                if cmd.takes_args:
                    m = re.match(rf"{re.escape(phrase)}(?:[\s:,]+(.*))?$", raw, re.I | re.S)
                    if not m:
                        continue
                    score, args = 2000 + len(phrase), (m.group(1) or "").strip()
                elif norm == phrase:
                    score, args = 1000 + len(phrase), ""
                elif re.search(rf"\b{re.escape(phrase)}\b", norm):
                    score, args = len(phrase), ""
                else:
                    continue
                if score > best_score:
                    best, best_score = (cmd, args), score
        return best

    def execute(self, text: str, source: str = "typed") -> CommandResult:
        if not normalize(text):
            return CommandResult(True, "Ready. Say or type a command, or 'help'.")
        found = self.match(text)
        if found is None:
            return CommandResult(False, f"Command not recognised: '{text.strip()}'. Try 'help'.",
                                 "Command not recognised.")
        cmd, args = found
        try:
            return cmd.handler(args, source)
        except Exception as exc:
            log.exception("Command '%s' failed", cmd.name)
            return CommandResult(False, f"'{cmd.name}' failed: {exc}", f"{cmd.name} failed.")


def register_builtin(proc: CommandProcessor, app) -> None:
    """Interface commands. `app` is the Application (duck-typed)."""

    def help_cmd(args, source) -> CommandResult:
        lines = [f"  {c.phrases[0] + (' <…>' if c.takes_args else ''):<26} {c.description}" for c in proc.commands]
        return CommandResult(True, "Available commands:\n" + "\n".join(lines), "Showing the available commands.")

    def improvement(args, source) -> CommandResult:
        from .assessment.improvement import improvement_plan
        a = app.assessments.current
        findings = app.store.findings(a.id) if a else []
        checks = app.store.checks(a.id) if a else []
        return CommandResult(True, improvement_plan(a, findings, checks),
                             "Showing an advisory improvement plan. No actions were run.")

    def status_cmd(args, source) -> CommandResult:
        return CommandResult(True, app.status_report(), app.status_speech())

    def time_cmd(args, source) -> CommandResult:
        now = datetime.now()
        return CommandResult(True, now.strftime("%A, %d %B %Y, %H:%M:%S"), now.strftime("It is %I:%M %p."))

    def start_listening(args, source) -> CommandResult:
        ok, msg = app.voice.start_listening()
        return CommandResult(ok, msg, None if ok else "Voice is unavailable.")

    def stop_listening(args, source) -> CommandResult:
        app.voice.stop_listening()
        return CommandResult(True, "Listening stopped.")

    def stop_talking(args, source) -> CommandResult:
        app.speaker.interrupt()
        return CommandResult(True, "", "")

    def repeat(args, source) -> CommandResult:
        last = app.speaker.last_spoken
        if not last:
            return CommandResult(False, "There is nothing to repeat yet.")
        app.speaker.say(last)
        return CommandResult(True, "", "")

    def mute(args, source) -> CommandResult:
        app.set_muted(True)
        return CommandResult(True, "Spoken responses muted.", "")

    def unmute(args, source) -> CommandResult:
        app.set_muted(False)
        if not app.speaker.available:
            return CommandResult(False, "Speech output is unavailable on this system.")
        return CommandResult(True, "Spoken responses enabled.", "Speech enabled.")

    def wake(on: bool) -> Handler:
        def h(args, source) -> CommandResult:
            app.config.wake_word = on
            app.config.save()
            detail = 'on: speech without "Orion" is ignored' if on else "off"
            return CommandResult(True, f"Wake word {detail}.")
        return h

    def minimal(args, source) -> CommandResult:
        app.set_minimal(True)
        return CommandResult(True, "Minimal mode on.")

    def full(args, source) -> CommandResult:
        app.set_minimal(False)
        return CommandResult(True, "Full mode on.")

    def clear(args, source) -> CommandResult:
        app.bus.emit("clear")
        return CommandResult(True, "", "")

    def exit_cmd(args, source) -> CommandResult:
        app.bus.emit("quit")
        return CommandResult(True, "Shutting down.", "Goodbye.")

    r = proc.register
    r("help", ("help", "what can you do", "list commands", "show commands"), "list commands", help_cmd)
    r("improvement plan", ("improvement plan", "practice plan", "self improvement"),
      "review suggestions and practice steps; runs nothing", improvement)
    r("status", ("status", "system status", "report system status", "report status", "assessment status"),
      "component health, assessment state", status_cmd)
    r("time", ("time", "what time is it", "current time"), "current date and time", time_cmd)
    r("start listening", ("start listening", "begin listening", "listen"), "turn the microphone on", start_listening)
    r("stop listening", ("stop listening", "stop voice", "microphone off"), "turn the microphone off", stop_listening)
    r("stop talking", ("stop", "stop talking", "be quiet", "quiet"), "interrupt spoken reply", stop_talking)
    r("repeat that", ("repeat that", "say that again", "repeat"), "speak the last reply again", repeat)
    r("mute", ("mute", "mute speech"), "silence spoken responses", mute)
    r("unmute", ("unmute", "unmute speech", "speak again"), "enable spoken responses", unmute)
    r("wake word on", ("wake word on", "enable wake word"), "only react to speech containing 'Orion'", wake(True))
    r("wake word off", ("wake word off", "disable wake word"), "react to all recognised speech", wake(False))
    r("minimal mode", ("minimal mode", "switch to minimal mode"), "hide the side panel", minimal)
    r("full mode", ("full mode", "normal mode", "switch to full mode"), "show the side panel", full)
    r("clear console", ("clear console", "clear screen", "clear"), "clear the console", clear)
    r("exit", ("exit", "quit", "shut down", "close orion"), "close Orion", exit_cmd)
