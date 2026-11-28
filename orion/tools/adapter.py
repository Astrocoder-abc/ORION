"""Controlled subprocess execution for external tools.

No shell, explicit argument lists only, timeout, output cap, cancellation.
Adapters build their own argument lists from validated parameters; nothing
here accepts a command string.
"""
from __future__ import annotations

import subprocess
import threading
import time
from dataclasses import dataclass
from typing import List, Optional

from ..assessment.tasks import CancelToken


@dataclass
class ProcResult:
    returncode: Optional[int]
    stdout: str
    stderr: str
    timed_out: bool = False
    cancelled: bool = False
    truncated: bool = False
    started: bool = True
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.started and self.returncode == 0 and not (self.timed_out or self.cancelled)


def run_process(args: List[str], timeout: float, max_output: int = 2_000_000,
                token: Optional[CancelToken] = None) -> ProcResult:
    if not isinstance(args, list) or not args or not all(isinstance(a, str) for a in args):
        raise ValueError("args must be a non-empty list of strings")
    try:
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)
    except (OSError, ValueError) as exc:
        return ProcResult(None, "", "", started=False, error=str(exc))

    out, err = bytearray(), bytearray()
    state = {"truncated": False}

    def pump(stream, buf):
        for chunk in iter(lambda: stream.read(4096), b""):
            if len(buf) + len(chunk) > max_output:
                buf.extend(chunk[: max(0, max_output - len(buf))])
                state["truncated"] = True
                break
            buf.extend(chunk)

    readers = [threading.Thread(target=pump, args=(proc.stdout, out), daemon=True),
               threading.Thread(target=pump, args=(proc.stderr, err), daemon=True)]
    for r in readers:
        r.start()
    deadline = time.time() + timeout
    timed_out = cancelled = False
    while proc.poll() is None:
        if token is not None and token.cancelled:
            cancelled = True
        elif time.time() > deadline:
            timed_out = True
        elif state["truncated"]:
            pass
        else:
            time.sleep(0.05)
            continue
        proc.kill()
        break
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    for r in readers:
        r.join(timeout=2)
    return ProcResult(proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"),
                      timed_out=timed_out, cancelled=cancelled, truncated=state["truncated"])
