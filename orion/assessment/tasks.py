"""Bounded background task runner with cooperative cancellation.

Cancellation is a request. A task that ignores its token keeps running; the
final state says so rather than pretending it stopped.
"""
from __future__ import annotations

import itertools
import logging
import queue
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from ..core.events import EventBus

log = logging.getLogger("orion.tasks")


class Cancelled(Exception):
    pass


class CancelToken:
    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def check(self) -> None:
        if self._event.is_set():
            raise Cancelled()


@dataclass
class Task:
    id: str
    name: str
    state: str = "queued"  # queued | running | completed | failed | cancelled
    message: str = ""
    created: float = field(default_factory=time.time)
    started: Optional[float] = None
    finished: Optional[float] = None
    error: str = ""
    cancel_requested: bool = False
    token: CancelToken = field(default_factory=CancelToken, repr=False)

    @property
    def done(self) -> bool:
        return self.state in ("completed", "failed", "cancelled")


TaskFn = Callable[[CancelToken, Callable[[str], None]], str]


class TaskManager:
    def __init__(self, bus: EventBus, workers: int = 2) -> None:
        self._bus = bus
        self._queue: "queue.Queue[Optional[Tuple[Task, TaskFn, Optional[Callable[[Task], None]]]]]" = queue.Queue()
        self._tasks: List[Task] = []
        self._lock = threading.Lock()
        self._ids = itertools.count(1)
        self._threads = [threading.Thread(target=self._worker, name=f"orion-task-{i}", daemon=True)
                         for i in range(workers)]
        for t in self._threads:
            t.start()

    def submit(self, name: str, fn: TaskFn, on_finish: Optional[Callable[[Task], None]] = None) -> Task:
        task = Task(f"T-{next(self._ids)}", name)
        with self._lock:
            self._tasks.append(task)
        self._queue.put((task, fn, on_finish))
        self._bus.emit("tasks")
        return task

    def _worker(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            task, fn, on_finish = item
            if task.token.cancelled:
                self._finish(task, "cancelled", "cancelled before it started")
            else:
                task.state, task.started = "running", time.time()
                self._bus.emit("tasks")
                try:
                    result = fn(task.token, lambda m, t=task: self._progress(t, m))
                    if task.token.cancelled:
                        self._finish(task, "completed", (result or "") + " (finished despite cancellation request)")
                    else:
                        self._finish(task, "completed", result or "")
                except Cancelled:
                    self._finish(task, "cancelled", "stopped on request")
                except Exception as exc:
                    log.exception("Task %s failed", task.name)
                    task.error = str(exc)
                    self._finish(task, "failed", str(exc))
            if on_finish:
                try:
                    on_finish(task)
                except Exception:
                    log.exception("Task finish hook failed")

    def _progress(self, task: Task, message: str) -> None:
        task.message = message
        self._bus.emit("tasks")

    def _finish(self, task: Task, state: str, message: str) -> None:
        task.state, task.message, task.finished = state, message, time.time()
        self._bus.emit("tasks")

    # -- control ---------------------------------------------------------
    def list(self) -> List[Task]:
        with self._lock:
            return list(self._tasks)

    def active(self) -> List[Task]:
        return [t for t in self.list() if not t.done]

    def cancel(self, task_id: str) -> bool:
        for t in self.list():
            if t.id == task_id and not t.done:
                t.cancel_requested = True
                t.token.cancel()
                self._bus.emit("tasks")
                return True
        return False

    def cancel_all(self) -> List[Task]:
        active = self.active()
        for t in active:
            t.cancel_requested = True
            t.token.cancel()
        self._bus.emit("tasks")
        return active

    def wait_for(self, tasks: List[Task], timeout: float) -> Tuple[List[Task], List[Task]]:
        """Return (stopped, still_running) after waiting up to `timeout` seconds."""
        deadline = time.time() + timeout
        while time.time() < deadline and any(not t.done for t in tasks):
            time.sleep(0.05)
        return [t for t in tasks if t.done], [t for t in tasks if not t.done]

    def shutdown(self) -> None:
        self.cancel_all()
        for _ in self._threads:
            self._queue.put(None)
