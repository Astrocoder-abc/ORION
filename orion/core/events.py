"""Thread-safe event queue. Background threads emit; the UI thread drains."""
from __future__ import annotations

import queue
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class Event:
    kind: str
    data: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


class EventBus:
    def __init__(self) -> None:
        self._queue: "queue.Queue[Event]" = queue.Queue()

    def emit(self, kind: str, **data: Any) -> None:
        self._queue.put(Event(kind, data))

    def drain(self, limit: int = 200) -> List[Event]:
        events: List[Event] = []
        while len(events) < limit:
            try:
                events.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return events
