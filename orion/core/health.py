"""Component health registry. Reports real state, never assumed state."""
from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Dict, List

from .events import EventBus

OK = "ok"
STARTING = "starting"
UNAVAILABLE = "unavailable"  # optional component missing; Orion still works
ERROR = "error"


@dataclass
class ComponentStatus:
    name: str
    state: str
    detail: str


class HealthRegistry:
    def __init__(self, bus: EventBus) -> None:
        self._bus = bus
        self._lock = threading.Lock()
        self._items: Dict[str, ComponentStatus] = {}

    def set(self, name: str, state: str, detail: str = "") -> None:
        with self._lock:
            self._items[name] = ComponentStatus(name, state, detail)
        self._bus.emit("health")

    def snapshot(self) -> List[ComponentStatus]:
        with self._lock:
            return list(self._items.values())
