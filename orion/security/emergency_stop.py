import threading
import time
from typing import Callable, List, Optional


class EmergencyStop:
    """While active, the authorization engine refuses every new action."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self.reason = ""
        self.triggered_at: Optional[float] = None
        self._callbacks: List[Callable[[str], None]] = []

    @property
    def active(self) -> bool:
        return self._event.is_set()

    def on_trigger(self, callback: Callable[[str], None]) -> None:
        self._callbacks.append(callback)

    def trigger(self, reason: str = "emergency stop") -> None:
        self.reason = reason
        self.triggered_at = time.time()
        self._event.set()
        for cb in self._callbacks:
            cb(reason)

    def clear(self) -> None:
        self._event.clear()
        self.reason = ""
