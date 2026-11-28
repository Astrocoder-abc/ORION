"""Offline text-to-speech through pyttsx3 (uses the OS speech engine).

pyttsx3 engines must live in one thread, so a dedicated worker owns it.
Replies are cleaned of markdown and spoken sentence by sentence, so playback
starts early and `interrupt()` takes effect between sentences.
`speaking` is set while audio plays so the microphone ignores Orion's voice.
"""
from __future__ import annotations

import logging
import queue
import threading
import time
from typing import Optional, Tuple

from ..core import health as H
from ..core.health import HealthRegistry
from .speech_text import chunk_sentences, clean_for_speech

log = logging.getLogger("orion.tts")


class Speaker:
    def __init__(self, health: HealthRegistry, speaking: threading.Event, muted: bool = False) -> None:
        self._health = health
        self.speaking = speaking
        self.muted = muted
        self.available = False
        self.last_spoken = ""
        self._generation = 0
        self._queue: "queue.Queue[Optional[Tuple[int, str]]]" = queue.Queue()
        self._thread: Optional[threading.Thread] = None
        self._ready = threading.Event()
        self._error: Optional[str] = None

    def initialize(self) -> None:
        try:
            import pyttsx3  # noqa: F401
        except Exception:
            self._health.set("speech", H.UNAVAILABLE, "pyttsx3 not installed (pip install pyttsx3)")
            return
        self._thread = threading.Thread(target=self._run, name="orion-tts", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=8)
        if self.available:
            self._health.set("speech", H.OK, "offline text-to-speech ready")
        else:
            self._health.set("speech", H.UNAVAILABLE, self._error or "speech engine did not start")

    def _run(self) -> None:
        try:
            import pyttsx3

            engine = pyttsx3.init()
            self.available = True
        except Exception as exc:  # missing espeak, no audio driver, etc.
            self._error = f"speech engine failed: {exc}"
            log.warning(self._error)
            self._ready.set()
            return
        self._ready.set()
        while True:
            item = self._queue.get()
            if item is None:
                break
            generation, text = item
            if generation != self._generation:
                continue  # interrupted
            self.speaking.set()
            try:
                engine.say(text)
                engine.runAndWait()
            except Exception:
                log.exception("Speech output failed")
            finally:
                if self._queue.empty():
                    time.sleep(0.3)  # let room echo die down before the mic resumes
                    self.speaking.clear()

    def say(self, text: str) -> None:
        clean = clean_for_speech(text or "")
        if not clean:
            return
        self.last_spoken = clean
        if not self.available or self.muted:
            return
        for chunk in chunk_sentences(clean):
            self._queue.put((self._generation, chunk))

    def interrupt(self) -> None:
        """Stop after the sentence currently playing and drop everything queued."""
        self._generation += 1
        self.stop()

    def stop(self) -> None:
        try:
            while True:
                self._queue.get_nowait()
        except queue.Empty:
            pass

    def shutdown(self) -> None:
        self.interrupt()
        if self._thread:
            self._queue.put(None)
