"""Microphone capture + recognition on a background thread.

Nothing here touches the UI. Recognised text goes to `on_text`; state and
partial transcripts go to the event bus.
"""
from __future__ import annotations

import json
import logging
import queue
import threading
from typing import Callable, Optional, Tuple

from ..core import health as H
from ..core.config import Config
from ..core.events import EventBus
from ..core.health import HealthRegistry
from .speech_text import find_wake_word
from .stt import find_model

log = logging.getLogger("orion.voice")
SAMPLE_RATE = 16000


class VoiceManager:
    def __init__(self, config: Config, bus: EventBus, health: HealthRegistry,
                 on_text: Callable[[str], None], speaking: threading.Event) -> None:
        self._config = config
        self._bus = bus
        self._health = health
        self._on_text = on_text
        self._speaking = speaking
        self._model_dir = None
        self._model = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self.available = False

    # -- setup -----------------------------------------------------------
    def initialize(self) -> None:
        """Check dependencies, microphone and model. Never raises."""
        try:
            import vosk  # noqa: F401
        except Exception:
            return self._unavailable("vosk not installed (pip install vosk)")
        try:
            import sounddevice as sd
        except Exception as exc:
            return self._unavailable(f"sounddevice/PortAudio unavailable ({exc})")
        try:
            sd.query_devices(kind="input")
        except Exception:
            return self._unavailable("no microphone found")
        self._model_dir = find_model(self._config)
        if self._model_dir is None:
            return self._unavailable("no speech model in models/ (see README)")
        self.available = True
        self._health.set("voice", H.OK, f"offline recognition ready ({self._model_dir.name})")

    def _unavailable(self, detail: str) -> None:
        self.available = False
        self._health.set("voice", H.UNAVAILABLE, detail)
        log.info("Voice unavailable: %s", detail)

    # -- control ---------------------------------------------------------
    @property
    def listening(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and not self._stop.is_set()

    def start_listening(self) -> Tuple[bool, str]:
        if not self.available:
            detail = next((c.detail for c in self._health.snapshot() if c.name == "voice"), "")
            return False, f"Voice is unavailable: {detail or 'not initialised'}"
        if self.listening:
            return True, "Already listening."
        # A previous worker may still be shutting down; wait briefly.
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2)
            if self._thread.is_alive():
                return False, "Previous listening session is still closing; try again."
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="orion-voice", daemon=True)
        self._thread.start()
        return True, "Listening started."

    def stop_listening(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread and thread is not threading.current_thread():
            thread.join(timeout=2)

    def shutdown(self) -> None:
        self.stop_listening()

    # -- worker ----------------------------------------------------------
    def _run(self) -> None:
        try:
            import sounddevice as sd
            from vosk import KaldiRecognizer, Model, SetLogLevel

            if self._model is None:
                self._bus.emit("voice_state", state="loading", detail="loading speech model")
                SetLogLevel(-1)
                self._model = Model(str(self._model_dir))
            recognizer = KaldiRecognizer(self._model, SAMPLE_RATE)
            audio: "queue.Queue[bytes]" = queue.Queue(maxsize=64)

            def callback(indata, frames, time_info, status):
                try:
                    audio.put_nowait(bytes(indata))
                except queue.Full:
                    pass  # drop audio rather than block the audio thread

            with sd.RawInputStream(samplerate=SAMPLE_RATE, blocksize=4000, dtype="int16",
                                   channels=1, device=self._config.input_device,
                                   callback=callback):
                self._bus.emit("voice_state", state="listening", detail="")
                while not self._stop.is_set():
                    try:
                        chunk = audio.get(timeout=0.2)
                    except queue.Empty:
                        continue
                    if self._speaking.is_set():  # ignore Orion's own voice
                        try:
                            recognizer.Reset()
                        except Exception:
                            pass
                        continue
                    if recognizer.AcceptWaveform(chunk):
                        text = json.loads(recognizer.Result()).get("text", "").strip()
                        self._bus.emit("partial", text="")
                        if text and self._config.wake_word:
                            found, rest = find_wake_word(text)
                            text = (rest or "orion") if found else ""
                        if text:
                            self._on_text(text)
                    else:
                        partial = json.loads(recognizer.PartialResult()).get("partial", "")
                        if partial:
                            self._bus.emit("partial", text=partial)
        except Exception as exc:
            log.exception("Voice worker failed")
            self._bus.emit("voice_state", state="error", detail=str(exc))
            self._stop.set()
        finally:
            self._bus.emit("partial", text="")
            self._bus.emit("voice_state", state="idle", detail="")
