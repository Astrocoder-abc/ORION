"""User configuration, stored as JSON in the per-user config directory."""
from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Optional

log = logging.getLogger("orion.config")

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def default_data_dir() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    path = base / "orion"
    path.mkdir(parents=True, exist_ok=True)
    return path


@dataclass
class Config:
    speech_muted: bool = False
    minimal_mode: bool = False
    # Empty string = auto-detect a Vosk model under <project>/models.
    stt_model_dir: str = ""
    # None = system default microphone. Otherwise a device index or name.
    input_device: Optional[str] = None
    # Only act on speech that contains "Orion" (fuzzy matched). Typed input is unaffected.
    wake_word: bool = False
    # Read replies to typed commands aloud (spoken commands are always answered aloud).
    speak_typed_replies: bool = True
    # "rules" (always available) or "local" (an OpenAI-compatible server such as Ollama).
    ai_provider: str = "rules"
    ai_base_url: str = "http://127.0.0.1:11434/v1"
    ai_model: str = ""

    _path: Optional[Path] = None  # not persisted

    @classmethod
    def load(cls, path: Path) -> "Config":
        cfg = cls()
        cfg._path = path
        if path.exists():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                known = {f.name for f in fields(cls) if not f.name.startswith("_")}
                for key, value in raw.items():
                    if key in known:
                        setattr(cfg, key, value)
            except (OSError, ValueError) as exc:
                log.warning("Could not read %s (%s); using defaults.", path, exc)
        return cfg

    def save(self) -> None:
        if self._path is None:
            return
        data = {k: v for k, v in asdict(self).items() if not k.startswith("_")}
        tmp = self._path.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            tmp.replace(self._path)
        except OSError as exc:
            log.warning("Could not save configuration: %s", exc)
