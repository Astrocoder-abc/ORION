"""Offline speech recognition (Vosk backend).

Whisper.cpp can be added later as another backend behind the same
VoiceManager; Vosk is used first because it installs with pip, streams
audio, and runs a small model entirely offline.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

from ..core.config import PROJECT_ROOT, Config


def _looks_like_vosk_model(path: Path) -> bool:
    return path.is_dir() and ((path / "am").is_dir() or (path / "conf").is_dir())


def find_model(config: Config) -> Optional[Path]:
    """Return a usable Vosk model directory, or None."""
    if config.stt_model_dir:
        p = Path(config.stt_model_dir).expanduser()
        return p if _looks_like_vosk_model(p) else None
    models = PROJECT_ROOT / "models"
    if _looks_like_vosk_model(models):
        return models
    if models.is_dir():
        for child in sorted(models.iterdir()):
            if _looks_like_vosk_model(child):
                return child
    return None
