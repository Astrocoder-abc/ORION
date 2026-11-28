"""Helpers for spoken interaction. Wake-word matching, markdown stripping and
sentence chunking are adapted from Aurora's voice assistant (MIT, same
author), streamlined and re-targeted at Orion."""
from __future__ import annotations

import difflib
import re
from typing import List, Optional, Tuple

WAKE_WORD = "orion"
WAKE_FUZZY = 0.72


def find_wake_word(text: str, wake: str = WAKE_WORD) -> Tuple[bool, Optional[str]]:
    """(True, text_after_wake_word) using fuzzy matching for recogniser slips like 'or ion'."""
    words = text.split()

    def ok(s: str) -> bool:
        return s == wake or difflib.SequenceMatcher(None, s, wake).ratio() >= WAKE_FUZZY

    for i, w in enumerate(words):
        cand, n = w.strip(",.!?").lower(), 1
        if not ok(cand) and i + 1 < len(words):
            cand, n = cand + words[i + 1].strip(",.!?").lower(), 2
        if ok(cand):
            after, before = " ".join(words[i + n:]), " ".join(words[:i])
            return True, (after or before)
    return False, None


def clean_for_speech(text: str) -> str:
    for pat, rep in ((r"```.*?```", ""), (r"`([^`]+)`", r"\1"), (r"\*\*\*(.+?)\*\*\*", r"\1"),
                     (r"\*\*(.+?)\*\*", r"\1"), (r"\*(.+?)\*", r"\1"), (r"__(.+?)__", r"\1"),
                     (r"\[([^\]]+)\]\([^)]+\)", r"\1")):
        text = re.sub(pat, rep, text, flags=re.S)
    text = re.sub(r"^#{1,6}\s*|^[*\-+]\s+|^\d+\.\s+", "", text, flags=re.M)
    text = re.sub(r"[A-Za-z]:\\[^\s]+|/[\w./-]{12,}", "the path", text)   # don't read long paths aloud
    return re.sub(r"\s+", " ", re.sub(r"[*_~`#|]", "", text)).strip()


_SENT = re.compile(r"(?<=[.!?])\s+|\n+")


def chunk_sentences(text: str, min_len: int = 24, max_len: int = 220) -> List[str]:
    """Split into speakable chunks so playback can start early and be interrupted between chunks."""
    chunks: List[str] = []
    buf = ""

    def flush(piece: str) -> None:
        while len(piece) > max_len:
            cut = piece.rfind(" ", 0, max_len)
            cut = cut if cut > 0 else max_len
            chunks.append(piece[:cut].strip())
            piece = piece[cut:].strip()
        if piece:
            chunks.append(piece)

    for part in _SENT.split(text):
        part = part.strip()
        if not part:
            continue
        buf = f"{buf} {part}".strip()
        if len(buf) >= min_len:
            flush(buf)
            buf = ""
    if buf:
        flush(buf)
    return chunks
