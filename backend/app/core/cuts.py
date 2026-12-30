"""What the engine left out of a session, in words.

The engine bounds what one connection may make it keep. It counts what it
drops, and the counts are stored as ``signals.truncated``; everything that
shows the session says so with the text from here.
"""

from __future__ import annotations

from typing import Any

#: Each count's name, and what one and several of it are called.
_NAMED = {
    "entries": ("command left out of the transcript", "commands left out of the transcript"),
    "commands": ("command not recorded", "commands not recorded"),
    "transcript": ("command or answer shortened to fit the transcript", "commands or answers shortened to fit the transcript"),
    "outputs": ("long answer shortened", "long answers shortened"),
    "events": ("event not recorded", "events not recorded"),
    "credentials": ("login attempt not recorded", "login attempts not recorded"),
    "typed_credentials": ("typed password not recorded", "typed passwords not recorded"),
}
#: Those that change what the transcript shows.
_TRANSCRIPT = ("entries", "commands", "transcript", "outputs")


def counts(signals: Any) -> dict[str, int]:
    found = signals.get("truncated") if isinstance(signals, dict) else None
    if not isinstance(found, dict):
        return {}
    return {str(name): int(n) for name, n in found.items() if isinstance(n, (int, float)) and not isinstance(n, bool) and n > 0}


def described(signals: Any, transcript_only: bool = False) -> list[str]:
    """One phrase for each kind of thing that is missing."""
    found = counts(signals)
    phrases = []
    for name, count in found.items():
        if transcript_only and name not in _TRANSCRIPT:
            continue
        one, several = _NAMED.get(name) or (
            ("uploaded file not kept", "uploaded files not kept") if name.startswith("uploads") else (f"{name} item dropped", f"{name} items dropped"))
        phrases.append(f"{count:,} {one if count == 1 else several}")
    return phrases
