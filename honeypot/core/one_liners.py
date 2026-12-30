"""What ``python3 -c`` and ``perl -e`` code would do, where it cannot be followed.

An interpreter on the command line is a way round a missing ``wget``:
``python3 -c "import urllib.request; urllib.request.urlretrieve('http://…',
'x')"``. This picks out of such code the few things an analyst or the visitor
would notice — a fetch, a command, a shell, a file written — in the order
they appear. Everything else it does is unknown, and passes in silence.

This is the last resort: :mod:`mini_python` and :mod:`mini_perl` follow the
code properly, and only what they do not know comes here.
"""

from __future__ import annotations

import ast
import base64
import binascii
import re
from typing import NamedTuple

MAX_CODE = 64 * 1024
MAX_ACTIONS = 32
MAX_DEPTH = 4

_STRING = r"(?:[rbuRBU]{0,2})(?:'((?:[^'\\]|\\.){0,4096})'|\"((?:[^\"\\]|\\.){0,4096})\")"
_FETCH = re.compile(
    rf"\b(?:urlretrieve|urlopen|requests\.(?:get|post)|getstore|LWP::Simple::get|get)\s*\(?\s*{_STRING}(?:\s*,\s*{_STRING})?")
_COMMAND = re.compile(
    rf"\b(?:os\.system|os\.popen|popen|system|exec|subprocess\.\w+|check_output|run|call|Popen)\s*\(?\s*{_STRING}")
_LIST_COMMAND = re.compile(r"\b(?:subprocess\.\w+|Popen|check_output|check_call)\s*\(\s*\[((?:[^\]]){1,2048})\]")
_WRITE = re.compile(
    rf"\bopen\s*\(\s*{_STRING}\s*,\s*['\"]([wa])b?\+?['\"][^)]{{0,64}}\).{{0,64}}?\.write\s*\(\s*({_STRING})", re.S)
_SHELL = re.compile(r"pty\.spawn\s*\(|^/bin/(?:ba|da)?sh(?:\s+-i)?$")
_ENCODED = re.compile(rf"b(?:ase)?64(?:_)?decode\s*\(\s*{_STRING}")


class Action(NamedTuple):
    #: "command", "shell", "fetch" or "write".
    kind: str
    text: str
    #: Where a fetch is saved, when the code says, or what is written to.
    target: str = ""
    append: bool = False


def _text(match: re.Match, first: int = 1) -> str:
    return re.sub(r"\\(['\"\\])", r"\1", match.group(first) or match.group(first + 1) or "")


def read(code: str, language: str, depth: int = 0) -> list[Action]:
    """The actions of ``code``, in order."""
    code = code[:MAX_CODE]
    found: list[tuple[int, Action]] = []
    for match in _FETCH.finditer(code):
        if "://" in _text(match):
            found.append((match.start(), Action("fetch", _text(match), _text(match, 3) if match.group(3) or match.group(4) else "")))
    for match in _COMMAND.finditer(code):
        command = _text(match)
        if "://" in command and not re.search(r"\s", command):
            continue
        found.append((match.start(), Action("shell" if _SHELL.search(command) else "command", command)))
    for match in _LIST_COMMAND.finditer(code):
        words = [_text(m) for m in re.finditer(_STRING, match.group(1))]
        quoted = " ".join("'" + w.replace("'", "'\\''") + "'" for w in words)
        found.append((match.start(), Action("shell" if words and _SHELL.search(" ".join(words)) else "command", quoted)))
    for match in _WRITE.finditer(code):
        try:
            text = ast.literal_eval(match.group(4))
        except (ValueError, SyntaxError, MemoryError):
            continue
        text = text.decode("latin-1") if isinstance(text, bytes) else str(text)
        found.append((match.start(), Action("write", text, _text(match), match.group(3) == "a")))
    spawned = re.search(rf"pty\.spawn\s*\(\s*\[?\s*{_STRING}", code)
    if spawned:
        found.append((spawned.start(), Action("shell", _text(spawned))))
    if depth < MAX_DEPTH and re.search(r"\b(?:exec|eval)\b", code):
        for match in _ENCODED.finditer(code):
            try:
                inner = base64.b64decode(_text(match), validate=False).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                continue
            found.extend((match.start(), action) for action in read(inner, language, depth + 1))
    found.sort(key=lambda pair: pair[0])
    return [action for _position, action in found[:MAX_ACTIONS]]
