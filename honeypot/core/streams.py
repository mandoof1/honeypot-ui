"""Keeping standard error apart from standard output.

Every emulated command returns one string. For a terminal that is enough,
since both streams end up on the same screen; for everything else it is
not. ``nosuch | bash`` used to feed the error message to the shell as a
command, ``cat a b 2>/dev/null`` lost the file that did exist, ``ls x >f``
swallowed the complaint, and ``ssh host cmd`` sent errors down the channel's
stdout, which any client that separates the two can see.

Error text is therefore wrapped in a pair of markers where it is produced,
and the string goes on being passed around as before: joined, nested,
returned from a script inside a script. Whoever finally has to know which is
which calls :func:`split`. The markers are lone surrogates outside the range
``surrogateescape`` uses, so no sequence of bytes an attacker sends can
decode to one.
"""

from __future__ import annotations

import re
from typing import Iterable, Union

_OPEN = "\ud800"
_CLOSE = "\ud801"
_SPAN = re.compile(f"{_OPEN}([^{_OPEN}{_CLOSE}]*)(?:{_CLOSE}|$)")
_ANY = re.compile(f"[{_OPEN}{_CLOSE}]")

STDOUT, STDERR = 1, 2


def err(text: Union[str, Iterable[str]]) -> str:
    """Mark ``text`` as written to standard error.

    A list is a list of messages, one line each.
    """
    if not isinstance(text, str):
        text = "".join(message + "\n" for message in text)
    text = _ANY.sub("", text)
    return f"{_OPEN}{text}{_CLOSE}" if text else ""


def split(text: str) -> list[tuple[int, str]]:
    """The pieces of ``text`` in order, each with the descriptor it is for."""
    if not text:
        return []
    if _OPEN not in text:
        return [(STDOUT, _ANY.sub("", text))]
    pieces: list[tuple[int, str]] = []
    position = 0
    for match in _SPAN.finditer(text):
        pieces.append((STDOUT, text[position:match.start()]))
        pieces.append((STDERR, match.group(1)))
        position = match.end()
    pieces.append((STDOUT, text[position:]))
    merged: list[tuple[int, str]] = []
    for fd, piece in pieces:
        piece = _ANY.sub("", piece)
        if not piece:
            continue
        if merged and merged[-1][0] == fd:
            merged[-1] = (fd, merged[-1][1] + piece)
        else:
            merged.append((fd, piece))
    return merged


def join(pieces: Iterable[tuple[int, str]]) -> str:
    """The inverse of :func:`split`."""
    return "".join(err(piece) if fd == STDERR else piece for fd, piece in pieces)


def plain(text: str) -> str:
    """Both streams together, as a terminal shows them."""
    return _ANY.sub("", text) if text else ""


def only(text: str, fd: int) -> str:
    return "".join(piece for number, piece in split(text) if number == fd)


def truncate(text: str, limit: int) -> str:
    """Cut to ``limit`` characters without losing the end of a span."""
    if len(text) <= limit:
        return text
    return join(split(text[:limit]))
