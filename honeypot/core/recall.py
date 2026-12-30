"""History expansion: ``!!``, ``!$``, ``sudo !!``, ``^old^new``.

An interactive bash rewrites a line before it reads it as a command, prints
what it became, and keeps that in its history. People use it without
thinking, and a shell that answers "!!: command not found" is no bash.

Held to what bash 5.0 answered for the same lines.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from honeypot.core.shell_state import ShellState

#: A line longer than this is left as it is, and none becomes longer.
MAX_LINE = 8192

#: A line of the history as words, the way readline cuts it.
_WORDS = re.compile(r"""(?:\\.|'[^']*'?|"(?:\\.|[^"\\])*"?|`[^`]*`?|[^\s;&|<>()\\'"`])+|[<>;&|]{1,3}|[()]""", re.S)
_ENDS_EVENT = frozenset(" \t:;&()|<>\n")
_QUICK = re.compile(r"\^([^^]+)\^([^^]*)(?:\^(.*))?", re.S)


class NotFound(Exception):
    """What bash says of a line it could not rewrite."""


@dataclass(frozen=True)
class Rewritten:
    text: str
    #: Something was put in, so the line is printed before it is run.
    changed: bool = False
    #: ``:p``: print and remember it, and do not run it.
    only_print: bool = False


def _event(text: str, at: int, history: list[str], line: str, quoted: bool) -> tuple[str, int, str]:
    """The line meant by what follows the ``!``: it, where that ends, a wanted word."""
    rest = text[at:]
    if rest[0] == "!":
        if not history:
            raise NotFound("!!: event not found")
        return history[-1], at + 1, ""
    if rest[0] == "#":
        return line, at + 1, ""
    if rest[0] in "^$*:%" or re.match(r"-(?!\d)", rest):
        if not history:
            raise NotFound(f"!{rest.split()[0]}: event not found")
        return history[-1], at, ""
    number = re.match(r"-?\d+", rest)
    if number:
        wanted = int(number[0][:9])
        place = len(history) + wanted if wanted < 0 else wanted - 1
        if not 0 <= place < len(history):
            raise NotFound(f"!{number[0]}: event not found")
        return history[place], at + number.end(), ""
    if rest[0] == "?":
        sought, mark, _after = rest[1:].partition("?")
        end = at + 1 + len(sought) + len(mark)
        for earlier in reversed(history):
            if sought and sought in earlier:
                return earlier, end, next((w for w in _WORDS.findall(earlier) if sought in w), "")
        raise NotFound(f"!?{sought}{mark}: event not found")
    end = at
    while end < len(text) and text[end] not in _ENDS_EVENT and not (quoted and text[end] == '"'):
        end += 1
    sought = text[at:end]
    for earlier in reversed(history):
        if earlier.startswith(sought):
            return earlier, end, ""
    raise NotFound(f"!{sought}: event not found")


def _words(text: str, at: int, event: str, matched: str) -> tuple[str, int]:
    """The words asked for of an event, and where the asking ends."""
    asked = re.compile(r":?(?:(\^)|(\$)|(\*)|(%)|(-)(\d+|\$)?)|:(\d+)(?:(\*)|(-)(\d+|\$)?)?").match(text, at)
    if asked is None:
        return event, at
    words = _WORDS.findall(event)
    last = len(words) - 1
    caret, dollar, star, percent, dash, upto, first, rest, ranged, to = asked.groups()
    if percent:
        return matched, asked.end()
    if star:
        return " ".join(words[1:]), asked.end()
    if caret:
        low = high = 1
    elif dollar:
        low = high = last
    elif dash:
        low, high = 0, last if upto == "$" else int(upto[:6]) if upto else last - 1
    else:
        low = int(first[:6])
        high = last if rest or to == "$" else int(to[:6]) if to else last - 1 if ranged else low
    if low > last + (1 if rest else 0) or high > last or low > high + (1 if rest else 0):
        raise NotFound(f"{asked[0]}: bad word specifier")
    return " ".join(words[low:high + 1]), asked.end()


def _modified(text: str, at: int, chosen: str) -> tuple[str, int, bool]:
    """``:h``, ``:t``, ``:r``, ``:e``, ``:p``, ``:q``, ``:s/a/b/`` and ``:gs/a/b/``, as often as given."""
    only_print = False
    while at + 1 < len(text) and text[at] == ":":
        found = re.compile(r":([ga]?)([htrepqx]|s(.))", re.S).match(text, at)
        if found is None:
            break
        everywhere, letter, mark = bool(found[1]), found[2][0], found[3]
        start, at = at, found.end()
        if letter == "s":
            old, end = "", at
            pieces = []
            for _side in range(2):
                piece = ""
                while end < len(text) and text[end] != mark:
                    if text[end] == "\\" and text[end + 1:end + 2] == mark:
                        end += 1
                    piece += text[end]
                    end += 1
                pieces.append(piece)
                end += 1
            old, new = pieces
            at = min(end, len(text))
            if not old or old not in chosen:
                raise NotFound(f"{text[start:at]}: substitution failed")
            chosen = chosen.replace(old, new.replace("&", old), -1 if everywhere else 1)
        elif letter == "h":
            chosen = posixpath.dirname(chosen) if "/" in chosen else chosen
        elif letter == "t":
            chosen = chosen.rsplit("/", 1)[-1]
        elif letter == "r":
            chosen = chosen.rsplit(".", 1)[0] if "." in chosen else chosen
        elif letter == "e":
            chosen = "." + chosen.rsplit(".", 1)[1] if "." in chosen else chosen
        elif letter == "p":
            only_print = True
        else:
            quote = "'" + chosen.replace("'", "'\\''") + "'"
            chosen = quote if letter == "q" else " ".join("'" + w.replace("'", "'\\''") + "'" for w in chosen.split())
    return chosen, at, only_print


def rewritten(text: str, history: list[str]) -> Rewritten:
    """The line as bash would run it. Raises :class:`NotFound`."""
    if len(text) > MAX_LINE or "!" not in text and not text.startswith("^"):
        return Rewritten(text)
    quick = _QUICK.match(text)
    if quick:
        old, new, more = quick.groups()
        before = history[-1] if history else ""
        if old not in before:
            raise NotFound(f":s{text}: substitution failed")
        return Rewritten((before.replace(old, new, 1) + (more or ""))[:MAX_LINE], True)
    out, at, changed, only_print, double = "", 0, False, False, False
    while at < len(text):
        char, after = text[at], text[at + 1:at + 2]
        if char == "\\":
            out, at = out + text[at:at + 2], at + 2
            continue
        if char == "'" and not double:
            end = text.find("'", at + 1)
            end = len(text) if end < 0 else end + 1
            out, at = out + text[at:end], end
            continue
        if char == '"':
            double = not double
        literal = not after or after in " \t\n=(" or double and after == '"' or out[-1:] in ("$", "[") or out.endswith("${")
        if char != "!" or literal:
            out, at = out + char, at + 1
            continue
        event, at, matched = _event(text, at + 1, history, out, double)
        chosen, at = _words(text, at, event, matched)
        chosen, at, printing = _modified(text, at, chosen)
        out, changed, only_print = out + chosen, True, only_print or printing
        if len(out) > MAX_LINE:
            raise NotFound("history expansion failed")
    return Rewritten(out, changed, only_print)


def wanted(shell: "ShellState") -> bool:
    """Whether the shell at the prompt does this: a bash that was not told ``set +H``."""
    return (not shell.nested or shell.nested[-1].rsplit("/", 1)[-1] == "bash") and "nohistexpand" not in shell.options


def answer(text: str, history: list[str], name: str = "-bash") -> tuple[Optional[str], str]:
    """The line to run, if any, and what is printed before it."""
    try:
        line = rewritten(text, history)
    except NotFound as problem:
        return None, f"{name}: {problem}\n"
    if not line.changed:
        return text, ""
    return None if line.only_print else line.text, line.text + "\n"
