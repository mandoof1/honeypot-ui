"""Pattern matching and text rewriting on attacker-supplied input, bounded.

``grep``, ``sed`` and ``awk`` take a pattern from the command line and run it
over text that also came from the command line. The emulator used to hand
that pattern to :mod:`re` and run it on the event loop. ``re`` backtracks:
``echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab | grep -E '(a+)+$'`` does not return in
any useful time, and while it runs nothing else does — every SSH, Telnet, FTP
and HTTP session, the heartbeat and the spool all share that loop. One line
from one unauthenticated-in-all-but-name visitor stopped the whole engine.

Everything here is built so that cannot happen:

* patterns are compiled by the third-party ``regex`` package, whose matching
  functions take a ``timeout``;
* all pattern work on one command line draws on one :class:`RegexBudget` — a
  fraction of a second in total, not per call, so chaining filters does not
  multiply it;
* when the budget is spent, the pattern is too long or too deeply counted, or
  ``regex`` cannot be imported, matching falls back to plain substring
  comparison, which is linear;
* the number of lines, the length of a line that is matched, and the size of
  what a substitution may produce are all capped.

The fallback is not silent nonsense: it still honours ``^`` and ``$`` anchors
and ``a|b`` alternation between literals, which covers what loader scripts
actually write (``grep -c ^processor``, ``grep -E 'wget|curl'``).
"""

from __future__ import annotations

import logging
import re
import time
from typing import Callable, Optional

try:  # pragma: no cover - exercised by whichever branch the install gives
    import regex as _regex
except ImportError:  # pragma: no cover
    _regex = None

logger = logging.getLogger(__name__)

#: Seconds of pattern matching one command line may use in total.
REGEX_BUDGET_SECONDS = 0.25
#: Lines of input a filter looks at, and characters of each it matches on.
MAX_LINES = 500_000
MAX_LINE_CHARS = 4096
MAX_PATTERN_CHARS = 512
#: Longest sed or awk program that is parsed at all. The parsers are simple
#: and not linear; real one-liners are a few dozen characters.
MAX_SCRIPT_CHARS = 1024
#: Most text one filter may produce.
MAX_OUTPUT_CHARS = 4 * 1024 * 1024
#: Largest ``{n}`` a pattern may ask for before it is treated as literal.
MAX_REPEAT_COUNT = 255

_COUNTED_REPEAT = re.compile(r"\{(\d+)(?:,(\d*))?\}")


class RegexBudget:
    """The time all pattern matching on one command line may spend."""

    def __init__(self, seconds: float = REGEX_BUDGET_SECONDS) -> None:
        self.remaining = seconds
        self.exhausted = False

    def spend(self, seconds: float) -> None:
        self.remaining -= seconds
        if self.remaining <= 0.001:
            self.exhausted = True

    def exhaust(self) -> None:
        self.remaining = 0.0
        self.exhausted = True


def ere_to_regex(pattern: str) -> str:
    """The GNU escapes of an extended expression, in Python's spelling."""
    pattern = re.sub(r"\\(.)", lambda m: r"\b" if m.group(1) in "<>" else m.group(), pattern, flags=re.S)
    # A repeat with nothing before it repeats nothing: `*a` matches `a`.
    return re.sub(r"^\*+|(?<=[^\\][(|])\*+", "", pattern)


def bre_to_ere(pattern: str) -> str:
    """Rewrite a POSIX basic regular expression as an extended one.

    Plain ``grep`` and ``sed`` read ``\\|``, ``\\(`` and ``\\+`` as operators
    and the bare characters as literals; everything else here compiles the
    extended form.
    """
    out: list[str] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "[":
            # A bracket expression is the same in both syntaxes.
            end = pattern.find("]", i + 2)
            if end == -1:
                out.append("\\[")
                i += 1
                continue
            out.append(pattern[i:end + 1])
            i = end + 1
            continue
        if ch == "\\" and i + 1 < len(pattern):
            nxt = pattern[i + 1]
            if nxt in "|(){}+?":
                out.append(nxt)
            elif nxt == "<" or nxt == ">":
                out.append("\\b")
            else:
                out.append(ch + nxt)
            i += 2
            continue
        if ch in "|(){}+?":
            out.append("\\" + ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _too_greedy(pattern: str) -> bool:
    """Whether the pattern asks for a repeat count worth refusing."""
    for low, high in _COUNTED_REPEAT.findall(pattern):
        if int(low[:6] or 0) > MAX_REPEAT_COUNT or int(high[:6] or 0) > MAX_REPEAT_COUNT:
            return True
    return False


class SafePattern:
    """A pattern that can be searched for without trusting it."""

    def __init__(
        self,
        pattern: str,
        budget: RegexBudget,
        *,
        extended: bool = False,
        fixed: bool = False,
        ignore_case: bool = False,
        whole_word: bool = False,
        rewrite: Optional[Callable[[str], str]] = None,
    ) -> None:
        self.budget = budget
        self.ignore_case = ignore_case
        self.source = pattern if fixed else ere_to_regex(pattern) if extended else bre_to_ere(pattern)
        self._rx = None
        self._alternatives = self._literal_alternatives(self.source, fixed)
        usable = (
            not fixed
            and _regex is not None
            and len(pattern) <= MAX_PATTERN_CHARS
            and not _too_greedy(self.source)
        )
        if usable:
            source = rewrite(self.source) if rewrite is not None else self.source
            source = rf"\b(?:{source})\b" if whole_word else source
            flags = _regex.IGNORECASE if ignore_case else 0
            if rewrite is not None:
                # sed's pattern space can hold several lines, and `.` any of it.
                flags |= _regex.DOTALL
            try:
                self._rx = _regex.compile(source, flags)
            except Exception:
                # Not a pattern this engine accepts: grep would have printed
                # an error; matching it as text is the quieter answer.
                self._rx = None

    @property
    def groups(self) -> int:
        """How many bracketed parts a replacement may refer to."""
        return self._rx.groups if self._rx is not None else 9

    def matches(self, text: str) -> list[tuple[tuple[int, int], tuple]]:
        """Every match in ``text``: its span and its bracketed parts."""
        if self._rx is not None and not self.budget.exhausted:
            started = time.perf_counter()
            try:
                found = [
                    (match.span(), match.groups())
                    for match in self._rx.finditer(text, timeout=max(0.001, self.budget.remaining))
                ]
            except TimeoutError:
                self.budget.exhaust()
            else:
                self.budget.spend(time.perf_counter() - started)
                return found
        return [(span, ()) for span in self.spans(text)]

    @staticmethod
    def _literal_alternatives(source: str, fixed: bool) -> list[tuple[str, bool, bool]]:
        """(text, anchored at start, anchored at end) for each ``|`` branch."""
        if fixed:
            return [(source, False, False)]
        alternatives = []
        for branch in source.split("|"):
            start = branch.startswith("^")
            end = branch.endswith("$") and not branch.endswith("\\$")
            text = branch[1 if start else 0: len(branch) - (1 if end else 0)]
            # Unescape what the translation escaped, so the text is literal.
            text = re.sub(r"\\(.)", r"\1", text)
            alternatives.append((text, start, end))
        return alternatives

    def _literal_span(self, line: str) -> Optional[tuple[int, int]]:
        haystack = line.lower() if self.ignore_case else line
        for text, start, end in self._alternatives:
            needle = text.lower() if self.ignore_case else text
            if start and end:
                if haystack == needle:
                    return 0, len(line)
            elif start:
                if haystack.startswith(needle):
                    return 0, len(needle)
            elif end:
                if haystack.endswith(needle):
                    return len(line) - len(needle), len(line)
            else:
                index = haystack.find(needle)
                if index >= 0:
                    return index, index + len(needle)
        return None

    def search(self, line: str) -> Optional[tuple[int, int]]:
        """Span of the first match in ``line``, or None."""
        line = line[:MAX_LINE_CHARS]
        if self._rx is not None and not self.budget.exhausted:
            started = time.perf_counter()
            try:
                match = self._rx.search(line, timeout=max(0.001, self.budget.remaining))
            except TimeoutError:
                self.budget.exhaust()
                logger.warning("Pattern %r ran out of time; matching it as text", self.source[:80])
            else:
                self.budget.spend(time.perf_counter() - started)
                return match.span() if match else None
        return self._literal_span(line)

    def first_group(self, text: str) -> Optional[str]:
        """What the first bracketed part of the pattern matched."""
        if self._rx is None or self.budget.exhausted or not self._rx.groups:
            return None
        started = time.perf_counter()
        try:
            match = self._rx.search(text[:MAX_LINE_CHARS], timeout=max(0.001, self.budget.remaining))
        except TimeoutError:
            self.budget.exhaust()
            return None
        self.budget.spend(time.perf_counter() - started)
        return match.group(1) if match else None

    def spans(self, text: str) -> list[tuple[int, int]]:
        """Span of every match in ``text``, however long, left to right."""
        if self._rx is not None and not self.budget.exhausted:
            started = time.perf_counter()
            try:
                found = [
                    match.span()
                    for match in self._rx.finditer(text, timeout=max(0.001, self.budget.remaining))
                ]
            except TimeoutError:
                self.budget.exhaust()
            else:
                self.budget.spend(time.perf_counter() - started)
                return found
        found, position = [], 0
        while (span := self._literal_span(text[position:])) is not None and span[1] > span[0]:
            found.append((position + span[0], position + span[1]))
            position += span[1]
        return found

    def substitute(self, replacement: str, line: str, everywhere: bool) -> tuple[str, bool]:
        """``s/pattern/replacement/`` on one line: (result, whether it matched).

        ``replacement`` is in sed's syntax (``&``, ``\\1``).
        """
        line = line[:MAX_LINE_CHARS]
        if self._rx is not None and not self.budget.exhausted:
            template = _sed_replacement(replacement)
            started = time.perf_counter()
            try:
                result, count = self._rx.subn(
                    template, line, count=0 if everywhere else 1,
                    timeout=max(0.001, self.budget.remaining),
                )
            except TimeoutError:
                self.budget.exhaust()
            except Exception:
                # A replacement naming a group the pattern does not have.
                self.budget.spend(time.perf_counter() - started)
                return line, False
            else:
                self.budget.spend(time.perf_counter() - started)
                return result[:MAX_OUTPUT_CHARS], count > 0
        span = self._literal_span(line)
        if span is None:
            return line, False
        plain = replacement.replace("\\&", "\x00").replace("&", line[span[0]:span[1]]).replace("\x00", "&")
        result = line[:span[0]] + plain + line[span[1]:]
        return result[:MAX_OUTPUT_CHARS], True


def _sed_replacement(replacement: str) -> str:
    """sed's replacement syntax as a ``regex`` template."""
    out: list[str] = []
    i = 0
    while i < len(replacement):
        ch = replacement[i]
        if ch == "\\" and i + 1 < len(replacement):
            nxt = replacement[i + 1]
            if nxt.isdecimal():
                out.append(f"\\g<{nxt}>")
            elif nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            elif nxt == "&":
                out.append("&")
            else:
                out.append("\\\\" if nxt == "\\" else nxt)
            i += 2
            continue
        if ch == "&":
            out.append("\\g<0>")
        elif ch == "\\":
            out.append("\\\\")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def split_lines(text: str) -> list[str]:
    """The lines a filter works on, within the line cap."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines[:MAX_LINES]


def join_lines(lines: list[str]) -> str:
    """Lines back to text, cut at the output cap."""
    out: list[str] = []
    size = 0
    for line in lines:
        size += len(line) + 1
        if size > MAX_OUTPUT_CHARS:
            break
        out.append(line)
    return "\n".join(out) + ("\n" if out else "")


# --------------------------------------------------------------------------
# tr and cut
# --------------------------------------------------------------------------

_TR_CLASSES = {
    "[:lower:]": "abcdefghijklmnopqrstuvwxyz",
    "[:upper:]": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "[:digit:]": "0123456789",
    "[:alpha:]": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "[:alnum:]": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    "[:space:]": " \t\n\r\x0b\x0c",
    "[:blank:]": " \t",
    "[:punct:]": "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
}
_TR_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "0": "\x00", "a": "\a", "b": "\b", "f": "\f", "v": "\x0b"}


def tr_set(spec: str) -> str:
    """Expand a ``tr`` set: escapes, ``a-z`` ranges and ``[:class:]`` names."""
    out: list[str] = []
    i = 0
    while i < len(spec) and len(out) < 1024:
        matched_class = next((name for name in _TR_CLASSES if spec.startswith(name, i)), None)
        if matched_class:
            out.extend(_TR_CLASSES[matched_class])
            i += len(matched_class)
            continue
        ch = spec[i]
        if ch == "\\" and i + 1 < len(spec):
            octal = re.match(r"[0-7]{1,3}", spec[i + 1:i + 4])
            if octal and spec[i + 1] != "0":
                ch = chr(int(octal.group(0), 8) & 0xFF)
                i += len(octal.group(0))
            else:
                ch = _TR_ESCAPES.get(spec[i + 1], spec[i + 1])
                i += 1
        if i + 2 < len(spec) and spec[i + 1] == "-" and spec[i + 2] != "\\":
            low, high = ord(ch), ord(spec[i + 2])
            if low <= high and high - low < 256:
                out.extend(chr(c) for c in range(low, high + 1))
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def tr(args: list[str], text: str) -> str:
    """``tr`` with ``-d``, ``-s`` and plain translation.

    A second set shorter than the first is padded with its last character,
    as POSIX says; building the table from unequal sets is what used to
    raise and close the shell on ``tr '\\n' ' '``… any time the two happened
    to differ in length.
    """
    flags = "".join(a[1:] for a in args if a.startswith("-") and len(a) > 1 and not a[1:].isdecimal())
    sets = [a for a in args if not (a.startswith("-") and len(a) > 1)]
    if not sets:
        return text
    first = tr_set(sets[0])
    if "d" in flags:
        text = text.translate({ord(c): None for c in first})
        squeeze = tr_set(sets[1]) if "s" in flags and len(sets) > 1 else ""
    elif len(sets) > 1:
        second = tr_set(sets[1])
        if not second:
            return text
        if len(second) < len(first):
            second += second[-1] * (len(first) - len(second))
        text = text.translate({ord(a): b for a, b in zip(first, second)})
        squeeze = second if "s" in flags else ""
    else:
        squeeze = first if "s" in flags else ""
    if squeeze:
        members = set(squeeze)
        out: list[str] = []
        for ch in text:
            if out and ch == out[-1] and ch in members:
                continue
            out.append(ch)
        text = "".join(out)
    return text


def _ranges(spec: str) -> list[tuple[int, int]]:
    """A ``cut`` list such as ``1,3-5,7-`` as inclusive 1-based ranges."""
    ranges = []
    for part in spec.split(",")[:64]:
        low, dash, high = part.partition("-")
        try:
            start = int(low[:6]) if low else 1
            end = (int(high[:6]) if high else 100_000) if dash else start
        except ValueError:
            continue
        if start >= 1 and end >= start:
            ranges.append((start, end))
    return ranges


def cut(args: list[str], lines: list[str]) -> Optional[list[str]]:
    """``cut -d X -f LIST`` and ``cut -c LIST``; None when neither is given."""
    delimiter = "\t"
    fields = characters = None
    only_delimited = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-d", "-f", "-c", "-b") and i + 1 < len(args):
            value = args[i + 1]
            i += 1
        elif arg[:2] in ("-d", "-f", "-c", "-b") and len(arg) > 2:
            value = arg[2:]
        elif arg == "-s":
            only_delimited = True
            i += 1
            continue
        else:
            i += 1
            continue
        if arg[:2] == "-d":
            delimiter = value[:1] or "\t"
        elif arg[:2] == "-f":
            fields = _ranges(value)
        else:
            characters = _ranges(value)
        i += 1
    if fields is None and characters is None:
        return None
    out = []
    for line in lines:
        if characters is not None:
            out.append("".join(line[start - 1:end] for start, end in characters))
            continue
        if delimiter not in line:
            if not only_delimited:
                out.append(line)
            continue
        columns = line.split(delimiter)
        chosen = []
        for start, end in fields:
            chosen.extend(columns[start - 1:end])
        out.append(delimiter.join(chosen))
    return out
