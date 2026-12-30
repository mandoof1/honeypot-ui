"""A bounded sed.

``sed -i`` is how intruders edit what they find: ``PermitRootLogin`` in
``sshd_config``, a rival's line in a crontab. The earlier version handled
``p``, ``d`` and ``s`` and, in place, changed nothing — so the next ``grep``
showed the edit had not happened.

The whole of the common language is here: addresses in every GNU form,
blocks, the hold space, branches, ``a``/``i``/``c``, ``y``, ``r``/``w``, and
the error messages with the character they point at. A program gets a fixed
number of steps and shares the command line's time for regular expressions.
``e``, which runs a command, is answered the way awk's ``system()`` is: see
:class:`honeypot.core.awk.NeedsCommand`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Optional

from honeypot.core.awk import MAX_COMMANDS, Command, NeedsCommand
from honeypot.core.textfilters import MAX_OUTPUT_CHARS, RegexBudget, SafePattern

MAX_STEPS = 60_000
MAX_SCRIPT = 16 * 1024
MAX_SPACE = 256 * 1024


class SedError(Exception):
    """A script sed refuses; the message is what it prints after ``sed: ``."""

    def __init__(self, message: str, status: int = 1) -> None:
        super().__init__(message)
        self.status = status


@dataclass
class _Address:
    kind: str  # line, last, regex, step, plus, multiple, zero
    first: int = 0
    second: int = 0
    pattern: Optional[SafePattern] = None


@dataclass
class _Command:
    name: str
    start: Optional[_Address] = None
    end: Optional[_Address] = None
    negate: bool = False
    text: str = ""
    number: int = 0
    pattern: Optional[SafePattern] = None
    everywhere: bool = False
    show: bool = False
    run: bool = False
    target: int = -1
    table: dict[int, str] = field(default_factory=dict)
    #: Range state: whether it is open, and the line it ends on.
    active: bool = False
    until: int = 0


class _Reader:
    def __init__(self, text: str, number: int) -> None:
        self.text, self.at, self.number = text, 0, number

    def fail(self, message: str, at: Optional[int] = None) -> SedError:
        return SedError(f"-e expression #{self.number}, char {self.at if at is None else at}: {message}")

    def peek(self) -> str:
        return self.text[self.at:self.at + 1]

    def take(self) -> str:
        char = self.text[self.at:self.at + 1]
        self.at += 1 if char else 0
        return char

    def blanks(self, also: str = "") -> None:
        while self.peek() and self.peek() in " \t" + also:
            self.at += 1

    def digits(self) -> str:
        match = re.compile(r"\d{1,9}").match(self.text, self.at)
        self.at += len(match.group()) if match else 0
        return match.group() if match else ""

    def delimited(self, delimiter: str, regex: bool) -> Optional[str]:
        """Text up to an unescaped ``delimiter``, or None when there is none."""
        out, bracket = [], False
        while self.at < len(self.text):
            char = self.take()
            if char == "\\" and self.peek():
                following = self.take()
                if following == delimiter and not (regex and delimiter in "|()+?{}.*[]^$"):
                    out.append(following if regex or following != "&" else "\\&")
                elif following == delimiter:
                    out.append("\\" + following if following in ".*[]^$" else following)
                elif following == "\n" and regex:
                    out.append("\n")
                else:
                    out.append("\\" + following)
                continue
            if regex and char == "[" and not bracket:
                bracket = True
                out.append(char)
                if self.peek() == "^":
                    out.append(self.take())
                if self.peek() == "]":
                    out.append(self.take())
                continue
            if bracket and char == "]":
                bracket = False
            if char == delimiter and not bracket:
                return "".join(out)
            if char == "\n" and regex:
                return None
            out.append(char)
        return None


def _anchor(pattern: str) -> str:
    """``^`` and ``$`` mean the whole pattern space, however many lines it holds."""
    out, i, bracket = [], 0, False
    while i < len(pattern):
        char = pattern[i]
        if char == "\\" and i + 1 < len(pattern):
            out.append({"\\`": r"\A", "\\'": r"\Z"}.get(pattern[i:i + 2], pattern[i:i + 2]))
            i += 2
            continue
        if char == "[" and not bracket:
            bracket = True
            out.append(char)
            if pattern[i + 1:i + 2] == "^":
                out.append("^")
                i += 1
            if pattern[i + 1:i + 2] == "]":
                out.append("\\]")
                i += 1
        elif char == "]" and bracket:
            bracket = False
            out.append(char)
        elif char == "[" and pattern[i + 1:i + 2] in (":", ".", "="):
            end = pattern.find(pattern[i + 1] + "]", i + 2)
            end = end + 2 if end > 0 else i + 1
            out.append(pattern[i:end])
            i = end
            continue
        else:
            out.append(r"\Z" if char == "$" and not bracket else char)
        i += 1
    return "".join(out)


class Sed:
    """One script, ready to run over its input."""

    def __init__(self, scripts: list[str], budget: RegexBudget, extended: bool = False, quiet: bool = False,
                 answers: Optional[list[tuple[str, int]]] = None,
                 read_file: Optional[Callable[[str], Optional[str]]] = None) -> None:
        self.budget, self.extended, self.quiet = budget, extended, quiet
        self.commands: list[_Command] = []
        self.labels: dict[str, int] = {}
        self.files: dict[str, str] = {}
        self.status = 0
        self._last: Optional[SafePattern] = None
        self._blocks: list[int] = []
        self._answers, self._asked = list(answers or []), 0
        self._read_file = read_file
        self._steps = 0
        if scripts and (scripts[0].startswith("#n\n") or scripts[0] == "#n"):
            self.quiet = True
        merged: list[tuple[str, int]] = []
        for number, script in enumerate(scripts, start=1):
            # `-e 'a\' -e text`: the text is the next expression.
            if merged and re.search(r"(?:^|[^\\])\\$", merged[-1][0]):
                merged[-1] = merged[-1][0] + "\n" + script, merged[-1][1]
            else:
                merged.append((script, number))
        for script, number in merged:
            self._parse(_Reader(script[:MAX_SCRIPT], number))
        if self._blocks:
            raise SedError("-e expression #1, char 0: unmatched `{'")
        for command in self.commands:
            if command.name in "btT" and command.text:
                if command.text not in self.labels:
                    raise SedError(f"can't find label for jump to `{command.text}'", 4)
                command.target = self.labels[command.text]

    # -- reading the script --------------------------------------------------

    def _pattern(self, reader: _Reader, source: str, ignore_case: bool) -> Optional[SafePattern]:
        if not source:
            return None
        opened = len(re.findall(r"(?<!\\)(?:\\\\)*\\\(" if not self.extended else r"(?<!\\)(?:\\\\)*\(", re.sub(r"\[[^]]*\]", "", source)))
        closed = len(re.findall(r"(?<!\\)(?:\\\\)*\\\)" if not self.extended else r"(?<!\\)(?:\\\\)*\)", re.sub(r"\[[^]]*\]", "", source)))
        if opened != closed:
            raise reader.fail("Unmatched ( or \\(" if opened > closed else "Unmatched ) or \\)")
        return SafePattern(source, self.budget, extended=self.extended, ignore_case=ignore_case, rewrite=_anchor)

    def _address(self, reader: _Reader, second: bool = False) -> Optional[_Address]:
        char = reader.peek()
        if char.isdecimal():
            first = int(reader.digits())
            if not second and reader.peek() == "~":
                reader.take()
                return _Address("step", first, int(reader.digits() or 0))
            if first == 0 and not second:
                return _Address("zero")
            return _Address("line", first)
        if char == "$":
            reader.take()
            return _Address("last")
        if second and char in ("+", "~"):
            reader.take()
            return _Address("plus" if char == "+" else "multiple", int(reader.digits() or 0))
        if char == "/" or char == "\\":
            reader.take()
            delimiter = reader.take() if char == "\\" else "/"
            source = reader.delimited(delimiter, True)
            if source is None:
                raise reader.fail("unterminated address regex")
            ignore = False
            while reader.peek() and reader.peek() in "IM":
                ignore = reader.take() == "I" or ignore
            return _Address("regex", pattern=self._pattern(reader, source, ignore))
        return None

    def _parse(self, reader: _Reader) -> None:
        while True:
            reader.blanks("\n;")
            if not reader.peek():
                return
            if reader.peek() == "#":
                while reader.peek() not in ("", "\n"):
                    reader.take()
                continue
            command = _Command("")
            command.start = self._address(reader)
            if command.start is not None:
                reader.blanks()
                if reader.peek() == ",":
                    reader.take()
                    reader.blanks()
                    command.end = self._address(reader, second=True)
                    if command.end is None:
                        raise reader.fail("unexpected `,'")
                elif command.start.kind == "zero":
                    raise reader.fail("invalid usage of line address 0")
            reader.blanks()
            while reader.peek() == "!":
                if command.negate:
                    reader.take()
                    raise reader.fail("multiple `!'s")
                command.negate = True
                reader.take()
                reader.blanks()
            command.name = reader.take()
            if not command.name:
                raise reader.fail("missing command")
            self._one(reader, command)

    def _one(self, reader: _Reader, command: _Command) -> None:
        name = command.name
        if name == "{":
            self._blocks.append(len(self.commands))
            self.commands.append(command)
            return
        if name == "}":
            if not self._blocks:
                raise reader.fail("unexpected `}'")
            if command.start is not None:
                raise reader.fail("} doesn't want any addresses")
            self.commands[self._blocks.pop()].target = len(self.commands)
        elif name in "=dDgGhHnNpPxzF":
            self.commands.append(command)
        elif name in "aic":
            command.text = self._text(reader)
            self.commands.append(command)
            return
        elif name == ":":
            if command.start is not None:
                raise reader.fail(": doesn't want any addresses")
            reader.blanks()
            label = self._until(reader, "\n;")
            if not label:
                raise reader.fail('":" lacks a label')
            self.labels[label] = len(self.commands)
            return
        elif name in "btT":
            reader.blanks()
            command.text = self._until(reader, "\n;}")
            self.commands.append(command)
        elif name in "rRwWe":
            reader.blanks()
            command.text = self._until(reader, "\n")
            if not command.text and name != "e":
                raise reader.fail("missing filename in r/R/w/W commands")
            self.commands.append(command)
            return
        elif name in "qQlL":
            reader.blanks()
            command.number = int(reader.digits() or 0)
            self.commands.append(command)
        elif name == "s":
            self._substitution(reader, command)
            self.commands.append(command)
        elif name == "y":
            delimiter = reader.take()
            source, target = reader.delimited(delimiter, False), reader.delimited(delimiter, False)
            if source is None or target is None:
                raise reader.fail("unterminated `y' command")
            source, target = (re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), t, flags=re.S)
                              for t in (source, target))
            if len(source) != len(target):
                raise reader.fail("strings for `y' command are different lengths")
            command.table = {ord(a): b for a, b in zip(source, target)}
            self.commands.append(command)
        else:
            raise reader.fail(f"unknown command: `{name}'")
        reader.blanks()
        if reader.peek() not in ("", "\n", ";", "}", "#"):
            reader.take()
            raise reader.fail("extra characters after command")

    @staticmethod
    def _until(reader: _Reader, stops: str) -> str:
        start = reader.at
        while reader.peek() and reader.peek() not in stops:
            reader.take()
        return reader.text[start:reader.at].rstrip()

    @staticmethod
    def _text(reader: _Reader) -> str:
        reader.blanks()
        if not reader.peek():
            raise reader.fail("expected \\ after `a', `c' or `i'")
        opened = reader.peek() == "\\"
        if opened:
            reader.take()
            position = reader.at
            reader.blanks()
            if reader.peek() == "\n":
                reader.take()
            else:
                reader.at = position
            if not reader.peek():
                raise reader.fail("expected \\ after `a', `c' or `i'")
        out = []
        while reader.peek() not in ("", "\n"):
            char = reader.take()
            if char == "\\" and reader.peek():
                following = reader.take()
                out.append({"t": "\t"}.get(following, following) if out or opened else following)
            else:
                out.append(char)
        return "".join(out) + "\n"

    def _substitution(self, reader: _Reader, command: _Command) -> None:
        delimiter = reader.take()
        source = reader.delimited(delimiter, True) if delimiter else None
        replacement = reader.delimited(delimiter, False) if source is not None else None
        if source is None or replacement is None:
            raise reader.fail("unterminated `s' command", len(reader.text))
        ignore = False
        while reader.peek() not in ("", "\n", ";", "}", " ", "\t", "#"):
            flag = reader.peek()
            if flag.isdecimal():
                command.number = int(reader.digits())
                if not command.number:
                    raise reader.fail("number option to `s' command may not be zero")
                continue
            reader.take()
            if flag == "g":
                if command.everywhere:
                    raise reader.fail("multiple `g' options to `s' command")
                command.everywhere = True
            elif flag == "p":
                command.show = True
            elif flag in "iI":
                ignore = True
            elif flag == "e":
                command.run = True
            elif flag in "mM":
                pass
            elif flag == "w":
                reader.blanks()
                command.text = "w" + self._until(reader, "\n")
                break
            else:
                raise reader.fail("unknown option to `s'")
        command.pattern = self._pattern(reader, source, ignore)
        command.table = {0: replacement}
        wanted = max((int(d) for d in re.findall(r"(?<!\\)(?:\\\\)*\\(\d)", replacement)), default=0)
        groups = command.pattern.groups if command.pattern is not None else 9
        if wanted > groups:
            raise reader.fail(f"invalid reference \\{wanted} on `s' command's RHS")

    # -- running it -------------------------------------------------------------

    def run(self, inputs: list[str], separate: bool = False) -> list[str]:
        """The output for each input when ``separate``, else for all together."""
        if separate:
            return [self._pass([text]) for text in inputs]
        return [self._pass(inputs)]

    def _pass(self, texts: list[str]) -> str:
        lines: list[str] = []
        ended = True
        for text in texts:
            parts = text.split("\n")
            ended = parts[-1] == ""
            lines.extend(parts[:-1] if ended else parts)
        out: list[str] = []
        self._hold = ""
        for command in self.commands:
            command.active = False
        self._lines, self._next = lines, 0
        self._out, self._after, self._size = out, [], 0
        space: Optional[str] = None
        finished = False
        while not finished:
            if space is None:
                if self._next >= len(lines):
                    break
                space = lines[self._next]
                self._next += 1
            space, finished = self._cycle(space)
        text = "".join(out)
        if not ended and text.endswith("\n") and self._next >= len(lines) and not self._extra:
            text = text[:-1]
        return text

    _extra = False

    def _emit(self, text: str) -> None:
        self._size += len(text) + 1
        self._extra = False
        self._out.append(text + "\n")

    def _flush(self) -> None:
        """What ``a`` and ``r`` left to be printed at the end of the cycle."""
        for text in self._after:
            self._out.append(text)
            self._size += len(text)
            self._extra = True
        self._after.clear()

    def _matches(self, address: _Address, space: str) -> bool:
        number = self._next
        if address.kind == "line":
            return number == address.first
        if address.kind == "last":
            return number >= len(self._lines)
        if address.kind == "step":
            if not address.second:
                return number == address.first
            return number >= address.first and (number - address.first) % address.second == 0
        if address.kind == "regex":
            return self._use(address.pattern).search(space) is not None
        return False

    def _use(self, pattern: Optional[SafePattern]) -> SafePattern:
        if pattern is not None:
            self._last = pattern
        if self._last is None:
            raise SedError("no previous regular expression")
        return self._last

    def _selected(self, command: _Command, space: str) -> bool:
        start, end = command.start, command.end
        if start is None:
            return True
        if end is None:
            return self._matches(start, space)
        number = self._next
        if not command.active:
            if start.kind == "zero":
                if command.until:
                    return False
                command.until = -1
                command.active = True
            elif self._matches(start, space):
                command.active = True
                command.until = {
                    "line": end.first, "plus": number + end.first,
                    "multiple": -(-number // end.first) * end.first if end.first else number,
                }.get(end.kind, 0)
                if end.kind in ("line", "plus", "multiple") and command.until <= number:
                    command.active = False
                elif end.kind == "last" and number >= len(self._lines):
                    command.active = False
                return True
            else:
                return False
        if end.kind in ("line", "plus", "multiple"):
            if number >= command.until:
                command.active = False
            return number <= command.until
        if self._matches(end, space):
            command.active = False
        return True

    def _cycle(self, space: str) -> tuple[Optional[str], bool]:
        """Run the script once: (pattern space to go on with, whether to stop)."""
        position, replaced, commands = 0, False, self.commands
        while position < len(commands):
            self._steps += 1
            if self._steps > MAX_STEPS or self._size > MAX_OUTPUT_CHARS or len(space) > MAX_SPACE:
                return None, True
            command = commands[position]
            position += 1
            if self._selected(command, space) == command.negate:
                if command.name == "{":
                    position = command.target
                continue
            name = command.name
            if name == "s":
                space, hit = self._replace(command, space)
                replaced = replaced or hit
            elif name == "p":
                self._emit(space)
            elif name == "d":
                self._flush()
                return None, False
            elif name == "D":
                self._flush()
                if "\n" not in space:
                    return None, False
                return space.split("\n", 1)[1], False
            elif name == "P":
                self._emit(space.split("\n", 1)[0])
            elif name in "nN":
                if self._next >= len(self._lines):
                    if not self.quiet and (name == "N" or True):
                        self._emit(space)
                    self._flush()
                    return None, True
                if name == "n":
                    if not self.quiet:
                        self._emit(space)
                    self._flush()
                    space = self._lines[self._next]
                else:
                    self._flush()
                    space += "\n" + self._lines[self._next]
                self._next += 1
            elif name == "g":
                space = self._hold
            elif name == "G":
                space += "\n" + self._hold
            elif name == "h":
                self._hold = space
            elif name == "H":
                self._hold = (self._hold + "\n" + space)[:MAX_SPACE]
            elif name == "x":
                space, self._hold = self._hold, space
            elif name == "z":
                space = ""
            elif name == "=":
                self._emit(str(self._next))
            elif name == "F":
                self._emit("-")
            elif name == "a":
                self._after.append(command.text)
            elif name == "i":
                self._emit(command.text[:-1])
            elif name == "c":
                if command.end is None or command.negate or not command.active:
                    self._emit(command.text[:-1])
                self._flush()
                return None, False
            elif name == "y":
                space = space.translate(command.table)
            elif name == "l":
                self._emit(self._visible(space))
            elif name in "rR":
                text = self._read_file(command.text) if self._read_file is not None else None
                if text:
                    self._after.append(text if name == "r" else text.split("\n", 1)[0] + "\n")
            elif name in "wW":
                self._write(command.text, space if name == "w" else space.split("\n", 1)[0])
            elif name == "e":
                self._out.append(self._ask(command.text or space))
                if not command.text:
                    space = ""
            elif name in "qQ":
                self.status = command.number & 0xFF
                if name == "q" and not self.quiet:
                    self._emit(space)
                self._flush()
                return None, True
            elif name in "btT":
                if name == "b" or replaced == (name == "t"):
                    position = command.target if command.text else len(commands)
                if name != "b":
                    replaced = False
        if not self.quiet:
            self._emit(space)
        self._flush()
        return None, False

    def _ask(self, line: str) -> str:
        if self._asked >= MAX_COMMANDS or not line.strip():
            return ""
        self._asked += 1
        if self._asked > len(self._answers):
            raise NeedsCommand(Command(line, None))
        return self._answers[self._asked - 1][0]

    def _write(self, name: str, text: str) -> None:
        if name == "/dev/stdout":
            self._emit(text)
        elif len(self.files) < 16 or name in self.files:
            self.files[name] = (self.files.get(name, "") + text + "\n")[:MAX_OUTPUT_CHARS]

    @staticmethod
    def _visible(space: str) -> str:
        names = {"\\": "\\\\", "\a": "\\a", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\v": "\\v"}
        cells = [names.get(c) or (c if " " <= c < "\x7f" else "".join(
            f"\\{b:03o}" for b in c.encode("utf-8", "surrogateescape"))) for c in space]
        rows, row = [], ""
        for cell in cells:
            if len(row) + len(cell) > 69:
                rows.append(row + "\\")
                row = ""
            row += cell
        return "\n".join(rows + [row + "$"])

    def _replace(self, command: _Command, space: str) -> tuple[str, bool]:
        out, position, count, done = [], 0, 0, False
        for (start, end), groups in self._use(command.pattern).matches(space):
            if start == end and count and start == position and start:
                continue
            count += 1
            if command.number and (count < command.number or (count > command.number and not command.everywhere)):
                position_before = end
                out.append(space[position:end])
                position = position_before
                continue
            out.append(space[position:start])
            out.append(_fill(command.table[0], space[start:end], groups))
            position, done = end, True
            if not command.everywhere:
                break
        if not done:
            return space, False
        space = "".join(out) + space[position:]
        if command.run:
            space = self._ask(space).rstrip("\n")
        if command.show:
            self._emit(space)
        if command.text:
            self._write(command.text[1:], space)
        return space, True


def _fill(template: str, whole: str, groups: tuple) -> str:
    """A replacement with its references, escapes and case changes made."""
    out: list[str] = []
    lasting = once = ""

    def add(text: str) -> None:
        nonlocal once
        if not text:
            return
        if lasting:
            text = text.upper() if lasting == "U" else text.lower()
        if once:
            text = (text[0].upper() if once == "u" else text[0].lower()) + text[1:]
            once = ""
        out.append(text)

    i = 0
    while i < len(template):
        char = template[i]
        i += 1
        if char == "&":
            add(whole)
        elif char == "\\" and i < len(template):
            following = template[i]
            i += 1
            if following.isdecimal():
                index = int(following)
                add(whole if index == 0 else (groups[index - 1] or "") if index <= len(groups) else "")
            elif following in "UL":
                lasting = following
            elif following == "E":
                lasting = ""
            elif following in "ul":
                once = following
            else:
                add({"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v", "a": "\a"}.get(following, following))
        else:
            add(char)
    return "".join(out)
