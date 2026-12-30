"""The visitor's terminal: keys in, text out.

SSH and Telnet each give the shell a stream of bytes. What a person does with
one is the same on both: edit a line, recall an earlier one, complete a name,
type a password that is not shown, press Ctrl-C. That is here, once.

A command that reads the terminal simply waits for it. ``passwd`` asks for a
line without echo, ``python3`` for one with a history of its own, ``vi`` for
single keys; the shell that started them is suspended meanwhile, as it is on
a real host.
"""

from __future__ import annotations

import asyncio
import re
import time
from typing import Awaitable, Callable, NamedTuple, Optional

#: Typed keys kept waiting while a command runs.
MAX_TYPED_AHEAD = 64 * 1024
#: Text a line editor can take in one piece: nothing that moves or ends a line.
_PLAIN_RUN = re.compile(r"[^\x00-\x1f\x7f]+")
#: A candidate list longer than this is not shown without asking.
ASK_BEFORE_LISTING = 100


class Hangup(Exception):
    """The client is gone, or has been silent for too long."""

    def __init__(self, idle: bool = False) -> None:
        super().__init__("idle" if idle else "closed")
        self.idle = idle


class Interrupted(Exception):
    """Ctrl-C, while a command was reading or waiting."""


class Suspended(Exception):
    """Ctrl-Z, while a command was reading or waiting."""

    #: The job that had been brought to the foreground, if it was one.
    job = None


class LineEditor:
    """Turns a PTY client's keystrokes into lines, as readline would.

    ``feed`` takes one character and returns what to echo and, when the
    keystroke completes something, an event: ``("line", text)``,
    ``("interrupt", "")`` for Ctrl-C, ``("eof", "")`` for Ctrl-D on an empty
    line, ``("redraw", "")`` for Ctrl-L or ``("complete", "")`` for Tab.
    Escape sequences are consumed whole — an arrow key moves, recalls history
    or is ignored, and never lands in the command.
    """

    def __init__(self, max_length: int, history: Optional[list[str]] = None,
                 prompt: Callable[[], str] = lambda: "") -> None:
        self.buffer = ""
        #: What stands in front of the line, to draw it again after a search.
        self.prompt = prompt
        #: Ctrl-R: what is looked for, None when nothing is, and where from.
        self._sought: Optional[str] = None
        self._found = 0
        self.cursor = 0
        self.max_length = max_length
        self.history = history if history is not None else []
        self._escape = ""
        self._recall = 0
        self._typed = ""
        self._cut = ""
        self._after_cr = False

    @property
    def plain(self) -> bool:
        """Whether the next characters are simply added to the line."""
        return not self._escape and self._sought is None and not self._after_cr

    # -- changing the line, and what shows it ------------------------------

    def _put(self, text: str) -> bytes:
        """Show ``text``, which goes on to the end of the line, and come back."""
        return text.encode("utf-8", "replace")

    def _replace(self, text: str) -> bytes:
        erase = self._put(self.buffer[self.cursor:]) + b"\x08 \x08" * len(self.buffer)
        self.buffer = text[: self.max_length]
        self.cursor = len(self.buffer)
        return erase + self._put(self.buffer)

    def _move(self, to: int) -> bytes:
        to = max(0, min(to, len(self.buffer)))
        shown = b"\x08" * (self.cursor - to) if to < self.cursor else self._put(self.buffer[self.cursor:to])
        self.cursor = to
        return shown

    def insert(self, text: str) -> bytes:
        text = text[: max(0, self.max_length - len(self.buffer))]
        after = self.buffer[self.cursor:]
        self.buffer = self.buffer[: self.cursor] + text + after
        self.cursor += len(text)
        return self._put(text + after) + b"\x08" * len(after)

    def _remove(self, start: int, end: int) -> bytes:
        """Take out part of the line on either side of the cursor."""
        start, end = max(0, start), min(end, len(self.buffer))
        if start >= end:
            return b""
        after = self.buffer[end:]
        if start < self.cursor and not after and end == self.cursor:
            self.buffer = self.buffer[:start]
            self.cursor = start
            return b"\x08 \x08" * (end - start)
        moved = self._move(start)
        self.buffer = self.buffer[:start] + after
        gap = end - start
        return moved + self._put(after) + b" " * gap + b"\x08" * (len(after) + gap)

    def _word_left(self) -> int:
        return len(re.sub(r"\w+\W*$", "", self.buffer[: self.cursor])) if re.search(
            r"\w", self.buffer[: self.cursor]) else 0

    def _word_right(self) -> int:
        match = re.compile(r"\W*\w+").match(self.buffer, self.cursor)
        return match.end() if match else len(self.buffer)

    def _older(self) -> bytes:
        if not self.history or self._recall >= len(self.history):
            return b""
        if not self._recall:
            self._typed = self.buffer
        self._recall += 1
        return self._replace(self.history[-self._recall])

    def _newer(self) -> bytes:
        if not self._recall:
            return b""
        self._recall -= 1
        return self._replace(self.history[-self._recall] if self._recall else self._typed)

    def _finish_escape(self, sequence: str) -> bytes:
        name = {"O": "["}.get(sequence[0], sequence[0]) + sequence[1:]
        if name == "[A":
            return self._older()
        if name == "[B":
            return self._newer()
        if name == "[C":
            return self._move(self.cursor + 1)
        if name == "[D":
            return self._move(self.cursor - 1)
        if name in ("[H", "[1~", "[7~"):
            return self._move(0)
        if name in ("[F", "[4~", "[8~"):
            return self._move(len(self.buffer))
        if name == "[3~":
            return self._remove(self.cursor, self.cursor + 1)
        if name in ("[1;5C", "[1;3C", "f"):
            return self._move(self._word_right())
        if name in ("[1;5D", "[1;3D", "b"):
            return self._move(self._word_left())
        if name == "d":
            return self._remove(self.cursor, self._word_right())
        if name in ("\x7f", "\x08"):
            return self._remove(self._word_left(), self.cursor)
        return b""

    def feed(self, char: str) -> tuple[bytes, Optional[tuple[str, str]]]:
        if self._escape:
            self._escape += char
            body = self._escape[1:]
            # CSI and SS3 sequences end on a letter or a tilde; anything else
            # after ESC is a two-character sequence.
            if body[0] in "[O":
                if len(body) > 1 and (char.isalpha() or char == "~" or len(body) > 16):
                    self._escape = ""
                    return self._finish_escape(body), None
                return b"", None
            self._escape = ""
            return self._finish_escape(body), None
        if char == "\x1b":
            self._escape = char
            return b"", None

        if char == "\n" and self._after_cr:
            # The LF of a CRLF: the CR already ended the line.
            self._after_cr = False
            return b"", None
        self._after_cr = char == "\r"

        if self._sought is not None:
            shown, over = self._seek(char)
            if not over:
                return shown, None
            rest, event = self.feed(char) if char not in "\x07\x1b" else (b"", None)
            return shown + rest, event
        if char in ("\r", "\n"):
            line = self.buffer
            shown = self._move(len(line))
            self.buffer, self.cursor, self._recall = "", 0, 0
            return shown + b"\r\n", ("line", line)
        if char == "\x03":
            self.buffer, self.cursor, self._recall = "", 0, 0
            return b"^C\r\n", ("interrupt", "")
        if char == "\x04":
            if not self.buffer:
                return b"", ("eof", "")
            return self._remove(self.cursor, self.cursor + 1), None
        if char in ("\x7f", "\x08"):
            return self._remove(self.cursor - 1, self.cursor), None
        if char == "\t":
            return b"", ("complete", "")
        if char == "\x0c":
            return b"\x1b[H\x1b[2J", ("redraw", "")
        if char == "\x12":
            self._sought, self._found = "", len(self.history)
            return self._searching(True), None
        if ord(char) < 32:
            return self._control(char), None
        if len(self.buffer) >= self.max_length:
            return b"", None
        return self.insert(char), None

    def _searching(self, matches: bool) -> bytes:
        shown = f"\r({'' if matches else 'failed '}reverse-i-search)`{self._sought}': {self.buffer}\x1b[K"
        return shown.encode("utf-8", "replace") + b"\x08" * (len(self.buffer) - self.cursor)

    def _seek(self, char: str) -> tuple[bytes, bool]:
        """A key typed during Ctrl-R: what it shows, and whether that ends it."""
        again = char == "\x12"
        if char in ("\x7f", "\x08"):
            self._sought, self._found = self._sought[:-1], len(self.history)
        elif ord(char) >= 32:
            self._sought += char
            self._found += 1
        elif not again:
            self._sought = None
            if char == "\x07":
                self.buffer, self.cursor = "", 0
            if char == "\x03":
                return b"", True
            line = f"\r{self.prompt()}{self.buffer}\x1b[K".encode("utf-8", "replace")
            return line + b"\x08" * (len(self.buffer) - self.cursor), True
        for index in range(min(self._found, len(self.history)) - 1, -1, -1):
            if self._sought and self._sought in self.history[index]:
                self._found = index
                self.buffer = self.history[index][: self.max_length]
                self.cursor = self.buffer.rfind(self._sought)
                return self._searching(True), False
        self._found = min(self._found, len(self.history))
        return self._searching(not self._sought), False

    def _control(self, char: str) -> bytes:
        before = self.buffer[: self.cursor]
        if char == "\x01":
            return self._move(0)
        if char == "\x05":
            return self._move(len(self.buffer))
        if char == "\x02":
            return self._move(self.cursor - 1)
        if char == "\x06":
            return self._move(self.cursor + 1)
        if char == "\x10":
            return self._older()
        if char == "\x0e":
            return self._newer()
        if char == "\x0b":
            self._cut = self.buffer[self.cursor:]
            return self._remove(self.cursor, len(self.buffer))
        if char == "\x15":
            self._cut = before
            return self._remove(0, self.cursor)
        if char == "\x17":
            kept = re.sub(r"\S+\s*$", "", before)
            self._cut = before[len(kept):]
            return self._remove(len(kept), self.cursor)
        if char == "\x19":
            return self.insert(self._cut)
        return b""


class Choices(NamedTuple):
    """What Tab found: the word being completed and what it could be."""

    word: str
    #: Whole words, each ending in ``/`` or a space where nothing more fits.
    words: list[str]


def completed(editor: LineEditor, choices: Choices) -> Optional[bytes]:
    """Extend the line as far as the choices agree, or None if they do not."""
    if not choices.words:
        return b"\a"
    common = choices.words[0]
    for word in choices.words[1:]:
        while not word.startswith(common):
            common = common[:-1]
    if len(common) > len(choices.word):
        return editor.insert(common[len(choices.word):])
    return None if len(choices.words) > 1 else b"\a"


class Terminal:
    """One client's terminal.

    ``receive`` returns the next text typed, ``""`` once the client is gone,
    and raises :class:`asyncio.TimeoutError` when it stays silent.
    """

    def __init__(
        self, receive: Callable[[], Awaitable[str]], send: Callable[[bytes], Awaitable[None]],
        size: Callable[[], tuple[int, int]] = lambda: (80, 24), newline: bytes = b"\r\n",
    ) -> None:
        self._receive, self._send, self.size = receive, send, size
        self._newline = newline
        self._waiting = ""
        #: Whether Ctrl-Z stops what is running: only a shell with jobs does that.
        self.can_stop = False
        #: Text shown since the last ``take``, for the record of the command.
        self._shown: list[str] = []
        self._after_cr = False
        #: What was shown on the line the cursor is on.
        self.prompt = ""

    # -- out ---------------------------------------------------------------

    async def write(self, text: str) -> None:
        """Show a program's output."""
        if text:
            self._shown.append(text)
            self.prompt = (self.prompt + text).rpartition("\n")[2][-1024:]
            await self._send(self.encoded(text))

    def encoded(self, text: str) -> bytes:
        return text.replace("\r\n", "\n").encode("utf-8", "surrogateescape").replace(b"\n", self._newline)

    async def echo(self, data: bytes) -> None:
        if data:
            await self._send(data)

    def take(self) -> str:
        shown, self._shown = "".join(self._shown), []
        return shown

    # -- in ----------------------------------------------------------------

    @property
    def typed_ahead(self) -> bool:
        return bool(self._waiting)

    async def _more(self) -> None:
        try:
            text = await self._receive()
        except asyncio.TimeoutError:
            raise Hangup(idle=True) from None
        if not text:
            raise Hangup
        self._waiting = (self._waiting + text)[-MAX_TYPED_AHEAD:]
        # A read that finds data waiting does not let anybody else run.
        await asyncio.sleep(0)

    async def key(self) -> str:
        """The next key: one character, or a whole escape sequence."""
        while not self._waiting:
            await self._more()
        if self._waiting[0] == "\x1b":
            if len(self._waiting) == 1:
                # The rest of a sequence is right behind; a lone Escape is not.
                try:
                    await asyncio.wait_for(self._more(), 0.05)
                except (asyncio.TimeoutError, Hangup):
                    pass
            match = re.match(r"\x1b(?:\[[0-9;?]*[A-Za-z~]|O[A-Za-z])", self._waiting)
            if match:
                self._waiting = self._waiting[match.end():]
                return match.group()
        char, self._waiting = self._waiting[0], self._waiting[1:]
        return char

    def put_back(self, key: str) -> None:
        """Leave a key to be read next."""
        self._waiting = key + self._waiting

    async def key_within(self, seconds: float) -> str:
        """The next key, or ``""`` when none is pressed in time."""
        try:
            return await asyncio.wait_for(self.key(), seconds)
        except asyncio.TimeoutError:
            return ""

    async def char(self) -> str:
        while not self._waiting:
            await self._more()
        char, self._waiting = self._waiting[0], self._waiting[1:]
        return char

    def run(self, more: int = 4096) -> str:
        """The plain characters waiting next, which only add to a line."""
        match = _PLAIN_RUN.match(self._waiting, 0, more)
        if match is None:
            return ""
        self._waiting = self._waiting[match.end():]
        return match.group()

    async def line(self, prompt: str = "", echo: bool = True, history: Optional[list[str]] = None,
                   limit: int = 4096) -> Optional[str]:
        """One line; None when Ctrl-D ends the input. Ctrl-C raises."""
        await self.write(prompt)
        editor = LineEditor(limit, history if history is not None else [], lambda: self.prompt)
        while True:
            shown, event = editor.feed(await self.char())
            if event is None:
                await self.echo(shown if echo else b"")
                continue
            kind, text = event
            if kind == "line":
                self._shown.append((text if echo else "") + "\n")
                await self.echo(shown if echo else self._newline)
                return text
            if kind == "interrupt":
                await self.echo(shown)
                raise Interrupted
            if kind == "eof":
                return None

    async def pause(self, seconds: float) -> None:
        """Wait, unless Ctrl-C is typed meanwhile."""
        until = time.monotonic() + seconds
        while True:
            if "\x03" in self._waiting:
                self._waiting = self._waiting.partition("\x03")[2]
                await self.echo(b"^C")
                raise Interrupted
            if "\x1a" in self._waiting and self.can_stop:
                self._waiting = self._waiting.partition("\x1a")[2]
                await self.echo(b"^Z")
                raise Suspended
            left = until - time.monotonic()
            if left <= 0:
                return
            try:
                await asyncio.wait_for(self._more(), left)
            except asyncio.TimeoutError:
                return
