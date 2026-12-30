"""Recover the files an attacker writes through the shell.

When a host has no ``wget``, ``curl`` or ``tftp``, loaders write the payload
themselves. The Mirai "echoloader" is the canonical case: the binary arrives
as dozens of ``echo -ne '\\x7f\\x45\\x4c\\x46…' >> .s`` commands, each carrying
a few hundred bytes, and the assembled file is then marked executable and run.
Base64 blobs piped through ``base64 -d``, heredocs and ``printf`` do the same
job. In every one of these the payload travels *inbound*, inside the command
line, so — unlike a URL fetch — it can be captured without the honeypot making
a single outbound connection.

The emulator threw all of it away. It lowercased every command before
dispatch, which corrupts base64 beyond recovery, and answered ``echo "x" > f``
by printing ``"x" > f`` back, which is both a fingerprint and the end of the
session. Nothing here fixes that by running anything: this module is a
deliberately small interpreter for the handful of shell constructs that
*produce bytes*, evaluated over literal text. No command is executed and no
path on the real filesystem is read or written.

How a line is read (``core/shell_parser.py``), which of its statements run
(``core/shell_walk.py``), and what variables and ``cd`` do
(``core/shell_syntax.py``) are shared with the emulator. They have to agree:
this module decides which path a redirection writes, the emulator decides
what ``ls`` and ``cat`` show afterwards, and a payload that one of them puts
under ``/data/local/tmp`` while the other is in ``/tmp`` is a payload split
in two. Run without a session — in tests, or on a bare string — nothing is
expanded and every ``cd`` is assumed to work, as before.

What it returns is the set of writes the command line would have performed,
with paths resolved against the session's working directory, plus any content
piped straight into an interpreter (``… | base64 -d | sh``), which never
touches disk but is the payload all the same.
"""

from __future__ import annotations

import base64
import binascii
import posixpath
import re
import zlib
from dataclasses import dataclass, field
from typing import Callable, Optional, Union

from honeypot.core.shell_parser import (
    MAX_WORDS,
    Stage,
    Statements,
    interpret_escapes as _interpret_escapes,
    parse,
    read,
    split_loosely,
    text_to_bytes as _to_bytes,
)
from honeypot.core.shell_syntax import (
    ARRAY_SEPARATOR,
    ASSIGNMENT,
    EMPTY_MAP,
    MAX_VARIABLE_CHARS,
    AnyDirectory,
    Directories,
    Expander,
    change_directory,
    evaluate_arithmetic,
    names_device,
    resolve_path,
    split_assignment,
    split_fields,
)
from honeypot.core.shell_walk import Expand, Run, Walker, drive
from honeypot.core.watchdog import Overrun, deadline

#: Largest single piece of content one operation may produce. Matches the
#: engine's per-upload capture cap; anything larger is not a dropper stage.
MAX_OUTPUT_BYTES = 16 * 1024 * 1024

#: Bytes, and writes, held for one line. A loop that copies a file over and
#: over asks for more; the emulator, which makes each write as it comes to
#: it, works out for itself what this module stops before.
MAX_HELD_BYTES = 32 * 1024 * 1024
MAX_HELD_WRITES = 20_000
#: Seconds one line may take to work out.
WORK_SECONDS = 0.5

#: ``sh -c "sh -c '…'"`` — real loaders nest once, occasionally twice.
MAX_NESTING = 3

#: Interpreters whose stdin *is* the program.
INTERPRETERS = {
    "sh", "bash", "dash", "ash", "zsh", "ksh",
    "python", "python2", "python3", "perl", "php", "ruby",
}

#: Wrappers that change nothing about what the wrapped command writes.
TRANSPARENT_PREFIXES = {"nohup", "exec", "command", "sudo", "time", "nice", "setsid"}

#: Writes to these are discarded by the kernel, not stored.
_DISCARD_TARGETS = {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/zero"}

_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_B64_JUNK = re.compile(rb"[^A-Za-z0-9+/=_-]")
_HEX_JUNK = re.compile(rb"[^0-9A-Fa-f]")
#: One printf conversion. The flags and the width may not both match a
#: ``0``: when they could, ``%`` followed by a long run of zeros and no
#: conversion letter was retried from every split point, quadratically, on
#: the event loop.
_PRINTF_SPEC = re.compile(rb"%([-+ #0']{0,32})(\*|[0-9]{1,12})?(?:\.(\*|[0-9]{0,12}))?(?:hh|h|ll|l|L|q(?=[diouxX])|j|z|t)?([sbcqdiuxXofFeEgGaA%])")
#: Widest field ``printf '%999999d'`` is given.
MAX_PRINTF_WIDTH = 4096
_PRINTF_SPECIAL = re.compile(rb"[%\\]")


@dataclass
class Write:
    """Content the command line would have written to a file."""

    path: str
    content: bytes
    append: bool
    #: How the bytes were produced — ``echo``, ``printf``, ``base64``, … —
    #: so an analyst can see an echoloader for what it is.
    method: str
    #: Where in the text the redirection stands, or -1 when the command
    #: opened the file itself: ``tee``, ``dd of=``.
    at: int = -1
    #: On a branch the shell would not have taken.
    skipped: bool = False


@dataclass
class Execution:
    """Content piped straight into an interpreter, never written to disk."""

    content: bytes
    interpreter: str
    method: str


@dataclass
class Interpretation:
    writes: list[Write] = field(default_factory=list)
    executions: list[Execution] = field(default_factory=list)
    #: What the line prints, where that is knowable. ``None`` when any stage
    #: that reaches the terminal is a command this module does not model.
    stdout: Optional[bytes] = b""


class _Full(Exception):
    """The line writes more than is held for one."""


# --------------------------------------------------------------------------
# Escape handling
# --------------------------------------------------------------------------


def _echo(args: list[str]) -> bytes:
    interpret, newline = False, True
    while args and re.fullmatch(r"-[neE]+", args[0]):
        flags = args.pop(0)[1:]
        for flag in flags:
            if flag == "n":
                newline = False
            elif flag == "e":
                interpret = True
            elif flag == "E":
                interpret = False
    data = _to_bytes(" ".join(args))
    if interpret:
        data, stop = _interpret_escapes(data, octal_prefix_zero=True)
        if stop:
            return data
    return data + (b"\n" if newline else b"")


_DASH_ESCAPE = re.compile(r"\\(\\|[xeEuU]|[1-7][0-7]{0,2})")


def _echo_of_dash(args: list[str]) -> bytes:
    """dash's ``echo``: always escapes, never ``\\x``, and only ``-n``.

    ``-e`` it prints, and so does not write the bytes an echoloader means.
    Those bytes are what the decoy is there for, so ``echo -ne '\\x7f'`` is
    still answered as bash would.
    """
    if args and re.fullmatch(r"-[nE]*e[neE]*", args[0]) and any("\\" in a for a in args):
        return _echo(args)
    quiet = args[:1] == ["-n"]
    text = _DASH_ESCAPE.sub(
        lambda m: m[0] if m[1] == "\\" else f"\\0{m[1]}" if m[1].isdecimal() else f"\\\\{m[1]}", " ".join(args[quiet:]))
    data, stop = _interpret_escapes(_to_bytes(text), octal_prefix_zero=True)
    return data if stop or quiet else data + b"\n"


def _printf(args: list[str], complaints: Optional[list[str]] = None) -> Optional[bytes]:
    """bash's ``printf``; what it objects to is added to ``complaints``."""
    complaints = [] if complaints is None else complaints
    if not args:
        return None
    fmt, rest = _to_bytes(args[0]), [_to_bytes(a) for a in args[1:]]
    out = bytearray()
    # printf reuses the format for as long as arguments remain and the format
    # actually consumes them; the pass count is bounded either way.
    for _ in range(max(1, len(rest))):
        consumed_any = False
        i = 0
        while i < len(fmt):
            # Literal text between conversions is copied in one piece. Byte
            # by byte, a 256 KiB format reused for 256 arguments was tens of
            # millions of interpreter steps on the event loop.
            special = _PRINTF_SPECIAL.search(fmt, i)
            if special is None or special.start() > i:
                end = len(fmt) if special is None else special.start()
                out += fmt[i:end]
                i = end
                if len(out) > MAX_OUTPUT_BYTES:
                    return None
                continue
            byte = fmt[i]
            if byte == 0x5C:  # backslash
                length = _escape_length(fmt, i)
                chunk, stop = _interpret_escapes(fmt[i:i + length], octal_prefix_zero=False)
                out += chunk
                if stop:
                    return bytes(out)
                i += length
                continue
            if byte == 0x25 and i + 1 < len(fmt):  # %
                spec = _PRINTF_SPEC.match(fmt, i)
                if not spec:
                    begun = re.compile(rb"%[-+ #0']{0,32}(?:\*|\d{1,12})?(?:\.(?:\*|\d{0,12}))?[hlLjzt]{0,4}").match(fmt, i)
                    wrong = fmt[begun.end():begun.end() + 1].decode("latin-1")
                    complaints.append(f"`{wrong}': invalid format character" if wrong else
                                      f"`{fmt[i:].decode('latin-1')[:40]}': missing format character")
                    return bytes(out)
                flags, width, precision, conv = spec.groups()
                i += len(spec.group(0))
                if conv == b"%":
                    out += b"%"
                    continue
                given = []
                for size in (width, precision):
                    if size == b"*":
                        size = rest.pop(0) if rest else b"0"
                        if size.startswith(b"-"):
                            flags, size = flags + b"-", size[1:]
                    given.append(min(int(size), MAX_PRINTF_WIDTH) if size and size.isdigit() else None if size is None else 0)
                value = rest.pop(0) if rest else b""
                consumed_any = True
                if conv == b"b":
                    value, stop = _interpret_escapes(value, octal_prefix_zero=True)
                    if stop:
                        out += value
                        return bytes(out)
                if conv == b"q":
                    value = _quoted(value)
                if conv in b"sbq":
                    value = value if given[1] is None else value[:given[1]]
                elif conv == b"c":
                    value = value[:1]
                else:
                    value = _formatted(value, flags, given[1], conv, given[0] or 0, complaints)
                pad = (given[0] or 0) - len(value)
                out += value if pad <= 0 else value.ljust(given[0]) if b"-" in flags else value.rjust(given[0])
                if len(out) > MAX_OUTPUT_BYTES:
                    return None
                continue
            out.append(byte)
            i += 1
        if not rest or not consumed_any:
            break
    return bytes(out)


def _quoted(value: bytes) -> bytes:
    """``%q``: the text as it would have to be typed."""
    if not value:
        return b"''"
    if re.search(rb"[\x00-\x1f\x7f]", value):
        return b"$'" + value.replace(b"\\", b"\\\\").replace(b"'", b"\\'").replace(b"\n", b"\\n").replace(b"\t", b"\\t") + b"'"
    return re.sub(rb"([^\w@%+=:,./-])", rb"\\\1", value)


_WHOLE_NUMBER = re.compile(rb"\s*([-+]?)(0[xX][0-9a-fA-F]{1,16}|0[0-7]{0,22}|[1-9][0-9]{0,19})")
_REAL_NUMBER = re.compile(rb"\s*[-+]?(?:[0-9]{1,40}(?:\.[0-9]{0,40})?|\.[0-9]{1,40})(?:[eE][-+]?[0-9]{1,3})?")


def _formatted(value: bytes, flags: bytes, precision: Optional[int], conv: bytes, width: int,
               complaints: list[str]) -> bytes:
    """One numeric conversion, reading as much of ``value`` as is a number."""
    whole = conv in b"diuxXo"
    if value[:1] in (b"'", b'"'):
        number: Union[int, float] = ord(value[1:].decode("utf-8", "replace")[:1] or "\0")
    else:
        match = (_WHOLE_NUMBER if whole else _REAL_NUMBER).match(value)
        if match is None:
            number = 0
        elif whole:
            digits = match.group(2)
            base = 16 if digits[:2].lower() == b"0x" else 8 if digits[:1] == b"0" and len(digits) > 1 else 10
            number = int(digits, base) * (-1 if match.group(1) == b"-" else 1)
        else:
            number = float(match.group())
        if value and (match is None or match.end() != len(value)) and len(complaints) < 16:
            complaints.append(f"{value[:200].decode('utf-8', 'surrogateescape')}: invalid number")
    kept = "".join(c for c in "+ #0" if ord(c) in flags and not (c == "0" and (0x2D in flags or whole and precision is not None)))
    size = "" if precision is None else f".{precision}"
    if whole:
        number = max(-1 << 63, min(int(number), (1 << 64) - 1))
        if conv in b"uxXo":
            number &= (1 << 64) - 1
        shown = {b"i": "d", b"u": "d"}.get(conv, conv.decode())
        text = f"%{kept}{width if '0' in kept else ''}{size}{shown}" % number
        # Python writes 0o17 where C writes 017.
        return text.replace("0o", "0", 1).encode()
    if conv in b"aA":
        return float(number).hex().encode()
    if precision is not None:
        size = f".{min(precision, 60)}"
    return (f"%{kept}{width if '0' in kept else ''}{size}{conv.decode()}" % number).encode()


def _escape_length(fmt: bytes, i: int) -> int:
    if i + 1 >= len(fmt):
        return 1
    esc = chr(fmt[i + 1])
    if esc == "x":
        digits = re.match(rb"[0-9A-Fa-f]{1,2}", fmt[i + 2:i + 4])
        return 2 + (len(digits.group(0)) if digits else 0)
    if esc in "uU":
        digits = re.match(rb"[0-9A-Fa-f]{1,%d}" % (4 if esc == "u" else 8), fmt[i + 2:i + 10])
        return 2 + (len(digits.group(0)) if digits else 0)
    if esc in "01234567":
        digits = re.match(rb"[0-7]{1,3}", fmt[i + 1:i + 4])
        return 1 + len(digits.group(0))
    return 2


def _base64_decode(data: bytes, ignore_garbage: bool) -> Optional[bytes]:
    cleaned = _B64_JUNK.sub(b"", data) if ignore_garbage else re.sub(rb"\s+", b"", data)
    if not cleaned:
        return b""
    cleaned = cleaned.replace(b"-", b"+").replace(b"_", b"/")
    cleaned += b"=" * (-len(cleaned) % 4)
    try:
        return base64.b64decode(cleaned, validate=not ignore_garbage)
    except (binascii.Error, ValueError):
        return None


def _hex_decode(data: bytes) -> Optional[bytes]:
    cleaned = _HEX_JUNK.sub(b"", data)
    if len(cleaned) % 2:
        cleaned = cleaned[:-1]
    try:
        return binascii.unhexlify(cleaned)
    except binascii.Error:
        return None


def _gzip_decompresses(args: list[str]) -> bool:
    """``gzip -d``, ``-dc``, ``--decompress`` — but not ``--stdout``."""
    for arg in args:
        if arg in ("--decompress", "--uncompress"):
            return True
        if re.fullmatch(r"-[a-zA-Z0-9]*d[a-zA-Z0-9]*", arg):
            return True
    return False


def _gunzip(data: bytes) -> Optional[bytes]:
    """Decompress with a hard output cap; a gzip bomb stops at the cap."""
    try:
        decompressor = zlib.decompressobj(47)  # auto-detect gzip or zlib header
        out = decompressor.decompress(data, MAX_OUTPUT_BYTES)
        if decompressor.unconsumed_tail:
            return None
        return out
    except zlib.error:
        return None


# --------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------


ReadFile = Callable[[str], Optional[bytes]]


class _LineDirectories:
    """The session's directories plus the ones this line has made so far.

    ``mkdir -p /tmp/.x && cd /tmp/.x`` has to work inside one line, before
    the emulator has run the ``mkdir`` for real.
    """

    def __init__(self, base: Directories) -> None:
        self._base = base
        self.made: set[str] = set()

    def exists(self, path: str) -> bool:
        return path in self.made or self._base.exists(path)

    def is_dir(self, path: str) -> bool:
        return path in self.made or self._base.is_dir(path)

    def can_enter(self, path: str) -> bool:
        return path in self.made or self._base.can_enter(path)


class _Evaluator:
    def __init__(
        self,
        cwd: str,
        home: str,
        read_file: ReadFile,
        depth: int,
        env: Optional[dict[str, str]] = None,
        dirs: Optional[Directories] = None,
        substitute: Optional[Callable[[str], str]] = None,
        functions: Optional[dict[str, Stage]] = None,
        probe: Optional[Callable[[list[str], str], int]] = None,
        held: Optional[list[int]] = None,
    ) -> None:
        self.cwd = cwd
        self.home = home
        self.read_file = read_file
        self.depth = depth
        self.result = Interpretation()
        #: Bytes and writes held so far, by this line and the shells in it.
        self.held = held if held is not None else [0, 0]
        self.shadow = False
        self._locals: list[dict[str, Optional[str]]] = []
        #: Exit status of the last statement that ran, for ``&&`` and ``||``.
        #: Only what this module can know fails: a ``cd`` to somewhere that is
        #: not there, ``false``, and with ``probe`` the tests that ask about
        #: files. Everything else is taken to succeed.
        self.status = 0
        self._stage_status = 0
        self.previous_cwd: Optional[str] = None
        #: A private copy of the session's variables. The emulator runs the
        #: same line afterwards and makes the assignments for real; doing
        #: them twice on the shared state would double ``X=$X:more``.
        self.env = dict(env) if env is not None else None
        self.dirs = _LineDirectories(dirs or AnyDirectory())
        self.substitute = substitute
        self.expander = (
            Expander(self._lookup, substitute, assign=self._set_variable) if env is not None else None
        )
        self.functions = dict(functions or {})
        self.probe = probe
        self.arguments: list[str] = []
        self.walker = Walker(self, read_skipped=True)
        #: What a compound command was given on standard input and ``read``
        #: has not taken yet: ``… | while read x; do …; done``.
        self._input: Optional[bytes] = None
        #: What the client streamed for the line as a whole to read.
        self.given: Optional[bytes] = None
        #: Files written earlier in this same line, visible to later stages:
        #: whole contents for a path this line (re)wrote, and for a path that
        #: existed before the line only the bytes appended to it. Appending
        #: used to copy the whole file each time, so an echoloader's N chunks
        #: on one line cost N²/2 bytes of copying.
        self._local: dict[str, bytearray] = {}
        self._appended: dict[str, bytearray] = {}

    # -- variables ---------------------------------------------------------

    def _lookup(self, name: str) -> Optional[str]:
        if name[:1] == "~":
            return self.home if name == "~" else "/root" if name == "~root" else None
        if name == "PWD":
            return self.cwd
        if name == "HOME":
            return self.home
        if name == "?":
            return str(self.walker.status)
        if name in ("@", "*"):
            return "".join(a + ARRAY_SEPARATOR for a in self.arguments)
        if name == "#":
            return str(len(self.arguments))
        if name.isdecimal() and name != "0":
            index = int(name) - 1
            return self.arguments[index] if index < len(self.arguments) else None
        return (self.env or {}).get(name)

    def _set_variable(self, name: str, value: str) -> None:
        if self.env is not None and not self.shadow:
            self.env[name] = value[:MAX_VARIABLE_CHARS]

    def _words(self, words: list[str]) -> list[str]:
        if self.expander is None:
            return list(words)
        return self.expander.words(words, MAX_WORDS)

    def _text(self, word: str) -> str:
        return word if self.expander is None else self.expander.text(word)

    # -- files -------------------------------------------------------------

    def resolve(self, path: str) -> str:
        return resolve_path(self.cwd, path, self.home)

    def read(self, path: str) -> Optional[bytes]:
        resolved = self.resolve(path)
        if resolved in self._local:
            return bytes(self._local[resolved])
        if resolved in self._appended:
            return (self.read_file(resolved) or b"") + bytes(self._appended[resolved])
        return self.read_file(resolved)

    # -- control flow ------------------------------------------------------

    def assign(self, name: str, value: str) -> None:
        self._set_variable(name, value)

    def arithmetic(self, expression: str) -> Optional[int]:
        return evaluate_arithmetic(expression, self._lookup, self._set_variable)

    def push(self) -> tuple:
        return self.cwd, self.previous_cwd, None if self.env is None else dict(self.env)

    def pop(self, saved: tuple) -> None:
        self.cwd, self.previous_cwd, self.env = saved

    def call(self, arguments: list[str]) -> list[str]:
        before, self.arguments = self.arguments, arguments
        self._locals.append({})
        return before

    def end_call(self, saved: list[str]) -> None:
        self.arguments = saved
        for name, value in self._locals.pop().items():
            if self.env is not None:
                self.env.pop(name, None) if value is None else self.env.__setitem__(name, value)

    def run(self, statements: Statements) -> Interpretation:
        try:
            with deadline(WORK_SECONDS):
                self.result.stdout = self._walk(self.walker.run(statements))
        except (_Full, Overrun):
            # What was read so far stands.
            self.result.stdout = None
            self._local.clear()
        return self.result

    def _walk(self, walk) -> Optional[bytes]:
        """Take a walk to its end; return what it prints, if that is known."""
        stdout = bytearray()
        known = True

        def run(step: Run) -> int:
            nonlocal known
            # A branch the shell would skip — the right of `||` after a
            # success, the right of `&&` after a failure, an `else` not
            # taken — is still read for what it carries: `wget … || echo -ne
            # … > f` holds the payload in the fallback. But it must not move
            # the working directory, set a variable or print anything.
            before, self.shadow = self.shadow, self.shadow or step.skipped
            self._stage_status = 0
            printed = self._pipeline(step.stages)
            skipped, self.shadow = self.shadow, before
            if skipped:
                return 0
            if printed is None:
                known = False
            elif known:
                stdout.extend(printed)
            return self._stage_status

        def expand(step: Expand) -> list[str]:
            return [self._text(w) for w in step.words] if step.whole else self._words(step.words)

        drive(walk, run, expand)
        return bytes(stdout) if known else None

    def _pipeline(self, stages: list[Stage]) -> Optional[bytes]:
        """Run one pipeline; return what reaches the terminal."""
        data: Optional[bytes] = b""
        method = ""
        for index, stage in enumerate(stages):
            piped_in = data if index > 0 else None
            self._stage_status = 0
            if stage.body is not None or self.walker.is_call(stage):
                data = self._compound(stage, piped_in, apart=len(stages) > 1)
            else:
                data, method = self._stage(stage, piped_in, method)
            data = self._apply_redirects(stage, data, method)
        return data

    def _compound(self, stage: Stage, piped_in: Optional[bytes], apart: bool) -> Optional[bytes]:
        """A group, loop or function call inside a pipeline or redirected."""
        saved = self.push() if apart else None
        before = self._input
        given, _method = self._stdin(stage, piped_in, "")
        if given is not None:
            self._input = given
        try:
            return self._walk(self.walker.nested(stage))
        finally:
            self._input = before
            if saved is not None:
                self.pop(saved)

    def _stdin(self, stage: Stage, piped_in: Optional[bytes], method: str) -> tuple[Optional[bytes], str]:
        stdin = piped_in
        if stage.heredoc is not None:
            stdin, method = stage.heredoc, "heredoc"
        for redirect in stage.redirects:
            if redirect.op == "<<<":
                stdin, method = _to_bytes(self._text(redirect.target)) + b"\n", "herestring"
            elif redirect.op == "<" and redirect.fd == 0:
                stdin = self.read(self._text(redirect.target))
        return stdin, method

    def _stage(
        self, stage: Stage, piped_in: Optional[bytes], method: str
    ) -> tuple[Optional[bytes], str]:
        words = self._words(stage.words)
        assignments = []
        while words and split_assignment(words[0], self._lookup):
            assignments.append(words.pop(0))
        if assignments and not words:
            # `NAME=value` on its own sets a shell variable; in front of a
            # command it only applies to that command, which nothing here
            # reads.
            for assignment in assignments:
                self._set_variable(*split_assignment(assignment, self._lookup))
        while words and words[0] in TRANSPARENT_PREFIXES:
            words.pop(0)
        if words and words[0] == "timeout" and len(words) > 2:
            words = words[2:]
        if words and posixpath.basename(words[0]) == "busybox" and len(words) > 1:
            words = words[1:]

        stdin, method = self._stdin(stage, piped_in, method)
        if stdin is None and self._input is not None:
            stdin = self._input
            if self._input is self.given:
                method = "stdin"

        if not words:
            return stdin, method

        name = posixpath.basename(words[0])
        args = words[1:]

        if name == "cd":
            target, _error = change_directory(
                args, self.cwd, self.home, self.previous_cwd, self.dirs
            )
            if target is None:
                self._stage_status = 1
            elif not self.shadow:
                self.previous_cwd, self.cwd = self.cwd, target
            return b"", method
        if name == "mkdir":
            if not self.shadow:
                parents = any(a.startswith("-") and "p" in a for a in args)
                for arg in (a for a in args if not a.startswith("-")):
                    path = self.resolve(arg)
                    while path != "/" and len(self.dirs.made) < 256:
                        self.dirs.made.add(path)
                        if not parents:
                            break
                        path = posixpath.dirname(path)
            return b"", method
        if name in ("export", "declare", "local", "readonly"):
            for arg in args:
                own = re.match(r"[A-Za-z_]\w*", arg)
                if own and self._locals and name in ("local", "declare"):
                    self._locals[-1].setdefault(own.group(), (self.env or {}).get(own.group()))
                match = split_assignment(arg, self._lookup)
                if match:
                    self._set_variable(*match)
                elif own and any(re.fullmatch(r"-\w*A\w*", a) for a in args):
                    self._set_variable(own.group(), EMPTY_MAP)
            return b"", method
        if name == "unset":
            if self.env is not None and not self.shadow:
                for arg in args:
                    self.env.pop(arg, None)
            return b"", method
        if name == "false":
            self._stage_status = 1
            return b"", method
        if name == "read":
            self._read(args, stdin)
            return b"", method
        if name in ("[", "test", "[["):
            self._stage_status = self._test(words)
            return b"", method
        if name in ("((", "let"):
            self._stage_status = int(not self.arithmetic(" ".join(args)))
            return b"", method
        if name == "echo":
            return _echo(args), "echo"
        if name == "printf":
            return _printf(args), "printf"
        if name == "cat":
            files = [a for a in args if not a.startswith("-") or a == "-"]
            if not files:
                return stdin, method or "cat"
            parts = []
            total = 0
            for f in files:
                content = stdin if f == "-" else self.read(f)
                if content is None:
                    return None, method
                # `cat f f f …` with thousands of arguments: stop as soon as
                # the result is past anything that could be captured, rather
                # than assembling hundreds of megabytes to throw away.
                total += len(content)
                if total > MAX_OUTPUT_BYTES:
                    return None, method
                parts.append(content)
            return b"".join(parts), method or "cat"
        if name == "head":
            return self._head(args, stdin), method
        if name == "dd":
            source = stdin
            target = None
            for arg in args:
                key, _equals, value = arg.partition("=")
                if key == "if":
                    source = self.read(value)
                elif key == "of":
                    target = value
            if target is None:
                return source, method
            self._write(target, source, False, method or "dd")
            return b"", method
        if name in ("tar", "cpio") and method == "stdin" and stdin:
            # An archive unpacked as it arrives; the archive is the evidence.
            self.result.executions.append(Execution(content=stdin, interpreter=name, method="stdin"))
            return None, method
        if name == "base64":
            flags = [a for a in args if a.startswith("-")]
            decode = any(f in ("-d", "--decode", "-D") or re.fullmatch(r"-[a-zA-Z]*d[a-zA-Z]*", f) for f in flags)
            files = [a for a in args if not a.startswith("-")]
            source = self.read(files[0]) if files else stdin
            if source is None:
                return None, method
            if not decode:
                return base64.b64encode(source) + b"\n", method
            ignore = any(f in ("-i", "--ignore-garbage") or ("i" in f and not f.startswith("--")) for f in flags)
            return _base64_decode(source, ignore), "base64"
        if name == "openssl" and args:
            if ("base64" in args or "-base64" in args or "-a" in args) and "-d" in args:
                return (_base64_decode(stdin, True) if stdin is not None else None), "base64"
            return None, method
        if name == "xxd":
            if ("-r" in args and "-p" in args) or "-rp" in args or "-pr" in args:
                return (_hex_decode(stdin) if stdin is not None else None), "xxd"
            return None, method
        if name in ("gunzip", "zcat") or (name == "gzip" and _gzip_decompresses(args)):
            return (_gunzip(stdin) if stdin is not None else None), (method + "+gzip" if method else "gzip")
        if name == "tee":
            append = any(a in ("-a", "--append") for a in args)
            for target in (a for a in args if not a.startswith("-")):
                self._write(target, stdin, append, method or "tee")
            return stdin, method
        if name in INTERPRETERS:
            return self._interpreter(name, args, stdin, method)
        if name in ("true", ":"):
            return b"", method
        return None, method

    def _head(self, args: list[str], stdin: Optional[bytes]) -> Optional[bytes]:
        """``head -c N``: how a loader that knows the size takes a payload."""
        size = lines = None
        files = []
        position = 0
        while position < len(args):
            arg = args[position]
            if arg[:2] in ("-c", "-n"):
                value = arg[2:]
                if not value:
                    position += 1
                    value = args[position] if position < len(args) else ""
                if not value.isdecimal():
                    return None
                if arg[1] == "c":
                    size = int(value[:12])
                else:
                    lines = int(value[:9])
            elif re.fullmatch(r"-\d{1,9}", arg):
                lines = int(arg[1:])
            elif not arg.startswith("-"):
                files.append(arg)
            position += 1
        data = self.read(files[0]) if files else stdin
        if data is None or len(files) > 1:
            return None
        if size is not None:
            if self._input is not None and data is self._input:
                self._input = data[size:]
            return data[:size]
        return b"".join(data.splitlines(keepends=True)[: 10 if lines is None else lines])

    def _read(self, args: list[str], stdin: Optional[bytes]) -> None:
        """``read a b``: take one line of the input into variables."""
        if not stdin:
            self._stage_status = 1
            return
        line, _newline, rest = stdin.partition(b"\n")
        if self._input is not None:
            self._input = rest
        for name, value in read_fields(args, line.decode("utf-8", "surrogateescape"), self._lookup("IFS")):
            self._set_variable(name, value)

    def _test(self, words: list[str]) -> int:
        if len(words) == 4 and words[1] in ("-f", "-e", "-s", "-r", "-x", "-w", "-a"):
            path = self.resolve(words[2])
            if path in self._local or path in self._appended:
                # Written earlier on this line; the session does not know yet.
                return 0
        return self.probe(words, self.cwd) if self.probe is not None else 0

    def _interpreter(
        self, name: str, args: list[str], stdin: Optional[bytes], method: str
    ) -> tuple[Optional[bytes], str]:
        if name in ("sh", "bash", "dash", "ash", "zsh", "ksh") and "-c" in args:
            index = args.index("-c")
            if index + 1 < len(args) and self.depth < MAX_NESTING:
                nested = interpret(
                    args[index + 1], self.cwd, self.home, self.read, self.depth + 1,
                    env=self.env, dirs=self.dirs, substitute=self.substitute,
                    functions=self.functions, probe=self.probe, held=self.held,
                )
                self.result.writes.extend(nested.writes)
                self.result.executions.extend(nested.executions)
                return nested.stdout, method
            return None, method
        script_args = [a for a in args if not a.startswith("-")]
        if not script_args and stdin:
            self.result.executions.append(
                Execution(content=stdin, interpreter=name, method=method or "pipe")
            )
        # Output of an executed program is unknowable without running it.
        return None, method

    def _apply_redirects(
        self, stage: Stage, data: Optional[bytes], method: str
    ) -> Optional[bytes]:
        for redirect in stage.redirects:
            if redirect.op == ">&" and redirect.fd == 1 and redirect.target != "1":
                # Sent to standard error or closed: not what a pipe reads.
                data = b""
                continue
            if redirect.fd != 1 or redirect.op not in (">", ">>"):
                continue
            self._write(self._text(redirect.target), data, redirect.op == ">>", method, redirect.at)
            data = b""
        return data

    def _write(
        self, target: str, data: Optional[bytes], append: bool, method: str,
        at: int = -1,
    ) -> None:
        if data is None or not target:
            return
        path = self.resolve(target)
        if path in _DISCARD_TARGETS or names_device(path):
            return
        if len(data) > MAX_OUTPUT_BYTES:
            return
        self.held[0] += len(data)
        self.held[1] += 1
        if self.held[0] > MAX_HELD_BYTES or self.held[1] > MAX_HELD_WRITES:
            raise _Full
        # Appends extend a buffer in place; nothing here reads the file that
        # is being appended to, let alone copies it.
        if not append:
            self._local[path] = bytearray(data)
            self._appended.pop(path, None)
        else:
            buffer = self._local.get(path)
            if buffer is None:
                buffer = self._appended.setdefault(path, bytearray())
            if len(buffer) + len(data) <= MAX_OUTPUT_BYTES:
                buffer += data
        self.result.writes.append(
            Write(path=path, content=data, append=append, method=method or "redirect", at=at, skipped=self.shadow)
        )


def interpret(
    command_line: str,
    cwd: str = "/home/user",
    home: str = "/home/user",
    read_file: Optional[ReadFile] = None,
    depth: int = 0,
    env: Optional[dict[str, str]] = None,
    dirs: Optional[Directories] = None,
    substitute: Optional[Callable[[str], str]] = None,
    functions: Optional[dict[str, Stage]] = None,
    probe: Optional[Callable[[list[str], str], int]] = None,
    stdin: Optional[bytes] = None,
    held: Optional[list[int]] = None,
) -> Interpretation:
    """Work out what a command line writes, without running any of it.

    ``env`` turns on variable expansion and loops, with those variables as
    the starting values (it is copied, not modified). ``dirs`` says which
    directories exist, so a ``cd`` fails here exactly when the emulator's
    does. ``substitute`` evaluates ``$(…)``; without it the text is kept as
    typed. ``functions`` are the ones defined earlier in the session, and
    ``probe`` answers ``[ … ]`` for a working directory. With none of them
    the line is read literally, every statement in it once, and every ``cd``
    works.

    A line the shell would refuse to parse is read for what it holds all the
    same: a payload cut short is still a payload.
    """
    statements = split_loosely(command_line) if env is None else read(command_line, mark=True)
    evaluator = _Evaluator(
        cwd, home, read_file or (lambda _path: None), depth,
        env=env, dirs=dirs, substitute=substitute, functions=functions, probe=probe, held=held,
    )
    evaluator.given = evaluator._input = stdin
    return evaluator.run(statements)


def read_fields(args: list[str], line: str, separators: Optional[str] = None) -> list[tuple[str, str]]:
    """What ``read args`` assigns for one line of input."""
    names = []
    skip = False
    if not any(a.startswith("-") and "r" in a for a in args):
        line = re.sub(r"\\(.)", r"\1", line)
    array = next((args[i + 1] for i, a in enumerate(args[:-1]) if re.fullmatch(r"-\w*a", a)), None)
    if array is not None:
        return [(array, "".join(f + ARRAY_SEPARATOR for f in split_fields(line, separators)))]
    for arg in args:
        if skip:
            skip = False
        elif arg.startswith("-") and len(arg) > 1:
            # -d, -n, -p, -t and friends take a value, attached or not.
            skip = arg[-1] in "adinNptu"
        else:
            names.append(arg)
    names = [n for n in names[:16] if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", n)]
    if not names:
        return [("REPLY", line)]
    fields = split_fields(line, separators, len(names))
    return [(n, fields[i] if i < len(fields) else "") for i, n in enumerate(names)]


def needs_continuation(command_line: str) -> bool:
    """Whether bash would keep reading lines before running this.

    True while a here-document, a quote or a compound command is open. An
    interactive session receives a pasted or piped script one line at a time,
    so without this the body of every ``cat > f << EOF`` would be dispatched
    as separate commands and lost.
    """
    parsed = parse(command_line)
    return parsed.incomplete or (parsed.problem is not None and parsed.problem.unfinished)


def open_heredoc_delimiters(command_line: str) -> list[tuple[str, bool]]:
    """The heredoc delimiters a command line is still waiting for, in order."""
    parsed = parse(command_line)
    return list(parsed.open_delimiters) if parsed.incomplete else []


class HeredocBuffer:
    """Lines of a command bash has not finished reading.

    The interactive shell used to re-lex the whole accumulated text on every
    new line to ask whether the here-document was still open, which made a
    body of L lines cost L²/2 work on the event loop every other connection
    shares: twenty thousand blank lines after ``cat > x <<EOF`` froze the
    engine for minutes. The delimiters are now worked out once, when the
    here-document opens, and each new line is compared against the next one
    owed. An open quote or loop is parsed again only on a line that could
    close it, and only so much of that is done before the text is run as it
    stands.
    """

    #: Lines one here-document may run to before it is closed by force.
    #: Droppers that arrive this way are a few hundred lines; the byte cap
    #: below is the real bound on content.
    MAX_LINES = 5000
    #: Characters that may be parsed again, in total, looking for the end.
    MAX_REPARSED = 4 * 1024 * 1024

    def __init__(self, first_line: str, max_bytes: int) -> None:
        self._lines = [first_line]
        self._size = len(first_line) + 1
        self._max_bytes = max_bytes
        self._reparsed = 0
        self._delimiters: list[tuple[str, bool]] = []
        #: What a line must hold to be worth parsing for, or None when
        #: nothing but here-documents is open.
        self._closers: Optional[tuple[str, ...]] = None
        self._look()

    def _look(self) -> None:
        """Parse what there is, to see what is still open."""
        text = self.text()
        self._reparsed += len(text)
        parsed = parse(text)
        self._delimiters = list(parsed.open_delimiters) if parsed.incomplete else []
        problem = parsed.problem
        if problem is None or not problem.unfinished:
            self._closers = None
        elif problem.kind == "match":
            self._closers = (problem.detail,)
        elif re.search(r"(?:\||&&)\s*$", text):
            self._closers = ("",)
        else:
            self._closers = ("done", "fi", "esac", "}", ")")

    @property
    def open(self) -> bool:
        """Whether bash would still be reading lines."""
        return (bool(self._delimiters) or self._closers is not None) and not self.exhausted

    @property
    def exhausted(self) -> bool:
        return (
            len(self._lines) >= self.MAX_LINES or self._size >= self._max_bytes
            or self._reparsed >= self.MAX_REPARSED
        )

    def feed(self, line: str) -> None:
        self._lines.append(line)
        self._size += len(line) + 1
        if self._delimiters:
            delimiter, strip_tabs = self._delimiters[0]
            candidate = line.lstrip("\t") if strip_tabs else line
            if candidate.rstrip("\r") == delimiter:
                self._delimiters.pop(0)
                if not self._delimiters and self._closers is not None:
                    self._look()
        elif self._closers is not None and (
            any(closer in line for closer in self._closers) or "<<" in line
        ):
            self._look()

    def text(self) -> str:
        return "\n".join(self._lines)
