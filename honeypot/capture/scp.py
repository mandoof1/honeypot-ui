"""The far end of ``scp``: what runs on the host for ``scp file host:``.

A client copies a file by running ``scp -t`` or ``scp -f`` here and speaking
the old rcp protocol with it: one line for each file, an acknowledgement of
one byte for each step. asyncssh has an implementation, and words every
refusal in its own way ("Unknown request", "No matches found"), reports
success after most of them, and answers a plain ``scp a b`` with the usage of
a Python argument parser. This one follows OpenSSH 8.2's ``scp.c`` and is held
to conversations recorded with the real program.

It has no filesystem of its own. Every path goes through
:class:`DecoySFTPServer`, whose files are the decoy's, and nothing here is
ever given to the operating system.
"""

from __future__ import annotations

import asyncio
import posixpath
import shlex
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Optional

import asyncssh

from honeypot.capture.sftp import DecoySFTPServer

OK = b"\0"
#: Bytes of one control line; ``scp`` has a buffer of this size for it.
MAX_LINE = 2048
#: Directories inside directories, and files sent for one request.
MAX_DEPTH = 32
MAX_SENT = 4096
BLOCK = 32768
#: Seconds a client may leave the program waiting.
PATIENCE = 60
#: Options that take a value, from its call to ``getopt``.
_VALUED = "lcioPSFJ"
_PLAIN = "dfprtTvBCq12346"
_NEEDS_A_SHELL = set("|&;<>()`$\n#")


class _Ended(Exception):
    """The program exits here."""


@dataclass
class Request:
    """The command line of the program at this end."""

    receives: bool
    paths: list[str]
    recursive: bool = False
    preserve: bool = False
    directory: bool = False


def requested(command: str) -> Optional[Request]:
    """The request in a command line, or None when it is not for this module.

    ``scp a b`` typed at the host is a copy like any other, and a line that
    needs a shell to understand it is the shell's.
    """
    if not command.startswith("scp ") or _NEEDS_A_SHELL & set(command):
        return None
    try:
        words = shlex.split(command)[1:]
    except ValueError:
        return None
    flags, paths = "", []
    while words:
        word = words.pop(0)
        if paths or not word.startswith("-") or word == "-":
            paths.append(word)
            continue
        if word == "--":
            paths += words
            break
        for position, letter in enumerate(word[1:], start=2):
            if letter in _VALUED:
                if not word[position:] and words:
                    words.pop(0)
                break
            if letter not in _PLAIN:
                return None
            flags += letter
    if not {"t", "f"} & set(flags):
        return None
    return Request("f" not in flags, paths, "r" in flags, "p" in flags, "d" in flags)


#: What ``strerror`` says for the statuses the file operations raise.
_REASONS = (
    (asyncssh.SFTPNoSuchFile, "No such file or directory"), (asyncssh.SFTPPermissionDenied, "Permission denied"),
    (asyncssh.SFTPBadMessage, "File name too long"),
)


def _reason(error: asyncssh.SFTPError, otherwise: str = "No space left on device") -> str:
    return next((text for kind, text in _REASONS if isinstance(error, kind)), otherwise)


@dataclass
class ScpEnd:
    """One run of ``scp -t`` or ``scp -f``."""

    files: DecoySFTPServer
    read: Callable[[int], Awaitable[bytes]]
    write: Callable[[bytes], Awaitable[None]]
    request: Request
    errors: int = 0
    _buffer: bytearray = field(default_factory=bytearray)
    _sent: int = 0

    async def run(self) -> int:
        """Serve the request; returns the exit status."""
        try:
            if self.request.receives:
                if len(self.request.paths) != 1:
                    await self._complain("ambiguous target", fatal=True)
                await self._receive(self.request.paths[0], 0)
            else:
                await self._response()
                for path in self._expanded():
                    await self._send(path, 0)
        except _Ended:
            self.errors += 1
        return 1 if self.errors else 0

    # -- the conversation ----------------------------------------------------

    async def _fill(self) -> bool:
        try:
            data = await asyncio.wait_for(self.read(BLOCK), PATIENCE)
        except (asyncio.TimeoutError, asyncssh.Error, OSError):
            return False
        self._buffer += data
        return bool(data)

    async def _byte(self) -> bytes:
        """One byte, or nothing at the end of the input."""
        if not self._buffer and not await self._fill():
            return b""
        byte = bytes(self._buffer[:1])
        del self._buffer[:1]
        return byte

    async def _rest_of_line(self) -> Optional[bytes]:
        """Up to the newline, which is left out; None if the client is gone."""
        while b"\n" not in self._buffer and len(self._buffer) < MAX_LINE:
            if not await self._fill():
                return None
        cut = self._buffer.find(b"\n", 0, MAX_LINE)
        end = cut if cut >= 0 else MAX_LINE
        line = bytes(self._buffer[:end])
        del self._buffer[: end + (cut >= 0)]
        return line

    async def _response(self) -> bool:
        """The client's acknowledgement: whether it agreed."""
        first = await self._byte()
        if not first:
            raise _Ended
        if first == OK:
            return True
        await self._rest_of_line()
        self.errors += 1
        if first == b"\2":
            raise _Ended
        return False

    async def _complain(self, text: str, fatal: bool = False) -> None:
        self.errors += 1
        await self.write(b"\1scp: " + text.encode("utf-8", "surrogateescape") + b"\n")
        if fatal:
            raise _Ended

    async def _confused(self, why: str) -> None:
        await self._complain(f"protocol error: {why}", fatal=True)

    # -- receiving -----------------------------------------------------------

    def _look(self, path: str) -> Optional[asyncssh.SFTPAttrs]:
        try:
            return self.files.stat(_raw(path))
        except asyncssh.SFTPError:
            return None

    def _is_dir(self, path: str) -> bool:
        found = self._look(path)
        return found is not None and found.type == asyncssh.FILEXFER_TYPE_DIRECTORY

    async def _receive(self, target: str, depth: int) -> None:
        if self.request.directory and not self._is_dir(target):
            why = "Not a directory" if self._look(target) else "No such file or directory"
            await self._complain(f"{target}: {why}", fatal=True)
        await self.write(OK)
        inside = self._is_dir(target)
        times: Optional[tuple[int, int]] = None
        first = True
        while True:
            kind = await self._byte()
            if not kind:
                return
            if kind == b"\n":
                await self._confused("unexpected <newline>")
            line = await self._rest_of_line()
            if line is None:
                await self._confused("lost connection")
            text = line.decode("utf-8", "surrogateescape")
            if kind in (b"\1", b"\2"):
                self.errors += 1
                if kind == b"\2":
                    raise _Ended
                continue
            if kind == b"E":
                await self.write(OK)
                return
            if kind == b"T":
                times = await self._times(text)
                await self.write(OK)
                continue
            if kind not in (b"C", b"D"):
                if first:
                    await self._complain(kind.decode("latin-1") + text, fatal=True)
                await self._confused("expected control record")
            first = False
            mode, size, name = await self._record(text)
            path = f"{'' if target == '/' else target}/{name}" if inside else target
            if kind == b"D":
                await self._receive_directory(path, mode, times, depth)
            else:
                await self._receive_file(path, mode, size, times)
            times = None

    async def _times(self, text: str) -> Optional[tuple[int, int]]:
        fields = text.split(" ")
        for position, what in enumerate(("mtime.sec", "mtime.usec", "atime.sec", "atime.usec")):
            if position >= len(fields) or not fields[position].isdecimal() or not fields[position].isascii():
                await self._confused(f"{what} not {'present' if what.endswith('.sec') else 'delimited'}")
        modified, accessed = int(fields[0][:20]), int(fields[2][:20])
        return (modified, accessed) if max(modified, accessed) < 1 << 32 else None

    async def _record(self, text: str) -> tuple[int, int, str]:
        """``0755 1234 name``."""
        mode, rest = text[:4], text[4:]
        if len(mode) < 4 or set(mode) - set("01234567"):
            await self._confused("bad mode")
        if not rest.startswith(" "):
            await self._confused("mode not delimited")
        size, space, name = rest[1:].partition(" ")
        if not size[:1].isdecimal():
            await self._confused("size not present")
        if not size.isdecimal() or not size.isascii() or not space:
            await self._confused("size not delimited")
        if len(size) > 19:
            await self._confused("size out of range")
        if not name or "/" in name or name in (".", ".."):
            await self._complain(f"error: unexpected filename: {name}", fatal=True)
        return int(mode, 8), int(size), name

    async def _receive_directory(self, path: str, mode: int, times, depth: int) -> None:
        if not self.request.recursive or depth >= MAX_DEPTH:
            await self._confused("received directory without -r")
        found = self._look(path)
        if found is not None and found.type != asyncssh.FILEXFER_TYPE_DIRECTORY:
            await self._complain(f"{path}: Not a directory")
            return
        if found is None:
            try:
                self.files.mkdir(_raw(path), asyncssh.SFTPAttrs(permissions=mode))
            except asyncssh.SFTPError as error:
                await self._complain(f"{path}: {_reason(error)}")
                return
        await self._receive(path, depth + 1)
        self._preserve(path, mode, times)

    async def _receive_file(self, path: str, mode: int, size: int, times) -> None:
        existed = self._look(path) is not None
        try:
            if path.endswith("/"):
                raise asyncssh.SFTPFailure("Is a directory")
            handle = self.files.open(
                _raw(path), asyncssh.FXF_WRITE | asyncssh.FXF_CREAT, asyncssh.SFTPAttrs(permissions=mode))
        except asyncssh.SFTPError as error:
            await self._complain(f"{path}: {_reason(error, 'Is a directory')}")
            return
        await self.write(OK)
        problem, offset = "", 0
        try:
            while offset < size:
                if not self._buffer and not await self._fill():
                    await self._complain("dropped connection", fatal=True)
                block = bytes(self._buffer[: size - offset])
                del self._buffer[: len(block)]
                if not problem:
                    try:
                        self.files.write(handle, offset, block)
                    except asyncssh.SFTPError as error:
                        problem = f"{path}: {_reason(error)}"
                offset += len(block)
            if not problem and handle.upload is not None:
                # An existing file that was longer is cut to the new length.
                self.files.fsetstat(handle, asyncssh.SFTPAttrs(size=size))
        finally:
            await self.files.close(handle)
        self._preserve(path, mode, times, always=not existed)
        await self._response()
        if problem:
            await self._complain(problem)
        else:
            await self.write(OK)

    def _preserve(self, path: str, mode: int, times, always: bool = False) -> None:
        attrs = asyncssh.SFTPAttrs()
        if self.request.preserve:
            attrs.permissions = mode
        elif always:
            attrs.permissions = mode & ~0o022
        if times is not None:
            attrs.mtime, attrs.atime = times
        if attrs.permissions is not None or attrs.mtime is not None:
            try:
                self.files.setstat(_raw(path), attrs)
            except asyncssh.SFTPError:
                pass

    # -- sending -------------------------------------------------------------

    def _expanded(self) -> list[str]:
        """The names asked for, with the wildcards the shell would expand."""
        found: list[str] = []
        for path in self.request.paths[:MAX_SENT]:
            matches = self.files.matching(path) if set(path) & set("*?[") else []
            found += matches or [path]
        return found[:MAX_SENT]

    async def _send(self, path: str, depth: int) -> None:
        path = path.rstrip("/") if len(path) > 1 else path
        self._sent += 1
        if self._sent > MAX_SENT:
            raise _Ended
        try:
            attrs = self.files.stat(_raw(path))
            directory = attrs.type == asyncssh.FILEXFER_TYPE_DIRECTORY
            handle = self.files.open(_raw(path), asyncssh.FXF_READ, asyncssh.SFTPAttrs())
        except asyncssh.SFTPError as error:
            await self._complain(f"{path}: {_reason(error)}")
            return
        name = posixpath.basename(path) or path
        mode = (attrs.permissions or 0) & 0o7777
        if directory and self.request.recursive and depth < MAX_DEPTH:
            await self._send_directory(path, name, mode, attrs, depth)
            return
        if attrs.type != asyncssh.FILEXFER_TYPE_REGULAR:
            await self._complain(f"{path}: not a regular file")
            return
        if self.request.preserve and not await self._send_times(attrs):
            return
        content = self.files.read(handle, 0, handle.size)
        await self.write(f"C{mode:04o} {len(content)} {name}\n".encode("utf-8", "surrogateescape"))
        if not await self._response():
            return
        for start in range(0, len(content), BLOCK):
            await self.write(content[start:start + BLOCK])
        await self.write(OK)
        await self._response()

    async def _send_times(self, attrs: asyncssh.SFTPAttrs) -> bool:
        await self.write(f"T{int(attrs.mtime or 0)} 0 {int(attrs.atime or 0)} 0\n".encode())
        return await self._response()

    async def _send_directory(self, path: str, name: str, mode: int, attrs, depth: int) -> None:
        if self.request.preserve and not await self._send_times(attrs):
            return
        await self.write(f"D{mode:04o} 0 {name}\n".encode("utf-8", "surrogateescape"))
        if not await self._response():
            return
        async for entry in self.files.scandir(_raw(path)):
            inside = entry.filename.decode("utf-8", "surrogateescape")
            if inside not in (".", ".."):
                await self._send(f"{path}/{inside}", depth + 1)
        await self.write(b"E\n")
        await self._response()


def _raw(path: str) -> bytes:
    return path.encode("utf-8", "surrogateescape")
