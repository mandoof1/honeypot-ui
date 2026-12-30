"""What two engines that show one host tell each other.

The server deployment runs the shells and the website as two engines on one
address. To a visitor they are one machine: a page written in the shell has
to be on the website, and a request to the website in ``access.log``. Each
side writes that to a directory both can reach (``HONEYPOT_SHARED_DIR``), one
file for each address: the shells' engine what a visitor made of
``/var/www``, the website's who asked for what.

Each side writes to a directory of its own in it, ``site`` or ``asked``, and
the deployment gives the other side that one to read only. The files are
plain data and are read as if a stranger had written them, since one of the
two engines may have been broken into. An engine that has both sides needs
none of this and leaves the directory alone.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import dataclasses
import hashlib
import json
import logging
import math
import os
import posixpath
import re
import stat
import zlib
from collections import OrderedDict
from typing import TYPE_CHECKING, Any, Iterable, Optional

from honeypot.core.config import config

if TYPE_CHECKING:
    from honeypot.core.shell_state import ShellState

logger = logging.getLogger(__name__)

PLACE = "/var/www"
#: Of one visitor: bytes of content and paths told of, and the largest file read.
MAX_CONTENT = 2 * 1024 * 1024
MAX_PATHS = 2000
MAX_FILE = 4 * 1024 * 1024
#: Files kept on each side.
MAX_FILES = 2048
MAX_LINES = 200
MAX_LINE = 1024
_LOG_SIZE = 256 * 1024
_SHELLS = {"ssh", "telnet", "ftp"}
_WEB = {"http", "https"}

#: What was last written for an address, and what was last read.
_told: "OrderedDict[str, int]" = OrderedDict()
_read: "OrderedDict[str, tuple[tuple[int, int, int], Any]]" = OrderedDict()


def _side(mine: set[str], others: set[str]) -> bool:
    enabled = {protocol.value for protocol in config.enabled_protocols}
    return bool(config.shared_dir and enabled & mine and not enabled & others)


def shells() -> bool:
    """Whether this engine has the shells and another one the website."""
    return _side(_SHELLS, _WEB)


def website() -> bool:
    return _side(_WEB, _SHELLS)


def _path(kind: str, address: str) -> str:
    return os.path.join(config.shared_dir, kind, hashlib.sha256(address.encode("utf-8", "replace")).hexdigest()[:32])


def begin() -> None:
    """A restart gives everybody a fresh machine: forget what was told."""
    _told.clear()
    _read.clear()
    kind = "site" if shells() else "asked" if website() else ""
    if not kind:
        return
    try:
        os.makedirs(os.path.join(config.shared_dir, kind), exist_ok=True)
        for name in _names(kind):
            os.unlink(os.path.join(config.shared_dir, kind, name))
    except OSError as problem:
        logger.error("HONEYPOT_SHARED_DIR cannot be used, the shells and the website will not agree: %s", problem)


def _names(kind: str) -> list[str]:
    """The files of one side, oldest first."""
    found = []
    with contextlib.suppress(OSError), os.scandir(os.path.join(config.shared_dir, kind)) as entries:
        for entry in entries:
            with contextlib.suppress(OSError):
                if re.fullmatch(r"[0-9a-f]{32}(?:\.part)?", entry.name) and entry.is_file(follow_symlinks=False):
                    found.append((entry.stat(follow_symlinks=False).st_mtime, entry.name))
    return [name for _when, name in sorted(found)]


def _make_room(kind: str) -> None:
    names = _names(kind)
    for name in names[:max(0, len(names) - MAX_FILES + MAX_FILES // 8)] if len(names) >= MAX_FILES else ():
        with contextlib.suppress(OSError):
            os.unlink(os.path.join(config.shared_dir, kind, name))


def _opened(path: str, flags: int) -> int:
    """A descriptor of a plain file; no link is followed and no pipe waited for."""
    held = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o644)
    if not stat.S_ISREG(os.fstat(held).st_mode):
        os.close(held)
        raise OSError(f"{path} is no plain file")
    return held


def _write(path: str, data: bytes) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path + ".part")
    with os.fdopen(_opened(path + ".part", os.O_WRONLY | os.O_CREAT | os.O_EXCL), "wb") as file:
        file.write(data)
    os.replace(path + ".part", path)


def _bytes(path: str, most: int) -> Optional[bytes]:
    with contextlib.suppress(OSError), os.fdopen(_opened(path, os.O_RDONLY), "rb") as file:
        data = file.read(most + 1)
        return data if len(data) <= most else None
    return None


# -- what a visitor made of the site ---------------------------------------------

def _within(paths: Iterable[str]) -> list[str]:
    return [path for path in paths if path == PLACE or path.startswith(PLACE + "/")][:MAX_PATHS]


def tell(shell: Optional["ShellState"]) -> None:
    """Write down what the shell's visitor has changed under ``/var/www``."""
    if shell is None or not shells():
        return
    if any(_within(store) for store in (shell.files, shell.contents, shell.dirs)):
        from honeypot.core.returning import give_owners

        give_owners(shell)
    addresses = {address for address in (shell.client_ip, shell.place) if address}
    contents, left = {}, MAX_CONTENT
    for path in _within(shell.contents):
        left -= len(shell.contents[path])
        if left < 0:
            break
        contents[path] = bytes(shell.contents[path])
    said = {
        "files": {path: dataclasses.asdict(shell.files[path]) for path in _within(shell.files)},
        "attributes": {path: dataclasses.asdict(shell.attributes[path]) for path in _within(shell.attributes)},
        "dirs": sorted(_within(shell.dirs)), "removed": sorted(_within(shell.removed)),
        "dir_times": {path: shell.dir_times[path] for path in _within(shell.dir_times)},
    }
    nothing = not contents and not any(said.values())
    mark = 0
    if not nothing:
        mark = zlib.crc32(json.dumps(said, sort_keys=True).encode())
        for path, content in contents.items():
            mark = zlib.crc32(content, zlib.crc32(path.encode("utf-8", "replace"), mark))
    data = b""
    for address in addresses:
        if _told.get(address, 0) == mark:
            continue
        try:
            if nothing:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(_path("site", address))
            else:
                data = data or json.dumps({**said, "contents": {path: base64.b64encode(held).decode() for path, held in contents.items()}}).encode()
                if address not in _told:
                    _make_room("site")
                _write(_path("site", address), data)
        except OSError as problem:
            logger.warning("Could not tell the website's engine of a change: %s", problem)
            continue
        _told[address] = mark
        while len(_told) > MAX_FILES:
            _told.popitem(last=False)


def machine(address: str) -> Optional["ShellState"]:
    """The visitor's machine as far as the other engine told of it."""
    if not website():
        return None
    path = _path("site", address)
    try:
        held = os.stat(path, follow_symlinks=False)
    except OSError:
        _read.pop(address, None)
        return None
    now = held.st_ino, held.st_mtime_ns, held.st_size
    before = _read.get(address)
    if before is None or before[0] != now:
        before = _read[address] = now, _understood(_bytes(path, MAX_FILE))
        while len(_read) > 64:
            _read.popitem(last=False)
    _read.move_to_end(address)
    return before[1]


def _understood(data: Optional[bytes]) -> Optional["ShellState"]:
    """A file of the other engine's; None for anything out of shape."""
    from honeypot.core.shell_state import Attributes, DroppedFile, ShellState

    def fields(kind: type, row: dict) -> Any:
        types = {"name": str, "size": int, "executable": bool, "fifo": bool, "saved_as": str, "created_at": (int, float), "mode": int,
                 "mtime": (int, float)}
        known = {}
        for one in dataclasses.fields(kind):
            value = row.get(one.name)
            if value is None and one.name not in ("name", "size"):
                continue
            if not isinstance(value, types.get(one.name, str)):  # type: ignore[arg-type]
                raise TypeError(one.name)
            if one.name in ("mtime", "created_at"):
                value = moment(value)
            elif one.name in ("size", "mode") and not 0 <= value < 1 << 40:
                raise ValueError(one.name)
            known[one.name] = value
        return kind(**known)

    def moment(value: Any) -> float:
        """A time that a date can be made of."""
        if not math.isfinite(value) or not 0 <= value < 1 << 33:
            raise ValueError("time")
        return float(value)

    def paths(store: Iterable) -> list[str]:
        return _within(path for path in store if isinstance(path, str) and "\0" not in path and len(path) < 4096 and posixpath.normpath(path) == path)

    try:
        said = json.loads(data or b"")
        state = ShellState()
        state.files = {path: fields(DroppedFile, said["files"][path]) for path in paths(said["files"])}
        state.attributes = {path: fields(Attributes, said["attributes"][path]) for path in paths(said["attributes"])}
        state.dirs, state.removed = set(paths(said["dirs"])), set(paths(said["removed"]))
        state.dir_times = {path: moment(said["dir_times"][path]) for path in paths(said["dir_times"])}
        state.contents = {path: bytearray(base64.b64decode(said["contents"][path], validate=True)) for path in paths(said["contents"])}
        return state
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError, binascii.Error):
        logger.warning("What the other engine says of a visitor's files makes no sense; left out")
        return None


# -- who asked for what ----------------------------------------------------------

def asked(address: str, line: str, when: float) -> None:
    """Keep a line of ``access.log`` for the shells' engine."""
    if not website():
        return
    path = _path("asked", address)
    row = json.dumps([when, line[:MAX_LINE]]).encode() + b"\n"
    try:
        size = os.stat(path, follow_symlinks=False).st_size if os.path.lexists(path) else -1
        if size < 0:
            _make_room("asked")
        if size > _LOG_SIZE:
            _write(path, b"".join((_bytes(path, _LOG_SIZE * 2) or b"").splitlines(keepends=True)[-MAX_LINES:]) + row)
        else:
            with os.fdopen(_opened(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND), "ab") as file:
                file.write(row)
    except OSError as problem:
        logger.warning("Could not tell the shells' engine of a request: %s", problem)


def requests(address: str) -> list[tuple[float, str]]:
    """The lines the website's engine kept."""
    if not shells():
        return []
    found = []
    for row in (_bytes(_path("asked", address), _LOG_SIZE * 2) or b"").splitlines()[-MAX_LINES:]:
        try:
            when, line = json.loads(row)
            text = str(line)[:MAX_LINE].replace("\n", " ").rstrip()
            if isinstance(when, (int, float)) and math.isfinite(when) and 0 <= when < 1 << 33:
                found.append((float(when), text + "\n"))
        except (ValueError, TypeError, OverflowError, RecursionError):
            continue
    return found
