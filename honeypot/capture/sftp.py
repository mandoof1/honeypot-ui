"""An in-memory SFTP endpoint that keeps what attackers upload.

The SSH emulator refused every subsystem request, so ``scp bot root@host:/tmp``
and ``sftp put`` failed at the first step, and a real OpenSSH server does not
refuse them. The older ``scp`` protocol (``capture/scp.py``) is served from the
same file operations, so one class keeps what arrives by either.

The important property is what this does *not* do. asyncssh's default
``SFTPServer`` maps every operation onto the real local filesystem; an
override that missed one method would hand an attacker ``readlink``,
``symlink`` or ``remove`` against the container. So every filesystem method
is implemented here against the decoy's virtual filesystem, and the operations
there is no reason to model are refused outright. No path an attacker sends
is ever given to the operating system.

What a client sees is the same tree the shell shows (``core/vfs.py``), for
the same user: ``ls`` over SFTP and ``ls`` in the shell list the same names
with the same sizes and dates, a file can be downloaded if ``cat`` could read
it, and an upload appears in the shell of the same connection. It used to be
a separate, mostly empty tree of two dozen directories.

A file is recorded when it is closed — which asyncssh also does for every
handle still open when the connection drops, so an upload cut off halfway is
captured as far as it got.

Answers are those of Ubuntu 20.04's own ``sftp-server``, recorded by sending
both the same requests. How asyncssh words them is in ``adaptive/sftp_dialect``.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import logging
import os
import posixpath
import stat
import time
from dataclasses import dataclass, field
from typing import AsyncIterator, Optional

import asyncssh

from honeypot.core.session import session_manager
from honeypot.core.shell_state import ShellState, content_mark, shell_states
from honeypot.core.vfs import Entry, FsView, too_long

logger = logging.getLogger(__name__)

#: An upload bigger than the engine's capture cap is refused as a full disk
#: would refuse it. How much a session, and all of them together, may hold is
#: the shell state's to say (``ShellState.room_for``): the same files are on
#: the same disk however they arrived.
MAX_FILE_BYTES = 16 * 1024 * 1024
#: Files one channel has open at a time.
MAX_OPEN_FILES = 64
#: How far past the end of a file a write may land. Clients send a file in
#: order, with a window of requests in flight; one byte written at the end of
#: sixteen megabytes of nothing is not an upload.
MAX_HOLE = 1024 * 1024

#: SFTP/SCP channels still running, per session. When a connection drops,
#: asyncssh closes the channel's open handles in a task of its own, while the
#: SSH server schedules the session's end in another; nothing orders the two.
#: The session close waits on these so an interrupted upload is recorded
#: before the session is finalised, rather than whenever the race allows.
_active_transfers: dict[str, set[asyncio.Event]] = {}

_FILE_TYPES = {
    "dir": (asyncssh.FILEXFER_TYPE_DIRECTORY, stat.S_IFDIR),
    "file": (asyncssh.FILEXFER_TYPE_REGULAR, stat.S_IFREG),
    "link": (asyncssh.FILEXFER_TYPE_SYMLINK, stat.S_IFLNK),
    "char": (asyncssh.FILEXFER_TYPE_CHAR_DEVICE, stat.S_IFCHR),
    "block": (asyncssh.FILEXFER_TYPE_BLOCK_DEVICE, stat.S_IFBLK),
}


async def wait_for_transfers(session_id: str, timeout: float = 5.0) -> None:
    events = list(_active_transfers.get(session_id, ()))
    if not events:
        return
    try:
        await asyncio.wait_for(
            asyncio.gather(*(event.wait() for event in events)), timeout=timeout
        )
    except asyncio.TimeoutError:
        logger.warning("SFTP channel for %s did not exit in time", session_id)


@dataclass
class _Upload:
    """A file being written, shared by every handle open on it."""

    content: bytearray
    handles: int = 0
    dirty: bool = False
    #: How much of the start is the host's own file, being added to: what is
    #: recorded is what they added. Zero once they have changed that part.
    ours: int = 0


@dataclass
class _Handle:
    path: str
    writable: bool
    readable: bool = True
    #: Every write goes to the end, whatever offset it names.
    append: bool = False
    upload: Optional[_Upload] = field(default=None, repr=False)
    #: Length of the file when it was opened for reading.
    size: int = 0

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        """Answer asyncssh's sparse-file probe: the file is one run of data.

        An asyncssh client asks where the data and the holes are before it
        downloads, and the library's handler does that by seeking on the
        open file object. This is not a file; it says "data from here to the
        end", and nothing is ever sought on the real filesystem.
        """
        if whence == getattr(os, "SEEK_DATA", 3):
            if offset >= self.size:
                raise OSError(errno.ENXIO, "No data past the end")
            return offset
        if whence == getattr(os, "SEEK_HOLE", 4):
            return max(offset, self.size)
        return offset


# sftp-server knows eight things to say. No detail of the refusal is in them.

def _missing() -> asyncssh.SFTPError:
    return asyncssh.SFTPNoSuchFile("No such file")


def _denied() -> asyncssh.SFTPError:
    return asyncssh.SFTPPermissionDenied("Permission denied")


def _failed() -> asyncssh.SFTPError:
    return asyncssh.SFTPFailure("Failure")


class DecoySFTPServer(asyncssh.SFTPServer):
    def __init__(self, chan: asyncssh.SSHServerChannel) -> None:
        # No chroot: the base class's path mapping is never used, because no
        # method below falls through to it.
        super().__init__(chan)
        server = chan.get_connection().get_extra_info("honeypot_server")
        state = getattr(server, "state", None)
        self._session_id: Optional[str] = getattr(state, "session_id", None)
        is_root = bool(getattr(state, "is_root", False))
        username = getattr(state, "username", None) or ("root" if is_root else "user")
        self._source = "sftp" if chan.get_subsystem() == "sftp" else "scp"
        # The connection's shell state, so what is uploaded here is there
        # when a shell on the same connection looks, and the other way round.
        self._shell: ShellState = (
            shell_states.get(self._session_id) if self._session_id is not None else ShellState()
        )
        self._view = FsView(self._shell, username, is_root)
        self._home = self._shell.home if self._session_id is not None else "/root"
        #: Files being written now, and how many have been.
        self._uploads: dict[str, _Upload] = {}
        self._written = 0
        self._done = asyncio.Event()
        if self._session_id is not None:
            _active_transfers.setdefault(self._session_id, set()).add(self._done)

    # -- paths --------------------------------------------------------------

    def _path(self, raw: bytes) -> str:
        path = raw.decode("utf-8", errors="surrogateescape") or "."
        if not path.startswith("/"):
            path = posixpath.join(self._home, path)
        normalised = posixpath.normpath(path)
        return "/" if normalised.startswith("//") else normalised

    def map_path(self, path: bytes) -> bytes:  # pragma: no cover - never reached
        raise _denied()

    def reverse_map_path(self, path: bytes) -> bytes:  # pragma: no cover
        raise _denied()

    def realpath(self, path: bytes) -> bytes:
        target = self._path(path)
        # The last part need not exist; what leads to it must.
        if target != "/" and not self._view.is_dir(posixpath.dirname(target)):
            raise _missing()
        return self._view.real_path(target).encode("utf-8", errors="surrogateescape")

    def matching(self, pattern: str) -> list[str]:
        """The names a shell in the user's home would expand ``pattern`` to."""
        return self._view.glob(pattern, self._home, self._home)

    def _entry(self, path: str, follow: bool = True) -> Entry:
        entry = self._view.lookup(path, follow=follow)
        if entry is None:
            raise _missing()
        return entry

    def _change_allowed(self, path: str) -> None:
        """Whether names may be added to and taken from ``path``'s directory."""
        if path in self._shell.immutable:
            raise _denied()
        parent = posixpath.dirname(path)
        if not self._view.is_dir(parent):
            raise _missing()
        # Asked of a name that is not there, it is the directory that answers.
        if not self._view.can_write(posixpath.join(parent, " new")):
            raise _denied()

    # -- attributes ---------------------------------------------------------

    def _ids(self, database: str) -> dict[str, int]:
        """Names to numbers, from the decoy's own ``passwd`` or ``group``."""
        rows = (self._view.read(database) or b"").decode("utf-8", "replace").splitlines()
        fields = [row.split(":") for row in rows]
        return {row[0]: int(row[2]) for row in fields if len(row) > 2 and row[2].isdecimal()}

    def _entry_attrs(self, path: str, entry: Entry) -> asyncssh.SFTPAttrs:
        kind, mode_bits = _FILE_TYPES[entry.kind]
        when = int(entry.when())
        upload = self._uploads.get(path)
        return asyncssh.SFTPAttrs(
            type=kind, size=len(upload.content) if upload is not None else entry.size,
            uid=self._ids("/etc/passwd").get(entry.owner, 1000), gid=self._ids("/etc/group").get(entry.group, 1000),
            permissions=mode_bits | (entry.mode & 0o7777), atime=when, mtime=when, nlink=entry.nlink,
        )

    def stat(self, path: bytes) -> asyncssh.SFTPAttrs:
        target = self._path(path)
        return self._entry_attrs(self._view.real_path(target), self._entry(target))

    def lstat(self, path: bytes) -> asyncssh.SFTPAttrs:
        target = self._path(path)
        return self._entry_attrs(target, self._entry(target, follow=False))

    def fstat(self, file_obj: _Handle) -> asyncssh.SFTPAttrs:
        return self._entry_attrs(file_obj.path, self._entry(file_obj.path))

    def _set(self, path: str, entry: Entry, attrs: asyncssh.SFTPAttrs) -> None:
        """``chmod``, ``chown`` and ``touch``, as ``scp -p`` and ``put -p`` do."""
        if not self._view.is_root and entry.owner != self._view.username or path in self._shell.immutable:
            raise _denied()
        if attrs.size is not None:
            upload = self._uploads.get(path)
            if upload is not None and attrs.size <= len(upload.content):
                self._shell.arriving -= len(upload.content) - attrs.size
                del upload.content[attrs.size:]
                upload.dirty = True
        changed = self._shell.attributes_of(path)
        if attrs.permissions is not None:
            changed.mode = attrs.permissions & 0o7777
            file = self._shell.files.get(path)
            if file is not None:
                file.executable = bool(changed.mode & 0o111)
        if attrs.mtime is not None:
            changed.mtime = float(attrs.mtime)
        if attrs.uid is not None and attrs.gid is not None:
            if not self._view.is_root:
                raise _denied()
            names = {number: name for name, number in self._ids("/etc/passwd").items()}
            groups = {number: name for name, number in self._ids("/etc/group").items()}
            changed.owner, changed.group = names.get(attrs.uid, entry.owner), groups.get(attrs.gid, entry.group)

    def setstat(self, path: bytes, attrs: asyncssh.SFTPAttrs) -> None:
        target = self._path(path)
        self._set(self._view.real_path(target), self._entry(target), attrs)

    def lsetstat(self, path: bytes, attrs: asyncssh.SFTPAttrs) -> None:
        target = self._path(path)
        self._set(target, self._entry(target, follow=False), attrs)

    def fsetstat(self, file_obj: _Handle, attrs: asyncssh.SFTPAttrs) -> None:
        self._set(file_obj.path, self._entry(file_obj.path), attrs)

    # -- files --------------------------------------------------------------

    def open(self, path: bytes, pflags: int, attrs: asyncssh.SFTPAttrs) -> _Handle:
        target = self._view.real_path(self._path(path))
        entry = self._view.lookup(target)
        readable = bool(pflags & asyncssh.FXF_READ)
        if not pflags & (asyncssh.FXF_WRITE | asyncssh.FXF_APPEND):
            if entry is None:
                raise _missing()
            if not self._view.can_read(entry) or entry.kind == "block":
                raise _denied()
            size = 0 if entry.kind == "dir" else len(self._view.read(target) or b"")
            return _Handle(target, writable=False, size=size)
        return self._open_to_write(target, entry, pflags, readable, attrs)

    def _open_to_write(self, target: str, entry: Optional[Entry], pflags: int, readable: bool,
                       attrs: asyncssh.SFTPAttrs) -> _Handle:
        if entry is None and not pflags & asyncssh.FXF_CREAT:
            raise _missing()
        if entry is not None and (entry.kind == "dir" or pflags & asyncssh.FXF_CREAT and pflags & asyncssh.FXF_EXCL):
            raise _failed()
        if entry is None and not self._view.is_dir(posixpath.dirname(target)):
            raise _missing()
        if too_long(target):
            raise asyncssh.SFTPBadMessage("Bad message")  # ENAMETOOLONG
        if not self._view.can_write(target) or target in self._shell.immutable:
            raise _denied()
        append = bool(pflags & asyncssh.FXF_APPEND)
        if entry is not None and entry.kind != "file":
            # /dev/null and its like take anything and keep nothing.
            return _Handle(target, writable=True, readable=readable)
        if sum(upload.handles for upload in self._uploads.values()) >= MAX_OPEN_FILES:
            raise _failed()

        upload = self._uploads.get(target)
        if upload is None:
            upload = _Upload(bytearray())
            if entry is not None and not pflags & asyncssh.FXF_TRUNC:
                held = self._view.read(target, MAX_FILE_BYTES) or b""
                if not self._shell.room_for(len(held)):
                    raise _failed()
                upload.content = bytearray(held)
                upload.ours = 0 if self._shell.is_theirs(target) else len(held)
                self._shell.arriving += len(held)
        elif pflags & asyncssh.FXF_TRUNC:
            self._shell.arriving -= len(upload.content)
            upload.content.clear()
        if entry is None or pflags & asyncssh.FXF_TRUNC:
            # Created, or emptied, as it is opened: `ls` elsewhere shows it.
            if not self._shell.write_content(target, b"", False, self._source):
                raise _failed()
        if entry is None:
            mode = (0o666 if attrs.permissions is None else attrs.permissions & 0o777) & ~0o022
            file = self._shell.files.get(target)
            if file is not None:
                file.executable = bool(mode & 0o111)
            if mode not in (0o644, 0o755):
                self._shell.attributes_of(target).mode = mode
        self._uploads[target] = upload
        upload.handles += 1
        return _Handle(target, writable=True, readable=readable, append=append, upload=upload)

    def read(self, file_obj: _Handle, offset: int, size: int) -> bytes:
        if not file_obj.readable:
            raise _missing()  # EBADF, which sftp-server reports so
        if self._view.is_dir(file_obj.path):
            raise _failed()
        if file_obj.upload is not None:
            return bytes(file_obj.upload.content[offset:offset + size])
        return bytes((self._view.read(file_obj.path) or b"")[offset:offset + size])

    def write(self, file_obj: _Handle, offset: int, data: bytes) -> int:
        if not file_obj.writable:
            raise _missing()
        upload = file_obj.upload
        if upload is None:
            return len(data)
        content = upload.content
        if file_obj.append:
            offset = len(content)
        end = offset + len(data)
        growth = max(0, end - len(content))
        if end > MAX_FILE_BYTES or offset - len(content) > MAX_HOLE or not self._shell.room_for(growth):
            raise _failed()
        if offset > len(content):
            content.extend(bytes(offset - len(content)))
        content[offset:end] = data
        if offset < upload.ours:
            upload.ours = 0
        self._shell.arriving += growth
        upload.dirty = True
        return len(data)

    async def close(self, file_obj: _Handle) -> None:
        upload, file_obj.upload = file_obj.upload, None
        if upload is None:
            return
        upload.handles -= 1
        content = bytes(upload.content)
        dirty, upload.dirty = upload.dirty, False
        path = file_obj.path
        if upload.handles <= 0:
            self._shell.arriving -= len(content)
            if self._uploads.get(path) is upload:
                del self._uploads[path]
        if not dirty or self._session_id is None:
            return
        self._written += 1
        # In the shell's filesystem first, so that a command on the same
        # connection finds it, and marked so that the end of the session does
        # not record the same bytes a second time.
        if self._shell.write_content(path, content, False, self._source):
            self._shell.recorded[path] = content_mark(content)
        added = content[upload.ours:]
        if added:
            await session_manager.record_file_upload(
                self._session_id,
                posixpath.basename(path) or path,
                added,
                remote_path=path,
                source=self._source,
            )

    def fsync(self, file_obj: _Handle) -> None:
        return None

    # -- directories --------------------------------------------------------

    def scandir(self, path: bytes) -> AsyncIterator[asyncssh.SFTPName]:
        # Refused as the directory is opened, not when it is first read.
        directory = self._path(path)
        entry = self._entry(directory)
        if entry.kind != "dir":
            raise _missing()  # ENOTDIR
        if not self._view.can_list(entry):
            raise _denied()
        return self._listing(directory)

    async def _listing(self, directory: str) -> AsyncIterator[asyncssh.SFTPName]:
        parent = posixpath.dirname(directory)
        # Attributes of links themselves, as readdir and lstat give them.
        listed = [(".", directory, self._entry(directory)), ("..", parent, self._entry(parent))]
        listed += [(name, posixpath.join(directory, name), entry) for name, entry in self._view.listdir(directory)]
        for name, full, entry in listed:
            found = asyncssh.SFTPName(name.encode("utf-8", "surrogateescape"), b"", self._entry_attrs(full, entry))
            found.longname = self._long(name, found.attrs, entry)
            yield found

    @staticmethod
    def _long(name: str, attrs: asyncssh.SFTPAttrs, entry: Entry) -> bytes:
        """The line ``ls -l`` shows, as the server words it."""
        then = time.gmtime(attrs.mtime)
        recent = 0 <= time.time() - attrs.mtime < 365 * 24 * 60 * 60 / 2
        when = time.strftime("%b %e %H:%M" if recent else "%b %e  %Y", then)
        text = (f"{stat.filemode(attrs.permissions)} {attrs.nlink:4d} {entry.owner:<8s} {entry.group:<8s} "
                f"{attrs.size:8d} {when} {name}")
        return text.encode("utf-8", "surrogateescape")

    def mkdir(self, path: bytes, attrs: asyncssh.SFTPAttrs) -> None:
        target = self._path(path)
        if self._view.exists(target):
            raise _failed()
        self._change_allowed(target)
        if not self._shell.add_dir(target):
            raise _failed()
        if attrs.permissions is not None and attrs.permissions & 0o777 & ~0o022 != 0o755:
            self._shell.attributes_of(target).mode = attrs.permissions & 0o777 & ~0o022

    def rmdir(self, path: bytes) -> None:
        target = self._path(path)
        if self._entry(target, follow=False).kind != "dir":
            raise _missing()  # ENOTDIR
        self._change_allowed(target)
        if self._view.listdir(target):
            raise _failed()
        self._shell.remove_path(target, False)

    def remove(self, path: bytes) -> None:
        # The content was already recorded when it was closed; removing it
        # here changes what the attacker sees, not what was captured.
        target = self._path(path)
        if self._entry(target, follow=False).kind == "dir":
            raise _failed()
        self._change_allowed(target)
        self._shell.remove_path(target, False)

    def rename(self, oldpath: bytes, newpath: bytes) -> None:
        if self._view.lookup(self._path(newpath), follow=False) is not None:
            self._entry(self._path(oldpath), follow=False)
            raise _failed()
        self.posix_rename(oldpath, newpath)

    def posix_rename(self, oldpath: bytes, newpath: bytes) -> None:
        old, new = self._path(oldpath), self._path(newpath)
        entry = self._entry(old, follow=False)
        self._change_allowed(old)
        self._change_allowed(new)
        if self._view.is_dir(new) != (entry.kind == "dir") and self._view.exists(new):
            raise _failed()
        moved = self._shell.recorded.get(old)
        self._view.rename(old, new, self._source)
        # The same bytes under another name were recorded under the first.
        if moved is not None and new in self._shell.contents:
            self._shell.recorded[new] = moved
        if old in self._uploads:
            self._uploads[new] = self._uploads.pop(old)

    def readlink(self, path: bytes) -> bytes:
        entry = self._entry(self._path(path), follow=False)
        if entry.kind != "link":
            raise asyncssh.SFTPBadMessage("Bad message")
        return entry.target.encode("utf-8", "surrogateescape")

    def symlink(self, oldpath: bytes, newpath: bytes) -> None:
        target = self._path(newpath)
        if self._view.lookup(target, follow=False) is not None:
            raise _failed()
        self._change_allowed(target)
        # A name in the decoy's tree pointing at another: what it leads to is
        # looked up there too.
        self._shell.add_link(target, oldpath.decode("utf-8", "surrogateescape"))

    def link(self, oldpath: bytes, newpath: bytes) -> None:
        old, new = self._path(oldpath), self._path(newpath)
        entry = self._entry(old, follow=False)
        if entry.kind == "dir":
            raise _denied()
        if self._view.lookup(new, follow=False) is not None:
            raise _failed()
        self._change_allowed(new)
        self._view.copy_file(old, new, entry, self._source)
        self._shell.attributes_of(new).mtime = entry.when()
        if old in self._shell.recorded:
            self._shell.recorded[new] = self._shell.recorded[old]

    def statvfs(self, path: bytes) -> asyncssh.SFTPVFSAttrs:
        self._entry(self._path(path))
        host = self._view.vfs.identity
        total, free = host.disk_total_kb // 4, (host.disk_total_kb - host.disk_used_kb) // 4
        # ext4 keeps five percent back for root.
        inodes = host.disk_total_kb // 8 // 8192 * 8192
        return asyncssh.SFTPVFSAttrs(
            bsize=4096, frsize=4096, blocks=total, bfree=free, bavail=free - total // 20,
            files=inodes, ffree=inodes - 71_000 - total % 5000, favail=inodes - 71_000 - total % 5000,
            fsid=host.disk_total_kb, flags=0, namemax=255,
        )

    def fstatvfs(self, file_obj: _Handle) -> asyncssh.SFTPVFSAttrs:
        return self.statvfs(file_obj.path.encode("utf-8", "surrogateescape"))

    # -- refused ------------------------------------------------------------
    # Later versions of the protocol, which the server never agrees to speak.

    def open56(self, path: bytes, desired_access: int, flags: int, attrs):
        raise asyncssh.SFTPOpUnsupported("Operation unsupported")

    def lock(self, file_obj: _Handle, offset: int, length: int, flags: int) -> None:
        raise asyncssh.SFTPOpUnsupported("Operation unsupported")

    def unlock(self, file_obj: _Handle, offset: int, length: int) -> None:
        raise asyncssh.SFTPOpUnsupported("Operation unsupported")

    async def exit(self) -> None:
        try:
            if self._session_id is not None:
                await session_manager.record_network_event(
                    self._session_id,
                    "ssh_file_transfer",
                    {"mode": self._source, "files": self._written},
                )
        finally:
            # What is left of uploads that were never closed.
            self._shell.arriving -= sum(len(upload.content) for upload in self._uploads.values())
            self._uploads.clear()
            if self._source == "sftp":
                # asyncssh closes the channel without a word, and a client
                # that is told nothing of how it went reports a failure.
                with contextlib.suppress(OSError, asyncssh.Error):
                    self.channel.exit(0)
            self._done.set()
            waiting = _active_transfers.get(self._session_id or "", set())
            waiting.discard(self._done)
            if not waiting:
                _active_transfers.pop(self._session_id or "", None)
