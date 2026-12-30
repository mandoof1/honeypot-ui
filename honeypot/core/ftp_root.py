"""What the FTP server serves: ``/srv/ftp`` on the host the shell shows.

The files are the deployment's own, the same in ``ls /srv/ftp`` and over FTP,
and an address changes them on its own machine (honeypot/core/returning.py):
a file uploaded here can be run in a shell, one written there downloaded.
"""

from __future__ import annotations

import hashlib
import posixpath
import random
import time
from typing import Optional

from honeypot.core.honeytokens import get_honeytokens
from honeypot.core.identity import get_identity

ROOT = "/srv/ftp"
#: The longest path a client may use.
MAX_PATH = 1024
#: The most of a file kept to be fetched again.
MAX_FILE = 64 * 1024 * 1024

#: The files every client finds, before it changes anything.
BASE = {
    "/": ["pub", "incoming", "readme.txt", "config.bak"],
    "/pub": ["documents", "software", "files"],
    "/pub/documents": ["report.pdf", "notes.txt", "data.csv"],
    "/pub/software": ["update.exe", "patch.zip", "installer.msi"],
    "/pub/files": ["backup.tar.gz", "database.sql", "logs.zip"],
    "/incoming": [],
}

#: Leading bytes for the generated files, so each is the type its name says.
_MAGIC = {
    "pdf": b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n",
    "zip": b"PK\x03\x04\x14\x00\x00\x00\x08\x00",
    "gz": b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03",
    "exe": b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00",
    "msi": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
}
_TEXT_EXTENSIONS = ("txt", "csv", "sql")
_WORDS = (
    "backup", "nightly", "transfer", "completed", "archive", "rotated",
    "report", "pending", "checked", "mirror", "updated", "invoice",
    "queue", "export", "window", "verified",
)


def stable_meta(name: str) -> tuple[int, float]:
    """A size and mtime for a listed file, stable for its name on this host.

    Derived from the host identity's seed, so LIST, SIZE, MDTM and what RETR
    sends agree with one another and do not change between two calls. The
    time is anchored to the machine's boot time, not to now: counted back
    from the present it moved with every call, so two MDTMs a second apart
    disagreed.
    """
    identity = get_identity()
    digest = hashlib.sha256(f"{identity.seed}:{name}".encode()).digest()
    if name.endswith("config.bak"):
        # The planted configuration backup: its size is the file's own.
        size = len(get_honeytokens().config_backup().encode())
    else:
        size = 180 + int.from_bytes(digest[:4], "big") % 240_000
    # Between ~30 and ~400 days before boot, stable per name.
    age = 30 * 86400 + int.from_bytes(digest[4:8], "big") % (370 * 86400)
    return size, float(int(identity.boot_time) - age)


def file_content(path: str) -> bytes:
    """The bytes of a deployment file: always the same, and exactly as many
    as SIZE and LIST report.

    RETR used to send a random number of random bytes, a different file on
    every download and never the size just listed.
    """
    if path.endswith("config.bak"):
        return get_honeytokens().config_backup().encode()
    size, _ = stable_meta(path)
    seed = f"{get_identity().seed}:{path}"
    extension = path.rsplit(".", 1)[-1].lower()
    if extension in _TEXT_EXTENSIONS:
        rng = random.Random(seed)
        lines: list[str] = []
        length = 0
        while length < size:
            if extension == "csv":
                line = f"{rng.randint(1000, 99999)},2024-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d},{rng.randint(1, 90000) / 100:.2f}"
            elif extension == "sql":
                line = f"INSERT INTO records VALUES ({rng.randint(1, 999999)}, '{rng.choice(_WORDS)}', {rng.randint(0, 9999)});"
            else:
                line = " ".join(rng.choice(_WORDS) for _ in range(rng.randint(4, 11)))
            lines.append(line)
            length += len(line) + 1
        return ("\n".join(lines)[: size - 1] + "\n").encode()
    magic = _MAGIC.get(extension, b"")
    return (magic + hashlib.shake_256(seed.encode()).digest(size))[:size]


class FtpTree:
    """The files as one client sees them, in the terms FTP has for them.

    Paths are the client's, who is shut into :data:`ROOT` and sees it as
    ``/``. A link that leads out of it leads nowhere.
    """

    def __init__(self, session_id: Optional[str] = None, address: str = "", username: str = "ftp") -> None:
        from honeypot.core.returning import returning
        from honeypot.core.shell_state import ShellState, shell_states
        from honeypot.core.vfs import FsView

        self._shell = ShellState() if session_id is None else shell_states.get(session_id)
        shell = self._shell
        shell.username, shell.client_ip, shell.service, shell.seated = username, address, "ftp", False
        if address:
            returning.restore(shell, address)
        self._view = FsView(shell, "root", True)
        #: Uploads too large to keep in memory: their digests, by path.
        self._captured: dict[str, str] = {}

    def _at(self, path: str) -> str:
        return (ROOT + posixpath.normpath("/" + path)).rstrip("/").replace("//", "/")

    def entry(self, path: str):
        """The file or directory at a path, or None."""
        if len(path) > MAX_PATH or "\0" in path:
            return None
        there = self._view.real_path(self._at(path))
        if there != ROOT and not there.startswith(ROOT + "/"):
            return None
        found = self._view.lookup(there)
        return found if found is not None and found.kind in ("dir", "file") else None

    def is_dir(self, path: str) -> bool:
        found = self.entry(path)
        return found is not None and found.kind == "dir"

    def exists(self, path: str) -> bool:
        return self.entry(path) is not None

    def is_file(self, path: str) -> bool:
        found = self.entry(path)
        return found is not None and found.kind == "file"

    def children(self, path: str) -> list:
        """(name, entry) for each entry of a directory, by name, as both
        servers list."""
        names = [name for name, _entry in self._view.listdir(self._view.real_path(self._at(path)))]
        found = ((name, self.entry(posixpath.join(path, name))) for name in names)
        return [(name, entry) for name, entry in found if entry is not None]

    def _new(self, path: str) -> bool:
        """Whether something may be made at a path."""
        return len(path) <= MAX_PATH and "\0" not in path and self.is_dir(posixpath.dirname(path)) and all(
            len(name.encode("utf-8", "surrogateescape")) <= 255 for name in path.split("/"))

    def mkdir(self, path: str) -> bool:
        return not self.exists(path) and self._new(path) and self._shell.add_dir(self._at(path))

    def rmdir(self, path: str) -> str:
        """"ok", "missing" or "not_empty"."""
        if path == "/" or not self.is_dir(path):
            return "missing"
        if self._view.listdir(self._at(path)):
            return "not_empty"
        self._shell.remove_path(self._at(path), False)
        return "ok"

    def delete(self, path: str) -> bool:
        if not self.is_file(path):
            return False
        self._captured.pop(path, None)
        self._shell.remove_path(self._at(path), False)
        return True

    def read(self, path: str) -> Optional[bytes]:
        """A file's bytes, or None for one that was too large to keep."""
        found = self.entry(path)
        if found is None or found.kind != "file" or path in self._captured:
            return None
        return self._view.read(self._view.real_path(self._at(path)), MAX_FILE)

    def captured(self, path: str) -> Optional[str]:
        return self._captured.get(path)

    def put(self, path: str, content: bytes, digest: Optional[str] = None) -> bool:
        """An upload, recorded already under ``digest``."""
        from honeypot.core.shell_state import DroppedFile, content_mark

        if self.is_dir(path) or not self._new(path):
            return False
        there = self._at(path)
        self._captured.pop(path, None)
        if self._shell.write_content(there, content, False, "ftp"):
            self._shell.recorded[there] = content_mark(content)
        elif digest is not None:
            self._shell.add_file(there, DroppedFile(posixpath.basename(path), len(content)))
            self._captured[path] = digest
        else:
            return False
        self._shell.attributes_of(there).mtime = float(int(time.time()))
        return True

    def rename(self, source: str, target: str) -> bool:
        if source == "/" or not self.exists(source) or not self._new(target) or self.is_dir(target):
            return False
        if target == source or target.startswith(source + "/"):
            return target == source
        old, new = self._at(source), self._at(target)
        moved = self._shell.recorded.get(old)
        self._view.rename(old, new, "ftp")
        if moved is not None and new in self._shell.contents:
            self._shell.recorded[new] = moved
        if source in self._captured:
            self._captured[target] = self._captured.pop(source)
        return True
