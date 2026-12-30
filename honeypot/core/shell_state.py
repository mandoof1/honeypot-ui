"""Per-session shell state for the SSH emulator.

Every emulated command was previously answered from a dictionary rebuilt on
each call, so the shell had no memory: ``cd /tmp`` printed nothing and changed
nothing, and a file an attacker downloaded did not exist a command later. An
attacker who checks — and a dropper script that checks by running the thing it
just fetched — sees the emulation immediately.

This holds the small amount of state that makes a session self-consistent: the
working directory, and the files the attacker believes they created. Nothing
here touches the real filesystem.

Files written through the shell — ``echo -ne … >> .s``, ``base64 -d > x``,
heredocs — also keep their *content*, assembled across commands, because that
content is the payload. It lives only in memory until the session closes, when
it is handed to the session manager as a captured upload.

The seeded filesystem every session starts from is in ``core/vfs.py``; what is
here is laid over it by ``FsView``.
"""

from __future__ import annotations

import hashlib
import posixpath
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Callable, Optional

from honeypot.core.colour import default_prompt
from honeypot.core.machine import Machine
from honeypot.core.shell_syntax import resolve_path  # noqa: F401 - imported from here by callers

if TYPE_CHECKING:
    from honeypot.core.jobs import Job
    from honeypot.core.returning import Left

#: Sessions tracked at once. A honeypot under a mass scan opens and abandons
#: connections continuously, so this is bounded and evicted oldest-first.
MAX_TRACKED_SESSIONS = 2048

#: Files remembered per session. A dropper writes a handful; anything writing
#: thousands is trying to exhaust memory rather than attack the host.
MAX_FILES_PER_SESSION = 2048

#: Directories one session may create, or paths it may remove or change.
MAX_DIRS_PER_SESSION = 4096

#: What all those names may come to. A path may have four thousand letters.
MAX_NAME_BYTES = 2 * 1024 * 1024

#: Content retained for one written file, and for all of a session's files.
#: An echoloader assembles a binary of a few hundred kilobytes; these bounds
#: are well above that and well below what would let one session exhaust the
#: engine's memory.
MAX_CONTENT_PER_FILE = 16 * 1024 * 1024
MAX_CONTENT_PER_SESSION = 64 * 1024 * 1024

#: The same for every session together. Once it is reached a session may
#: still keep RESERVED_PER_SESSION, so that one visitor filling the disk
#: does not cost the next one's payload.
MAX_CONTENT_EVERYWHERE = 256 * 1024 * 1024
RESERVED_PER_SESSION = 1024 * 1024

#: Earlier versions of files, and contents never written, held until the line
#: that made them ends and they are handed over: in number, and in bytes.
MAX_KEPT = 256
MAX_KEPT_BYTES = 24 * 1024 * 1024
#: Versions of one file worth handing over, beside any that is a program. A
#: counter in a loop makes thousands.
MAX_VERSIONS = 8

#: ``history`` keeps this many lines, each cut to this length. Uncut, five
#: hundred 256 KiB command lines sat in memory for the life of the session
#: and came back in full every time the attacker typed ``history``.
MAX_HISTORY_LINES = 500
MAX_HISTORY_LINE_CHARS = 1024


#: The method recorded for text the emulator itself wrote to a file, as in
#: ``ps aux > /tmp/p``. Nothing written only this way is evidence.
OWN_OUTPUT = "output"


def looks_runnable(content: bytes) -> bool:
    """Whether the first bytes are a program's, a script's or an archive's."""
    return bytes(content[:4]).startswith(
        (b"\x7fELF", b"#!", b"MZ", b"\x1f\x8b", b"PK\x03\x04", b"BZh", b"\xfd7zX", b"UPX!", b"\xca\xfe\xba\xbe", b"<?ph"))


def content_mark(content: bytes) -> str:
    """What tells one version of a file from another."""
    return hashlib.sha256(content).hexdigest()


@dataclass
class DroppedFile:
    """A file the attacker believes they put on the box."""

    name: str
    size: int
    executable: bool = False
    source_url: str | None = None
    #: What it was first saved as, which may say what kind of file it is.
    saved_as: str = ""
    created_at: float = field(default_factory=time.time)
    #: The host's own program this is a copy of. Bots copy busybox to a name
    #: of their choosing, and move ``wget`` out of a rival's reach.
    program: str | None = None
    #: Where a symbolic link points; ``ln -sf /dev/null .bash_history``.
    link: str | None = None
    #: A named pipe, from ``mkfifo``.
    fifo: bool = False


@dataclass
class Attributes:
    """What ``chmod``, ``chown`` and ``touch`` changed about one path."""

    mode: int | None = None
    owner: str | None = None
    group: str | None = None
    mtime: float | None = None


#: The ones Ubuntu's ``.bashrc`` defines, which only an interactive bash reads.
STOCK_ALIASES = {
    "egrep": "egrep --color=auto", "fgrep": "fgrep --color=auto", "grep": "grep --color=auto",
    "l": "ls -CF", "la": "ls -A", "ll": "ls -alF", "ls": "ls --color=auto",
}


@dataclass
class Held:
    """What the changes to one machine take up."""

    content: int = 0
    names: int = 0


@dataclass
class ShellState:
    """What one SSH session thinks the machine looks like."""

    cwd: str = "/home/user"
    files: dict[str, DroppedFile] = field(default_factory=dict)
    last_used: float = field(default_factory=time.time)
    #: The logged-in user's home, so ``~`` and the prompt agree with the
    #: account that authenticated rather than always meaning /home/user.
    home: str = "/home/user"
    #: Directories the attacker created with mkdir, so ``mkdir d && cd d``
    #: works; and paths they removed, so the seeded tree stops showing them.
    dirs: set[str] = field(default_factory=set)
    dir_times: dict[str, float] = field(default_factory=dict)
    removed: set[str] = field(default_factory=set)
    previous_cwd: str | None = None
    #: Command lines in order, for ``history``.
    history: list[str] = field(default_factory=list)
    #: Exit status of the last command, for ``$?``.
    last_status: int = 0
    #: Environment the attacker exported this session, and every shell
    #: variable they set (``X=1`` sets a variable without exporting it).
    env: dict[str, str] = field(default_factory=dict)
    variables: dict[str, str] = field(default_factory=dict)
    #: Bytes written through the shell, by path.
    contents: dict[str, bytearray] = field(default_factory=dict)
    #: How each path's bytes arrived — echo, base64, heredoc — in order.
    methods: dict[str, list[str]] = field(default_factory=dict)
    #: Paths whose content is already in the session record, with the length
    #: it had then: an SFTP upload is recorded when its handle closes, and a
    #: file restored for a returning source was recorded by an earlier
    #: session. Neither is recorded again unless it has changed since.
    recorded: dict[str, str] = field(default_factory=dict)
    #: What the attacker wrote and then deleted or wrote over: (path,
    #: content, methods). Loaders tidy up after themselves — write, run,
    #: ``rm`` — so by the time the session closes the file is usually gone.
    kept: list[tuple[str, bytes, list[str]]] = field(default_factory=list)
    #: The marks of everything ever in ``kept``, how many versions of each
    #: path that makes, and how many more there was no room for.
    handed: set[tuple[str, str]] = field(default_factory=set)
    versions: dict[str, int] = field(default_factory=dict)
    lost: int = 0
    #: Bytes in ``contents`` and in the names of files and directories, which
    #: every shell on one machine counts together, and bytes still arriving
    #: over SFTP or as the input of a command, which count against the same
    #: limits.
    held: Held = field(default_factory=lambda: Held())
    arriving: int = 0
    #: The machine the shell is on, by the address it belongs to; see
    #: :meth:`join`. And the files this session wrote, whose content is its
    #: evidence and not that of another shell on the same machine.
    place: str = ""
    mine: set[str] = field(default_factory=set)
    #: The number of its terminal, and what closes its connection.
    pts: int = 0
    #: Whether it has one: `ssh host 'command'` does not.
    seated: bool = True
    #: What ``stty`` has changed of that terminal.
    terminal_modes: dict[str, bool] = field(default_factory=dict)
    terminal_characters: dict[str, str] = field(default_factory=dict)
    #: What let it in: a login, or the FTP server.
    service: str = "login"
    #: The command it was started for, when it is not a login shell.
    asked: str = ""
    hang_up: Optional[Callable[[], None]] = None
    #: Who the shell belongs to and where they came from, for ``w``, ``who``,
    #: ``ps`` and the socket tables.
    username: str = "root"
    client_ip: str = ""
    client_port: int = 0
    login_time: float = field(default_factory=time.time)
    #: The login before this one, as the greeting told it: when, from where.
    login_before: tuple[float, str] = (0.0, "")
    #: Process id of the session's shell, stable for its lifetime.
    pid: int = 0
    #: Nested shells started with a bare ``bash`` or ``sh``, innermost last;
    #: ``exit`` leaves one of these before it ends the session.
    nested: list[str] = field(default_factory=list)
    #: Process ids of the scripts and ``sh -c`` running now, innermost last.
    scripts: list[int] = field(default_factory=list)
    nested_lines: int = 0
    #: What each nested shell was started from, put back when it is left,
    #: with who it runs as when that is somebody else: ``su - ubuntu``.
    outside: list[tuple] = field(default_factory=list)
    #: What each of them says as it is left.
    farewells: list[str] = field(default_factory=list)
    umask: str = "0022"
    #: Files made immutable with ``chattr +i``, which loaders do to the key
    #: they leave behind and to each other's.
    immutable: set[str] = field(default_factory=set)
    #: And those that may only grow, after ``chattr +a``.
    append_only: set[str] = field(default_factory=set)
    #: Modes, owners and times set by hand, on their files and the host's.
    attributes: dict[str, Attributes] = field(default_factory=dict)
    #: Variables of the starting environment they have unset.
    unset: set[str] = field(default_factory=set)
    aliases: dict[str, str] = field(default_factory=dict)
    #: The client's terminal, "" when it has none, and its size.
    term: str = ""
    size: tuple[int, int] = (80, 24)
    #: Whether the last thing said was that jobs are stopped.
    warned: bool = False
    #: Programs that have just been given the right password.
    proven: set[str] = field(default_factory=set)
    #: Whether an interactive bash has read its ``.bashrc``.
    styled: bool = False
    #: ``set -e``, ``-x`` and ``pipefail`` of the login shell.
    options: set[str] = field(default_factory=set)
    #: Status of each stage of the last pipeline, for ``PIPESTATUS``.
    pipe_statuses: list[int] = field(default_factory=lambda: [0])
    #: Detached ``screen`` and ``tmux`` sessions: (pid, name).
    sessions: list[tuple[int, str]] = field(default_factory=list)
    #: Writes the capture layer read off the line about to be emulated. The
    #: emulator makes each one as it gets there (``claim``), with the bytes
    #: captured, so that ``cat f; > f`` shows the file before it was emptied.
    pending: list = field(default_factory=list)
    #: What a line carried and never wrote, by path: the fallback after an
    #: ``||`` that was not needed. Evidence, but not on the disk they see.
    unrun: dict[str, tuple[bytearray, list[str]]] = field(default_factory=dict)
    #: When ``$SECONDS`` was 0, once it has been set.
    counting: float = 0.0
    readonly: set[str] = field(default_factory=set)
    #: ``declare -i``, ``-l`` and ``-u``: variable to those letters.
    kinds: dict[str, str] = field(default_factory=dict)
    #: ``pushd``: the directories below the current one, nearest first.
    stack: list[str] = field(default_factory=list)
    #: ``getopts``: the word it is in, and how far into it.
    option_at: tuple[int, int] = (1, 1)
    #: Programs run by name, for ``hash``.
    hashed: dict[str, int] = field(default_factory=dict)
    #: ``<(…)``: what each ``/dev/fd/N`` holds, and the fetch it came from.
    fds: dict[str, tuple[bytes, object]] = field(default_factory=dict)
    #: ``exec 3< f``: what is left to read on a descriptor.
    sources: dict[int, bytes] = field(default_factory=dict)
    #: Functions defined this session, by name.
    functions: dict = field(default_factory=dict)
    #: Where ``exec >file`` pointed the shell's own descriptors.
    sinks: dict = field(default_factory=dict)
    #: What they have done to the running machine: services, name, firewall.
    machine: Machine = field(default_factory=Machine)
    #: What runs in the background or was stopped; see :mod:`.jobs`.
    jobs: list["Job"] = field(default_factory=list)
    #: The process id of the last one started, which is ``$!``.
    last_job: int = 0
    #: How jobs no longer listed ended: process id to exit status.
    ended: dict[int, int] = field(default_factory=dict)
    #: What the machine was found as, when this visitor had left something;
    #: see :mod:`.returning`. Passwords set this session, by account, and
    #: whether the machine is to start again once the session is over.
    restored: Optional["Left"] = None
    passwords: dict[str, str] = field(default_factory=dict)
    rebooting: bool = False
    #: How many lines of ``history`` came from the file kept in the home.
    recalled: int = 0
    #: Where archives that were never fetched have been unpacked, and their
    #: addresses; see ``FsView.appear``.
    unpacked: dict[str, str] = field(default_factory=dict)
    #: Files begun by appending to one the host ships: ``contents`` holds only
    #: what was added, and whoever reads the file sees both.
    extends: set[str] = field(default_factory=set)

    #: What belongs to the machine and not to the shell.
    SHARED = ("files", "dirs", "dir_times", "removed", "contents", "methods", "recorded", "extends", "immutable", "append_only", "attributes",
              "machine", "sessions", "held")

    @property
    def stored(self) -> int:
        return self.held.content

    @stored.setter
    def stored(self, size: int) -> None:
        self.held.content = size

    @property
    def tty(self) -> str:
        return f"pts/{self.pts}"

    @property
    def seat(self) -> str:
        """The terminal of what it runs, as ``ps`` shows it."""
        return self.tty if self.seated else "?"

    def join(self, other: "ShellState") -> None:
        """Share a machine with another open shell on it.

        What either changes is there for the other at once, as on any host:
        a tool copied over from a second window, a service stopped in one.
        """
        for name in self.SHARED:
            setattr(self, name, getattr(other, name))

    def begin(self, name: str, is_root: bool) -> None:
        """What a shell on a terminal sets up for itself as it starts."""
        self.aliases = {}
        if name.startswith("busybox "):
            self.variables["PS1"] = self.env.get("PS1") or ("\\w # " if is_root else "\\w $ ")
            return
        if name.lstrip("-") in ("sh", "dash"):
            self.variables["PS1"] = self.env.get("PS1") or ("# " if is_root else "$ ")
            return
        self.styled = True
        self.aliases = dict(STOCK_ALIASES)
        self.variables["PS1"] = default_prompt(self.term, is_root)

    def enter(self, name: str, username: str = "", home: str = "") -> None:
        """Start a shell inside this one, as ``username`` when that is given.

        ``home`` is where a login shell starts.
        """
        if len(self.nested) >= 8:
            return
        self.nested.append(name)
        plain = name.lstrip("-") in ("sh", "dash") or name.startswith("busybox ")
        self.farewells.append("" if plain else "logout\n" if name.startswith("-") else "exit\n")
        self.nested_lines = 0
        self.outside.append((
            username, self.cwd, self.previous_cwd, dict(self.variables), dict(self.env), dict(self.aliases),
            dict(self.functions), set(self.options), set(self.readonly), dict(self.sinks), self.umask, dict(self.kinds)))
        # A new shell has the environment, not the variables.
        self.variables = {k: v for k, v in self.variables.items() if k in self.env}
        self.functions, self.options, self.readonly, self.kinds = {}, set(), set(), {}
        if home:
            self.cwd = home
        if self.term:
            self.begin(name, self.acting(self.username, self.username == "root")[1])

    def holds_back(self) -> bool:
        """Whether an ``exit`` only warns, as the first one does over stopped jobs."""
        self.warned = not self.warned and any(job.stopped is not None for job in self.jobs)
        return self.warned

    def leave(self) -> Optional[str]:
        """Leave the innermost nested shell: what it says, None if there is none."""
        if not self.nested:
            return None
        self.nested.pop()
        farewell = self.farewells.pop() if self.farewells else "exit\n"
        if self.outside:
            (_who, self.cwd, self.previous_cwd, self.variables, self.env, self.aliases, self.functions, self.options,
             self.readonly, self.sinks, self.umask, self.kinds) = self.outside.pop()
        return farewell

    def acting(self, username: str, is_root: bool) -> tuple[str, bool]:
        """Who the shell in front runs as; ``username`` is who logged in."""
        for name, *_rest in reversed(self.outside):
            if name:
                return name, name == "root"
        return username, is_root

    @property
    def front_pid(self) -> int:
        """The process id of the innermost shell."""
        return self.pid + 9 * len(self.nested)

    @property
    def asking_pid(self) -> int:
        """That of the shell that runs the command: a script has its own."""
        return self.scripts[-1] if self.scripts else self.front_pid

    def is_fixed(self, path: str) -> bool:
        """Whether ``chattr`` keeps it from being replaced or removed."""
        return path in self.immutable or path in self.append_only

    def fork(self) -> int:
        """The process id of a program that is run and waited for."""
        self.machine.newest = self.spawn()
        return self.machine.newest

    def spawn(self) -> int:
        """A process id for something started now, above every earlier one."""
        last = self.last_pid
        return last + 3 + (last * 7 + len(self.history)) % 29

    @property
    def last_pid(self) -> int:
        """The highest process id anything of theirs has had."""
        machine = self.machine
        return max([self.front_pid, self.last_job, *(p.pid for p, _when, _unit in machine.launched),
                    *(pid for pid, _name in self.sessions if pid), machine.newest])

    def note_append(self, path: str, append: bool, fs) -> None:
        """Before a write: remember whether it adds to a file already there."""
        if not append:
            self.extends.discard(path)
        elif path not in self.contents and path not in self.files:
            entry = fs.lookup(path)
            if entry is not None and entry.kind == "file" and not entry.session:
                self.extends.add(path)

    def _masked(self, path: str, mode: int) -> None:
        """Give something new the mode the session's ``umask`` leaves it."""
        if self.umask != "0022" and path not in self.attributes:
            self.attributes_of(path).mode = mode & ~int(self.umask, 8)

    def _stirred(self, path: str) -> None:
        """A name came or went, which is when its directory was last changed."""
        parent = posixpath.dirname(path)
        if parent in self.dir_times or len(self.dir_times) < 2 * MAX_DIRS_PER_SESSION:
            self.dir_times[parent] = time.time()

    def _name_fits(self, path: str) -> bool:
        """Whether there is room for one more name: thousands of the longest
        ones take more memory than what is in the files."""
        if self.held.names + len(path) > MAX_NAME_BYTES:
            return False
        self.held.names += len(path)
        return True

    def _is_back(self, path: str) -> None:
        """Something was made where something had been removed."""
        if path in self.removed:
            self.removed.discard(path)
            self.held.names = max(0, self.held.names - len(path))

    def add_file(self, path: str, file: DroppedFile) -> None:
        if path not in self.files:
            if len(self.files) >= MAX_FILES_PER_SESSION or not self._name_fits(path):
                return
            self._masked(path, 0o777 if file.executable else 0o666)
            self._stirred(path)
        self.files[path] = file
        self._is_back(path)

    def add_link(self, path: str, target: str) -> None:
        """A symbolic link some program of the host's makes on their behalf."""
        self.add_file(path, DroppedFile(name=posixpath.basename(path), size=len(target), link=target[:1024]))

    def attributes_of(self, path: str) -> Attributes:
        """The changes to ``path``, to add to; past the bound they are lost."""
        held = self.attributes.get(path)
        if held is None:
            held = Attributes()
            if len(self.attributes) < MAX_DIRS_PER_SESSION:
                self.attributes[path] = held
        return held

    def add_dir(self, path: str) -> bool:
        if path in self.dirs:
            return True
        if len(self.dirs) >= MAX_DIRS_PER_SESSION:
            return False
        if not self._name_fits(path):
            return False
        self._masked(path, 0o777)
        self._stirred(path)
        self.dirs.add(path)
        self.dir_times[path] = time.time()
        self._is_back(path)
        return True

    @staticmethod
    def claim(pending: list, path: str, append: bool, at: int):
        """Take the captured write made at this point of the line, if any."""
        for index, write in enumerate(pending):
            if write.path == path and write.append == append and write.at == at:
                return pending.pop(index)
        return None

    def set_aside(self, write) -> None:
        """Keep the content of a write that was read but never made."""
        held = self.unrun.get(write.path)
        if held is not None and write.append:
            content, methods = held
        else:
            if held is None and len(self.unrun) >= MAX_FILES_PER_SESSION:
                return
            if held is not None and held[0]:
                self._keep_bytes(write.path, bytes(held[0]), [*held[1], "not run"])
            before = self.contents.get(write.path, b"") if write.append else b""
            content, methods = self.unrun[write.path] = (bytearray(before), [])
        if len(content) + len(write.content) > MAX_CONTENT_PER_FILE:
            return
        if sum(len(c) for c, _m in self.unrun.values()) + len(write.content) > MAX_KEPT_BYTES:
            self.lost += 1
            return
        content += write.content
        if write.method not in methods:
            methods.append(write.method)

    def read_content(self, path: str) -> bytes | None:
        content = self.contents.get(path)
        return bytes(content) if content is not None else None

    def write_content(self, path: str, data: bytes, append: bool, method: str) -> bool:
        """Apply one shell write. Returns False when a bound refused it."""
        existing = self.contents.get(path)
        if existing is None and len(self.contents) >= MAX_FILES_PER_SESSION:
            return False
        previous = len(existing) if existing is not None else 0
        new_length = previous + len(data) if append else len(data)
        if new_length > MAX_CONTENT_PER_FILE:
            return False
        if not self.room_for(new_length - previous):
            return False

        if not append and path in self.files:
            # A copy of busybox that was written over is busybox no longer.
            self.files[path].program = None
        if existing is None or not append:
            if existing and existing != data:
                self._keep(path)
            self.contents[path] = bytearray(data)
            self.methods[path] = [method]
        else:
            # In place: appending never copies what is already there.
            existing += data
            if method not in self.methods[path]:
                self.methods[path].append(method)

        self.stored += new_length - previous
        self.mine.add(path)
        file = self.files.get(path)
        if file is None:
            self.add_file(path, DroppedFile(name=posixpath.basename(path) or path, size=new_length))
        else:
            file.size = new_length
        self._is_back(path)
        return True

    def room_for(self, more: int) -> bool:
        """Whether this session may hold ``more`` bytes than it does now."""
        after = self.stored + self.arriving + more
        if more <= 0 or after <= RESERVED_PER_SESSION:
            return True
        return after <= MAX_CONTENT_PER_SESSION and shell_states.stored() + more <= MAX_CONTENT_EVERYWHERE

    def forget_content(self, path: str) -> None:
        """Drop what is held for a path, without keeping it as evidence."""
        gone = self.contents.pop(path, None)
        self.stored -= len(gone) if gone is not None else 0

    def hand_over(self) -> list[tuple[str, bytes, list[str]]]:
        """Take the versions set aside so far, to be recorded now.

        A session may last for hours, and the engine may not: evidence that
        no command can reach any more has no reason to wait for the end.
        """
        kept, self.kept = self.kept, []
        for path, (content, methods) in self.unrun.items():
            if content and (path, content_mark(content)) not in self.handed:
                self.handed.add((path, content_mark(content)))
                kept.append((path, bytes(content), [*methods, "not run"]))
        self.unrun = {}
        return kept

    def captured(self) -> list[tuple[str, bytes, list[str]]]:
        """Every written file with its final content, for the session record.

        Leaves out what the record already holds unchanged (see ``recorded``)
        and files that only hold output this host produced.
        """
        found = self.hand_over()
        seen = set(self.handed)
        for path in self.contents:
            if path in self.mine and self._is_evidence(path) and (path, content_mark(self.contents[path])) not in seen:
                found.append((path, bytes(self.contents[path]), list(self.methods.get(path, []))))
                seen.add((path, content_mark(self.contents[path])))
                # Nor is it another shell's to record, when that writes over it.
                self.recorded[path] = content_mark(self.contents[path])
        return found

    def is_theirs(self, path: str) -> bool:
        """Whether a file holds something the visitor supplied."""
        methods = self.methods.get(path)
        return bool(methods) and methods != [OWN_OUTPUT]

    def _is_evidence(self, path: str) -> bool:
        content = self.contents.get(path)
        return (
            bool(content) and not path.startswith("/proc/") and self.methods.get(path) != [OWN_OUTPUT]
            and self.recorded.get(path) != content_mark(content)
        )

    def _keep(self, path: str) -> None:
        """Set a captured file aside before it is lost."""
        if self._is_evidence(path):
            self._keep_bytes(path, bytes(self.contents[path]), self.methods.get(path, []))

    def _keep_bytes(self, path: str, content: bytes, methods: list[str]) -> None:
        mark = path, content_mark(content)
        if mark in self.handed:
            return
        ordinary = self.versions.get(path, 0) >= MAX_VERSIONS or len(self.kept) >= MAX_KEPT // 2
        if (
            ordinary and not looks_runnable(content)
            or len(self.kept) >= MAX_KEPT or len(self.handed) >= MAX_FILES_PER_SESSION
            or sum(len(c) for _p, c, _m in self.kept) + len(content) > MAX_KEPT_BYTES
        ):
            self.lost += 1
            return
        self.handed.add(mark)
        self.versions[path] = self.versions.get(path, 0) + 1
        self.kept.append((path, content, list(methods)))

    def replace_content(self, path: str, data: bytes) -> bool:
        """An edit in place, as ``sed -i`` makes: the file as it was is kept."""
        methods = self.methods.get(path, [OWN_OUTPUT])
        if not self.write_content(path, data, False, methods[0]):
            return False
        self.methods[path] = methods + (["sed -i"] if methods != [OWN_OUTPUT] and "sed -i" not in methods else [])
        return True

    def remember(self, command: str) -> None:
        if len(self.history) >= MAX_HISTORY_LINES:
            over = len(self.history) - MAX_HISTORY_LINES + 1
            del self.history[:over]
            self.recalled = max(0, self.recalled - over)
        self.history.append(command[:MAX_HISTORY_LINE_CHARS])

    def remove_path(self, path: str, recursive: bool) -> None:
        """Forget a file, or with ``recursive`` everything beneath a directory.

        The host forgets it; what was in it is still handed to the recorder.
        """
        below = path.rstrip("/") + "/"
        for name in [n for n in self.contents if n == path or (recursive and n.startswith(below))]:
            self._keep(name)
        gone = [name for name in (*self.files, *self.dirs) if name == path or recursive and name.startswith(below)]
        self.held.names = max(0, self.held.names - sum(map(len, gone)))
        self.files.pop(path, None)
        for name in [n for n in self.attributes if n == path or n.startswith(below)]:
            del self.attributes[name]
        self.forget_content(path)
        self.methods.pop(path, None)
        self.recorded.pop(path, None)
        self.extends.discard(path)
        if recursive:
            prefix = path.rstrip("/") + "/"
            for key in [k for k in self.contents if k.startswith(prefix)]:
                self.forget_content(key)
            for store in (self.files, self.methods, self.recorded):
                for key in [k for k in store if k.startswith(prefix)]:
                    store.pop(key, None)
            # In place: another shell may be looking at the same set.
            self.dirs -= {d for d in self.dirs if d.startswith(prefix)}
            for name in [d for d in self.dir_times if d.startswith(prefix)]:
                del self.dir_times[name]
        self.dirs.discard(path)
        self.dir_times.pop(path, None)
        self._stirred(path)
        # Hide it in the seeded tree too, within a bound.
        if path not in self.removed and len(self.removed) < MAX_DIRS_PER_SESSION and self._name_fits(path):
            self.removed.add(path)

    def display_cwd(self, home: str | None = None) -> str:
        """The prompt form: ``~`` for home, ``~/x`` beneath it."""
        home = home or self.home
        if self.cwd == home:
            return "~"
        if self.cwd.startswith(home + "/"):
            return "~/" + self.cwd[len(home) + 1:]
        return self.cwd


class ShellStateStore:
    """Session id -> ShellState, bounded."""

    def __init__(self) -> None:
        self._states: dict[str, ShellState] = {}

    def get(self, session_id: str) -> ShellState:
        state = self._states.get(session_id)
        if state is None:
            self._evict()
            state = ShellState()
            # Derived from the session id so it is stable for the session
            # and different between sessions, like a real shell's pid.
            state.pid = 1400 + (hash(session_id) & 0x3FFF) * 2
            self._states[session_id] = state
        state.last_used = time.time()
        return state

    def stored(self) -> int:
        """Bytes of file content held for every session."""
        machines = {id(state.held): state.stored for state in self._states.values()}
        return sum(machines.values()) + sum(state.arriving for state in self._states.values())

    def on(self, place: str) -> list[ShellState]:
        """The shells open on one machine, the latest used first."""
        found = [state for state in self._states.values() if place and state.place == place]
        return sorted(found, key=lambda state: -state.last_used)

    def beside(self, shell: ShellState) -> list[ShellState]:
        """The other shells open on a shell's machine, in the order they came."""
        return sorted((state for state in self.on(shell.place) if state is not shell), key=lambda state: state.login_time)

    def changed(self) -> list[ShellState]:
        """The shells in which a password or a key has been set."""
        return [state for state in self._states.values() if state.place and (
            state.passwords or any(path.endswith(("/authorized_keys", "/authorized_keys2")) for path in state.contents))]

    def attach(self, session_id: str, term: str, seated: bool = True) -> None:
        """Give a session a terminal, with the lowest number that is free."""
        shell = self.get(session_id)
        taken = {state.pts for state in self.beside(shell) if state.seated}
        shell.term, shell.seated = term, seated
        shell.pts = next(number for number in range(len(taken) + 1) if number not in taken)

    def peek(self, session_id: str) -> ShellState | None:
        """A session's state if it has one; never creates it."""
        return self._states.get(session_id)

    def drop(self, session_id: str) -> None:
        self._states.pop(session_id, None)

    def clear(self) -> None:
        """Nobody is logged in (tests)."""
        self._states.clear()

    def pop(self, session_id: str) -> ShellState | None:
        """Remove and return a session's state, without creating one."""
        return self._states.pop(session_id, None)

    def __len__(self) -> int:
        return len(self._states)

    def _evict(self) -> None:
        if len(self._states) < MAX_TRACKED_SESSIONS:
            return
        stale = sorted(self._states.items(), key=lambda kv: kv[1].last_used)
        for session_id, _ in stale[: len(self._states) - MAX_TRACKED_SESSIONS + 1]:
            self._states.pop(session_id, None)


shell_states = ShellStateStore()
