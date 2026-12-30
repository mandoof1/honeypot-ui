"""What a visitor left on the machine, kept for when they come back.

Every session used to start from the same untouched host. On a real one the
second login finds what the first left, and the second is often the point:
the loader copies a file with ``scp`` and runs it with ``ssh host ./x`` a
moment later, a script plants a key and comes back with it, and a bot sets a
password of its own and hands that to the next stage. All of them met a
machine that had forgotten them, and a changed password that did not work.

So what a session changed is set aside when it ends, by the address it came
from, and laid over the host again at that address's next login. Each address
has a machine of its own, which is not how a real host behaves: there the
first bot to change the password locks out everybody else, and a decoy that
let that happen would record one intruder and then nothing.

A key or a password that somebody planted opens the machine it was planted
on, from any address. That is how two addresses turn out to be one intruder.

Everything here is held in memory, within one bound for all visitors, and is
gone when the engine stops. Nothing that is restored is recorded as evidence
again: the session that brought it already did that.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import posixpath
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Iterable, Optional

from honeypot.core import twin, unix_crypt
from honeypot.core.config import config
from honeypot.core.identity import GUESSED, get_identity
from honeypot.core.machine import Machine
from honeypot.core.shell_state import Held, shell_states

if TYPE_CHECKING:
    from honeypot.core.shell_state import Attributes, DroppedFile, ShellState

#: Bytes kept for one machine and for all of them. A file that does not fit
#: keeps its name and size, and reads as something nobody has a copy of.
MAX_CONTENT = 16 * 1024 * 1024
MAX_EVERYWHERE = 96 * 1024 * 1024
#: What the entry of one path counts for beside its content.
ENTRY_COST = 400
MAX_MACHINES = 4096
#: Addresses that may lead to a machine, and the credentials that do.
MAX_ADDRESSES = 16384
MAX_PLANTED = 8192
MAX_KEYS_PER_FILE = 200

#: Emptied when a machine starts, as systemd-tmpfiles does or as they are
#: kept in memory.
_LOST_AT_BOOT = ("/tmp/", "/run/", "/dev/", "/proc/", "/sys/")


@dataclass
class Left:
    """The changes to one machine."""

    files: dict[str, "DroppedFile"] = field(default_factory=dict)
    dirs: set[str] = field(default_factory=set)
    dir_times: dict[str, float] = field(default_factory=dict)
    removed: set[str] = field(default_factory=set)
    contents: dict[str, bytes] = field(default_factory=dict)
    methods: dict[str, list[str]] = field(default_factory=dict)
    extends: set[str] = field(default_factory=set)
    immutable: set[str] = field(default_factory=set)
    append_only: set[str] = field(default_factory=set)
    attributes: dict[str, "Attributes"] = field(default_factory=dict)
    machine: Machine = field(default_factory=Machine)
    sessions: list[tuple[int, str]] = field(default_factory=list)
    #: The last session, and the last login on a terminal, which is the one
    #: the next is told about: when, and from where.
    seen: tuple[float, str] = (0.0, "")
    login: tuple[float, str] = (0.0, "")
    saved: float = field(default_factory=time.time)
    weight: int = 0

    @property
    def cost(self) -> int:
        """About how many bytes of memory it takes."""
        stores = self.files, self.dirs, self.removed, self.attributes, self.contents, self.dir_times
        machine = self.machine
        said = (*machine.titles.values(), *(p.command for p, _when, _unit in machine.launched), *(row[3] for row in machine.cron_log),
                *(rule for rules in machine.rules.values() for rule in rules), *machine.mounted, *machine.cron_seen)
        return (ENTRY_COST * (sum(map(len, stores)) + len(said) + 1) + sum(len(path) for store in stores for path in store)
                + sum(map(len, said)) + sum(map(len, self.contents.values())) + (machine.database.size if machine.database else 0))

    @property
    def changed(self) -> bool:
        return bool(self.files or self.dirs or self.removed or self.contents or self.attributes
                    or self.machine != Machine(guests=self.machine.guests))


class Returning:
    """Address to machine, and planted credential to machine."""

    def __init__(self) -> None:
        self._machines: OrderedDict[str, Left] = OrderedDict()
        #: Which machine an address has: its own name, or that of the machine
        #: whose credential it came with.
        self._address: OrderedDict[str, str] = OrderedDict()
        #: Digest of an account and what opens it: the machine's name.
        self._planted: OrderedDict[str, str] = OrderedDict()

    # -- at login ------------------------------------------------------------

    def place(self, address: str) -> str:
        """The name of an address's machine."""
        return self._address.get(address, address)

    def machine(self, address: str) -> Optional[Left]:
        """What an address has made of its machine, for the other services."""
        for shell in shell_states.on(self.place(address))[:1]:
            give_owners(shell)
        return self._of(address)

    def _of(self, address: str) -> Optional[Left]:
        """What is on an address's machine: as it is now, when a shell is open."""
        name = self.place(address)
        open_there = shell_states.on(name)
        return _seen_now(open_there[0]) if open_there else self._kept(name)

    def _kept(self, name: str) -> Optional[Left]:
        left = self._machines.get(name)
        if left is not None and time.time() - left.saved > config.accepted_login_ttl:
            del self._machines[name]
            return None
        return left

    def secret(self, address: str, username: str) -> Optional[str]:
        """The hash an account has on that address's machine.

        None when the visitor has not touched the accounts, and ``""`` for an
        account they have removed.
        """
        left = self._of(address)
        if left is None:
            return None
        person = _row(left, "/etc/passwd", username)
        if person and person[1:2] not in ([], ["x"], ["*"]):
            # A hash put straight into ``/etc/passwd``, which still works.
            return person[1]
        row = _row(left, "/etc/shadow", username)
        return None if row is None else row[1] if len(row) > 1 else ""

    def account(self, address: str, username: str) -> Optional[tuple[bool, str]]:
        """Whether an account they made or changed is a superuser's, and its home."""
        left = self._of(address)
        row = _row(left, "/etc/passwd", username) if left is not None else None
        return (row[2] == "0", row[5]) if row is not None and len(row) == 7 else None

    def changed(self, address: str, username: str) -> bool:
        """Whether this address has set the account's password, or made it."""
        now = self.secret(address, username)
        if now is None:
            return False
        left = self._of(address)
        if left is not None and username not in left.machine.guests and username not in _stock_accounts():
            # Never there, unless they made it.
            return bool(now)
        return now != _stock_secret(username)

    def changed_password(self, address: str, username: str, password: str) -> Optional[bool]:
        """Whether a password opens an account this address has changed.

        None when it has not, and the usual rules apply.
        """
        if not self.changed(address, username):
            return None
        now = self.secret(address, username)
        return bool(now) and unix_crypt.matches(password, now)

    def key_opens(self, address: str, username: str, blob: bytes) -> bool:
        """Whether a public key is in the account's ``authorized_keys``."""
        left = self._of(address)
        return left is not None and blob in set(_keys(left, username))

    def planted_by(self, address: str, username: str, credential: bytes) -> Optional[str]:
        """The machine that a password or a key somebody set belongs to.

        The address has that machine from then on. Returns the address whose
        it was, or None when nobody set this.
        """
        digest = _digest(username, credential)
        for shell in shell_states.changed():
            # Set a moment ago in a shell that is still open.
            if digest not in self._planted and digest in _credentials(_seen_now(shell), shell):
                self.save(shell)
        name = self._planted.get(digest)
        if name is None or name not in self._machines:
            return None
        if self.place(address) != name:
            self._point(address, name)
            return name
        return None

    def restore(self, shell: "ShellState", address: str) -> bool:
        """Lay what was left over a session that has just begun."""
        shell.place = self.place(address)
        beside = shell_states.beside(shell)
        if beside:
            left = self.save(beside[0])
            if left is not None:
                shell.login_before = left.login
                shell.restored = left if left.changed else None
            give_owners(beside[0])
            shell.join(beside[0])
            return shell.restored is not None
        left = self._kept(shell.place)
        if left is None:
            return False
        shell.login_before = left.login
        if not left.changed:
            shell.machine.guests = list(left.machine.guests)
            return False
        for own in ("dirs", "dir_times", "removed", "extends", "immutable", "append_only", "sessions"):
            setattr(shell, own, copy.copy(getattr(left, own)))
        shell.files = {path: replace(file) for path, file in left.files.items()}
        shell.attributes = {path: replace(held) for path, held in left.attributes.items()}
        shell.machine = copy.deepcopy(left.machine)
        shell.contents = {path: bytearray(content) for path, content in left.contents.items()}
        shell.methods = {path: list(methods) for path, methods in left.methods.items()}
        shell.held = Held(sum(map(len, left.contents.values())), sum(map(len, (*left.files, *left.dirs, *left.removed))))
        shell.recorded = {path: _mark(content) for path, content in left.contents.items()}
        shell.restored = left
        return True

    # -- at the end ----------------------------------------------------------

    def save(self, shell: "ShellState", ended: bool = False) -> Optional[Left]:
        """Keep what a machine looks like now; ``ended``: as a shell closes."""
        if config.accepted_login_ttl <= 0 or not shell.place:
            return None
        if ended:
            give_owners(shell)
            _let_go(shell)
        left = _taken(shell)
        _fit(left, MAX_CONTENT)
        left.weight = left.cost
        name = shell.place
        self._machines[name] = left
        self._machines.move_to_end(name)
        self._point(shell.client_ip or name, name)
        self._remember_credentials(name, left, shell)
        self._make_room()
        twin.tell(shell)
        if shell.rebooting:
            # Everybody else on it is thrown off, and has nothing to add.
            for other in shell_states.beside(shell):
                other.place = ""
                if other.hang_up is not None:
                    other.hang_up()
        return left

    def _point(self, address: str, name: str) -> None:
        self._address[address] = name
        self._address.move_to_end(address)
        while len(self._address) > MAX_ADDRESSES:
            self._address.popitem(last=False)

    def _remember_credentials(self, name: str, left: Left, shell: "ShellState") -> None:
        for digest in _credentials(left, shell):
            self._planted[digest] = name
            self._planted.move_to_end(digest)
        while len(self._planted) > MAX_PLANTED:
            self._planted.popitem(last=False)

    def _make_room(self) -> None:
        total = sum(left.weight for left in self._machines.values())
        while self._machines and (total > MAX_EVERYWHERE or len(self._machines) > MAX_MACHINES):
            _name, gone = self._machines.popitem(last=False)
            total -= gone.weight

    def reset(self) -> None:
        """Forget everybody (tests)."""
        self._machines.clear()
        self._address.clear()
        self._planted.clear()


def _credentials(left: Left, shell: "ShellState") -> set[str]:
    """What opens a machine to whoever has it: keys, and passwords nobody
    guesses. ``root`` with ``123456`` is what the next stranger tries."""
    found = {_digest(user, password.encode("utf-8", "replace")) for user, password in shell.passwords.items()
             if not guessable(user, password)}
    for user in _accounts(left):
        found |= {_digest(user, blob) for blob in _keys(left, user)}
    return found


_COMMON = re.compile(
    r"(?:p[a@]ss(?:w[o0]rd|wd)?|admin(?:istrator)?|root|toor|user|test(?:er|ing)?|guest|welcome|qwer(?:ty|tyuiop)?|asdf(?:gh(?:jkl)?)?|zxcv(?:bnm)?"
    r"|1q2w3e(?:4r(?:5t(?:6y)?)?)?|1qaz(?:2wsx(?:3edc)?)?|abc|abcd(?:ef)?|letmein|changeme|default|server|linux|ubuntu|debian|centos|oracle|mysql"
    r"|postgres|support|service|master|super|login|huawei|raspberry|dragon|monkey|iloveyou|secret|hello)+")


def guessable(username: str, password: str) -> bool:
    """Whether somebody else may well come up with a password by themselves."""
    word = re.sub(r"[\W\d_]+$", "", password.lower()).replace("0", "o")
    return (len(password) < 8 or len(set(password)) < 5 or password.isdecimal() or not word
            or username.lower() in password.lower() or _COMMON.fullmatch(word) is not None)


def _mark(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _digest(username: str, credential: bytes) -> str:
    return hashlib.sha256(username.encode("utf-8", "replace") + b"\0" + credential).hexdigest()


def _row(left: Left, path: str, username: str) -> Optional[list[str]]:
    """An account's line in a file the visitor changed, as fields.

    None when they left the file alone, or only added other lines to it;
    no fields when the account is gone.
    """
    content = left.contents.get(path)
    if content is None:
        return None
    rows = (row.split(":") for row in content.decode("utf-8", "replace").splitlines())
    return next((row for row in rows if row[0] == username), None if path in left.extends else [])


def _stock_accounts() -> set[str]:
    from honeypot.core import hostfacts

    return {row.partition(":")[0] for row in hostfacts.passwd(get_identity()).splitlines()}


def _stock_secret(username: str) -> str:
    from honeypot.core import hostfacts

    identity = get_identity()
    for row in hostfacts.shadow(identity.with_guests([username]) if username in GUESSED else identity).splitlines():
        name, _colon, rest = row.partition(":")
        if name == username:
            return rest.partition(":")[0]
    return ""


def _accounts(left: Left) -> list[str]:
    """Accounts whose ``authorized_keys`` the visitor wrote."""
    homes = {posixpath.dirname(posixpath.dirname(path)) for path in left.contents if path.endswith(_KEY_FILES)}
    return ["root" if home == "/root" else posixpath.basename(home) for home in homes]


_KEY_FILES = ("/.ssh/authorized_keys", "/.ssh/authorized_keys2")


def _keys(left: Left, username: str) -> Iterable[bytes]:
    """The keys that let somebody in as ``username``, as sent on the wire."""
    home = get_identity().home_for(username)
    for name in _KEY_FILES:
        lines = left.contents.get(home + name, b"").splitlines()[:MAX_KEYS_PER_FILE]
        for line in lines:
            words = line.split()
            # Options may come before the type: ``no-pty ssh-ed25519 AAAA…``.
            for kind, blob in zip(words, words[1:]):
                if kind.startswith((b"ssh-", b"ecdsa-", b"sk-")):
                    try:
                        yield base64.b64decode(blob + b"=" * (-len(blob) % 4), validate=True)
                    except (binascii.Error, ValueError):
                        pass
                    break


def _seen_now(shell: "ShellState") -> Left:
    """An open shell's machine, looked at and not copied."""
    return Left(files=shell.files, dirs=shell.dirs, removed=shell.removed, contents=shell.contents, extends=shell.extends,
                attributes=shell.attributes, machine=shell.machine)


def settle(shell: "ShellState") -> None:
    """After a line, when somebody else is logged in on the same machine."""
    if any(other.username != shell.username for other in shell_states.beside(shell)):
        give_owners(shell)
    twin.tell(shell)


def give_owners(shell: "ShellState") -> None:
    """Files belong to whoever made them, not to whoever looks next."""
    from honeypot.core.shell_state import Attributes, DroppedFile

    owner, _is_root = shell.acting(shell.username, shell.username == "root")
    for path in (*shell.files, *shell.dirs, *shell.contents):
        if path in shell.extends:
            continue
        held = shell.attributes.get(path)
        if held is None:
            held = shell.attributes[path] = Attributes()
        if held.owner is None:
            held.owner, held.group = owner, held.group or owner
        if path in shell.contents and path not in shell.files:
            shell.files[path] = DroppedFile(posixpath.basename(path), len(shell.contents[path]))


def _let_go(shell: "ShellState") -> None:
    """What was started goes on without the shell that started it."""
    now = time.monotonic()
    for job in shell.jobs:
        if job.running and job.stopped is None:
            command = shell.machine.titles.get(job.pid) or job.command.rstrip("& ")
            shell.machine.launch(job.pid, command, shell.username, ends=job.ends if job.ends > now else None)


def _taken(shell: "ShellState") -> Left:
    """A copy of what was changed."""
    # Nothing under these is a file on a disk, or outlives who made it.
    def kept(path: str) -> bool:
        return not path.startswith(("/proc/", "/dev/fd/", "/sys/"))

    left = Left(
        files={path: replace(file) for path, file in shell.files.items() if kept(path)},
        dirs=set(shell.dirs), dir_times=dict(shell.dir_times), removed=set(shell.removed),
        contents={path: bytes(content) for path, content in shell.contents.items() if kept(path)},
        methods={path: list(methods) for path, methods in shell.methods.items() if kept(path)},
        extends=set(shell.extends), immutable=set(shell.immutable), append_only=set(shell.append_only),
        attributes={path: replace(held) for path, held in shell.attributes.items()},
        machine=copy.deepcopy(shell.machine), sessions=list(shell.sessions),
        seen=(shell.login_time, shell.client_ip),
        login=(shell.login_time, shell.client_ip) if shell.styled else shell.login_before if shell.restored else (0.0, ""),
    )
    if shell.rebooting:
        _boot(left)
    return left


def _boot(left: Left) -> None:
    """The machine starts again: what was only in memory is gone."""
    before = left.machine
    name = left.contents.get("/etc/hostname", b"").decode("utf-8", "replace").strip()[:64]
    left.machine = Machine(hostname=name, timezone=before.timezone, boots=before.boots,
                           masked=before.masked, booted=time.time(), database=before.database, guests=before.guests)
    left.sessions = []
    for store in (left.files, left.contents, left.methods, left.attributes, left.dir_times):
        for path in [p for p in store if p.startswith(_LOST_AT_BOOT)]:
            del store[path]
    for paths in (left.dirs, left.extends, left.immutable, left.append_only):
        paths -= {p for p in paths if p.startswith(_LOST_AT_BOOT)}


def _fit(left: Left, limit: int) -> None:
    """Let go of the largest contents until the rest fits."""
    total = sum(map(len, left.contents.values()))
    for path in sorted(left.contents, key=lambda p: -len(left.contents[p])):
        if total <= limit:
            return
        total -= len(left.contents.pop(path))
        left.methods.pop(path, None)
        left.extends.discard(path)


returning = Returning()
