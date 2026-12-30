"""What one visitor has done to the running machine.

The host's processes, sockets, name and clock follow from its identity and
are the same for everybody. A visitor changes them: they stop a service, kill
a miner, rename the host, start their own daemon. The changes are kept with
their session, and everything that describes the machine — ``ps``, ``ss``,
``systemctl``, ``/proc``, a connection to the port — is told of them here, so
that a stopped web server is stopped wherever one looks.
"""

from __future__ import annotations

import dataclasses
import math
import posixpath
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Optional

from honeypot.core import hostfacts
from honeypot.core.hostfacts import Listener, Process
from honeypot.core.identity import HostIdentity

if TYPE_CHECKING:
    from honeypot.core.mini_mysql import Databases

MAX_KILLED = 4096
MAX_STARTED = 256
MAX_RULES = 512


@dataclass
class Machine:
    hostname: str = ""
    #: Seconds its clock has been set ahead.
    clock: float = 0.0
    timezone: str = ""
    killed: set[int] = field(default_factory=set)
    #: Services started again: process name to (what to add to its process
    #: ids, when).
    restarted: dict[str, tuple[int, float]] = field(default_factory=dict)
    #: Programs of the visitor's own still running: (process, when, unit).
    launched: list[tuple[Process, float, str]] = field(default_factory=list)
    #: Units switched on or off at boot by hand.
    boots: dict[str, bool] = field(default_factory=dict)
    masked: set[str] = field(default_factory=set)
    #: When a unit was stopped, for its status.
    stopped: dict[str, float] = field(default_factory=dict)
    #: iptables: (table, chain) to its rules, and the policies changed.
    rules: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    policies: dict[tuple[str, str], str] = field(default_factory=dict)
    chains: list[tuple[str, str]] = field(default_factory=list)
    firewall: bool = False
    #: The highest process id given to anything started again.
    newest: int = 0
    #: What a background job is listed as: process id to command.
    titles: dict[int, str] = field(default_factory=dict)
    #: The file each program of theirs runs from, and where it was started.
    programs: dict[int, tuple[str, str]] = field(default_factory=dict)
    #: Kernel modules loaded, by size, and those of the start taken out.
    modules: dict[str, int] = field(default_factory=dict)
    unloaded: set[str] = field(default_factory=set)
    #: When a job the shell let go of is over.
    until: dict[int, float] = field(default_factory=dict)
    #: Lines added to /proc/mounts, and the places unmounted.
    mounted: list[str] = field(default_factory=list)
    unmounted: set[str] = field(default_factory=set)
    #: When the visitor last started it again, 0 if they have not.
    booted: float = 0.0
    #: The visitor's cron tables: path to (checksum, looked at when).
    crontabs: dict[str, tuple[int, float]] = field(default_factory=dict)
    #: What the logs say of the jobs in them: when, process id, user, command.
    cron_log: list[tuple[float, int, str, str]] = field(default_factory=list)
    #: Seconds after the start up to which the kernel's messages were cleared.
    ring: float = -1.0
    #: Accounts of the usual guesses that this visitor got in with.
    guests: list[str] = field(default_factory=list)
    #: Its databases, while somebody is connected to them or once they were changed.
    database: Optional["Databases"] = None
    #: Commands of theirs whose payloads have been kept once.
    cron_seen: set[str] = field(default_factory=set)

    # -- as it is seen ------------------------------------------------------

    def view(self, identity: HostIdentity) -> HostIdentity:
        """The identity, with the name and zone the visitor gave the host."""
        identity = identity.with_guests(self.guests) if self.guests else identity
        if not self.hostname and not self.timezone and not self.booted:
            return identity
        return dataclasses.replace(identity, hostname=self.hostname or identity.hostname,
                                   timezone=self.timezone or identity.timezone,
                                   boot_time=self.booted or identity.boot_time)

    def mounts(self, identity: HostIdentity) -> list[str]:
        """The lines of ``/proc/mounts``."""
        stock = [row for row in hostfacts.mounts(identity).splitlines() if row.split()[1] not in self.unmounted]
        return stock + self.mounted

    def hides(self, pid: int) -> bool:
        """Whether something is mounted over a process, so that ``ps`` misses it."""
        return bool(self.mounted) and any(row.split()[1] == f"/proc/{pid}" for row in self.mounted)

    def processes(self, identity: HostIdentity) -> list[Process]:
        table = []
        for proc in hostfacts.processes(identity):
            again = self.restarted.get(proc.name)
            if again is not None:
                proc = dataclasses.replace(proc, pid=proc.pid + again[0], ppid=proc.ppid + again[0] if proc.ppid > 2 else proc.ppid)
            if proc.pid not in self.killed:
                table.append(proc)
        return table + [proc for proc, _when, _unit in self.launched if self.alive(proc.pid)]

    def alive(self, pid: int) -> bool:
        return pid not in self.killed and self.until.get(pid, math.inf) > time.monotonic()

    def named(self, identity: HostIdentity, name: str) -> Optional[Process]:
        return next((p for p in self.processes(identity) if p.name == name), None)

    def listeners(self, identity: HostIdentity) -> list[Listener]:
        running = {p.name: p.pid for p in reversed(self.processes(identity))}
        return [dataclasses.replace(s, pid=running[s.program]) if s.pid and s.program in running else s
                for s in hostfacts.listeners(identity) if not s.pid or s.program in running]

    def since(self, proc: Process, identity: HostIdentity) -> float:
        """When a process started."""
        for own, when, _unit in self.launched:
            if own.pid == proc.pid:
                return when
        again = self.restarted.get(proc.name)
        return again[1] if again else identity.boot_time + 9

    # -- as it is changed ----------------------------------------------------

    def kill(self, pids) -> None:
        for pid in pids:
            if pid > 1 and len(self.killed) < MAX_KILLED:
                self.killed.add(pid)

    def stop(self, identity: HostIdentity, name: str) -> None:
        self.kill([p.pid for p in self.processes(identity) if p.name == name])

    def start(self, identity: HostIdentity, name: str, pid: int) -> None:
        """Start a daemon of the host's again, from process id ``pid``."""
        first = next((p.pid for p in hostfacts.processes(identity) if p.name == name), None)
        if first is not None:
            self.restarted[name] = (pid - first, time.time())
            last = max(p.pid for p in hostfacts.processes(identity) if p.name == name)
            self.newest = max(self.newest, pid - first + last)

    def launch(self, pid: int, command: str, user: str, unit: str = "", tty: str = "?", ends: Optional[float] = None,
               parent: int = 1) -> None:
        """A program of the visitor's own that stays running, or runs until ``ends``."""
        if ends is not None:
            self.until[pid] = ends
        if len(self.launched) < MAX_STARTED and command.strip():
            words = command.split()
            exe, cwd = self.programs.get(pid, ("", "/"))
            self.launched.append((Process(
                pid, parent, user, command[:4096], posixpath.basename(words[0])[:15] or "sh", 4096 + 4 * (len(command) * 37 % 9000),
                1200 + 4 * (len(command) * 91 % 700), tty=tty, stat="Ss" if tty == "?" else "S", exe=exe, cwd=cwd), time.time(), unit))
