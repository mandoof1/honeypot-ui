"""The visitor's cron jobs, which run when their minute comes.

A crontab is how most intruders stay on a machine, and waiting a minute to
see whether one works is an easy way to tell a decoy. Nothing runs in the
background here: the minutes that have passed are looked at when the visitor
next does something, which is the first moment they could notice.

Only what the visitor wrote counts. The host's own jobs leave nothing that
could be seen.
"""

from __future__ import annotations

import posixpath
import re
import zlib
from dataclasses import dataclass
from typing import TYPE_CHECKING, Iterator, Optional

from honeypot.core import hostfacts

if TYPE_CHECKING:
    from honeypot.core.identity import HostIdentity
    from honeypot.core.shell_state import ShellState

#: Of the minutes missed, how many are made up for: the latest ones.
MAX_MINUTES = 5
#: Jobs run each time the visitor does something, and on one machine in all.
MAX_AT_ONCE = 10
MAX_RUNS = 300
#: Lines of one table that are read.
MAX_ROWS = 200

_NAMES = {name: number for names in (
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"),) for number, name in enumerate(names, 1)}
_NAMES.update({name: number for number, name in enumerate(("sun", "mon", "tue", "wed", "thu", "fri", "sat"))})
_RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
_SHORT = {"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@weekly": "0 0 * * 0", "@monthly": "0 0 1 * *",
          "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *"}
_PART = re.compile(r"(\*|\d{1,2}|[a-z]{3})(?:-(\d{1,2}|[a-z]{3}))?(?:/(\d{1,3}))?")


@dataclass(frozen=True)
class Job:
    #: The five fields, or None for ``@reboot``.
    when: Optional[tuple[frozenset[int], ...]]
    #: Whether the day of the month and of the week were each left open.
    open_days: tuple[bool, bool]
    user: str
    command: str
    #: What follows the first ``%``: the command's standard input.
    given: Optional[str]
    settings: tuple[tuple[str, str], ...]

    def due(self, moment) -> bool:
        if self.when is None:
            return False
        minute, hour, day, month, weekday = self.when
        if moment.minute not in minute or moment.hour not in hour or moment.month not in month:
            return False
        by_date, by_week = moment.day in day, moment.isoweekday() % 7 in weekday
        # With both given, either will do.
        return by_date and by_week if any(self.open_days) else by_date or by_week


def _field(text: str, least: int, most: int) -> Optional[frozenset[int]]:
    found: set[int] = set()
    for part in text.lower().split(","):
        match = _PART.fullmatch(part)
        if match is None:
            return None
        first, last, step = match.groups()
        if first == "*":
            low, high = least, most
        else:
            low = int(first) if first.isdecimal() else _NAMES.get(first, -1)
            high = low if last is None else int(last) if last.isdecimal() else _NAMES.get(last, -1)
            if last is None and step:
                high = most
        if not least <= low <= high <= most:
            return None
        found.update(range(low, high + 1, max(1, int(step or 1))))
    if most == 7 and 7 in found:
        found.add(0)
    return frozenset(found)


def jobs_of(text: str, user: str = "") -> Iterator[Job]:
    """The jobs of one table. Without a ``user`` each line names its own."""
    settings: dict[str, str] = {}
    for row in text.split("\n")[:MAX_ROWS]:
        row = row.strip()
        setting = re.match(r"([A-Za-z_]\w*)\s*=\s*(.*)", row)
        if not row or row.startswith("#"):
            continue
        if setting:
            if len(settings) < 32:
                settings[setting[1]] = setting[2].strip("'\"")[:1024]
            continue
        short, _, rest = row.partition(" ")
        if row.startswith("@"):
            fields = _SHORT.get(short.lower(), "").split()
            if not fields and short.lower() != "@reboot":
                continue
        else:
            words = row.split(None, 5)
            if len(words) < 6:
                continue
            fields, rest = words[:5], words[5]
        owner = user
        if not user:
            owner, _, rest = rest.strip().partition(" ")
        when = tuple(_field(value, *bounds) for value, bounds in zip(fields, _RANGES)) if fields else None
        if when is not None and None in when or not rest.strip():
            continue
        command, *lines = re.split(r"(?<!\\)%", rest.strip())
        yield Job(when, (fields[2].startswith("*"), fields[4].startswith("*")) if fields else (True, True), owner,
                  command.replace("\\%", "%"), "\n".join(lines).replace("\\%", "%") + "\n" if lines else None, tuple(settings.items()))


def _tables(shell: "ShellState") -> Iterator[tuple[str, str]]:
    """The visitor's tables that cron would read: path, and whose it is."""
    for path in list(shell.contents):
        folder, name = posixpath.split(path)
        held = shell.attributes.get(path)
        mode = held.mode if held is not None else None
        if folder == "/var/spool/cron/crontabs":
            # "INSECURE MODE (mode 0600 expected)", and it is passed over.
            if mode == 0o600:
                yield path, name
        elif path == "/etc/crontab" or folder == "/etc/cron.d" and re.fullmatch(r"[A-Za-z0-9_-]+", name):
            if not (mode or 0) & 0o022:
                yield path, ""


def due(shell: "ShellState", identity: "HostIdentity", now: float) -> list[tuple[float, Job]]:
    """What should have run since this was last asked, oldest first.

    A table is counted from when it was first seen here, so ask before the
    visitor waits and again afterwards.
    """
    machine = shell.machine
    seen, machine.crontabs = machine.crontabs, {}
    found: list[tuple[float, Job]] = []
    running = machine.named(identity, "cron") is not None
    for path, user in _tables(shell):
        text = bytes(shell.contents[path][:65536])
        mark = zlib.crc32(text)
        before = seen.get(path)
        # Saying it again changes nothing; another table starts from now.
        since = before[1] if before is not None and before[0] == mark else now
        machine.crontabs[path] = mark, now
        if not running or since >= now:
            continue
        minutes = range(int(max(since, now - MAX_MINUTES * 60) // 60) + 1, int(now // 60) + 1)
        for job in jobs_of(text.decode("utf-8", "surrogateescape"), user):
            if job.when is None:
                if since < machine.booted <= now:
                    found.append((machine.booted, job))
                continue
            found += [(minute * 60.0, job) for minute in minutes if job.due(hostfacts.local_time(identity, minute * 60.0))]
    found.sort(key=lambda each: each[0])
    return found[-MAX_AT_ONCE:][:max(0, MAX_RUNS - len(machine.cron_log))]
