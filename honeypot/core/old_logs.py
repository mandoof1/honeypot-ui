"""The logs that have been rotated away: ``auth.log.1``, ``syslog.2.gz``, …

A server that has been up for months has them, and a visitor who looks for
earlier logins opens them. They follow from the host's seed and from the day,
so they move on by a file at midnight as logrotate's do, and hold what this
host's daemons, its cron jobs and strangers trying passwords leave behind.
What is of today is in :mod:`procfs`.
"""

from __future__ import annotations

import gzip
import random
import time
from collections import OrderedDict
from functools import lru_cache
from typing import Callable, NamedTuple

from honeypot.core import hostfacts, webroot
from honeypot.core.identity import HostIdentity

_DAY = 86400
#: Strangers' tries at sshd in a day, at least and at most.
KNOCKS = 8, 22
_KNOCKERS = ("61.177", "218.92", "141.98", "103.145", "185.224", "45.148", "92.255", "112.85", "179.43", "170.64", "36.110", "43.153")
_NAMES = ("root",) * 9 + ("admin", "admin", "test", "ubuntu", "user", "oracle", "postgres", "git", "ftpuser", "guest", "hadoop", "deploy", "es", "minecraft", "steam")


class Old(NamedTuple):
    content: bytes
    mtime: float
    owner: str
    group: str
    mode: int


def midnight(identity: HostIdentity, moment: float) -> float:
    local = hostfacts.local_time(identity, moment)
    return moment - moment % 1 - (local.hour * 3600 + local.minute * 60 + local.second)


def pid_at(identity: HostIdentity, moment: float) -> int:
    """The number a process started then would get."""
    return _pid_at(identity.boot_time, moment)


def _pid_at(boot: float, moment: float) -> int:
    return 300 + int((moment - boot) // 3600 * 61 + (moment - boot) % 3600 // 60) % 32468


@lru_cache(maxsize=64)
def _knocks(seed: int, boot: float, began: float, accounts: frozenset[str]) -> tuple[tuple[float, str], ...]:
    rng = random.Random(f"{seed}:knocks:{began:.0f}")
    rows = []
    for _ in range(rng.randint(*KNOCKS)):
        when, name = began + rng.random() * _DAY, rng.choice(_NAMES)
        address, port = f"{rng.choice(_KNOCKERS)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}", rng.randint(32800, 60900)
        sshd = f"sshd[{_pid_at(boot, when)}]:"
        known = name in accounts
        rows += [] if known else [(when, f"{sshd} Invalid user {name} from {address} port {port}"), (when, f"{sshd} pam_unix(sshd:auth): check pass; user unknown")]
        rows += [(when, f"{sshd} pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={address} {f' user={name}' if known else ''}"),
                 (when + 2, f"{sshd} Failed password for {'' if known else 'invalid user '}{name} from {address} port {port} ssh2"),
                 (when + 3, f"{sshd} Received disconnect from {address} port {port}:11: Bye Bye [preauth]"),
                 (when + 3, f"{sshd} Disconnected from {'authenticating' if known else 'invalid'} user {name} {address} port {port} [preauth]")]
    return tuple(rows)


def knocks(identity: HostIdentity, first: float, last: float) -> list[tuple[float, str]]:
    """What strangers left in ``auth.log`` between two moments."""
    accounts = frozenset({"root", "backup", *(user[0] for user in identity.users)})
    rows: list[tuple[float, str]] = []
    began = midnight(identity, first)
    while began < last:
        rows += [row for row in _knocks(identity.seed, identity.boot_time, began, accounts) if first <= row[0] < last]
        began = midnight(identity, began + _DAY + 7200)
    return rows


def dated(identity: HostIdentity, rows: list[tuple[float, str]]) -> str:
    """The rows in order, each with its time and the host's name."""
    return "".join(f"{hostfacts.local_time(identity, when):%b %e %H:%M:%S} {identity.hostname} {text}\n" for when, text in sorted(rows, key=lambda row: row[0]))


def day_of_syslog(identity: HostIdentity, began: float, until: float, logger: int) -> list[tuple[float, str]]:
    """The timers and daemons of one day, up to a moment; cron's hourly jobs
    are not in it."""
    rng = hostfacts.seeded(identity, "syslog")
    rows = [(began, "systemd[1]: Starting Rotate log files..."), (began, "systemd[1]: Starting Daily man-db regeneration..."),
            (began, f'rsyslogd: [origin software="rsyslogd" swVersion="8.2001.0" x-pid="{logger}" x-info="https://www.rsyslog.com"] rsyslogd was HUPed'),
            (began + 1, "systemd[1]: logrotate.service: Succeeded."), (began + 1, "systemd[1]: Finished Rotate log files."),
            (began + 2, "systemd[1]: man-db.service: Succeeded."), (began + 2, "systemd[1]: Finished Daily man-db regeneration.")]
    for unit, title, hours, takes in (
        ("apt-daily", "Daily apt download activities", (rng.uniform(1, 11), rng.uniform(13, 23)), 4),
        ("apt-daily-upgrade", "Daily apt upgrade and clean activities", (6 + rng.random(),), 2),
        ("motd-news", "Message of the Day", (rng.uniform(1, 11), rng.uniform(13, 23)), 1),
        ("systemd-tmpfiles-clean", "Cleanup of Temporary Directories", (((identity.boot_time + 900 - began) % 86400) / 3600,), 0),
        ("fwupd-refresh", "Refresh fwupd metadata and update motd", (rng.uniform(1, 11), rng.uniform(13, 23)), 1),
    ):
        for hour in hours:
            start = began + hour * 3600
            rows += [(start, f"systemd[1]: Starting {title}..."), (start + takes, f"systemd[1]: {unit}.service: Succeeded."),
                     (start + takes, f"systemd[1]: Finished {title}.")]
    return [row for row in rows if identity.boot_time + 60 < row[0] < until]


def _hours(identity: HostIdentity, first: float, last: float) -> list[float]:
    """Every seventeen minutes past, when cron runs the hourly jobs."""
    first = max(first, identity.boot_time + 60)
    when = first - first % 3600 + 17 * 60 + 1
    return [at for at in (when + 3600 * n for n in range(int((last - when) // 3600) + 2)) if first <= at < last]


def _syslog(identity: HostIdentity, began: float, ended: float) -> str:
    logger = hostfacts.process_named(identity, "rsyslogd")
    rows = day_of_syslog(identity, began, ended, logger.pid if logger else 640)
    rows += [(when, f"CRON[{pid_at(identity, when)}]: (root) CMD (   cd / && run-parts --report /etc/cron.hourly)") for when in _hours(identity, began, ended)]
    daily = began + 6 * 3600 + 1501
    if daily > identity.boot_time:
        rows.append((daily, f"CRON[{pid_at(identity, daily)}]: (root) CMD (test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily ))"))
    return dated(identity, rows)


def _auth(identity: HostIdentity, began: float, ended: float) -> str:
    rows = knocks(identity, max(began, identity.boot_time + 60), ended)
    for when in _hours(identity, began, ended):
        job = f"CRON[{pid_at(identity, when)}]: pam_unix(cron:session): session"
        rows += [(when, f"{job} opened for user root by (uid=0)"), (when, f"{job} closed for user root")]
    if began <= identity.last_login_time < ended:
        sshd = f"sshd[{pid_at(identity, identity.last_login_time)}]: "
        rows += [(identity.last_login_time, f"{sshd}Accepted password for root from {identity.last_login_ip} port 52114 ssh2"),
                 (identity.last_login_time, f"{sshd}pam_unix(sshd:session): session opened for user root by (uid=0)")]
    return dated(identity, rows)


def _kern(identity: HostIdentity, began: float, ended: float) -> str:
    from honeypot.core import bootlog

    if not began <= identity.boot_time < ended:
        return ""
    return dated(identity, [(identity.boot_time + at, f"kernel: [{at:12.6f}] {text}") for at, _level, text in bootlog.lines(identity)])


def _requests(identity: HostIdentity, began: float, ended: float) -> str:
    return "".join(line for when, line in webroot._others(str(identity.seed), int(began), identity.http_family) if identity.boot_time < when < ended)


def _cuts(identity: HostIdentity, now: float, weekly: bool, count: int) -> list[float]:
    """The midnights at which a log was begun anew, the last one first."""
    cut = midnight(identity, now)
    if weekly:
        cut = midnight(identity, cut - hostfacts.local_time(identity, now).isoweekday() % 7 * _DAY + 7200)
    cuts = [cut]
    while len(cuts) <= count:
        cuts.append(midnight(identity, cuts[-1] - (7 if weekly else 1) * _DAY + 7200))
    return cuts


def names(identity: HostIdentity, now: float) -> dict[str, tuple[Callable[[HostIdentity, float, float], str], float, float, str, str]]:
    """Path to how it is written, from when to when, and whose it is."""
    web = "nginx" if identity.http_family == "nginx" else "apache2"
    found = {}
    for path, write, weekly, count, owner in (
        ("/var/log/syslog", _syslog, False, 7, "syslog"), ("/var/log/auth.log", _auth, True, 4, "syslog"), ("/var/log/kern.log", _kern, True, 4, "syslog"),
        (f"/var/log/{web}/access.log", _requests, False, 14, "www-data" if web == "nginx" else "root"),
    ):
        cuts = _cuts(identity, now, weekly, count)
        for number, (ended, began) in enumerate(zip(cuts, cuts[1:]), 1):
            if ended > identity.boot_time and (write is not _kern or began <= identity.boot_time):
                # Compressed one rotation late. An empty log stays as it is.
                found[f"{path}.{number}{'.gz' if number > 1 else ''}"] = write, began, ended, owner, "adm"
    return found


def _made(identity: HostIdentity, path: str, write: Callable[[HostIdentity, float, float], str], began: float, ended: float) -> bytes:
    key = identity.seed, identity.boot_time, write, path.endswith(".gz"), began, ended
    content = _kept.get(key)
    if content is None:
        content = write(identity, began, ended).encode("utf-8", "replace")
        content = _kept[key] = gzip.compress(content, 6, mtime=0) if path.endswith(".gz") else content
        while len(_kept) > 96:
            _kept.popitem(last=False)
    _kept.move_to_end(key)
    return content


_kept: "OrderedDict[tuple, bytes]" = OrderedDict()


def old(identity: HostIdentity, directory: str = "", now: float = 0.0) -> dict[str, Old]:
    """The rotated logs in a directory, or all of them."""
    return {path: Old(_made(identity, path, write, began, ended), ended, owner, group, 0o640)
            for path, (write, began, ended, owner, group) in names(identity, now or time.time()).items()
            if not directory or path.rpartition("/")[0] == directory}
