"""Commands that describe the machine: what it is, what runs on it, who it talks to.

All of it is rendered from the host identity and the tables in
``core/hostfacts.py``. ``ps``, ``top``, ``pgrep``, ``netstat`` and ``ss`` show
one process table and one set of sockets; ``free``, ``top`` and
``/proc/meminfo`` one memory figure; ``lscpu`` and ``/proc/cpuinfo`` one
processor. A visitor comparing any two of them finds the same host.

Commands that would need the network (``ping``, ``ssh``, ``nslookup``) answer
from the same invented resolver ``wget`` uses, so a name resolves to the same
address whichever tool asks. Nothing here opens a socket.
"""

from __future__ import annotations

import posixpath
import random
import re
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Optional

from honeypot.core import bootlog, dropper, hostfacts, jobs, kernel_modules, procfs, ps
from honeypot.core.hostfacts import Process
from honeypot.core.program_texts import package_names, packages_with
from honeypot.core.commands_inspect import moment_of
from honeypot.core.shell_state import OWN_OUTPUT
from honeypot.core.shell_state import resolve_path
from honeypot.core.streams import err

_SERVICES = {21: "ftp", 22: "ssh", 23: "telnet", 53: "domain", 68: "bootpc",
             80: "http", 443: "https", 3306: "mysql"}

#: Units ``systemctl status`` knows, by the name an operator would type.


def table(rows: list[list[str]], left: tuple[int, ...] = (0,)) -> str:
    """Rows as aligned columns: the listed ones flush left, the rest right."""
    if not rows:
        return ""
    widths = [max(len(row[i]) for row in rows if i < len(row)) for i in range(len(rows[0]))]
    lines = []
    for row in rows:
        cells = []
        for index, cell in enumerate(row):
            last = index == len(row) - 1
            if index in left:
                cells.append(cell if last else cell.ljust(widths[index]))
            else:
                cells.append(cell.rjust(widths[index]))
        lines.append(" ".join(cells).rstrip())
    return "\n".join(lines) + "\n"


_SIGNALS = dict(enumerate(
    "HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT CHLD CONT STOP TSTP TTIN TTOU URG "
    "XCPU XFSZ VTALRM PROF WINCH IO PWR SYS".split(), start=1))
_SIGNALS.update({34: "RTMIN", **{34 + n: f"RTMIN+{n}" for n in range(1, 16)},
                 **{64 - n: f"RTMAX-{n}" for n in range(14, 0, -1)}, 64: "RTMAX"})


def _date_text(moment: datetime, wanted: str) -> str:
    """``wanted`` filled in as ``date`` does it, unknown letters kept."""
    def field(match: re.Match) -> str:
        pad, width, letter = match.groups()
        offset = moment.strftime("%z")
        if letter == "s":
            text = str(int(moment.timestamp()))
        elif letter == "N":
            text = f"{moment.microsecond:06d}{(moment.microsecond * 7) % 1000:03d}"[:int(width) if width else 9]
            return text
        elif letter == ":z":
            text = offset[:3] + ":" + offset[3:]
        elif letter == "%":
            text = "%"
        elif letter == "P":
            text = moment.strftime("%p").lower()
        elif letter in "aAbBcCdDeFgGhHIjklmMnpqrRStTuUVwWxXyYzZ":
            text = str((moment.month + 2) // 3) if letter == "q" else moment.strftime("%" + letter)
        else:
            return match.group()
        if pad == "-":
            return text.lstrip("0 ") or "0"
        if pad == "^":
            return text.upper()
        if pad == "_":
            return re.sub("^0(?=.)", " ", text)
        return text.zfill(int(width)) if width else text

    return re.sub(r"%([-_0^#]?)(\d{0,2})(:z|.)", field, wanted, flags=re.S)


_TABLE_FIELDS = (("minute", 0, 59), ("hour", 0, 23), ("day-of-month", 1, 31), ("month", 1, 12), ("day-of-week", 0, 7))
_TABLE_NAMES = set("jan feb mar apr may jun jul aug sep oct nov dec sun mon tue wed thu fri sat".split())


def _bad_table(text: str) -> Optional[tuple[int, str]]:
    """The first mistake in a crontab: (line, what is wrong), as cron counts."""
    for number, row in enumerate(text.split("\n")[:2000]):
        row = row.strip()
        if not row or row.startswith("#") or re.match(r"[A-Za-z_]\w*\s*=", row):
            continue
        if row.startswith("@"):
            if row.split()[0] not in ("@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly"):
                return number, "time specifier"
            continue
        fields = row.split(None, 5)
        for (name, least, most), field in zip(_TABLE_FIELDS, fields + [""] * 5):
            for part in field.split(","):
                match = re.fullmatch(r"(\*|\d{1,2}|[A-Za-z]{3})(?:-(\d{1,2}|[A-Za-z]{3}))?(?:/\d{1,3})?", part)
                if match is None or any(
                    (int(g) < least or int(g) > most) if g.isdecimal() else g != "*" and g.lower() not in _TABLE_NAMES
                    for g in match.groups() if g
                ):
                    # Counted after the newline, once that has been read.
                    return number + (field == fields[-1] if fields else 0), name
    return None


def signal_number(name: str) -> Optional[int]:
    """``9``, ``KILL``, ``SIGKILL`` or ``kill`` as a number."""
    if name.isdecimal():
        return int(name) if len(name) < 3 and (int(name) in _SIGNALS or int(name) == 0) else None
    wanted = name.upper().removeprefix("SIG")
    return next((number for number, known in _SIGNALS.items() if known == wanted), 0 if wanted == "EXIT" else None)


def signal_name(number: int) -> Optional[str]:
    return _SIGNALS.get(number)


def _mount_options(asked: list[str], kind: str, memory: int) -> str:
    """The options of a new mount in the kernel's order and units."""
    access = "ro" if "ro" in asked else "rw"
    flags = [name for name in ("nosuid", "nodev", "noexec", "noatime", "nodiratime") if name in asked]
    if "noatime" not in asked:
        flags.append("relatime")
    own = []
    for option in asked if kind in ("tmpfs", "ramfs") else ():
        size = re.fullmatch(r"size=(\d{1,12})([kKmMgG%]?)", option)
        if size:
            number = int(size.group(1))
            unit = size.group(2).lower()
            own.append(f"size={memory * number // 100 if unit == '%' else number * {'': 1, 'k': 1024, 'm': 1 << 20, 'g': 1 << 30}[unit] // 1024}k")
        elif re.fullmatch(r"(mode|uid|gid|nr_inodes)=\w{1,16}", option):
            own.append(option)
    return ",".join([access, *flags, *own])


_CRONTAB_MARK = "# DO NOT EDIT THIS FILE - edit the master and reinstall.\n"


_DMESG_WORDS = frozenset("--ctime --clear --read-clear --notime --decode --human --kernel --userspace --nopager --reltime --force-prefix --color --raw --follow "
                         "--syslog --show-delta --console-off --console-on".split())

class SystemCommands:
    """Mixin: identity, process and network commands."""

    # -- identity ----------------------------------------------------------

    def _cmd_uname(self, args, shell, username, is_root):
        i = self.identity
        if not args or args == ["-s"]:
            return "Linux\n", 0
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        wrong = next((c for c in flags if c not in "asnrvmpio"), None)
        extra = next((a for a in args if not a.startswith("-")), None)
        if wrong or extra:
            what = f"invalid option -- '{wrong}'" if wrong else f"extra operand ‘{extra}’"
            return err(f"uname: {what}\nTry 'uname --help' for more information.\n"), 1
        if "a" in flags or "--all" in args:
            return i.uname_a + "\n", 0
        parts = []
        if "s" in flags:
            parts.append("Linux")
        if "n" in flags:
            parts.append(i.hostname)
        if "r" in flags:
            parts.append(i.kernel)
        if "v" in flags:
            parts.append(i.kernel_build)
        if "m" in flags or "p" in flags or "i" in flags:
            parts.append(i.arch)
        if "o" in flags:
            parts.append("GNU/Linux")
        return (" ".join(parts) if parts else "Linux") + "\n", 0

    def _cmd_arch(self, args, shell, username, is_root):
        return self.identity.arch + "\n", 0

    def _cmd_nproc(self, args, shell, username, is_root):
        return f"{self.identity.cpu_cores}\n", 0

    def _cmd_lscpu(self, args, shell, username, is_root):
        return hostfacts.lscpu(self.identity), 0

    def _cmd_lsb_release(self, args, shell, username, is_root):
        i = self.identity
        flags = "".join(a.lstrip("-") for a in args)
        short = "s" in flags
        fields = [
            ("i", "Distributor ID", "Ubuntu"),
            ("d", "Description", f"Ubuntu {i.os_version} LTS"),
            ("r", "Release", "20.04"),
            ("c", "Codename", "focal"),
        ]
        wanted = [f for f in fields if f[0] in flags or "a" in flags or "all" in flags]
        if not wanted:
            return err("No LSB modules are available.\n"), 0
        head = "No LSB modules are available.\n" if "a" in flags and not short else ""
        return head + "".join((value if short else f"{label}:\t{value}") + "\n" for _f, label, value in wanted), 0

    # -- memory, disk, time ------------------------------------------------

    @staticmethod
    def _free_human(kb: int) -> str:
        value = float(kb)
        for unit in ("Ki", "Mi", "Gi", "Ti"):
            if value < 1024 or unit == "Ti":
                break
            value /= 1024
        return f"{value:.1f}{unit}" if value < 10 else f"{value:.0f}{unit}"

    def _cmd_free(self, args, shell, username, is_root):
        m = hostfacts.memory(self.identity)
        flags = "".join(a.lstrip("-") for a in args if a.startswith("-"))
        if "h" in flags or "human" in flags:
            convert = self._free_human
        else:
            divisor = 1
            if "b" in flags and "bytes" not in flags:
                convert = lambda kb: str(kb * 1024)  # noqa: E731
            else:
                if "m" in flags or "mebi" in flags:
                    divisor = 1024
                elif "g" in flags or "gibi" in flags:
                    divisor = 1024 * 1024
                convert = lambda kb: str(kb // divisor)  # noqa: E731
        held = hostfacts.held_by_huge_pages(m, procfs.huge_pages(shell))
        memory = [m.total, m.used + held, m.free - held, m.shared, m.buff_cache, max(0, m.available - held)]
        swap = [m.swap_total, m.swap_used, m.swap_total - m.swap_used]
        lines = [
            "              total        used        free      shared  buff/cache   available",
            "Mem:" + f"{convert(memory[0]):>15}" + "".join(f"{convert(v):>12}" for v in memory[1:]),
            "Swap:" + f"{convert(swap[0]):>14}" + "".join(f"{convert(v):>12}" for v in swap[1:]),
        ]
        if "t" in flags:
            total = [m.total + m.swap_total, m.used + m.swap_used, m.free + m.swap_total - m.swap_used]
            lines.append("Total:" + f"{convert(total[0]):>13}" + "".join(f"{convert(v):>12}" for v in total[1:]))
        return "\n".join(lines) + "\n", 0

    def _cmd_df(self, args, shell, username, is_root):
        from honeypot.core.commands_files import human_size

        i = self.identity
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        human = "h" in flags
        # ext4 keeps five percent back for root, so Used + Avail < Size.
        reserved = int(i.disk_total_kb * 0.05)
        run = i.mem_kb // 10
        run_used = 900 + hostfacts.seeded(i, "df").randint(0, 900)
        filesystems = [
            ("udev", "devtmpfs", i.mem_kb // 2, 0, i.mem_kb // 2, "/dev"),
            ("tmpfs", "tmpfs", run, run_used, run - run_used, "/run"),
            ("/dev/vda1", "ext4", i.disk_total_kb, i.disk_used_kb, i.disk_total_kb - i.disk_used_kb - reserved, "/"),
            ("tmpfs", "tmpfs", i.mem_kb // 2, 0, i.mem_kb // 2, "/dev/shm"),
            ("tmpfs", "tmpfs", 5120, 0, 5120, "/run/lock"),
            ("tmpfs", "tmpfs", i.mem_kb // 2, 0, i.mem_kb // 2, "/sys/fs/cgroup"),
        ]
        for row in shell.machine.mounted:
            source, target, kind, settings = row.split()[:4]
            if kind == "tmpfs":
                limit = re.search(r"size=(\d+)k", settings)
                room = int(limit.group(1)) if limit else i.mem_kb // 2
                filesystems.append((source, kind, room, 0, room, target))
        operands = [a for a in args if not a.startswith("-")]
        if operands:
            # Asked about a path: the filesystem that holds it.
            path = self._path(operands[0])
            if not self.fs.exists(path):
                return err(f"df: {operands[0]}: No such file or directory\n"), 1
            best = max((f for f in filesystems if path == f[5] or path.startswith(f[5].rstrip("/") + "/")),
                       key=lambda f: len(f[5]))
            filesystems = [best]

        def size(kb: int) -> str:
            return (human_size(kb * 1024) if kb else "0") if human else str(kb)

        header = ["Filesystem"] + (["Type"] if "T" in flags else []) + (
            ["Inodes", "IUsed", "IFree", "IUse%", "Mounted on"] if "i" in flags else
            ["Size", "Used", "Avail", "Use%", "Mounted on"] if human else
            ["1K-blocks", "Used", "Available", "Use%", "Mounted on"])
        rows = [header]
        for name, kind, total, used, available, mount in filesystems:
            if "i" in flags:
                # One inode to 16 kB on ext4, one to a page in memory.
                total = total // 16 if kind == "ext4" else i.mem_kb // 8
                used = used // 160 if kind == "ext4" else 1 + len(mount) * 31 % 700
                available = total - used
                cells = [f"{n // 1024}K" if human and n > 9999 else str(n) for n in (total, used, available)]
            else:
                cells = [size(total), size(used), size(available)]
            percent = f"{-(-used * 100 // (used + available)) if used else 0}%"
            rows.append([name] + ([kind] if "T" in flags else []) + [*cells, percent, mount])
        least = [14] + ([4] if "T" in flags else []) + [5, 5, 5, 4, 0]
        widths = [max(least[n], *(len(row[n]) for row in rows)) for n in range(len(header))]
        left = {0, 1} if "T" in flags else {0}
        return "".join(" ".join(
            cell if n == len(row) - 1 else cell.ljust(widths[n]) if n in left else cell.rjust(widths[n])
            for n, cell in enumerate(row)) + "\n" for row in rows), 0

    def _uptime_line(self, users: int = 1) -> str:
        secs = int(self.identity.uptime_seconds)
        days, rest = divmod(secs, 86400)
        hours, minutes = rest // 3600, (rest % 3600) // 60
        if days:
            up = f"{days} day{'s' if days != 1 else ''}, {hours:2d}:{minutes:02d}"
        elif hours:
            up = f"{hours:2d}:{minutes:02d}"
        else:
            up = f"{minutes} min"
        load = hostfacts.load_average(self.identity)
        return (f" {self._now().strftime('%H:%M:%S')} up {up}, {users:2d} user{'s' if users != 1 else ''},  "
                f"load average: {load[0]:.2f}, {load[1]:.2f}, {load[2]:.2f}\n")

    def _cmd_uptime(self, args, shell, username, is_root):
        if "-s" in args:
            return datetime.fromtimestamp(self.identity.boot_time, self._tz()).strftime("%Y-%m-%d %H:%M:%S") + "\n", 0
        return self._uptime_line(len(self._logged_in(shell, username, is_root))), 0

    def _login_origin(self, shell) -> str:
        return shell.client_ip or self.identity.last_login_ip

    def _logged_in(self, shell, username, is_root) -> list[tuple[str, str, str, float, str]]:
        """Everybody at a terminal: account, terminal, origin, since when, doing what."""
        from honeypot.core.shell_state import shell_states

        name = "root" if is_root else (username or "user")
        found = [(name, shell.tty, self._login_origin(shell), shell.login_time, "w")] if shell.seated else []
        found += [(other.username, other.tty, self._login_origin(other), other.login_time, "-bash")
                  for other in shell_states.beside(shell) if other.seated]
        return sorted(found, key=lambda row: int(row[1].partition("/")[2]))

    def _cmd_w(self, args, shell, username, is_root):
        there = self._logged_in(shell, username, is_root)
        out = self._uptime_line(len(there)) + "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
        for name, tty, origin, since, doing in there:
            login = datetime.fromtimestamp(since, self._tz()).strftime("%H:%M")
            idle = "0.00s" if doing == "w" else f"{min(59, int(time.time() - since) % 60)}.00s"
            out += f"{name[:8]:<8} {tty:<8} {origin[:16]:<16} {login}   {idle:>6}  0.03s  0.00s {doing}\n"
        return out, 0

    def _cmd_who(self, args, shell, username, is_root):
        return "".join(f"{name:<8} {tty:<12} {datetime.fromtimestamp(since, self._tz()):%Y-%m-%d %H:%M} ({origin})\n"
                       for name, tty, origin, since, _doing in self._logged_in(shell, username, is_root)), 0

    def _cmd_last(self, args, shell, username, is_root):
        name = ("root" if is_root else (username or "user"))[:8]
        when = datetime.fromtimestamp(shell.login_time, self._tz())
        boot = datetime.fromtimestamp(self.identity.boot_time, self._tz())
        before, origin = shell.login_before
        earlier = ""
        if before > self.identity.boot_time and origin:
            began = datetime.fromtimestamp(before, self._tz())
            stayed = self._seeded(f"stay:{int(before)}").randint(120, 5400)
            over = datetime.fromtimestamp(min(before + stayed, shell.login_time - 5), self._tz())
            stayed = int(over.timestamp() - before)
            earlier = (f"{'root':<8} pts/0        {origin[:16]:<16} {began:%a %b %e %H:%M} - {over:%H:%M}  "
                       f"({stayed // 3600:02d}:{stayed % 3600 // 60:02d})\n")
        return (
            f"{name:<8} {shell.tty:<12} {self._login_origin(shell)[:16]:<16} {when.strftime('%a %b %e %H:%M')}   still logged in\n{earlier}"
            f"reboot   system boot  {self.identity.kernel[:16]:<16} {boot.strftime('%a %b %e %H:%M')}   still running\n"
            f"\nwtmp begins {boot.strftime('%a %b %e %H:%M:%S %Y')}\n"
        ), 0

    def _cmd_date(self, args, shell, username, is_root):
        flags, values, operands = self._split_flags(args, "dsrf")
        long = {a.partition("=")[0]: a.partition("=")[2] for a in args if a.startswith("--")}
        utc = "u" in flags or "--utc" in long or "--universal" in long
        zone = timezone.utc if utc else self._tz()
        given = values.get("d", long.get("--date"))
        given = given if given is not None else values.get("s", long.get("--set"))
        moment, refused = self._now().astimezone(zone), ""
        if given is not None:
            seconds = moment_of(given, False, zone)
            if seconds is None:
                return err(f"date: invalid date ‘{given}’\n"), 1
            moment = datetime.fromtimestamp(seconds, zone)
            if "s" in values or "--set" in long:
                # It says what the time would have been either way.
                refused = "" if is_root else err("date: cannot set date: Operation not permitted\n")
                if is_root:
                    shell.machine.clock = seconds - time.time()
        elif "r" in values or "--reference" in long:
            name = values.get("r", long.get("--reference", ""))
            entry = self.fs.lookup(self._path(name))
            if entry is None:
                return err(f"date: {name}: No such file or directory\n"), 1
            moment = datetime.fromtimestamp(entry.when(), zone)
        formats = [a[1:257] for a in operands if a.startswith("+")]
        extra = next((a for a in operands if not a.startswith("+")), None)
        if len(formats) > 1 or extra is not None and formats:
            return err(f"date: extra operand ‘{extra or '+' + formats[1]}’\nTry 'date --help' for more information.\n"), 1
        if extra is not None:
            return err(f"date: invalid date ‘{extra}’\n"), 1
        if "R" in flags or "--rfc-email" in long:
            formats = ["%a, %d %b %Y %H:%M:%S %z"]
        elif "I" in flags or "--iso-8601" in long:
            formats = ["%F" if long.get("--iso-8601", "") not in ("seconds", "s") else "%FT%T%:z"]
        return refused + _date_text(moment, formats[0] if formats else "%a %b %e %H:%M:%S %Z %Y") + "\n", 1 if refused else 0

    # -- processes ---------------------------------------------------------

    def _all_processes(self, shell, username, is_root, command: str) -> list[Process]:
        """The host's processes, the visitor's own, and the command asking."""
        name = "root" if is_root else (username or "user")
        own = [proc for proc, _when in procfs.session_processes(shell, self.identity)]
        front = shell.front_pid
        return [*(proc for proc in (*self._processes(), *own) if not shell.machine.hides(proc.pid)), Process(
            shell.last_pid + 12 + len(shell.history), front, name, command, command.split()[0], 10624, 3284, tty=shell.seat, stat="R+")]

    def _cmd_ps(self, args, shell, username, is_root):
        table = self._all_processes(shell, username, is_root, " ".join(["ps", *args]))
        asking = table[-1]
        table += [replace(asking, pid=asking.pid + n, command=beside, name=posixpath.basename(beside.split()[0])[:15], stat="S+",
                          vsz=6432 + 4 * n, rss=720 + 4 * n)
                  for n, beside in enumerate(self.beside, 1) if beside.split()]
        own = {p.pid: when for p, when in procfs.own_processes(shell, self.identity)}
        own.update({asking.pid + n: time.time() for n in range(16)})
        ahead, zone = shell.machine.clock, self._tz()
        uids: dict[str, int] = {}
        rows = []
        for proc in sorted(table, key=lambda p: p.pid):
            began = own.get(proc.pid) or shell.machine.since(proc, self.identity)
            if proc.user not in uids:
                uids[proc.user] = self._uid_of(proc.user)
            rows.append(ps.Row(proc, datetime.fromtimestamp(began + ahead, zone), 0 if proc.pid in own else
                               bootlog.cpu_seconds(proc.name, proc.pid, time.time() - began, proc.kernel), uids[proc.user]))
        me = "root" if is_root else (username or "user")
        return ps.show(args, rows, shell.seat, me, self._now(), self.identity.mem_kb, self.identity.cpu_cores)

    def _cmd_top(self, args, shell, username, is_root):
        i = self.identity
        m = hostfacts.memory(i)
        rows = self._all_processes(shell, username, is_root, "top")
        userland = [p for p in rows if not p.kernel]
        running = 1
        mib = 1024.0
        out = [
            "top -" + self._uptime_line(len(self._logged_in(shell, username, is_root))).rstrip("\n"),
            f"Tasks: {len(rows):3d} total, {running:3d} running, {len(rows) - running:3d} sleeping,   0 stopped,   0 zombie",
            "%Cpu(s):  0.3 us,  0.2 sy,  0.0 ni, 99.5 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st",
            f"MiB Mem : {m.total / mib:8.1f} total, {m.free / mib:8.1f} free, {m.used / mib:8.1f} used, {m.buff_cache / mib:8.1f} buff/cache",
            f"MiB Swap: {m.swap_total / mib:8.1f} total, {(m.swap_total - m.swap_used) / mib:8.1f} free, {m.swap_used / mib:8.1f} used. {m.available / mib:8.1f} avail Mem ",
            "",
            "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND",
        ]
        ordered = sorted(userland, key=lambda p: -p.rss) + [p for p in rows if p.kernel]
        own = {p.pid for p, _when in procfs.own_processes(shell, i)}
        for proc in ordered[:60]:
            used = 0 if proc.pid in own else bootlog.cpu_seconds(proc.name, proc.pid, time.time() - shell.machine.since(proc, i), proc.kernel)
            state = "R" if proc.name == "top" else ("I" if proc.kernel and proc.stat.startswith("I") else "S")
            out.append(
                f"{proc.pid:>7} {ps.short_user(proc.user):<8}  20   0 {proc.vsz:>7} {proc.rss:>6} {proc.rss * 2 // 3:>6} {state} "
                f"{0.0:5.1f} {proc.rss * 100 / i.mem_kb:5.1f} {used // 60:>3}:{used % 60:02d}.{(proc.pid * 13) % 100:02d} {proc.name[:15]}"
            )
        return "\n".join(out) + "\n", 0

    def _matching(self, shell, username, is_root, patterns: list[str], full: bool, exact: bool) -> list[Process]:
        found = []
        for proc in self._all_processes(shell, username, is_root, "pgrep")[:-1]:
            subject = proc.command if full else proc.name
            for pattern in patterns:
                if (subject == pattern) if exact else (pattern in subject):
                    found.append(proc)
                    break
        return found

    def _cmd_pgrep(self, args, shell, username, is_root):
        flags, _values, patterns = self._split_flags(args, "uUGgPts")
        if not patterns:
            return err("pgrep: no matching criteria specified\nTry `pgrep --help' for more information.\n"), 2
        found = self._matching(shell, username, is_root, patterns, "f" in flags, "x" in flags)
        if "c" in flags:
            return f"{len(found)}\n", 0 if found else 1
        lines = [f"{p.pid} {p.name}" if "l" in flags else (f"{p.pid} {p.command}" if "a" in flags else str(p.pid)) for p in found]
        return "\n".join(lines) + ("\n" if lines else ""), 0 if found else 1

    def _cmd_pidof(self, args, shell, username, is_root):
        names = [a for a in args if not a.startswith("-")]
        found = self._matching(shell, username, is_root, names, False, True)
        return (" ".join(str(p.pid) for p in reversed(found)) + "\n", 0) if found else ("", 1)

    #: What systemd starts again: always, or when a signal like KILL ends it.
    _RESTARTED = {"systemd-journal": "always", "systemd-logind": "always", "systemd-network": "always", "systemd-resolve": "always",
                  "systemd-timesyn": "always", "systemd-udevd": "always", "agetty": "always", "sshd": "failure", "cron": "failure",
                  "mysqld": "failure", "rsyslogd": "failure"}

    def _kill(self, shell, is_root, victims: list[Process], signal: int = 15) -> None:
        self.signal = signal
        gone = {p.pid for p in victims if p.pid > 1 and not p.kernel and (is_root or p.user == shell.acting(shell.username, is_root)[0])}
        shell.machine.kill(gone)
        for proc in victims:
            again = self._RESTARTED.get(proc.name, "") if proc.pid in gone and proc.ppid == 1 else ""
            if again == "always" or again == "failure" and signal not in (1, 2, 13, 15):
                shell.machine.start(self.identity, proc.name, shell.spawn() + 40 + len(shell.machine.killed))
        for job in shell.jobs:
            if job.pid in gone:
                jobs.signalled(job, signal)
        from honeypot.core.shell_state import shell_states

        for other in shell_states.beside(shell):
            for job in other.jobs:
                if job.pid in gone:
                    jobs.signalled(job, signal)
            # An interactive bash ignores a TERM; the sshd above it does not.
            if other.hang_up is not None and (other.pid in gone and signal in (1, 9) or gone & {other.pid - 1, other.pid - 2}):
                other.hang_up()

    def _cmd_kill(self, args, shell, username, is_root):
        usage = err("kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n"), 2
        if args[:1] in (["-l"], ["-L"]):
            return self._signals(args[1:])
        targets = list(args)
        if targets[:1] in (["-s"], ["-n"]):
            wanted, targets = targets[1] if len(targets) > 1 else "", targets[2:]
        elif targets and re.match(r"-.", targets[0]) and targets[0] != "--":
            wanted, targets = targets[0][1:], targets[1:]
        else:
            wanted = "TERM"
        targets = targets[1:] if targets[:1] == ["--"] else targets
        signal = signal_number(wanted)
        if not targets and signal is not None:
            return usage
        if signal is None:
            return err(self.voice.builtin(f"kill: {wanted}: invalid signal specification")), 1
        known = {p.pid: p for p in self._all_processes(shell, username, is_root, "kill")}
        theirs = {job.pid: job for job in shell.jobs if job.running}
        out, code = [], 0
        for target in targets:
            if target.startswith("%") and not self.by_path:
                job = jobs.find(shell, target)
                if job is None or not job.running:
                    out.append(self.voice.builtin(f"kill: {target}: no such job"))
                    code = 1
                else:
                    jobs.signalled(job, signal)
                continue
            if not re.fullmatch(r"-?\d+", target):
                out.append(self.voice.builtin(f"kill: {target}: arguments must be process or job IDs"))
                code = 1
                continue
            pid = abs(int(target[:10]))
            proc = known.get(pid)
            if pid in theirs:
                jobs.signalled(theirs[pid], signal)
            elif proc is None:
                out.append(self.voice.builtin(f"kill: ({target}) - No such process"))
                code = 1
            elif not is_root and proc.user != (username or "user"):
                out.append(self.voice.builtin(f"kill: ({target}) - Operation not permitted"))
                code = 1
            elif signal:
                self._kill(shell, is_root, [proc], signal)
        said = "".join(out)
        if self.by_path:
            # The program of that name, not the shell's builtin.
            said = "".join(
                f"kill: failed to parse argument: '{found.group(1)}'\n" if (found := re.search(r"kill: (.*): arguments must be", text)) else
                f"kill: ({found.group(1)}): {found.group(2)}\n" if (found := re.search(r"kill: \((.*?)\) - (.*)", text)) else text
                for text in out)
        return err(said), code

    def _signals(self, asked: list[str]) -> tuple[str, int]:
        """``kill -l``: the table, or the other name of each signal asked for."""
        if not asked:
            cells = [f"{number:2d}) SIG{name}" for number, name in _SIGNALS.items()]
            return "".join("\t".join(cells[i:i + 5]) + "\n" for i in range(0, len(cells), 5)), 0
        out, code = [], 0
        for word in asked:
            number = signal_number(str(int(word) & 127) if word.isdecimal() and len(word) < 9 else word)
            if number is None:
                out.append(err(self.voice.builtin(f"kill: {word}: invalid signal specification")))
                code = 1
            else:
                out.append(f"{_SIGNALS.get(number, 'EXIT') if word.isdecimal() else number}\n")
        return "".join(out), code

    def _cmd_pkill(self, args, shell, username, is_root):
        flags, _values, patterns = self._split_flags(args, "uUGgPts")
        patterns = [p for p in patterns if not p.isdecimal() or len(patterns) == 1]
        if not patterns:
            return err("pkill: no matching criteria specified\nTry `pkill --help' for more information.\n"), 2
        found = self._matching(shell, username, is_root, patterns, "f" in flags, "x" in flags)
        self._kill(shell, is_root, found, self._signal_of(args))
        return "", 0 if found else 1

    @staticmethod
    def _signal_of(args: list[str]) -> int:
        """The signal ``pkill -9`` and ``killall -KILL`` ask for."""
        named = next((a[1:] for a in args if re.match(r"-(?:\d+|SIG[A-Z]+|[A-Z]{3,})$", a)), "TERM")
        return signal_number(named) or 15

    def _cmd_killall(self, args, shell, username, is_root):
        names = [a for a in args if not a.startswith("-")]
        if not names:
            return err("Usage: killall [OPTION]... [--] NAME...\n"), 1
        out, code = [], 0
        for name in names:
            found = self._matching(shell, username, is_root, [name], False, True)
            if not found:
                out.append(f"{name}: no process found")
                code = 1
            self._kill(shell, is_root, found, self._signal_of(args))
        return err(out), code

    # -- network -----------------------------------------------------------

    def _cmd_ifconfig(self, args, shell, username, is_root):
        i = self.identity
        rx_bytes, rx, tx_bytes, tx = hostfacts.interface_counters(i)
        mac = i.mac.split(":")
        link_local = f"fe80::{int(mac[0], 16) ^ 2:x}{mac[1]}:{mac[2]}ff:fe{mac[3]}:{mac[4]}{mac[5]}"
        return (
            "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            f"        inet {i.ip}  netmask {i.netmask}  broadcast {i.gateway.rsplit('.', 1)[0]}.255\n"
            f"        inet6 {link_local}  prefixlen 64  scopeid 0x20<link>\n"
            f"        ether {i.mac}  txqueuelen 1000  (Ethernet)\n"
            f"        RX packets {rx}  bytes {rx_bytes} ({rx_bytes / 1e6:.1f} MB)\n"
            "        RX errors 0  dropped 0  overruns 0  frame 0\n"
            f"        TX packets {tx}  bytes {tx_bytes} ({tx_bytes / 1e6:.1f} MB)\n"
            "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n"
            "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
            "        inet 127.0.0.1  netmask 255.0.0.0\n"
            "        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n"
            "        loop  txqueuelen 1000  (Local Loopback)\n"
            "        RX packets 2104  bytes 184320 (184.3 KB)\n"
            "        RX errors 0  dropped 0  overruns 0  frame 0\n"
            "        TX packets 2104  bytes 184320 (184.3 KB)\n"
            "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n"
        ), 0

    def _cmd_ip(self, args, shell, username, is_root):
        i = self.identity
        words = [a for a in args if not a.startswith("-")]
        brief = any(a in ("-br", "-brief") for a in args)
        subject = words[0] if words else ""
        prefix = i.ip.rsplit(".", 1)[0]
        if subject.startswith("a"):
            if brief:
                return f"lo               UNKNOWN        127.0.0.1/8 ::1/128 \neth0             UP             {i.ip}/24 \n", 0
            return (
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
                "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                "    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n"
                "    inet6 ::1/128 scope host \n       valid_lft forever preferred_lft forever\n"
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"
                f"    link/ether {i.mac} brd ff:ff:ff:ff:ff:ff\n"
                f"    inet {i.ip}/24 brd {prefix}.255 scope global eth0\n"
                "       valid_lft forever preferred_lft forever\n"
            ), 0
        if subject.startswith("r"):
            return (
                f"default via {i.gateway} dev eth0 proto static \n"
                f"{prefix}.0/24 dev eth0 proto kernel scope link src {i.ip} \n"
            ), 0
        if subject.startswith("l"):
            return (
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n"
                "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000\n"
                f"    link/ether {i.mac} brd ff:ff:ff:ff:ff:ff\n"
            ), 0
        if subject.startswith("n"):
            return f"{i.gateway} dev eth0 lladdr {hostfacts.gateway_mac(i)} REACHABLE\n", 0
        return err("Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n"
                "where  OBJECT := { link | address | route | neigh | rule | netns }\n"), 255

    def _cmd_route(self, args, shell, username, is_root):
        i = self.identity
        prefix = i.ip.rsplit(".", 1)[0]
        return (
            "Kernel IP routing table\n"
            "Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\n"
            f"{'0.0.0.0' if '-n' in args else 'default':<15} {i.gateway:<15} 0.0.0.0         UG    0      0        0 eth0\n"
            f"{prefix + '.0':<15} 0.0.0.0         255.255.255.0   U     0      0        0 eth0\n"
        ), 0

    def _connections(self, shell) -> list[tuple[str, str, int, str, int]]:
        """Established connections: the visitor's own."""
        if not shell.client_ip:
            return []
        return [("tcp", self.identity.ip, 22, shell.client_ip, shell.client_port or 40000)]

    @staticmethod
    def _socket_flags(args: list[str]) -> str:
        return "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))

    def _cmd_netstat(self, args, shell, username, is_root):
        flags = self._socket_flags(args)
        if "r" in flags:
            return self._cmd_route(["-n"] if "n" in flags else [], shell, username, is_root)
        if "i" in flags:
            _rxb, rx, _txb, tx = hostfacts.interface_counters(self.identity)
            return (
                "Kernel Interface table\n"
                "Iface      MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\n"
                f"eth0      1500 {rx:>8}      0      0 0      {tx:>8}      0      0      0 BMRU\n"
                "lo       65536     2104      0      0 0          2104      0      0      0 LRU\n"
            ), 0
        numeric = "n" in flags
        listening = "l" in flags or "a" in flags
        established = "l" not in flags
        want_tcp = "t" in flags or "u" not in flags
        want_udp = "u" in flags or "t" not in flags
        programs = "p" in flags

        def endpoint(address: str, port: int) -> str:
            host = address
            if not numeric:
                host = {"127.0.0.1": "localhost", "127.0.0.53": "localhost", "::": "[::]"}.get(address, address)
            service = str(port) if numeric else _SERVICES.get(port, str(port))
            return f"{':::' if address == '::' and numeric else host + ':'}{service}"

        title = "(only servers)" if "l" in flags else ("(servers and established)" if "a" in flags else "(w/o servers)")
        lines = [f"Active Internet connections {title}"]
        header = "Proto Recv-Q Send-Q Local Address           Foreign Address         State      "
        lines.append(header + (" PID/Program name    " if programs else ""))
        rows = []
        if established and want_tcp:
            for proto, local, lport, remote, rport in self._connections(shell):
                rows.append((proto, f"{local}:{'ssh' if not numeric else lport}", f"{remote}:{rport}", "ESTABLISHED",
                             f"{shell.pid - 2}/sshd: root@pts"))
        if listening:
            for sock in self._listeners():
                if (sock.proto == "tcp" and not want_tcp) or (sock.proto == "udp" and not want_udp):
                    continue
                proto = sock.proto + ("6" if sock.address == "::" else "")
                peer = ":::*" if sock.address == "::" else "0.0.0.0:*"
                owner = f"{sock.pid}/{sock.program}" if (is_root or sock.pid == 0) else "-"
                rows.append((proto, endpoint(sock.address, sock.port), peer,
                             "LISTEN" if sock.proto == "tcp" else "", owner))
        for proto, local, peer, state, owner in rows:
            line = f"{proto:<5} {0:>6} {0:>6} {local:<23} {peer:<23} {state:<11}"
            lines.append(line + (f" {owner[:19]:<19}" if programs else ""))
        return "\n".join(l.rstrip() if not programs else l for l in lines) + "\n", 0

    def _cmd_ss(self, args, shell, username, is_root):
        flags = self._socket_flags(args)
        if "s" in flags and len(flags.replace("s", "")) == 0:
            listeners = self._listeners()
            tcp = sum(1 for s in listeners if s.proto == "tcp")
            return (
                f"Total: {140 + len(listeners)}\n"
                f"TCP:   {tcp + 1} (estab 1, closed 0, orphaned 0, timewait 0)\n\n"
                "Transport Total     IP        IPv6\nRAW\t  0         0         0        \n"
                f"UDP\t  {len(listeners) - tcp}         {len(listeners) - tcp}         0        \n"
                f"TCP\t  {tcp + 1}         {tcp}         1        \nINET\t  {len(listeners) + 1}         {len(listeners)}         1        \n"
                "FRAG\t  0         0         0        \n\n"
            ), 0
        listening = "l" in flags or "a" in flags
        established = "l" not in flags
        want_tcp = "t" in flags or "u" not in flags
        want_udp = "u" in flags or "t" not in flags
        programs = "p" in flags
        rows: list[list[str]] = []
        if "H" not in flags:
            rows.append(["Netid", "State", "Recv-Q", "Send-Q", "Local Address:Port", "Peer Address:Port", "Process"])
        if listening:
            # The same sockets netstat lists, in ss's notation.
            for sock in self._listeners():
                if (sock.proto == "tcp" and not want_tcp) or (sock.proto == "udp" and not want_udp):
                    continue
                if sock.address == "::":
                    local, peer = f"[::]:{sock.port}", "[::]:*"
                elif sock.address == "127.0.0.53":
                    local, peer = f"127.0.0.53%lo:{sock.port}", "0.0.0.0:*"
                else:
                    local, peer = f"{sock.address}:{sock.port}", "0.0.0.0:*"
                owner = f'users:(("{sock.program}",pid={sock.pid},fd={3 + sock.port % 9}))' if (programs and is_root) else ""
                rows.append([sock.proto, "LISTEN" if sock.proto == "tcp" else "UNCONN", "0", str(sock.backlog), local, peer, owner])
        if established and want_tcp:
            for proto, local, lport, remote, rport in self._connections(shell):
                owner = f'users:(("sshd",pid={shell.pid - 2},fd=4))' if (programs and is_root) else ""
                rows.append([proto, "ESTAB", "0", "0", f"{local}:{lport}", f"{remote}:{rport}", owner])
        if "t" in flags and "u" not in flags or "u" in flags and "t" not in flags:
            # Asked for one kind of socket, it does not say which.
            return table([row[1:] for row in rows], left=(0, 5)), 0
        return table(rows, left=(0, 1, 6)), 0

    def _resolve_host(self, host: str) -> Optional[str]:
        """An address for ``host``; None for a name that cannot have one."""
        if dropper.is_ip_literal(host):
            return host
        for line in (self.fs.read("/etc/hosts") or b"").decode("utf-8", "replace").splitlines():
            fields = line.split("#", 1)[0].split()
            if host in fields[1:]:
                return fields[0]
        return dropper.resolved_address(host, self.identity.seed) if dropper.may_resolve(host) else None

    def _cmd_nslookup(self, args, shell, username, is_root):
        names = [a for a in args if not a.startswith("-")]
        if not names:
            return "", 0
        if self._resolve_host(names[0][:253]) is None:
            return (f"Server:\t\t127.0.0.53\nAddress:\t127.0.0.53#53\n\n** server can't find {names[0][:253]}: NXDOMAIN\n\n"), 1
        return (
            "Server:\t\t127.0.0.53\nAddress:\t127.0.0.53#53\n\n"
            f"Non-authoritative answer:\nName:\t{names[0][:253]}\nAddress: {self._resolve_host(names[0][:253])}\n\n"
        ), 0

    def _cmd_host(self, args, shell, username, is_root):
        names = [a for a in args if not a.startswith("-")]
        if not names:
            return err("Usage: host [-aCdilrTvVw] [-c class] [-N ndots] [-t type] [-W time]\n            [-R number] [-m flag] hostname [server]\n"), 1
        if self._resolve_host(names[0][:253]) is None:
            return f"Host {names[0][:253]} not found: 3(NXDOMAIN)\n", 1
        return f"{names[0][:253]} has address {self._resolve_host(names[0][:253])}\n", 0

    # -- storage and kernel ------------------------------------------------

    def _cmd_lsblk(self, args, shell, username, is_root):
        size = f"{self.identity.disk_total_kb // (1024 * 1024)}G"
        return (
            "NAME   MAJ:MIN RM  SIZE RO TYPE MOUNTPOINT\n"
            f"vda    252:0    0 {size:>4}  0 disk \n"
            f"└─vda1 252:1    0 {size:>4}  0 part /\n"
        ), 0

    def _mount_words(self, args: list[str]) -> tuple[str, str, list[str]]:
        """(option letters, -o and -t together as ``type,option,…``, operands)."""
        letters, chosen, operands, kind = "", [], [], ""
        position = 0
        while position < len(args):
            arg = args[position]
            position += 1
            if arg in ("-o", "-t", "--options", "--types") and position < len(args):
                value = args[position]
                position += 1
                kind, chosen = (value, chosen) if "t" in arg.strip("-")[0] else (kind, chosen + value.split(","))
            elif arg.startswith(("-o", "-t")):
                kind, chosen = (arg[2:], chosen) if arg[1] == "t" else (kind, chosen + arg[2:].split(","))
            elif arg in ("--bind", "--rbind", "--move", "-B", "-R", "-M"):
                chosen.append({"-B": "bind", "-R": "rbind", "-M": "move"}.get(arg, arg[2:]))
            elif arg.startswith("-") and arg not in ("-", "--"):
                letters += arg[1:] if not arg.startswith("--") else arg[2]
            else:
                operands.append(arg)
        return letters, ",".join([kind, *chosen]), operands

    def _cmd_mount(self, args, shell, username, is_root):
        machine = shell.machine
        letters, chosen, operands = self._mount_words(args)
        kind, *chosen = chosen.split(",")
        rows = [row.split() for row in machine.mounts(self.identity)]
        if not operands and not chosen and "a" not in letters:
            return "".join(f"{row[0]} on {row[1]} type {row[2]} ({row[3]})\n" for row in rows if kind in ("", row[2])), 0
        if not is_root:
            return err("mount: only root can do that\n"), 1
        if not operands:
            return ("", 0) if "a" in letters else (err("mount: bad usage\nTry 'mount --help' for more information.\n"), 1)
        target = resolve_path(shell.cwd, operands[-1], shell.home)
        if len(operands) == 1:
            known = next((row for row in rows if target == row[1] or operands[0] == row[0]), None)
            if known is None and "remount" in chosen and self.fs.lookup(target) is None:
                return err(f"mount: {operands[0]}: mount point does not exist.\n"), 32
            if known is None:
                return err(f"mount: {operands[0]}: can't find in /etc/fstab.\n"), 1
            if "remount" in chosen:
                return "", 0
            return err(f"mount: {known[1]}: {known[0]} already mounted on {known[1]}.\n"), 32
        source = operands[0]
        place = self.fs.lookup(target)
        if place is None:
            return err(f"mount: {operands[-1]}: mount point does not exist.\n"), 32
        if "remount" in chosen:
            there = any(row[1] == target for row in rows)
            return ("", 0) if there else (err(f"mount: {operands[-1]}: mount point not mounted or bad option.\n"), 32)
        virtual = {"tmpfs", "proc", "sysfs", "devpts", "devtmpfs", "ramfs", "debugfs", "tracefs", "securityfs", "cgroup"}
        settings = [o for o in chosen if o not in ("bind", "rbind", "move", "defaults", "rw", "loop", "")]
        if "bind" in chosen or "rbind" in chosen:
            path = resolve_path(shell.cwd, source, shell.home)
            held = self.fs.lookup(path)
            if held is None:
                return err(f"mount: {operands[-1]}: special device {source} does not exist.\n"), 32
            if (held.kind == "dir") != (place.kind == "dir"):
                return err(f"mount: {operands[-1]}: mount(2) system call failed: Not a directory.\n"), 32
            over = max((row for row in rows if path == row[1] or path.startswith(row[1].rstrip("/") + "/")), key=lambda row: len(row[1]))
            row = f"{over[0]} {target} {over[2]} {over[3]} 0 0"
        elif place.kind != "dir":
            return err(f"mount: {operands[-1]}: mount point is not a directory.\n"), 32
        elif kind in virtual:
            row = f"{source} {target} {kind} {_mount_options(settings, kind, self.identity.mem_kb)} 0 0"
        else:
            path = resolve_path(shell.cwd, source, shell.home)
            device = self.fs.lookup(path)
            if device is None and ":" in source:
                return err(f"mount: {operands[-1]}: bad option; for several filesystems (e.g. nfs, cifs) you might need a "
                           "/sbin/mount.<type> helper program.\n"), 32
            if device is None:
                return err(f"mount: {operands[-1]}: special device {source} does not exist.\n"), 32
            if kind and kind not in ("auto", "ext4", "ext3", "ext2", "vfat", "xfs", "btrfs", "iso9660", "ntfs", "msdos"):
                return err(f"mount: {operands[-1]}: unknown filesystem type '{kind}'.\n"), 32
            if path != "/dev/vda1":
                return err(f"mount: {operands[-1]}: wrong fs type, bad option, bad superblock on "
                           f"{'/dev/loop0' if device.kind == 'file' else source}, missing codepage or helper program, or other error.\n"), 32
            row = f"{source} {target} ext4 rw,relatime,errors=remount-ro 0 0"
        if len(machine.mounted) < 64:
            machine.mounted.append(row)
        return "", 0

    def _cmd_umount(self, args, shell, username, is_root):
        machine = shell.machine
        letters, _chosen, operands = self._mount_words(args)
        if not operands:
            return ("", 0) if "a" in letters and is_root else (err("umount: bad usage\nTry 'umount --help' for more information.\n"), 1)
        said, failed = [], 0
        for operand in operands:
            path = resolve_path(shell.cwd, operand, shell.home)
            row = next((r for r in reversed(machine.mounts(self.identity)) if r.split()[1] == path or r.split()[0] == operand), None)
            problem = ""
            if row is None:
                problem = "not mounted." if self.fs.lookup(path) is not None else "no mount point specified."
            elif not is_root:
                problem = "must be superuser to unmount."
            elif row not in machine.mounted and "l" not in letters and row.split()[1] not in ("/sys/kernel/security",):
                problem = "target is busy."
            if problem:
                said.append(f"umount: {operand}: {problem}\n")
                failed += 1
            elif row in machine.mounted:
                machine.mounted.remove(row)
            elif row.split()[1] != "/":
                machine.unmounted.add(row.split()[1])
        return err("".join(said)), min(32 * failed, 255)

    def _cmd_dmesg(self, args, shell, username, is_root):
        flags, values, _operands = self._split_flags(
            [f"-l{a[8:]}" if a.startswith("--level=") else {"--ctime": "-T", "--clear": "-C", "--read-clear": "-c", "--notime": "-t",
                                                              "--decode": "-x", "--human": "-H", "--kernel": "-k"}.get(a, a) for a in args], "lfns")
        wrong = next((a for a in args if a.startswith("--") and "=" not in a and a not in _DMESG_WORDS), None)
        if wrong:
            return err(f"dmesg: unrecognized option '{wrong}'\nTry 'dmesg --help' for more information.\n"), 1
        if {"c", "C"} & set(flags) and not is_root:
            return err(f"dmesg: {'read kernel buffer' if 'c' in flags else 'clear kernel buffer'} failed: Operation not permitted\n"), 1
        text = "" if "C" in flags or "n" in values else bootlog.dmesg(
            self.identity, flags, frozenset(filter(None, values.get("l", "").split(","))), shell.machine.ring)
        if {"c", "C"} & set(flags):
            shell.machine.ring = max(shell.machine.ring, time.time() - self.identity.boot_time)
        return text, 0

    def _cmd_lsmod(self, args, shell, username, is_root):
        rows = [("Module", "Size", "Used by"), *(
            (name, str(size), f"{used} {'' if by == '-' else by.rstrip(',')}".rstrip()) for name, size, used, by in kernel_modules.loaded(shell))]
        return "".join(f"{name:<22} {size:>6}  {used}\n" for name, size, used in rows), 0

    def _cmd_sysctl(self, args, shell, username, is_root):
        """The kernel's settings: what ``/proc/sys`` holds, read and written."""
        flags = "".join(a[1:] for a in args if re.fullmatch(r"-[a-zA-Z]+", a))
        names = [a for a in args if not a.startswith("-")]
        shown = (lambda key, value: f"{value}\n") if "n" in flags or "b" in flags else (lambda key, value: f"{key} = {value}\n")
        root = "/proc/sys/"
        if "p" in flags or "f" in flags or "--system" in args:
            path = self._path(names[0]) if names else "/etc/sysctl.conf"
            held = self.fs.read(path)
            if held is None:
                return err(f'sysctl: cannot open "{names[0] if names else path}": No such file or directory\n'), 255
            lines = [line.strip() for line in held.decode("utf-8", "replace").splitlines()[:512]]
            names = [line for line in lines if line and line[0] not in "#;" and "=" in line]
            if not names:
                return "", 0
        elif "a" in flags or "A" in flags or not names:
            if "a" not in flags and "A" not in flags:
                return self._usage("sysctl")
            paths = sorted({p for p in (*self.fs.vfs.nodes, *shell.contents) if p.startswith(root) and self.fs.is_file(p)})
            return "".join(shown(p[len(root):].replace("/", "."), (self.fs.read(p) or b"").decode("utf-8", "replace").strip()) for p in paths), 0
        out, code = [], 0
        for name in names:
            key, equals, value = (part.strip() for part in name.partition("="))
            path = root + (key if "/" in key else key.replace(".", "/"))
            if not self.fs.is_file(path):
                out.append(err(f"sysctl: cannot stat {path}: No such file or directory\n"))
                code = 255
            elif not equals:
                out.append(shown(key, (self.fs.read(path) or b"").decode("utf-8", "replace").strip()))
            elif not is_root:
                out.append(err(f"sysctl: permission denied on key '{key}'\n"))
                code = 255
            else:
                shell.write_content(path, value.encode() + b"\n", False, OWN_OUTPUT)
                out.append(shown(key, value))
        return "".join(out), code

    def _cmd_getent(self, args, shell, username, is_root):
        if not args:
            return err("Usage: getent [OPTION...] database [key ...]\n"), 1
        database, keys = args[0], args[1:]
        if database in ("hosts", "ahosts", "ahostsv4"):
            table = [line.split() for line in (self.fs.read("/etc/hosts") or b"").decode("utf-8", "replace").splitlines()
                     if line.strip() and not line.lstrip().startswith("#")]
            if not keys:
                return "".join(f"{row[0]:<15} {' '.join(row[1:])}\n" for row in table), 0
            out, status = "", 0
            for key in keys[:16]:
                row = next((r for r in table if key in r), None)
                address = None if row else self._resolve_host(key[:253])
                if row is None and address is None:
                    status = 2
                elif database == "hosts":
                    out += f"{row[0]:<15} {' '.join(row[1:])}\n" if row else f"{address:<15} {key}\n"
                else:
                    found = row[0] if row else address
                    out += f"{found:<15} STREAM {key}\n{found:<15} DGRAM  \n{found:<15} RAW    \n"
            return out, status
        if database not in ("passwd", "group", "shadow", "gshadow", "services", "protocols"):
            return err(f"Unknown database: {database[:64]}\nTry `getent --help' or `getent --usage' for more information.\n"), 1
        held = self.fs.read(f"/etc/{database}")
        rows = [] if held is None else [r for r in held.decode("utf-8", "replace").splitlines() if r and not r.startswith("#")]
        if keys:
            if database in ("services", "protocols"):
                rows = [r for key in keys for r in rows if key in r.split()[:1] or re.match(rf"\S+\s+{re.escape(key)}(/|\s)", r)][:len(keys)]
            else:
                rows = [r for key in keys for r in rows if key == r.split(":", 1)[0] or len(r.split(":")) > 2 and key == r.split(":")[2]]
        return "\n".join(rows) + ("\n" if rows else ""), 0 if rows or not keys else 2

    # -- services and packages ---------------------------------------------

    def _cmd_journalctl(self, args, shell, username, is_root):
        flags, values, _operands = self._split_flags(args, "nutpoSUg")
        began = datetime.fromtimestamp(self.identity.boot_time, self._tz())
        if not is_root and not self.fs.groups & {"adm", "systemd-journal"}:
            return err("Hint: You are currently not seeing messages from other users and the system.\n"
                       "      Users in groups 'adm', 'systemd-journal' can see all messages.\n"
                       "      Pass -q to turn off this notice.\nNo journal files were opened due to insufficient permissions.\n"), 1
        year = self._now().year
        entries = []
        for name in ("/var/log/syslog", "/var/log/auth.log"):
            for line in (self.fs.read(name) or b"").decode("utf-8", "replace").splitlines():
                try:
                    entries.append((datetime.strptime(f"{year} {line[:15]}", "%Y %b %d %H:%M:%S"), line))
                except ValueError:
                    continue
        entries.sort(key=lambda entry: entry[0])
        unit = values.get("u", values.get("t", "")) or next((a.split("=", 1)[1] for a in args if a.startswith("--unit=")), "")
        if unit:
            known = self._unit(unit)
            program = known.process if known is not None else unit
            entries = [e for e in entries if re.match(rf"\S+\s+\S+ \S+ \S+ {re.escape(program)}\b", e[1], re.I)]
        lines = [line for _when, line in entries]
        count = values.get("n", "10" if "f" in flags else "")
        if "r" in flags:
            lines.reverse()
        lines = lines[-int(count):] if count.isdecimal() and int(count) else lines
        head = f"-- Logs begin at {began:%a %Y-%m-%d %H:%M:%S %Z}, end at {self._now():%a %Y-%m-%d %H:%M:%S %Z}. --\n"
        return ("" if "--no-pager" in args and "q" in flags else head) + ("".join(line + "\n" for line in lines) or "-- No entries --\n"), 0

    def _cmd_crontab(self, args, shell, username, is_root):
        flags, values, operands = self._split_flags(args, "u")
        me = "root" if is_root else (username or "user")
        owner = values.get("u", me)
        if owner != me and not is_root:
            return err("must be privileged to use -u\n"), 1
        accounts = (self.fs.read("/etc/passwd") or b"").decode("utf-8", "replace").splitlines()
        if not any(row.startswith(owner + ":") for row in accounts):
            return err(f"crontab:  user `{owner}' unknown\n"), 1
        path = f"/var/spool/cron/crontabs/{owner}"
        table = self.fs.read(path)
        if "l" in flags or "r" in flags or "e" in flags:
            if table is None:
                if "e" not in flags:
                    return err(f"no crontab for {owner}\n"), 1
                shell_says = f"no crontab for {owner} - using an empty one\n"
            if "e" in flags:
                # On a terminal this never gets here; see foreground.
                return err(("" if table is not None else shell_says) + "Error opening terminal: unknown.\n"
                           'crontab: "/usr/bin/sensible-editor" exited with status 1\n'), 1
            if "r" in flags:
                shell.remove_path(path, False)
            listed = table.decode("utf-8", "surrogateescape")
            if listed.startswith(_CRONTAB_MARK):
                # Three lines cron's own program puts first and leaves out here.
                listed = "".join(listed.splitlines(keepends=True)[3:])
            return listed if "l" in flags else "", 0
        name = operands[0] if operands else "-"
        if name == "-":
            text, shown = self._stdin_text() or "", '"-"'
        else:
            text, error = self._open("crontab", name)
            if error:
                return err(f"{name}: No such file or directory\n"), 1
            shown = f'"{name}"'
        problem = _bad_table(text)
        if problem:
            return err(f"{shown}:{problem[0]}: bad {problem[1]}\nerrors in crontab file, can't install.\n"), 1
        if text and not text.endswith("\n"):
            return err(f"new crontab file is missing newline before EOF, can't install.\n"), 1
        when = hostfacts.local_now(self.identity).strftime("%a %b %e %H:%M:%S %Y")
        text = (f"{_CRONTAB_MARK}# ({name} installed on {when})\n"
                "# (Cron version -- $Id: crontab.c,v 2.13 1994/01/17 03:20:37 vixie Exp $)\n") + text
        # Persistence is what an analyst most wants to see, so it is kept
        # like a file the visitor wrote.
        shell.write_content(path, text.encode("utf-8", "surrogateescape"), False, "crontab")
        kept = shell.attributes_of(path)
        kept.mode, kept.group = 0o600, "crontab"
        return "", 0

    # -- interpreters and editors ------------------------------------------

    def _cmd_python3(self, args, shell, username, is_root):
        if args and args[0] in ("-V", "--version"):
            return "Python 3.8.10\n", 0
        # What a program prints cannot be known without running it.
        return "", 0

    def _cmd_perl(self, args, shell, username, is_root):
        return "", 0

    def _cmd_mysql(self, args, shell, username, is_root):
        user = "root" if is_root else username or "user"
        for index, arg in enumerate(args):
            if arg == "-u" and index + 1 < len(args):
                user = args[index + 1]
            elif arg.startswith("-u") and len(arg) > 2:
                user = arg[2:]
            elif arg.startswith("--user="):
                user = arg.split("=", 1)[1]
        password = any(a.startswith("-p") or a.startswith("--password") for a in args)
        return (f"ERROR 1045 (28000): Access denied for user '{user[:32]}'@'localhost' "
                f"(using password: {'YES' if password else 'NO'})\n"), 1

    def _editor(self, args, shell, username, is_root):
        return "", 0

    _cmd_vi = _cmd_vim = _cmd_nano = _editor

    def _cmd_logger(self, args, shell, username, is_root):
        return "", 0

    def _cmd_sync(self, args, shell, username, is_root):
        return "", 0

    def _cmd_nice(self, args, shell, username, is_root):
        return "0\n", 0

    def _cmd_modprobe(self, args, shell, username, is_root):
        return kernel_modules.modprobe(args, shell, self.identity, is_root)

    def _cmd_insmod(self, args, shell, username, is_root):
        return kernel_modules.insmod(args, shell, self.fs, is_root)

    def _cmd_rmmod(self, args, shell, username, is_root):
        return kernel_modules.rmmod(args, shell, is_root)

    def _cmd_modinfo(self, args, shell, username, is_root):
        return kernel_modules.modinfo(args, self.identity, self.fs, shell.cwd)

    def _cmd_init(self, args, shell, username, is_root):
        """``init 6``. Asked for any other level, it changes nothing here."""
        return self._power([], shell, username, is_root) if args[:1] in (["0"], ["6"]) else ("", 0)

    _cmd_telinit = _cmd_init

    def _cmd_shutdown(self, args, shell, username, is_root):
        operands = [a for a in args if not a.startswith("-") or a == "-"]
        flags = "".join(a[1:] for a in args if re.fullmatch(r"-[a-zA-Z]+", a))
        when = operands[0] if operands else "+1"
        if "c" in flags or not is_root or when in ("now", "+0"):
            return ("", 0) if "c" in flags and is_root else self._power(args, shell, username, is_root)
        clock = re.fullmatch(r"(\d{1,2}):(\d\d)", when)
        if clock is None and not re.fullmatch(r"\+?\d{1,6}", when):
            return err(f"Failed to parse time specification: {when}\n"), 1
        now = self._now().astimezone(self._tz())
        if clock:
            at = now.replace(hour=int(clock[1]) % 24, minute=int(clock[2]) % 60, second=0)
            at += timedelta(days=at <= now)
        else:
            at = now + timedelta(minutes=int(when.lstrip("+")))
        does = "Reboot" if "r" in flags else "Shutdown"
        return err(f"{does} scheduled for {at:%a %Y-%m-%d %H:%M:%S %Z}, use 'shutdown -c' to cancel.\n"), 0

    def _power(self, args, shell, username, is_root):
        """Down, and up again by the visitor's next login; see ``returning``."""
        if not is_root:
            return err("Failed to set wall message, ignoring: Interactive authentication required.\nFailed to reboot system via logind: Interactive authentication required.\n"), 1
        shell.rebooting = True
        return "", 0

    _cmd_reboot = _cmd_halt = _cmd_poweroff = _power
