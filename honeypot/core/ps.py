"""``ps``: which processes, and which columns.

``ps aux`` and ``ps -ef`` are what people type; ``ps -eo pid,%cpu,cmd
--sort=-%cpu`` is what a miner's installer runs to find the miner before it.
The columns and their widths are those of procps-ng 3.3.16, compared with a
real Ubuntu 20.04.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Optional

from honeypot.core.hostfacts import Process
from honeypot.core.streams import err

_USAGE = (
    "\nUsage:\n ps [options]\n\n Try 'ps --help <simple|list|output|threads|misc|all>'\n"
    "  or 'ps --help <s|l|o|t|m|a>'\n for additional help text.\n\nFor more details see ps(1).\n")


@dataclass
class Row:
    process: Process
    #: When it started, on the host's clock.
    started: datetime
    #: Seconds of processor time.
    used: int
    uid: int


@dataclass
class _Asked:
    everything: bool = False
    #: Programs with no terminal too (``x``), and everybody's (``a``).
    without_tty: bool = False
    of_all: bool = False
    pids: Optional[set[int]] = None
    parents: Optional[set[int]] = None
    names: Optional[set[str]] = None
    users: Optional[set[str]] = None
    #: Terminals, ``?`` for none.
    ttys: Optional[set[str]] = None
    style: str = ""
    columns: list[tuple[str, Optional[str], int]] = field(default_factory=list)
    sort: list[str] = field(default_factory=list)
    headers: bool = True
    forest: bool = False
    #: Forest by indentation: ``-H``.
    indented: bool = False
    bsd: bool = False

    @property
    def chosen(self) -> bool:
        return any(v is not None for v in (self.pids, self.parents, self.names, self.users, self.ttys))


class _Wrong(Exception):
    pass


def _clock(seconds: int, hours: bool) -> str:
    return f"{seconds // 3600:02d}:{seconds % 3600 // 60:02d}:{seconds % 60:02d}" if hours else f"{seconds // 60}:{seconds % 60:02d}"


def _elapsed(seconds: int) -> str:
    days, rest = divmod(max(0, seconds), 86400)
    clock = f"{rest // 3600:02d}:{rest % 3600 // 60:02d}:{rest % 60:02d}" if days or rest >= 3600 else f"{rest // 60:02d}:{rest % 60:02d}"
    return f"{days}-{clock}" if days else clock


def short_user(name: str, width: int = 8) -> str:
    return name if len(name) <= width else name[: width - 1] + "+"


class _Table:
    def __init__(self, now: datetime, mem_kb: int, cores: int) -> None:
        self.now, self.mem_kb, self.cores = now, mem_kb, cores
        # name: (title, width, right aligned, value, what to sort by)
        text, number = False, True
        self.columns: dict[str, tuple[str, int, bool, Callable[[Row], str], Callable[[Row], object]]] = {
            "pid": ("PID", 7, number, lambda r: str(r.process.pid), lambda r: r.process.pid),
            "ppid": ("PPID", 7, number, lambda r: str(r.process.ppid), lambda r: r.process.ppid),
            "pgid": ("PGID", 7, number, lambda r: str(r.process.pid), lambda r: r.process.pid),
            "sid": ("SID", 7, number, lambda r: str(r.process.pid), lambda r: r.process.pid),
            "tpgid": ("TPGID", 7, number, lambda r: "-1", lambda r: 0),
            "lwp": ("LWP", 7, number, lambda r: str(r.process.pid), lambda r: r.process.pid),
            "nlwp": ("NLWP", 4, number, lambda r: "1", lambda r: 0),
            "user": ("USER", 8, text, lambda r: r.process.user, lambda r: r.process.user),
            "ruser": ("RUSER", 8, text, lambda r: r.process.user, lambda r: r.process.user),
            "group": ("GROUP", 8, text, lambda r: r.process.user, lambda r: r.process.user),
            "uid": ("UID", 5, number, lambda r: str(r.uid), lambda r: r.uid),
            "gid": ("GID", 5, number, lambda r: str(r.uid), lambda r: r.uid),
            "pcpu": ("%CPU", 4, number, lambda r: f"{self._cpu(r):.1f}", self._cpu),
            "c": ("C", 2, number, lambda r: str(int(self._cpu(r))), self._cpu),
            "pmem": ("%MEM", 4, number, lambda r: f"{r.process.rss * 100 / mem_kb:.1f}", lambda r: r.process.rss),
            "vsz": ("VSZ", 6, number, lambda r: str(r.process.vsz), lambda r: r.process.vsz),
            "rss": ("RSS", 5, number, lambda r: str(r.process.rss), lambda r: r.process.rss),
            "sz": ("SZ", 5, number, lambda r: str(r.process.vsz // 4), lambda r: r.process.vsz),
            "tty": ("TT", 8, text, lambda r: r.process.tty, lambda r: r.process.tty),
            "stat": ("STAT", 4, text, lambda r: r.process.stat, lambda r: r.process.stat),
            "s": ("S", 1, text, lambda r: r.process.stat[:1], lambda r: r.process.stat[:1]),
            "started": ("STARTED", 8, number, self._began, lambda r: r.started),
            "stime": ("STIME", 5, number, self._start, lambda r: r.started),
            "start_time": ("START", 5, number, self._start, lambda r: r.started),
            "lstart": ("STARTED", 24, number, lambda r: f"{r.started:%a %b %e %H:%M:%S %Y}", lambda r: r.started),
            "time": ("TIME", 8, number, lambda r: _clock(r.used, True), lambda r: r.used),
            "bsdtime": ("TIME", 6, number, lambda r: _clock(r.used, False), lambda r: r.used),
            "etime": ("ELAPSED", 11, number, lambda r: _elapsed(self._age(r)), lambda r: -r.started.timestamp()),
            "etimes": ("ELAPSED", 7, number, lambda r: str(max(0, self._age(r))), lambda r: -r.started.timestamp()),
            "ni": ("NI", 3, number, lambda r: "-20" if "<" in r.process.stat else "0", lambda r: 0),
            "pri": ("PRI", 3, number, lambda r: "39" if "<" in r.process.stat else "19", lambda r: 0),
            "opri": ("PRI", 3, number, lambda r: "60" if "<" in r.process.stat else "80", lambda r: 0),
            "psr": ("PSR", 3, number, lambda r: str(r.process.pid % cores), lambda r: r.process.pid % cores),
            "cls": ("CLS", 3, number, lambda r: "TS", lambda r: 0),
            "rtprio": ("RTPRIO", 6, number, lambda r: "-", lambda r: 0),
            "f": ("F", 1, text, lambda r: "1" if r.process.kernel else "4" if r.process.user == "root" else "0", lambda r: 0),
            "addr": ("ADDR", 4, text, lambda r: "-", lambda r: 0),
            "addrsz": ("ADDR SZ", 7, text, lambda r: f"- {r.process.vsz // 4:>5}", lambda r: 0),
            "wchan": ("WCHAN", 6, text, lambda r: "-", lambda r: 0),
            "comm": ("COMMAND", 15, text, lambda r: r.process.name[:15], lambda r: r.process.name),
            "args": ("COMMAND", 0, text, lambda r: r.process.command, lambda r: r.process.command),
        }
        for name, (real, title) in {
            "cmd": ("args", "CMD"), "command": ("args", "COMMAND"), "ucmd": ("comm", "CMD"), "ucomm": ("comm", "COMMAND"),
            "fname": ("comm", "COMMAND"), "euser": ("user", "EUSER"), "uname": ("user", "USER"), "euid": ("uid", "EUID"),
            "ruid": ("uid", "RUID"), "egroup": ("group", "EGROUP"), "rgroup": ("group", "RGROUP"), "%cpu": ("pcpu", "%CPU"), "cp": ("c", "CP"),
            "%mem": ("pmem", "%MEM"), "vsize": ("vsz", "VSZ"), "rssize": ("rss", "RSS"), "rsz": ("rss", "RSZ"), "tt": ("tty", "TT"),
            "tname": ("tty", "TTY"), "state": ("s", "S"), "start": ("started", "STARTED"), "bsdstart": ("start_time", "START"),
            "cputime": ("time", "TIME"), "nice": ("ni", "NI"), "pgrp": ("pgid", "PGRP"), "sess": ("sid", "SESS"), "session": ("sid", "SESS"),
            "thcount": ("nlwp", "THCNT"), "spid": ("lwp", "SPID"), "tid": ("lwp", "TID"), "class": ("cls", "CLS"),
        }.items():
            self.columns[name] = (title, *self.columns[real][1:])  # type: ignore[assignment]

    def _age(self, row: Row) -> int:
        return int((self.now - row.started).total_seconds())

    def _cpu(self, row: Row) -> float:
        return min(99.0, row.used * 100 / max(1, self._age(row))) if row.used > 20 else 0.0

    def _began(self, row: Row) -> str:
        return f"{row.started:%H:%M:%S}" if self._age(row) < 86400 else f"{row.started:%b %d}"

    def _start(self, row: Row) -> str:
        if self._age(row) < 86400 and row.started.date() == self.now.date():
            return f"{row.started:%H:%M}"
        return f"{row.started:%b%d}" if row.started.year == self.now.year or self._age(row) < 86400 * 300 else f"{row.started:%Y}"


_STYLES = {
    "": "pid tty=TTY time ucmd", "bsd": "pid tty=TTY stat bsdtime args", "u": "user pid pcpu pmem vsz rss tty=TTY stat start_time bsdtime args",
    "f": "user=UID pid ppid c stime tty=TTY time cmd", "F": "user=UID pid ppid c sz rss psr stime tty=TTY time cmd",
    "l": "f s uid pid ppid c opri ni addrsz wchan tty=TTY time ucmd", "j": "pid pgid sid tty=TTY time ucmd",
    "bsdj": "ppid pid pgid sid tty=TTY tpgid stat uid bsdtime args", "L": "user=UID pid ppid lwp c nlwp stime tty=TTY time cmd",
}


def _numbers(text: str) -> set[int]:
    parts = [p for p in re.split(r"[\s,]+", text) if p]
    if not parts or not all(p.isdecimal() for p in parts[:1024]):
        raise _Wrong("process ID list syntax error")
    return {int(p[:9]) for p in parts[:1024]}


def _terminals(text: str, there: set[str]) -> set[str]:
    """``pts/0``, ``/dev/pts/0``, ``0`` and ``-`` as they are listed."""
    found = set()
    for name in [n for n in re.split(r"[\s,]+", text) if n][:64]:
        name = "?" if name in ("-", "?") else name.removeprefix("/dev/")
        name = f"pts/{name}" if name.isdecimal() else name
        if name not in there and name not in ("?", "tty1", "ttyS0", "console"):
            raise _Wrong("TTY could not be found")
        found.add(name)
    return found


def _read(args: list[str], there: set[str], own_tty: str) -> _Asked:
    asked, waiting = _Asked(), list(args)[:64]

    def value(rest: str, of: str) -> str:
        if rest:
            return rest
        if not waiting:
            raise _Wrong(of)
        return waiting.pop(0)

    def add_columns(text: str) -> None:
        title = None
        if "=" in text:
            text, title = text.split("=", 1)
        names = [n for n in re.split(r"[\s,]+", text) if n]
        for name in names[:64]:
            name, _colon, width = name.partition(":")
            asked.columns.append((name.lower(), title if name == names[-1].partition(":")[0] else None, int(width[:3]) if width.isdecimal() else 0))

    lists = {"p": "list of process IDs must follow -p", "C": "list of command names must follow -C", "u": "list of user names must follow -u",
             "t": "list of terminals (pty, tty...) must follow -t"}
    while waiting:
        word = waiting.pop(0)
        if word.startswith("--"):
            name, equals, given = word[2:].partition("=")
            if name in ("sort", "pid", "ppid", "user", "User", "format", "quick-pid", "tty"):
                given = given if equals else value("", f"{word} needs a value")
            if name == "sort":
                asked.sort += given.split(",")
            elif name in ("pid", "quick-pid"):
                asked.pids = (asked.pids or set()) | _numbers(given)
            elif name == "ppid":
                asked.parents = (asked.parents or set()) | _numbers(given)
            elif name in ("user", "User"):
                asked.users = (asked.users or set()) | set(given.split(","))
            elif name == "tty":
                asked.ttys = (asked.ttys or set()) | _terminals(given, there)
            elif name == "format":
                add_columns(given)
            elif name in ("no-headers", "no-heading", "noheader", "noheaders", "noheading", "no-header"):
                asked.headers = False
            elif name == "forest":
                asked.forest = True
            elif name not in ("headers", "cols", "columns", "width", "lines", "rows", "cumulative", "deselect"):
                raise _Wrong("unknown gnu long option")
            continue
        dashed = word.startswith("-")
        # `ps -aux` is taken for `ps aux`, there being no user called x.
        if dashed and "x" in word[1:] and re.fullmatch(r"-[axuwfhjl]+", word):
            dashed, word = False, word[1:]
        letters = word[1:] if dashed else word
        if not dashed and re.fullmatch(r"\d+(,\d+)*", word):
            asked.pids, asked.bsd = (asked.pids or set()) | _numbers(word), True
            continue
        while letters:
            letter, letters = letters[0], letters[1:]
            if letter == "o" or letter == "O" and dashed:
                add_columns(value(letters, "format specification must follow -o"))
                letters = ""
            elif letter in "pq":
                asked.pids = (asked.pids or set()) | _numbers(value(letters, lists["p"]))
                asked.bsd, letters = asked.bsd or not dashed, ""
            elif letter == "C" and dashed:
                asked.names = (asked.names or set()) | set(value(letters, lists["C"]).split(","))
                letters = ""
            elif letter == "t" and (dashed or letters or waiting):
                asked.ttys = (asked.ttys or set()) | _terminals(value(letters, lists["t"]), there)
                asked.bsd, letters = asked.bsd or not dashed, ""
            elif letter in "TV" and not dashed:
                asked.ttys = (asked.ttys or set()) | {own_tty} if letter == "T" else asked.ttys
                asked.bsd = True
            elif letter in "uU" and dashed or letter == "U":
                asked.users = (asked.users or set()) | set(value(letters, lists["u"]).split(","))
                letters = ""
            elif letter == "k" and not dashed:
                asked.sort += value(letters, "bad sorting code").split(",")
                letters = ""
            elif letter in "eA" and dashed:
                asked.everything = True
            elif dashed and letter in "ad":
                asked.of_all = asked.without_tty = True
            elif dashed and letter in "fFljL":
                asked.style = "L" if "L" in (letter, asked.style) else "F" if "F" in (letter, asked.style) else letter
            elif dashed and letter in "wyHMTcNsGgnVzZ":
                asked.forest = asked.indented = asked.forest or letter == "H"
            elif dashed:
                raise _Wrong("unsupported SysV option")
            elif letter in "axg":
                asked.of_all, asked.without_tty = asked.of_all or letter == "a", asked.without_tty or letter == "x"
                asked.bsd = True
            elif letter in "ujl":
                asked.style, asked.bsd = {"u": "u", "j": "bsdj", "l": "l"}[letter], True
            elif letter == "f":
                asked.forest = asked.bsd = True
            elif letter == "h":
                asked.headers = False
            elif letter in "weScnrTVLmsv":
                asked.bsd = True
            else:
                raise _Wrong("unsupported option (BSD syntax)")
    return asked


def _forest(rows: list[Row], drawn: bool) -> list[tuple[Row, str]]:
    """Children under their parents: drawn as ``ps f`` does, or indented (``-H``)."""
    known = {row.process.pid for row in rows}
    below: dict[int, list[Row]] = {}
    for row in rows:
        parent = row.process.ppid
        # What init started stands on the left with it, when lines are drawn.
        below.setdefault(0 if parent not in known or drawn and parent == 1 else parent, []).append(row)
    out: list[tuple[Row, str]] = []

    def place(row: Row, lead: str, last: bool, depth: int) -> None:
        out.append((row, "  " * depth if not drawn else lead + " \\_ " if depth else ""))
        children = below.get(row.process.pid, []) if depth < 24 else []
        for child in children:
            place(child, lead + ("    " if last else " |  ") if depth else "", child is children[-1], depth + 1)

    for top in below.get(0, []):
        place(top, "", True, 0)
    return out


def show(args: list[str], rows: list[Row], own_tty: str, username: str, now: datetime, mem_kb: int, cores: int) -> tuple[str, int]:
    """What ``ps args`` prints about ``rows``."""
    try:
        asked = _read(args, {r.process.tty for r in rows} | {own_tty}, own_tty)
        table = _Table(now, mem_kb, cores)
        for name, _title, _width in asked.columns:
            if name not in table.columns:
                raise _Wrong(f'unknown user-defined format specifier "{name}"')
        for name in asked.sort:
            if name.lstrip("+-") not in table.columns:
                raise _Wrong("unknown sort specifier")
    except _Wrong as wrong:
        return err(f"error: {wrong}\n{_USAGE}"), 1

    if asked.chosen:
        shown = [r for r in rows if asked.pids is not None and r.process.pid in asked.pids
                 or asked.parents is not None and r.process.ppid in asked.parents
                 or asked.names is not None and r.process.name in asked.names
                 or asked.users is not None and asked.users & {r.process.user, str(r.uid)}
                 or asked.ttys is not None and r.process.tty in asked.ttys or asked.everything]
    elif asked.everything or asked.of_all and asked.without_tty:
        shown = rows
    elif asked.without_tty:
        shown = [r for r in rows if r.process.user == username]
    elif asked.of_all:
        shown = [r for r in rows if r.process.tty != "?"]
    elif asked.bsd:
        shown = [r for r in rows if r.process.user == username and r.process.tty != "?"]
    else:
        shown = [r for r in rows if r.process.tty == own_tty and r.process.user == username]
    for name in reversed(asked.sort):
        shown = sorted(shown, key=table.columns[name.lstrip("+-")][4], reverse=name.startswith("-"))  # type: ignore[arg-type,return-value]

    columns = asked.columns
    if not columns:
        style = asked.style or ("bsd" if asked.bsd else "")
        columns = [(n.partition("=")[0], n.partition("=")[2] or None, 0) for n in _STYLES[style].split()]
    if not shown and asked.chosen and not asked.headers:
        return "", 1
    lines = []
    drawn = _forest(shown, not asked.indented) if asked.forest and not asked.sort else [(r, "") for r in shown]
    heads = [table.columns[name][0] if title is None else title for name, title, _w in columns]
    last = len(columns) - 1

    def laid(cells: list[str]) -> str:
        out = []
        for index, (cell, (name, _title, wide)) in enumerate(zip(cells, columns)):
            _head, width, right, _value, _key = table.columns[name]
            width = wide or max(width, len(heads[index]))
            out.append(cell.rjust(width) if right else cell if index == last else cell.ljust(width))
        return " ".join(out)

    if asked.headers and any(heads):
        lines.append(laid(heads))
    for row, lead in drawn:
        cells = []
        for name, _title, wide in columns:
            cell = table.columns[name][3](row)
            if name in ("user", "ruser", "euser", "uname", "group", "egroup", "rgroup"):
                cell = short_user(cell, wide or 8)
            elif name in ("args", "cmd", "command", "ucmd", "comm") and lead:
                cell = lead + cell
            cells.append(cell)
        lines.append(laid(cells))
    return "\n".join(lines) + ("\n" if lines else ""), 0 if shown else 1
