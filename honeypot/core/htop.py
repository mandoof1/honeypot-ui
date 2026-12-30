"""What ``htop`` 2.2 draws, from the same process table ``ps`` prints.

The first thing many people run after their miner starts. Layout, colours
and key bar are those of a recording of the real program.
"""

from __future__ import annotations

from dataclasses import dataclass

PLAIN, BOLD, CYAN, GREEN, RED, BLUE, YELLOW = "\x1b(B\x1b[m", "\x1b[1m", "\x1b[36m", "\x1b[32m", "\x1b[31m", "\x1b[34m", "\x1b[33m"
START = "\x1b[?1049h\x1b[22;0;0t\x1b(B\x1b[m\x1b[4l\x1b[?7h\x1b[?1h\x1b=\x1b[?25l\x1b[39;49m\x1b[?1000h"
END = "\x1b[J\x1b[?12l\x1b[?25h\x1b[?1000l\x1b[?1049l\x1b[23;0;0t\r\x1b[?1l\x1b>"
_KEYS = ("Help  ", "Setup ", "Search", "Filter", "Tree  ", "SortBy", "Nice -", "Nice +", "Kill  ", "Quit")

#: Asked of ``ps`` for the table.
COLUMNS = "pid,user:32,pri,ni,vsz,rss,stat,pcpu,pmem,time,args"


@dataclass(frozen=True)
class Host:
    cores: int
    #: How busy each is, in percent.
    busy: tuple[float, ...]
    #: Kilobytes.
    total: int
    used: int
    buffers: int
    cached: int
    swap: int
    swapped: int
    load: tuple[float, float, float]
    uptime: int


def _amount(kilobytes: int) -> str:
    """As the memory meters write it: ``743M``, ``1.92G``, ``13.3G``."""
    if kilobytes < 1024:
        return f"{kilobytes}K"
    size, unit = (kilobytes / 1024, "M") if kilobytes < 1024 * 1000 else (kilobytes / 1024 / 1024, "G")
    return f"{size:.{2 if size < 10 else 1 if size < 100 else 0}f}{unit}"


def _column(kilobytes: int) -> str:
    """VIRT, RES and SHR."""
    if kilobytes < 1000:
        return f"{kilobytes:5d} "
    if kilobytes < 100_000:
        return f"{CYAN}{kilobytes // 1000:2d}{PLAIN}{kilobytes % 1000:03d} "
    return f"{kilobytes // 1024:4d}M " if kilobytes < 10_000_000 else f"{GREEN}{kilobytes / 1024 / 1024:4.1f}G{PLAIN} "


def _meter(caption: str, parts: list[tuple[str, float]], text: str, width: int) -> str:
    """``Mem[|||||     1.10G/3.84G]``; each part has a colour and a share."""
    text = text[-width:]
    bar = "".join(f"{colour}\0" * round(share * width) for colour, share in parts)
    marks = [mark for mark in bar.split("\0") if mark][:width]
    shown, before = "", ""
    for place in range(width):
        colour = marks[place] if place < len(marks) else ""
        letter = text[place - (width - len(text))] if place >= width - len(text) else "|" if colour else " "
        wanted = colour or BOLD + "\x1b[30m"
        shown += (PLAIN + wanted if wanted != before else "") + letter
        before = wanted
    return f"{CYAN}{caption:<3}{PLAIN}{BOLD}[{shown}{PLAIN}{BOLD}]{PLAIN}"


def table(listed: str) -> list[list[str]]:
    """The rows ``ps`` printed, without the kernel's own, busiest first."""
    rows = [row.split(None, 10) for row in listed.splitlines()[1:]]
    kept = [row for row in rows if len(row) == 11 and not row[10].startswith("[")]
    return sorted(kept, key=lambda row: -float(row[7]))


def _row(row: list[str], columns: int, chosen: bool) -> str:
    pid, user, _priority, nice, virtual, resident, state, cpu, memory, spent, command = row
    hours, minutes, seconds = (int(part) for part in spent.split("-")[-1].split(":"))
    time = f"{hours * 60 + minutes:2d}:{seconds:02d}.{int(pid) * 37 % 100:02d}"
    shared = int(resident) * 2 // 3
    level = 20 + int(nice) if nice.lstrip("-").isdecimal() else 0
    head = f"{int(pid):7d} {user[:9]:<9} {level:>3} {nice:>3} "
    sizes = "".join(map(_column, (int(virtual), int(resident), shared)))
    tail = f"{state[:1]} {float(cpu):4.1f} {float(memory):4.1f} {time} "
    text = head + sizes + tail + command[: max(0, columns - 65)]
    if not chosen:
        return text + "\x1b[K"
    for colour in (PLAIN, CYAN, GREEN):
        text = text.replace(colour, "")
    return f"\x1b[30m\x1b[46m{text}\x1b[K{PLAIN}"


def draw(host: Host, rows: list[list[str]], columns: int, lines: int, chosen: int) -> str:
    """One screen of it."""
    half = columns // 2
    width = max(4, half - 10)
    deep = (host.cores + 1) // 2
    meters = [_meter(str(n + 1), [(GREEN, host.busy[n] * 0.7 / 100), (RED, host.busy[n] * 0.3 / 100)], f"{host.busy[n]:.1f}%", width)
              for n in range(host.cores)]
    left, right = meters[:deep], meters[deep:]
    left.append(_meter("Mem", [(GREEN, host.used / host.total), (BLUE, host.buffers / host.total), (YELLOW, host.cached / host.total)],
                       f"{_amount(host.used)}/{_amount(host.total)}", width))
    left.append(_meter("Swp", [(RED, host.swapped / host.swap if host.swap else 0)], f"{_amount(host.swapped)}/{_amount(host.swap)}", width))
    right += [""] * (deep - len(right))
    running = sum(row[6].startswith("R") for row in rows)
    threads = sum("l" in row[6] for row in rows) * 3
    days, rest = divmod(host.uptime, 86400)
    since = (f"{days} day{'s' if days > 1 else ''}, " if days else "") + f"{rest // 3600:02d}:{rest % 3600 // 60:02d}:{rest % 60:02d}"
    right += [f"{CYAN}Tasks: {BOLD}{len(rows)}{PLAIN}{CYAN}, {BOLD}{GREEN}{threads}{PLAIN}{GREEN} thr{CYAN}; {BOLD}{GREEN}{max(1, running)}{PLAIN}"
              f"{CYAN} running{PLAIN}",
              f"{CYAN}Load average: {PLAIN}{BOLD}{host.load[0]:.2f} {CYAN}{host.load[1]:.2f} {PLAIN}{CYAN}{host.load[2]:.2f} {PLAIN}"]
    screen = "\x1b[H\x1b[K"
    for number, meter in enumerate(left):
        screen += f"\x1b[{number + 2};1H  {meter}\x1b[K"
        if number < len(right) and right[number]:
            screen += f"\x1b[{number + 2};{half + 1}H{right[number]}\x1b[K"
    top = len(left) + 2
    screen += f"\x1b[{top};1H\x1b[K\x1b[{top};{half + 1}H{CYAN}Uptime: {BOLD}{since}{PLAIN}\x1b[K\x1b[{top + 1};1H\x1b[K"
    screen += (f"\x1b[{top + 2};1H\x1b[30m\x1b[42m    PID USER      PRI  NI  VIRT   RES   SHR S \x1b[46mCPU% \x1b[42mMEM%   TIME+  Command"
               f"\x1b[K{PLAIN}")
    room = max(0, lines - top - 3)
    first = max(0, chosen - room + 1)
    for place in range(room):
        screen += f"\x1b[{top + 3 + place};1H"
        screen += _row(rows[first + place], columns, first + place == chosen) if first + place < len(rows) else "\x1b[K"
    keys = "".join(f"{PLAIN}F{n}\x1b[30m\x1b[46m{name}" for n, name in enumerate(_KEYS, 1))
    return f"{screen}\x1b[{lines};1H{keys}\x1b[K{PLAIN}"
