"""What wget, curl and busybox say while they fetch a file.

Nothing is fetched. A transfer is described by its size and how long it is
said to have taken, and written out by the programs' own rules: wget draws a
bar on a terminal and rows of dots anywhere else, and each program rounds
sizes, speeds and times its own way. Dots are what nearly every attacker sees,
because a bot runs its commands without a terminal. Checked against wget
1.20.3, curl 7.68.0 and busybox 1.30.1 fetching files of many sizes from a
server in a sandbox.
"""

from __future__ import annotations

import random
from typing import Optional

#: The narrowest terminal wget draws its bar for.
_NARROWEST = 45
CURL_METER = ("  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
              "                                 Dload  Upload   Total   Spent    Left  Speed\n")
CURL_NOTHING_YET = "\r  0     0    0     0    0     0      0      0 --:--:-- --:--:-- --:--:--     0"


def _scaled(number: float, units: tuple[str, ...]) -> tuple[float, str]:
    at = 0
    while number >= 1024 and at < len(units) - 1:
        number, at = number / 1024, at + 1
    return number, units[at]


def _three_figures(number: float) -> str:
    return f"{number:.{0 if number >= 99.95 else 1 if number >= 9.995 else 2}f}"


def speed(size: int, seconds: float) -> str:
    """``343 KB/s``, as wget's last line has it."""
    rate, unit = _scaled(size / seconds if seconds else 0, ("B/s", "KB/s", "MB/s", "GB/s"))
    return f"{_three_figures(rate) if rate else '0.00'} {unit}"


def _seconds(seconds: float) -> str:
    """wget's ``print_decimal``."""
    if seconds >= 9.95:
        return f"{seconds:.0f}"
    if seconds >= .95:
        return f"{seconds:.1f}"
    return f"{seconds:.1g}" if seconds >= .001 else "0.001" if seconds >= .0005 else "0"


def _left(seconds: float) -> str:
    whole = int(seconds + .5)
    return f"{whole}s" if whole < 100 else f"{whole // 60}m{whole % 60}s"


def length(size: int, kind: str = "application/octet-stream") -> str:
    """wget's line about how long the answer is."""
    if size < 1024:
        return f"Length: {size} [{kind}]\n"
    number, unit = _scaled(size, ("", "K", "M", "G"))
    return f"Length: {size} ({number:.{1 if number < 10 else 0}f}{unit}) [{kind}]\n"


#: ``--progress=dot:STYLE``: bytes to a dot, dots to a group and to a row.
_STYLES = {"binary": (8192, 16, 48), "mega": (65536, 8, 48), "giga": (1 << 20, 8, 32)}


def _dots(size: int, seconds: float, seed: str, style: str = "") -> str:
    """A dot for each kilobyte, fifty to a row."""
    each, group, across = _STYLES.get(style, (1024, 10, 50))
    out, done, row = "", 0, each * across
    # No two rows arrive at the same speed, and the first is the slowest: the
    # connection is still finding out how fast it may go.
    rng = random.Random(f"rows:{seed}")
    shares = [min(row, size - at) * rng.uniform(.7, 1.3) * (1 if at else 1.8) for at in range(0, max(size, 1), row)] + [0.0]
    whole, passed = sum(shares) or 1.0, 0.0
    for share in shares:
        part = min(row, size - done)
        out += f"\n{done // 1024:>6}K"
        full = part // each
        out += "".join((" " if n % group == 0 else "") + ("." if n < full else " ") for n in range(across))
        done += part
        took = seconds * share / whole
        passed += took
        rate, unit = _scaled(part / took if took else 0.0, (" ", "K", "M", "G", "T"))
        out += (f"{100 * done // size:3d}%" if size else "") + f" {_three_figures(rate):>4}{unit}"
        if part < row:
            break
        out += f" {_left(passed * (size - done) / done)}"
    return out + f"={_seconds(seconds)}s"


def _amount(size: float) -> str:
    if size < 1024:
        return str(int(size))
    number, unit = _scaled(size, ("", "K", "M", "G"))
    return f"{number:.2f}{unit}"


def _bar(name: str, size: int, seconds: float, columns: int) -> str:
    """The bar as it is drawn first, on the way and at the end."""
    columns = max(columns, _NARROWEST)
    field = columns // 4
    inner = max(1, columns - 40 - field)
    begins = name.ljust(field) if len(name) < field else name[:field // 2 - 1].rjust(field - 1) + " "
    rate, unit = _scaled(size / seconds if seconds else 0.0, (" B/s", "KB/s", "MB/s", "GB/s"))
    # Nothing is sampled in the first moment, so a quick one shows no speed.
    shown = f"{_three_figures(rate):>4}{unit}" if seconds >= .15 else "--.-KB/s"
    out = f"\r{begins}  0%[{' ' * inner}]       0  --.-KB/s{' ' * 15}"
    name = name[:field - 1].ljust(field)
    # Drawn five times a second.
    for step in range(1, min(int(seconds / .2), 50) + 1):
        part = step * .2 / seconds
        if part < 1:
            filled = int(part * inner)
            arrow = "=" * (filled - 1) + ">" if filled else ""
            out += f"\r{name}{int(part * 100):3d}%[{arrow:<{inner}}] {_amount(size * part):>7}  {shown}{' ' * 15}"
    took = f"    in {_seconds(seconds)}s"
    return out + f"\r{name}100%[{'=' * (inner - 1)}>] {_amount(size):>7}  {shown}{took:<15}\n"


def _bar_of_nothing(name: str, columns: int) -> str:
    """What is drawn for an empty file: something moving to and fro."""
    columns = max(columns, _NARROWEST)
    field = columns // 4
    inner = max(4, columns - 40 - field)
    return "".join(
        f"\r{name[:field - 1]:<{field}}    [{at:<{inner}}]       0  --.-KB/s{end:<15}"
        for at, end in (("<=>", ""), (" <=>", "    in 0s"))) + "\n"


def progress(name: str, size: int, seconds: float, columns: int, style: str = "") -> str:
    """The bar on a terminal ``columns`` wide, the dots where that is 0."""
    if not columns:
        return _dots(size, seconds, f"{name}{size}{seconds}", style)
    return _bar(name, size, seconds, columns) if size else _bar_of_nothing(name, columns)


def wget(name: str, saved_as: Optional[str], size: int, seconds: float, stamp: str, columns: int = 0,
         style: str = "") -> str:
    """From where the file goes to the last line. ``columns`` is 0 off a
    terminal, and ``saved_as`` None when it went to standard output."""
    target = "STDOUT" if saved_as is None else saved_as
    ending = "written to stdout" if saved_as is None else f"‘{saved_as}’ saved"
    shown = progress("-" if saved_as is None else name, size, seconds, columns, style)
    return f"Saving to: ‘{target}’\n{chr(10) if columns else ''}{shown}\n{chr(10) if not columns else ''}{stamp} ({speed(size, seconds)}) - {ending} [{size}/{size}]\n\n"


def finished(stamp: str, clock: float, files: int, size: int, seconds: float) -> str:
    """What wget adds when it was given more than one address."""
    number, unit = _scaled(size, ("", "K", "M", "G"))
    total = f"{number:.{1 if unit and number < 10 else 0}f}{unit}"
    return (f"FINISHED --{stamp}--\nTotal wall clock time: {_seconds(clock)}s\n"
            f"Downloaded: {files} files, {total} in {_seconds(seconds)}s ({speed(size, seconds)})\n")


def _five(number: float) -> str:
    """curl's five columns for a number of bytes."""
    if number < 100_000:
        return f"{int(number):5d}"
    if number < 10_000 * 1024:
        return f"{int(number) // 1024:4d}k"
    if number < 100 * 1024 ** 2:
        return f"{int(number) // 1024 ** 2:2d}.{int(number) % 1024 ** 2 * 10 // 1024 ** 2:d}M"
    return f"{int(number) // 1024 ** 2:4d}M"


def curl(size: int, seconds: float, sent: int = 0, of: int = 0) -> str:
    """The last state of curl's meter, after ``CURL_NOTHING_YET``.

    ``size`` is what came, and ``of`` how much there was to come.
    """
    of = max(of, size)
    if not of and not sent:
        return CURL_NOTHING_YET + "\n"
    down, up = _five(size / seconds if seconds else 0), _five(sent / seconds if seconds else 0)
    both = _five((size + sent) / seconds if seconds else 0)
    return (
        f"\r{100 * (size + sent) // (of + sent):3d} {_five(of + sent)}  {100 * size // of if of else 0:3d} {_five(size)}  {100 if sent else 0:3d} {_five(sent)}  {down}  {up} "
        f"--:--:-- --:--:-- --:--:-- {both}\n"
    )


def curl_hashes(columns: int = 0) -> str:
    """``curl -#``, once it has everything."""
    return f"\r{'#' * ((columns or 79) - 7)} 100.0%\n"


def busybox(name: str, size: int, columns: int = 0) -> str:
    """The one line of busybox's meter; it takes 80 columns for granted."""
    amount = str(size) if size < 100_000 else f"{size // 1024}k" if size < 100_000 * 1024 else f"{size // 1024 ** 2}M"
    return (f"{chr(13) if columns else ''}{name[:20]:<20} 100% |{'*' * max(1, (columns or 80) - 48)}| "
            f"{amount:>5}  0:00:00 ETA\n")
