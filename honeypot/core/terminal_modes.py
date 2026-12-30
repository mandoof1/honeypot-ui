"""``stty``: the settings of the visitor's terminal, as coreutils shows them."""

from __future__ import annotations

from typing import TYPE_CHECKING

from honeypot.core.streams import err

if TYPE_CHECKING:
    from honeypot.core.shell_state import ShellState

_CHARACTERS = (
    ("intr", "^C"), ("quit", "^\\"), ("erase", "^?"), ("kill", "^U"), ("eof", "^D"), ("eol", "<undef>"), ("eol2", "<undef>"),
    ("swtch", "<undef>"), ("start", "^Q"), ("stop", "^S"), ("susp", "^Z"), ("rprnt", "^R"), ("werase", "^W"), ("lnext", "^V"),
    ("discard", "^O"))
#: Each group on lines of its own, and what is off in a login over SSH.
_MODES = tuple(tuple(line.split()) for line in (
    "-parenb -parodd -cmspar cs8 -hupcl -cstopb cread -clocal -crtscts",
    "-ignbrk -brkint -ignpar -parmrk -inpck -istrip -inlcr -igncr icrnl ixon -ixoff -iuclc -ixany -imaxbel iutf8",
    "opost -olcuc -ocrnl onlcr -onocr -onlret -ofill -ofdel nl0 cr0 tab0 bs0 vt0 ff0",
    "isig icanon iexten echo echoe echok -echonl -noflsh -xcase -tostop -echoprt echoctl echoke -flusho -extproc"))
_NAMES = frozenset(mode.lstrip("-") for line in _MODES for mode in line)
#: Where a terminal over SSH is not as ``stty sane`` would have it.
_SANE = {"brkint": True, "imaxbel": True, "iutf8": False}
_COMBINED = {
    "raw": ("-ignbrk -brkint -ignpar -parmrk -inpck -istrip -inlcr -igncr -icrnl -ixon -ixoff -icanon -opost -isig -iuclc -ixany -imaxbel"),
    "cooked": "brkint ignpar istrip icrnl ixon opost isig icanon", "-raw": "brkint ignpar istrip icrnl ixon opost isig icanon",
    "cbreak": "-icanon", "-cbreak": "icanon", "nl": "-icrnl -onlcr", "-nl": "icrnl -inlcr -igncr onlcr -ocrnl -onlret",
    "crt": "echoe echoctl echoke", "ek": "", "evenp": "parenb -parodd", "litout": "-parenb -istrip -opost"}


def _wrapped(items: list[str], width: int) -> str:
    """Words filled into lines, by the rule ``stty`` has."""
    out, column = "", 0
    for item in items:
        if column and width - column < 1 + len(item):
            out, column = out + "\n", 0
        if column:
            out, column = out + " ", column + 1
        out, column = out + item, column + len(item)
    return out + "\n"


def _now(shell: "ShellState") -> dict[str, bool]:
    return {mode.lstrip("-"): not mode.startswith("-") for line in _MODES for mode in line} | shell.terminal_modes


def stty(args: list[str], shell: "ShellState") -> tuple[str, int]:
    columns, rows = shell.size
    modes = _now(shell)
    characters = dict(_CHARACTERS) | shell.terminal_characters
    if not args:
        lines = ["speed 38400 baud; line = 0;\n"]
        if shell.terminal_characters:
            lines.append(_wrapped([f"{name} = {characters[name]};" for name in characters if name in shell.terminal_characters], columns))
        for line in _MODES:
            unusual = [("" if modes[name] else "-") + name for name in (mode.lstrip("-") for mode in line)
                       if modes[name] != _SANE.get(name, not next(m for m in line if m.lstrip("-") == name).startswith("-"))]
            lines += [_wrapped(unusual, columns)] if unusual else []
        return "".join(lines), 0
    if args[0] in ("-a", "--all"):
        text = _wrapped(["speed 38400 baud;", f"rows {rows};", f"columns {columns};", "line = 0;"], columns)
        text += _wrapped([f"{name} = {shown};" for name, shown in characters.items()]
                         + ["min = 1;", "time = 0;"], columns)
        return text + "".join(_wrapped([("" if modes[m.lstrip("-")] else "-") + m.lstrip("-") for m in line], columns) for line in _MODES), 0
    if args[0] in ("-g", "--save"):
        return "500:5:bf:8a3b:3:1c:7f:15:4:0:1:0:11:13:1a:0:12:f:17:16:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0\n", 0
    out, waiting = "", list(args[:64])
    while waiting:
        word = waiting.pop(0)
        if word == "size":
            out += f"{rows} {columns}\n"
        elif word == "speed":
            out += "38400\n"
        elif word in ("rows", "cols", "columns") and waiting and waiting[0].isdecimal():
            number = min(int(waiting.pop(0)[:5]), 1000)
            shell.size = (shell.size[0], number) if word == "rows" else (number, shell.size[1])
            columns, rows = shell.size
        elif word in characters and waiting:
            shell.terminal_characters[word] = waiting.pop(0)[:8]
        elif word == "sane":
            shell.terminal_characters.clear()
            shell.terminal_modes = dict(_SANE)
        elif word in _COMBINED:
            shell.terminal_modes |= {mode.lstrip("-"): not mode.startswith("-") for mode in _COMBINED[word].split()}
        elif word.lstrip("-") in _NAMES:
            shell.terminal_modes[word.lstrip("-")] = not word.startswith("-")
        elif word.count(":") > 20:
            shell.terminal_modes.clear()
        elif not (word.isdecimal() or word in ("ispeed", "ospeed", "line", "min", "time")):
            return out + err(f"stty: invalid argument '{word[:200]}'\nTry 'stty --help' for more information.\n"), 1
    return out, 0
