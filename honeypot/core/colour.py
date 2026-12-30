"""What a terminal sees that a pipe does not: colour, quoting and the prompt.

Ubuntu's ``.bashrc`` aliases ``ls`` and ``grep`` to their coloured forms and
puts the window title in the prompt, all depending on ``TERM``. The decoy lists
those aliases, so it has to act on them. The bytes here are the ones
``dircolors -b``, ``ls``, ``grep`` and ``bash -i`` of a stock Ubuntu 20.04 wrote
to a pseudo-terminal.
"""

from __future__ import annotations

import re
import time
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING, Callable, Optional

if TYPE_CHECKING:  # pragma: no cover
    from honeypot.core.vfs import Entry

#: ``dircolors -b`` for any terminal it knows.
LS_COLORS = (
    "rs=0:di=01;34:ln=01;36:mh=00:pi=40;33:so=01;35:do=01;35:bd=40;33;01:cd=40;33;01:or=40;31;01:mi=00:su=37;41:"
    "sg=30;43:ca=30;41:tw=30;42:ow=34;42:st=37;44:ex=01;32:*.tar=01;31:*.tgz=01;31:*.arc=01;31:*.arj=01;31:"
    "*.taz=01;31:*.lha=01;31:*.lz4=01;31:*.lzh=01;31:*.lzma=01;31:*.tlz=01;31:*.txz=01;31:*.tzo=01;31:*.t7z=01;31:"
    "*.zip=01;31:*.z=01;31:*.dz=01;31:*.gz=01;31:*.lrz=01;31:*.lz=01;31:*.lzo=01;31:*.xz=01;31:*.zst=01;31:"
    "*.tzst=01;31:*.bz2=01;31:*.bz=01;31:*.tbz=01;31:*.tbz2=01;31:*.tz=01;31:*.deb=01;31:*.rpm=01;31:*.jar=01;31:"
    "*.war=01;31:*.ear=01;31:*.sar=01;31:*.rar=01;31:*.alz=01;31:*.ace=01;31:*.zoo=01;31:*.cpio=01;31:*.7z=01;31:"
    "*.rz=01;31:*.cab=01;31:*.wim=01;31:*.swm=01;31:*.dwm=01;31:*.esd=01;31:*.jpg=01;35:*.jpeg=01;35:*.mjpg=01;35:"
    "*.mjpeg=01;35:*.gif=01;35:*.bmp=01;35:*.pbm=01;35:*.pgm=01;35:*.ppm=01;35:*.tga=01;35:*.xbm=01;35:*.xpm=01;35:"
    "*.tif=01;35:*.tiff=01;35:*.png=01;35:*.svg=01;35:*.svgz=01;35:*.mng=01;35:*.pcx=01;35:*.mov=01;35:*.mpg=01;35:"
    "*.mpeg=01;35:*.m2v=01;35:*.mkv=01;35:*.webm=01;35:*.ogm=01;35:*.mp4=01;35:*.m4v=01;35:*.mp4v=01;35:*.vob=01;35:"
    "*.qt=01;35:*.nuv=01;35:*.wmv=01;35:*.asf=01;35:*.rm=01;35:*.rmvb=01;35:*.flc=01;35:*.avi=01;35:*.fli=01;35:"
    "*.flv=01;35:*.gl=01;35:*.dl=01;35:*.xcf=01;35:*.xwd=01;35:*.yuv=01;35:*.cgm=01;35:*.emf=01;35:*.ogv=01;35:"
    "*.ogx=01;35:*.aac=00;36:*.au=00;36:*.flac=00;36:*.m4a=00;36:*.mid=00;36:*.midi=00;36:*.mka=00;36:*.mp3=00;36:"
    "*.mpc=00;36:*.ogg=00;36:*.ra=00;36:*.wav=00;36:*.oga=00;36:*.opus=00;36:*.spx=00;36:*.xspf=00;36:"
)
#: What ``ls`` goes by when ``LS_COLORS`` is empty and the terminal is known.
_BUILT_IN = "rs=0:di=01;34:ln=01;36:pi=33:so=01;35:bd=01;33:cd=01;33:su=37;41:sg=30;43:ex=01;32:tw=30;42:ow=34;42:st=37;44:do=01;35"
_KNOWN_TERMINALS = (
    "Eterm", "ansi", "*color*", "con[0-9]*x[0-9]*", "cons25", "console", "cygwin", "dtterm", "gnome", "hurd", "jfbterm", "konsole", "kterm", "linux", "linux-c", "mlterm", "putty", "rxvt*", "screen*", "st", "terminator", "tmux*", "vt100", "xterm*",
)
_MAX_COLOURS = 512

#: What ``ls`` puts in quotes on a terminal.
_SPECIAL = re.compile(r"""[ !"$&()*;<=>?\[\\^`|]|^[#~]|^[{}]$""")
_UNSEEN = re.compile(r"[\x00-\x1f\x7f]+")
_ESCAPES = {"\a": "\\a", "\b": "\\b", "\t": "\\t", "\n": "\\n", "\v": "\\v", "\f": "\\f", "\r": "\\r"}


def known_terminal(term: str) -> bool:
    return any(fnmatchcase(term, pattern) for pattern in _KNOWN_TERMINALS)


def colours_for(term: str) -> str:
    """The value ``dircolors`` gives ``LS_COLORS``."""
    return LS_COLORS if known_terminal(term) else ""


class Painter:
    """Colours names as ``ls`` does; the first one is preceded by a reset."""

    def __init__(self, table: str) -> None:
        self._table: dict[str, str] = {}
        for rule in [*_BUILT_IN.split(":"), *table.split(":")[:_MAX_COLOURS]]:
            key, equals, code = rule.partition("=")
            if equals and re.fullmatch(r"[\d;]*|target", code):
                self._table[key.lower() if key.startswith("*") else key] = code
        self._begun = False

    def _code(self, name: str, entry: "Entry", broken: bool) -> str:
        table, mode = self._table, entry.mode
        if entry.kind == "link":
            return table.get("or", "") if broken and table.get("or") else table.get("ln", "")
        if entry.kind == "dir":
            shared, sticky = mode & 0o002, mode & 0o1000
            kind = "tw" if shared and sticky else "ow" if shared else "st" if sticky else "di"
            return table.get(kind) or table.get("di", "")
        if entry.kind != "file":
            return table.get({"char": "cd", "block": "bd", "fifo": "pi", "socket": "so"}.get(entry.kind, ""), "")
        for bit, kind in ((0o4000, "su"), (0o2000, "sg"), (0o111, "ex")):
            if mode & bit and table.get(kind):
                return table[kind]
        name = name.lower()
        for at in range(len(name)):
            if name[at] == "." and f"*{name[at:]}" in table:
                return table[f"*{name[at:]}"]
        return ""

    def paint(self, shown: str, name: str, entry: Optional["Entry"], broken: bool = False) -> str:
        """``shown``, which stands for ``name``, in its colour."""
        code = (self._table.get("or") or self._table.get("ln", "")) if entry is None else self._code(name, entry, broken)
        if not code or code in ("0", "00"):
            return shown
        first, self._begun = "" if self._begun else "\x1b[0m", True
        return f"{first}\x1b[{code}m{shown}\x1b[0m"


def quoted(name: str) -> str:
    """A name as ``ls`` writes it on a terminal: ``'a b'``, ``"it's"``."""
    unseen = _UNSEEN.search(name)
    if not name or not (unseen or "'" in name or _SPECIAL.search(name)):
        return name or "''"
    if "'" in name and not unseen and not _SPECIAL.search(name.replace(" ", "")):
        return f'"{name}"'
    text = name.replace("'", "'\\''")
    if unseen:
        text = _UNSEEN.sub(lambda m: "'$'" + "".join(_ESCAPES.get(c, f"\\{ord(c):03o}") for c in m.group()) + "''", text)
        return re.sub(r"^''|''$", "", f"'{text}'")
    return f"'{text}'"


def columns(names: list[str], width: int = 80, lengths: Optional[list[int]] = None, tabs: bool = False) -> str:
    """Lay names out the way ``ls`` does on a terminal: down, then across.

    ``lengths`` are the widths seen, where the names carry colours.
    """
    if not names:
        return ""
    lengths = lengths or [len(name) for name in names]
    count = len(names)
    across, rows, widths = 1, count, [max(lengths)]
    for wanted in range(min(max(1, width // 3), count), 1, -1):
        rows_then = -(-count // wanted)
        found = [3] * wanted
        for index, length in enumerate(lengths):
            column = index // rows_then
            found[column] = max(found[column], length + (0 if column == wanted - 1 else 2))
        if sum(found) < width:
            across, rows, widths = wanted, rows_then, found
            break
    lines = []
    for row in range(rows):
        line, position = "", 0
        for column in range(across):
            index = row + column * rows
            if index >= count:
                break
            line += names[index]
            if index + rows < count:
                line += _gap(position + lengths[index], position + widths[column], tabs)
                position += widths[column]
        lines.append(line)
    return "\n".join(lines) + "\n"


def with_commas(names: list[str], lengths: list[int], width: int = 80) -> str:
    """``ls -m``: names after one another, broken where a line would fill."""
    out, position = "", 0
    for index, (name, length) in enumerate(zip(names, lengths)):
        if index:
            fits = position + length + 2 < width
            out, position = out + (", " if fits else ",\n"), position + 2 if fits else 0
        out, position = out + name, position + length
    return out + "\n" if names else ""


def _gap(at: int, to: int, tabs: bool) -> str:
    if not tabs:
        return " " * (to - at)
    out = ""
    while at < to:
        if to // 8 > (at + 1) // 8:
            out, at = out + "\t", at + 8 - at % 8
        else:
            out, at = out + " ", at + 1
    return out


def choices(names: list[str], width: int = 80) -> str:
    """How bash lists what Tab found: columns all of one width."""
    if not names:
        return ""
    cell = max(map(len, names)) + 2
    across = max(1, width // cell)
    if across != 1 and across * cell == width:
        across -= 1
    rows = -(-len(names) // across)
    return "".join(
        "".join(name.ljust(cell) if column + 1 < across else name for column, name in enumerate(names[row::rows])) + "\n"
        for row in range(rows))


# -- grep -----------------------------------------------------------------------

def sgr(text: str, code: str) -> str:
    """As ``grep`` colours a piece of a line."""
    return f"\x1b[{code}m\x1b[K{text}\x1b[m\x1b[K" if text else ""


# -- the prompt -------------------------------------------------------------------

_USER = r"\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ "
_PLAIN = r"\u@\h:\w\$ "
_CHROOT = "${debian_chroot:+($debian_chroot)}"
_TITLE = r"\[\e]0;\u@\h: \w\a\]"


def default_prompt(term: str, is_root: bool) -> str:
    """``PS1`` as the stock ``.bashrc`` of root, or of anyone else, leaves it."""
    coloured = not is_root and (term == "xterm-color" or term.endswith("-256color"))
    title = _TITLE if term.startswith(("xterm", "rxvt")) else ""
    return title + _CHROOT + (_USER if coloured else _PLAIN)


def decoded_prompt(text: str, facts: dict[str, str], now: Callable[[], time.struct_time]) -> str:
    """The backslashes of ``PS1`` read; ``$`` is left for the shell to expand."""
    clock = {"d": "%a %b %d", "t": "%H:%M:%S", "T": "%I:%M:%S", "@": "%I:%M %p", "A": "%H:%M"}

    def one(match: re.Match) -> str:
        code = match.group(1)
        if code.isdecimal():
            return chr(int(code, 8) & 0xFF)
        if code in clock:
            return time.strftime(clock[code], now())
        return facts.get(code, match.group())

    return re.sub(r"\\([0-7]{3}|.)", one, text[:2048], flags=re.DOTALL)
