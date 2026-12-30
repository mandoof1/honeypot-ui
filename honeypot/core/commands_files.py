"""Commands that read the filesystem or rework text.

Every handler here reads through ``self.fs`` — the seeded tree with the
session's own files over it — so ``ls``, ``cat``, ``stat``, ``find``,
``head`` and ``grep <file>`` cannot disagree about what exists, how big it
is or when it changed. The text tools take their input from the files named
on the command line or, when there are none, from ``self.stdin``; that is
all a "pipe filter" is, and treating the two cases as one command is what
lets ``grep root /etc/passwd`` and ``cat /etc/passwd | grep root`` give the
same answer.

Patterns go through :mod:`honeypot.core.textfilters`, which is where the
protection against a hostile regular expression lives.
"""

from __future__ import annotations

import base64 as _base64
import bz2
import fnmatch
import gzip as _gzip
import hashlib
import io
import lzma
import posixpath
import random
import re
import tarfile
import time
import zipfile
import zlib
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable, Iterator, Optional

from honeypot.core import awk, sed, textfilters
from honeypot.core.colour import Painter, colours_for, columns, known_terminal, quoted, sgr, with_commas
from honeypot.core.program_texts import recorded
from honeypot.core.shell_state import OWN_OUTPUT, DroppedFile, resolve_path
from honeypot.core.shell_syntax import glob_match
from honeypot.core.streams import err
from honeypot.core.textfilters import MAX_OUTPUT_CHARS, SafePattern, join_lines, split_lines
from honeypot.core.vfs import Entry

#: Directories one ``ls -R`` shows.
MAX_LISTED_DIRECTORIES = 512
_LS_FLAGS = frozenset("aAbBcCdDfFgGhHiIklLmnNopqQrRsStTuUvwxXZ1")
#: Long options of ``ls`` and the short one each amounts to.
_LS_LONG = {
    "all": "a", "almost-all": "A", "author": "", "escape": "", "block-size": "", "ignore-backups": "", "color": "",
    "directory": "d", "dired": "", "classify": "F", "file-type": "F", "format": "", "full-time": "l",
    "group-directories-first": "", "no-group": "G", "human-readable": "h", "si": "h", "dereference-command-line": "",
    "hide": "", "hyperlink": "", "indicator-style": "", "inode": "i", "ignore": "", "kibibytes": "", "dereference": "",
    "numeric-uid-gid": "n", "literal": "", "hide-control-chars": "", "show-control-chars": "", "quote-name": "",
    "quoting-style": "", "reverse": "r", "recursive": "R", "size": "s", "sort": "", "time": "", "time-style": "",
    "tabsize": "", "width": "", "context": "", "help": "", "version": "", "zero": "",
}
_GREP_LONG = {
    "--ignore-case": "-i", "--invert-match": "-v", "--count": "-c", "--line-number": "-n", "--only-matching": "-o",
    "--quiet": "-q", "--silent": "-q", "--recursive": "-r", "--files-with-matches": "-l", "--no-filename": "-h",
    "--with-filename": "-H", "--extended-regexp": "-E", "--fixed-strings": "-F", "--perl-regexp": "-P",
    "--word-regexp": "-w", "--line-regexp": "-x", "--no-messages": "-s", "--text": "-a", "--files-without-match": "-L",
}
_AWK_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")

#: Bytes compressed for one ``gzip``.
MAX_PACKED_BYTES = 256 * 1024
#: Numbers one ``seq`` prints.
MAX_NUMBERS = 500_000
#: Bytes and members read from, or put into, one archive.
MAX_ARCHIVE_BYTES = 8 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 512
#: Entries one ``find`` walks before it stops.
#: Where the files are whose contents only have the right size and shape.
_PROGRAM_FILES = ("/usr/lib/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/share/", "/var/cache/", "/var/lib/", "/boot/", "/swap.img")
MAX_FIND_VISITS = 30_000


_ZIP_USAGE = """Copyright (c) 1990-2008 Info-ZIP - Type 'zip "-L"' for software license.
Zip 3.0 (July 5th 2008). Usage:
zip [-options] [-b path] [-t mmddyyyy] [-n suffixes] [zipfile list] [-xi list]
  The default action is to add or replace zipfile entries from list, which
  can include the special name - to compress standard input.
  If zipfile and list are omitted, zip compresses stdin to stdout.
  -f   freshen: only changed files  -u   update: only changed or new files
  -d   delete entries in zipfile    -m   move into zipfile (delete OS files)
  -r   recurse into directories     -j   junk (don't record) directory names
  -0   store only                   -l   convert LF to CR LF (-ll CR LF to LF)
  -1   compress faster              -9   compress better
  -q   quiet operation              -v   verbose operation/print version info
  -c   add one-line comments        -z   add zipfile comment
  -@   read names from stdin        -o   make zipfile as old as latest entry
  -x   exclude the following names  -i   include only the following names
  -F   fix zipfile (-FF try harder) -D   do not add directory entries
  -A   adjust self-extracting exe   -J   junk zipfile prefix (unzipsfx)
  -T   test zipfile integrity       -X   eXclude eXtra file attributes
  -y   store symbolic links as the link instead of the referenced file
  -e   encrypt                      -n   don't compress these suffixes
  -h2  show more help
"""


def to_text(data: bytes) -> str:
    """Bytes as shell text; undecodable bytes survive the round trip."""
    return data.decode("utf-8", errors="surrogateescape")


def to_bytes(text: str) -> bytes:
    return text.encode("utf-8", errors="surrogateescape")


def human_size(size: int, si: bool = False) -> str:
    """``ls -h`` / ``du -h`` style: 4.0K, 1.2M, 3.4G."""
    if size < 1024:
        return str(size)
    value = float(size)
    for unit in "KMGTP":
        value /= 1024
        if value < 1024:
            break
    if value < 10:
        # GNU rounds up to one decimal place.
        rounded = int(value * 10 + 0.999) / 10
        return f"{rounded:.1f}{unit}"
    return f"{int(value + 0.999)}{unit}"


class _FindError(ValueError):
    """An expression ``find`` refuses, in its words."""


class _Find:
    """One ``find`` expression: tests joined by ``-o``, ``-a``, ``!`` and brackets."""

    _VALUED = frozenset(
        "name iname path ipath wholename iwholename regex iregex lname ilname type xtype perm user group uid gid size "
        "mtime mmin atime amin ctime cmin newer anewer cnewer newermt maxdepth mindepth links inum samefile fstype "
        "printf fprintf fprint fprint0 fls used regextype".split()
    )
    _PLAIN = frozenset(
        "print print0 delete empty executable readable writable true false ls prune quit nouser nogroup depth d "
        "mount xdev follow daystart noleaf ignore_readdir_race noignore_readdir_race warn nowarn".split()
    )

    def __init__(self, words: list[str], tools: "FileCommands") -> None:
        self.words, self.at, self.tools = words, 0, tools
        self.min_depth, self.max_depth = 0, 64
        self.acts = self.finished = False
        self.doomed: list[str] = []
        self.test = self._either(0) if words else None
        if self.at < len(words):
            raise _FindError("you have too many ')'" if words[self.at] == ")" else
                             f"paths must precede expression: `{words[self.at]}'")

    def _either(self, depth: int):
        left = self._both(depth)
        while self.at < len(self.words) and self.words[self.at] in ("-o", "-or", ","):
            comma = self.words[self.at] == ","
            self.at += 1
            left = self._joined(left, self._both(depth), comma)
        return left

    @staticmethod
    def _joined(left, right, comma: bool):
        if comma:
            return lambda *given: (left(*given), right(*given))[1]
        return lambda *given: left(*given) or right(*given)

    def _both(self, depth: int):
        tests = [self._one(depth)]
        while self.at < len(self.words) and self.words[self.at] not in ("-o", "-or", ",", ")"):
            if self.words[self.at] in ("-a", "-and"):
                self.at += 1
            tests.append(self._one(depth))
        return lambda *given: all(test(*given) for test in tests)

    def _one(self, depth: int):
        if self.at >= len(self.words):
            raise _FindError(f"expected an expression after `{self.words[-1]}'")
        word = self.words[self.at]
        self.at += 1
        if word in ("!", "-not"):
            inner = self._one(depth)
            return lambda *given: not inner(*given)
        if word == "(":
            if depth > 16:
                raise _FindError("expression too deep")
            inner = self._either(depth + 1)
            if self.words[self.at:self.at + 1] != [")"]:
                raise _FindError("invalid expression; I was expecting to find a ')' somewhere but did not see one.")
            self.at += 1
            return inner
        name = word[1:]
        if not word.startswith("-"):
            raise _FindError(f"paths must precede expression: `{word}'")
        if name in ("exec", "execdir", "ok", "okdir"):
            while self.at < len(self.words) and self.words[self.at] not in (";", "+"):
                self.at += 1
            self.at += 1
            return lambda *given: True
        if name in self._VALUED:
            if self.at >= len(self.words):
                raise _FindError(f"missing argument to `{word}'")
            value = self.words[self.at]
            self.at += 1
            return self._valued(name, value)
        if name not in self._PLAIN:
            raise _FindError(f"unknown predicate `{word}'")
        return self._plain(name)

    def _plain(self, name: str):
        if name in ("print", "print0", "ls", "delete"):
            self.acts = True

        def act(label, path, entry, top, out, errors) -> bool:
            if name in ("print", "print0"):
                out.append(label + ("\n" if name == "print" else "\0"))
            elif name == "ls":
                out.append("".join(self.tools._ls_long([(label, entry)], False, False)) + "\n")
            elif name == "delete":
                if not self.tools.fs.can_write(path):
                    errors.append(f"find: cannot delete ‘{label}’: Permission denied")
                    return False
                if len(self.doomed) < 512:
                    self.doomed.append(path)
            elif name == "empty":
                return entry.size == 0 if entry.kind == "file" else (
                    entry.kind == "dir" and not self.tools.fs.listdir(path))
            elif name == "executable":
                return entry.executable
            elif name == "writable":
                return entry.kind != "link" and self.tools.fs.can_write(path)
            elif name == "quit":
                self.finished = True
            return name not in ("false", "nouser", "nogroup")
        return act

    def _valued(self, name: str, value: str):
        if name in ("maxdepth", "mindepth"):
            if not value.isdecimal():
                raise _FindError(f"Expected a positive decimal integer argument to -{name}, but got ‘{value}’")
            setattr(self, "max_depth" if name == "maxdepth" else "min_depth", min(int(value[:6]), 64))
            return lambda *given: True
        if name in ("name", "iname", "path", "ipath", "wholename", "iwholename", "lname", "ilname"):
            folded = name.startswith("i") and name != "inum"
            pattern = value.lower() if folded else value
            what = name.removeprefix("i") if folded else name

            def matches(label, path, entry, *_rest) -> bool:
                text = entry.target if what == "lname" else label if what != "name" else (
                    posixpath.basename(label.rstrip("/")) or label)
                return glob_match(pattern, text.lower() if folded else text)
            return matches
        if name in ("regex", "iregex"):
            compiled = SafePattern(f"^{value}$", self.tools.budget, ignore_case=name == "iregex")
            return lambda label, *_rest: compiled.search(label) is not None
        if name in ("type", "xtype"):
            kinds = {"f": "file", "d": "dir", "l": "link", "c": "char", "b": "block", "p": "fifo", "s": "socket"}
            wanted = value.split(",")
            if not value or any(kind not in kinds for kind in wanted):
                raise _FindError(f"Unknown argument to -{name}: {value[:1]}")
            return lambda label, path, entry, *_rest: entry.kind in {kinds[k] for k in wanted}
        if name == "perm":
            match = re.fullmatch(r"([-/]?)([0-7]{1,5}|[ugoa]*[-+=][rwxst]*(?:,[ugoa]*[-+=][rwxst]*)*)", value)
            if match is None:
                raise _FindError(f"invalid mode ‘{value}’")
            how, bits = match.group(1), int(match.group(2), 8) if match.group(2)[0].isdecimal() else _symbolic(match.group(2))
            if how == "/":
                return lambda label, path, entry, *_rest: not bits or bool(entry.mode & bits)
            if how == "-":
                return lambda label, path, entry, *_rest: entry.mode & bits == bits
            return lambda label, path, entry, *_rest: entry.mode & 0o7777 == bits
        if name in ("user", "group", "uid", "gid"):
            field = "owner" if name in ("user", "uid") else "group"
            if name in ("uid", "gid") or value.isdecimal():
                return lambda label, path, entry, *_rest: str(self.tools._uid_of(getattr(entry, field))) == value
            return lambda label, path, entry, *_rest: getattr(entry, field) == value
        if name == "size":
            match = re.fullmatch(r"([-+]?)(\d{1,15})([cwbkMG]?)", value)
            if match is None:
                raise _FindError(f"Invalid argument `{value}' to -size")
            unit = {"c": 1, "w": 2, "": 512, "b": 512, "k": 1024, "M": 1 << 20, "G": 1 << 30}[match.group(3)]
            return self._compared(match.group(1), int(match.group(2)), lambda path, entry: -(-entry.size // unit))
        if name in ("mtime", "atime", "ctime", "mmin", "amin", "cmin"):
            match = re.fullmatch(r"([-+]?)(\d{1,9})(?:\.\d+)?", value)
            if match is None:
                raise _FindError(f"invalid argument `{value}' to `-{name}'")
            unit, now = 86400 if name.endswith("time") else 60, time.time()
            return self._compared(match.group(1), int(match.group(2)), lambda path, entry: int((now - entry.when()) // unit))
        if name in ("newer", "anewer", "cnewer", "samefile"):
            model = self.tools.fs.lookup(self.tools._path(value))
            if model is None:
                raise _FindError(f"‘{value}’: No such file or directory")
            if name == "samefile":
                return lambda label, path, entry, *_rest: path == self.tools._path(value)
            return lambda label, path, entry, *_rest: entry.when() > model.when()
        if name == "printf":
            self.acts = True

            def show(label, path, entry, top, out, errors) -> bool:
                out.append(self._print(value, label, path, entry, top))
                return True
            return show
        return lambda *given: True

    @staticmethod
    def _compared(sign: str, wanted: int, measure):
        if sign == "+":
            return lambda label, path, entry, *_rest: measure(path, entry) > wanted
        if sign == "-":
            return lambda label, path, entry, *_rest: measure(path, entry) < wanted
        return lambda label, path, entry, *_rest: measure(path, entry) == wanted

    def _print(self, template: str, label: str, path: str, entry: Entry, top: str) -> str:
        base = posixpath.basename(label.rstrip("/")) or label
        stamp = datetime.fromtimestamp(entry.when(), self.tools._tz())
        values = {
            "p": label, "f": base, "h": posixpath.dirname(label) or ".", "s": str(entry.size), "u": entry.owner,
            "g": entry.group, "U": str(self.tools._uid_of(entry.owner)), "G": str(self.tools._uid_of(entry.group)),
            "m": f"{entry.mode & 0o7777:o}", "M": entry.mode_string(), "l": entry.target, "n": str(entry.nlink),
            "P": label[len(top):].lstrip("/"), "H": top, "k": str((entry.size + 1023) // 1024),
            "b": str((entry.size + 511) // 512), "d": str(label[len(top):].strip("/").count("/") + (label != top)),
            "y": {"dir": "d", "file": "f", "link": "l", "char": "c", "block": "b"}.get(entry.kind, "f"),
            "t": stamp.strftime("%a %b %e %H:%M:%S.0000000000 %Y"), "%": "%",
        }

        def one(match: re.Match) -> str:
            if match.group(1):
                return {"n": "\n", "t": "\t", "0": "\0", "\\": "\\", "r": "\r"}.get(match.group(1), match.group())
            if match.group(3) in "TAC":
                kind = match.group(4)
                return f"{entry.when():.10f}" if kind == "@" else stamp.strftime(
                    "%Y-%m-%d+%H:%M:%S.0000000000" if kind == "+" else "%" + kind)
            return f"%{match.group(2)[:5]}s" % values.get(match.group(3), "")
        return re.sub(r"\\(.)|%(-?\d*)([TAC](?=(.))|[a-zA-Z%])(?:(?<=[TAC]).)?", one, template)

    def holds(self, label, path, entry, top, out, errors) -> bool:
        return self.test is None or bool(self.test(label, path, entry, top, out, errors))


class _TarJob:
    """What a ``tar`` command line asks for, in either style of options."""

    _VALUED = "fCbTXgHNKFLIV"

    def __init__(self, args: list[str]) -> None:
        self.mode = self.archive = self.directory = self.packed = ""
        self.verbose = self.strip = 0
        self.names: list[str] = []
        words = args
        if args and not args[0].startswith("-"):
            # `tar xzf a.tgz`: the values follow in the order of the letters.
            letters, words = args[0], args[1:]
            for letter in letters:
                value = ""
                if letter in self._VALUED:
                    if not words:
                        raise _FindError(f"Old option '{letter}' requires an argument.")
                    value, words = words[0], words[1:]
                self._set(letter, value)
        position = 0
        while position < len(words):
            word = words[position]
            position += 1
            if word.startswith("--"):
                name, _equals, value = word[2:].partition("=")
                if name in ("file", "directory", "strip-components", "exclude", "files-from") and not _equals:
                    value = words[position] if position < len(words) else ""
                    position += 1
                if name == "strip-components":
                    self.strip = int(value[:3]) if value.isdecimal() else 0
                else:
                    self._set({"extract": "x", "get": "x", "create": "c", "list": "t", "file": "f", "directory": "C",
                               "verbose": "v", "gzip": "z", "bzip2": "j", "xz": "J", "append": "r",
                               "update": "u"}.get(name, ""), value)
            elif word.startswith("-") and len(word) > 1:
                for index, letter in enumerate(word[1:], start=2):
                    if letter in self._VALUED:
                        value = word[index:]
                        if not value:
                            if position >= len(words):
                                raise _FindError(f"option requires an argument -- '{letter}'")
                            value = words[position]
                            position += 1
                        self._set(letter, value)
                        break
                    self._set(letter, "")
            else:
                self.names.append(word)
        if not self.mode:
            raise _FindError("You must specify one of the '-Acdtrux', '--delete' or '--test-label' options")

    def _set(self, letter: str, value: str) -> None:
        if letter and letter in "Acdtrux":
            if self.mode and self.mode != letter:
                raise _FindError("You may not specify more than one '-Acdtrux', '--delete' or  '--test-label' option")
            self.mode = letter
        elif letter == "f":
            self.archive = value
        elif letter == "C":
            self.directory = posixpath.join(self.directory, value)
        elif letter == "v":
            self.verbose += 1
        elif letter and letter in "zjJ":
            self.packed = letter
        elif letter and letter not in "abBFgGhHiIkKlLmMnNoOpPRsSTUVwWXZ":
            raise _FindError(f"invalid option -- '{letter}'")


def _unpacked(data: bytes) -> Optional[bytes]:
    """Compressed data's content, up to a bound, or None if it is not that."""
    try:
        if data[:2] == b"\x1f\x8b":
            return zlib.decompressobj(47).decompress(data, MAX_ARCHIVE_BYTES)
        if data[:3] == b"BZh":
            return bz2.BZ2Decompressor().decompress(data, MAX_ARCHIVE_BYTES)
        if data[:6] == b"\xfd7zXZ\x00":
            return lzma.LZMADecompressor(memlimit=32 << 20).decompress(data, MAX_ARCHIVE_BYTES)
    except (zlib.error, OSError, ValueError, lzma.LZMAError, EOFError):
        return None
    return None


def _symbolic(text: str) -> int:
    """The permission bits ``u=s,g+w`` names."""
    bits = 0
    for clause in text.split(","):
        who, letters = re.fullmatch(r"([ugoa]*)[-+=]([rwxst]*)", clause).groups()
        for letter, shift in (("u", 6), ("g", 3), ("o", 0)):
            if letter in who or "a" in who or not who:
                bits |= sum({"r": 4, "w": 2, "x": 1}.get(c, 0) for c in set(letters)) << shift
                bits |= {"u": 0o4000, "g": 0o2000, "o": 0}[letter] if "s" in letters else 0
        bits |= 0o1000 if "t" in letters else 0
    return bits


#: Most bytes ``dd`` makes up or pads out; the size it reports is the real one.
_MAX_COPIED = 256 * 1024


def _scaled(number: float, base: int) -> str:
    """``2.0 k`` or ``2.0 K``, as dd counts; the unit letter ends it."""
    units = " kMGTP" if base == 1000 else " KMGTP"
    index = 0
    while number >= base and index < 5:
        number /= base
        index += 1
    return f"{number:.1f} {units[index]}" if number < 9.95 else f"{number:.0f} {units[index]}"


class FileCommands:
    """Mixin: filesystem and text commands. See the module docstring."""

    #: Output of the commands an awk or sed program has started so far.
    command_answers: list[tuple[str, int]] = []
    #: What an earlier run of the same program read, in order.
    files_read: list = []
    #: Files the capture layer has written for the line being run.
    #: How ``tee`` and ``dd`` leave a file. The evaluator puts its own here,
    #: which knows what the capture layer already has.
    store: Optional[Callable[[str, bytes, bool], None]] = None

    # -- shared helpers ----------------------------------------------------

    def _path(self, arg: str) -> str:
        return resolve_path(self.shell.cwd, arg, self.shell.home)

    def _tz(self):
        """The zone of ``$TZ`` or of the host; UTC where it is unknown."""
        from zoneinfo import ZoneInfo

        wanted = self.shell.env.get("TZ", "").lstrip(":") if self.shell is not None else ""
        try:
            return ZoneInfo(wanted or self.identity.timezone)
        except Exception:
            pass
        shift = re.fullmatch(r"<?([A-Za-z]{3,6}|[+-]\d{2,4})>?([+-]?)(\d{1,2})(?::(\d\d))?.*", wanted)
        if shift:
            # POSIX's own form, whose sign is the other way round.
            away = timedelta(hours=min(int(shift.group(3)), 23), minutes=int(shift.group(4) or 0))
            return timezone(away if shift.group(2) == "-" else -away, shift.group(1))
        try:
            return ZoneInfo(self.identity.timezone) if not wanted else timezone.utc
        except Exception:
            return timezone.utc

    def _now(self) -> datetime:
        ahead = self.shell.machine.clock if self.shell is not None else 0.0
        return datetime.now(self._tz()) + timedelta(seconds=ahead)

    def _open(self, verb: str, arg: str) -> tuple[Optional[str], Optional[str]]:
        """A file's text, or the error the real command prints for it."""
        path = self._path(arg)
        entry = self.fs.lookup(path)
        if entry is None:
            return None, f"{verb}: {arg}: No such file or directory"
        if entry.kind == "dir":
            return None, f"{verb}: {arg}: Is a directory"
        if not self.fs.can_read(entry):
            return None, f"{verb}: {arg}: Permission denied"
        return to_text(self.fs.read(path) or b""), None

    def _inputs(self, verb: str, files: list[str]) -> tuple[list[tuple[str, str]], list[str]]:
        """(name, text) for every input, and the errors for those unreadable.

        With no files the one input is standard input, named ``-``; when
        there is no standard input either the list is empty and the caller
        knows the command would have waited at the terminal.
        """
        if not files:
            text = self._stdin_text()
            return ([("-", text)] if text is not None else []), []
        inputs, errors = [], []
        for name in files[:64]:
            if name == "-":
                inputs.append(("-", self._stdin_text() or ""))
                continue
            text, error = self._open(verb, name)
            if error:
                errors.append(error)
            else:
                inputs.append((name, text))
        return inputs, errors

    @staticmethod
    def _split_flags(args: list[str], with_value: str = "") -> tuple[str, dict[str, str], list[str]]:
        """Short flags, the values of those that take one, and the operands."""
        flags, values, operands = "", {}, []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--":
                operands.extend(args[i + 1:])
                break
            if arg.startswith("--") or not arg.startswith("-") or arg == "-":
                if not arg.startswith("--"):
                    operands.append(arg)
                i += 1
                continue
            cluster = arg[1:]
            for position, flag in enumerate(cluster):
                if flag in with_value:
                    rest = cluster[position + 1:]
                    if rest:
                        values[flag] = rest
                    elif i + 1 < len(args):
                        values[flag] = args[i + 1]
                        i += 1
                    break
                flags += flag
            i += 1
        return flags, values, operands

    # -- ls ----------------------------------------------------------------

    def _ls_time(self, when: float) -> str:
        stamp = datetime.fromtimestamp(when, self._tz())
        style = self._time_style
        if style.startswith("+"):
            return stamp.strftime(style[1:])
        if style in ("full-iso", "long-iso", "iso"):
            return stamp.strftime({"full-iso": "%Y-%m-%d %H:%M:%S.%f000 %z", "long-iso": "%Y-%m-%d %H:%M"}.get(
                style, "%Y-%m-%d " if abs(time.time() - when) > 182 * 86400 else "%m-%d %H:%M"))
        # ls shows the year instead of the time once a file is six months old.
        if abs(time.time() - when) > 182 * 86400:
            return stamp.strftime("%b %e  %Y")
        return stamp.strftime("%b %e %H:%M")

    @staticmethod
    def _ls_mark(entry: Entry, flags: str) -> str:
        """What ``-F`` and ``-p`` put after a name."""
        if entry.kind == "dir":
            return "/" if "F" in flags or "p" in flags else ""
        if "F" not in flags:
            return ""
        return {"link": "@", "fifo": "|", "socket": "="}[entry.kind] if entry.kind in ("link", "fifo", "socket") else "*" if entry.kind == "file" and entry.executable else ""

    def _ls_lead(self, name: str, entry: Entry, flags: str) -> str:
        """The inode and block count ``-i`` and ``-s`` put before one."""
        blocks = -(-entry.size // 4096) * 4 if entry.kind in ("file", "dir") else 0
        return (f"{self._inode(posixpath.join(self._listed, name))} " if "i" in flags else "") + (f"{blocks} " if "s" in flags else "")

    def _ls_long(self, rows: list[tuple[str, Entry]], human: bool, numeric: bool, letters: str = "") -> list[str]:
        cells = []
        lead = " " if self._quoting and any(quoted(name) != name for name, _entry in rows) else ""
        for name, entry in rows:
            if entry.kind in ("char", "block"):
                size = f"{entry.rdev[0]}, {entry.rdev[1]:>3}"
            elif human:
                size = human_size(entry.size)
            else:
                size = str(entry.size)
            shown = self._ls_name(name, entry)
            if entry.kind == "link" and entry.target:
                shown += " -> " + self._ls_target(name, entry)
            else:
                shown += self._ls_mark(entry, letters)
            owner = entry.owner if not numeric else str(self._uid_of(entry.owner))
            group = entry.group if not numeric else str(self._uid_of(entry.group))
            cells.append((entry.mode_string(), str(entry.nlink), owner, group, size,
                          self._ls_time(entry.when()), (lead if quoted(name) == name else "") + shown))
        widths = [max((len(c[i]) for c in cells), default=0) for i in range(5)]
        return [
            self._ls_lead(row[0], row[1], letters) + f"{c[0]} {c[1]:>{widths[1]}} "
            + ("" if "g" in letters else f"{c[2]:<{widths[2]}} ")
            + ("" if "o" in letters or "G" in letters else f"{c[3]:<{widths[3]}} ")
            + f"{c[4]:>{widths[4]}} {c[5]} {c[6]}"
            for row, c in zip(rows, cells)
        ]

    def _uid_of(self, name: str) -> int:
        if name == "root":
            return 0
        for row in self._rows("passwd"):
            if row[0] == name and len(row) > 2 and row[2].isdecimal():
                return int(row[2])
        return {"www-data": 33, "syslog": 104, "mysql": 112, "shadow": 42, "adm": 4,
                "tty": 5, "disk": 6, "crontab": 105, "ssl-cert": 116, "ftp": 113,
                "systemd-journal": 101}.get(name, 1000)

    @staticmethod
    def _ls_key(name: str) -> tuple[str, str]:
        # The en_US collation Ubuntu ships with: case and leading dots do
        # not decide the order.
        return name.lstrip(".").lower(), name

    #: Set by ``ls --time-style`` for the listing being made.
    _time_style = ""
    #: Whether names are quoted, and what colours them, in that listing.
    _quoting = False
    _painter: Optional[Painter] = None
    #: The directory being listed, for what its links point to.
    _listed = ""

    def _ls_name(self, name: str, entry: Entry) -> str:
        shown = quoted(name) if self._quoting else name
        if self._painter is None:
            return shown
        broken = entry.kind == "link" and self.fs.lookup(self._path(posixpath.join(self._listed, name))) is None
        return self._painter.paint(shown, name, entry, broken)

    def _ls_target(self, name: str, entry: Entry) -> str:
        shown = quoted(entry.target) if self._quoting else entry.target
        if self._painter is None:
            return shown
        return self._painter.paint(shown, entry.target, self.fs.lookup(self._path(posixpath.join(self._listed, name))))

    def _ls_look(self, coloured: str, plain: bool, shell, username: str, is_root: bool) -> bool:
        """Settle quoting and colour; whether columns are set apart with tabs."""
        self._quoting = self.terminal and not plain
        self._painter = None
        if coloured not in ("always", "yes", "force") and not (coloured in ("auto", "tty", "if-tty") and self.terminal):
            return True
        env = self._env(shell, username, is_root)
        if env.get("LS_COLORS") or env.get("COLORTERM") or known_terminal(env.get("TERM", "")):
            self._painter = Painter(env.get("LS_COLORS", ""))
        return False

    def _cmd_ls(self, args, shell, username, is_root):
        if not self.fs.exists(shell.cwd) and all(a.startswith("-") for a in args):
            # In a directory that has been deleted there is nothing to see.
            return "total 0\n" if any("l" in a for a in args if a[:2] != "--") else "", 0
        self._time_style, short = "", []
        coloured, plain = "never", False
        for arg in args[:args.index("--")] if "--" in args else args:
            if not arg.startswith("--"):
                wrong = next((c for c in arg[1:] if arg[0] == "-" and c not in _LS_FLAGS), None)
                if wrong is not None and not re.match(r"-\w*[IwT]", arg):
                    return err(f"ls: invalid option -- '{wrong}'\nTry 'ls --help' for more information.\n"), 2
                continue
            name, _equals, value = arg.partition("=")
            known = [option for option in _LS_LONG if option.startswith(name[2:])]
            if name[2:] not in _LS_LONG and len(known) != 1:
                return err(f"ls: unrecognized option '{arg}'\nTry 'ls --help' for more information.\n"), 2
            option = name[2:] if name[2:] in _LS_LONG else known[0]
            if option in ("help", "version"):
                return recorded("ls", "--" + option) or ("", 0)
            if option in ("time-style", "full-time"):
                self._time_style = value or "full-iso"
            if option == "color":
                coloured = value or "always"
                if coloured not in ("always", "yes", "force", "auto", "tty", "if-tty", "never", "no", "none"):
                    return err(f"ls: invalid argument ‘{value}’ for ‘--color’\nValid arguments are:\n  - ‘always’, ‘yes’, ‘force’\n"
                               "  - ‘never’, ‘no’, ‘none’\n  - ‘auto’, ‘tty’, ‘if-tty’\nTry 'ls --help' for more information.\n"), 1
            plain = plain or option in ("literal", "quoting-style")
            short.append(_LS_LONG[option])
        flags, _values, operands = self._split_flags(args, "IwT")
        flags += "".join(short)
        tabs = self._ls_look(coloured, plain or "N" in flags, shell, username, is_root)
        long = bool(set(flags) & set("lngo"))
        show_all = "a" in flags
        almost_all = "A" in flags
        one_per_line = "1" in flags or not self.terminal and "C" not in flags
        errors: list[str] = []
        files: list[tuple[str, Entry]] = []
        directories: list[tuple[str, str, Entry]] = []
        for operand in operands or ["."]:
            path = self._path(operand)
            entry = self.fs.lookup(path, follow=not long or operand.endswith("/")) or self.fs.lookup(path, follow=False)
            if entry is None:
                errors.append(f"ls: cannot access '{operand}': No such file or directory")
            elif entry.kind == "dir" and "d" not in flags:
                directories.append((operand, path, entry))
            else:
                files.append((operand, entry))

        def render(rows: list[tuple[str, Entry]]) -> str:
            if "t" in flags:
                rows = sorted(rows, key=lambda r: -r[1].when())
            elif "S" in flags:
                rows = sorted(rows, key=lambda r: -r[1].size)
            if "r" in flags:
                rows = rows[::-1]
            if long:
                return "".join(line + "\n" for line in self._ls_long(rows, "h" in flags, "n" in flags, flags))
            around = [(self._ls_lead(name, entry, flags), self._ls_mark(entry, flags)) for name, entry in rows]
            names = [before + self._ls_name(name, entry) + after for (name, entry), (before, after) in zip(rows, around)]
            if one_per_line and "m" not in flags:
                return "".join(n + "\n" for n in names)
            bare = [quoted(name) if self._quoting else name for name, _entry in rows]
            lead = " " if any(one != name for one, (name, _entry) in zip(bare, rows)) else ""
            pads = [lead if one == name else "" for one, (name, _entry) in zip(bare, rows)]
            lengths = [len(pad + before + one + after) for pad, one, (before, after) in zip(pads, bare, around)]
            if "m" in flags:
                return with_commas(names, [length - len(pad) for length, pad in zip(lengths, pads)], shell.size[0])
            return columns([pad + name for pad, name in zip(pads, names)], shell.size[0], lengths, tabs)

        def unread(rows: list[tuple[str, Entry]], directory: str = "") -> bool:
            sealed = [posixpath.join(directory, name) for name, entry in rows if entry.kind == "link" and not entry.target] if long else []
            errors.extend(f"ls: cannot read symbolic link '{name}': Permission denied" for name in sealed)
            return bool(sealed)

        sections: list[str] = []
        self._listed = ""
        unread(files)
        # What was asked for by name counts for more than what lay in it.
        status = 2 if errors else 0
        if files:
            sections.append(render(sorted(files, key=lambda r: self._ls_key(r[0]))))
        heading = len(directories) + len(files) + len(errors) > 1 or "R" in flags
        waiting = list(reversed(directories))
        while waiting and len(sections) < MAX_LISTED_DIRECTORIES:
            operand, path, entry = waiting.pop()
            if not self.fs.can_list(entry):
                errors.append(f"ls: cannot open directory '{operand}': Permission denied")
                status = 2
                continue
            rows = sorted(self.fs.listdir(path), key=lambda r: self._ls_key(r[0]))
            if not (show_all or almost_all):
                rows = [r for r in rows if not r[0].startswith(".")]
            if show_all:
                parent = self.fs.lookup(posixpath.dirname(path)) or entry
                rows = [(".", entry), ("..", parent)] + rows
            if unread(rows, operand):
                status = status or 1
            body, self._listed = "", path
            if long or "s" in flags:
                blocks = sum(((e.size + 4095) // 4096) * 4 for _n, e in rows if e.kind in ("file", "dir"))
                body = f"total {blocks}\n"
            body += render(rows)
            if "R" in flags:
                waiting.extend((posixpath.join(operand, name), posixpath.join(path, name), child)
                               for name, child in reversed(rows) if child.kind == "dir" and name not in (".", ".."))
            sections.append((f"{operand}:\n" if heading else "") + body)
        text = err(errors) + "\n".join(sections)
        return text, status

    def _cmd_dir(self, args, shell, username, is_root):
        return self._cmd_ls(args, shell, username, is_root)

    def _cmd_dircolors(self, args, shell, username, is_root):
        env = self._env(shell, username, is_root)
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        if "p" in flags or "--print-database" in args:
            return recorded("dircolors", "-p") or ("", 0)
        table = colours_for(env.get("TERM", ""))
        if "c" in flags or "--csh" in args or "--c-shell" in args:
            return f"setenv LS_COLORS '{table}'\n", 0
        return f"LS_COLORS='{table}';\nexport LS_COLORS\n", 0

    def _cmd_vdir(self, args, shell, username, is_root):
        return self._cmd_ls(["-l"] + list(args), shell, username, is_root)

    def _cmd_ll(self, args, shell, username, is_root):
        return self._cmd_ls(["-alF"] + list(args), shell, username, is_root)

    # -- reading files -----------------------------------------------------

    def _cmd_tac(self, args, shell, username, is_root):
        inputs, errors = self._inputs("tac", [a for a in args if not a.startswith("-")])
        errors = [re.sub(r"^tac: (.*): No such file or directory$", r"tac: failed to open '\1' for reading: No such file or directory", e) for e in errors]
        if not inputs and not errors:
            return None, 0
        lines: list[str] = []
        for _name, text in inputs:
            lines.extend(split_lines(text)[::-1])
        return join_lines(lines) + err(errors), 1 if errors else 0

    def _head_tail(self, args, verb: str):
        """``head`` and ``tail``: so many lines or bytes from either end.

        ``head -n -2`` is all but the last two and ``tail -n +2`` all from
        the second on; the two are each other's mirror image.
        """
        kind, value, files, quiet, position = "n", "10", [], None, 0
        while position < len(args):
            arg = args[position]
            position += 1
            if re.fullmatch(r"-\d{1,12}", arg):
                kind, value = "n", arg[1:]
            elif arg[:2] in ("-n", "-c"):
                kind, value = arg[1], arg[2:]
                if not value and position < len(args):
                    value = args[position]
                    position += 1
            elif arg.startswith(("--lines=", "--bytes=")):
                kind, value = "n" if arg[2] == "l" else "c", arg.split("=", 1)[1]
            elif arg in ("-q", "--quiet", "--silent"):
                quiet = True
            elif arg in ("-v", "--verbose"):
                quiet = False
            elif verb == "tail" and not files and re.fullmatch(r"\+\d{1,12}", arg):
                value = arg
            elif not arg.startswith("-") or arg == "-":
                files.append(arg)
        match = re.fullmatch(r"([+-]?)(\d{1,12})([bkKmMG]?)B?", value)
        if match is None:
            what = "lines" if kind == "n" else "bytes"
            return err(f"{verb}: invalid number of {what}: ‘{value}’\n"), 1
        sign, count = match.group(1), int(match.group(2)) * {"": 1, "b": 512, "m": 1 << 20, "M": 1 << 20, "G": 1 << 30}.get(
            match.group(3), 1024)
        inputs, errors = self._inputs(verb, files)
        if not inputs and not errors:
            return None, 0
        errors = [e.replace(f"{verb}: ", f"{verb}: cannot open '", 1).replace(": No such", "' for reading: No such", 1)
                  if ": No such" in e else e.replace(f"{verb}: ", f"{verb}: error reading '", 1).replace(": Is a", "': Is a", 1)
                  if ": Is a" in e else e for e in errors]
        titled = len(inputs) + len(errors) > 1 if quiet is None else not quiet
        out: list[str] = []
        for name, text in inputs:
            if titled:
                out.append(f"{chr(10) if out else ''}==> {'standard input' if name == '-' else name} <==\n")
            pieces = to_bytes(text) if kind == "c" else text.splitlines(keepends=True) if "\r" not in text else re.findall(
                r"[^\n]*\n|[^\n]+", text)
            if verb == "head":
                chosen = pieces[:max(0, len(pieces) - count)] if sign == "-" else pieces[:count]
            else:
                chosen = pieces[max(0, count - 1):] if sign == "+" else pieces[max(0, len(pieces) - count):]
            out.append(to_text(chosen) if isinstance(chosen, bytes) else "".join(chosen))
        return "".join(out) + err(errors), 1 if errors else 0

    def _cmd_head(self, args, shell, username, is_root):
        return self._head_tail(args, "head")

    def _cmd_tail(self, args, shell, username, is_root):
        return self._head_tail([a for a in args if a not in ("-f", "-F", "--follow")], "tail")

    def _cmd_less(self, args, shell, username, is_root):
        return self._cmd_cat([a for a in args if not a.startswith("-")], shell, username, is_root)

    def _cmd_more(self, args, shell, username, is_root):
        return self._cmd_less(args, shell, username, is_root)

    def _cmd_wc(self, args, shell, username, is_root):
        flags, _values, files = self._split_flags(args)
        inputs, errors = self._inputs("wc", files)
        if not inputs and not errors:
            return None, 0
        rows = []
        for name, text in inputs:
            counts = (text.count("\n"), len(text.split()), len(to_bytes(text)))
            rows.append((counts, "" if name == "-" and not files else name))
        if len(rows) > 1:
            rows.append((tuple(sum(r[0][i] for r in rows) for i in range(3)), "total"))
        picked = [i for i, flag in enumerate("lwc") if flag in flags] or [0, 1, 2]
        if "m" in flags and 2 not in picked:
            picked.append(2)
        # wc pads to the widest number when it knows the sizes up front, and
        # to seven columns when it is reading a pipe.
        width = 7 if not files else max((len(str(c)) for counts, _n in rows for c in counts), default=1)
        lines = []
        for counts, name in rows:
            if len(picked) == 1 and len(rows) == 1 and not name:
                lines.append(str(counts[picked[0]]))
            elif len(picked) == 1:
                lines.append(f"{counts[picked[0]]} {name}".rstrip())
            else:
                lines.append((" ".join(f"{counts[i]:>{width}}" for i in picked) + f" {name}").rstrip())
        return "".join(l + "\n" for l in lines) + err(errors), 1 if errors else 0

    def _cmd_readlink(self, args, shell, username, is_root):
        flags, _values, operands = self._split_flags(args)
        if not operands:
            return err("readlink: missing operand\nTry 'readlink --help' for more information.\n"), 1
        out, code = [], 0
        for arg in operands:
            path = self._path(arg)
            entry = self.fs.lookup(path, follow=False)
            if path in ("/proc/self/cwd", "/proc/self/exe", "/proc/self/root"):
                out.append({"cwd": shell.cwd, "exe": "/usr/bin/readlink", "root": "/"}[path.rsplit("/", 1)[1]] + "\n")
            elif entry is not None and entry.kind == "link" and not entry.target:
                code = 1
            elif set(flags) & set("fem"):
                full = self.fs.real_path(path)
                if "m" in flags or self.fs.is_dir(posixpath.dirname(full)) and ("e" not in flags or entry is not None):
                    out.append(full + "\n")
                else:
                    code = 1
            elif entry is not None and entry.kind == "link" and entry.target:
                out.append(entry.target + "\n")
            else:
                code = 1
        return "".join(out), code

    # -- find and du -------------------------------------------------------

    def _walk(self, top: str, shown: str, max_depth: int, refused: Optional[Callable[[str], None]] = None):
        """Yield (shown path, real path, entry, depth), parents first.

        ``refused`` is told of each directory that may not be read.
        """
        budget = MAX_FIND_VISITS
        stack = [(shown, top, 0)]
        while stack and budget > 0:
            label, path, depth = stack.pop()
            entry = self.fs.lookup(path, follow=depth == 0)
            if entry is None:
                continue
            budget -= 1
            yield label, path, entry, depth
            if entry.kind == "dir" and depth < max_depth:
                if not self.fs.can_list(entry):
                    if refused is not None:
                        refused(label)
                    continue
                children = self.fs.listdir(path)
                for name, _child in reversed(children):
                    stack.append((label.rstrip("/") + "/" + name, posixpath.join(path, name), depth + 1))

    def _cmd_find(self, args, shell, username, is_root):
        """``find``: the tests and actions of its expression, over the tree."""
        tops, i = [], 0
        while i < len(args) and not args[i].startswith(("-", "(", ")", "!", ",")):
            tops.append(args[i])
            i += 1
        try:
            query = _Find(args[i:], self)
        except _FindError as wrong:
            return err(f"find: {wrong}\n"), 1
        out, errors, denied = [], [], []

        def refused(label: str) -> None:
            denied.append(label)
            out.append(err(f"find: ‘{label}’: Permission denied\n"))

        for top in tops or ["."]:
            start = self._path(top)
            if not self.fs.exists(start):
                errors.append(f"find: ‘{top}’: No such file or directory")
                continue
            for label, path, entry, depth in self._walk(
                    start, top, query.max_depth, refused):
                if depth < query.min_depth:
                    continue
                if query.holds(label, path, entry, top, out, errors) and not query.acts:
                    out.append(label + "\n")
                if len(out) >= MAX_FIND_VISITS or query.finished:
                    break
        # Deepest first, or a directory goes before what is in it.
        for path in sorted(query.doomed, key=len, reverse=True):
            shell.remove_path(path, False)
        return "".join(out) + err(errors), 1 if errors or denied else 0

    # -- pattern tools -----------------------------------------------------

    def _grep(self, args, extended: bool, fixed: bool):
        joined: list[str] = []
        for arg in args:
            if joined and joined[-1] in ("--include", "--exclude", "--exclude-dir"):
                joined[-1] += "=" + arg
            else:
                joined.append(_GREP_LONG.get(arg, arg))
        args = joined
        coloured = next((a.partition("=")[2] or "auto" for a in reversed(args) if re.match(r"--colou?r(=|$)", a)), "never")
        env = self._env(self.shell, self.fs.username, self._as_root)
        painted = coloured in ("always", "yes", "force") or (
            coloured in ("auto", "tty", "if-tty") and self.terminal and env.get("TERM", "dumb") != "dumb")

        def paint(text: str, code: str) -> str:
            return sgr(text, code) if painted else text

        flags, values, operands = self._split_flags([re.sub(r"^-(\d{1,4})$", r"-C\1", a) for a in args], "emABCfd")
        if "V" in flags:
            return recorded("grep", "--version") or ("", 0)
        extended, fixed = extended or "E" in flags, fixed or "F" in flags
        # Every -e counts; the option splitter keeps only the last.
        patterns = [
            args[i + 1] if a == "-e" else a[2:] for i, a in enumerate(args)
            if a == "-e" and i + 1 < len(args) or a.startswith("-e") and len(a) > 2
        ] or ([values["e"]] if "e" in values else [])
        if "f" in values:
            text, error = self._open("grep", values["f"])
            if error:
                return err(error + "\n"), 2
            patterns += split_lines(text)
        elif not patterns:
            if not operands:
                return err("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n"), 2
            patterns, operands = operands[0].split("\n"), operands[1:]
        for source in patterns if not fixed else ():
            wrong = self._bad_pattern(source, extended or "P" in flags)
            if wrong:
                return err(f"grep: {wrong}\n"), 2
        perl = "P" in flags
        compiled = [
            SafePattern(
                source, self.budget, extended=extended or perl, fixed=fixed, ignore_case="i" in flags or "y" in flags,
                whole_word="w" in flags, rewrite=(lambda text: text) if perl else None,
            ) for source in patterns[:64]
        ]

        def spans(line: str) -> list[tuple[int, int]]:
            found = [span for pattern in compiled for span in pattern.spans(line[:textfilters.MAX_LINE_CHARS])]
            if "x" in flags:
                found = [span for span in found if span == (0, len(line))]
            return found

        def hit(line: str) -> bool:
            if "x" in flags:
                return bool(spans(line))
            return any(pattern.search(line) is not None for pattern in compiled)

        recursive = "r" in flags or "R" in flags
        inputs: Iterable[tuple[str, str]]
        if recursive:
            errors: list[str] = []
            inputs = self._tree_inputs(operands, args, errors)
        else:
            inputs, errors = self._inputs("grep", operands)
        if not recursive and not inputs and not errors:
            return None, 1
        below = recursive and (not operands or any(
            entry.kind == "dir" for entry in map(self.fs.lookup, map(self._path, operands[:1])) if entry is not None))
        show_names = (len(operands) > 1 or below or "H" in flags) and "h" not in flags

        def number(flag: str) -> int:
            text = values.get(flag, values.get("C", "0") if flag in "AB" else "")
            return int(text) if text.isdecimal() and len(text) < 7 else 0

        limit, before, after = number("m"), number("B"), number("A")
        around = any(flag in values for flag in "ABC")
        invert, listing = "v" in flags, "l" in flags or "L" in flags
        out: list[str] = []
        matched_any = printed_group = False
        for name, text in inputs:
            shown_name = "(standard input)" if name == "-" else name
            lines = split_lines(text)
            binary = "\0" in text and "a" not in flags
            if binary and "I" in flags:
                continue
            count = 0
            last_shown, owed = -1, 0

            def put(index: int, line: str, mark: str) -> None:
                mark = paint(mark, "36")
                prefix = (paint(shown_name, "35") + mark if show_names else "") + (paint(str(index + 1), "32") + mark if "n" in flags else "")
                out.append(prefix + line)

            def marked(line: str) -> str:
                """The line with what matched in colour."""
                if not painted or invert:
                    return line
                pieces, at = [], 0
                for start, end in sorted(set(spans(line)), key=lambda span: (span[0], -span[1])):
                    if start >= at and end > start:
                        pieces += [line[at:start], paint(line[start:end], "01;31")]
                        at = end
                return "".join(pieces) + line[at:]

            for index, line in enumerate(lines):
                if hit(line) == invert:
                    if owed and not binary and not listing and "c" not in flags and "q" not in flags:
                        put(index, line, "-")
                        last_shown, owed = index, owed - 1
                    continue
                count += 1
                matched_any = True
                if listing or "q" in flags:
                    break
                if "c" not in flags:
                    if binary:
                        out.append(f"Binary file {shown_name} matches")
                        break
                    if "o" in flags:
                        if not invert:
                            for start, end in sorted(set(spans(line))):
                                if end > start:
                                    put(index, paint(line[start:end], "01;31"), ":")
                    else:
                        first = max(index - before, last_shown + 1)
                        if around and printed_group and first > last_shown + 1:
                            out.append(paint("--", "36"))
                        for earlier in range(first, index):
                            put(earlier, lines[earlier], "-")
                        put(index, marked(line), ":")
                        last_shown, owed, printed_group = index, after, True
                if limit and count >= limit:
                    break
            if "c" in flags and not listing:
                out.append((paint(shown_name, "35") + paint(":", "36") if show_names else "") + str(count))
            elif listing and "q" not in flags and bool(count) == ("l" in flags):
                out.append(paint(shown_name, "35"))
        failed = bool(errors)
        if "s" in flags:
            errors = []
        if "q" in flags:
            return "" if matched_any else err(errors), 0 if matched_any else 2 if failed else 1
        good = matched_any if "L" not in flags else bool(out)
        return join_lines(out) + err(errors), 2 if failed else 0 if good else 1

    def _tree_inputs(self, tops: list[str], args: list[str], errors: list[str]) -> Iterator[tuple[str, str]]:
        """Every file below ``tops`` with its text, for ``grep -r``.

        Read one at a time: a search of the whole disk goes through all of
        its text. What stands in for the host's own programs is left out,
        there being nothing in it to find.
        """
        def refused(label: str) -> None:
            errors.append(f"grep: {label}: Permission denied")

        def named(option: str) -> list[str]:
            return [a.partition("=")[2] for a in args if a.startswith(option + "=")][:32]

        wanted, unwanted, passed_by = named("--include"), named("--exclude"), named("--exclude-dir")

        def skipped(label: str, top: str) -> bool:
            *above, name = label.removeprefix(top).strip("/").split("/")
            return (any(fnmatch.fnmatchcase(part, pattern) for part in above for pattern in passed_by)
                    or any(fnmatch.fnmatchcase(name, pattern) for pattern in unwanted)
                    or bool(wanted) and not any(fnmatch.fnmatchcase(name, pattern) for pattern in wanted))

        for top in tops[:64] or [""]:
            start = self._path(top or ".")
            if not self.fs.exists(start):
                errors.append(f"grep: {top}: No such file or directory")
                continue
            for label, path, entry, _depth in self._walk(start, top, 64, refused):
                if entry.kind != "file" or path.startswith("/proc/") or (
                        entry.size >= 4096 and not entry.session and callable(entry.content) and path.startswith(_PROGRAM_FILES)):
                    continue
                # With nowhere named, they are shown as seen from here.
                label = label if top else label.lstrip("/")
                if (wanted or unwanted or passed_by) and skipped(label, top):
                    continue
                if not self.fs.can_read(entry):
                    refused(label)
                    continue
                yield label, to_text(self.fs.read(path) or b"")

    @staticmethod
    def _bad_pattern(source: str, extended: bool) -> str:
        """What grep says about a pattern it cannot read, or ``""``."""
        plain, position, depth = re.sub(r"\\\\", "  ", source), 0, 0
        while position < len(plain):
            char = plain[position]
            if char == "\\":
                if not extended and plain[position + 1:position + 2] in ("(", ")"):
                    depth += 1 if plain[position + 1] == "(" else -1
                elif position + 1 >= len(plain):
                    return "Trailing backslash"
                position += 2
                continue
            if char == "[":
                end = position + 1 + (plain[position + 1:position + 2] == "^")
                end = plain.find("]", end + 1)
                while end > 0 and plain[:end].count("[:", position) > plain[:end + 1].count(":]", position):
                    end = plain.find("]", end + 1)
                if end < 0:
                    # With nothing after the bracket, a different complaint.
                    bare = plain[position + 1:].lstrip("^") == ""
                    return "Invalid regular expression" if bare else "Unmatched [, [^, [:, [., or [="
                position = end
            elif extended and char in "()":
                if char == "(" or depth:
                    depth += 1 if char == "(" else -1
                else:
                    return "Unmatched ) or \\)"
            if depth < 0:
                return "Unmatched ) or \\)"
            position += 1
        return "Unmatched ( or \\(" if depth else ""

    def _cmd_grep(self, args, shell, username, is_root):
        return self._grep(args, extended=False, fixed=False)

    def _cmd_egrep(self, args, shell, username, is_root):
        return self._grep(args, extended=True, fixed=False)

    def _cmd_fgrep(self, args, shell, username, is_root):
        return self._grep(args, extended=False, fixed=True)

    def _cmd_zgrep(self, args, shell, username, is_root):
        # Everything grep takes; compressed files read as what is in them.
        missing = [a for a in args[1:] if a.startswith("/") and not self.fs.exists(self._path(a))]
        if missing:
            return err(f"gzip: {missing[0]}.gz: No such file or directory\n"), 2
        return self._grep(args, extended=False, fixed=False)

    def _cmd_sed(self, args, shell, username, is_root):
        """sed, up to where it needs a command run; see :meth:`_cmd_awk`."""
        scripts: list[str] = []
        files: list[str] = []
        quiet = extended = in_place = separate = False
        suffix, given, position = "", False, 0
        while position < len(args):
            arg = args[position]
            position += 1
            name, equals, value = arg.partition("=")
            if arg == "--":
                files.extend(args[position:])
                break
            if arg in ("--quiet", "--silent"):
                quiet = True
            elif arg in ("--regexp-extended", "--separate", "--null-data", "--unbuffered", "--posix", "--debug"):
                extended = extended or arg == "--regexp-extended"
                separate = separate or arg == "--separate"
            elif name == "--in-place":
                in_place, suffix = True, value
            elif name in ("--expression", "--file") and equals:
                given = True
                scripts.append(value if name == "--expression" else self._open("sed", value)[0] or "")
            elif arg.startswith("-") and len(arg) > 1 and not arg.startswith("--"):
                for index, letter in enumerate(arg[1:], start=2):
                    if letter in "ef":
                        value = arg[index:]
                        if not value:
                            if position >= len(args):
                                usage = recorded("sed", "") or ("", 1)
                                return err(f"sed: option requires an argument -- '{letter}'\n") + usage[0], 1
                            value = args[position]
                            position += 1
                        if letter == "f":
                            value, error = self._open("sed", value)
                            if error:
                                _sed, missing, reason = error.split(": ", 2)
                                return err(f"sed: couldn't open file {missing}: {reason}\n"), 1
                            value = value.removesuffix("\n")
                        given = True
                        scripts.append(value)
                        break
                    if letter == "i":
                        in_place, suffix = True, arg[index:]
                        break
                    if letter == "l":
                        break
                    if letter not in "nErsuz":
                        usage = recorded("sed", "") or ("", 1)
                        return err(f"sed: invalid option -- '{letter}'\n") + usage[0], 1
                    quiet = quiet or letter == "n"
                    extended = extended or letter in "Er"
                    separate = separate or letter == "s"
            else:
                files.append(arg)
        if not given and files:
            scripts.append(files.pop(0))
        if not scripts:
            text = recorded("sed", "")
            return text if text else (err("Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n"), 1)
        try:
            program = sed.Sed(
                scripts, self.budget, extended, quiet, answers=self.command_answers,
                read_file=lambda name: self._open("sed", name)[0],
            )
        except sed.SedError as refused:
            return err(f"sed: {refused}\n"), refused.status
        if in_place and not files:
            return err("sed: no input files\n"), 4
        inputs, errors = self._inputs("sed", files)
        errors = [
            f"sed: couldn't edit {e.split(': ')[1]}: not a regular file" if in_place and e.endswith("Is a directory")
            else e.replace("sed: ", "sed: read error on ", 1) if e.endswith("Is a directory")
            else e.replace("sed: ", "sed: can't read ", 1) for e in errors
        ]
        if not inputs and not errors:
            return None, 0
        try:
            produced = program.run([text for _name, text in inputs], separate or in_place)
        except sed.SedError as refused:
            return err(f"sed: {refused}\n"), 1
        for name, content in program.files.items():
            shell.write_content(self._path(name), to_bytes(content), False, "sed")
        status = program.status or (4 if any("Is a dir" in e or "not a reg" in e for e in errors) else 2 if errors else 0)
        if in_place:
            for (name, text), after in zip(inputs, produced):
                path = self._path(name)
                if not self.fs.can_write(path):
                    return err(f"sed: couldn't open temporary file {posixpath.dirname(path)}/sed{random.choices('abcdefghij', k=1)[0]}Qx7Lp: Permission denied\n"), 4
                if suffix:
                    backup = path + suffix if "*" not in suffix else suffix.replace("*", posixpath.basename(path))
                    shell.write_content(self._path(backup), to_bytes(text), False, OWN_OUTPUT)
                if after != text:
                    shell.replace_content(path, to_bytes(after))
            return err(errors), status
        return "".join(produced) + err(errors), status

    def _cmd_awk(self, args, shell, username, is_root):
        """awk, up to where it needs a command run.

        :class:`awk.NeedsCommand` is left to the shell evaluator, which runs
        the command and calls again with the output in ``command_answers``.
        """
        assignments: list[tuple[str, Optional[str]]] = []
        separator = program = None
        position = 0
        while position < len(args) and args[position].startswith("-") and args[position] != "-":
            arg = args[position]
            position += 1
            if arg == "--":
                break
            if arg in ("--version", "-V") or arg == "-W" and args[position:position + 1] == ["version"]:
                return awk.VERSION, 0
            name, _equals, value = arg.partition("=") if arg.startswith("--") else (arg[:2], "", arg[2:])
            name = {"--field-separator": "-F", "--assign": "-v", "--file": "-f", "--source": "-e"}.get(name, name)
            if name not in ("-F", "-v", "-f", "-e"):
                if arg.startswith("--") or name in ("-P", "-c", "-r", "-n", "-b", "-S", "-t", "-O", "-s"):
                    continue
                return err(awk.USAGE), 1
            if not value:
                if position >= len(args):
                    return err(f"awk: option requires an argument -- {name[1]}\n" + awk.USAGE), 1
                value = args[position]
                position += 1
            if name == "-F":
                separator = "\t" if value == "t" else awk.unescape(value)
            elif name == "-v":
                if not _AWK_ASSIGNMENT.match(value):
                    return err(f"awk: `{value}' argument to `-v' not in `var=value' form\n\n" + awk.USAGE), 1
                assignments.append((value, None))
            elif name == "-e":
                program = (program + "\n" if program else "") + value
            else:
                text, error = self._open("awk", value)
                if error:
                    reason = error.rsplit(": ", 1)[1]
                    return err(f"awk: fatal: can't open source file `{value}' for reading ({reason})\n"), 2
                program = (program + "\n" if program else "") + text
        read, position_read = self.files_read, 0

        def once(act: Callable[[], object]):
            """A file as the first run found it, whatever the program did since."""
            nonlocal position_read
            position_read += 1
            if position_read > awk.MAX_READS:
                raise awk.OutOfBudget
            if position_read > len(read):
                read.append(act())
            return read[position_read - 1]

        operands = list(args[position:])
        if program is None:
            if not operands:
                return err(awk.USAGE), 1
            program = operands.pop(0)
        try:
            running = awk.Awk(
                program, self.budget, environment=self._env(shell, username, is_root),
                read_file=lambda name: once(lambda: self._open("awk", name)[0]), answers=self.command_answers,
                seed=self.identity.seed,
            )
        except awk.AwkSyntaxError as refused:
            return err(refused.report), 1
        for assignment, _none in assignments:
            name, _equals, value = assignment.partition("=")
            running.globals[name] = awk.from_input(awk.unescape(value))
        if separator is not None:
            running.globals["FS"] = separator
        inputs: list[tuple[str, Optional[str]]] = []
        complaints: list[str] = []
        files = [o for o in operands if not _AWK_ASSIGNMENT.match(o)]
        if running.reads_input:
            if not files and self.stdin is None:
                return None, 0
            for operand in operands[:64]:
                if _AWK_ASSIGNMENT.match(operand):
                    inputs.append((operand, None))
                    continue
                found, errors = once(lambda operand=operand: self._inputs("awk", [operand]))
                inputs.extend(found)
                if not errors:
                    continue
                reason = errors[0].rsplit(": ", 1)[1]
                if reason != "Is a directory":
                    running.unreadable = f"awk: cmd. line:1: fatal: cannot open file `{operand}' for reading ({reason})\n"
                    break
                complaints.append(f"awk: cmd. line:1: warning: command line argument `{operand}' is a directory: skipped")
            if not files:
                inputs.append(("", self._stdin_text() or ""))
        text, status = running.run(inputs, operands)
        for name, (content, append) in running.files.items():
            path = self._path(name)
            if not self.fs.is_dir(posixpath.dirname(path)) or self.fs.is_dir(path) or not self.fs.can_write(path):
                reason = ("No such file or directory" if not self.fs.is_dir(posixpath.dirname(path))
                          else "Is a directory" if self.fs.is_dir(path) else "Permission denied")
                return text + err(str(running.fatal(f"can't redirect to `{name}' ({reason})"))), 2
            shell.note_append(path, append, self.fs)
            shell.write_content(path, to_bytes(content), append, "awk")
        return err(complaints) + text, status

    def _cmd_nawk(self, args, shell, username, is_root):
        return self._cmd_awk(args, shell, username, is_root)

    def _cmd_mawk(self, args, shell, username, is_root):
        return self._cmd_awk(args, shell, username, is_root)

    def _cmd_gawk(self, args, shell, username, is_root):
        return self._cmd_awk(args, shell, username, is_root)

    def _cmd_cut(self, args, shell, username, is_root):
        if not any(re.match(r"-\w*[fcb]|--(fields|characters|bytes)", a) for a in args):
            return err("cut: you must specify a list of bytes, characters, or fields\nTry 'cut --help' for more information.\n"), 1
        files = []
        skip = False
        for index, arg in enumerate(args):
            if skip:
                skip = False
            elif arg in ("-d", "-f", "-c", "-b"):
                skip = True
            elif not arg.startswith("-"):
                files.append(arg)
        inputs, errors = self._inputs("cut", files)
        if not inputs and not errors:
            return None, 0
        lines: list[str] = []
        for _name, text in inputs:
            lines.extend(split_lines(text))
        produced = textfilters.cut(list(args), lines)
        if produced is None:
            return err("cut: you must specify a list of bytes, characters, or fields\nTry 'cut --help' for more information.\n"), 1
        return join_lines(produced) + err(errors), 1 if errors else 0

    def _cmd_tr(self, args, shell, username, is_root):
        text = self._stdin_text()
        if not [a for a in args if not (a.startswith("-") and len(a) > 1)]:
            return err("tr: missing operand\nTry 'tr --help' for more information.\n"), 1
        if text is None:
            return None, 0
        return textfilters.tr(list(args), text[:MAX_OUTPUT_CHARS]), 0

    def _lines_of(self, verb: str, args) -> tuple[Optional[list[str]], list[str]]:
        inputs, errors = self._inputs(verb, [a for a in args if not a.startswith("-")])
        if not inputs and not errors:
            return None, []
        lines: list[str] = []
        for _name, text in inputs:
            lines.extend(split_lines(text))
        return lines, errors

    def _cmd_sort(self, args, shell, username, is_root):
        flags, values, operands, keys = "", {}, [], []
        position = 0
        while position < len(args):
            arg = args[position]
            position += 1
            if not arg.startswith("-") or arg == "-":
                operands.append(arg)
                continue
            if arg.startswith("--"):
                flags += {"--numeric-sort": "n", "--reverse": "r", "--unique": "u", "--human-numeric-sort": "h"}.get(arg, "")
                if arg.startswith("--key="):
                    keys.append(arg[6:])
                continue
            for index, letter in enumerate(arg[1:], start=2):
                if letter in "ktoST":
                    value = arg[index:]
                    if not value and position < len(args):
                        value = args[position]
                        position += 1
                    keys.append(value) if letter == "k" else values.update({letter: value})
                    break
                flags += letter
        lines, errors = self._lines_of("sort", operands)
        errors = [e.replace("sort: ", "sort: cannot read: ", 1) for e in errors]
        if lines is None:
            return None, 0
        if errors:
            return err(errors), 2
        separator = {"\\t": "\t"}.get(values.get("t", ""), values.get("t"))
        # Plain comparison breaks ties, and a final -r turns that round too.
        ordered = sorted(lines, reverse="r" in flags and "s" not in flags)
        for spec in reversed(keys or [""]):
            match = re.fullmatch(r"(\d+)(?:\.\d+)?([bdfghinrMV]*)(?:,(\d+)(?:\.\d+)?([bdfghinrMV]*))?", spec)
            if keys and match is None:
                return err(f"sort: -: invalid field specification ‘{spec}’\n"), 2
            first, last = (int(match.group(1)), int(match.group(3) or 0)) if match else (0, 0)
            own = (match.group(2) + (match.group(4) or "")) if match else ""
            how = own or flags

            def key(line: str, first=first, last=last, how=how):
                if first:
                    fields = line.split(separator) if separator else re.findall(r"\s*\S+", line)
                    line = (separator or "").join(fields[first - 1:last or None])
                if "h" in how or "n" in how or "g" in how:
                    found = re.match(r"\s*(-?\d{0,18}(?:\.\d{1,18})?)([KMGTP]?)", line)
                    number = float(found.group(1)) if found and re.search(r"\d", found.group(1)) else 0.0
                    return number * 1024 ** (" KMGTP".index(found.group(2) or " ") if "h" in how else 0)
                if "V" in how:
                    return [(0, int(p[:18]), "") if p.isdecimal() else (1, 0, p) for p in re.findall(r"\d+|\D+", line)]
                return line.lower() if "f" in how else line

            ordered.sort(key=key, reverse="r" in how)
            if "u" in flags:
                seen: set = set()
                ordered = [l for l in ordered if not (str(key(l)) in seen or seen.add(str(key(l))))]
        if "R" in flags:
            ordered = random.sample(ordered, len(ordered))
        text = join_lines(ordered)
        if values.get("o"):
            shell.write_content(self._path(values["o"]), to_bytes(text), False, OWN_OUTPUT)
            return "", 0
        return text, 0

    def _cmd_uniq(self, args, shell, username, is_root):
        flags, _values, operands = self._split_flags(args)
        lines, errors = self._lines_of("uniq", operands)
        if lines is None:
            return None, 0
        groups: list[list] = []
        for line in lines:
            if groups and groups[-1][0] == line:
                groups[-1][1] += 1
            else:
                groups.append([line, 1])
        if "d" in flags:
            groups = [g for g in groups if g[1] > 1]
        if "u" in flags:
            groups = [g for g in groups if g[1] == 1]
        out = [f"{count:7d} {line}" if "c" in flags else line for line, count in groups]
        return join_lines(out) + err(errors), 1 if errors else 0

    def _cmd_rev(self, args, shell, username, is_root):
        lines, errors = self._lines_of("rev", args)
        if lines is None:
            return None, 0
        return join_lines([l[::-1] for l in lines]), 0

    def _cmd_nl(self, args, shell, username, is_root):
        everything = "-ba" in args or "a" in args[args.index("-b") + 1:][:1] if "-b" in args else "-ba" in args
        lines, errors = self._lines_of("nl", [a for a in args if a != "a"])
        if lines is None:
            return None, 0
        out, number = [], 0
        for line in lines:
            # Blank lines keep their place and get no number.
            number += 1 if line or everything else 0
            out.append(f"{number:6d}\t{line}" if line or everything else " " * 7)
        return join_lines(out) + err(errors), 1 if errors else 0

    def _save(self, shell, path: str, data: bytes, append: bool) -> None:
        if self.store is not None:
            self.store(path, data, append)
        else:
            shell.note_append(path, append, self.fs)
            shell.write_content(path, data, append, OWN_OUTPUT)

    def _cmd_tee(self, args, shell, username, is_root):
        text = self._stdin_text() or ""
        append = any(a in ("-a", "--append") for a in args)
        complaints = []
        for name in [a for a in args if not a.startswith("-")][:16]:
            path = self._path(name)
            if self.fs.is_device(path):
                continue
            reason = ("Is a directory" if self.fs.is_dir(path) else
                      "No such file or directory" if not self.fs.is_dir(posixpath.dirname(path)) else
                      "Operation not permitted" if path in shell.immutable or path in shell.append_only and not append else
                      "" if self.fs.can_write(path) else "Permission denied")
            if reason:
                complaints.append(f"tee: {name}: {reason}")
            else:
                self._save(shell, path, to_bytes(text), append)
        return err(complaints) + text, 1 if complaints else 0

    def _cmd_xargs(self, args, shell, username, is_root):
        # With input it is run by the evaluator, which can run its command;
        # without any it would be waiting at the terminal.
        return "", 0

    def _cmd_strings(self, args, shell, username, is_root):
        inputs, errors = self._inputs("strings", [a for a in args if not a.startswith("-")])
        if not inputs and not errors:
            return None, 0
        out: list[str] = []
        for _name, text in inputs:
            run = []
            for ch in text[:MAX_OUTPUT_CHARS]:
                if " " <= ch <= "~" or ch == "\t":
                    run.append(ch)
                    continue
                if len(run) >= 4:
                    out.append("".join(run))
                run = []
            if len(run) >= 4:
                out.append("".join(run))
        return join_lines(out) + err(errors), 1 if errors else 0

    # -- encoders and digests ----------------------------------------------

    def _one_input(self, verb: str, args) -> tuple[Optional[bytes], Optional[str], str]:
        """Bytes of the single input a digest-style tool reads, and its name."""
        files = [a for a in args if not a.startswith("-")]
        if not files:
            return self.stdin, None, "-"
        text, error = self._open(verb, files[0])
        return (to_bytes(text) if text is not None else None), error, files[0]

    def _cmd_base64(self, args, shell, username, is_root):
        data, error, _name = self._one_input("base64", args)
        if error:
            return err(error + "\n"), 1
        if data is None:
            return None, 0
        if any(a in ("-d", "--decode", "-D") or (a.startswith("-") and not a.startswith("--") and "d" in a) for a in args):
            # As much as decodes is printed, and then the complaint.
            cleaned = data.replace(b"\n", b"")
            lenient = any(a in ("-i", "-di", "-id", "--ignore-garbage") for a in args)
            good = re.match(rb"[A-Za-z0-9+/]*", re.sub(rb"[^A-Za-z0-9+/=]", b"", cleaned) if lenient else cleaned).group()
            rest = cleaned[len(good):]
            text = to_text(_base64.b64decode(good + b"=" * (-len(good) % 4)) if len(good) % 4 != 1
                           else _base64.b64decode(good[:-1]))
            whole = lenient or rest == b"=" * (-len(good) % 4) or (not rest and len(good) % 4 == 0)
            return (text, 0) if whole else (text + err("base64: invalid input\n"), 1)
        encoded = _base64.b64encode(data[:192 * 1024]).decode("ascii")
        if any(a in ("-w0", "--wrap=0") for a in args) or ("-w" in args and "0" in args):
            return encoded, 0
        return "".join(encoded[i:i + 76] + "\n" for i in range(0, len(encoded), 76)), 0

    def _cmd_dd(self, args, shell, username, is_root):
        options = {}
        for arg in args:
            key, equals, value = arg.partition("=")
            if not equals or key not in ("if", "of", "bs", "ibs", "obs", "cbs", "count", "skip", "seek", "conv", "status", "iflag", "oflag"):
                return err(f"dd: unrecognized operand ‘{arg}’\nTry 'dd --help' for more information.\n"), 1
            options[key] = value
        sizes = {}
        for key in ("bs", "ibs", "count", "skip", "seek"):
            text = options.get(key)
            if text is None:
                continue
            match = re.fullmatch(r"(\d{1,15})([cwbkKMGT]?)(B|iB)?", text)
            if match is None or (key in ("bs", "ibs") and int(match.group(1)) == 0):
                return err(f"dd: invalid number: ‘{text}’\n"), 1
            scale = {"": 1, "c": 1, "w": 2, "b": 512, "k": 1024, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}
            unit = scale[match.group(2)]
            if match.group(3) == "B" and unit >= 1024:
                unit = 1000 ** "kMGT".index(match.group(2).replace("K", "k")) * 1000
            sizes[key] = int(match.group(1)) * unit
        block = sizes.get("bs", sizes.get("ibs", 512))
        start = sizes.get("skip", 0) * block
        wanted = sizes["count"] * block if "count" in sizes else None
        source = self._path(options["if"]) if "if" in options else ""
        if source in ("/dev/zero", "/dev/urandom", "/dev/random"):
            # As much as is asked for, of which only the start is made up.
            total = wanted if wanted is not None else 1024 ** 3
            kept = min(total, _MAX_COPIED)
            data = bytes(kept) if source == "/dev/zero" else random.randbytes(kept)
        else:
            if source:
                text, error = self._open("dd", options["if"])
                if error:
                    name, _colon, reason = error.removeprefix("dd: ").rpartition(": ")
                    return err(f"dd: failed to open '{name}': {reason}\n"), 1
                data = to_bytes(text)
            else:
                data = self.stdin or b""
            data = data[start:] if wanted is None else data[start:start + wanted]
            total = len(data)
        problem = self._dd_output(options, data, total, sizes.get("seek", 0) * block, shell)
        if problem:
            return err(problem), 1
        full, partial = divmod(total, block)
        records = f"{full}+{1 if partial else 0} records"
        stats = f"{records} in\n{records} out\n"
        if options.get("status") == "none":
            stats = ""
        elif options.get("status") != "noxfer":
            seconds = 0.00006 + total / 9e8
            shown = "" if total < 1000 else f" ({_scaled(total, 1000)}B{f', {_scaled(total, 1024)}iB' if total >= 1024 else ''})"
            rate = total / seconds
            stats += (f"{total} byte{'' if total == 1 else 's'}{shown} copied, {seconds:.6g} s, "
                      + (f"{_scaled(rate, 1000)}B/s\n" if rate >= 1000 else f"{rate:.1f} B/s\n"))
        # The data goes to standard output and the counts to standard error.
        return ("" if "of" in options else to_text(data)) + err(stats), 0

    def _dd_output(self, options: dict, data: bytes, total: int, seek: int, shell) -> str:
        """Make the ``of=`` file; the complaint when it cannot be."""
        if "of" not in options:
            return ""
        path = self._path(options["of"])
        if self.fs.is_device(path):
            return ""
        reason = ("Is a directory" if self.fs.is_dir(path) else
                  "No such file or directory" if not self.fs.is_dir(posixpath.dirname(path)) else
                  "Operation not permitted" if shell.is_fixed(path) else
                  "" if self.fs.can_write(path) else "Permission denied")
        if reason:
            return f"dd: failed to open '{options['of']}': {reason}\n"
        if "append" in options.get("oflag", "") or (seek and seek == len(self.fs.read(path) or b"")):
            self._save(shell, path, data, True)
        elif seek or "notrunc" in options.get("conv", ""):
            before = self.fs.read(path) or b""
            before = before.ljust(min(seek, _MAX_COPIED), b"\0")
            self._save(shell, path, before[:seek] + data + before[seek + len(data):], False)
        elif total > len(data):
            shell.add_file(path, DroppedFile(name=posixpath.basename(path), size=total))
        else:
            self._save(shell, path, data, False)
        return ""

    def _cmd_seq(self, args, shell, username, is_root):
        separator, equal, numbers, layout = "\n", False, [], ""
        position = 0
        while position < len(args):
            arg = args[position]
            position += 1
            if arg.startswith("-s") and not numbers:
                separator = arg[2:] or (args[position] if position < len(args) else "")
                position += 0 if arg[2:] else 1
            elif arg in ("-w", "--equal-width"):
                equal = True
            elif arg.startswith(("-f", "--format=")) and not numbers:
                layout = arg.partition("=")[2] if arg.startswith("--") else arg[2:]
                if arg == "-f":
                    layout = args[position] if position < len(args) else ""
                    position += 1
                if not re.fullmatch(r"(?:[^%]|%%)*%[-+ 0#']{0,5}\d{0,3}(?:\.\d{0,2})?[efgEFG](?:[^%]|%%)*", layout[:4096]):
                    return err(f"seq: format ‘{layout}’ has no % directive\n" if "%" not in layout
                               else f"seq: format ‘{layout}’ has unknown %{(layout.partition('%')[2] or ' ')[0]} directive\n"), 1
            elif re.fullmatch(r"[+-]?(\d{1,15}(\.\d{0,9})?|\.\d{1,9})", arg):
                numbers.append(arg)
            else:
                return err(f"seq: invalid floating point argument: ‘{arg}’\nTry 'seq --help' for more information.\n"), 1
        if not numbers:
            return err("seq: missing operand\nTry 'seq --help' for more information.\n"), 1
        if len(numbers) > 3:
            return err(f"seq: extra operand ‘{numbers[3]}’\nTry 'seq --help' for more information.\n"), 1
        first, step, last = (["1", "1"] + numbers if len(numbers) == 1 else
                             [numbers[0], "1", numbers[1]] if len(numbers) == 2 else numbers)
        if float(step) == 0:
            return err(f"seq: invalid Zero increment value: ‘{step}’\nTry 'seq --help' for more information.\n"), 1
        places = max(len(n.partition(".")[2]) for n in (first, step))
        scale = 10 ** places
        value, by, end = (round(float(n) * scale) for n in (first, step, last))
        out = []
        # Of more than will be shown, the first and the last: `seq 1 1000000`
        # is mostly looked at from one end.
        count, longest = max(0, (end - value) // by + 1), max(len(str(value)), len(str(end)), 1) + (places and places + 1) + len(separator)
        most = min(MAX_NUMBERS, MAX_OUTPUT_CHARS // longest - 1)
        halfway = value + by * (most // 2) if count > most and not layout else None
        while (value <= end if by > 0 else value >= end) and len(out) < most:
            if value == halfway:
                value += by * (count - most)
            out.append(layout % (value / scale) if layout else f"{value / scale:.{places}f}")
            value += by
        if equal and out:
            width = max(map(len, out))
            out = [text.zfill(width) for text in out]
        return separator.join(out) + "\n" if out else "", 0

    def _cmd_expr(self, args, shell, username, is_root):
        if not args:
            return err("expr: missing operand\nTry 'expr --help' for more information.\n"), 2
        words, position = list(args[:4096]), 0

        class Wrong(Exception):
            pass

        def number(text: str) -> int:
            if not re.fullmatch(r"-?\d{1,40}", text):
                raise Wrong("non-integer argument")
            return int(text)

        def match(text: str, pattern: str) -> str:
            found = SafePattern(pattern, self.budget)
            source = "^(?:" + found.source.removeprefix("^") + ")"
            anchored = SafePattern(source, self.budget, extended=True)
            span = anchored.search(text)
            if "\\(" in pattern:
                group = anchored.first_group(text) if span else ""
                return group or ""
            return str(span[1] if span else 0)

        def primary(depth: int = 0) -> str:
            nonlocal position
            if position >= len(words):
                raise Wrong(f"syntax error: missing argument after ‘{words[-1]}’")
            word = words[position]
            position += 1
            rest = len(words) - position
            if word == "(" and depth < 32:
                value = either(depth + 1)
                if words[position:position + 1] != [")"]:
                    raise Wrong(f"syntax error: expecting ')' after ‘{words[position - 1]}’")
                position += 1
                return value
            if word == "length" and rest:
                return str(len(primary(depth)))
            if word == "match" and rest > 1:
                text = primary(depth)
                return match(text, primary(depth))
            if word == "index" and rest > 1:
                text, wanted = primary(depth), primary(depth)
                return str(min((text.find(c) + 1 for c in wanted if c in text), default=0))
            if word == "substr" and rest > 2:
                text, start, size = primary(depth), number(primary(depth)), number(primary(depth))
                return text[start - 1:start - 1 + size] if start > 0 and size > 0 else ""
            return word

        def binary(operators, below, apply, depth):
            nonlocal position
            value = below(depth)
            while position < len(words) and words[position] in operators:
                operator = words[position]
                position += 1
                value = apply(operator, value, below(depth))
            return value

        def arithmetic(operator: str, a: str, b: str) -> str:
            x, y = number(a), number(b)
            if operator in "/%" and y == 0:
                raise Wrong("division by zero")
            if operator in "/%":
                whole = abs(x) // abs(y) * (1 if (x < 0) == (y < 0) else -1)
                return str(whole if operator == "/" else x - whole * y)
            return str({"+": x + y, "-": x - y, "*": x * y}[operator])

        def compare(operator: str, a: str, b: str) -> str:
            both = all(re.fullmatch(r"-?\d{1,40}", t) for t in (a, b))
            x, y = (int(a), int(b)) if both else (a, b)
            return str(int({"=": x == y, "==": x == y, "!=": x != y, "<": x < y, "<=": x <= y,
                            ">": x > y, ">=": x >= y}[operator]))

        def true(text: str) -> bool:
            return text not in ("", "0") and not re.fullmatch(r"-?0+", text)

        def matching(depth):
            return binary((":",), primary, lambda _o, a, b: match(a, b), depth)

        def product(depth):
            return binary(("*", "/", "%"), matching, arithmetic, depth)

        def total(depth):
            return binary(("+", "-"), product, arithmetic, depth)

        def comparison(depth):
            return binary(("=", "==", "!=", "<", "<=", ">", ">="), total, compare, depth)

        def both(depth):
            return binary(("&",), comparison, lambda _o, a, b: a if true(a) and true(b) else "0", depth)

        def either(depth):
            return binary(("|",), both, lambda _o, a, b: a if true(a) else b if true(b) else "0", depth)

        try:
            value = either(0)
            if position < len(words):
                raise Wrong(f"syntax error: unexpected argument ‘{words[position]}’")
        except Wrong as wrong:
            return err(f"expr: {wrong}\n"), 2
        return value + "\n", 0 if true(value) else 1

    # -- archives ----------------------------------------------------------

    def _archive(self, verb: str, args):
        files = [a for a in args if not a.startswith("-") and "=" not in a]
        if verb == "tar":
            flags = args[0] if args else ""
            # The first operand after the options is the archive itself.
            files = [a for a in args[1:] if not a.startswith("-")][:1] if "f" in flags else []
        for name in files:
            if not self.fs.exists(self._path(name)):
                if verb == "tar":
                    return err(f"tar: {name}: Cannot open: No such file or directory\n"
                               "tar: Error is not recoverable: exiting now\n"), 2
                return err(f"{verb}: {name}: No such file or directory\n"), 1
        return "", 0

    def _cmd_tar(self, args, shell, username, is_root):
        """tar, on archives whose bytes are here: written, streamed or made."""
        try:
            job = _TarJob(list(args))
        except _FindError as wrong:
            return err(f"tar: {wrong}\nTry 'tar --help' or 'tar --usage' for more information.\n"), 2
        lost, url = "tar: Error is not recoverable: exiting now\n", None
        where = self._path(job.directory) if job.directory else shell.cwd
        if job.directory and not self.fs.is_dir(where):
            return err(f"tar: {job.directory}: Cannot open: No such file or directory\n" + lost), 2
        if job.mode == "c":
            return self._tar_create(job, where, shell)
        if job.mode not in "xt":
            return "", 0
        if job.archive in ("", "-"):
            if self.stdin is None and self.terminal:
                return err("tar: Refusing to read archive contents from terminal (missing -f option?)\n" + lost), 2
            data = self.stdin or b""
        else:
            path = self._path(job.archive)
            text, error = self._open("tar", job.archive)
            if error:
                reason = error.rsplit(": ", 1)[1]
                if reason == "Is a directory":
                    return err(f"tar: {job.archive}: Cannot read: Is a directory\ntar: At beginning of tape, quitting now\n" + lost), 2
                child = "tar (child)" if job.packed else "tar"
                said = f"{child}: {job.archive}: Cannot open: {reason}\n" + lost.replace("tar:", child + ":")
                return err(said + ("tar: Child returned status 2\n" + lost if job.packed else "")), 2
            data, url = to_bytes(text), self._never_fetched(path)
        plain = _unpacked(data)
        if plain is None and job.packed:
            tool = {"z": "gzip: stdin: not in gzip format", "j": "bzip2: (stdin) is not a bzip2 file.",
                    "J": "xz: (stdin): File format not recognized"}[job.packed]
            return err(f"\n{tool}\ntar: Child returned status {1 if job.packed != 'j' else 2}\n" + lost), 2
        if url is not None and job.mode == "x":
            shell.unpacked[where] = url
        return self._tar_read(job, plain if plain is not None else data, where, shell, url)

    def _never_fetched(self, path: str) -> Optional[str]:
        """The address of a file that has only a stand-in for its content."""
        path = self.fs.through_links(path)
        held = self.shell.files.get(path)
        return held.source_url if held is not None and path not in self.shell.contents else None

    def _put_out(self, target: str, content: bytes, mode: int, by: str, url: Optional[str]) -> None:
        """A file out of an archive. Out of a stand-in, it is no evidence."""
        shell = self.shell
        shell.write_content(target, content, False, by if url is None else OWN_OUTPUT)
        held = shell.files.get(target)
        if held is not None:
            held.executable, held.source_url = bool(mode & 0o111), url
            shell.attributes_of(target).mode = mode & 0o7777

    def _tar_read(self, job: "_TarJob", data: bytes, where: str, shell, url: Optional[str] = None):
        out, errors = [], []
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
                for count, member in enumerate(archive):
                    if count >= MAX_ARCHIVE_MEMBERS:
                        break
                    name = member.name.lstrip("/")
                    if member.name.startswith("/") and not errors:
                        errors.append("tar: Removing leading `/' from member names")
                    if job.names and not any(name == n.rstrip("/") or name.startswith(n.rstrip("/") + "/") for n in job.names):
                        continue
                    if job.verbose or job.mode == "t":
                        out.append(self._tar_line(member) if job.verbose and job.mode == "t" or job.verbose > 1
                                   else member.name + ("/" if member.isdir() else ""))
                    if job.mode == "t":
                        continue
                    kept = name.split("/")[job.strip:]
                    if not kept or ".." in kept:
                        continue
                    target = posixpath.normpath(posixpath.join(where, *kept))
                    if not self.fs.can_write(target):
                        errors.append(f"tar: {member.name}: Cannot open: Permission denied")
                        continue
                    self._tar_extract(archive, member, target, shell, url)
        except (tarfile.TarError, OSError, ValueError, EOFError):
            if not out:
                return err("tar: This does not look like a tar archive\n"
                           "tar: Exiting with failure status due to previous errors\n"), 2
        failed = any("Cannot" in e for e in errors)
        if failed:
            errors.append("tar: Exiting with failure status due to previous errors")
        return err(errors) + join_lines(out), 2 if failed else 0

    def _tar_extract(self, archive, member, target: str, shell, url: Optional[str] = None) -> None:
        self._make_parents(target if member.isdir() else posixpath.dirname(target))
        if member.isdir():
            return
        if member.issym():
            shell.add_file(target, DroppedFile(posixpath.basename(target), len(member.linkname), link=member.linkname[:1024]))
            return
        source = archive.extractfile(member) if member.isreg() or member.islnk() else None
        if source is None:
            return
        self._put_out(target, source.read(MAX_ARCHIVE_BYTES), member.mode, "tar", url)
        if target in shell.files:
            shell.attributes_of(target).mtime = float(max(0, min(member.mtime, 4e9)))

    def _tar_line(self, member) -> str:
        kind = "directory" if member.isdir() else "link" if member.issym() else "file"
        entry = Entry({"directory": "dir"}.get(kind, kind), member.mode & 0o7777)
        owner = f"{member.uname or member.uid}/{member.gname or member.gid}"
        when = datetime.fromtimestamp(max(0, min(member.mtime, 4e9)), self._tz()).strftime("%Y-%m-%d %H:%M")
        size = str(member.size).rjust(max(1, 18 - len(owner)))
        shown = member.name + ("/" if member.isdir() else "") + (f" -> {member.linkname}" if member.issym() else "")
        return f"{entry.mode_string()} {owner} {size} {when} {shown}"

    def _tar_create(self, job: "_TarJob", where: str, shell):
        if not job.names:
            return err("tar: Cowardly refusing to create an empty archive\n"
                       "Try 'tar --help' or 'tar --usage' for more information.\n"), 2
        out, errors, buffer, room = [], [], io.BytesIO(), MAX_ARCHIVE_BYTES
        with tarfile.open(fileobj=buffer, mode="w:", format=tarfile.GNU_FORMAT) as archive:
            for operand in job.names[:64]:
                top = resolve_path(where, operand, shell.home)
                if not self.fs.exists(top):
                    errors.append(f"tar: {operand}: Cannot stat: No such file or directory")
                    continue
                if operand.startswith("/") and not any("Removing" in e for e in errors):
                    errors.append("tar: Removing leading `/' from member names")
                for label, path, entry, _depth in self._walk(top, operand.rstrip("/") or "/", 16):
                    if len(archive.members) >= MAX_ARCHIVE_MEMBERS or room <= 0:
                        break
                    member = tarfile.TarInfo(label.lstrip("/") or "./")
                    member.mode, member.uname, member.gname = entry.mode & 0o7777, entry.owner, entry.group
                    member.mtime = int(entry.when())
                    content = b""
                    if entry.kind == "dir":
                        member.type = tarfile.DIRTYPE
                    elif entry.kind == "link":
                        member.type, member.linkname = tarfile.SYMTYPE, entry.target
                    elif entry.kind == "file" and self.fs.can_read(entry):
                        content = (self.fs.read(path) or b"")[:room]
                        member.size = len(content)
                        room -= len(content)
                    else:
                        if entry.kind == "file":
                            errors.append(f"tar: {label}: Cannot open: Permission denied")
                        continue
                    archive.addfile(member, io.BytesIO(content))
                    if job.verbose:
                        out.append(label + ("/" if entry.kind == "dir" else ""))
        data = buffer.getvalue()
        if job.packed:
            data = {"z": lambda d: _gzip.compress(d, 6, mtime=0), "j": bz2.compress,
                    "J": lambda d: lzma.compress(d, preset=0)}[job.packed](data)
        failed = any("Cannot" in e for e in errors)
        if failed:
            errors.append("tar: Exiting with failure status due to previous errors")
        listed = join_lines(out)
        if job.archive in ("", "-"):
            return err(errors) + err(listed) + to_text(data), 2 if failed else 0
        path = self._path(job.archive)
        if not self.fs.is_dir(posixpath.dirname(path)) or not self.fs.can_write(path):
            reason = "Permission denied" if self.fs.is_dir(posixpath.dirname(path)) else "No such file or directory"
            return err(f"tar: {job.archive}: Cannot open: {reason}\ntar: Error is not recoverable: exiting now\n"), 2
        shell.write_content(path, data, False, OWN_OUTPUT)
        return err(errors) + listed, 2 if failed else 0

    def _cmd_gunzip(self, args, shell, username, is_root):
        flags, _values, files = self._split_flags(args)
        if not files or "c" in flags:
            return self._cmd_zcat(files, shell, username, is_root)
        out, status = [], 0
        for name in files[:32]:
            path = self._path(name)
            if not self.fs.exists(path) and self.fs.exists(path + ".gz"):
                name, path = name + ".gz", path + ".gz"
            text, error = self._open("gzip", name)
            if error:
                missing = name if name.endswith(".gz") else name + ".gz"
                out.append(err(error.replace(f" {name}:", f" {missing}:") + "\n"))
                status = 1
                continue
            if not name.endswith((".gz", ".tgz", ".z", ".Z")):
                out.append(err(f"gzip: {name}: unknown suffix -- ignored\n"))
                status = 2
                continue
            target = path[:-4] + ".tar" if path.endswith(".tgz") else path.rsplit(".", 1)[0]
            if self.fs.exists(target) and "f" not in flags:
                out.append(err(f"gzip: {posixpath.join(posixpath.dirname(name), posixpath.basename(target))} already exists;\tnot overwritten\n"))
                status = 2
                continue
            url = self._never_fetched(path)
            try:
                plain = zlib.decompressobj(47).decompress(to_bytes(text), 1 << 20)
            except zlib.error:
                out.append(err(f"\ngzip: {name}: not in gzip format\n"))
                status = 1
                continue
            self._put_out(target, plain, 0o644, "gunzip", url)
            if "k" not in flags:
                shell.remove_path(path, False)
        return "".join(out), status

    def _cmd_zip(self, args, shell, username, is_root):
        """zip, which leaves an archive that ``unzip`` and a download can read."""
        flags, values, names = self._split_flags(args, "bntP")
        if "v" in flags and not names:
            return "Copyright (c) 1990-2008 Info-ZIP - Type 'zip \"-L\"' for software license.\nThis is Zip 3.0 (July 5th 2008), by Info-ZIP.\n", 0
        if not names or "h" in flags:
            return _ZIP_USAGE, 0
        name, wanted = names[0], names[1:]
        excluded: list[str] = []
        for option in ("-x", "-i"):
            if option in args:
                after = [a for a in args[args.index(option) + 1:] if not a.startswith("-")]
                wanted = [one for one in wanted if one not in after]
                excluded += after if option == "-x" else []
        name += "" if name == "-" or "." in posixpath.basename(name) else ".zip"
        path = self._path(name)
        if "@" in flags:
            wanted += (self._stdin_text() or "").split("\n")
        held: dict[str, tuple[zipfile.ZipInfo, bytes]] = {}
        if name != "-" and self.fs.is_file(path):
            try:
                with zipfile.ZipFile(io.BytesIO(self.fs.read(path) or b"")) as archive:
                    for member in archive.infolist()[:MAX_ARCHIVE_MEMBERS]:
                        if member.file_size <= MAX_ARCHIVE_BYTES:
                            held[member.filename] = member, archive.read(member)
            except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError, EOFError, zlib.error):
                return err(f"\nzip error: Zip file structure invalid ({name})\n"), 3
        out, warned, found, room = [], [], False, MAX_ARCHIVE_BYTES
        for operand in filter(None, wanted[:64]):
            top = self._path(operand)
            if not self.fs.exists(top):
                warned.append(f"\tzip warning: name not matched: {operand}\n")
                continue
            for label, where, entry, _depth in self._walk(top, operand.rstrip("/") or "/", 16 if "r" in flags else 0):
                if len(held) >= MAX_ARCHIVE_MEMBERS or room <= 0:
                    break
                label = posixpath.basename(label) if "j" in flags else posixpath.normpath(label).lstrip("/")
                if label in ("", ".") or entry.kind not in ("dir", "file", "link") or entry.kind == "dir" and set(flags) & {"D", "j"} or any(
                        glob_match(pattern, label) for pattern in excluded):
                    continue
                target = self.fs.lookup(where) if entry.kind != "link" else self.fs.lookup(self.fs.through_links(where))
                if target is None or target.kind == "file" and not self.fs.can_read(target):
                    warned.append(f"\tzip warning: Permission denied\n\tzip warning: could not open for reading: {label}\n")
                    continue
                content = (self.fs.read(where) or b"")[:room] if target.kind == "file" else b""
                label += "/" if target.kind == "dir" else ""
                member = zipfile.ZipInfo(label, max((1980, 1, 1, 0, 0, 0), datetime.fromtimestamp(target.when(), self._tz()).timetuple()[:6]))
                member.external_attr = ((0o40000 if target.kind == "dir" else 0o100000) | target.mode & 0o7777) << 16
                member.create_system = 3
                packed = zlib.compress(content, 6)[2:-4]
                smaller = len(packed) < len(content) and "0" not in flags
                member.compress_type = zipfile.ZIP_DEFLATED if smaller else zipfile.ZIP_STORED
                share = round(100 * (1 - len(packed) / len(content))) if smaller else 0
                out.append(f"{'updating' if label in held else '  adding'}: {label} ({'deflated' if smaller else 'stored'} {share}%)\n")
                held[label] = member, content
                room -= len(content)
                found = True
        if not found:
            return err("".join(warned)) + err(
                f"\nzip error: Nothing to do! ({'try: zip -r ' + name + ' . -i ' + ' '.join(wanted) if wanted else name})\n"), 12
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for member, content in held.values():
                archive.writestr(member, content)
        if name == "-":
            return err("".join(out)) + to_text(buffer.getvalue()), 0
        parent = posixpath.dirname(path)
        if not self.fs.is_dir(parent) or not self.fs.can_write(path):
            reason = "Permission denied" if self.fs.is_dir(parent) else "No such file or directory"
            return err(f"zip I/O error: {reason}\nzip error: Could not create output file ({name})\n"), 15
        shell.write_content(path, buffer.getvalue(), False, OWN_OUTPUT)
        if "m" in flags:
            for operand in wanted:
                if self.fs.exists(self._path(operand)):
                    shell.remove_path(self._path(operand), self.fs.is_dir(self._path(operand)))
        return err("".join(warned)) + ("" if "q" in flags else "".join(out)), 18 if "could not open" in "".join(warned) else 0

    def _cmd_unzip(self, args, shell, username, is_root):
        """unzip, as far as listing and unpacking go."""
        flags, values, names = self._split_flags(args, "dPx")
        if not names:
            return self._archive("unzip", args)
        path = next((p for p in (self._path(names[0]), self._path(names[0]) + ".zip") if self.fs.is_file(p)), None)
        if path is None:
            return err(f"unzip:  cannot find or open {names[0]}, {names[0]}.zip or {names[0]}.ZIP.\n"), 9
        where = self._path(values["d"]) if "d" in values else shell.cwd
        out = "" if "q" in flags else f"Archive:  {names[0]}\n"
        url = self._never_fetched(path)
        try:
            with zipfile.ZipFile(io.BytesIO(self.fs.read(path) or b"")) as archive:
                members = [m for m in archive.infolist()[:MAX_ARCHIVE_MEMBERS]
                           if not names[1:] or any(glob_match(pattern, m.filename) for pattern in names[1:])]
                if "l" in flags:
                    return self._zip_listing(names[0], members), 0
                if url is not None:
                    shell.unpacked[where] = url
                room = MAX_ARCHIVE_BYTES
                if "t" in flags:
                    for member in members:
                        if not member.is_dir():
                            with archive.open(member) as source:
                                room -= len(source.read(room))
                        out += f"    testing: {member.filename:<22}   OK\n" if "q" not in flags else ""
                    tested = f"{names[0]} for the {len(members)} file{'s' if len(members) != 1 else ''} tested" if names[1:] else f"compressed data of {names[0]}"
                    return out + ("" if flags.count("q") > 1 else f"No errors detected in {tested}.\n"), 0
                for member in members:
                    target = posixpath.normpath(posixpath.join(where, member.filename.lstrip("/")))
                    if ".." in member.filename.split("/") or not self.fs.can_write(target):
                        continue
                    self._make_parents(target if member.is_dir() else posixpath.dirname(target))
                    shown = target if "d" in values else member.filename
                    if member.is_dir():
                        out += "" if "q" in flags else f"   creating: {shown}\n"
                        continue
                    with archive.open(member) as source:
                        content = source.read(room)
                    room -= len(content)
                    self._put_out(target, content, member.external_attr >> 16 or 0o644, "unzip", url)
                    if "q" not in flags:
                        out += f"{'  inflating' if member.compress_type else ' extracting'}: {shown:<22}  \n"
        except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError, EOFError, zlib.error):
            return out + err(
                "  End-of-central-directory signature not found.  Either this file is not\n"
                "  a zipfile, or it constitutes one disk of a multi-part archive.  In the\n"
                "  latter case the central directory and zipfile comment will be found on\n"
                "  the last disk(s) of this archive.\n"
                f"unzip:  cannot find zipfile directory in one of {names[0]} or\n        {names[0]}.zip, and cannot find "
                f"{names[0]}.ZIP, period.\n"), 9
        return out, 0

    def _make_parents(self, directory: str) -> None:
        missing = []
        while directory != "/" and not self.fs.exists(directory):
            missing.append(directory)
            directory = posixpath.dirname(directory)
        for path in reversed(missing):
            self.shell.add_dir(path)

    @staticmethod
    def _zip_listing(name: str, members: list) -> str:
        rows = "".join("{:>9}  {:04d}-{:02d}-{:02d} {:02d}:{:02d}   {}\n".format(m.file_size, *m.date_time[:5], m.filename)
                       for m in members)
        total, count = sum(m.file_size for m in members), len(members)
        return (f"Archive:  {name}\n  Length      Date    Time    Name\n---------  ---------- -----   ----\n{rows}"
                f"---------                     -------\n{total:>9}                     {count} file{'s' if count != 1 else ''}\n")




