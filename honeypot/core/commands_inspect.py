"""Commands that say what something is, and small ones that reshape files.

``stat``, ``file``, ``du``, ``id``, the checksums, ``basename`` and its
relatives, ``split``, ``truncate``, ``bzip2`` and ``xz``. Scripts lean on
these for decisions — ``[ $(stat -c %s x) -gt 1000 ]``, ``md5sum -c`` — so
what matters is that the format they ask for is the format they get.
"""

from __future__ import annotations

import bz2
import gzip as _gzip
import hashlib
import lzma
import posixpath
import re
import time
import zlib
from datetime import datetime, timezone
from typing import Callable, Iterator, Optional

from honeypot.core import streams, textfilters
from honeypot.core.program_texts import recorded
from honeypot.core.shell_parser import interpret_escapes
from honeypot.core.shell_state import OWN_OUTPUT, DroppedFile
from honeypot.core.shell_syntax import resolve_path
from honeypot.core.streams import err
from honeypot.core.textfilters import split_lines
from honeypot.core.vfs import Entry

MAX_PACKED_BYTES = 1 << 20
MAX_PACKED_FILES = 200
#: Inodes that are the same on every machine: the top of a filesystem, and
#: what ``mke2fs`` makes first.
_NUMBERED = {"/": 2, "/lost+found": 11, "/proc": 1, "/sys": 1, "/dev": 1, "/dev/pts": 1, "/run": 1, "/dev/shm": 1}
_KINDS = {"dir": "directory", "link": "symbolic link", "char": "character special file", "block": "block special file", "fifo": "fifo"}
_TYPE_BITS = {"dir": 0o040000, "file": 0o100000, "link": 0o120000, "char": 0o020000, "block": 0o060000, "fifo": 0o010000}
_DIGESTS = {
    "md5sum": (hashlib.md5, "MD5"), "sha1sum": (hashlib.sha1, "SHA1"), "sha224sum": (hashlib.sha224, "SHA224"),
    "sha256sum": (hashlib.sha256, "SHA256"), "sha384sum": (hashlib.sha384, "SHA384"),
    "sha512sum": (hashlib.sha512, "SHA512"),
}
_MACHINES = {
    2: "SPARC", 3: "Intel 80386", 4: "Motorola m68k, 68020", 8: "MIPS, MIPS-I", 20: "PowerPC or cisco 4500", 21: "64-bit PowerPC or cisco 7500",
    22: "IBM S/390", 40: "ARM", 42: "Renesas SH", 62: "x86-64", 93: "ARC Cores Tangent-A5", 183: "ARM aarch64", 243: "UCB RISC-V",
}
_ELF_TYPES = {1: "relocatable", 2: "executable", 3: "shared object", 4: "core file"}


def _quoted(verb: str, arg: str, reason: str) -> str:
    return err(f"{verb}: {arg}: {reason}\n")


def _missing(verb: str) -> tuple[str, int]:
    return err(f"{verb}: missing operand\nTry '{verb} --help' for more information.\n"), 1


def _bad_option(verb: str, letter: str) -> tuple[str, int]:
    return err(f"{verb}: invalid option -- '{letter}'\nTry '{verb} --help' for more information.\n"), 1


def _shown_name(name: str) -> str:
    """A name as ``stat -c %N`` quotes it."""
    return "'" + name.replace("'", "'\\''") + "'"


def _elf(head: bytes) -> str:
    """What ``file`` reads off an ELF header."""
    wide = head[4:5] == b"\x02"
    order = "big" if head[5:6] == b"\x02" else "little"
    kind = _ELF_TYPES.get(int.from_bytes(head[16:18], order), "unknown type")
    number = int.from_bytes(head[18:20], order)
    machine = _MACHINES.get(number, f"*unknown arch {number:#x}*")
    abi = {0: "SYSV", 3: "GNU/Linux", 97: "ARM"}.get(head[7:8][0] if head[7:8] else 0, "SYSV")
    flags = int.from_bytes(head[36:40], order)
    if number == 40 and not wide and flags >> 24:
        machine += f", EABI{flags >> 24}"
    return f"ELF {64 if wide else 32}-bit {'MSB' if order == 'big' else 'LSB'} {kind}, {machine}, version 1 ({abi})"


def _text_kind(sample: bytes, whole: bool) -> Optional[str]:
    """``ASCII text`` and its variants, or None for something that is not text."""
    if any(b < 32 and b not in (7, 8, 9, 10, 12, 13, 27) for b in sample) or 127 in sample:
        return None
    if all(b < 128 for b in sample):
        kind = "ASCII text"
    else:
        try:
            sample[: len(sample) - (0 if whole else 4)].decode("utf-8")
            kind = "UTF-8 Unicode text"
        except UnicodeDecodeError:
            kind = "ISO-8859 text" if not any(0x80 <= b < 0xA0 for b in sample) else "Non-ISO extended-ASCII text"
    if any(len(line) > 300 for line in sample.split(b"\n")):
        kind += ", with very long lines"
    if b"\n" not in sample:
        kind += ", with CR line terminators" if b"\r" in sample else ", with no line terminators"
    elif sample.count(b"\r\n") == sample.count(b"\n"):
        kind += ", with CRLF line terminators"
    if b"\x1b" in sample:
        kind += ", with escape sequences"
    return kind


_MAGIC: tuple[tuple[bytes, str, str], ...] = (
    (b"BZh", "bzip2 compressed data, block size = {0}00k", "application/x-bzip2"),
    (b"\xfd7zXZ\x00", "XZ compressed data", "application/x-xz"),
    (b"PK\x03\x04", "Zip archive data, at least v2.0 to extract", "application/zip"),
    (b"\x89PNG\r\n\x1a\n", "PNG image data", "image/png"),
    (b"\xff\xd8\xff", "JPEG image data", "image/jpeg"),
    (b"GIF8", "GIF image data", "image/gif"),
    (b"%PDF-", "PDF document, version 1.4", "application/pdf"),
    (b"MZ", "PE32 executable (console) Intel 80386, for MS Windows", "application/x-dosexec"),
    (b"7z\xbc\xaf\x27\x1c", "7-zip archive data, version 0.4", "application/x-7z-compressed"),
    (b"-----BEGIN OPENSSH PRIVATE KEY", "OpenSSH private key", "text/plain"),
    (b"-----BEGIN RSA PRIVATE KEY", "PEM RSA private key", "text/plain"),
    (b"-----BEGIN CERTIFICATE", "PEM certificate", "text/plain"),
    (b"ssh-rsa ", "OpenSSH RSA public key", "text/plain"),
    (b"ssh-ed25519 ", "OpenSSH ED25519 public key", "text/plain"),
)
_SCRIPTS = {
    "sh": "POSIX shell script", "dash": "POSIX shell script", "bash": "Bourne-Again shell script",
    "perl": "Perl script text executable", "python": "Python script", "python3": "Python script", "php": "PHP script",
    "ruby": "Ruby script",
}


def describe(data: bytes, size: int) -> tuple[str, str]:
    """What ``file`` calls these bytes, and the type ``file -i`` gives."""
    if not size:
        return "empty", "inode/x-empty; charset=binary"
    if data.startswith(b"\x7fELF"):
        kind = "x-sharedlib" if data[16:17] == b"\x03" else "x-executable"
        return _elf(data), f"application/{kind}; charset=binary"
    if data.startswith(b"\x1f\x8b"):
        return "gzip compressed data", "application/gzip; charset=binary"
    for magic, text, mime in _MAGIC:
        if data.startswith(magic):
            return text.format(chr(data[3]) if len(data) > 3 else "9"), (
                mime + ("; charset=us-ascii" if mime.startswith("text/") else "; charset=binary"))
    if data[257:262] == b"ustar":
        return "POSIX tar archive" + (" (GNU)" if data[262:264] == b"  " else ""), "application/x-tar; charset=binary"
    text = _text_kind(data[:4096], size <= 4096)
    if data.startswith(b"#!"):
        words = data.split(b"\n", 1)[0][2:].decode("ascii", "replace").split()
        name = posixpath.basename(words[0]) if words else ""
        if name == "env" and len(words) > 1:
            name = words[1]
        what = _SCRIPTS.get(name, f"a {' '.join(words)} script")
        mime = {"bash": "shellscript", "sh": "shellscript", "dash": "shellscript"}.get(name, name or "plain")
        ending = "" if name == "perl" else f", {text or 'data'} executable" if text else " executable (binary data)"
        if text and ", with" in text and name != "perl":
            plain, _with, rest = text.partition(", with")
            ending = f", {plain} executable, with{rest}"
        return what + ending, f"text/x-{mime}; charset=us-ascii"
    if text is not None:
        charset = "us-ascii" if text.startswith("ASCII") else "utf-8" if text.startswith("UTF-8") else "iso-8859-1"
        return text, f"text/plain; charset={charset}"
    return "data", "application/octet-stream; charset=binary"


_DAYS = {"now": 0, "today": 0, "yesterday": -86400, "tomorrow": 86400}
_UNITS = {"sec": 1, "second": 1, "min": 60, "minute": 60, "hour": 3600, "day": 86400, "week": 604800,
          "fortnight": 1209600, "month": 2629800, "year": 31557600}


def _relative(text: str, zone) -> Optional[float]:
    """``2 days ago``, ``next week``, ``-1 hour``, from now."""
    if text in _DAYS:
        return time.time() + _DAYS[text]
    total = 0.0
    turned = re.sub(r"^(next|last) ", lambda m: "1 " if m.group(1) == "next" else "-1 ", text)
    for sign, count, unit, ago in re.findall(r"([-+]?)\s*(\d+) ?([a-z]+?)s?(?=[^a-z]|$)( ago)?", turned):
        if unit not in _UNITS:
            return None
        total += int(count) * _UNITS[unit] * (-1 if (sign == "-") != bool(ago) else 1)
    return time.time() + total


def moment_of(given: str, compact: bool, zone) -> Optional[float]:
    """The time ``touch -t`` or ``-d`` names, or None if it names none."""
    if compact:
        match = re.fullmatch(r"(\d{2}|\d{4})?(\d{8})(?:\.(\d{2}))?", given)
        if not match:
            return None
        year = match.group(1) or str(datetime.now(zone).year)
        year = year if len(year) == 4 else ("20" if int(year) < 69 else "19") + year
        given, forms = year + match.group(2) + (match.group(3) or "00"), ("%Y%m%d%H%M%S",)
    else:
        if re.fullmatch(r"@\d{1,11}", given):
            return float(given[1:])
        text = given.strip().lower()
        if text in _DAYS or re.fullmatch(r"(?:[-+]?\s*\d{1,6} ?[a-z]+(?: ago)?\s*)+|(?:next|last) [a-z]+", text):
            return _relative(text, zone)
        zone, given = (timezone.utc, given.strip()[:-3].strip()) if re.search(r"\d ?(UTC|GMT)$", given) else (zone, given)
        zone, given = (timezone.utc, given.strip()[:-1]) if re.search(r"\dZ$", given) else (zone, given)
        forms = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y%m%d", "%d %b %Y",
                 "%b %d %Y", "%b %d %H:%M:%S %Y", "%d %b %Y %H:%M:%S", "%m/%d/%Y")
    for form in forms:
        try:
            return datetime.strptime(given.strip(), form).replace(tzinfo=zone).timestamp()
        except (ValueError, OverflowError):
            continue
    return None


class InspectCommands:
    """Mixin for :class:`~.commands.CommandEmulator`; see the module docstring."""

    # -- cat ---------------------------------------------------------------

    def _cmd_cat(self, args, shell, username, is_root):
        long = {"--number": "n", "--number-nonblank": "b", "--show-all": "A", "--show-ends": "E", "--show-tabs": "T",
                "--squeeze-blank": "s", "--show-nonprinting": "v"}
        flags, _values, files = self._split_flags(args)
        flags += "".join(long.get(a, "") for a in args)
        wrong = next((f for f in flags if f not in "nbAeEtTsuv"), None)
        if wrong is not None:
            return _bad_option("cat", wrong)
        if not files and self.stdin is None:
            return None, 0  # cat with nothing to read waits at the terminal
        out: list[str] = []
        errors: list[str] = []
        size = 0
        for name in files or ["-"]:
            # Stop reading once there is more than will be sent: `cat f f f …`
            # with thousands of arguments must not read them all first.
            if size > textfilters.MAX_OUTPUT_CHARS or len(errors) >= 64:
                break
            text, error = (self._stdin_text() or "", None) if name == "-" else self._open("cat", name)
            if error:
                errors.append(error)
                continue
            out.append(text)
            size += len(text)
        text = "".join(out)
        if set(flags) - {"u"}:
            text = self._cat_marked(text, flags)
        return text + err(errors), 1 if errors else 0

    @staticmethod
    def _cat_marked(text: str, flags: str) -> str:
        """``cat -nbAETsv``."""
        ends, tabs = bool(set(flags) & set("AeE")), bool(set(flags) & set("AtT"))
        visible = bool(set(flags) & set("Aetv"))
        out, number, blank = [], 0, False
        for line in split_lines(text):
            if "s" in flags and not line and blank:
                continue
            blank = not line
            if visible:
                shown = []
                for byte in line.encode("utf-8", "surrogateescape"):
                    lead = "M-" if byte >= 128 else ""
                    byte &= 127
                    shown.append("\t" if byte == 9 and not lead else
                                 lead + ("^" + chr(byte ^ 64) if byte < 32 or byte == 127 else chr(byte)))
                line = "".join(shown)
            if tabs:
                line = line.replace("\t", "^I")
            if "b" in flags and not blank or "n" in flags and "b" not in flags:
                number += 1
                line = f"{number:6d}\t{line}"
            out.append(line + ("$" if ends else "") + "\n")
        shown = "".join(out)
        if text and not text.endswith("\n"):
            shown = shown[: -2 if ends else -1]
        return shown

    # -- stat --------------------------------------------------------------

    def _inode(self, path: str) -> int:
        """The number of the file a path leads to, whatever it was called by.

        2 is the top of any ext4 disk, which is how a script tells a machine
        from a container; what the kernel mounts begins at 1.
        """
        path = posixpath.normpath(resolve_path(self.shell.cwd, path, self.shell.home))
        path = posixpath.join(self.fs.real_path(posixpath.dirname(path)), posixpath.basename(path)) if path != "/" else path
        if path in _NUMBERED:
            return _NUMBERED[path]
        return 131072 + zlib.crc32(f"{self.identity.seed}:{path}".encode("utf-8", "surrogateescape")) % 2_400_000

    def _gid_of(self, name: str) -> int:
        for line in (self.fs.read("/etc/group") or b"").decode("utf-8", "replace").splitlines():
            fields = line.split(":")
            if fields[0] == name and len(fields) > 2 and fields[2].isdecimal():
                return int(fields[2])
        return self._uid_of(name)

    def _stat_field(self, letter: str, arg: str, path: str, entry: Entry) -> str:
        mode = entry.mode & 0o7777
        if letter in "xyzXYZ":
            when = entry.when()
            if letter.isupper():
                return str(int(when))
            moment = datetime.fromtimestamp(when, self._tz())
            return moment.strftime("%Y-%m-%d %H:%M:%S.") + f"{int(when % 1 * 1e9):09d}" + moment.strftime(" %z")
        kind = _KINDS.get(entry.kind) or ("regular file" if entry.size else "regular empty file")
        blocks = 0 if entry.kind not in ("dir", "file") else ((entry.size + 4095) // 4096) * 8
        fields: dict[str, Callable[[], object]] = {
            "n": lambda: arg, "N": lambda: _shown_name(arg) + (f" -> {_shown_name(entry.target)}" if entry.kind == "link" and entry.target else ""),
            "s": lambda: entry.size, "b": lambda: blocks, "B": lambda: 512, "o": lambda: 4096, "F": lambda: kind,
            "a": lambda: f"{mode:o}", "A": entry.mode_string, "f": lambda: f"{_TYPE_BITS[entry.kind] | mode:x}",
            "u": lambda: self._uid_of(entry.owner), "U": lambda: entry.owner,
            "g": lambda: self._gid_of(entry.group), "G": lambda: entry.group,
            "h": lambda: entry.nlink, "i": lambda: self._inode(path), "d": lambda: 64513, "D": lambda: "fc01",
            "t": lambda: f"{entry.rdev[0]:x}", "T": lambda: f"{entry.rdev[1]:x}", "m": lambda: "/", "w": lambda: "-",
            "W": lambda: 0, "C": lambda: "?", "%": lambda: "%",
        }
        return str(fields[letter]()) if letter in fields else "?"

    def _cmd_stat(self, args, shell, username, is_root):
        template, escapes, operands, flags = None, False, [], ""
        position = 0
        while position < len(args):
            arg = args[position]
            position += 1
            if arg == "--":
                operands += args[position:]
                break
            if arg in ("--format", "--printf") or re.fullmatch(r"-[Lft]*c", arg):
                flags += arg[1:-1] if arg[1] != "-" else ""
                if position >= len(args):
                    return err("stat: option requires an argument -- 'c'\nTry 'stat --help' for more information.\n"), 1
                template, escapes = args[position], arg == "--printf"
                position += 1
            elif arg.startswith(("--format=", "--printf=")):
                template, escapes = arg.split("=", 1)[1], arg[2] == "p"
            elif re.match(r"-c.", arg):
                template = arg[2:]
            elif arg.startswith("--"):
                flags += {"--dereference": "L", "--file-system": "f", "--terse": "t"}.get(arg, "")
            elif arg.startswith("-") and len(arg) > 1:
                wrong = next((c for c in arg[1:] if c not in "Lft"), None)
                if wrong:
                    return _bad_option("stat", wrong)
                flags += arg[1:]
            else:
                operands.append(arg)
        if not operands:
            return _missing("stat")
        out, code = [], 0
        for arg in operands[:4096]:
            path = self._path(arg)
            follow = "L" in flags or arg.endswith("/")
            entry = self.fs.lookup(path, follow=follow)
            path = self.fs.real_path(path) if follow and entry is not None else path
            if entry is None:
                what = "read file system information for" if "f" in flags else "stat"
                out.append(err(f"stat: cannot {what} '{arg}': No such file or directory\n"))
                code = 1
            elif "f" in flags:
                out.append(self._stat_filesystem(arg, template))
            elif template is not None:
                shown = re.sub(
                    r"%([-0#+ ]*\d*)(?:\.\d+)?([A-Za-z%])",
                    lambda m: self._padded(self._stat_field(m.group(2), arg, path, entry), m.group(1)), template)
                if escapes:
                    data, _stop = interpret_escapes(shown.encode("utf-8", "surrogateescape"), octal_prefix_zero=False)
                    shown = data.decode("utf-8", "surrogateescape")
                out.append(shown + ("" if escapes else "\n"))
            else:
                out.append(self._stat_page(arg, path, entry, terse="t" in flags))
            if entry is not None and entry.kind == "link" and not entry.target and (template is None or "%N" in template) and not set(flags) & set("ft"):
                out.append(err(f"stat: cannot read symbolic link '{arg}': Permission denied\n"))
                code = 1
        return "".join(out), code

    @staticmethod
    def _padded(value: str, width: str) -> str:
        size = int(re.sub(r"\D", "", width.lstrip("-0#+ "))[:3] or 0)
        if "-" in width:
            return value.ljust(size)
        return value.zfill(size) if width.startswith("0") else value.rjust(size)

    def _stat_page(self, arg: str, path: str, entry: Entry, terse: bool) -> str:
        def field(letter: str) -> str:
            return self._stat_field(letter, arg, path, entry)

        if terse:
            return " ".join(field(letter) for letter in "nsbfugDihtTXYZWo") + "\n"
        shown = f"{arg} -> {entry.target}" if entry.kind == "link" and entry.target else arg
        device = f" Device type: {field('t')},{field('T')}" if entry.kind in ("char", "block") else ""
        return (
            f"  File: {shown}\n"
            f"  Size: {field('s'):<10}\tBlocks: {field('b'):<10} IO Block: 4096   {field('F')}\n"
            f"Device: fc01h/64513d\tInode: {field('i'):<11} Links: {field('h') + ('    ' + device if device else '')}\n"
            f"Access: ({entry.mode & 0o7777:04o}/{entry.mode_string()})  "
            f"Uid: ({field('u'):>5}/{entry.owner:>8})   Gid: ({field('g'):>5}/{entry.group:>8})\n"
            f"Access: {field('x')}\nModify: {field('y')}\nChange: {field('z')}\n Birth: -\n"
        )

    def _stat_filesystem(self, arg: str, template: Optional[str]) -> str:
        i = self.identity
        total, used = i.disk_total_kb // 4, i.disk_used_kb // 4
        values = {"n": arg, "T": "ext2/ext3", "s": 4096, "S": 4096, "b": total, "f": total - used,
                  "a": total - used - total // 20, "c": i.disk_total_kb // 16, "d": i.disk_total_kb // 16 - i.disk_used_kb // 160, "l": 255,
                  "i": f"{zlib.crc32(i.machine_id.encode()):x}{i.seed & 0xFFFFFF:x}", "t": "ef53"}
        if template is not None:
            return re.sub(r"%([A-Za-z])", lambda m: str(values.get(m.group(1), "?")), template) + "\n"
        return (
            f"  File: \"{arg}\"\n    ID: {values['i']} Namelen: 255     Type: ext2/ext3\n"
            f"Block size: 4096       Fundamental block size: 4096\n"
            f"Blocks: Total: {total:<10} Free: {values['f']:<10} Available: {values['a']}\n"
            f"Inodes: Total: {values['c']:<10} Free: {values['d']}\n"
        )

    # -- file --------------------------------------------------------------

    def _cmd_file(self, args, shell, username, is_root):
        flags = "".join(a[1:] for a in args if re.fullmatch(r"-[A-Za-z0]+", a))
        flags += "".join({"--brief": "b", "--mime": "i", "--mime-type": "I", "--dereference": "L"}.get(a, "") for a in args)
        operands = [a for a in args if not a.startswith("-") or a == "-"]
        if not operands:
            return recorded("file") or ("", 1)
        width = max(len(a) for a in operands) + 1
        out = []
        for arg in operands[:4096]:
            description, mime = self._described(arg, "L" in flags)
            if "i" in flags or "I" in flags:
                description = mime.split(";")[0] if "I" in flags else mime
            shown = "/dev/stdin" if arg == "-" else arg
            out.append(f"{description}\n" if "b" in flags else f"{shown + ':':<{width}} {description}\n")
        return "".join(out), 0

    def _described(self, arg: str, follow: bool) -> tuple[str, str]:
        if arg == "-":
            data = self.stdin or b""
            return describe(data, len(data))
        path = self._path(arg)
        entry = self.fs.lookup(path, follow=follow)
        if entry is None:
            shown = f"cannot open `{arg}' (No such file or directory)"
            return shown, shown
        if entry.kind == "dir":
            return ("sticky, " if entry.mode & 0o1000 else "") + "directory", "inode/directory; charset=binary"
        if entry.kind == "link" and not entry.target:
            shown = f"unreadable symlink `{arg}' (Permission denied)"
            return shown, shown
        if entry.kind == "link":
            broken = self.fs.lookup(path) is None
            return f"{'broken ' if broken else ''}symbolic link to {entry.target}", "inode/symlink; charset=binary"
        if entry.kind == "fifo":
            return "fifo (named pipe)", "inode/fifo; charset=binary"
        if entry.kind in ("char", "block"):
            name = "character" if entry.kind == "char" else "block"
            return f"{name} special ({entry.rdev[0]}/{entry.rdev[1]})", f"inode/{entry.kind}device; charset=binary"
        if not self.fs.can_read(entry):
            return "regular file, no read permission", "regular file, no read permission"
        data = self.fs.read(path, 8192) or b""
        description, mime = describe(data, entry.size)
        if data.startswith(b"\x7fELF"):
            if path not in shell_contents(self) and entry.source_url is None:
                build = hashlib.sha1(path.encode()).hexdigest()
                if data[16:18] == b"\1\0":
                    return f"ELF 64-bit LSB relocatable, x86-64, version 1 (SYSV), BuildID[sha1]={build}, not stripped", mime
                return ("ELF 64-bit LSB shared object, x86-64, version 1 (SYSV), dynamically linked, interpreter "
                        f"/lib64/ld-linux-x86-64.so.2, BuildID[sha1]={build}, for GNU/Linux 3.2.0, stripped"), mime
            description += ", dynamically linked" if b"/lib" in data else ", statically linked"
            description += ", stripped" if b".symtab" not in (self.fs.read(path) or b"") else ", not stripped"
        elif data.startswith(b"\x1f\x8b"):
            description += self._gzip_details(self.fs.read(path) or b"")
        return description, mime

    def _gzip_details(self, data: bytes) -> str:
        out = ""
        if len(data) > 10 and data[3] & 8:
            out += f', was "{data[10:].split(bytes(1), 1)[0].decode("utf-8", "replace")}"'
        when = int.from_bytes(data[4:8], "little")
        if when:
            out += ", last modified: " + datetime.fromtimestamp(when, self._tz()).strftime("%a %b %e %H:%M:%S %Y")
        if data[8:9] == b"\x02":
            out += ", max compression"
        out += {3: ", from Unix", 0: ", from FAT filesystem (MS-DOS, OS/2, NT)"}.get(data[9] if len(data) > 9 else 3, "")
        return out + f", original size modulo 2^32 {int.from_bytes(data[-4:], 'little')}"

    # -- du ----------------------------------------------------------------

    def _cmd_du(self, args, shell, username, is_root):
        from honeypot.core.commands_files import human_size

        long = {"--summarize": "s", "--all": "a", "--human-readable": "h", "--bytes": "b", "--total": "c"}
        flags, values, operands = self._split_flags(args, "dBt")
        flags += "".join(long.get(a, "") for a in args)
        depth = next((a.split("=", 1)[1] for a in args if a.startswith("--max-depth=")), values.get("d", ""))
        limit = 0 if "s" in flags else int(depth[:4]) if depth.isdecimal() else 64

        def shown(size: int) -> str:
            if "h" in flags:
                return human_size(size)
            return str(size if "b" in flags else -(-size // (1024 * 1024 if "m" in flags else 1024)))

        out, code, grand = [], 0, 0
        for operand in operands or ["."]:
            start = self._path(operand)
            if self.fs.lookup(start, follow=False) is None:
                out.append(err(f"du: cannot access '{operand}': No such file or directory\n"))
                code = 1
                continue
            rows = []
            totals: dict[str, int] = {}
            for label, path, entry, level in self._walk(
                    start, operand, 64, lambda at: out.append(err(f"du: cannot read directory '{at}': Permission denied\n"))):
                size = 0 if entry.kind not in ("dir", "file") else entry.size
                size = size if "b" in flags else -(-size // 4096) * 4096
                rows.append((label, path, entry, level))
                totals[path] = totals.get(path, 0) + size
                parent = path
                while parent != start and parent != "/":
                    parent = posixpath.dirname(parent)
                    totals[parent] = totals.get(parent, 0) + size
            grand += totals.get(start, 0)
            # Each directory follows what is in it.
            for label, path, entry, level in _after_children(rows):
                if level <= limit and (entry.kind == "dir" or "a" in flags or level == 0):
                    out.append(f"{shown(totals[path])}\t{label}\n")
        if "c" in flags:
            out.append(f"{shown(grand)}\ttotal\n")
        return "".join(out), 1 if any("Permission denied" in line for line in out) else code

    # -- checksums ---------------------------------------------------------

    def _digest(self, verb: str, args) -> tuple[Optional[str], int]:
        algorithm, tag = _DIGESTS[verb]
        long = {"--check": "c", "--quiet": "q", "--status": "S", "--warn": "w", "--tag": "T"}
        flags = "".join(a[1:] for a in args if re.fullmatch(r"-[a-z]+", a)) + "".join(long.get(a, "") for a in args)
        files = [a for a in args if not a.startswith("-") or a == "-"]
        wrong = next((f for f in flags if f not in "bctwzqST"), None)
        if wrong is not None:
            return _bad_option(verb, wrong)
        if not files and self.stdin is None:
            return None, 0
        if "c" in flags:
            return self._check_digests(verb, files or ["-"], flags)
        out, code = [], 0
        for name in (files or ["-"])[:4096]:
            text, error = (self._stdin_text() or "", None) if name == "-" else self._open(verb, name)
            if error:
                out.append(err(error + "\n"))
                code = 1
                continue
            digest = algorithm(text.encode("utf-8", "surrogateescape")).hexdigest()
            out.append(f"{tag} ({name}) = {digest}\n" if "T" in flags else f"{digest} {'*' if 'b' in flags else ' '}{name}\n")
        return "".join(out), code

    def _check_digests(self, verb: str, lists: list[str], flags: str) -> tuple[str, int]:
        algorithm, tag = _DIGESTS[verb]
        length = algorithm().digest_size * 2
        out, code = [], 0
        for listing in lists[:16]:
            text, error = (self._stdin_text() or "", None) if listing == "-" else self._open(verb, listing)
            if error:
                out.append(err(error + "\n"))
                code = 1
                continue
            good = failed = unread = 0
            for line in split_lines(text)[:256]:
                match = re.fullmatch(rf"([0-9a-fA-F]{{{length}}}) [ *](.+)", line)
                if match is None:
                    continue
                good += 1
                wanted, name = match.groups()
                content, problem = self._open(verb, name)
                if problem:
                    out.append(err(problem + "\n"))
                    out.append(f"{name}: FAILED open or read\n" if "S" not in flags else "")
                    unread += 1
                elif algorithm(content.encode("utf-8", "surrogateescape")).hexdigest() == wanted.lower():
                    out.append(f"{name}: OK\n" if not set("qS") & set(flags) else "")
                else:
                    failed += 1
                    out.append(f"{name}: FAILED\n" if "S" not in flags else "")
            if not good:
                shown = "standard input" if listing == "-" else listing
                out.append(err(f"{verb}: {shown}: no properly formatted {tag} checksum lines found\n"))
            for number, one, many in (
                (unread, "listed file could not be read", "listed files could not be read"),
                (failed, "computed checksum did NOT match", "computed checksums did NOT match"),
            ):
                if number and "S" not in flags:
                    out.append(err(f"{verb}: WARNING: {number} {one if number == 1 else many}\n"))
            code = 1 if not good or failed or unread else code
        return "".join(out), code

    def _cmd_md5sum(self, args, shell, username, is_root):
        return self._digest("md5sum", args)

    def _cmd_sha1sum(self, args, shell, username, is_root):
        return self._digest("sha1sum", args)

    def _cmd_sha224sum(self, args, shell, username, is_root):
        return self._digest("sha224sum", args)

    def _cmd_sha256sum(self, args, shell, username, is_root):
        return self._digest("sha256sum", args)

    def _cmd_sha384sum(self, args, shell, username, is_root):
        return self._digest("sha384sum", args)

    def _cmd_sha512sum(self, args, shell, username, is_root):
        return self._digest("sha512sum", args)

    # -- names -------------------------------------------------------------

    def _cmd_basename(self, args, shell, username, is_root):
        flags, values, operands = self._split_flags(args, "s")
        if not operands:
            return _missing("basename")
        many = "a" in flags or "s" in values or "--multiple" in args
        suffix = values.get("s", "")
        if not many:
            if len(operands) > 2:
                return err(f"basename: extra operand ‘{operands[2]}’\nTry 'basename --help' for more information.\n"), 1
            suffix = operands[1] if len(operands) > 1 else ""
            operands = operands[:1]
        out = []
        for operand in operands:
            name = posixpath.basename(operand.rstrip("/")) or ("/" if operand else "")
            if suffix and name.endswith(suffix) and name != suffix:
                name = name[: -len(suffix)]
            out.append(name + ("\0" if "z" in flags else "\n"))
        return "".join(out), 0

    def _cmd_dirname(self, args, shell, username, is_root):
        operands = [a for a in args if not a.startswith("-")]
        if not operands:
            return _missing("dirname")
        return "".join(
            (posixpath.dirname(a.rstrip("/")) or ("/" if a.startswith("/") else ".")) + "\n" for a in operands), 0

    def _cmd_realpath(self, args, shell, username, is_root):
        flags, _values, operands = self._split_flags(args)
        if not operands:
            return _missing("realpath")
        out, code = [], 0
        for arg in operands:
            path = self.fs.vfs.canonical(self.fs.through_links(self._path(arg)))
            entry = self.fs.lookup(self._path(arg), follow=False)
            if entry is not None and entry.kind == "link" and not entry.target:
                out.append("" if "q" in flags else err(f"realpath: {arg}: Permission denied\n"))
                code = 1
                continue
            # Only the last part may be missing, and with -e not even that.
            wanted = path if "e" in flags else posixpath.dirname(path)
            if "m" in flags or self.fs.exists(wanted):
                out.append(path + "\n")
            elif "q" not in flags:
                out.append(err(f"realpath: {arg}: No such file or directory\n"))
                code = 1
            else:
                code = 1
        return "".join(out), code

    # -- who ---------------------------------------------------------------

    def _known_users(self) -> dict[str, tuple[int, int]]:
        found = {}
        for line in (self.fs.read("/etc/passwd") or b"").decode("utf-8", "replace").splitlines():
            fields = line.split(":")
            if len(fields) == 7 and fields[2].isdecimal() and fields[3].isdecimal():
                found[fields[0]] = (int(fields[2]), int(fields[3]))
        return found

    def _groups_of(self, name: str, gid: int) -> list[tuple[int, str]]:
        """The groups an account is in, its own first."""
        first, rest = [(gid, str(gid))], []
        for line in (self.fs.read("/etc/group") or b"").decode("utf-8", "replace").splitlines():
            fields = line.split(":")
            if len(fields) != 4 or not fields[2].isdecimal():
                continue
            if int(fields[2]) == gid:
                first = [(gid, fields[0])]
            elif name in fields[3].split(","):
                rest.append((int(fields[2]), fields[0]))
        return first + sorted(rest)

    def _cmd_id(self, args, shell, username, is_root):
        long = {"--user": "u", "--group": "g", "--groups": "G", "--name": "n", "--real": "r", "--zero": "z"}
        flags = "".join(a[1:] for a in args if re.fullmatch(r"-[A-Za-z]+", a)) + "".join(long.get(a, "") for a in args)
        wrong = next((f for f in flags if f not in "agGnruzZ"), None)
        if wrong is not None:
            return _bad_option("id", wrong)
        targets = [a for a in args if not a.startswith("-")]
        own = "root" if is_root else username or "user"
        users = self._known_users()
        out, code = [], 0
        if len(set(flags) & set("ugG")) > 1:
            return err("id: cannot print \"only\" of more than one choice\nTry 'id --help' for more information.\n"), 1
        if ("n" in flags or "r" in flags) and not set(flags) & set("ugG"):
            return err("id: cannot print only names or real IDs in default format\nTry 'id --help' for more information.\n"), 1
        for target in targets or [own]:
            name = target
            if target.isdecimal():
                name = next((n for n, (uid, _g) in users.items() if uid == int(target)), target)
            if name not in users and targets:
                out.append(err(f"id: ‘{target}’: no such user\n"))
                code = 1
                continue
            uid, gid = users.get(name) or ((0, 0) if name == "root" else (self.identity.uid_for(name),) * 2)
            groups = self._groups_of(name, gid)
            if "u" in flags:
                out.append(f"{name if 'n' in flags else uid}\n")
            elif "g" in flags:
                out.append(f"{groups[0][1] if 'n' in flags else gid}\n")
            elif "G" in flags:
                out.append(" ".join(label if "n" in flags else str(number) for number, label in groups) + "\n")
            else:
                listed = ",".join(f"{number}({label})" for number, label in groups)
                out.append(f"uid={uid}({name}) gid={gid}({groups[0][1]}) groups={listed}\n")
        return "".join(out), code

    def _cmd_whoami(self, args, shell, username, is_root):
        operand = next((a for a in args if not a.startswith("-")), None)
        if operand is not None:
            return err(f"whoami: extra operand ‘{operand}’\nTry 'whoami --help' for more information.\n"), 1
        return ("root" if is_root else (username or "user")) + "\n", 0

    # -- cutting files up --------------------------------------------------

    def _cmd_split(self, args, shell, username, is_root):
        flags, values, operands = self._split_flags(args, "lbCnaT")
        text, error = (self._stdin_text() or "", None) if not operands or operands[0] == "-" else self._open("split", operands[0])
        if error:
            return err(error.replace(f"split: {operands[0]}", f"split: cannot open '{operands[0]}' for reading") + "\n"), 1
        data = text.encode("utf-8", "surrogateescape")
        prefix = operands[1] if len(operands) > 1 else "x"
        unit = re.fullmatch(r"(\d{1,12})([kKMG]?)B?", values.get("b", values.get("C", "")) or values.get("l", "1000"))
        if unit is None:
            shown = values.get("b", values.get("l", ""))
            return err(f"split: invalid number of {'bytes' if 'b' in values else 'lines'}: ‘{shown}’\n"), 1
        size = max(1, int(unit.group(1)) * {"": 1, "k": 1024, "K": 1024, "M": 1 << 20, "G": 1 << 30}[unit.group(2)])
        if "n" in values and values["n"].isdecimal() and int(values["n"]):
            size = max(1, len(data) // int(values["n"][:4]))
            pieces: list[bytes] = [data[i:i + size] for i in range(0, len(data), size)]
        elif "b" in values or "C" in values:
            pieces = [data[i:i + size] for i in range(0, len(data), size)]
        else:
            lines = data.splitlines(keepends=True)
            pieces = [b"".join(lines[i:i + size]) for i in range(0, len(lines), size)]
        width = int(values.get("a", "2")[:2]) if values.get("a", "2").isdecimal() else 2
        for number, piece in enumerate(pieces[:256]):
            if "d" in flags:
                ending = f"{number:0{width}d}"
            else:
                ending = ""
                for _ in range(width):
                    number, digit = divmod(number, 26)
                    ending = chr(97 + digit) + ending
            shell.write_content(self._path(prefix + ending), piece, False, OWN_OUTPUT)
        return "", 0

    def _cmd_truncate(self, args, shell, username, is_root):
        flags, values, operands = self._split_flags(args, "sr")
        wanted = next((a.split("=", 1)[1] for a in args if a.startswith("--size=")), values.get("s"))
        if wanted is None:
            return err("truncate: you must specify either ‘--size’ or ‘--reference’\n"
                       "Try 'truncate --help' for more information.\n"), 1
        if not operands:
            return _missing("truncate")
        match = re.fullmatch(r"([-+<>/%]?)(\d{1,15})([kKMGT]?)(?:iB|B)?", wanted)
        if match is None:
            return err(f"truncate: Invalid number: ‘{wanted}’\n"), 1
        amount = int(match.group(2)) * 1024 ** " KMGT".index(match.group(3).upper() or " ")
        for name in operands[:64]:
            path = self._path(name)
            entry = self.fs.lookup(path)
            if entry is None and "c" in flags:
                continue
            if entry is not None and entry.kind == "dir" or not self.fs.is_dir(posixpath.dirname(path)):
                reason = "Is a directory" if entry is not None else "No such file or directory"
                return err(f"truncate: cannot open '{name}' for writing: {reason}\n"), 1
            before = self.fs.read(path) or b"" if entry is not None else b""
            size = {"+": len(before) + amount, "-": max(0, len(before) - amount), "<": min(len(before), amount),
                    ">": max(len(before), amount)}.get(match.group(1), amount)
            if size > MAX_PACKED_BYTES:
                shell.remove_path(path, False)
                shell.add_file(path, DroppedFile(name=posixpath.basename(path), size=size))
            elif entry is None:
                shell.write_content(path, bytes(size), False, OWN_OUTPUT)
            else:
                shell.replace_content(path, before[:size].ljust(size, b"\0"))
        return "", 0

    # -- bzip2 and xz ------------------------------------------------------

    def _pack(self, verb: str, args, shell) -> tuple[Optional[str], int]:
        """``bzip2`` and ``xz``, both ways."""
        suffix, compress = {"bzip2": (".bz2", bz2.compress), "xz": (".xz", lzma.compress)}[verb]
        flags, _values, files = self._split_flags(args)
        flags += "".join({"--decompress": "d", "--stdout": "c", "--keep": "k", "--force": "f"}.get(a, "") for a in args)
        unpacking = "d" in flags
        out, status = [], 0

        def unpack(data: bytes) -> Optional[bytes]:
            try:
                worker = bz2.BZ2Decompressor() if verb == "bzip2" else lzma.LZMADecompressor(memlimit=64 << 20)
                return worker.decompress(data, MAX_PACKED_BYTES)
            except (OSError, lzma.LZMAError, EOFError, ValueError):
                return None

        bad = ("bzip2: {0} is not a bzip2 file.\n", 2) if verb == "bzip2" else ("xz: {0}: File format not recognized\n", 1)
        if not files or files == ["-"]:
            if self.stdin is None:
                return err(f"{verb}: Compressed data cannot be {'read from' if unpacking else 'written to'} a terminal\n"
                           if verb == "xz" else "bzip2: I won't write compressed data to a terminal.\n"
                           "bzip2: For help, type: `bzip2 --help'.\n"), 1
            made = unpack(self.stdin) if unpacking else compress(self.stdin[:MAX_PACKED_BYTES])
            if made is None:
                return err(bad[0].format("(stdin)")), bad[1]
            return made.decode("utf-8", "surrogateescape"), 0
        for name in files[:32]:
            text, error = self._open(verb, name)
            if error:
                reason = error.rpartition(": ")[2]
                out.append(err(f"bzip2: Can't open input file {name}: {reason}.\n" if verb == "bzip2" else f"xz: {name}: {reason}\n"))
                status = 1
                continue
            data = text.encode("utf-8", "surrogateescape")
            made = unpack(data) if unpacking else compress(data[:MAX_PACKED_BYTES])
            if made is None:
                out.append(err(bad[0].format(name)))
                status = bad[1]
                continue
            if "c" in flags:
                out.append(made.decode("utf-8", "surrogateescape"))
                continue
            target = name[: -len(suffix)] if unpacking and name.endswith(suffix) else name + (".out" if unpacking else suffix)
            if self.fs.exists(self._path(target)) and "f" not in flags:
                out.append(err(f"bzip2: Output file {target} already exists.\n" if verb == "bzip2" else f"xz: {target}: File exists\n"))
                status = 1
                continue
            shell.write_content(self._path(target), made, False, verb if unpacking else OWN_OUTPUT)
            if "k" not in flags:
                shell.remove_path(self._path(name), False)
        return "".join(out), status

    def _cmd_bzip2(self, args, shell, username, is_root):
        return self._pack("bzip2", args, shell)

    def _cmd_bunzip2(self, args, shell, username, is_root):
        return self._pack("bzip2", ["-d", *args], shell)

    def _cmd_bzcat(self, args, shell, username, is_root):
        return self._pack("bzip2", ["-dc", *args], shell)

    def _cmd_xz(self, args, shell, username, is_root):
        return self._pack("xz", args, shell)

    def _cmd_unxz(self, args, shell, username, is_root):
        return self._pack("xz", ["-d", *args], shell)

    def _cmd_xzcat(self, args, shell, username, is_root):
        return self._pack("xz", ["-dc", *args], shell)

    def _cmd_gzip(self, args, shell, username, is_root):
        flags, _values, files = self._split_flags(args)
        flags += "".join({"--decompress": "d", "--uncompress": "d", "--stdout": "c", "--to-stdout": "c", "--keep": "k",
                          "--force": "f", "--list": "l", "--test": "t", "--recursive": "r"}.get(a, "") for a in args)
        if "l" in flags:
            return self._gzip_list(files, flags)
        if "t" in flags and files:
            text, status = self._cmd_zcat(files, shell, username, is_root)
            return err(streams.only(text, streams.STDERR)), status
        if "d" in flags:
            return self._cmd_gunzip([a for a in args if a not in ("-d", "--decompress", "--uncompress")], shell, username, is_root)
        if not files or files == ["-"]:
            if self.stdin is None or self.terminal and "f" not in flags:
                return err("gzip: compressed data not written to a terminal. Use -f to force compression.\n"
                           "For help, type: gzip -h\n"), 1
            return _gzip.compress(self.stdin[:MAX_PACKED_BYTES], mtime=0).decode("utf-8", "surrogateescape"), 0
        out, status = [], 0
        if "r" in flags:
            files = [label for name in files[:32] for label, _path, entry, _level in self._walk(self._path(name), name, 64, lambda _at: None)
                     if entry.kind == "file"][:MAX_PACKED_FILES]
        for name in files if "r" in flags else files[:32]:
            text, error = self._open("gzip", name)
            if error:
                directory = error.endswith("Is a directory")
                out.append(err(error + (" -- ignored\n" if directory else "\n")))
                status = max(status, 2 if directory else 1)
                continue
            if name.endswith((".gz", ".tgz")) and "c" not in flags:
                out.append(err(f"gzip: {name} already has {'.gz' if name.endswith('.gz') else '.tgz'} suffix -- unchanged\n"))
                status = 2
                continue
            packed = _gzip.compress(text.encode("utf-8", "surrogateescape")[:MAX_PACKED_BYTES], mtime=0)
            if "c" in flags:
                out.append(packed.decode("utf-8", "surrogateescape"))
                continue
            if self.fs.exists(self._path(name + ".gz")) and "f" not in flags:
                out.append(err(f"gzip: {name}.gz already exists;\tnot overwritten\n"))
                status = 2
                continue
            shell.write_content(self._path(name + ".gz"), packed, False, OWN_OUTPUT)
            if "k" not in flags:
                shell.remove_path(self._path(name), False)
        return "".join(out), status


    def _gzip_list(self, files: list[str], flags: str) -> tuple[Optional[str], int]:
        """``gzip -l``: what is in it, going by its last eight bytes."""
        out, status, rows = [], 0, []
        head = "         compressed        uncompressed  ratio uncompressed_name\n"
        for name in files[:64] or ["-"]:
            if name == "-":
                if self.stdin is None:
                    return None, 0
                data, when = self.stdin, self._now()
            else:
                path = self._path(name)
                if self.fs.lookup(path) is None and self.fs.lookup(path + ".gz") is not None:
                    name, path = name + ".gz", path + ".gz"
                text, error = self._open("gzip", name)
                if error:
                    out.append(err(error + (" -- ignored\n" if error.endswith("Is a directory") else "\n")))
                    status = 2 if error.endswith("Is a directory") else 1
                    continue
                data, when = text.encode("utf-8", "surrogateescape"), datetime.fromtimestamp(self.fs.lookup(path).when(), self._tz())
            if data[:2] != b"\x1f\x8b" or len(data) < 18:
                out.append(err(f"\ngzip: {'stdin' if name == '-' else name}: "
                               f"{'unexpected end of file' if len(data) < 2 else 'not in gzip format'}\n"))
                status = 1
                continue
            lead = 10 + (data.find(b"\0", 10) - 9 if data[3] & 8 else 0) + 8
            size = int.from_bytes(data[-4:], "little")
            shown = "stdout" if name == "-" else re.sub(r"\.tgz$", ".tar", re.sub(r"\.gz$", "", name))
            rows.append((len(data), size, lead))
            detail = f"defla {int.from_bytes(data[-8:-4], 'little'):08x} {when:%b %e %H:%M} " if "v" in flags else ""
            if len(rows) == 1 and "q" not in flags:
                out.append(("method  crc     date  time  " if "v" in flags else "") + head)
            out.append(f"{detail}{len(data):19d} {size:19d} {_ratio(size - (len(data) - lead), size)} {shown}\n")
        if len(rows) > 1:
            packed, whole = sum(row[0] for row in rows), sum(row[1] for row in rows)
            out.append(f"{' ' * 28 if 'v' in flags else ''}{packed:19d} {whole:19d} {_ratio(whole - (packed - rows[-1][2]), whole)} (totals)\n")
        return "".join(out), status


def _ratio(saved: int, whole: int) -> str:
    return f"{100 * saved / whole if whole else 0:5.1f}%"


def shell_contents(emulator) -> dict:
    return emulator.shell.contents


def _after_children(rows: list) -> Iterator:
    """Rows listed parents first, with each directory after its contents."""
    open_rows: list = []
    for row in rows:
        while open_rows and open_rows[-1][3] >= row[3]:
            yield open_rows.pop()
        open_rows.append(row)
    yield from reversed(open_rows)
