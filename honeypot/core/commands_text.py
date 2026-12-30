"""The remaining text and byte tools of a stock server.

``which od`` used to answer ``/usr/bin/od`` and ``od`` then answered ``command
not found``: seventy-odd programs were on the PATH and did not exist. The
ones here are those with an input to work on. Their output was compared with
the real programs of the same Ubuntu release.
"""

from __future__ import annotations

import base64
import difflib
import hashlib
import posixpath
import random
import re
import zlib
from datetime import datetime
from typing import Optional

from honeypot.core import mini_openssl, unix_crypt
from honeypot.core.commands_files import to_bytes, to_text
from honeypot.core.streams import err
from honeypot.core.textfilters import join_lines, split_lines

#: Bytes one dump command formats, and lines ``diff`` compares.
MAX_DUMP_BYTES = 64 * 1024
MAX_DIFF_LINES = 600

_C_NAMES = {0: "\\0", 7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r"}
_CRYPT_LETTERS = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _cksum_entry(value: int) -> int:
    value <<= 24
    for _bit in range(8):
        value = ((value << 1) ^ 0x04C11DB7 if value & 0x80000000 else value << 1) & 0xFFFFFFFF
    return value


_CKSUM = [_cksum_entry(value) for value in range(256)]


def _count(text: str, default: int = 0) -> int:
    """A size as these tools read one: 16, 0x10, 1k."""
    match = re.fullmatch(r"\+?(0[xX][0-9a-fA-F]{1,12}|\d{1,12})([bkKmM]?)", text or "")
    if not match:
        return default
    return int(match.group(1), 0 if match.group(1)[:2] in ("0x", "0X") else 10) * {
        "": 1, "b": 512, "k": 1024, "K": 1024, "m": 1 << 20, "M": 1 << 20,
    }[match.group(2)]


def _printable(chunk: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)


class TextCommands:
    """Mixin: see the module docstring."""

    def _data(self, verb: str, files: list[str], most: int = MAX_DUMP_BYTES) -> tuple[Optional[bytes], list[str]]:
        """The bytes of every input run together, and the errors."""
        inputs, errors = self._inputs(verb, files)
        if not inputs and not errors:
            return None, []
        return b"".join(to_bytes(text) for _name, text in inputs)[:most], errors

    # -- dumps -------------------------------------------------------------

    def _cmd_od(self, args, shell, username, is_root):
        base, kinds, skip, limit, everything, files = "o", [], 0, None, False, []
        width, position = 16, 0
        short = {"a": "a", "b": "o1", "c": "c", "d": "u2", "o": "o2", "x": "x2", "i": "d4", "l": "d8", "s": "d2", "f": "f4"}
        while position < len(args):
            arg = args[position]
            position += 1
            if arg.startswith("--") and "=" in arg:
                name, _equals, value = arg.partition("=")
                arg = {"--format": "-t", "--address-radix": "-A", "--read-bytes": "-N", "--skip-bytes": "-j",
                       "--width": "-w"}.get(name, "-v") + value
            if not arg.startswith("-") or arg == "-":
                files.append(arg)
                continue
            letters = arg[1:]
            while letters:
                letter, letters = letters[0], letters[1:]
                if letter in "tANjwS":
                    if not letters and letter != "w" and position < len(args):
                        letters = args[position]
                        position += 1
                    if letter == "t":
                        kinds += re.findall(r"[acdfoux](?:[1248CSILFD])?z?", letters)
                    elif letter == "A":
                        base = letters[:1]
                    elif letter == "N":
                        limit = _count(letters)
                    elif letter == "j":
                        skip = _count(letters)
                    elif letter == "w":
                        width = max(1, min(_count(letters, 32), 256))
                    letters = ""
                elif letter == "v":
                    everything = True
                elif letter in short:
                    kinds.append(short[letter])
                else:
                    return err(f"od: invalid option -- '{letter}'\nTry 'od --help' for more information.\n"), 1
        data, errors = self._data("od", files)
        if data is None:
            return None, 0
        if errors and not data:
            return err(errors), 1
        data = data[skip:][:limit]
        out, before, starred = [], None, False
        formats = [self._od_format(kind) for kind in kinds or ["o2"]]
        # Columns line up under the widest format for the same bytes.
        per_byte = max(cell / size for size, cell, _show, _tail in formats)
        for start in range(0, len(data), width):
            chunk = data[start:start + width]
            if chunk == before and len(chunk) == width and not everything:
                if not starred:
                    out.append("*")
                starred = True
                continue
            before, starred = chunk, False
            for index, (size, cell, show, tail) in enumerate(formats):
                cells = "".join(
                    " " * (round(per_byte * size) - cell) + show(chunk[i:i + size].ljust(size, b"\0")).rjust(cell)
                    for i in range(0, len(chunk), size)
                )
                if tail:
                    cells += " " * (round(per_byte * width) - len(cells)) + "  >" + _printable(chunk) + "<"
                out.append((self._od_address(start + skip, base) if index == 0 else
                            " " * len(self._od_address(0, base))) + cells)
        end = self._od_address(skip + len(data), base)
        return join_lines(out + ([end] if end else [])) + err(errors), 1 if errors else 0

    @staticmethod
    def _od_address(value: int, base: str) -> str:
        return {"n": "", "d": f"{value:07d}", "x": f"{value:06x}"}.get(base, f"{value:07o}")

    @staticmethod
    def _od_format(kind: str):
        """(bytes per item, cell width, how to show one, whether text follows)."""
        letter, rest = kind[0], kind[1:].rstrip("z")
        size = {"C": 1, "S": 2, "I": 4, "L": 8, "F": 4, "D": 8, "": 1 if letter in "ac" else 4}.get(rest) or int(rest)
        tail = kind.endswith("z")
        if letter == "c":
            return 1, 4, lambda b: _C_NAMES.get(b[0]) or (chr(b[0]) if 32 <= b[0] < 127 else f"{b[0]:03o}"), tail
        if letter == "a":
            names = ("nul soh stx etx eot enq ack bel bs ht nl vt ff cr so si dle dc1 dc2 dc3 dc4 nak syn etb "
                     "can em sub esc fs gs rs us sp").split() + [chr(i) for i in range(33, 127)] + ["del"]
            return 1, 4, lambda b: names[b[0] & 127], tail
        if letter == "x":
            return size, size * 2 + 1, lambda b: f"{int.from_bytes(b, 'little'):0{size * 2}x}", tail
        if letter == "o":
            digits = {1: 3, 2: 6, 4: 11, 8: 22}[size]
            return size, digits + 1, lambda b: f"{int.from_bytes(b, 'little'):0{digits}o}", tail
        signed = letter == "d"
        cell = ({1: 5, 2: 7, 4: 12, 8: 21} if signed else {1: 4, 2: 6, 4: 11, 8: 21})[size]
        return size, cell, lambda b: str(int.from_bytes(b, "little", signed=signed)), tail

    def _cmd_xxd(self, args, shell, username, is_root):
        flags, values, files = self._split_flags(args, "lscgo")
        if "h" in flags or "v" in flags:
            return self._recorded_text("xxd", "-h"), 1
        if "r" in flags:
            data, errors = self._data("xxd", files[:1])
            if data is None:
                return None, 0
            text = to_text(data)
            if "p" in flags:
                digits = re.sub(r"[^0-9a-fA-F]", "", text)
                return to_text(bytes.fromhex(digits[: len(digits) // 2 * 2])) + err(errors), 0
            out = bytearray()
            for line in split_lines(text):
                match = re.match(r"\s*([0-9a-fA-F]+):?((?:\s?[0-9a-fA-F]{2,8})+)", line)
                if match and int(match.group(1)[:8], 16) <= MAX_DUMP_BYTES:
                    start = int(match.group(1)[:8], 16)
                    chunk = bytes.fromhex(re.sub(r"\s", "", match.group(2))[:64].ljust(2, "0"))
                    out[len(out):] = b"\0" * (start - len(out))
                    out[start:start + len(chunk)] = chunk
            return to_text(bytes(out)) + err(errors), 0
        data, errors = self._data("xxd", files[:1])
        if data is None:
            return None, 0
        if errors:
            return err(errors), 2
        skip = _count(values.get("s", "0"))
        data = data[skip:][:_count(values["l"]) if "l" in values else None]
        if "p" in flags:
            width = _count(values.get("c", ""), 30) or 30
            return join_lines([data[i:i + width].hex() for i in range(0, len(data), width)]), 0
        if "i" in flags:
            name = re.sub(r"\W", "_", files[0]) if files else ""
            rows = [", ".join(f"0x{b:02x}" for b in data[i:i + 12]) for i in range(0, len(data), 12)]
            body = "  " + ",\n  ".join(rows) + "\n"
            if not name:
                return body, 0
            return f"unsigned char {name}[] = {{\n{body}}};\nunsigned int {name}_len = {len(data)};\n", 0
        binary = "b" in flags
        width = max(1, min(_count(values.get("c", ""), 6 if binary else 16), 256))
        group = _count(values.get("g", ""), 1 if binary else 2) or width
        letters = 8 if binary else 2
        full = width * letters + (width + group - 1) // group - 1
        out = []
        for start in range(0, len(data), width):
            chunk = data[start:start + width]
            cells = [f"{b:08b}" if binary else f"{b:02X}" if "u" in flags else f"{b:02x}" for b in chunk]
            text = " ".join("".join(cells[i:i + group]) for i in range(0, len(cells), group))
            out.append(f"{start + skip:08x}: {text.ljust(full)}  {_printable(chunk)}")
        return join_lines(out), 0

    def _cmd_hexdump(self, args, shell, username, is_root):
        flags, values, files = self._split_flags(args, "nsef")
        data, errors = self._data("hexdump", files)
        if data is None:
            return None, 0
        skip = _count(values.get("s", "0"))
        data = data[skip:][:_count(values["n"]) if "n" in values else None]
        if "e" in values:
            # The one form scripts use: '16/1 "%02x"' and its relatives.
            match = re.search(r'%[.0]?(\d*)([xXcdou])([^"%]*)"', values["e"])
            if match:
                size, kind, after = match.group(1), match.group(2), match.group(3).replace("\\n", "\n")
                shown = "".join(f"{b:0{size or 1}{kind if kind in 'xXdo' else 'd'}}{after}" if kind != "c" else chr(b)
                                for b in data)
                # A last, short round is filled up with blanks.
                times = int((re.match(r"\s*(\d{1,4})/", values["e"]) or [0, "1"])[1]) or 1
                return shown + " " * (int(size or 0) * (-len(data) % times)) + err(errors), 0
        canonical = "C" in flags
        out, before, starred = [], None, False
        for start in range(0, len(data), 16):
            chunk = data[start:start + 16]
            if chunk == before and len(chunk) == 16 and "v" not in flags:
                if not starred:
                    out.append("*")
                starred = True
                continue
            before, starred = chunk, False
            if canonical:
                cells = " ".join(chunk[:8].hex(" ").split()).ljust(23) + "  " + chunk[8:].hex(" ").ljust(23)
                out.append(f"{start + skip:08x}  {cells}  |{_printable(chunk)}|")
            else:
                words = [f"{int.from_bytes(chunk[i:i + 2].ljust(2, bytes(1)), 'little'):04x}" for i in range(0, len(chunk), 2)]
                out.append(f"{start + skip:07x} " + " ".join(words).ljust(39))
        if data:
            out.append(f"{skip + len(data):0{8 if canonical else 7}x}")
        return join_lines(out) + err(errors), 1 if errors else 0

    _cmd_hd = lambda self, args, *rest: self._cmd_hexdump(["-C", *args], *rest)

    # -- comparing ---------------------------------------------------------

    def _two(self, verb: str, files: list[str]):
        """The two inputs of a comparison, or the error that stopped it."""
        if len(files) < 2:
            tail = f"{verb}: Try '{verb} --help' for more information." if verb in ("diff", "cmp") else (
                f"Try '{verb} --help' for more information.")
            if verb in ("diff", "cmp"):
                return None, f"{verb}: missing operand after '{files[0] if files else verb}'\n{tail}\n"
            return None, f"{verb}: missing operand{' after ‘' + files[0] + '’' if files else ''}\n{tail}\n"
        texts, errors = [], []
        for name in files[:2]:
            if name == "-":
                texts.append(self._stdin_text() or "")
                continue
            text, error = self._open(verb, name)
            texts.append(text or "")
            if error:
                errors.append(error)
        return (None, "".join(e + "\n" for e in errors)) if errors else (texts, "")

    def _cmd_cmp(self, args, shell, username, is_root):
        flags, _values, files = self._split_flags(args, "in")
        if len(files) == 1:
            files.append("-")
        pair, error = self._two("cmp", files)
        if pair is None:
            return err(error), 2
        a, b = (to_bytes(text) for text in pair)
        if a == b:
            return "", 0
        shared = min(len(a), len(b))
        first = next((i for i in range(shared) if a[i] != b[i]), None)
        if "s" in flags:
            return "", 1
        if "l" in flags:
            rows = [f"{i + 1} {a[i]:3o} {b[i]:3o}" for i in range(shared) if a[i] != b[i]][:4096]
            return join_lines(rows), 1
        if first is None:
            shorter = files[0] if len(a) < len(b) else files[1]
            data = a if len(a) < len(b) else b
            where = f"after byte {shared}, " + ("in " if not data.endswith(b"\n") else "") + f"line {data.count(10) + (0 if data.endswith(bytes([10])) else 1)}"
            return err(f"cmp: EOF on {shorter} {where if shared else 'which is empty'}\n"), 1
        return f"{files[0]} {files[1]} differ: byte {first + 1}, line {a[:first].count(10) + 1}\n", 1

    def _cmd_diff(self, args, shell, username, is_root):
        flags, _values, files = self._split_flags([a for a in args if a not in ("-N", "-r")], "U")
        pair, error = self._two("diff", files)
        if pair is None:
            return err(error), 2
        if pair[0] == pair[1]:
            return (f"Files {files[0]} and {files[1]} are identical\n" if "s" in flags else ""), 0
        if "q" in flags or "--brief" in args:
            return f"Files {files[0]} and {files[1]} differ\n", 1
        if "\0" in pair[0] or "\0" in pair[1]:
            return f"Binary files {files[0]} and {files[1]} differ\n", 1
        a, b = (split_lines(text)[:MAX_DIFF_LINES] for text in pair)
        # A last line without its newline differs from the same one with it.
        for lines, text in ((a, pair[0]), (b, pair[1])):
            if text and not text.endswith("\n") and lines:
                lines[-1] += "\n\\ No newline at end of file"
        if "u" in flags or "-U" in args:
            stamps = [self._diff_stamp(name) for name in files[:2]]
            lines = list(difflib.unified_diff(a, b, files[0], files[1], *stamps, lineterm=""))
            return join_lines(lines), 1
        out = []
        for kind, a1, a2, b1, b2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
            if kind == "equal":
                continue
            left = f"{a1 + 1},{a2}" if a2 - a1 > 1 else str(a2 if kind == "insert" else a1 + 1)
            right = f"{b1 + 1},{b2}" if b2 - b1 > 1 else str(b2 if kind == "delete" else b1 + 1)
            out.append(left + {"replace": "c", "delete": "d", "insert": "a"}[kind] + right)
            out.extend("< " + line for line in a[a1:a2])
            if kind == "replace":
                out.append("---")
            out.extend("> " + line for line in b[b1:b2])
        return join_lines(out), 1

    def _diff_stamp(self, name: str) -> str:
        entry = self.fs.lookup(self._path(name)) if name != "-" else None
        moment = datetime.fromtimestamp(entry.mtime if entry else self.identity.boot_time, self._tz())
        return moment.strftime("%Y-%m-%d %H:%M:%S.") + f"{int((entry.mtime if entry else 0) * 1e9) % 10**9:09d}" + moment.strftime(" %z")

    def _cmd_comm(self, args, shell, username, is_root):
        flags, _values, files = self._split_flags(args)
        pair, error = self._two("comm", files)
        if pair is None:
            return err(error), 1
        a, b = (split_lines(text) for text in pair)
        hidden, out, i, j = set(flags) & set("123"), [], 0, 0
        while i < len(a) or j < len(b):
            if j >= len(b) or (i < len(a) and a[i] < b[j]):
                column, line, i = "1", a[i], i + 1
            elif i >= len(a) or b[j] < a[i]:
                column, line, j = "2", b[j], j + 1
            else:
                column, line, i, j = "3", a[i], i + 1, j + 1
            if column not in hidden:
                out.append("\t" * sum(c < column and c not in hidden for c in "12") + line)
        return join_lines(out), 0

    # -- rearranging -------------------------------------------------------

    def _cmd_paste(self, args, shell, username, is_root):
        flags, values, files = self._split_flags(args, "d")
        delimiters = [{"\\n": "\n", "\\t": "\t", "\\0": "", "\\\\": "\\"}.get(d, d)
                      for d in re.findall(r"\\.|.", values.get("d", "\t"), re.S)] or [""]
        columns, errors = [], []
        shared = split_lines(self._stdin_text() or "")
        dashes = files.count("-")
        for name in files or ["-"]:
            if name == "-":
                start = sum(1 for _c, dash in columns if dash)
                columns.append((shared[start::max(1, dashes)] if "s" not in flags else shared, True))
                continue
            text, error = self._open("paste", name)
            if error:
                return err(error + "\n"), 1
            columns.append((split_lines(text), False))
        rows = [c for c, _dash in columns] if "s" in flags else [
            [column[i] if i < len(column) else "" for column, _dash in columns]
            for i in range(max((len(c) for c, _dash in columns), default=0))
        ]
        out = []
        for row in rows:
            out.append("".join(cell + (delimiters[i % len(delimiters)] if i < len(row) - 1 else "")
                               for i, cell in enumerate(row)))
        return join_lines(out) + err(errors), 0

    def _cmd_join(self, args, shell, username, is_root):
        _flags, values, files = self._split_flags(args, "t12jaeov")
        pair, error = self._two("join", files)
        if pair is None:
            return err(error), 1
        separator = values.get("t")
        first = max(1, _count(values.get("1", values.get("j", "1")), 1)) - 1
        second = max(1, _count(values.get("2", values.get("j", "1")), 1)) - 1
        index: dict[str, list[list[str]]] = {}
        for line in split_lines(pair[1]):
            fields = line.split(separator)
            if second < len(fields):
                index.setdefault(fields[second], []).append(fields[:second] + fields[second + 1:])
        out = []
        for line in split_lines(pair[0]):
            fields = line.split(separator)
            for other in index.get(fields[first], ()) if first < len(fields) else ():
                out.append((separator or " ").join([fields[first], *fields[:first], *fields[first + 1:], *other]))
                if len(out) >= 5000:
                    return join_lines(out), 0
        return join_lines(out), 0

    def _cmd_fold(self, args, shell, username, is_root):
        flags, values, files = self._split_flags([re.sub(r"^-(\d+)$", r"-w\1", a) for a in args], "w")
        lines, errors = self._lines_of("fold", files) if files else (
            None if self.stdin is None else split_lines(self._stdin_text() or ""), [])
        if lines is None:
            return None, 0
        width, out = max(1, _count(values.get("w", "80"), 80)), []
        for line in lines:
            while len(line) > width:
                cut = line.rfind(" ", 0, width) + 1 if "s" in flags else 0
                out.append(line[:cut or width])
                line = line[cut or width:]
            out.append(line)
        return join_lines(out) + err(errors), 1 if errors else 0

    def _cmd_expand(self, args, shell, username, is_root):
        _flags, values, files = self._split_flags(args, "t")
        lines, errors = self._lines_of("expand", files)
        if lines is None:
            return None, 0
        return join_lines([line.expandtabs(max(1, min(_count(values.get("t", "8"), 8), 64))) for line in lines]) + err(errors), 0

    def _cmd_unexpand(self, args, shell, username, is_root):
        return self._cmd_cat([a for a in args if not a.startswith("-")], shell, username, is_root)

    def _cmd_shuf(self, args, shell, username, is_root):
        flags, values, files = self._split_flags(args, "nio")
        if "i" in values:
            low, _dash, high = values["i"].partition("-")
            low, high = _count(low), _count(high)
            if high < low:
                return err(f"shuf: invalid input range: ‘{values['i']}’\n"), 1
            wanted = min(_count(values.get("n", "4096"), 4096), 4096, high - low + 1)
            return join_lines([str(low + i) for i in random.sample(range(high - low + 1), wanted)]), 0
        if "e" in flags:
            lines, errors = files, []
        else:
            lines, errors = self._lines_of("shuf", files)
        if lines is None:
            return None, 0
        lines = random.sample(lines, len(lines))
        return join_lines(lines[:_count(values["n"])] if "n" in values else lines) + err(errors), 1 if errors else 0

    def _cmd_tsort(self, args, shell, username, is_root):
        lines, errors = self._lines_of("tsort", [a for a in args if not a.startswith("-")])
        if lines is None:
            return None, 0
        seen: dict[str, None] = {}
        words = " ".join(lines).split()
        after: dict[str, set[str]] = {}
        for a, b in zip(words[::2], words[1::2]):
            seen.setdefault(a), seen.setdefault(b)
            if a != b:
                after.setdefault(b, set()).add(a)
        out = []
        while len(out) < len(seen) and len(out) < 2000:
            ready = [w for w in seen if w not in out and not (after.get(w, set()) - set(out))]
            if not ready:
                break
            out.extend(ready)
        return join_lines(out) + err(errors), 0

    def _cmd_yes(self, args, shell, username, is_root):
        # Endless; what follows it in a pipeline takes what it wants.
        line = " ".join(args) or "y"
        return (line + "\n") * min(2000, 16384 // (len(line) + 1) + 1), 0 if self.terminal else 141

    def _cmd_column(self, args, shell, username, is_root):
        flags, values, files = self._split_flags(args, "scoN")
        lines, errors = self._lines_of("column", files)
        if lines is None:
            return None, 0
        if "t" not in flags:
            return join_lines(lines) + err(errors), 0
        rows = [line.split(values.get("s")) for line in lines if line.strip()]
        widths = [max((len(row[i]) for row in rows if i < len(row)), default=0) for i in range(max(map(len, rows), default=0))]
        gap = values.get("o", "  ")
        return join_lines([gap.join(cell if i == len(row) - 1 else cell.ljust(widths[i]) for i, cell in enumerate(row))
                           for row in rows]) + err(errors), 0

    def _cmd_factor(self, args, shell, username, is_root):
        out, status = [], 0
        for word in (args or (self._stdin_text() or "").split())[:16]:
            if not re.fullmatch(r"\d{1,10}", word):
                out.append(err(f"factor: ‘{word}’ is not a valid positive integer\n"))
                status = 1
                continue
            number, factors, divisor = int(word), [], 2
            while divisor * divisor <= number:
                while number % divisor == 0:
                    factors.append(divisor)
                    number //= divisor
                divisor += 1 if divisor == 2 else 2
            out.append(f"{int(word)}:" + "".join(f" {f}" for f in factors + ([number] if number > 1 else [])) + "\n")
        return "".join(out), status

    def _cmd_iconv(self, args, shell, username, is_root):
        return self._cmd_cat([a for a in args if not a.startswith("-") and not re.fullmatch(r"(?i)(utf|iso|us|ascii|latin|cp|windows).*", a)],
                             shell, username, is_root)

    # -- packing and sums --------------------------------------------------

    def _cmd_zcat(self, args, shell, username, is_root):
        files = [a for a in args if not a.startswith("-")]
        if not files and self.stdin is None:
            return err("gzip: compressed data not read from a terminal. Use -f to force decompression.\n"
                       "For help, type: gzip -h\n"), 1
        out, status = [], 0
        for name in files or ["-"]:
            if name == "-":
                data = self.stdin or b""
            else:
                text, error = self._open("gzip", name)
                if error and self.fs.exists(self._path(name + ".gz")):
                    text, error = self._open("gzip", name + ".gz")
                if error:
                    out.append(err(error.replace(": No such", ".gz: No such") + "\n"))
                    status = 1
                    continue
                data = to_bytes(text)
            try:
                out.append(to_text(zlib.decompressobj(47).decompress(data, 1 << 20)))
            except zlib.error:
                out.append(err(f"\ngzip: {'stdin' if name == '-' else name}: "
                               + ("unexpected end of file" if not data else "not in gzip format") + "\n"))
                status = 1
        return "".join(out), status

    def _cmd_cksum(self, args, shell, username, is_root):
        inputs, errors = self._inputs("cksum", args)
        if not inputs and not errors:
            return None, 0
        out = []
        for name, text in inputs:
            data = to_bytes(text)[:MAX_DUMP_BYTES]
            total, length = 0, len(data)
            tail = bytearray()
            while length:
                tail.append(length & 0xFF)
                length >>= 8
            for byte in data + bytes(tail):
                total = ((total << 8) & 0xFFFFFFFF) ^ _CKSUM[(total >> 24) ^ byte]
            out.append(f"{total ^ 0xFFFFFFFF} {len(data)}" + (f" {name}" if name != "-" else ""))
        return join_lines(out) + err(errors), 1 if errors else 0

    def _cmd_openssl(self, args, shell, username, is_root):
        """The parts of openssl loaders use: decoding, hashing, making passwords."""
        verb, rest = (args[0], args[1:]) if args else ("", [])
        flags = [a for a in rest if a.startswith("-")]
        values = {flag: rest[i + 1] for i, flag in enumerate(rest) if flag.startswith("-") and i + 1 < len(rest)}
        operands = [a for i, a in enumerate(rest) if not a.startswith("-")
                    and (i == 0 or rest[i - 1] not in ("-in", "-out", "-salt", "-k", "-pass", "-K", "-iv", "-md"))]
        if not verb:
            return ("OpenSSL> ", 0) if self.stdin is None else ("", 0)
        if verb == "version":
            return "OpenSSL 1.1.1f  31 Mar 2020\n", 0

        def data_of() -> tuple[Optional[bytes], str]:
            name = values.get("-in") or (operands[0] if operands and verb not in ("enc", "base64", "passwd") else "")
            if not name:
                return self.stdin, ""
            text, error = self._open("openssl", name)
            if error:
                reason = error.rsplit(": ", 1)[1]
                return None, (f"Can't open {name} for reading, {reason}\n"
                              f"139824563377472:error:02001002:system library:fopen:{reason}:../crypto/bio/bss_file.c:69:fopen('{name}','rb')\n"
                              "139824563377472:error:2006D080:BIO routines:BIO_new_file:no such file:../crypto/bio/bss_file.c:76:\n")
            return to_bytes(text), ""

        if verb in ("enc", "base64") or mini_openssl.names_cipher(verb):
            def read(name: str) -> tuple[Optional[bytes], str]:
                held = values.get("-in")
                values["-in"] = name
                try:
                    return data_of()
                finally:
                    values.pop("-in") if held is None else values.update({"-in": held})

            lead = [] if verb == "enc" else ["-" + verb]
            result, said, status, target = mini_openssl.enc(lead + rest, self.stdin, read, self._env(shell, username, is_root))
            if result is None:
                return None, status
            if target:
                self.shell.write_content(self._path(target), result, False, "openssl")
                return err(said), status
            return err(said) + to_text(result), status
        if verb == "rand":
            count = min(_count(operands[-1] if operands else rest[-1] if rest else "", 0), 4096)
            data = random.randbytes(count)
            if "-hex" in flags:
                return data.hex() + "\n", 0
            if "-base64" in flags:
                text = base64.b64encode(data).decode()
                return join_lines([text[i:i + 64] for i in range(0, len(text), 64)]), 0
            return to_text(data), 0
        if verb == "passwd":
            words = operands or (self._stdin_text() or "").split("\n")[:1]
            kind = next((f[1] for f in flags if f in ("-1", "-5", "-6")), "apr1" if "-apr1" in flags else "")
            out = []
            for word in words[:16]:
                salt = values.get("-salt") or "".join(random.choices(_CRYPT_LETTERS, k=16 if kind in ("5", "6") else 8))
                if kind:
                    out.append(unix_crypt.crypt(word, salt, kind))
                    continue
                digest = hashlib.sha512(f"{salt}${word}".encode("utf-8", "replace")).digest()
                out.append(salt[:2] + "".join(_CRYPT_LETTERS[b & 63] for b in digest[:11]))
            return join_lines(out), 0
        name = next((f[1:] for f in flags if f[1:] in ("md5", "sha1", "sha256", "sha512", "sha224", "sha384")), None)
        if verb == "dgst" or verb in ("md5", "sha1", "sha256", "sha512", "sha224", "sha384"):
            data, error = data_of()
            if error:
                return err(error), 1
            if data is None:
                return None, 0
            algorithm = name or (verb if verb != "dgst" else "sha256")
            source = operands[0] if operands else "stdin"
            digest = hashlib.new(algorithm, data).hexdigest()
            if "-r" in flags:
                return f"{digest} *{source}\n", 0
            return f"{algorithm.upper()}({source})= {digest}\n" if operands else f"(stdin)= {digest}\n", 0
        if verb in ("help", "list", "ciphers", "genrsa", "req", "x509", "s_client", "speed", "rsa", "pkcs12"):
            return "", 0
        return err(f"Invalid command '{verb}'; type \"help\" for a list.\n"), 1

    def _cmd_mktemp(self, args, shell, username, is_root):
        flags, values, operands = self._split_flags(args, "p")
        template = operands[0] if operands else "tmp.XXXXXXXXXX"
        holes = len(template) - len(template.rstrip("X"))
        if holes < 3:
            return err(f"mktemp: too few X's in template ‘{template}’\n"), 1
        if not operands or "t" in flags or "p" in values or any(a.startswith("--tmpdir") for a in args):
            template = posixpath.join(values.get("p") or "/tmp", template)
        name = template[:len(template) - holes] + "".join(random.choices(_CRYPT_LETTERS[2:], k=holes))
        path = self._path(name)
        if not self.fs.is_dir(posixpath.dirname(path)):
            kind = "directory" if "d" in flags else "file"
            return err(f"mktemp: failed to create {kind} via template ‘{template}’: No such file or directory\n"), 1
        if "u" not in flags:
            if "d" in flags:
                self._cmd_mkdir([path], shell, username, is_root)
            else:
                self._cmd_touch([path], shell, username, is_root)
        return name + "\n", 0
