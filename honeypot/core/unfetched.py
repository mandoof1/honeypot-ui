"""The contents of files that were never fetched.

The engine fetches nothing, so a visitor's ``wget http://…/bot.sh`` leaves a
file with a name, a size and nothing in it. ``ls`` gave the size, ``wc -c`` and
``md5sum`` those of an empty file, ``curl -I`` another size, an archive
unpacked to nothing, and the binary for an ARM router was an x86 one.

What is made up here is the same whenever and however it is asked for, and is
as long as every tool says it is. It is not what the visitor's server has, and
somebody who compares checksums will find out; a script that only checks that
its download arrived will not. It does nothing when it is run, and it is never
recorded as something the visitor brought.
"""

from __future__ import annotations

import base64
import gzip
import io
import posixpath
import random
import re
import tarfile
import urllib.parse
import zipfile
from functools import lru_cache
from typing import NamedTuple, Optional

from honeypot.core import known_sites

#: What is in front of a name that is inside an archive.
WITHIN = "!/"

_ARCHIVE = re.compile(r"\.(tar\.gz|tgz|tar\.bz2|tbz2?|tar\.xz|txz|tar|zip|gz)(\.\d+)?$", re.I)
_SCRIPT = re.compile(r"\.(sh|bash|py|pl|txt|conf|cfg|json|service|lst|list|ini|key|pub|c|h|rb|lua|ps1|bat|vbs|js|css|xml|yml|yaml|md)(\.\d+)?$", re.I)
_PAGE = re.compile(r"\.(html?|php|aspx?|jsp|cgi)$", re.I)
_FIRST_LINE = {"sh": "#!/bin/sh", "bash": "#!/bin/bash", "py": "#!/usr/bin/env python3", "pl": "#!/usr/bin/perl"}

#: The word in a loader's file name that says which processor it is for:
#: (64 bits, little endian, machine, flags).
_PROCESSORS = {
    "x86_64": (True, True, 62, 0), "amd64": (True, True, 62, 0), "x64": (True, True, 62, 0), "x86-64": (True, True, 62, 0),
    "i386": (False, True, 3, 0), "i486": (False, True, 3, 0), "i586": (False, True, 3, 0), "i686": (False, True, 3, 0),
    "x86": (False, True, 3, 0), "x32": (False, True, 3, 0),
    "aarch64": (True, True, 183, 0), "arm64": (True, True, 183, 0), "armv8": (True, True, 183, 0),
    "armv7l": (False, True, 40, 0x05000400), "armv7": (False, True, 40, 0x05000400), "arm7": (False, True, 40, 0x05000400),
    "armv6l": (False, True, 40, 0x05000400), "armv6": (False, True, 40, 0x05000400), "arm6": (False, True, 40, 0x05000002),
    "armv5l": (False, True, 40, 0x05000002), "armv5": (False, True, 40, 0x05000002), "arm5": (False, True, 40, 0x05000002),
    "armv4l": (False, True, 40, 0x00000202), "arm4": (False, True, 40, 0x00000202), "arm": (False, True, 40, 0x00000202),
    "mipsel": (False, True, 8, 0x1007), "mpsl": (False, True, 8, 0x1007), "mips": (False, False, 8, 0x1007),
    "mips64": (True, False, 8, 0x80000007), "powerpc": (False, False, 20, 0), "ppc": (False, False, 20, 0),
    "ppc64le": (True, True, 21, 2), "sparc": (False, False, 2, 0), "spc": (False, False, 2, 0),
    "m68k": (False, False, 4, 0x01000000), "sh4": (False, True, 42, 9), "superh": (False, True, 42, 9),
    "arc": (False, True, 93, 5), "riscv64": (True, True, 243, 5), "s390x": (True, False, 22, 0),
}
_NATIVE = {62, 3}
_MACHINES = {machine for _wide, _little, machine, _flags in _PROCESSORS.values()}
_WORDS = sorted(_PROCESSORS, key=len, reverse=True)

_NGINX = (
    "<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n<style>\n    body {\n        width: 35em;\n"
    "        margin: 0 auto;\n        font-family: Tahoma, Verdana, Arial, sans-serif;\n    }\n</style>\n</head>\n<body>\n"
    "<h1>Welcome to nginx!</h1>\n<p>If you see this page, the nginx web server is successfully installed and\n"
    "working. Further configuration is required.</p>\n\n<p>For online documentation and support please refer to\n"
    "<a href=\"http://nginx.org/\">nginx.org</a>.<br/>\nCommercial support is available at\n"
    "<a href=\"http://nginx.com/\">nginx.com</a>.</p>\n\n<p><em>Thank you for using nginx.</em></p>\n</body>\n</html>\n")


class _Member(NamedTuple):
    name: str
    size: int
    mode: int


def _name(url: str, saved_as: str = "") -> str:
    """The name that says what an address holds.

    ``wget http://…/payload -O kit.tgz``: the address does not say, and the
    visitor does. ``!/go`` is a file inside the archive at the address.
    """
    if saved_as.startswith(WITHIN):
        return posixpath.basename(saved_as)
    name = posixpath.basename(urllib.parse.unquote(urllib.parse.urlsplit(url).path))
    if saved_as and kind(url) == "program" and processor(name) is None:
        return posixpath.basename(saved_as)
    return name


def processor(name: str) -> Optional[tuple[bool, bool, int, int]]:
    """The processor a file name asks for, as Mirai's ``bot.mpsl`` does."""
    words = re.split(r"[^a-z0-9]+", name.lower())
    for word in _WORDS:
        if word in words or name.lower().replace("-", "_").endswith((word, word + "_static")):
            return _PROCESSORS[word]
    return None


def runs_here(head: bytes) -> bool:
    """Whether an x86-64 kernel starts a program that begins like this."""
    if head.startswith((b"\x1f\x8b", b"PK\x03\x04", b"BZh", b"\xfd7zX")):
        return False
    if not head.startswith(b"\x7fELF") or len(head) < 20:
        return True
    machine = int.from_bytes(head[18:20], "big" if head[5] == 2 else "little")
    return machine in _NATIVE or machine not in _MACHINES


def kind(url: str, saved_as: str = "") -> str:
    """``page``, ``text``, ``archive`` or ``program``."""
    name = _name(url, saved_as)
    if not name or _PAGE.search(name):
        return "page"
    if _ARCHIVE.search(name):
        return "archive"
    return "text" if _SCRIPT.search(name) else "program"


@lru_cache(maxsize=24)
def content(seed: int, url: str, saved_as: str = "") -> bytes:
    """The bytes at an address, as far as this host is concerned."""
    what, name = kind(url, saved_as), _name(url, saved_as)
    rng = random.Random(f"{seed}:unfetched:{url}{saved_as if saved_as.startswith(WITHIN) else ''}".encode("utf-8", "surrogateescape"))
    if what == "page":
        at = urllib.parse.urlsplit(url)
        return known_sites.page(seed, (at.hostname or "").lower(), at.path, _NGINX)
    if what == "archive":
        return _packed(name, rng)
    if what == "text":
        return _text(name, rng, rng.randint(400, 6_000))
    return _program(name, rng, rng.randint(20_000, 180_000))


def size(seed: int, url: str, saved_as: str = "") -> int:
    return len(content(seed, url, saved_as))


def _text(name: str, rng: random.Random, length: int) -> bytes:
    """A script, or a list, of which nothing can be read."""
    extension = (_SCRIPT.search(name) or [None, ""])[1].lower()
    lines = [_FIRST_LINE[extension]] if extension in _FIRST_LINE else []
    mark = "# " if lines or extension in ("conf", "cfg", "service", "ini", "yml", "yaml") else ""
    made = sum(len(line) + 1 for line in lines)
    while made < length:
        line = mark + base64.b64encode(rng.randbytes(57)).decode()
        line = line[:max(1, length - made - 1)]
        lines.append(line)
        made += len(line) + 1
    return ("\n".join(lines) + "\n").encode()[:length]


def _program(name: str, rng: random.Random, length: int) -> bytes:
    """An executable's header, for the processor its name asks for."""
    wide, little, machine, flags = processor(name) or _PROCESSORS["x86_64"]
    order = "little" if little else "big"
    head = bytearray(64 if wide else 52)
    head[0:7] = b"\x7fELF" + bytes((2 if wide else 1, 1 if little else 2, 1))
    word = 8 if wide else 4
    base = 0x400000 if wide else 0x10000 if machine == 40 else 0x8048000 if machine == 3 else 0x400000

    def put(at: int, value: int, width: int) -> None:
        head[at:at + width] = value.to_bytes(width, order)

    put(16, 2, 2)
    put(18, machine, 2)
    put(20, 1, 4)
    put(24, base + rng.randrange(0x180, 0x2000, 4), word)
    put(24 + word, len(head), word)
    # Stripped: there are no section headers to look for.
    after = 24 + 3 * word
    put(after, flags, 4)
    put(after + 4, len(head), 2)
    put(after + 6, 56 if wide else 32, 2)
    put(after + 8, 3, 2)
    put(after + 10, 64 if wide else 40, 2)
    return bytes(head) + rng.randbytes(max(0, length - len(head)))


# -- archives --------------------------------------------------------------------

def _members(name: str, rng: random.Random) -> list[_Member]:
    stem = _ARCHIVE.sub("", name) or "files"
    miner = re.match(r"(xmrig-\d[\d.]*)", stem)
    top = miner[1] if miner else re.sub(r"[-_.](linux|static|x64|x86|amd64|x86_64|release|bin)\b.*$", "", stem) or stem
    program = re.split(r"[-_.]?v?\d", top)[0].strip("-_.") or top
    if miner:
        files = [_Member("xmrig", rng.randint(60_000, 90_000), 0o755), _Member("config.json", 2_563, 0o644),
                 _Member("SHA256SUMS", 150, 0o644)]
    else:
        files = [_Member(program, rng.randint(20_000, 90_000), 0o755), _Member("config.json", rng.randint(300, 2_000), 0o644)]
    return [_Member(f"{top}/{file.name}", file.size, file.mode) for file in files]


def _body(member: _Member, seed: str) -> bytes:
    rng = random.Random(f"{seed}:{member.name}".encode("utf-8", "surrogateescape"))
    if member.mode & 0o111:
        return _program(posixpath.basename(member.name), rng, member.size)
    return _text(member.name, rng, member.size)


def _packed(name: str, rng: random.Random) -> bytes:
    import bz2
    import lzma

    seed, made = str(rng.random()), 1_650_000_000 + rng.randrange(100_000_000)
    extension = _ARCHIVE.search(name)[1].lower()
    if extension == "gz":
        return gzip.compress(_program(name[:-3], rng, rng.randint(20_000, 180_000)), 6, mtime=made)
    members, buffer = _members(name, rng), io.BytesIO()
    if extension == "zip":
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for member in members:
                entry = zipfile.ZipInfo(member.name, (2024, 1 + made % 12, 1 + made % 28, 9, 30, 0))
                entry.external_attr, entry.compress_type = (0o100000 | member.mode) << 16, zipfile.ZIP_DEFLATED
                archive.writestr(entry, _body(member, seed))
        return buffer.getvalue()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        folder = tarfile.TarInfo(posixpath.dirname(members[0].name))
        folder.type, folder.mode, folder.mtime = tarfile.DIRTYPE, 0o755, made
        archive.addfile(folder)
        for member in members:
            entry = tarfile.TarInfo(member.name)
            entry.size, entry.mode, entry.mtime = member.size, member.mode, made
            archive.addfile(entry, io.BytesIO(_body(member, seed)))
    data = buffer.getvalue()
    if extension in ("tar.gz", "tgz"):
        return gzip.compress(data, 6, mtime=made)
    if extension in ("tar.bz2", "tbz", "tbz2"):
        return bz2.compress(data)
    return lzma.compress(data, preset=0) if extension in ("tar.xz", "txz") else data
