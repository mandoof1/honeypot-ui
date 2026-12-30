"""What the programs of a stock Ubuntu 20.04 server say about themselves.

``--help``, ``--version`` and the usage a program prints when run with
nothing to do, recorded from the release this host claims to run. Recording
is what makes them right: these texts are long, dull and exact, and a tool
that lists itself in ``/usr/bin`` but does not know its own options is a
quicker giveaway than one that is missing.

The second table is Ubuntu's own index of which package provides a command,
from the ``command-not-found`` package. An interactive bash there does not
say ``-bash: gcc: command not found``; it says which package to install.

Both files are read on first use, and :data:`honeypot/core/recorded/README.md`
says how they were made.
"""

from __future__ import annotations

import bisect
import gzip
import json
import logging
import re
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple, Optional

from honeypot.core.streams import err

logger = logging.getLogger("honeypot.program_texts")

_DATA = Path(__file__).parent / "recorded"
_SPELLING = "abcdefghijklmnopqrstuvwxyz-_0123456789"
#: Alternatives printed before Ubuntu's tool gives a number instead.
MAX_ALTERNATIVES = 15


def _as_served(text: str) -> str:
    """With the build of OpenSSH that the SSH banner names.

    The recordings come from a later one, and ``dpkg -l openssh-server``
    has to agree with what the port said a moment ago.
    """
    from honeypot.adaptive.ssh_profile import get_profile
    from honeypot.core.config import config

    build = re.search(r"Ubuntu-(4ubuntu0\.\d+)", get_profile(config.ssh_profile).banner)
    return re.sub(r"(8\.2p1(?: Ubuntu)?-)4ubuntu0\.\d+", rf"\g<1>{build.group(1)}", text) if build else text


@lru_cache(maxsize=1)
def _texts() -> dict[str, dict[str, list]]:
    try:
        with gzip.open(_DATA / "program_texts.json.gz", "rt", encoding="utf-8") as handle:
            known = json.loads(_as_served(handle.read()))
    except (OSError, ValueError):
        logger.warning("No recorded program texts; --help and --version will be silent")
        known = {}
    from honeypot.core.package_files import service_texts

    return {**service_texts(), **known}


@lru_cache(maxsize=1)
def _libraries() -> dict[str, list[int]]:
    try:
        with gzip.open(_DATA / "libraries.json.gz", "rt", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        logger.warning("No recorded library lists; ldd finds nothing dynamic")
        return {"": []}


def libraries(path: str) -> Optional[list[str]]:
    """What ``ldd`` lists for a program here, less the addresses."""
    table = _libraries()
    found = table.get(path) or table.get(path.replace("/bin/", "/usr/bin/", 1)) or table.get(path.replace("/sbin/", "/usr/sbin/", 1))
    return [table[""][index] for index in found] if found else None


def recorded(program: str, argument: str = "") -> Optional[tuple[str, int]]:
    """(marked output, exit status) of ``program argument``, if it is known."""
    found = _texts().get(program, {}).get(argument)
    if found is None:
        return None
    status, out, error = found
    return out + err(error), status


def said_exactly(program: str, arguments: list[str]) -> Optional[tuple[str, int]]:
    """What a real host says to these very words, for the ones recorded.

    They are mistakes and missing operands, whose answer is the program's and
    not the machine's; see ``tools/real_attacks/invocations.txt``.
    """
    texts = _texts().get(program)
    return recorded(program, "=" + " ".join(arguments)) if texts and len(arguments) < 8 else None


class Program(NamedTuple):
    path: str
    size: int
    mode: int
    #: Where it points, when it is a symbolic link.
    target: str


@lru_cache(maxsize=1)
def stock_programs() -> tuple[Program, ...]:
    """Everything in the binary directories of a stock server."""
    found = []
    try:
        with gzip.open(_DATA / "stock_programs.txt.gz", "rt", encoding="utf-8") as handle:
            for line in handle:
                path, _tab, rest = line.rstrip("\n").partition("\t")
                if rest.startswith(">"):
                    found.append(Program("/" + path, len(rest) - 1, 0o777, rest[1:]))
                else:
                    size, mode, _kind = rest.split("\t")
                    found.append(Program("/" + path, int(size), int(mode, 8), ""))
    except (OSError, ValueError):
        logger.warning("No list of stock programs; only those emulated are listed")
    return tuple(found)


def stock_files() -> dict[str, list]:
    """The directories and configuration of a stock server.

    ``["l", target]``, ``["d", mode]`` or ``["f", mode, mtime, size, text?]``
    by path. Not kept: the tree built from it is.
    """
    try:
        with gzip.open(_DATA / "stock_files.json.gz", "rt", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        logger.warning("No recorded files; the filesystem will look bare")
        return {}


@lru_cache(maxsize=1)
def dpkg_status() -> str:
    """The package database of a stock server, as dpkg keeps it."""
    try:
        with gzip.open(_DATA / "dpkg_status.gz", "rt", encoding="utf-8") as handle:
            return _as_served(handle.read())
    except OSError:
        logger.warning("No package database; dpkg will list only the services")
        return ""


class Package(NamedTuple):
    name: str
    version: str
    component: str


@lru_cache(maxsize=1)
def _index() -> list[bytes]:
    """Lines of ``command\\tpackage version component…``, sorted."""
    try:
        with gzip.open(_DATA / "command_not_found.txt.gz", "rb") as handle:
            return handle.read().splitlines()
    except OSError:
        logger.warning("No package index; unknown commands get the short answer")
        return []


@lru_cache(maxsize=512)
def packages_with(command: str) -> tuple[Package, ...]:
    """The packages that provide ``command``, the preferred one first."""
    index, wanted = _index(), command.encode("utf-8", "replace") + b"\t"
    at = bisect.bisect_left(index, wanted)
    if at >= len(index) or not index[at].startswith(wanted):
        return ()
    return tuple(Package(*entry.split(" ", 2)) for entry in index[at][len(wanted):].decode().split("\t"))


@lru_cache(maxsize=1)
def package_names() -> frozenset[str]:
    """Every package that provides a command."""
    return frozenset(
        entry.split(b" ", 1)[0].decode() for line in _index() for entry in line.split(b"\t")[1:]
    )


def _similar(word: str) -> list[str]:
    """Words one edit away: a letter dropped, swapped, changed or added."""
    splits = [(word[:i], word[i:]) for i in range(len(word) + 1)]
    found = [a + b[1:] for a, b in splits if b]
    found += [a + b[1] + b[0] + b[2:] for a, b in splits if len(b) > 1]
    found += [a + c + b[1:] for a, b in splits if b for c in _SPELLING]
    found += [a + c + b for a, b in splits for c in _SPELLING]
    return list(dict.fromkeys(found))


def suggestion(command: str, is_root: bool) -> Optional[str]:
    """Ubuntu's advice for a command that is not there, or None for none.

    ``is_root`` decides the ``sudo``; every login here may use it.
    """
    install = "apt install" if is_root else "sudo apt install"
    if command == "python":
        return ("\nCommand 'python' not found, did you mean:\n\n"
                "  command 'python3' from deb python3\n"
                "  command 'python' from deb python-is-python3\n\n")
    if not command or len(command) > 64 or not _index():
        return None
    found = packages_with(command)
    if found:
        text = f"\nCommand '{command}' not found, but can be installed with:\n\n"
        if len(found) == 1:
            return text + f"{install} {found[0].name}\n\n"
        width = max(len(package.name) for package in found)
        for position, package in enumerate(found):
            text += f"{install} {package.name:<{width}}  # version {package.version}{', or' if position == 0 else ''}\n"
        return text + "\n"
    if len(command) < 3 or len(command) > 24:
        return None
    near = [(word, package) for word in _similar(command) for package in packages_with(word)]
    if not near:
        return None
    if len(near) > MAX_ALTERNATIVES:
        return f"\nCommand '{command}' not found, but there are {len(near)} similar ones.\n\n"
    lines = "".join(f"  command '{word}' from deb {p.name} ({p.version})\n" for word, p in near)
    return f"\nCommand '{command}' not found, did you mean:\n\n{lines}\nTry: {install} <deb name>\n\n"
