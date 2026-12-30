"""What each installed package put on the disk.

Recorded from a real Ubuntu 20.04: the file lists of the stock server's
packages, and everything the packages of the decoy's own services install
(``tools/real_attacks/services.py``). ``dpkg -L``, ``dpkg -S``,
``/var/lib/dpkg/info`` and the files themselves all come from here.
"""

from __future__ import annotations

import gzip
import json
import logging
import re
import tarfile
from functools import lru_cache
from pathlib import Path

from honeypot.core import hostfacts
from honeypot.core.identity import HostIdentity
from honeypot.core.program_texts import packages_with

logger = logging.getLogger("honeypot.package_files")
_DATA = Path(__file__).with_name("recorded")


def _load(name: str) -> dict:
    try:
        with gzip.open(_DATA / name, "rt", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        logger.warning("%s is missing; the package database will look bare", name)
        return {}


def stock_info() -> dict[str, dict]:
    """``lists`` (files of each stock package) and ``others`` (the rest of
    ``/var/lib/dpkg/info``: mode, size and text). Large, so not kept."""
    return _load("package_lists.json.gz") or {"lists": {}, "others": {}}


#: The process that shows a set is installed.
_SHOWN_BY = {"mysqld": "mysql", "nginx": "nginx", "apache2": "apache2", "vsftpd": "vsftpd", "proftpd": "proftpd", "inetd": "telnetd",
             "php-fpm7.4": "php"}


def sets_of(identity: HostIdentity) -> frozenset[str]:
    """The sets this host has, going by what runs on it."""
    return frozenset(_SHOWN_BY[p.name] for p in hostfacts.processes(identity) if p.name in _SHOWN_BY)


@lru_cache(maxsize=1)
def service_texts() -> dict[str, dict[str, list]]:
    """What the services' programs say about themselves, as ``program_texts``."""
    found: dict[str, dict[str, list]] = {}
    for part in _load("service_files.json.gz").values():
        newer = _newer(part["status"])
        for program, answers in part["texts"].items():
            found[program] = {asked: [status, *(_as_known(text, newer) for text in texts)] for asked, (status, *texts) in answers.items()}
    return found


def recorded_sets(names: frozenset[str]) -> dict[str, dict]:
    """The sets of ``names`` with their ``files``. Large, so not kept."""
    return {name: found for name, found in sorted(_load("service_files.json.gz").items()) if name in names}


@lru_cache(maxsize=2)
def stanzas(names: frozenset[str]) -> tuple[str, ...]:
    """The entries of the services' packages in dpkg's database."""
    return tuple(_as_known(stanza, _newer(found["status"])) for found in recorded_sets(names).values() for stanza in found["status"])


def _newer(status: list[str]) -> dict[str, str]:
    """What to write for versions this host's package index does not know.

    The archive has moved on since the index was recorded, and a package may
    not be newer here than what ``apt`` offers. Recorded version: known one.
    """
    found = {}
    for name, version in re.findall(r"^Package: (.*)$[\s\S]*?^Version: (.*)$", "\n\n".join(status), re.M):
        known = next((p.version for word in _PROGRAM_OF.get(name, ()) for p in packages_with(word) if p.name == name), version)
        if known != version:
            found[version] = known
    return found


def _as_known(text: str, newer: dict[str, str]) -> str:
    for version, known in newer.items():
        text = text.replace(version, known)
        # MySQL's programs also state the bare number.
        text = text.replace(version.partition("-")[0], known.partition("-")[0])
    return text


#: A program by which the command index gives a package's version.
_PROGRAM_OF = {"mysql-server-core-8.0": ("mysqld",), "nginx-core": ("nginx",), "apache2-bin": ("apache2",), "proftpd-basic": ("proftpd",),
               "php7.4-fpm": ("php-fpm7.4",)}


@lru_cache(maxsize=2)
def lists(names: frozenset[str]) -> dict[str, str]:
    """The files of every installed package, a line each, by name
    (``name:amd64`` where dpkg keeps it so)."""
    found = stock_info()["lists"]
    for part in recorded_sets(names).values():
        found.update(part["lists"])
    return {name: "".join(file + "\n" for file in found[name]) for name in sorted(found)}


@lru_cache(maxsize=1)
def apache_icons() -> dict[str, tuple[bytes, float]]:
    """What Apache has under ``/icons/``: content and time by name."""
    try:
        with tarfile.open(_DATA / "apache_icons.tar.xz", "r:xz") as archive:
            return {member.name: (archive.extractfile(member).read(), float(member.mtime)) for member in archive if member.isfile()}
    except (OSError, tarfile.TarError):
        logger.warning("Apache's icons are missing; its listings will show none")
        return {}


@lru_cache(maxsize=1)
def apache_page() -> bytes:
    """The page a freshly installed Apache shows."""
    found = recorded_sets(frozenset({"apache2"})).get("apache2", {}).get("files", {}).get("/usr/share/apache2/default-site/index.html", [])
    return found[6].encode() if len(found) > 6 else b""


#: What was asked for; the rest came with it.
ASKED_FOR = frozenset({"nginx", "apache2", "mysql-server", "vsftpd", "proftpd-basic", "telnetd", "php7.4-fpm"})
