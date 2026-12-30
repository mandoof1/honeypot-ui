"""One filesystem for the whole decoy.

``ls`` used to print a hard-coded handful of names with a fresh random size
and date on every call, ``cat`` knew a separate list of about a dozen paths,
``cd`` accepted anything under a standard root whether or not ``ls`` showed
it, and the SFTP subsystem had a fourth idea of what existed. So ``ls /etc``
listed files ``cat`` could not open, the same file changed size between two
listings, and ``cd /etc/nonsense`` worked. Any one of those tells a visitor
the directory tree is being made up as it goes.

This module builds the tree once per deployment, from the host identity's
seed: every directory, every file with its owner, mode, size and date, and
the content each file returns. The same seed gives the same tree, so it is
identical across sessions and restarts. ``ls``, ``cat``, ``cd``, ``stat``,
``find`` and SFTP all read it through :class:`FsView`, which lays the files a
session has written or fetched over the top.

Two rules keep it honest with itself. A file that is listed can be read (or
is refused for a reason its mode explains), and its listed size is the
length of what a read returns. And nothing is real: no path here is ever
passed to the operating system.
"""

from __future__ import annotations

import hashlib
import posixpath
import random
import re
import threading
import time
from dataclasses import dataclass, replace
from functools import lru_cache
from functools import cached_property
from typing import Callable, Optional, Union

from honeypot.core import bootlog, canary, ftp_root, hostfacts, kernel_modules, mini_mysql, old_logs, package_files, procfs, program_texts, unfetched, webroot
from honeypot.core.commands_packages import status_file
from honeypot.core.honeytokens import get_honeytokens
from honeypot.core.identity import HostIdentity, get_identity
from honeypot.core.shell_syntax import names_device
from honeypot.core.shell_state import OWN_OUTPUT, DroppedFile, ShellState

Content = Union[bytes, Callable[[], bytes], None]

#: Most bytes a generated binary returns on a read, whatever size it lists.
#: Nothing sends more than this for one command anyway.
MAX_GENERATED_BYTES = 2 * 1024 * 1024
#: Linux's own bounds on a path and on one name in it.
PATH_MAX = 4095
NAME_MAX = 255
#: Files and directories moved with the directory they are in.
MAX_MOVED = 4096
#: Names one wildcard matches.
MAX_MATCHES = 20_000

#: The date base-files 11 gives what it puts in /root.
ROOT_FILES_FROM = 1575556200.0
_DAY = 86400.0
#: Files of the recorded packages newer than this were made when they were
#: installed for the recording; every package of the release is older.
_RECORDED = 1_790_000_000


@dataclass
class Entry:
    kind: str                 # dir | file | link | char | block
    mode: int
    owner: str = "root"
    group: str = "root"
    size: int = 4096
    mtime: Union[float, Callable[[], float]] = 0.0
    nlink: int = 1
    #: Link target, as ``ls -l`` shows it.
    target: str = ""
    content: Content = None
    #: Device numbers for ``char`` and ``block`` entries.
    rdev: tuple[int, int] = (0, 0)
    #: Where a fetched file came from (session files only).
    source_url: Optional[str] = None
    #: True for something this session created.
    session: bool = False

    @property
    def is_dir(self) -> bool:
        return self.kind == "dir"

    @property
    def executable(self) -> bool:
        return bool(self.mode & 0o111)

    def when(self) -> float:
        return self.mtime() if callable(self.mtime) else self.mtime

    def mode_string(self) -> str:
        """``drwxr-xr-x`` and friends, with the sticky and setuid marks."""
        lead = {"dir": "d", "file": "-", "link": "l", "char": "c", "block": "b", "fifo": "p"}[self.kind]
        bits = ""
        for shift in (6, 3, 0):
            triple = (self.mode >> shift) & 7
            bits += ("r" if triple & 4 else "-") + ("w" if triple & 2 else "-") + ("x" if triple & 1 else "-")
        chars = list(bits)
        if self.mode & 0o4000:
            chars[2] = "s" if chars[2] == "x" else "S"
        if self.mode & 0o2000:
            chars[5] = "s" if chars[5] == "x" else "S"
        if self.mode & 0o1000:
            chars[8] = "t" if chars[8] == "x" else "T"
        return lead + "".join(chars)


#: Programs on the PATH: name -> directory. ``which``, ``type``, path
#: execution (``/bin/uname``) and the ``/usr/bin`` listing all read this.
_SBIN_PROGRAMS = (
    "ifconfig route arp iptables iptables-save ip6tables service sshd ip useradd usermod "
    "userdel groupadd chpasswd visudo cron sysctl shutdown reboot halt poweroff "
    "modprobe insmod rmmod lsmod fdisk mkfs.ext4 swapon swapoff ufw nologin "
    "netplan dhclient agetty logrotate rsyslogd chroot update-rc.d adduser "
    "deluser ethtool start-stop-daemon ldconfig blkid losetup fsck mysqld tcpdump"
).split()
_BIN_PROGRAMS = (
    "awk gawk mawk nawk sed grep egrep fgrep cat tac head tail cut sort uniq wc tr tee less more "
    "ls cp mv rm mkdir rmdir touch ln find xargs chmod chown chgrp stat file du df "
    "date uptime who w whoami id groups env printenv tty hostname uname arch "
    "ps top kill killall pkill pgrep nohup nice sleep watch crontab at bash sh dash "
    "wget curl scp sftp ssh ssh-keygen nc netcat ftp telnet ping traceroute dig host nslookup "
    "tar gzip gunzip zcat bzip2 xz zip unzip base64 md5sum sha1sum sha256sum sha512sum "
    "openssl python3 python3.8 perl vi vim nano apt apt-get apt-cache dpkg systemctl journalctl "
    "netstat ss ip lscpu nproc free lsblk lsb_release mount umount su sudo passwd chsh "
    "which whereis clear reset busybox dd od xxd hexdump strings seq yes true false "
    "expr test dirname basename realpath readlink mktemp timeout tty stty "
    "last lastlog dmesg lsof strace screen tmux git make-first-existing-target "
    "mysql mysqldump mysqladmin logger getent locale hostnamectl timedatectl loginctl "
    "diff cmp rev nl paste join comm fold expand shuf tsort sync flock setsid "
    "ssh-copy-id ssh-add ssh-agent rsync gpg lsmem lspci lsusb lshw uptime vmstat "
    "iostat pidof pwdx renice chattr lsattr install printf echo pwd"
).split()
PROGRAMS: dict[str, str] = {}
for _name in _BIN_PROGRAMS:
    if _name != "make-first-existing-target":
        PROGRAMS[_name] = "/usr/bin/" + _name
for _name in _SBIN_PROGRAMS:
    PROGRAMS[_name] = "/usr/sbin/" + _name
for _program in program_texts.stock_programs():
    PROGRAMS.setdefault(posixpath.basename(_program.path), _program.path)
PROGRAMS[canary.MARKER_PROGRAM] = canary.MARKER_PATH

#: What the image the listing came from had lost: set-id and sticky marks, and
#: every owner but root.
_MARKS = [
    ("/var/tmp", 0o1777, "root", "root"), ("/var/crash", 0o1777, "root", "root"),
    ("/var/mail", 0o2775, "root", "mail"), ("/var/local", 0o2775, "root", "staff"), ("/var/log", 0o775, "root", "syslog"),
    ("/var/log/journal", 0o2755, "root", "systemd-journal"), ("/var/log/unattended-upgrades", 0o750, "root", "adm"),
    ("/var/log/wtmp", 0o664, "root", "utmp"), ("/var/log/btmp", 0o660, "root", "utmp"), ("/var/log/lastlog", 0o664, "root", "utmp"),
    ("/run/utmp", 0o664, "root", "utmp"), ("/var/cache/man", 0o2755, "man", "man"), ("/var/spool/rsyslog", 0o700, "syslog", "adm"),
    ("/var/spool/cron/crontabs", 0o1730, "root", "crontab"), ("/var/spool/cron/atjobs", 0o1770, "daemon", "daemon"),
    ("/var/spool/cron/atspool", 0o1770, "daemon", "daemon"), ("/etc/at.deny", 0o640, "root", "daemon"),
    ("/etc/ssl/private", 0o710, "root", "ssl-cert"),
    *((f"/usr/bin/{name}", 0o4755, "root", "root") for name in (
        "sudo", "su", "passwd", "mount", "umount", "chsh", "chfn", "gpasswd", "newgrp", "pkexec", "fusermount")),
    ("/usr/bin/at", 0o6755, "daemon", "daemon"),
    ("/usr/lib/openssh/ssh-keysign", 0o4755, "root", "root"), ("/usr/lib/eject/dmcrypt-get-device", 0o4755, "root", "root"),
    ("/usr/lib/policykit-1/polkit-agent-helper-1", 0o4755, "root", "root"),
    ("/usr/lib/dbus-1.0/dbus-daemon-launch-helper", 0o4754, "root", "messagebus"),
    ("/usr/lib/snapd/snap-confine", 0o4755, "root", "root"),
    ("/usr/bin/crontab", 0o2755, "root", "crontab"), ("/usr/bin/ssh-agent", 0o2755, "root", "ssh"),
    ("/usr/bin/chage", 0o2755, "root", "shadow"), ("/usr/bin/expiry", 0o2755, "root", "shadow"),
    ("/usr/bin/wall", 0o2755, "root", "tty"), ("/usr/bin/bsd-write", 0o2755, "root", "tty"),
    ("/usr/sbin/unix_chkpwd", 0o2755, "root", "shadow"), ("/usr/sbin/pam_extrausers_chkpwd", 0o2755, "root", "shadow"),
]
#: Directories that are symlinks into /usr on a merged-/usr system.
_USR_LINKS = {"/bin": "usr/bin", "/sbin": "usr/sbin", "/lib": "usr/lib", "/lib64": "usr/lib64",
              "/lib32": "usr/lib32", "/libx32": "usr/libx32"}

_SNAP_README = (
    "This directory presents installed snap packages.\n\n"
    "It has the following structure:\n\n"
    "/snap/bin                   - Symlinks to snap applications.\n"
    "/snap/<snapname>/<revision> - Mountpoint for snap content.\n"
    "/snap/<snapname>/current    - Symlink to current revision, if enabled.\n"
)


def too_long(path: str) -> bool:
    """Whether the kernel would refuse the name: nothing can be there."""
    if len(path) <= NAME_MAX:
        return False
    return len(path) > PATH_MAX or any(len(part.encode("utf-8", "replace")) > NAME_MAX for part in path.split("/"))


#: Where the programs loaders read the head of start running.
_ENTRY_POINTS = {
    "busybox": 0x402140, "echo": 0x2be0, "ls": 0x67d0, "cat": 0x31f0, "bash": 0x30430, "dd": 0x47b0, "dash": 0x5cd0, "wget": 0xff20,
}


def elf_blob(seed: int, path: str, size: int) -> bytes:
    """Bytes for a binary this host only pretends to have.

    A valid x86-64 ELF header — loaders read the first bytes of ``/bin/echo``
    to learn the architecture before choosing a payload — followed by filler
    that is the same on every read.
    """
    rng = random.Random(f"{seed}:elf:{path}")
    header = bytearray(64)
    header[0:16] = b"\x7fELF\x02\x01\x01\x00" + bytes(8)
    header[16:18] = (3).to_bytes(2, "little")        # ET_DYN
    header[18:20] = (62).to_bytes(2, "little")       # EM_X86_64
    header[20:24] = (1).to_bytes(4, "little")
    header[24:32] = (0x1000 + rng.randrange(0x400, 0x7000, 16)).to_bytes(8, "little")
    header[32:40] = (64).to_bytes(8, "little")
    header[40:48] = max(64, size - 64 * 30).to_bytes(8, "little")
    entry = _ENTRY_POINTS.get(posixpath.basename(path))
    if entry:
        header[24:32] = entry.to_bytes(8, "little")
    header[52:54] = (64).to_bytes(2, "little")
    header[54:56] = (56).to_bytes(2, "little")
    header[56:58] = (13).to_bytes(2, "little")
    header[58:60] = (64).to_bytes(2, "little")
    header[60:62] = (30).to_bytes(2, "little")
    header[62:64] = (29).to_bytes(2, "little")
    if posixpath.basename(path) == "busybox":
        # Linked statically, unlike everything else here.
        header[7], header[16], header[56], header[60], header[62] = 3, 2, 10, 29, 28
        header[40:48] = max(64, size - 64 * 29).to_bytes(8, "little")
    length = min(size, MAX_GENERATED_BYTES)
    if length <= 64:
        return bytes(header[:length])
    return bytes(header) + rng.randbytes(length - 64)


def _relocatable(blob: bytes, path: str) -> bytes:
    """The same file as a kernel module, which has no address to start at."""
    return blob if path.endswith(".so") else blob[:16] + b"\1\0" + blob[18:24] + bytes(8) + blob[32:]


def data_blob(seed: int, path: str, size: int) -> bytes:
    """Stable filler for a file whose bytes nobody should need to trust."""
    return random.Random(f"{seed}:blob:{path}").randbytes(min(size, MAX_GENERATED_BYTES))


def _vsftpd_config(packaged: str) -> str:
    """The packaged file, edited to do what the FTP decoy does."""
    for setting in ("write_enable", "anon_upload_enable", "anon_mkdir_write_enable"):
        packaged = packaged.replace(f"#{setting}=YES", f"{setting}=YES", 1)
    return (packaged.replace("anonymous_enable=NO", "anonymous_enable=YES", 1).replace("\n#chroot_local_user=YES", "\nchroot_local_user=YES", 1)
            + "\nanon_other_write_enable=YES\nanon_root=/srv/ftp\nlocal_root=/srv/ftp\nallow_writeable_chroot=YES\n")


def _proftpd_config(packaged: str) -> str:
    return (packaged.replace("# DefaultRoot\t\t\t~", "DefaultRoot\t\t\t/srv/ftp", 1).replace("# RequireValidShell\t\toff", "RequireValidShell\t\toff\nRootLogin\t\t\ton", 1)
            .rstrip("\n") + "\n\n<Anonymous /srv/ftp>\n  User\t\t\t\tftp\n  Group\t\t\t\tnogroup\n  UserAlias\t\t\tanonymous ftp\n"
            "  RequireValidShell\t\toff\n</Anonymous>\n")


class VirtualFS:
    """The seeded tree. Immutable once built; sessions overlay it."""

    def __init__(self, identity: HostIdentity) -> None:
        self.identity = identity
        self.nodes: dict[str, Entry] = {}
        self.children: dict[str, set[str]] = {}
        seed_rng = hostfacts.seeded(identity, "vfs")
        #: When this machine was installed. Fixed by the seed, so a file's
        #: date is the same today and after any number of restarts.
        #: Programs that came with this host's own services.
        self.programs: list[str] = []
        self.installed = 1_680_000_000 + seed_rng.randint(0, 270) * _DAY + seed_rng.randint(0, 86399)
        self._build()

    # -- construction ------------------------------------------------------

    def _stamp(self, path: str, earliest: float, latest: float) -> float:
        rng = random.Random(f"{self.identity.seed}:mtime:{path}")
        return earliest + rng.random() * max(1.0, latest - earliest)

    def _attach(self, path: str, entry: Entry) -> Entry:
        parent = posixpath.dirname(path)
        if path != "/" and parent not in self.nodes:
            self.dir(parent)
        self.nodes[path] = entry
        if path != "/":
            self.children.setdefault(parent, set()).add(posixpath.basename(path))
        return entry

    def dir(self, path: str, mode: int = 0o755, owner: str = "root", group: str = "",
            mtime: Union[float, Callable[[], float], None] = None) -> Entry:
        existing = self.nodes.get(path)
        if existing is not None:
            return existing
        when = mtime if mtime is not None else self._stamp(path, self.installed, self.installed + 400 * _DAY)
        self.children.setdefault(path, set())
        return self._attach(path, Entry("dir", mode, owner, group or owner, 4096, when, nlink=2))

    def file(self, path: str, content: Union[str, bytes, Callable[[], bytes]], mode: int = 0o644,
             owner: str = "root", group: str = "",
             mtime: Union[float, Callable[[], float], None] = None, size: Optional[int] = None) -> Entry:
        if isinstance(content, str):
            content = content.encode("utf-8")
        if size is None:
            size = len(content) if isinstance(content, bytes) else len(content())
        when = mtime if mtime is not None else self._stamp(path, self.installed, self.installed + 300 * _DAY)
        return self._attach(path, Entry("file", mode, owner, group or owner, size, when, content=content))

    def binary(self, path: str, size: Optional[int] = None, mode: int = 0o755) -> Entry:
        rng = random.Random(f"{self.identity.seed}:size:{path}")
        if size is None:
            size = rng.choice([14488, 18744, 22912, 30952, 35000, 39256, 43416, 51480, 59736, 72000, 88664, 109000, 142144, 199048])
        # Shipped by the distribution, so dated before this machine existed.
        when = self._stamp(path, self.installed - 1100 * _DAY, self.installed - 30 * _DAY)
        seed = self.identity.seed
        return self._attach(path, Entry(
            "file", mode, "root", "root", size, when,
            content=lambda: elf_blob(seed, path, size),
        ))

    def blob(self, path: str, size: int, mode: int = 0o644, owner: str = "root",
             mtime: Union[float, Callable[[], float], None] = None) -> Entry:
        seed = self.identity.seed
        when = mtime if mtime is not None else self._stamp(path, self.installed, self.installed + 300 * _DAY)
        return self._attach(path, Entry(
            "file", mode, owner, owner, size, when, content=lambda: data_blob(seed, path, size),
        ))

    def link(self, path: str, target: str) -> Entry:
        when = self._stamp(path, self.installed - 5 * _DAY, self.installed)
        return self._attach(path, Entry("link", 0o777, "root", "root", len(target), when, target=target))

    def device(self, path: str, kind: str, major: int, minor: int, mode: int = 0o666, group: str = "root") -> Entry:
        boot = self.identity.boot_time
        return self._attach(path, Entry(kind, mode, "root", group, 0, boot, rdev=(major, minor)))

    def script(self, path: str, purpose: str, mode: int = 0o755) -> Entry:
        return self.file(path, f"#!/bin/sh\n# {purpose}\nset -e\nexit 0\n", mode)

    # -- the tree ----------------------------------------------------------

    def _build(self) -> None:
        identity = self.identity
        self.dir("/", mtime=self.installed + 3 * _DAY).nlink = 20
        for name, target in _USR_LINKS.items():
            self.link(name, target)
        for name in ("/boot", "/dev", "/etc", "/home", "/media", "/mnt", "/opt", "/proc",
                     "/run", "/srv", "/sys", "/usr", "/var"):
            self.dir(name)
        self.dir("/root", 0o700)
        self.dir("/lost+found", 0o700)
        self.dir("/tmp", 0o1777, mtime=lambda: time.time() - time.time() % 600)
        if identity.swap_kb:
            self.blob("/swap.img", identity.swap_kb * 1024 + 4096, 0o600)
        self._build_stock()
        self._build_services()
        self._build_usr()
        self._build_etc()
        self._build_var()
        self._build_homes()
        self._build_kernel_views()
        self._build_misc()
        for path, mode, owner, group in _MARKS:
            node = self.nodes.get(path)
            if node is not None:
                node.mode, node.owner, node.group = mode, owner, group
        # Directory link counts: two, plus one per subdirectory.
        for path, names in self.children.items():
            node = self.nodes.get(path)
            if node is not None and node.kind == "dir":
                subdirs = sum(1 for n in names if self.nodes[posixpath.join(path, n)].kind == "dir")
                node.nlink = 2 + subdirs
        # What `df` says is used is what `du` finds, and the filesystem's own
        # tables beside it.
        kept = sum(-(-node.size // 4096) * 4 for path, node in self.nodes.items()
                   if node.kind in ("file", "dir") and not path.startswith(("/proc/", "/sys/", "/dev/", "/run/")))
        identity.disk_used_kb = int(kept * 1.012) + 131_072 + identity.disk_total_kb // 640

    def _build_stock(self) -> None:
        """What every Ubuntu 20.04 server has, before this one's own files."""
        for path, (kind, *facts) in program_texts.stock_files().items():
            if kind == "l":
                self.link(path, facts[0])
            elif kind == "d":
                self.dir(path, facts[0])
            else:
                mode, mtime, size, *text = facts
                # A file is as old as the package it came in, and no package
                # here is older than the machine.
                when = max(float(mtime), self.installed - 5 * _DAY)
                if text:
                    self.file(path, text[0].encode("utf-8", "surrogateescape"), mode, mtime=when)
                else:
                    self.blob(path, size, mode, mtime=when)

    def _build_services(self) -> None:
        """What the packages of this host's own services add, and the package
        database's own files."""
        seed, installed = self.identity.seed, self.installed
        sets = package_files.sets_of(self.identity)
        added = self._stamp("services", installed + 3600, installed + _DAY)
        recorded = package_files.recorded_sets(sets)
        for part in recorded.values():
            for path, (kind, owner, group, *facts) in part["files"].items():
                if path.startswith(("/usr/bin/", "/usr/sbin/")):
                    self.programs.append(path)
                if kind == "l":
                    self.link(path, facts[0])
                elif kind == "d":
                    self.dir(path, facts[0], owner, group)
                else:
                    mode, mtime, size, *text = facts
                    # Made when the package was set up, or as old as the package.
                    when = added if mtime > _RECORDED else max(float(mtime), installed - 5 * _DAY)
                    if path.startswith("/usr/share/apache2/icons/"):
                        name = path[len("/usr/share/apache2/icons/"):]
                        self.file(path, lambda name=name: package_files.apache_icons().get(name, (b"", 0.0))[0], mode, mtime=when, size=size)
                    elif text:
                        self.file(path, text[0].encode("utf-8", "surrogateescape"), mode, owner, group, mtime=when)
                    elif mode & 0o111 or path.endswith(".so") or ".so." in path:
                        self._attach(path, Entry("file", mode, owner, group, size, when, content=lambda path=path, size=size: elf_blob(seed, path, size)))
                    else:
                        self.blob(path, size, mode, owner, mtime=when).group = group
        info = "/var/lib/dpkg/info/"
        for name, (mode, size, *text) in package_files.stock_info()["others"].items():
            if text:
                self.file(info + name, text[0].encode("utf-8", "surrogateescape"), mode, mtime=installed - 5 * _DAY)
            else:
                self.blob(info + name, size, mode, mtime=installed - 5 * _DAY)
        for name, files in package_files.lists(sets).items():
            when = added if any(name in part["lists"] for part in recorded.values()) else installed - 5 * _DAY
            self.file(f"{info}{name}.list", lambda name=name: package_files.lists(sets)[name].encode("utf-8", "surrogateescape"),
                      mtime=when, size=len(files.encode("utf-8", "surrogateescape")))
            summed = self._summed(files)
            self.file(f"{info}{name}.md5sums", lambda name=name: self._sums(package_files.lists(sets)[name]), mtime=when,
                      size=sum(len(file.encode("utf-8", "surrogateescape")) + 34 for file in summed))

    def _resolved(self, path: str) -> Optional[Entry]:
        """What is at a path as a package names it: ``/bin/ls`` for ``/usr/bin/ls``."""
        top = "/" + path.split("/", 2)[1]
        return self.nodes.get("/" + _USR_LINKS[top] + path[len(top):] if top in _USR_LINKS else path)

    def _summed(self, files: str) -> list[str]:
        """The files of a package that dpkg keeps sums of: no configuration,
        no directory and no link."""
        paths = files.split("\n")[:-1]
        within = {posixpath.dirname(path) for path in paths}
        found = []
        for path in paths:
            node = self._resolved(path) if path != "/." else None
            if path not in within and path != "/." and not path.startswith("/etc/") and (node is None or node.kind == "file"):
                found.append(path)
        return found

    def _sums(self, files: str) -> bytes:
        out = []
        for path in self._summed(files):
            node = self._resolved(path)
            content = node.content() if node is not None and callable(node.content) else node.content if node is not None else None
            told = content if isinstance(content, bytes) else f"{self.identity.seed}:{path}".encode("utf-8", "surrogateescape")
            out.append(f"{hashlib.md5(told, usedforsecurity=False).hexdigest()}  {path[1:]}\n")
        return "".join(out).encode("utf-8", "surrogateescape")

    def _build_usr(self) -> None:
        identity = self.identity
        for name in ("/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/include", "/usr/lib32", "/usr/libx32",
                     "/usr/games", "/usr/src", "/usr/libexec", "/usr/share",
                     "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib",
                     "/usr/local/share", "/usr/local/etc", "/usr/local/games",
                     "/usr/local/include", "/usr/local/src", "/usr/share/doc",
                     "/usr/share/man", "/usr/share/zoneinfo", "/usr/share/keyrings",
                     "/usr/lib/x86_64-linux-gnu", "/usr/lib/systemd/system",
                     "/usr/lib/python3/dist-packages", "/usr/lib/openssh",
                     "/usr/lib/apt", "/usr/lib/modules/" + identity.kernel):
            self.dir(name)
        release = "/usr/lib/modules/" + identity.kernel
        built = self._stamp("/boot/kernel", self.installed + 20 * _DAY, self.installed + 320 * _DAY)
        for kind, size, path in kernel_modules.files():
            if kind == "d":
                self.dir(f"{release}/{path}", mtime=built)
            else:
                entry = self.blob(f"{release}/{path}", size, 0o644, mtime=built)
                if path.endswith((".ko", ".so")):
                    entry.content = lambda path=path, size=size: _relocatable(elf_blob(self.identity.seed, path, size), path)
        for program in program_texts.stock_programs():
            if program.target:
                self.link(program.path, program.target)
            else:
                self.binary(program.path, program.size, program.mode)
        known_sizes = {"bash": 1183448, "busybox": 2139904, "python3.8": 5494584,
                       "perl": 3478464, "openssl": 849960, "vim": 2906824, "mysqld": 62651080}
        for name, path in PROGRAMS.items():
            if name in _theirs or name in ("sh", "python3", "awk", "nawk", "gawk", "mawk", "vi", "netcat", "nc", canary.MARKER_PROGRAM) or path in self.nodes:
                continue
            self.binary(path, known_sizes.get(name))
        self.link("/usr/bin/sh", "dash")
        self.link("/usr/bin/python3", "python3.8")
        self.link("/usr/bin/awk", "/etc/alternatives/awk")
        self.link("/usr/bin/nawk", "/etc/alternatives/nawk")
        self.link("/usr/bin/vi", "/etc/alternatives/vi")
        self.binary("/usr/bin/nc.openbsd", 35344)
        self.link("/usr/bin/nc", "/etc/alternatives/nc")
        self.link("/usr/bin/netcat", "/etc/alternatives/netcat")
        self.binary("/usr/bin/mawk", 162552)
        self.binary("/usr/bin/gawk", 702944)
        self.binary("/usr/lib/systemd/systemd", 1620224)
        self.link("/usr/sbin/init", "/lib/systemd/systemd")
        self.binary("/usr/lib/openssh/sftp-server", 109000)
        self.binary("/usr/lib/x86_64-linux-gnu/libc-2.31.so", 2029592)
        self.link("/usr/lib/x86_64-linux-gnu/libc.so.6", "libc-2.31.so")
        self.binary("/usr/lib/x86_64-linux-gnu/ld-2.31.so", 191504)
        self.link("/usr/lib64/ld-linux-x86-64.so.2", "/lib/x86_64-linux-gnu/ld-2.31.so")
        self.file("/usr/lib/os-release", hostfacts.os_release(identity))
        # The zone /etc/localtime points at, so the link is not left dangling.
        self.blob("/usr/share/zoneinfo/" + identity.timezone, 118 if "UTC" in identity.timezone else 1599,
                  mtime=self.installed - 60 * _DAY)
        if canary.enabled():
            self.file(canary.MARKER_PATH, canary.marker_script(), 0o755,
                      mtime=self.installed + 200 * _DAY)

    def _build_etc(self) -> None:
        identity = self.identity
        self.file("/etc/passwd", hostfacts.passwd(identity))
        self.file("/etc/group", hostfacts.group(identity))
        self.file("/etc/shadow", hostfacts.shadow(identity), 0o640, "root", "shadow")
        self.file("/etc/gshadow", "".join(
            f"{name}:{'!' if int(number) >= 1000 else '*'}::{members}\n"
            for name, _secret, number, members in (row.split(":") for row in hostfacts.group(identity).splitlines())), 0o640, "root", "shadow")
        self.file("/etc/hostname", identity.hostname + "\n")
        self.file("/etc/hosts", hostfacts.hosts(identity))
        self.link("/etc/os-release", "../usr/lib/os-release")
        self.file("/etc/lsb-release",
                  "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=20.04\nDISTRIB_CODENAME=focal\n"
                  f'DISTRIB_DESCRIPTION="Ubuntu {identity.os_version} LTS"\n')
        self.file("/etc/issue", f"Ubuntu {identity.os_version} LTS \\n \\l\n\n")
        self.file("/etc/issue.net", f"Ubuntu {identity.os_version} LTS\n")
        self.file("/etc/machine-id", identity.machine_id + "\n", 0o444)
        self.link("/etc/resolv.conf", "../run/systemd/resolve/stub-resolv.conf")
        self.file("/etc/timezone", identity.timezone + "\n")
        self.link("/etc/localtime", "/usr/share/zoneinfo/" + identity.timezone)
        self.file("/etc/fstab", hostfacts.fstab(identity))
        self.link("/etc/mtab", "../proc/self/mounts")
        self.dir("/etc/ssl/private", 0o710, "root", "ssl-cert")
        self.file("/etc/default/locale", "LANG=en_US.UTF-8\n")
        self.file("/etc/default/grub", "GRUB_DEFAULT=0\nGRUB_TIMEOUT_STYLE=hidden\nGRUB_TIMEOUT=0\nGRUB_DISTRIBUTOR=`lsb_release -i -s 2> /dev/null || echo Debian`\nGRUB_CMDLINE_LINUX_DEFAULT=\"\"\nGRUB_CMDLINE_LINUX=\"\"\n")
        stock = self.nodes.get("/etc/ssh/sshd_config")
        sshd = stock.content.decode() if stock is not None and isinstance(stock.content, bytes) else ""
        for was, now in (("#PermitRootLogin prohibit-password", "PermitRootLogin yes"),
                         ("#PasswordAuthentication yes", "PasswordAuthentication yes")):
            sshd = sshd.replace(was, now)
        self.file("/etc/ssh/sshd_config", sshd)
        # Nothing here can be traced, and this is the reason a visitor finds.
        self.file("/etc/sysctl.d/60-hardening.conf", "# No tracing or attaching to processes on production hosts\nkernel.yama.ptrace_scope = 3\n")
        self.dir("/etc/ssh/ssh_config.d")
        key_rng = hostfacts.seeded(identity, "ssh-host-keys")
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

        def fake_key(lines: int) -> str:
            body = "\n".join("".join(key_rng.choice(alphabet) for _ in range(70)) for _ in range(lines))
            return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n"

        # Shaped like host keys so the directory looks right; they are not
        # the keys the decoy's own SSH transport uses.
        for kind, lines, prefix, length in (("rsa", 36, "AAAAB3NzaC1yc2EAAAADAQABAAABgQ", 500),
                                            ("ecdsa", 7, "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBB", 87),
                                            ("ed25519", 5, "AAAAC3NzaC1lZDI1NTE5AAAAI", 43)):
            self.file(f"/etc/ssh/ssh_host_{kind}_key", fake_key(lines), 0o600)
            public = prefix + "".join(key_rng.choice(alphabet) for _ in range(length))
            name = {"rsa": "ssh-rsa", "ecdsa": "ecdsa-sha2-nistp256", "ed25519": "ssh-ed25519"}[kind]
            self.file(f"/etc/ssh/ssh_host_{kind}_key.pub", f"{name} {public} root@{identity.hostname}\n")
        self.file("/etc/netplan/00-installer-config.yaml",
                  "# This is the network config written by 'subiquity'\nnetwork:\n  ethernets:\n    eth0:\n"
                  f"      addresses:\n      - {identity.ip}/24\n      gateway4: {identity.gateway}\n"
                  f"      nameservers:\n        addresses:\n        - {identity.nameserver}\n"
                  f"        search:\n        - {identity.domain}\n  version: 2\n")
        self.file("/etc/mysql/debian.cnf", lambda: ("# Automatically generated for Debian scripts. DO NOT TOUCH!\n" + "".join(
            f"[{part}]\nhost     = localhost\nuser     = debian-sys-maint\npassword = {mini_mysql.maintenance_password(get_honeytokens())}\n"
            "socket   = /var/run/mysqld/mysqld.sock\n" for part in ("client", "mysql_upgrade"))).encode(), 0o600)
        if "/etc/nginx" in self.nodes:
            self.file("/etc/nginx/sites-available/default",
                      webroot.site_config(identity))
        if "/etc/apache2/mods-enabled" in self.nodes:
            self.file("/etc/apache2/sites-available/000-default.conf",
                      webroot.site_config(identity))
            # The modules that configuration needs, besides the packaged ones.
            for name in ("proxy.conf", "proxy.load", "proxy_http.load", "rewrite.load"):
                self.link(f"/etc/apache2/mods-enabled/{name}", f"../mods-available/{name}")
        # As shipped it begins with root, who may log in here.
        self.file("/etc/ftpusers", "# /etc/ftpusers: list of users disallowed FTP access. See ftpusers(5).\n\n#root\ndaemon\nbin\nsys\nsync\n"
                  "games\nman\nlp\nmail\nnews\nuucp\nnobody\n")
        for path, change in (("/etc/proftpd/proftpd.conf", _proftpd_config), ("/etc/vsftpd.conf", _vsftpd_config)):
            packaged = self.nodes.get(path)
            if packaged is not None and isinstance(packaged.content, bytes):
                self.file(path, change(packaged.content.decode()))

    def _build_var(self) -> None:
        identity = self.identity
        tokens = get_honeytokens()
        for name in ("/var/backups", "/var/cache/apt/archives", "/var/crash", "/var/lib/apt/lists",
                     "/var/lib/dpkg/info", "/var/lib/systemd", "/var/lib/cloud", "/var/local",
                     "/var/mail", "/var/opt", "/var/spool/rsyslog", "/var/www/html"):
            self.dir(name)
        self.dir("/var/tmp", 0o1777)
        self.dir("/var/lib/mysql", 0o700, "mysql", "mysql")
        # A file per table, which the server has had open since it started.
        self.dir(f"/var/lib/mysql/{tokens.db_name}", 0o750, "mysql", "mysql")
        for table in mini_mysql.application_tables(identity, tokens.db_name):
            self.file(f"/var/lib/mysql/{tokens.db_name}/{table}.ibd", lambda table=table: data_blob(identity.seed, table, 114688), 0o640, "mysql", "mysql",
                      mtime=identity.boot_time + 40, size=114688)
        for name in ("ibdata1", "undo_001", "undo_002", "mysql.ibd", "binlog.index", "ib_buffer_pool", "#ib_16384_0.dblwr", "#ib_16384_1.dblwr", ""):
            node = self.nodes.get(f"/var/lib/mysql/{name}".rstrip("/"))
            if node is not None:
                node.mtime = identity.boot_time + 41
        self.dir("/var/spool/cron/crontabs", 0o1730, "root", "crontab")
        self.link("/var/run", "/run")
        self.link("/var/lock", "/run/lock")
        self.link("/var/spool/mail", "../mail")
        self.file("/var/lib/dpkg/status", status_file(identity))
        # Planted: an old config beside the backups, and the application's
        # environment file in the web root.
        self.file("/var/backups/config.bak", tokens.config_backup(), 0o644,
                  mtime=self.installed + 140 * _DAY)
        self.blob("/var/backups/apt.extended_states.0", 3412)
        self.blob("/var/backups/dpkg.status.0", 652316)
        for path, (content, mtime) in webroot.site_files().items():
            theirs = "www-data" if path == "/.env" else "root"
            self.file(webroot.ROOT + path, content, 0o644, theirs, theirs, mtime=mtime)
        if "ftp" in hostfacts._enabled_protocols():
            for directory, names in ftp_root.BASE.items():
                self.dir((ftp_root.ROOT + directory).rstrip("/"), 0o755, "ftp", "ftp", mtime=ftp_root.stable_meta(posixpath.basename(directory))[1])
                for name in names:
                    path = posixpath.join(directory, name)
                    if path not in ftp_root.BASE:
                        size, mtime = ftp_root.stable_meta(path)
                        self.file(ftp_root.ROOT + path, lambda path=path: ftp_root.file_content(path), 0o644, "ftp", "ftp", mtime=mtime, size=size)
        self._build_logs()

    def _build_logs(self) -> None:
        identity = self.identity
        recent = lambda: time.time() - time.time() % 60  # noqa: E731 - a clock, not a function worth naming
        self.dir("/var/log", 0o775, "root", "syslog", mtime=recent)
        self.dir("/var/log/apt")
        self.dir("/var/log/journal", 0o2755, "root", "systemd-journal")
        self.dir("/var/log/mysql", 0o750, "mysql", "adm")
        self.file("/var/log/mysql/error.log", mini_mysql.error_log(identity), 0o640, "mysql", "adm", mtime=identity.boot_time + 42)
        web = "nginx" if identity.http_family == "nginx" else "apache2"
        self.dir("/var/log/" + web, 0o755, "root", "adm")
        host = identity.hostname
        sshd = hostfacts.process_named(identity, "sshd")
        cron = hostfacts.process_named(identity, "cron")
        sshd_pid = sshd.pid if sshd else 700
        cron_pid = cron.pid if cron else 650

        def stamp(offset: float) -> str:
            return hostfacts.local_time(identity, identity.last_login_time - offset).strftime("%b %e %H:%M:%S")

        def auth_log() -> bytes:
            ip = identity.last_login_ip
            lines = [
                f"{stamp(4000)} {host} CRON[{cron_pid + 311}]: pam_unix(cron:session): session opened for user root by (uid=0)",
                f"{stamp(3999)} {host} CRON[{cron_pid + 311}]: pam_unix(cron:session): session closed for user root",
                f"{stamp(12)} {host} sshd[{sshd_pid + 870}]: Accepted password for root from {ip} port 52114 ssh2",
                f"{stamp(12)} {host} sshd[{sshd_pid + 870}]: pam_unix(sshd:session): session opened for user root by (uid=0)",
                f"{stamp(11)} {host} systemd-logind[{sshd_pid - 40}]: New session 214 of user root.",
            ]
            return ("\n".join(lines) + "\n").encode()

        def syslog() -> bytes:
            lines = [
                f"{stamp(7200)} {host} systemd[1]: Starting Daily apt download activities...",
                f"{stamp(7195)} {host} systemd[1]: apt-daily.service: Succeeded.",
                f"{stamp(7195)} {host} systemd[1]: Finished Daily apt download activities.",
                f"{stamp(3600)} {host} CRON[{cron_pid + 311}]: (root) CMD (   cd / && run-parts --report /etc/cron.hourly)",
                f"{stamp(600)} {host} systemd[1]: Starting Cleanup of Temporary Directories...",
                f"{stamp(599)} {host} systemd[1]: systemd-tmpfiles-clean.service: Succeeded.",
            ]
            return ("\n".join(lines) + "\n").encode()

        self.file("/var/log/auth.log", auth_log, 0o640, "syslog", "adm", mtime=recent)
        self.file("/var/log/syslog", syslog, 0o640, "syslog", "adm", mtime=recent)
        # The start itself is in the logs that have been rotated away since.
        last_at, _level, last = bootlog.lines(identity)[-1]
        self.file("/var/log/kern.log", f"{stamp(identity.last_login_time - identity.boot_time - last_at)} {host} kernel: [{last_at:12.6f}] {last}\n",
                  0o640, "syslog", "adm", mtime=identity.boot_time + 30)
        for name in ("/var/log", f"/var/log/{web}"):
            self.nodes[name].mtime = lambda: max(old_logs.midnight(identity, time.time()), identity.boot_time)
        self.file("/var/log/dmesg", lambda: "".join(f"[{at:12.6f}] kernel: {text}\n" for at, _level, text in bootlog.lines(identity)[:-1]).encode(),
                  0o640, "root", "adm", mtime=identity.boot_time + 9)
        installed = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(self.installed))
        setup, history = self._installation(installed)
        self.file("/var/log/dpkg.log", setup)
        self.file("/var/log/apt/history.log", history)
        self.blob("/var/log/wtmp", 23040, 0o664, mtime=recent)
        self.blob("/var/log/lastlog", 292292, 0o664, mtime=recent)
        self.blob("/var/log/btmp", 12672, 0o660, mtime=recent)
        self.file(f"/var/log/{web}/access.log", b"", 0o640, "www-data" if web == "nginx" else "root", "adm", mtime=recent)
        self.file(f"/var/log/{web}/error.log", b"", 0o640, "www-data" if web == "nginx" else "root", "adm")

    def _home(self, home: str, owner: str, root: bool = False) -> None:
        identity = self.identity
        self.dir(home, 0o700 if root else 0o755, owner)
        # The installer makes the first account; adduser copies /etc/skel
        # when it makes one, and base-files brings root's.
        first = bool(identity.users) and owner == identity.users[0][0]
        made = ROOT_FILES_FROM if root else self._stamp(f"account:{owner}", self.installed + 60, self.installed + (600 if first else 20 * _DAY))
        for name in (".bashrc", ".profile") if root else (".bashrc", ".profile", ".bash_logout"):
            stock = self.nodes.get("/root/" + name if root else "/etc/skel/" + name)
            self.file(f"{home}/{name}", stock.content if stock is not None and stock.content is not None else b"", 0o644, owner, mtime=made)
        self.dir(f"{home}/.cache", 0o700, owner)
        self.file(f"{home}/.cache/motd.legal-displayed", b"", 0o644, owner)
        if canary.enabled():
            self.file(f"{home}/{canary.BAIT_NAME}", canary.bait_text(identity), 0o644, owner,
                      mtime=self.installed + 201 * _DAY)

    def _installation(self, first: str) -> tuple[str, str]:
        """``dpkg.log`` and apt's ``history.log``: the system, then its services."""
        setup = (f"{first} startup archives unpack\n{first} install base-passwd:amd64 <none> 3.5.47\n{first} status half-installed base-passwd:amd64 3.5.47\n"
                 f"{first} status unpacked base-passwd:amd64 3.5.47\n")
        history = (f"\nStart-Date: {first[:10]}  {first[11:]}\nCommandline: apt-get install -y openssh-server\n"
                   f"Install: openssh-server:amd64 (1:8.2p1-4ubuntu0.9)\nEnd-Date: {first[:10]}  {first[11:]}\n")
        packages = [dict(line.split(": ", 1) for line in stanza.split("\n") if line.startswith(("Package: ", "Version: ", "Architecture: ")))
                    for stanza in package_files.stanzas(package_files.sets_of(self.identity))]
        if not packages:
            return setup, history
        began = self._stamp("services", self.installed + 3600, self.installed + _DAY)
        clock = lambda after: f"{hostfacts.local_time(self.identity, began + after):%Y-%m-%d %H:%M:%S}"  # noqa: E731
        setup += f"{clock(-9)} startup archives unpack\n"
        for number, package in enumerate(packages):
            name, version = f"{package['Package']}:{package['Architecture']}", package["Version"]
            at = clock(-9 + number * 0.2)
            setup += f"{at} install {name} <none> {version}\n{at} status half-installed {name} {version}\n{at} status unpacked {name} {version}\n"
        setup += f"{clock(0)} startup packages configure\n"
        for number, package in enumerate(packages):
            name, version = f"{package['Package']}:{package['Architecture']}", package["Version"]
            at = clock(number * 0.3)
            setup += (f"{at} configure {name} {version} <none>\n{at} status unpacked {name} {version}\n"
                      f"{at} status half-configured {name} {version}\n{at} status installed {name} {version}\n")
        asked = sorted(p["Package"] for p in packages if p["Package"] in package_files.ASKED_FOR)
        came = ", ".join(f"{p['Package']}:{'amd64' if p['Architecture'] == 'all' else p['Architecture']} ({p['Version']}"
                         f"{'' if p['Package'] in asked else ', automatic'})" for p in packages)
        history += (f"\nStart-Date: {clock(-14)[:10]}  {clock(-14)[11:]}\nCommandline: apt install {' '.join(asked)}\nInstall: {came}\n"
                    f"End-Date: {clock(26)[:10]}  {clock(26)[11:]}\n")
        return setup, history

    def _build_homes(self) -> None:
        identity = self.identity
        tokens = get_honeytokens()
        self._home("/root", "root", root=True)
        self.dir("/root/.ssh", 0o700)
        key_rng = hostfacts.seeded(identity, "authorized-keys")
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        public = "AAAAC3NzaC1lZDI1NTE5AAAAI" + "".join(key_rng.choice(alphabet) for _ in range(43))
        admin = identity.users[0][0] if identity.users else "admin"
        self.file("/root/.ssh/authorized_keys", f"ssh-ed25519 {public} {admin}@ops-laptop\n", 0o600)
        self.dir("/root/.aws", 0o755)
        self.file("/root/.aws/credentials", tokens.aws_credentials(), 0o600,
                  mtime=self.installed + 150 * _DAY)
        self.file("/root/.aws/config", "[default]\nregion = eu-west-1\noutput = json\n", 0o600)
        self.dir("/root/.local/share", 0o700)
        web = "nginx" if identity.http_family == "nginx" else "apache2"
        leaked = tokens.history_lines()
        history = [
            "apt update", "apt list --upgradable", f"systemctl status {web}",
            "df -h", "free -m", f"tail -n 50 /var/log/{web}/error.log",
            "cd /var/www/html", "ls -la", "cat .env", leaked[0], "exit",
            "journalctl -u ssh --since yesterday", "crontab -l",
            "cp /var/www/html/config.php /var/backups/config.bak",
            leaked[1], "aws s3 ls s3://portal-backups/", "uptime", "exit",
        ]
        self.file("/root/.bash_history", "\n".join(history) + "\n", 0o600,
                  mtime=lambda: identity.last_login_time)
        for name, _uid, home, _shell in hostfacts.login_accounts(identity):
            self._home(home, name)
        self.file(f"{identity.users[0][2]}/.sudo_as_admin_successful", b"", 0o644, admin)
        # Why these accounts may use sudo without being asked.
        self.file("/etc/sudoers.d/90-ops", "%sudo ALL=(ALL:ALL) NOPASSWD: ALL\n", 0o440, mtime=self.installed + 3 * _DAY)
        planted = f"/home/{tokens.username}"
        self.dir(f"{planted}/.ssh", 0o700, tokens.username)
        self.file(f"{planted}/.ssh/authorized_keys", f"ssh-ed25519 {public} {admin}@ops-laptop\n", 0o600, tokens.username)

    def _build_kernel_views(self) -> None:
        identity = self.identity
        boot = identity.boot_time
        now = time.time

        def proc_file(path: str, render: Callable[[], str], mode: int = 0o444) -> None:
            # /proc files have no stored size: they list as zero bytes.
            self.file(path, lambda: render().encode(), mode, mtime=now, size=0)

        self.nodes["/proc"].mode = 0o555
        self.nodes["/proc"].mtime = boot
        self.nodes["/sys"].mode = 0o555
        self.nodes["/sys"].mtime = boot
        proc_file("/proc/cpuinfo", lambda: hostfacts.cpuinfo(identity))
        proc_file("/proc/meminfo", lambda: hostfacts.meminfo(identity))
        proc_file("/proc/version", lambda: (
            f"Linux version {identity.kernel} (buildd@lcy02-amd64-045) "
            f"(gcc version 9.4.0 (Ubuntu 9.4.0-1ubuntu1~20.04.1)) {identity.kernel_build}\n"))
        proc_file("/proc/uptime", lambda: procfs.uptime(identity))
        proc_file("/proc/loadavg", lambda: "%.2f %.2f %.2f 1/%d %d\n" % (
            *hostfacts.load_average(identity), 180 + identity.cpu_cores * 12, hostfacts.processes(identity)[-1].pid + 400))
        proc_file("/proc/cmdline", lambda: f"BOOT_IMAGE=/boot/vmlinuz-{identity.kernel} root=UUID={hostfacts.root_uuid(identity)} ro console=tty1 console=ttyS0\n")
        proc_file("/proc/filesystems", lambda: "nodev\tsysfs\nnodev\ttmpfs\nnodev\tbdev\nnodev\tproc\nnodev\tcgroup\nnodev\tcgroup2\nnodev\tdevtmpfs\nnodev\tdevpts\n\text3\n\text2\n\text4\n\tvfat\n")
        proc_file("/proc/swaps", lambda: "Filename\t\t\t\tType\t\tSize\tUsed\tPriority\n" + (
            f"/swap.img                               file\t\t{identity.swap_kb}\t{hostfacts.memory(identity).swap_used}\t-2\n" if identity.swap_kb else ""))
        proc_file("/proc/partitions", lambda: "major minor  #blocks  name\n\n 252        0  %d vda\n 252        1  %d vda1\n" % (
            identity.disk_total_kb + 1024, identity.disk_total_kb))
        proc_file("/proc/sys/kernel/hostname", lambda: identity.hostname + "\n", 0o644)
        proc_file("/proc/sys/kernel/osrelease", lambda: identity.kernel + "\n")
        proc_file("/proc/sys/kernel/ostype", lambda: "Linux\n")
        proc_file("/proc/sys/kernel/version", lambda: identity.kernel_build + "\n")
        proc_file("/proc/sys/kernel/random/boot_id", lambda: hostfacts.seeded_uuid(identity, f"boot-id:{int(identity.boot_time)}") + "\n")
        self.link("/proc/mounts", "self/mounts")
        self.link("/proc/net", "self/net")
        uids = {"mysqld": 112, "systemd-resolve": 101, "systemd-network": 100}
        network = {
            "tcp": lambda: procfs.sockets(hostfacts.listeners(identity), "tcp", uids),
            "tcp6": lambda: procfs.sockets(hostfacts.listeners(identity), "tcp", uids, True),
            "udp": lambda: procfs.sockets(hostfacts.listeners(identity), "udp", uids),
            "udp6": lambda: procfs.sockets((), "udp", uids, True),
            "route": lambda: procfs.route(identity), "arp": lambda: procfs.arp(identity),
        }
        for proc in hostfacts.processes(identity):
            base = f"/proc/{proc.pid}"
            self.dir(base, 0o555, proc.user, mtime=boot).size = 0
            uid = next((row[1] for row in hostfacts._SYSTEM_ACCOUNTS if row[0] == proc.user), 0)
            for name, (kind, held) in procfs.directory_of(identity, proc, uid, lambda: boot + 9).items():
                mode = procfs.mode_of(posixpath.basename(name), kind)
                if kind == "file":
                    self._attach(f"{base}/{name}", Entry("file", mode, proc.user, proc.user, 0, boot + 9, content=lambda held=held: held().encode()))
                elif kind == "dir":
                    self.dir(f"{base}/{name}", mode, proc.user, mtime=boot + 9).size = 0
                else:
                    self._attach(f"{base}/{name}", Entry("link", 0o777, proc.user, proc.user, 0, boot + 9, target=held))
            if not proc.kernel:
                for name, render in network.items():
                    self._attach(f"{base}/net/{name}", Entry("file", 0o444, "root", "root", 0, boot + 9, content=lambda held=render: held().encode()))
        for name, render in (
            *((f"self/net/{name}", render) for name, render in network.items()), ("stat", lambda: procfs.stat(identity)), ("interrupts", lambda: procfs.interrupts(identity)),
            ("diskstats", lambda: procfs.diskstats(identity)), ("modules", procfs.modules), ("cgroups", procfs.cgroups),
            ("vmstat", lambda: procfs.vmstat(identity)), ("devices", lambda: procfs.DEVICES), ("consoles", lambda: "ttyS0                -W- (EC p a)    4:64\ntty1                 -WU (E  p  )    4:1\n"),
            ("version_signature", lambda: f"Ubuntu {identity.kernel.replace('-generic', '')}.{identity.kernel_build[1:].partition('-')[0]}-generic {identity.kernel.split('-')[0]}\n"),
            ("self/net/fib_trie", lambda: ""), ("self/limits", procfs.limits),
            ("sys/net/ipv4/ip_forward", lambda: "0\n"), ("sys/vm/swappiness", lambda: "60\n"), ("sys/vm/overcommit_memory", lambda: "0\n"),
            ("sys/vm/nr_hugepages", lambda: "0\n"), ("sys/vm/drop_caches", lambda: "0\n"), ("sys/fs/file-max", lambda: "9223372036854775807\n"),
            ("sys/kernel/pid_max", lambda: "4194304\n"), ("sys/kernel/randomize_va_space", lambda: "2\n"),
            ("sys/kernel/core_pattern", lambda: "|/usr/share/apport/apport %p %s %c %d %P %E\n"), ("sys/kernel/dmesg_restrict", lambda: "0\n"),
            ("sys/kernel/yama/ptrace_scope", lambda: "3\n"),
            ("sys/kernel/random/entropy_avail", lambda: "3718\n"), ("sys/kernel/nmi_watchdog", lambda: "0\n"),
        ):
            settable = name.startswith("sys/")
            proc_file("/proc/" + name, render, 0o644 if settable else 0o444)
        # The visiting shell's own entry. One fixed set of answers: which
        # process "self" is cannot be told apart from inside these files.
        self.dir("/proc/self", 0o555, mtime=now)
        proc_file("/proc/self/cgroup", hostfacts.cgroup)
        proc_file("/proc/self/mounts", lambda: hostfacts.mounts(identity))
        proc_file("/proc/self/cmdline", lambda: "-bash\x00")
        proc_file("/proc/self/comm", lambda: "bash\n", 0o644)
        proc_file("/proc/self/environ", lambda: "SHELL=/bin/bash\x00LANG=en_US.UTF-8\x00PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\x00", 0o400)
        self.link("/proc/self/exe", "/usr/bin/bash")
        self.dir("/proc/self/net", 0o555, mtime=now)
        proc_file("/proc/self/net/dev", lambda: (
            "Inter-|   Receive                                                |  Transmit\n"
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
            "    lo:  184320    2104    0    0    0     0          0         0   184320    2104    0    0    0     0       0          0\n"
            "  eth0: %d  %d    0    0    0     0          0         0 %d  %d    0    0    0     0       0          0\n"
            % hostfacts.interface_counters(identity)))

        product, vendor, _hypervisor = hostfacts.platform_facts(identity)
        for name in ("/sys/block", "/sys/bus", "/sys/class/net", "/sys/dev", "/sys/devices/system/cpu",
                     "/sys/devices/virtual/dmi/id", "/sys/firmware", "/sys/fs/cgroup", "/sys/kernel",
                     "/sys/module", "/sys/power"):
            self.dir(name, mtime=boot)
        self.link("/sys/class/net/eth0", "../../devices/virtual/net/eth0")
        self.dir("/sys/devices/virtual/net/eth0", mtime=boot)
        self.file("/sys/devices/virtual/net/eth0/address", identity.mac + "\n", 0o444, mtime=boot)
        self.file("/sys/devices/virtual/net/eth0/operstate", "up\n", 0o444, mtime=boot)
        self.file("/sys/devices/virtual/net/eth0/mtu", "1500\n", mtime=boot)
        self.link("/sys/class/dmi", "../devices/virtual/dmi")
        self.file("/sys/devices/virtual/dmi/id/product_name", product + "\n", 0o444, mtime=boot)
        self.file("/sys/devices/virtual/dmi/id/sys_vendor", vendor + "\n", 0o444, mtime=boot)
        self.file("/sys/devices/system/cpu/online", f"0-{identity.cpu_cores - 1}\n" if identity.cpu_cores > 1 else "0\n", 0o444, mtime=boot)

    def _build_misc(self) -> None:
        identity = self.identity
        boot = identity.boot_time
        self.nodes["/dev"].mtime = boot
        self.nodes["/run"].mtime = boot
        for name, major, minor, mode in (("null", 1, 3, 0o666), ("zero", 1, 5, 0o666), ("full", 1, 7, 0o666),
                                         ("random", 1, 8, 0o666), ("urandom", 1, 9, 0o666),
                                         ("tty", 5, 0, 0o666), ("console", 5, 1, 0o600), ("ptmx", 5, 2, 0o666),
                                         ("kmsg", 1, 11, 0o644), ("mem", 1, 1, 0o640)):
            self.device("/dev/" + name, "char", major, minor, mode)
        self.device("/dev/vda", "block", 252, 0, 0o660, "disk")
        self.device("/dev/vda1", "block", 252, 1, 0o660, "disk")
        self.dir("/dev/shm", 0o1777, mtime=boot)
        self.dir("/dev/pts", 0o755, mtime=boot)
        self.device("/dev/pts/0", "char", 136, 0, 0o620, "tty")
        self.link("/dev/stdin", "/proc/self/fd/0")
        self.link("/dev/stdout", "/proc/self/fd/1")
        self.link("/dev/stderr", "/proc/self/fd/2")
        self.link("/dev/fd", "/proc/self/fd")
        for name in ("/dev/disk", "/dev/net", "/dev/mapper", "/dev/hugepages", "/dev/mqueue"):
            self.dir(name, mtime=boot)

        self.dir("/run/lock", 0o1777, mtime=boot)
        self.dir("/run/sshd", mtime=boot)
        self.dir("/run/systemd/resolve", mtime=boot)
        self.dir("/run/user", mtime=boot)
        self.dir("/run/mysqld", 0o755, "mysql", "mysql", mtime=boot)
        self.file("/run/systemd/resolve/stub-resolv.conf",
                  "# This file is managed by man:systemd-resolved(8). Do not edit.\n"
                  f"nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch {identity.domain}\n", mtime=boot)
        self.file("/run/systemd/resolve/resolv.conf",
                  f"nameserver {identity.nameserver}\nsearch {identity.domain}\n", mtime=boot)
        for name, pid_file in (("sshd", "/run/sshd.pid"), ("cron", "/run/crond.pid"),
                               ("mysqld", "/run/mysqld/mysqld.pid"), ("nginx", "/run/nginx.pid")):
            proc = hostfacts.process_named(identity, name)
            if proc is not None:
                self.file(pid_file, f"{proc.pid}\n", mtime=boot)
        self.blob("/run/utmp", 1920, 0o664, mtime=lambda: identity.last_login_time)

        kernel = identity.kernel
        kernel_time = self._stamp("/boot/kernel", self.installed + 20 * _DAY, self.installed + 320 * _DAY)
        self.blob(f"/boot/vmlinuz-{kernel}", 13660416, 0o600, mtime=kernel_time)
        self.blob(f"/boot/initrd.img-{kernel}", 84719360, 0o644, mtime=kernel_time + 40)
        self.blob(f"/boot/System.map-{kernel}", 4759520, 0o600, mtime=kernel_time)
        self.blob(f"/boot/config-{kernel}", 237884, 0o644, mtime=kernel_time)
        self.link("/boot/vmlinuz", f"vmlinuz-{kernel}")
        self.link("/boot/initrd.img", f"initrd.img-{kernel}")
        self.dir("/boot/grub", mtime=kernel_time + 60)
        self.file("/boot/grub/grubenv", "# GRUB Environment Block\n" + "#" * 999, mtime=kernel_time + 60)

        self.dir("/snap/bin")
        self.file("/snap/README", _SNAP_README)

        # What systemd leaves in /tmp on a server nobody is using.
        rng = hostfacts.seeded(identity, "tmp")
        for name in (".ICE-unix", ".Test-unix", ".X11-unix", ".XIM-unix", ".font-unix"):
            self.dir("/tmp/" + name, 0o1777, mtime=boot)
        token = "".join(rng.choice("0123456789abcdef") for _ in range(32))
        for service in ("systemd-logind", "systemd-resolved", "systemd-timesyncd"):
            suffix = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(6))
            self.dir(f"/tmp/systemd-private-{token}-{service}.service-{suffix}", 0o700, mtime=boot)
            self.dir(f"/var/tmp/systemd-private-{token}-{service}.service-{suffix}", 0o700, mtime=boot)

    # -- lookups -----------------------------------------------------------

    def canonical(self, path: str, follow_last: bool = True) -> str:
        """``path`` with the symlinks along it followed."""
        for _ in range(8):
            if path == "/":
                return path
            parts = path.strip("/").split("/")
            current = ""
            replaced = False
            for index, part in enumerate(parts):
                current += "/" + part
                node = self.nodes.get(current)
                if node is None:
                    # Nothing below here is part of the shipped tree.
                    return path
                if node.kind != "link":
                    continue
                if index == len(parts) - 1 and not follow_last:
                    continue
                target = node.target
                if not target.startswith("/"):
                    target = posixpath.join(posixpath.dirname(current), target)
                rest = "/".join(parts[index + 1:])
                path = posixpath.normpath(posixpath.join(target, rest) if rest else target)
                replaced = True
                break
            if not replaced:
                return path
        return path

    def get(self, path: str, follow: bool = True) -> Optional[Entry]:
        return self.nodes.get(self.canonical(path, follow))

    def names(self, path: str) -> list[str]:
        return sorted(self.children.get(self.canonical(path), ()))


# --------------------------------------------------------------------------
# The cached tree
# --------------------------------------------------------------------------

_lock = threading.Lock()
_cached: Optional[VirtualFS] = None
_cached_key: Optional[tuple] = None


_theirs: set[str] = set()


def _publish(vfs: VirtualFS) -> None:
    """Put the programs of this host's services on the PATH, and only those."""
    for name in _theirs:
        PROGRAMS.pop(name, None)
    _theirs.clear()
    for path in vfs.programs:
        name = posixpath.basename(path)
        if name not in PROGRAMS:
            PROGRAMS[name] = path
            _theirs.add(name)


def get_vfs() -> VirtualFS:
    """The tree for the current identity, built on first use."""
    global _cached, _cached_key
    identity = get_identity()
    key = (identity.seed, id(identity), canary.enabled(), tuple(sorted(hostfacts._enabled_protocols())))
    with _lock:
        if _cached is None or _cached_key != key:
            _cached = VirtualFS(identity)
            _cached_key = key
            _publish(_cached)
        return _cached


# --------------------------------------------------------------------------
# A session's view
# --------------------------------------------------------------------------



def _old_log(log: old_logs.Old) -> Entry:
    return Entry("file", log.mode, log.owner, log.group, len(log.content), log.mtime, content=log.content)


#: Links that only the owner of a process, or root, may read or follow.
_OF_A_PROCESS = re.compile(r"/proc/\d+/(?:task/\d+/)?(?:exe|cwd|root)(?=/|$)")


@lru_cache(maxsize=16)
def _of_guests(vfs: VirtualFS, names: tuple[str, ...]) -> dict[str, Entry]:
    """What is different where a visitor got in with an account they guessed:
    the files that list the accounts, and its home."""
    identity = vfs.identity.with_guests(list(names))
    first = vfs.identity.users[0]
    if identity is vfs.identity:
        return {}
    more = len(identity.users) - len(vfs.identity.users)
    found = {"/home": replace(vfs.nodes["/home"], nlink=vfs.nodes["/home"].nlink + more)}
    for name, text in (("passwd", hostfacts.passwd(identity)), ("group", hostfacts.group(identity)), ("shadow", hostfacts.shadow(identity))):
        found[f"/etc/{name}"] = replace(vfs.nodes[f"/etc/{name}"], content=text.encode(), size=len(text.encode()))
    for name, _uid, home, _shell in identity.users[len(vfs.identity.users):]:
        for path in ("", "/.bashrc", "/.profile", "/.bash_logout", "/.cache", "/.cache/motd.legal-displayed", f"/{canary.BAIT_NAME}"):
            entry = vfs.nodes.get(first[2] + path)
            if entry is not None:
                found[home + path] = replace(entry, owner=name, group=name)
    return found


class FsView:
    """The seeded tree with one session's changes laid over it.

    Files the session wrote or fetched, directories it made and paths it
    removed live in its :class:`ShellState`; this answers every question
    about the filesystem from both together, for one user.
    """

    def __init__(self, shell: ShellState, username: str = "root", is_root: bool = True,
                 vfs: Optional[VirtualFS] = None) -> None:
        self.vfs = vfs or get_vfs()
        self.shell = shell
        self.username = username or ("root" if is_root else "user")
        self.is_root = is_root
        self._proc: Optional[tuple[tuple, dict[str, Entry]]] = None

    # -- session overlay ---------------------------------------------------

    def _session_entry(self, path: str) -> Optional[Entry]:
        shell = self.shell
        if path in shell.dirs:
            # One link for its name, one for its ".", and one from each "..".
            inside = sum(posixpath.dirname(d) == path for d in shell.dirs) if len(shell.dirs) < 256 else 0
            return Entry("dir", 0o755, self.username, self.username, 4096,
                         shell.dir_times.get(path, shell.last_used), nlink=2 + inside, session=True)
        file = shell.files.get(path)
        content = shell.contents.get(path)
        if file is None and content is None:
            return None
        if file is not None and file.link is not None:
            return Entry("link", 0o777, self.username, self.username, len(file.link), file.created_at,
                         target=file.link, session=True)
        if file is not None and file.fifo:
            return Entry("fifo", 0o644, self.username, self.username, 0, file.created_at, session=True)
        if posixpath.dirname(path) != "/" and not self.exists(posixpath.dirname(path)):
            # Captured, but the shell refused the write: no such directory.
            return None
        size = len(content) if content is not None else file.size
        if path in shell.extends and path in self.vfs.nodes:
            size += self.vfs.nodes[path].size
        executable = bool(file and file.executable)
        return Entry(
            "file", 0o755 if executable else 0o644, self.username, self.username, size,
            file.created_at if file else shell.last_used,
            source_url=file.source_url if file else None, session=True,
        )

    def through_links(self, path: str, follow: bool = True) -> str:
        """``path`` with the links this session made along it followed."""
        if path.startswith("/proc/self"):
            path = self._own_process(path, follow)
        links = [(name, file.link) for name, file in self.shell.files.items() if file.link is not None]
        for _ in range(8 if links else 0):
            for name, target in links:
                if (path == name and follow) or path.startswith(name + "/"):
                    path = posixpath.normpath(posixpath.join(posixpath.dirname(name), target) + path[len(name):])
                    break
            else:
                break
        return path

    def _own_process(self, path: str, follow: bool = True) -> str:
        """``/proc/self`` for whoever asks: only its directory is known."""
        for name, target in (("/proc/self/cwd", self.shell.cwd), ("/proc/self/root", "/")):
            if path == name and follow or path.startswith(name + "/"):
                return posixpath.normpath(target + path[len(name):])
        return path

    def _hidden(self, path: str) -> bool:
        killed = self.shell.machine.killed
        if killed and path.startswith("/proc/"):
            number = path.split("/", 3)[2]
            if number.isdecimal() and int(number) in killed:
                return True
        removed = self.shell.removed
        if not removed:
            return False
        if path in removed:
            return True
        return any(path.startswith(r.rstrip("/") + "/") for r in removed)

    def lookup(self, path: str, follow: bool = True) -> Optional[Entry]:
        """The entry at ``path``, or None when nothing is there."""
        if too_long(path):
            return None
        if path in self.shell.fds:
            return Entry("file", 0o500, self.username, self.username, len(self.shell.fds[path][0]))
        entry = self._find(path, follow)
        return entry if entry is None or not self.shell.attributes else self._as_changed(path, entry, follow)

    def _as_changed(self, path: str, entry: Entry, follow: bool = True) -> Entry:
        """``entry`` with what ``chmod``, ``chown`` and ``touch`` did to it."""
        changed = self.shell.attributes.get(path) or self.shell.attributes.get(
            self.vfs.canonical(self.through_links(path, follow), follow))
        if changed is None:
            return entry
        return replace(
            entry,
            mode=entry.mode if changed.mode is None else changed.mode,
            owner=changed.owner or entry.owner, group=changed.group or entry.group,
            mtime=entry.mtime if changed.mtime is None else changed.mtime,
        )

    def _find(self, path: str, follow: bool) -> Optional[Entry]:
        sealed = None if self.is_root or not path.startswith("/proc/") else _OF_A_PROCESS.match(path)
        if sealed and (follow or path == sealed[0]):
            # The kernel tells only its owner what a process has open.
            link = self._reached(sealed[0], False)
            if link is not None and link.kind == "link" and link.owner != self.username:
                return Entry("file", 0, "root", "root", 0) if follow else replace(link, target="")
        return self._reached(path, follow)

    def _reached(self, path: str, follow: bool) -> Optional[Entry]:
        path = self.through_links(path, follow)
        entry = self._session_entry(path)
        if entry is not None:
            return entry
        canonical = self.vfs.canonical(path, follow)
        if canonical != path:
            entry = self._session_entry(canonical)
            if entry is not None:
                return entry
        if self._hidden(canonical):
            return None
        if canonical.startswith("/proc/") or canonical in procfs.LOGS:
            entry = self._own_proc().get(canonical)
            if entry is not None:
                return entry
        if canonical.startswith("/var/log/"):
            log = old_logs.old(self.vfs.identity, posixpath.dirname(canonical)).get(canonical)
            if log is not None:
                return _old_log(log)
        if self.shell.machine.guests and (canonical == "/home" or canonical.startswith(("/etc/", "/home/"))):
            entry = _of_guests(self.vfs, tuple(self.shell.machine.guests)).get(canonical)
            if entry is not None:
                return entry
        entry = self.vfs.nodes.get(canonical)
        if entry is not None and entry.kind == "dir" and canonical in self.shell.dir_times:
            return replace(entry, mtime=self.shell.dir_times[canonical])
        return entry

    def _own_proc(self) -> dict[str, Entry]:
        """``/proc`` for the processes this session has added."""
        shell = self.shell
        mark = (shell.cwd, tuple(job.pid for job in shell.jobs if job.running), sum(shell.machine.alive(p.pid) for p, _when, _unit in shell.machine.launched), len(shell.machine.killed), len(shell.machine.cron_log), shell.last_pid, shell.machine.hostname, len(shell.nested),
                procfs.huge_pages(shell))
        if self._proc is None or self._proc[0] != mark:
            identity, now = shell.machine.view(self.vfs.identity), time.time()
            entries = {}
            for path, (kind, held, owner) in procfs.own_entries(shell, identity).items():
                mode = procfs.mode_of(posixpath.basename(path), kind)
                logged = path in procfs.LOGS
                size, group = (len(held()), "adm") if logged else (0, owner)
                mode = 0o640 if logged else mode
                entries[path] = Entry(kind, mode, owner, group, size, procfs.written(shell, path) if logged else now, target=held if kind == "link" else "",
                                      content=(lambda held=held: held().encode("utf-8", "surrogateescape")) if kind == "file" else None)
            self._proc = mark, entries
        return self._proc[1]

    def real_path(self, path: str) -> str:
        """``path`` with every link along it followed, as ``readlink -f``."""
        return self.vfs.canonical(self.through_links(path))

    def exists(self, path: str) -> bool:
        return self.lookup(path) is not None

    def is_dir(self, path: str) -> bool:
        entry = self.lookup(path)
        return entry is not None and entry.kind == "dir"

    def is_file(self, path: str) -> bool:
        entry = self.lookup(path)
        return entry is not None and entry.kind == "file"

    def appear(self, path: str, directory: bool = False) -> None:
        """Have what a visitor expects of an archive that was never fetched.

        ``tar xzf kit.tgz; cd .kit; chmod +x go; ./go``: nobody here knows
        what was in it, but they do, and say so. Until they look around, what
        they name is there.
        """
        shell = self.shell
        if not shell.unpacked or self.lookup(path) is not None:
            return
        where = next((w for w in shell.unpacked if path.startswith(w.rstrip("/") + "/")), None)
        if where is None or path.count("/") - where.rstrip("/").count("/") > 4 or not self.can_write(path):
            return
        url, parent = shell.unpacked[where], posixpath.dirname(path)
        while parent not in ("/", where) and self.lookup(parent) is None:
            shell.add_dir(parent)
            parent = posixpath.dirname(parent)
        if directory:
            shell.add_dir(path)
            return
        name = posixpath.basename(path)
        within = unfetched.WITHIN + name
        shell.add_file(path, DroppedFile(name, unfetched.size(self.vfs.identity.seed, url, within), True, url, within))

    def is_device(self, path: str) -> bool:
        """Whether what is written to ``path`` goes to the kernel, not a disk.

        Any other name under ``/dev`` is an ordinary file, in a directory
        nobody looks into: a good place to hide one.
        """
        return path not in self.shell.files and names_device(path)

    # -- permissions -------------------------------------------------------

    def _allowed(self, entry: Entry, bit: int) -> bool:
        if self.is_root:
            return True
        if entry.owner == self.username:
            return bool(entry.mode & (bit << 6))
        theirs, anyones = bool(entry.mode & (bit << 3)), bool(entry.mode & bit)
        return theirs if theirs != anyones and entry.group in self.groups else anyones

    @cached_property
    def groups(self) -> set[str]:
        """The groups this user is in."""
        rows = [row.split(":") for row in (self.read("/etc/group") or b"").decode("utf-8", "replace").splitlines()]
        return {self.username} | {row[0] for row in rows if self.username in row[-1].split(",")}

    def can_read(self, entry: Entry) -> bool:
        return self._allowed(entry, 4)

    def can_enter(self, path: str) -> bool:
        entry = self.lookup(path)
        return entry is not None and entry.kind == "dir" and self._allowed(entry, 1)

    def can_list(self, entry: Entry) -> bool:
        return self._allowed(entry, 4)

    def can_write(self, path: str) -> bool:
        """Whether this user could create or replace ``path``."""
        if too_long(path):
            return False
        if self.is_root:
            return True
        entry = self.lookup(path)
        if entry is not None and entry.kind != "dir":
            return self._allowed(entry, 2)
        parent = self.lookup(posixpath.dirname(path))
        return parent is not None and parent.kind == "dir" and self._allowed(parent, 2)

    # -- reading -----------------------------------------------------------

    def listdir(self, path: str) -> list[tuple[str, Entry]]:
        """Children of a directory, sorted by name."""
        path = self.through_links(path)
        canonical = self.vfs.canonical(path)
        found: dict[str, Entry] = {}
        if not self._hidden(canonical):
            for name in self.vfs.children.get(canonical, ()):
                child = posixpath.join(canonical, name)
                if not self._hidden(child):
                    found[name] = self.vfs.nodes[child]
        shell = self.shell
        if shell.machine.guests and canonical.startswith(("/etc", "/home")):
            for candidate, entry in _of_guests(self.vfs, tuple(shell.machine.guests)).items():
                if posixpath.dirname(candidate) == canonical and not self._hidden(candidate):
                    found[posixpath.basename(candidate)] = entry
        if canonical.startswith("/var/log"):
            for candidate, log in old_logs.old(self.vfs.identity, canonical).items():
                if not self._hidden(candidate):
                    found[posixpath.basename(candidate)] = _old_log(log)
        if canonical.startswith("/proc") or canonical in procfs.LOG_DIRECTORIES:
            for candidate, entry in self._own_proc().items():
                if posixpath.dirname(candidate) == canonical and not self._hidden(candidate):
                    found[posixpath.basename(candidate)] = entry
        for candidate in list(shell.dirs) + list(shell.files) + list(shell.contents):
            if posixpath.dirname(candidate) in (path, canonical) and candidate not in ("/",):
                entry = self._session_entry(candidate)
                if entry is not None:
                    found[posixpath.basename(candidate)] = entry
        if shell.attributes:
            found = {n: self._as_changed(posixpath.join(canonical, n), e, False) for n, e in found.items()}
        return sorted(found.items())

    def read(self, path: str, limit: int = MAX_GENERATED_BYTES) -> Optional[bytes]:
        """A file's bytes; None when there is no readable file at ``path``.

        Use :meth:`lookup` first to tell "missing" from "is a directory"
        from "permission denied"; this returns None for all three.
        """
        if path in self.shell.fds:
            return self.shell.fds[path][0][:limit]
        path = self.through_links(path)
        written = self.shell.contents.get(path)
        if written is None:
            canonical = self.vfs.canonical(path)
            written = self.shell.contents.get(canonical)
        if written is not None:
            if path in self.shell.extends and path in self.vfs.nodes:
                content = self.vfs.nodes[path].content
                before = (content() if callable(content) else content) or b""
                return (before + bytes(written))[:limit]
            return bytes(written[:limit])
        entry = self.lookup(path)
        if entry is None or entry.kind == "dir" or not self.can_read(entry):
            return None
        if entry.session:
            # Fetched with wget or curl: the engine never retrieved it, so
            # there is nothing true to show; see ``core/unfetched.py``. What
            # else has a size and no bytes was too large to keep.
            if entry.size == 0:
                return b""
            seed, wanted = self.vfs.identity.seed, min(entry.size, limit)
            if entry.source_url is None:
                return elf_blob(seed, f"/held/{entry.size}", wanted)
            held = self.shell.files.get(path)
            data = unfetched.content(seed, entry.source_url, held.saved_as if held is not None else "")
            return (data * (wanted // len(data) + 1))[:wanted] if len(data) < wanted else data[:wanted]
        if entry.kind == "char":
            if path.endswith(("/urandom", "/random")):
                return random.randbytes(min(limit, MAX_GENERATED_BYTES))
            if path.endswith("/zero"):
                return bytes(min(limit, MAX_GENERATED_BYTES))
            return b""
        if entry.kind == "block":
            return None
        content = entry.content
        if content is None:
            return b""
        data = content() if callable(content) else content
        return data[:limit]

    # -- changing ----------------------------------------------------------

    def copy_file(self, path: str, target: str, entry: Entry, verb: str) -> None:
        """Put a copy of ``path`` at ``target``; ``verb`` is what did it."""
        shell = self.shell
        held = shell.files.get(path)
        content = self.read(path) if entry.size <= 4 * 1024 * 1024 and entry.kind != "link" else None
        if content is not None and (path in shell.contents or not entry.session):
            # A copy of the host's own file is not something they brought.
            shell.write_content(target, content, False, verb if entry.session else OWN_OUTPUT)
        else:
            shell.forget_content(target)
            shell.files.pop(target, None)
            shell.add_file(target, DroppedFile(name=posixpath.basename(target), size=entry.size))
        copied = shell.files.get(target)
        if copied is None:
            return
        shell.attributes.pop(target, None)
        copied.executable, copied.source_url = entry.executable, entry.source_url
        copied.link = entry.target if entry.kind == "link" else None
        if held is not None:
            copied.program, copied.saved_as = held.program, held.saved_as
        elif not entry.session:
            real = self.vfs.canonical(path)
            name = posixpath.basename(path)
            if real in PROGRAMS.values() or PROGRAMS.get(name) in (path, real):
                copied.program = name if PROGRAMS.get(name) else posixpath.basename(real)
        if entry.mode & 0o777 not in (0o644, 0o755):
            shell.attributes_of(target).mode = entry.mode & 0o777

    def rename(self, old: str, new: str, verb: str) -> None:
        """Move a file, or a directory with what is in it."""
        entry = self.lookup(old, follow=False)
        if entry is None or old == new or new.startswith(old.rstrip("/") + "/"):
            return
        waiting = [(old, new, entry)]
        for _ in range(MAX_MOVED):
            if not waiting:
                break
            source, target, found = waiting.pop()
            if found.kind == "dir":
                self.shell.add_dir(target)
                waiting.extend((posixpath.join(source, name), posixpath.join(target, name), inside)
                               for name, inside in self.listdir(source))
            else:
                self.copy_file(source, target, found, verb)
        self.shell.remove_path(old, entry.kind == "dir")

    def glob(self, pattern: str, cwd: str, home: str) -> list[str]:
        """Paths matching a pattern with wildcards in its last component(s)."""
        from honeypot.core.shell_syntax import glob_match, resolve_path

        if not any(ch in pattern for ch in "*?["):
            return []
        absolute = pattern.startswith(("/", "~"))
        parts = [p for p in resolve_path(cwd, pattern, home).split("/") if p]
        candidates = ["/"]
        for part in parts:
            matched: list[str] = []
            for base in candidates:
                if any(ch in part for ch in "*?["):
                    for name, _entry in self.listdir(base):
                        if name.startswith(".") and not part.startswith("."):
                            continue
                        if glob_match(part, name):
                            matched.append(posixpath.join(base, name))
                elif self.exists(posixpath.join(base, part)):
                    matched.append(posixpath.join(base, part))
                if len(matched) >= MAX_MATCHES:
                    break
            candidates = matched[:MAX_MATCHES]
            if not candidates:
                return []
        if absolute:
            return candidates
        prefix = cwd.rstrip("/") + "/"
        return [c[len(prefix):] if c.startswith(prefix) else c for c in candidates]
