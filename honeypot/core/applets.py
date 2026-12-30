"""What busybox says where the full programs say something else.

An echoloader talks to ``/bin/busybox`` and nothing else, and its applets are
not the programs of the same name: other complaints, other statuses, a usage
text in place of ``Try 'cp --help'``, wider columns in ``ls -l``. The decoy
works its answers out once, as the full programs give them, and this puts
them in busybox's words.

The forms were read off busybox 1.30.1 on Ubuntu 20.04.
"""

from __future__ import annotations

import re
from typing import Callable, Optional

from honeypot.core import hostfacts, procfs
from honeypot.core.identity import HostIdentity
from honeypot.core.program_texts import recorded, said_exactly
from honeypot.core.streams import STDERR, STDOUT, err, join, split

BANNER = "\n\nBusyBox v1.30.1 (Ubuntu 1:1.30.1-4ubuntu6.5) built-in shell (ash)\nEnter 'help' for a list of built-in commands.\n\n"

#: Applets that run another command, and prefer an applet for it.
RUNNERS = {"timeout", "time", "setsid", "nice", "ionice", "env"}

#: The letters each one takes. One that is not here is not checked.
_OPTIONS = {
    "acpid": "acdefglmpsvMS", "adjtimex": "fopqt", "ar": "coptvx",
    "arch": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "arp": "adinpstvADH",
    "arping": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "awk": "efvFW",
    "basename": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "bc": "ilqsvw", "blkdiscard": "los",
    "blockdev": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01",
    "brctl": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "bunzip2": "cdfkqtv", "bzcat": "cdfkqtv",
    "bzip2": "cdfkqstvz1", "cal": "jy", "cat": "bentuvA", "chgrp": "cfhvHLPR",
    "chmod": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "chown": "cfhvHLPR", "chpasswd": "cemR",
    "clear": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "cmp": "ls", "cp": "adfilprsuvHLPRT",
    "cpio": "dimotuvFHLR0", "crontab": "cdelru", "cttyhack": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01",
    "cut": "bcdfns", "date": "drsuDIR", "dc": "efx", "dd": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01",
    "depmod": "abenqruACF", "devmem": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "df": "ahikmBPT",
    "diff": "abdipqrstuwBELNSTU", "dirname": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "dmesg": "cnrs",
    "dnsdomainname": "dfisvF", "dos2unix": "du", "du": "acdhklmsxHL",
    "dumpkmap": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "dumpleases": "adfr",
    "ed": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "egrep": "acefhilmnoqrsvwxzABCEFHIL", "expand": "it",
    "factor": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "fallocate": "lo",
    "fatattr": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "fdisk": "bluCHS",
    "fgrep": "acefhilmnoqrsvwxzABCEFHIL", "fold": "bsw01",
    "freeramdisk": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "fsfreeze": "", "fstrim": "lmov",
    "ftpget": "cpuvP", "ftpput": "cpuvP", "getopt": "alnoqsuQT", "grep": "acefhilmnoqrsvwxzABCEFHIL", "groups": "",
    "gunzip": "cdfknqtv", "gzip": "cdfknqtv1", "head": "cnqv01", "hexdump": "bcdefnosvxC",
    "hostid": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "hostname": "dfisvF", "hwclock": "flrstuw",
    "i2cdetect": "alqryF", "i2cdump": "fry", "i2cget": "fy", "i2cset": "fmry", "id": "gnruG", "ifdown": "afimnv",
    "ifup": "afimnv", "insmod": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "ionice": "cnp",
    "ipcalc": "bhmnps", "ipneigh": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01",
    "last": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "less": "msEFIMNRS", "ln": "bfnsvST", "loadfont": "",
    "loadkmap": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "logger": "pst",
    "logname": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "logread": "fF", "losetup": "adfor",
    "ls": "acdghiklnprstuvwxACFHLQRSTX1", "lsmod": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01",
    "lsscsi": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "lzcat": "cdfkqtv", "lzma": "cdfkqtv",
    "lzop": "cdfkqtvCFU1", "md5sum": "bcstw", "mdev": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01",
    "microcom": "dstX", "mkdir": "mpv", "mkdosfs": "bcfhilmnrsvACFIRS", "mke2fs": "bcfgijlmnoqrvEFGIJLMNOSTU", "mkfifo": "m",
    "mknod": "m", "mkpasswd": "amsPS", "mkswap": "L", "mktemp": "dpqtu", "modinfo": "adlnpF0", "modprobe": "ablqrsvD",
    "more": "dflsu", "mount": "afinorstvwOT", "mt": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "mv": "finv",
    "nameif": "cs", "nc": "efilpw", "netstat": "aelnrtuwx", "nl": "bipsvw", "nproc": "",
    "nslookup": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01",
    "nuke": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "od": "abcdfhijlostvwxANS", "partprobe": "",
    "passwd": "adlu", "paste": "ds", "patch": "fgipuENR", "pidof": "", "ping": "cinpqstvwAIW", "ping6": "cinpqstvwAIW",
    "pivot_root": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "ps": "adefloATZ", "pwd": "LP", "rdate": "ps",
    "readlink": "fnqsv", "realpath": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01",
    "renice": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01",
    "reset": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01",
    "resume": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "rev": "", "rm": "firvR", "rmdir": "pv",
    "rmmod": "afsw", "route": "enA", "rpm2cpio": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "run-init": "cdn",
    "run-parts": "au", "sed": "efinrE", "setkeycodes": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01",
    "sha1sum": "bcstw", "sha256sum": "bcstw", "sha512sum": "bcstw", "shred": "fnuvxz", "shuf": "einoz",
    "sort": "bcdfgikmnorstuzMSTV", "stat": "cftL", "static-sh": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01",
    "strings": "afnot", "stty": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "svc": "acdhikoptux",
    "svok": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "swapoff": "ae", "swapon": "ade", "switch_root": "c",
    "sync": "df", "sysctl": "aenpqwA", "tac": "", "tail": "cfnqsvF01",
    "tc": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "tee": "ai", "telnet": "al", "tftp": "bglpr",
    "top": "bdn", "touch": "acdfhmrt", "tr": "cdsC", "traceroute": "dfilmnpqrstvwxzFI", "traceroute6": "dfilmnpqrstvwxzFI",
    "truncate": "cs", "tty": "s", "tunctl": "dft", "ubirename": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01",
    "uevent": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "umount": "acdfilnrtv", "uname": "aimnoprsv",
    "uncompress": "cf", "unexpand": "aft", "uniq": "cdfisuw", "unix2dos": "du", "unlzma": "cdfkqtv", "unxz": "cdfkqtv",
    "unzip": "djlnopqvx", "uptime": "s", "uudecode": "o", "uuencode": "m",
    "vconfig": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "w": "", "wc": "clmwL", "wget": "cnqtOPSTUY",
    "which": "a", "who": "aH", "whoami": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", "xxd": "acglps",
    "xz": "cdfkqtv", "xzcat": "cdfkqtv", "zcat": "cdfknqtv",
}
#: The ones whose options end at the first operand.
_OPTIONS_FIRST = {"nice", "ionice", "renice"}
#: Options that take a value and are not written ``-x WORD`` in the usage.
_VALUED = {"sort": "ktoST", "grep": "ABCef", "egrep": "ABCef", "fgrep": "ABCef", "awk": "vfFe", "sed": "ef", "stat": "c", "od": "AjNtw",
           "hexdump": "efns", "xxd": "clgs", "mount": "ot", "umount": "t", "ln": "S", "nc": "wipe", "uniq": "fsw", "diff": "LSU"}


def _usage(applet: str) -> str:
    said = said_exactly("busybox", [applet, "--help"])
    return split(said[0])[0][1] if said is not None and said[0] else ""


def _takes_value(applet: str, letter: str) -> bool:
    return letter in _VALUED.get(applet, "") or bool(re.search(rf"-{re.escape(letter)} ?[A-Z0-9'<{{]", _usage(applet)))


def refused(applet: str, arguments: list[str]) -> Optional[tuple[str, int]]:
    """The answer to an option the applet does not have."""
    letters = _OPTIONS.get(applet)
    if letters is None:
        return None
    ahead = iter(arguments)
    for word in ahead:
        if word == "--" or applet in _OPTIONS_FIRST and not word.startswith("-"):
            return None
        if word.startswith("--"):
            name = word[2:].partition("=")[0]
            if f"--{name}" not in _usage(applet) and not _LONG.get(applet, "").count(f" {name} "):
                return err(f"{applet}: unrecognized option '{word}'\n{_usage(applet)}"), 1
            continue
        if len(word) < 2 or word[0] != "-":
            continue
        for at, letter in enumerate(word[1:], 2):
            if letter.isdecimal():
                break
            if letter not in letters:
                return err(f"{applet}: invalid option -- '{letter}'\n{_usage(applet)}"), 1
            if _takes_value(applet, letter):
                if at == len(word):
                    if next(ahead, None) is None:
                        return err(f"{applet}: option requires an argument -- '{letter}'\n{_usage(applet)}"), 1
                break
    return None


#: Long options it takes and does not mention.
_LONG = {
    "rm": " recursive force interactive ", "cp": " recursive archive force parents ", "mkdir": " parents mode verbose ", "touch": " no-create date reference ",
    "ls": " all almost-all color full-time ", "grep": " color ", "head": " bytes lines ", "tail": " bytes lines ", "chown": " recursive ",
    "rmdir": " ignore-fail-on-non-empty parents ", "wc": " ", "gzip": " stdout ", "gunzip": " stdout ", "sort": " ",
    "sed": " in-place regexp-extended quiet silent expression ", "du": " ", "date": " date utc rfc-2822 ", "readlink": " ", "crontab": " ",
}


# -- complaints --------------------------------------------------------------------

_CANT_OPEN = "{a}: can't open '{p}': {r}"
#: How each words "this file: that reason"; the rest say just that.
_FORMS = {
    **dict.fromkeys(("cat", "tail", "uniq", "dd", "tar", "less", "more", "md5sum", "sha1sum", "sha256sum", "sha512sum", "sha3sum", "dos2unix"), _CANT_OPEN),
    "rm": "{a}: can't remove '{p}': {r}", "mv": "{a}: can't rename '{p}': {r}", "mkdir": "{a}: can't create directory '{p}': {r}",
    "rmdir": "{a}: '{p}': {r}", "cp": "{a}: can't stat '{p}': {r}", "stat": "{a}: can't stat '{p}': {r}", "diff": "{a}: can't stat '{p}': {r}",
    "insmod": "{a}: can't insert '{p}': {r}", "env": "{a}: can't execute '{p}': {r}", "umount": "{a}: can't unmount {p}: {r}",
}
_PATHED = re.compile(
    r"(?:\w+): (?:(?P<how>cannot (?:access|open|stat|remove|touch|read:?|create (?:directory|regular file|fifo))|can't (?:read|open)|failed to (?:remove|open|access|create (?:symbolic|hard) link))"
    r" )?(?P<quote>['‘\"`]?)(?P<path>.+?)(?P=quote)?['’]?(?: for reading)?:(?: Cannot open:)? (?P<why>[A-Z][A-Za-z ,()-]+)$")
#: Called wrongly: it answers with its usage.
_MISUSED = re.compile(r"missing (?:file |destination |destination file )?operand|extra operand|you must specify|option requires|usage:|Usage:|"
                      r"invalid floating point argument|Destination address required")
_REWORDED: list[tuple[str, str]] = [
    (r"cp: (?:-r not specified; )?omitting directory '(.*)'", r"cp: omitting directory '\1'"),
    (r"chmod: invalid mode: ‘(.*)’", r"chmod: invalid mode '\1'"),
    (r".*?\bkill: \((-?\d+)\) - (.*)", r"kill: can't kill pid \1: \2"),
    (r".*?\bkill: (.*): arguments must be process or job IDs", r"kill: invalid number '\1'"),
    (r"kill: usage: .*", "kill: you need to specify whom to kill"),
    (r"sleep: invalid time interval ‘(.*)’", r"sleep: invalid number '\1'"),
    (r".*?\bprintf: (.*): invalid number", r"printf: invalid number '\1'"),
    (r"id: ‘(.*)’: no such user", r"id: unknown user \1"),
    (r"ping: (.*): (?:Name or service not known|Temporary failure in name resolution)", r"ping: bad address '\1'"),
    (r"date: invalid date ‘(.*)’", r"date: invalid date '\1'"),
    (r"su: user (.*) does not exist", r"su: unknown user \1"),
    (r"passwd: user '(.*)' does not exist", r"passwd: unknown user \1"),
    (r"(?:gzip|gunzip): (.*): unknown suffix -- ignored", r"gunzip: \1: unknown suffix - ignored"),
    (r"bzip2: (.*) is not a bzip2 file\.", r"bunzip2: \1: unknown suffix - ignored"),
    (r"bzip2: Can't open input file (.*): (.*)\.", r"bzip2: \1: \2"),
    (r"tar: This does not look like a tar archive|gzip: stdin: not in gzip format", "tar: short read"),
    (r"tar: Exiting with failure status due to previous errors", "tar: error exit delayed from previous errors"),
    (r"tar: (.*): Cannot stat: (.*)", r"tar: \1: \2"),
    (r"unzip:  cannot find or open (.*), \1\.zip or .*", r"unzip: can't open \1[.zip]"),
    (r"sysctl: cannot stat /proc/sys/(.*): No such file or directory", r"sysctl: error: '\1' is an unknown key"),
    (r"mount: (.*): can't find in /etc/fstab\.", r"mount: can't find \1 in /etc/fstab"),
    (r"mount: (.*): mount point does not exist\.", r"mount: mounting on \1 failed: No such file or directory"),
    (r"umount: (.*): (?:no mount point specified|not mounted)\.", r"umount: can't unmount \1: Invalid argument"),
    (r"stty: '(.*)': (.*)", r"stty: \1: \2"),
    (r"(?:killall: )?(.*): no process found", r"killall: \1: no process killed"),
    (r"no crontab for (.*)", r"crontab: can't open '\1': No such file or directory"),
    (r"telnet: Unable to connect to remote host: (.*)", r"telnet: can't connect to remote host: \1"),
    (r"expr: non-integer argument", "expr: non-numeric argument"),
    (r"awk: cmd\. line:1: fatal: cannot open file `(.*)' for reading \((.*)\)", r"awk: \1: \2"),
]
_COMPILED = [(re.compile(old), new) for old, new in _REWORDED]


def _complaint(applet: str, text: str) -> Optional[str]:
    """One line of standard error; None leaves it out."""
    if text.startswith("Try '") or text == "tar: Error is not recoverable: exiting now" or text.startswith("tar: Child returned"):
        return None
    for old, new in _COMPILED:
        if old.fullmatch(text):
            return old.sub(new, text)
    if applet == "expr" and "missing operand" in text:
        return "expr: too few arguments"
    found = _PATHED.fullmatch(text)
    if found is None:
        return text
    how, path, why = found["how"] or "", found["path"], found["why"]
    if why == "Is a directory":
        if applet == "cat":
            return "cat: read error: Is a directory"
        if applet == "rm":
            return f"rm: '{path}' is a directory"
        if applet in ("grep", "egrep", "fgrep"):
            return None
    if applet == "df":
        return f"df: {path}: can't find mount point"
    if applet == "cp" and "create" in how:
        return f"cp: can't create '{path}': {why}"
    if applet in ("gunzip", "zcat") and path.endswith(".gz"):
        path = path[:-3]
    return _FORMS.get(applet, "{a}: {p}: {r}").format(a=applet, p=path, r=why)


def _complaints(applet: str, text: str) -> str:
    lines = text.splitlines()
    if any(_MISUSED.search(line) for line in lines) and applet not in ("kill", "expr"):
        return _usage(applet) or text
    said = [line for line in (_complaint(applet, line) for line in lines) if line is not None]
    return "".join(line + "\n" for line in said)


#: Those that tell trouble from an ordinary "no" by the status.
_OWN_STATUS = {"grep", "egrep", "fgrep", "sort", "cmp", "diff", "expr", "xargs", "find", "test", "[", "awk", *RUNNERS}


# -- what is printed ------------------------------------------------------------------

_LONG_LISTING = re.compile(r"([bcdlps-][-rwxsStT]{9}) +(\d+) +(\S+) +(\S+) +(\d+, +\d+|\S+) (.*)")


def _ls(text: str, arguments: list[str]) -> str:
    human = any(re.fullmatch(r"-\w*h\w*", a) for a in arguments)

    def line(row: str) -> str:
        found = _LONG_LISTING.fullmatch(row)
        if found is None:
            return row
        mode, links, user, group, size, rest = found.groups()
        if "," in size:
            major, minor = size.split(",")
            size = f"{major:>4},{int(minor):>4}"
        return f"{mode} {links:>4} {user[:8]:<8} {group[:8]:<8} {size:>{7 if human else 9}} {rest}"

    return "\n".join(map(line, text.split("\n")))


def _wc(text: str, arguments: list[str]) -> str:
    rows = text.splitlines()
    found = [re.fullmatch(r" *(\d+(?: +\d+)*)(?: (.*))?", row) for row in rows]
    if len(rows) == 1 and found[0] is not None and " " not in found[0][1]:
        return text.lstrip(" ")
    return "".join((" ".join(f"{n:>9}" for n in m[1].split()) + (f" {m[2]}" if m[2] is not None else "") if m else row) + "\n"
                   for row, m in zip(rows, found))


def _human(kilobytes: int) -> str:
    """``make_human_readable_str``: one decimal, whatever the size."""
    value, tenths, unit = kilobytes * 1024, 0, 0
    while value >= 1024 and unit < 8:
        tenths, value, unit = (value % 1024 * 10 + 512) // 1024, value // 1024, unit + 1
    if tenths >= 10:
        value, tenths = value + 1, 0
    return f"{value}.{tenths}{' KMGTPEZY'[unit]}" if unit else str(value)


def _df(text: str, arguments: list[str]) -> str:
    flags = "".join(a[1:] for a in arguments if re.fullmatch(r"-\w+", a))
    typed = "T" in flags
    title = "Size" if "h" in flags else "1M-blocks" if "m" in flags else "1K-blocks"
    out = [f"{'Filesystem':<20} " + (f"{'Type':<10} " if typed else "") + f"{title:>9}{'Used':>10} Available Use% Mounted on"]
    for row in text.splitlines()[1:]:
        columns = row.split(None, 6)
        if len(columns) < 7:
            continue
        name, kind, *sizes, share, where = columns
        shown = [_human(int(n)) if "h" in flags else str((int(n) + 512) // 1024) if "m" in flags else n for n in sizes]
        lead = f"{name:<20}" if len(name) <= 20 else f"{name}\n{'':<20}"
        out.append(f"{lead} " + (f"{kind:<10} " if typed else "") + " ".join(f"{n:>9}" for n in shown) + f" {share:>4} {where}")
    return "\n".join(out) + "\n"


def _ps(text: str, arguments: list[str]) -> str:
    """From ``ps -eo pid,user:32,comm:16,args``."""
    out, rows = ["PID   USER     COMMAND"], text.splitlines()[1:]
    for row in rows:
        pid, user, name, command = (row.split(None, 3) + ["", "", ""])[:4]
        first = command.split(" ", 1)[0].rsplit("/", 1)[-1].lstrip("-")
        if row is rows[-1]:
            command = " ".join(["busybox ps", *arguments])
        elif not command.startswith("[") and not first.startswith(name):
            command = f"{{{name}}} {command}"
        out.append(f"{pid:>5} {user[:8]:<8} {command}")
    return "\n".join(out) + "\n"


def _changes(old: str, new: str) -> Callable[[str, list[str]], str]:
    pattern = re.compile(old, re.M)
    return lambda text, arguments: pattern.sub(new, text)


def _unified(text: str, arguments: list[str]) -> str:
    return re.sub(r"(?m)^((?:---|\+\+\+) [^\t\n]+)\t.*$", r"\1", text)


def _ping(text: str, arguments: list[str]) -> str:
    text = re.sub(r"(?m)^(PING .*\)) (\d+)\(\d+\) bytes of data\.$", r"\1: \2 data bytes", text)
    # The first packet is number 0 here, and the times have three decimals.
    text = re.sub(r"(?m)^(\d+ bytes from )(?:\S+ \()?([^\s():]+)\)?: icmp_seq=(\d+) ttl=(\d+) time=([\d.]+) ms$",
                  lambda m: f"{m[1]}{m[2]}: seq={int(m[3]) - 1} ttl={m[4]} time={float(m[5]):.3f} ms", text)
    text = re.sub(r"(?m)^(\d+ packets transmitted, \d+) received(?:, \+\d+ errors)?, ([\d.]+)% packet loss.*$",
                  lambda m: f"{m[1]} packets received, {int(float(m[2]))}% packet loss", text)
    return re.sub(r"(?m)^rtt min/avg/max/mdev = ([\d.]+/[\d.]+/[\d.]+)/[\d.]+ ms$", r"round-trip min/avg/max = \1 ms", text)


def _kill(text: str, arguments: list[str]) -> str:
    if arguments != ["-l"]:
        return text
    found = re.findall(r"(\d+)\) SIG(\w+)", text)
    return "".join(f"{number:>2}) {'POLL' if name == 'IO' else name}\n" for number, name in found if int(number) < 32)


_PRINTED: dict[str, Callable[[str, list[str]], str]] = {
    "ls": _ls, "wc": _wc, "df": _df, "ps": _ps, "diff": _unified,
    "cmp": _changes(r" differ: byte (\d+)", r" differ: char \1"),
    "mkdir": _changes(r"^mkdir: created directory '", "created directory: '"),
    "mv": _changes(r"^renamed ", ""),
    "tar": _changes(r"^([-dlbcps][-rwxsStT]{9} .*? \d{4}-\d\d-\d\d \d\d:\d\d) ", r"\1:00 "),
    "cal": _changes(r" +$", ""),
    "uname": _changes(r"x86_64 x86_64 x86_64 GNU/Linux$", "x86_64 GNU/Linux"),
    "renice": lambda text, arguments: "",
    "telnet": _changes(r"^Trying .*\n", ""),
    "passwd": _changes(r"^passwd: password (?:expiry information changed|updated successfully)\.$", "passwd: password for root changed by root"),
    "mktemp": _changes(r"(tmp\.\w{6})\w{4}$", r"\1"),
    "netstat": _changes(r"(State)$", r"\1       "),
    "ip": _changes(r"( qdisc \w+)(?: state \w+)?(?: mode \w+)?(?: group \w+)?( qlen)", r"\1\2"),
    "ping": _ping,
    "kill": _kill,
}


def names() -> list[str]:
    """What this busybox can be called as, from its own list."""
    text, _status = recorded("busybox", "--help") or ("", 0)
    return re.findall(r"[^\s,]+", text.partition("defined functions:")[2])


def has(name: str) -> bool:
    return name in names()


def shell_help() -> str:
    """The ``help`` of its shell: the builtins, then the applets."""
    out, row = ["Built-in commands:", "------------------"], ""
    for name in [*_ASH_LIST.split(), *names()]:
        row += (" " if row else "\t") + name
        if len(row) > 60:
            out.append(row)
            row = ""
    return "\n".join([*out, row] if row else out) + "\n"


_ASH_LIST = (". : [ [[ alias bg break cd chdir command continue echo eval exec exit export false fg getopts hash help history jobs kill let "
             "local printf pwd read readonly return set shift source test times trap true type ulimit umask unalias unset wait")


def asked(applet: str, arguments: list[str]) -> list[str]:
    """The full program's arguments that give what the applet's are for."""
    if applet == "ps":
        return ["-eo", "pid,user:32,comm:16,args"]
    if applet == "df":
        return ["-T", *(a for a in arguments if not re.fullmatch(r"-\w+", a))]
    if applet == "diff" and not any(re.fullmatch(r"-\w*[uUq]\w*", a) for a in arguments):
        return ["-u", *arguments]
    return arguments


def answered(applet: str, arguments: list[str], said: str, status: int) -> tuple[str, int]:
    """The full program's answer, as busybox gives it."""
    printed = _PRINTED.get(applet)
    pieces: list[tuple[int, str]] = []
    for fd, text in split(said):
        if fd == STDERR:
            text = _complaints(applet, text)
            if applet == "telnet" and arguments:
                text = text.replace("remote host: ", f"remote host ({arguments[0]}): ")
            if applet == "dd":
                text = re.sub(r"(?m)^\d+ bytes .*copied, .*\n", "", text)
            elif applet == "wc":
                empty = re.findall(r"(?m)^wc: (.*): Is a directory$", text)
                pieces.append((STDOUT, "".join(f"{0:>9} {0:>9} {0:>9} {name}\n" for name in empty)))
        elif fd == STDOUT and printed is not None:
            text = printed(text, arguments)
        pieces.append((fd, text))
    complained = any(fd == STDERR and text for fd, text in pieces)
    if applet == "tail" and complained and not any(fd == STDOUT and text for fd, text in pieces):
        pieces.append((STDERR, "tail: no files\n"))
    if applet == "df" and complained and not any(fd == STDOUT for fd, _text in pieces):
        pieces.insert(0, (STDOUT, _df("", arguments)))
    if status > 1 and applet not in _OWN_STATUS or status == 2 and applet == "awk":
        status = 1
    if applet in ("grep", "egrep", "fgrep") and status == 2 and not complained:
        status = 1
    return join(pieces), status


# -- the ones worked out here -------------------------------------------------------------

def _ifconfig(identity: HostIdentity, arguments: list[str]) -> tuple[str, int]:
    rx_bytes, rx, tx_bytes, tx = hostfacts.interface_counters(identity)
    mac = identity.mac.split(":")
    link_local = f"fe80::{int(mac[0], 16) ^ 2:x}{mac[1]}:{mac[2]}ff:fe{mac[3]}:{mac[4]}{mac[5]}"

    def counters(rx: int, rx_bytes: int, tx: int, tx_bytes: int) -> str:
        def shown(count: int) -> str:
            value, unit = float(count), 0
            while value >= 1024 and unit < 6:
                value, unit = value / 1024, unit + 1
            return f"{count} ({value:.1f} {['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'][unit]})"

        return (f"          RX packets:{rx} errors:0 dropped:0 overruns:0 frame:0\n"
                f"          TX packets:{tx} errors:0 dropped:0 overruns:0 carrier:0\n"
                "          collisions:0 txqueuelen:1000 \n"
                f"          RX bytes:{shown(rx_bytes)}  TX bytes:{shown(tx_bytes)}\n\n")

    cards = {
        "eth0": f"eth0      Link encap:Ethernet  HWaddr {identity.mac.upper()}  \n"
                f"          inet addr:{identity.ip}  Bcast:{identity.gateway.rsplit('.', 1)[0]}.255  Mask:{identity.netmask}\n"
                f"          inet6 addr: {link_local}/64 Scope:Link\n"
                "          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n" + counters(rx, rx_bytes, tx, tx_bytes),
        "lo": "lo        Link encap:Local Loopback  \n"
              "          inet addr:127.0.0.1  Mask:255.0.0.0\n"
              "          inet6 addr: ::1/128 Scope:Host\n"
              "          UP LOOPBACK RUNNING  MTU:65536  Metric:1\n" + counters(2104, 184320, 2104, 184320),
    }
    names = [a for a in arguments if not a.startswith("-")]
    if not names:
        return "".join(cards.values()), 0
    if len(names) > 1:
        return "", 0  # a setting, which is taken without a word
    if names[0] not in cards:
        return err(f"ifconfig: {names[0]}: error fetching interface information: Device not found\n"), 1
    return cards[names[0]], 0


def _lsmod(identity: HostIdentity, arguments: list[str]) -> tuple[str, int]:
    return "Module                  Size  Used by    Not tainted\n" + "".join(
        f"{name:<19} {size:>8} {used:>2} {'' if by == '-' else by.rstrip(',')}\n" for name, size, used, by in procfs.MODULES), 0


_OWN: dict[str, Callable[[HostIdentity, list[str]], Optional[tuple[str, int]]]] = {"ifconfig": _ifconfig, "lsmod": _lsmod}


def time_taken(status: int, took: float = 0.0) -> str:
    failed = f"Command exited with non-zero status {status}\n" if status else ""
    return failed + f"real\t{int(took // 60)}m {took % 60:.2f}s\nuser\t0m 0.00s\nsys\t0m 0.00s\n"


def own(applet: str, identity: HostIdentity, arguments: list[str]) -> Optional[tuple[str, int]]:
    """The answer of an applet that shares nothing with the program."""
    if applet == "find" and "-ls" in arguments:
        return err(f"find: unrecognized: -ls\n{_usage('find')}"), 1
    if applet == "free" and any(a not in ("-b", "-k", "-m", "-g") for a in arguments):
        return err(_usage("free")), 1
    if applet == "kill" and arguments[:1] == ["-l"] and len(arguments) == 2 and arguments[1].isdecimal() and int(arguments[1]) > 64:
        return arguments[1] + "\n", 0
    worked_out = _OWN.get(applet)
    return worked_out(identity, arguments) if worked_out is not None else None
