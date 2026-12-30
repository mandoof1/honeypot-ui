"""What a real Ubuntu 20.04 server answers, for comparison with the decoy.

The decoy claims to be a stock Ubuntu 20.04 server. Canonical publishes that
server's root filesystem, so what it would have answered can be observed
instead of remembered: the same command line is given to the real bash and
the real tools inside a sandbox, and to the emulator, and the two compared.

**Safety.** The command lines come from attackers, so two independent things
stand between them and this machine:

1. :func:`refusal` lets through only lines made entirely of programs on
   ``READ_ONLY`` or ``LOCAL_WRITES`` (which touch files in the sandbox's own
   scratch space), and downloaders, for which see below. Anything that would
   run something the attacker brought, an interpreter or a path outside the
   system directories, is never executed. A line in which no command is found
   (a comment, an unclosed quote, binary) goes to ``bash -n``, which reports
   on syntax and runs nothing.
2. bubblewrap runs the rest with no network, in its own process, user, IPC
   and mount namespaces, on a copy-on-write view of the filesystem that is
   discarded afterwards (``/usr`` stays read-only), with only the
   capabilities that change files, and limits on time, open files, file size
   and memory.

**Downloads.** What a dropper does most is fetch a file and run it. A line that
fetches gets a sandbox in which every address leads to :mod:`internet`, in the
same sandbox, whose answer to any request is a script that does nothing. The
network namespace has no way out, so no server of an attacker's is contacted.
The fetched file may then be run, but only where the line has no other way of
putting something into it (:func:`_runs_only_downloads`).

The sandbox is not a booted machine: there is no systemd, no login record and
no disk of its own, so ``w``, ``systemctl`` and ``df`` answer differently from
a server whatever the decoy does. ``SANDBOX_BOUND`` lists the programs that
report on such state. When the sandbox answers, a server would too; when it
fails or is silent, that says nothing, and the comparison says so.
"""

from __future__ import annotations

import asyncio
import posixpath
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from honeypot.core.shell_parser import inner_statements, parse
from honeypot.core.shell_syntax import strip_markers

READ_ONLY = frozenset(
    "awk mawk sed grep egrep fgrep cat tac head tail cut sort uniq wc tr tee rev nl paste "
    "ls stat file du df find date uptime who w whoami id groups env printenv tty hostname uname arch "
    "ps nproc free lsblk lsb_release lscpu lsmod lspci lsusb which whereis type echo printf true false : "
    "test [ [[ expr dirname basename realpath readlink seq md5sum sha1sum sha256sum base64 od hexdump xxd "
    "busybox cd pwd export set unset history last lastlog dmesg locale getent hostnamectl timedatectl uptime "
    "netstat ss ifconfig ip route arp mount dpkg dpkg-query apt-cache systemctl service crontab "
    "ulimit umask alias read clear reset sleep sync top dmidecode getconf exit logout command column cmp diff comm".split()
)
LOCAL_WRITES = frozenset("touch mkdir rmdir rm cp mv ln chmod chown chattr lsattr passwd chpasswd dd kill pkill killall nano vim vi".split())
#: Answered by the sandbox's own internet.
FETCHERS = frozenset("wget curl tftp".split())
_INTERPRETERS = frozenset("sh bash dash perl python python3".split())
#: Programs that put what they are told into a file named in their arguments.
_WRITERS = frozenset("tee dd cp mv ln sed touch nano vim vi".split())
#: Commands answered from the state of a running machine the sandbox is not.
SANDBOX_BOUND = frozenset(
    "w who last lastlog uptime ps top df lsblk mount systemctl service hostnamectl timedatectl dmesg lspci "
    "lsusb lsmod dmidecode netstat ss ifconfig ip route arp free lscpu nproc hostname uname date passwd "
    "chpasswd kill pkill killall env printenv set export tty ulimit crontab history du find chattr lsattr ls clear reset".split()
)
KEYWORDS = frozenset("if then else elif fi for while until do done in case esac { } ! ( )".split())
_ASSIGNMENT = re.compile(r"^[A-Za-z_]\w*\+?=")
#: Stands for what a substituted command prints.
_PRINTED = "_printed_"
_SYSTEM_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/")
_OUTSIDE = re.compile(r"/proc/(?:self|\d+)/(?:mem|root|fd)|/dev/tcp|/dev/udp|>\s*/(?:sys|proc)/|/dev/(?:k?mem|[svxh]+d[a-z]|nvme|loop|mapper|disk|watchdog|net/)")

#: A search path on which only the host's own programs are.
_HOST_PATH = re.compile(r"""["']?(?:(?:\$\{?PATH\}?|(?:/usr/local|/usr)?/s?bin|/usr/games|/snap/bin)(?::|(?=["']?$)))*["']?""")

MAX_OUTPUT = 256 * 1024


def _stages(line: str) -> list[list]:
    """Every pipeline of a line, those inside its loops and blocks included."""
    found, waiting = [], [parse(line, mark=True).statements]
    while waiting:
        for _connector, pipeline in waiting.pop():
            found.append(pipeline)
            for stage in pipeline:
                waiting.extend(inner_statements(stage))
    return found


def programs(line: str) -> list[str]:
    """The command words of a line, or raise ValueError when unsure."""
    found: list[str] = []
    try:
        pipelines = _stages(line)
    except Exception as exc:
        raise ValueError("unparseable") from exc
    for pipeline in pipelines:
        for stage in pipeline:
            words = [strip_markers(w) for w in stage.words]
            while words and (words[0] in KEYWORDS or _ASSIGNMENT.match(words[0])):
                words = words[1:]
            if words and posixpath.basename(words[0]) == "busybox" and len(words) > 1:
                # An applet is judged like the program it stands for.
                if not re.fullmatch(r"[A-Z]{4,8}", words[1]):
                    words = words[1:]
            if words:
                previous = found[-1] if found and stage is not pipeline[0] else ""
                if words in (["bash"], ["sh"]) and posixpath.basename(previous) in ("passwd", "chpasswd"):
                    # `… | passwd | bash`: neither writes to its standard
                    # output, so there is nothing for the shell to run.
                    continue
                if words in (["bash"], ["sh"]) and stage is pipeline[0] and not stage.redirects and stage.heredoc is None:
                    # Alone, it reads a standard input that is empty.
                    words = [":"]
                elif words[:2] in (["scp", "-t"], ["ssh", "-V"], ["ping"]):
                    # Harmless called like this, which is all anyone does.
                    words = [":"]
                found.append(words[0])
                if posixpath.basename(words[0]) in ("awk", "mawk", "sed") and any("|" in w for w in words[1:]):
                    # awk's `print | "cmd"` and `"cmd" | getline`.
                    raise ValueError("can run a program from inside another")
                if words[0] in ("command", "xargs", "sudo", "nohup", "env", "time", "exec", "eval"):
                    raise ValueError("runs another command")
    return found


#: Downloader options that put the attacker's words (the address, a format)
#: into a file: curl's ``-w`` and ``-K``, wget's logs and settings, and any
#: long option but these.
_WRITES_WHAT_IT_IS_TOLD = re.compile(
    r"\s-[A-Za-z]*[wKe]|\bwget\b[^;|&]*\s-[A-Za-z]*[oa]\b"
    r"|\s--(?!no-check-certificate|quiet|silent|insecure|location|tries|timeout|max-time|connect-timeout)[a-z]"
)


def _fetched_names(line: str) -> set[str]:
    """What the files a line fetches are called once they are there."""
    urls = re.findall(r"https?://[^\s'\"|;&<>]+/[^\s'\"|;&<>]+|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/[^\s'\"|;&<>]+", line)
    named = re.findall(r"\s-(?:[A-Za-z]*[Oorg]|c get)\s*([\w./-]+)", line)
    return {posixpath.basename(name) for name in (*urls, *named)} - {"", "-", "null"}


def _runs_only_downloads(line: str) -> bool:
    """Whether everything a line runs that is not the host's is what it fetched.

    Not where the line could also have written into that file itself: what
    runs would then be the attacker's, and not :data:`internet.FILE`.
    """
    if "<<" in line or _WRITES_WHAT_IT_IS_TOLD.search(line):
        return False
    fetched = _fetched_names(line)
    for pipeline in _stages(line):
        called = [[strip_markers(w) for w in stage.words] for stage in pipeline]
        for stage, words in zip(pipeline, called):
            base = posixpath.basename(words[0]) if words else ""
            if not base or base in FETCHERS:
                continue
            if base in _WRITERS or any(r.target != "/dev/null" for r in stage.redirects if r.target and not str(r.target).isdigit()):
                return False
            if "/" in words[0] and not words[0].startswith(_SYSTEM_DIRS) and base not in fetched:
                return False
            if base in _INTERPRETERS and (
                    len(words) > 2 or len(words) == 2 and posixpath.basename(words[1]) not in fetched
                    or len(words) == 1 and (stage is pipeline[0] or posixpath.basename(called[0][0]) not in FETCHERS)):
                return False
    return True


def _nowhere(path: str) -> bool:
    """Whether a path is somewhere a stock server has no programs at all."""
    if not re.fullmatch(r"[\w./~+-]+", path) or ".." in path:
        return False
    return path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "~/")) or path.count("/") == 1 and path[0] == "/"


def _changes_files(line: str) -> bool:
    """Whether a line could put a file where there was none."""
    if any(posixpath.basename(name) in LOCAL_WRITES | FETCHERS | _WRITERS for name in programs_within(line)):
        return True
    return any(r.op != "<" and r.target != "/dev/null" and not r.op.endswith("&")
               for pipeline in _stages(line) for stage in pipeline for r in stage.redirects)


def kind(line: str) -> str:
    """How a line that is not refused is run: ``syntax``, ``fetch`` or ``run``."""
    names = {posixpath.basename(name) for name in programs_within(line)}
    if names:
        return "fetch" if names & FETCHERS else "run"
    # Assignments and bare redirections do something; anything else in which
    # no command was found might hold one this parser cannot see.
    stages = [stage for pipeline in _stages(line) for stage in pipeline]
    plain = all(_ASSIGNMENT.match(strip_markers(word)) for stage in stages for word in stage.words)
    return "run" if stages and plain and not line.lstrip().startswith("#") else "syntax"


def _closing(text: str, start: int, closer: str) -> int:
    """Where a substitution opened before ``start`` ends, or -1."""
    depth, quote, i = 1, "", start
    while i < len(text):
        c = text[i]
        if c == "\\" and quote != "'":
            i += 1
        elif quote:
            quote = "" if c == quote else quote
        elif c in "'\"" and closer == ")":
            quote = c
        elif c == closer:
            depth -= 1
            if not depth:
                return i
        elif c == "(" and closer == ")":
            depth += 1
        i += 1
    return -1


def _split_open(line: str) -> list[str]:
    """The line and every command line inside its substitutions, each alone.

    A substitution leaves :data:`_PRINTED` behind, so that a line which runs
    what another command prints has that for its command word.
    """
    found, outer, quote, i = [], "", "", 0
    while i < len(line):
        c, two = line[i], line[i:i + 2]
        if quote == "'":
            quote = "" if c == "'" else quote
        elif c == "\\":
            outer, i = outer + two, i + 2
            continue
        elif c == '"':
            quote = "" if quote else c
        elif c == "'" and not quote:
            quote = c
        elif line.startswith("$((", i) and (end := line.find("))", i)) > 0 and not re.search(r"\$\(|`", line[i + 3:end]):
            outer, i = outer + "0", end + 2
            continue
        elif c == "`" or two == "$(" or two in ("<(", ">(") and not quote:
            start = i + (1 if c == "`" else 2)
            end = _closing(line, start, "`" if c == "`" else ")")
            if end < 0:
                return [line]
            inside = line[start:end]
            found += _split_open(re.sub(r"\\([`$\\])", r"\1", inside) if c == "`" else inside)
            outer, i = outer + _PRINTED, end + 1
            continue
        outer, i = outer + c, i + 1
    return [outer, *found]


def programs_within(line: str) -> list[str]:
    return [name for part in _split_open(line) for name in programs(part)]


def refusal(line: str, installed: frozenset[str] = frozenset()) -> Optional[str]:
    """Why a line must not be run even in the sandbox, or None.

    ``installed`` names every program the reference has. A bare word that is
    not among them cannot start anything, there or here, and what the shell
    says about it is worth comparing.
    """
    if len(line) > 4096 or "\x00" in line or "\n" in line:
        return "not a single short line"
    if _OUTSIDE.search(line) or "ld.so" in line:
        return "names a device or process path"
    if "&" in line.replace("&&", "").replace(">&", "").replace("&>", ""):
        return "starts something in the background"
    if any(not _HOST_PATH.fullmatch(value) for value in re.findall(r"\bPATH=([^\s;&|]*)", line)):
        return "looks for programs somewhere else"
    # The commands inside substitutions are checked like the line itself.
    parts = _split_open(line)
    body = "\n".join(parts)
    if re.search(r"(?:>|\b(?:cp|mv|ln|touch|mkdir)\b[^|;&]*)\s*(?:/usr/|/s?bin/)", body):
        return "writes where programs live"
    if re.search(r"\bexec(?:dir)?\b|-ok\b|-delete\b|-fprint|/e\b", body) or (
            "awk" in body and re.search(r"\b(?:system|getline)\b", body)):
        return "can run a program from inside another"
    try:
        names = programs_within(line)
    except ValueError as exc:
        return str(exc)
    online = any(posixpath.basename(name) in FETCHERS for name in names)
    if online and "askpass" in line:
        return "can run a program from inside another"
    if online and re.search(r"https://|ftp://", line):
        return "fetches in a way the sandbox's internet cannot answer"
    trusted = online and len(parts) == 1 and _runs_only_downloads(line)
    for name in names:
        base = posixpath.basename(name)
        if _PRINTED in name:
            return "runs what another command prints"
        if online and base in FETCHERS or trusted and (base in _INTERPRETERS or "/" in name):
            continue
        if "/" in name and not name.startswith(_SYSTEM_DIRS):
            if installed and _nowhere(name) and not _changes_files(line):
                continue
            return "runs a path of its own"
        if installed and "/" not in name and re.fullmatch(r"[\w.+:-]+", name) and name not in installed:
            continue
        if base in ("bash", "sh") or (base not in READ_ONLY and base not in LOCAL_WRITES):
            return f"not on the list: {base[:24]}"
    return None


#: Files the published filesystem lacks because a server's first boot and its
#: owner write them. The key belongs to nobody.
_FIRST_BOOT = (
    "echo 3f1c2a9be4d84c0e9d1b7a6652c0f8ae > /etc/machine-id; "
    f"echo 'ssh-ed25519 {'A' * 24}IGhvbmV5c2VudGluZWwtcmVmZXJlbmNlLW9ubHk= admin' > /root/.ssh/authorized_keys; "
)
#: Every address leads back here; the line itself runs without the means to
#: change that.
_ONLINE = """mkdir -p /run/systemd/resolve; echo nameserver 127.0.0.1 > /run/systemd/resolve/stub-resolv.conf
ip link set lo up; ip route add local 0.0.0.0/0 dev lo
python3 -I /run/internet.py /run/ready {ports} >/dev/null 2>&1 </dev/null &
until [ -e /run/ready ]; do sleep 0.02; done
drop=-net_admin,-net_bind_service,-setpcap
exec setpriv --ambient-caps=$drop --inh-caps=$drop --bounding-set=$drop /bin/bash -c '{then}' bash "$1"
"""


@dataclass
class Answer:
    stdout: str
    stderr: str
    status: int

    @property
    def text(self) -> str:
        return self.stdout + self.stderr


#: What the reference calls itself: no word a program would use, because it is
#: taken out of every answer before the words are compared.
HOSTNAME = "real-host"


class Reference:
    """The real userland, one throwaway sandbox per command line."""

    def __init__(self, root: Path, hostname: str = HOSTNAME, parallel: int = 3) -> None:
        self.root = root
        self.hostname = hostname
        self.slots = asyncio.Semaphore(parallel)
        self.bwrap = shutil.which("bwrap")
        if self.bwrap is None:
            raise SystemExit("bubblewrap (bwrap) is required")
        if not (root / "usr/bin/bash").exists():
            raise SystemExit(f"{root} is not an unpacked Ubuntu root filesystem")
        builtins = "alias bg bind break builtin caller cd command compgen complete continue declare dirs disown " \
                   "echo enable eval exec exit export false fc fg getopts hash help history jobs kill let local " \
                   "logout mapfile popd printf pushd pwd read readarray readonly return set shift shopt source " \
                   "suspend test times trap true type typeset ulimit umask unalias unset wait"
        self.installed = frozenset(builtins.split()) | frozenset(
            entry.name for d in ("usr/bin", "usr/sbin", "usr/local/bin", "usr/local/sbin", "usr/games")
            if (root / d).is_dir() for entry in (root / d).iterdir()
        ) | KEYWORDS

    def _argv(self, line: str) -> list[str]:
        script = _FIRST_BOOT + "ulimit -t 5 -f 2048 -v 2000000 -n 256 2>/dev/null; exec /bin/bash -c \"$1\""
        extra: list[str] = []
        how = kind(line)
        if how == "syntax":
            script = script.replace("bash -c", "bash -n -c")
        elif how == "fetch":
            extra = [part for name in ("CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE", "CAP_SETPCAP") for part in ("--cap-add", name)]
            ports = sorted({port for port in re.findall(r":(\d{2,5})(?=/|\s|$)", line) if int(port) < 65536} - {"53", "69"})
            script = _FIRST_BOOT + _ONLINE.format(ports=" ".join(ports), then=script.removeprefix(_FIRST_BOOT))
        return [
            self.bwrap, "--unshare-all", "--die-with-parent", "--new-session",
            # What root needs to change files and passwords, inside a user
            # namespace that owns nothing outside the sandbox.
            "--cap-drop", "ALL", "--cap-add", "CAP_CHOWN", "--cap-add", "CAP_DAC_OVERRIDE",
            "--cap-add", "CAP_FOWNER", "--cap-add", "CAP_FSETID",
            *extra, "--uid", "0", "--gid", "0", "--hostname", self.hostname,
            # Writable, in memory, and gone afterwards. The directories programs
            # are found in stay read-only, so nothing written can be run by name.
            "--overlay-src", str(self.root), "--tmp-overlay", "/",
            "--ro-bind", str(self.root / "usr"), "/usr",
            "--proc", "/proc", "--dev", "/dev",
            "--ro-bind", "/sys/devices/system", "/sys/devices/system",
            "--size", "16777216", "--tmpfs", "/tmp", "--size", "16777216", "--tmpfs", "/var/tmp",
            "--size", "16777216", "--tmpfs", "/dev/shm", "--size", "16777216", "--tmpfs", "/root",
            "--ro-bind", str(self.root / "root/.bashrc"), "/root/.bashrc",
            "--ro-bind", str(self.root / "root/.profile"), "/root/.profile",
            "--ro-bind", str(Path(__file__).with_name("internet.py")), "/run/internet.py",
            "--dir", "/root/.ssh", "--chdir", "/root", "--clearenv",
            "--setenv", "HOME", "/root", "--setenv", "USER", "root", "--setenv", "LOGNAME", "root",
            "--setenv", "SHELL", "/bin/bash", "--setenv", "LANG", "C.UTF-8",
            "--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "/bin/bash", "-c", script, "bash", line,
        ]

    async def run(self, line: str, timeout: float = 6.0) -> Optional[Answer]:
        """The real answer, or None if it did not finish in time."""
        reason = refusal(line, self.installed)
        if reason:
            raise ValueError(f"refused: {reason}")
        async with self.slots:
            process = await asyncio.create_subprocess_exec(
                *self._argv(line), stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            try:
                out, err = await asyncio.wait_for(process.communicate(), timeout)
            except asyncio.TimeoutError:
                return None
            finally:
                if process.returncode is None:
                    process.kill()
        return Answer(
            out[:MAX_OUTPUT].decode("utf-8", "replace"), err[:MAX_OUTPUT].decode("utf-8", "replace"),
            process.returncode or 0,
        )
