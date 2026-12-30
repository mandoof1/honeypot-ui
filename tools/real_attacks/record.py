"""Record what a stock Ubuntu 20.04 server says about itself, for the engine.

    python -m tools.real_attacks.record --root ROOTFS

Writes the files in ``honeypot/core/recorded``. ``ROOTFS`` is an unpacked
Ubuntu 20.04 server root filesystem; its programs are run in a bubblewrap
sandbox with no network, no devices and an empty input, a few seconds each.

Three things are recorded: every program with nothing, ``--help``,
``--version``, ``-V`` and ``-h``; the command lines in ``invocations.txt``,
which are ones whose answer does not depend on the machine; and the names,
sizes and modes of what is installed, with Ubuntu's index of which package
provides which command.

Answers that describe the machine they ran on are left out twice over: the
programs known to give them are listed in ``_ABOUT_THE_MACHINE``, and any
text holding this machine's name, kernel, processor or addresses is dropped.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import gzip
import json
import os
import platform
import re
import sqlite3
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from tools.real_attacks.golden import sandbox

OUTPUT = Path(__file__).resolve().parents[2] / "honeypot" / "core" / "recorded"
INVOCATIONS = Path(__file__).parent / "invocations.txt"
MAX_TEXT = 6000
PARTS = 4
_BINARIES = ("usr/bin", "usr/sbin", "usr/games")
_OPTIONS = ("", "--help", "--version", "-V", "-h")

MAX_FILE = 64 * 1024
#: Directories recorded, and how many levels of each.
_TREES = {
    "etc": 9, "usr/lib/systemd": 4, "usr/lib": 2, "usr/share": 2, "usr/local": 2, "usr/src": 1, "usr/libexec": 2,
    "var": 3, "root": 1, "opt": 1, "srv": 1, "media": 1, "mnt": 1,
}
_WITH_TEXT = ("etc", "root", "usr/lib/systemd", "usr/local")
#: What differs from one host to the next, or is empty in an image.
_OF_THE_HOST = set("""
    /etc/hostname /etc/hosts /etc/machine-id /etc/fstab /etc/timezone /etc/localtime /etc/passwd /etc/passwd-
    /etc/shadow /etc/shadow- /etc/group /etc/group- /etc/gshadow /etc/gshadow- /etc/subuid /etc/subgid /etc/subuid-
    /etc/subgid- /etc/resolv.conf /etc/default/locale /etc/mtab /etc/cloud/build.info /var/lib/dpkg/status
    /etc/ssh/sshd_config.d/60-cloudimg-settings.conf /etc/.pwd.lock
""".split())
#: Run with nothing, these report on the machine.
_ABOUT_THE_MACHINE = set("""
    lspci lsusb lshw lsmem lscpu lsblk blkid ps free df mount findmnt lslocks lsns lsipc dmesg who w users pinky
    uptime date hostname hostid id groups env printenv tty locale localectl timedatectl hostnamectl loginctl last
    lastb lastlog dmidecode biosdecode vpddecode netstat ss route ifconfig nstat lnstat ctstat rtstat rtmon sync
    mktemp systemd-detect-virt vmstat tload lsof pwd ls dir vdir look cal ncal uname arch nproc whoami logname sysctl
    lsmod swapon faillog aa-status multipath mdadm lvs vgs pvs runcon resolvectl networkctl systemd-cgls systemd-cgtop
    systemd-analyze systemctl journalctl busctl snap ua ubuntu-advantage cloud-init iptables-save ip6tables-save stty
    script crontab nohup hdparm tc bridge devlink rdma genl top yes slabtop pstree prtstat
""".split())
#: Only asked about themselves: with nothing to do they wait, or act.
_ONLY_ASKED = set("telinit init runlevel halt poweroff reboot shutdown sulogin login agetty getty".split())

# The limit is on what one may write: `yes` fills memory in its three seconds.
_RUNNER = """
ulimit -f 16384
while IFS= read -r line; do
  rm -rf /tmp/* /tmp/.[a-z]*
  timeout -k 1 3 $line > /dev/shm/o 2> /dev/shm/e < /dev/null; status=$?
  printf '%s\\t%s\\t%s\\t%s\\n' "$line" $status "$(head -c MAX /dev/shm/o | base64 -w0)" "$(head -c MAX /dev/shm/e | base64 -w0)"
done 2> /dev/null
""".replace("MAX", str(MAX_TEXT))


def _of_this_machine() -> re.Pattern:
    """Text that would say where the recording was made."""
    own = [platform.node(), platform.release(), getpass.getuser()]
    try:
        cpu = re.search(r"model name\s*:\s*(.+)", Path("/proc/cpuinfo").read_text(encoding="utf-8"))
        own.append(cpu.group(1).strip() if cpu else "")
    except OSError:
        pass
    # What only the sandbox would say, or a real host only on one day.
    now = datetime.now(timezone.utc)
    own += [now.strftime(form) for form in ("%Y-%m-%d", "%b %d", "%b %e", "%B %Y", " %H:", f" {(now.hour + 1) % 24:02d}:")]
    shapes = [
        r"22: Invalid argument|communications error|Temporary failure|File too large|Read-only file system",
        r"Permission denied|Operation not permitted|No such device or address|been booted with|connect to bus|Not superuser",
        r"^\d\d:\d\d:\d\d ",
        r"[0-9a-f]{8}-[0-9a-f]{4}-", r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", r"/proc/self/fd", r"bwrap|overlay",
        r"\b(?:10|172|192)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", r"core dumped", r"/dev/shm/",
    ]
    return re.compile("|".join([re.escape(o) for o in own if len(o) > 2] + shapes), re.IGNORECASE | re.MULTILINE)


def _run(root: Path, lines: list[str]) -> list[tuple[str, int, str, str]]:
    def part(some: list[str]) -> list[tuple[str, int, str, str]]:
        done = subprocess.run(
            [*sandbox(root), "/bin/bash", "-c", _RUNNER], input="\n".join(some) + "\n",
            capture_output=True, text=True, timeout=900,
        )
        rows = []
        for row in done.stdout.splitlines():
            line, status, out, err = row.split("\t")
            rows.append((line, int(status), *(base64.b64decode(t).decode("utf-8", "replace") for t in (out, err))))
        return rows

    with ThreadPoolExecutor(PARTS) as pool:
        return [row for rows in pool.map(part, [lines[i::PARTS] for i in range(PARTS)]) for row in rows]


def _write(name: str, data: bytes) -> None:
    path = OUTPUT / name
    with path.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as handle:
        handle.write(data)
    print(f"{name}: {path.stat().st_size} bytes")


def installed(root: Path) -> list[tuple[str, os.stat_result, str]]:
    found = []
    for directory in _BINARIES:
        for entry in sorted((root / directory).iterdir(), key=lambda p: p.name):
            target = os.readlink(entry) if entry.is_symlink() else ""
            if target or entry.is_file():
                found.append((f"{directory}/{entry.name}", entry.lstat(), target))
    return found


def record_texts(root: Path) -> None:
    names = sorted({Path(path).name for path, _stat, _target in installed(root)})
    names = [name for name in names if re.fullmatch(r"[\w.+-]+", name)]
    invocations = [
        line.strip() for line in INVOCATIONS.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    asked = [f"{name} {option}".strip() for name in names for option in _OPTIONS
             if name not in _ONLY_ASKED or option in ("--help", "--version", "-V")]
    texts = kept_texts(_run(root, asked + [i for i in invocations if i not in set(asked)]), set(invocations))
    _write("program_texts.json.gz", json.dumps(texts, sort_keys=True, ensure_ascii=False).encode())


def kept_texts(answers: list[tuple[str, int, str, str]], exact: set[str]) -> dict[str, dict[str, list]]:
    """The answers that say something about the program and not the sandbox."""
    here = _of_this_machine()
    texts: dict[str, dict[str, list]] = {}
    dropped = []
    for line, status, out, err in answers:
        program, _space, argument = line.partition(" ")
        if status in (124, 134, 137, 139) or status == 127 and "command not found" in err + out:
            continue
        # A program that is not there makes `timeout` complain instead.
        if status == 127 and "timeout: failed to run" in err:
            continue
        if here.search(out + err):
            dropped.append(line)
            continue
        if line in exact:
            # Under its own key, "=" first: repeated only for the same words.
            texts.setdefault(program, {})["=" + argument] = [status, out, err]
        if argument in _OPTIONS:
            if not argument and (program in _ABOUT_THE_MACHINE or status == 0):
                continue
            if argument and (not out + err or status and not re.search(
                    r"usage|version|invalid|unrecognized|unknown|illegal|option", out + err, re.IGNORECASE)):
                continue
            texts.setdefault(program, {})[argument] = [status, out, err]
    print(f"{len(texts)} programs, {sum(map(len, texts.values()))} answers; left out: {' | '.join(dropped)[:600]}")
    return texts


def record_programs(root: Path) -> None:
    rows = []
    for path, stat, target in installed(root):
        rows.append(f"{path}\t>{target}\n" if target else f"{path}\t{stat.st_size}\t{stat.st_mode & 0o7777:o}\tf\n")
    _write("stock_programs.txt.gz", "".join(rows).encode())


def record_files(root: Path) -> None:
    """The directory tree a visitor walks, with the text of what is in it."""
    rows: dict[str, list] = {}
    for top, depth in _TREES.items():
        for directory, names, files in os.walk(root / top):
            here = Path(directory)
            level = len(here.relative_to(root / top).parts)
            if level + 1 >= depth:
                names[:] = [name for name in names if not (here / name).is_symlink() and depth > level + 1]
            for path in [here, *(here / name for name in [*files, *os.listdir(here)])]:
                shown = "/" + str(path.relative_to(root))
                if shown in rows or shown in _OF_THE_HOST or shown.startswith("/etc/ssh/ssh_host_"):
                    continue
                stat = path.lstat()
                mode = stat.st_mode & 0o7777
                if path.is_symlink():
                    rows[shown] = ["l", os.readlink(path)]
                elif path.is_dir():
                    rows[shown] = ["d", mode]
                elif path.is_file():
                    rows[shown] = ["f", mode, int(stat.st_mtime), stat.st_size]
                    if top.startswith(_WITH_TEXT) and stat.st_size <= MAX_FILE and "/ssl/certs/" not in shown:
                        data = path.read_bytes()
                        if b"\0" not in data:
                            rows[shown].append(data.decode("utf-8", "surrogateescape"))
    _write("stock_files.json.gz", json.dumps(rows, sort_keys=True).encode())
    print(f"{len(rows)} files and directories")


def record_libraries(root: Path) -> None:
    """What ``ldd`` lists for every program, as numbers into one list of names."""
    script = (
        'for f in /usr/bin/* /usr/sbin/*; do [ -L "$f" ] && continue; [ -f "$f" ] || continue; '
        '[ "$(head -c4 "$f" 2>/dev/null | od -An -tx1 | tr -d " ")" = 7f454c46 ] || continue; '
        'echo "== $f"; ldd "$f" 2>&1; done')
    run = subprocess.run([*sandbox(root), "/bin/bash", "-c", script], capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
    _write("libraries.json.gz", json.dumps(library_table(run.stdout), separators=(",", ":")).encode())


def library_table(text: str) -> dict[str, list]:
    names: dict[str, int] = {}
    table: dict[str, list] = {}
    program = ""
    for line in text.splitlines():
        if line.startswith("== "):
            program = line[3:]
        elif "not a dynamic" not in line and line.strip():
            name = re.sub(r" \(0x[0-9a-f]+\)$", "", line.strip())
            table.setdefault(program, []).append(names.setdefault(name, len(names)))
    return {"": list(names), **table}


# Each letter is tried alone, then each accepted one with a refused one behind
# it: an option that takes the rest of its word swallows that letter.
_LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_OPTION_PROBE = r"""
ulimit -f 1024; cd /tmp
ask() { timeout -k 0.1 0.3 "$@" 2>&1 < /dev/null | head -c 400; }
while IFS= read -r p; do
  command -v "$p" > /dev/null || continue
  bad= needs= fine= rest= permutes=0
  # Most of the slow ones do not read options this way at all.
  for l in y J 9 K j Q; do case $(ask "$p" "-$l") in *"invalid option -- '$l'"*) bad=1; break;; esac; done
  [ -n "$bad" ] || continue
  bad=
  for l in $(echo LETTERS | sed 's/./& /g'); do
    case $(ask "$p" "-$l") in
      *"invalid option -- '$l'"*) bad=$bad$l;;
      *"requires an argument -- '$l'"*) needs=$needs$l;;
      *) fine=$fine$l;;
    esac
  done
  [ -n "$bad" ] || continue
  x=${bad: -1}
  for l in $(echo "$fine" | sed 's/./& /g'); do
    case $(ask "$p" "-$l$x") in *"invalid option -- '$x'"*) ;; *) rest=$rest$l;; esac
  done
  case $(ask "$p" x "-$x") in *"invalid option -- '$x'"*) permutes=1;; esac
  timeout -k 1 2 "$p" "-$x" > /dev/shm/o 2> /dev/shm/e < /dev/null; one=$?
  timeout -k 1 2 "$p" --nosuchoption > /dev/shm/O 2> /dev/shm/E < /dev/null; two=$?
  # An abbreviation that fits several is answered with the list of them.
  longs= wants= open=
  if grep -q "unrecognized option '--nosuchoption'" /dev/shm/O /dev/shm/E; then
    for l in $(echo LETTERS | sed 's/./& /g'); do
      said=$(timeout -k 0.1 0.3 "$p" "--$l" 2>&1 < /dev/null | head -c 4000)
      case $said in
        *"is ambiguous; possibilities:"*) longs="$longs $(echo "$said" | sed -n "s/.*possibilities: //p" | tr -d "'" | sed 's/--//g')";;
        *"unrecognized option '--$l'"*) ;;
        *) open=$open$l;;
      esac
    done
    longs="$longs $(timeout 1 "$p" --help 2>&1 < /dev/null | head -c 100000 | grep -oE -- '(^|[^a-zA-Z0-9-])--[a-zA-Z0-9][a-zA-Z0-9-]*' | sed 's/.*[^a-zA-Z0-9-]--//; s/^--//' | tr '\n' ' ')"
    for l in $(echo $longs | tr ' ' '\n' | awk '!seen[$0]++'); do
      case $(ask "$p" "--$l") in *"option '--$l' requires an argument"*) wants="$wants $l=";; *) wants="$wants $l";; esac
    done
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s' "$p" "$x" "$bad" "$needs" "$rest" $permutes "$open" "$wants"
  printf '\t%s\t%s\t%s\t%s\t%s\t%s\n' $one "$(head -c MAX /dev/shm/o | base64 -w0)" "$(head -c MAX /dev/shm/e | base64 -w0)" \
    $two "$(head -c MAX /dev/shm/O | base64 -w0)" "$(head -c MAX /dev/shm/E | base64 -w0)"
done 2> /dev/null
""".replace("LETTERS", _LETTERS).replace("MAX", str(MAX_TEXT))

_BUILTIN_PROBE = r"""
cd /tmp
for b in $(compgen -b); do
  case $b in [a-z]*) ;; *) continue;; esac
  bad= needs=
  for l in $(echo LETTERS | sed 's/./& /g'); do
    case $(timeout 1 SHELL -c "$b -$l" 2>&1 < /dev/null | head -c 400) in
      *"-$l: invalid option"*|*"Illegal option -$l"*) bad=$bad$l;;
      *"-$l: option requires an argument"*|*"No arg for -$l option"*) needs=$needs$l;;
    esac
  done
  [ -n "$bad" ] || continue
  text=$(timeout 1 SHELL -c "$b -${bad: -1}" 2>&1 < /dev/null | grep "^$b: usage")
  printf '%s\t%s\t%s\t%s\n' "$b" "$bad" "$needs" "$text"
done 2> /dev/null
""".replace("LETTERS", _LETTERS)


def record_options(root: Path) -> None:
    """Which options each program and shell builtin refuses, and in what words."""
    names = sorted({Path(path).name for path, _stat, _target in installed(root)})
    names = [name for name in names if re.fullmatch(r"[\w.+-]+", name) and name not in _ONLY_ASKED]

    def probe(some: list[str]) -> list[str]:
        done = subprocess.run([*sandbox(root), "/bin/bash", "-c", _OPTION_PROBE], input="\n".join(some) + "\n",
                              capture_output=True, text=True, timeout=900)
        return done.stdout.splitlines()

    here = _of_this_machine()
    programs: dict[str, list] = {}
    with ThreadPoolExecutor(PARTS) as pool:
        rows = [row for part in pool.map(probe, [names[i::4 * PARTS] for i in range(4 * PARTS)]) for row in part]
    for row in rows:
        name, letter, bad, needs, rest, permutes, unsure, longs, *answers = row.split("\t")
        one, two = ([int(answers[i]), *(base64.b64decode(t).decode("utf-8", "replace") for t in answers[i + 1:i + 3])] for i in (0, 3))
        if any(here.search(text) for text in (*one[1:], *two[1:])):
            continue
        # Long names, with "=" where a value has to follow. A letter one name
        # begins with, and that name is nowhere to be read, ends in "*".
        known = [long for long in longs.split() if re.fullmatch(r"[\w-]+=?", long)]
        known += [f"{initial}*" for initial in unsure if not any(long.startswith(initial) for long in known)]
        programs[name] = [letter, bad, needs, rest, int(permutes), one, known, two if known else []]
    builtins = {}
    for shell in ("bash", "sh"):
        done = subprocess.run([*sandbox(root), "/bin/bash", "-c", _BUILTIN_PROBE.replace("SHELL", shell)],
                              capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
        builtins[shell] = {row.split("\t")[0]: row.split("\t")[1:] for row in done.stdout.splitlines()}
    done = subprocess.run(
        [*sandbox(root), "/bin/bash", "-c", 'help; for b in $(compgen -A helptopic); do printf "\\0%s\\n" "$b"; help "$b"; done'],
        capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    listed, *each = done.stdout.split("\0")
    helped = {"": listed, **{name: text for name, _newline, text in (part.partition("\n") for part in each)}}
    print(f"options: {len(programs)} programs, {len(builtins['bash'])} bash and {len(builtins['sh'])} dash builtins")
    _write("options.json.gz", json.dumps({"programs": programs, "builtins": builtins, "help": helped}, sort_keys=True, ensure_ascii=False).encode())


def record_packages(root: Path) -> None:
    _write("dpkg_status.gz", (root / "var/lib/dpkg/status").read_bytes())
    index = root / "var/lib/command-not-found/commands.db"
    connection = sqlite3.connect(f"file:{index}?mode=ro", uri=True)
    rows: dict[str, list[str]] = {}
    for command, name, version, component in connection.execute(
        "select command, name, version, component from commands join packages using (pkgID) order by priority desc, name"
    ):
        if "\t" not in command and "\n" not in command:
            rows.setdefault(command, []).append(f"{name} {version} {component}")
    connection.close()
    lines = (f"{command}\t" + "\t".join(found) + "\n" for command, found in sorted(rows.items(), key=lambda r: r[0].encode()))
    _write("command_not_found.txt.gz", "".join(lines).encode())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, required=True, help="unpacked Ubuntu 20.04 server root filesystem")
    args = parser.parse_args()
    OUTPUT.mkdir(exist_ok=True)
    record_programs(args.root)
    record_files(args.root)
    record_packages(args.root)
    record_libraries(args.root)
    record_texts(args.root)
    record_options(args.root)


if __name__ == "__main__":
    main()
