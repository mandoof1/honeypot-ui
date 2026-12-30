"""Record what the packages of the decoy's services put on a real Ubuntu 20.04.

The stock server of ``record.py`` has no web, database or FTP server. This
fetches their packages from Ubuntu's archive, installs each set with the real
``dpkg`` over the stock root in a sandbox without a network, and records what
that changed: files, modes, owners, links, the texts of configuration files,
and the entries of the package database.

    python -m tools.real_attacks.services --root ROOTFS --work DIR [SET ...]

Needs ``bwrap`` with overlay support and a range in ``/etc/subuid``, so that
files can belong to ``www-data``. The sandbox may use the
machine's memory freely: MySQL's data directory takes about 400 MB to make.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

from tools.real_attacks import record as stock

ARCHIVE = "http://archive.ubuntu.com/ubuntu/"
OUT = Path(__file__).resolve().parents[2] / "honeypot" / "core" / "recorded"
SETS = {
    "mysql": ("mysql-server", "libcgi-pm-perl"),
    "nginx": ("nginx",),
    "apache2": ("apache2",),
    "vsftpd": ("vsftpd",),
    "proftpd": ("proftpd-basic",),
    "telnetd": ("telnetd",),
    "php": ("php7.4-fpm",),
}
#: The release that greets with the version the decoy greets with.
PINNED = {"vsftpd": "pool/main/v/vsftpd/vsftpd_3.0.3-12_amd64.deb"}
#: Of the machine it ran on, or of the installation itself.
LEFT_OUT = re.compile(
    r"^/(?:var/cache|var/log/(?:dpkg|alternatives|mysql)|var/lib/dpkg/(?!info/)|var/lib/mecab|var/lib/dpkg/info/[^/]*-new$|debs|run|tmp|root|proc|dev"
    r"|usr/sbin/policy-rc\.d|etc/(?:ld\.so\.cache|passwd|shadow|group|gshadow|subuid|subgid)|etc/\.pwd\.lock|usr/lib/python3)\b")
#: Made on the spot, and secret on a real server.
SECRET = re.compile(r"\.(?:pem|key)$|/ssl/private/|/debian\.cnf$|/auto\.cnf$")
#: Of ``/var/lib/dpkg/info``. The sums are left out, because the decoy's files
#: have others; symbols and templates are kept by size.
TEXTS = frozenset({".postinst", ".prerm", ".postrm", ".preinst", ".conffiles", ".triggers", ".shlibs"})
_MYSQL = (
    "chmod 1777 /tmp; mkdir -p /var/run/mysqld; chown mysql /var/run/mysqld; find /var/lib/mysql -mindepth 1 -delete; "
    "small='--user=mysql --innodb-use-native-aio=0 --innodb-buffer-pool-size=8M --performance-schema=OFF --table-open-cache=64'; "
    "mysqld --initialize-insecure $small; timeout -s TERM 12 mysqld $small --skip-networking; touch /var/lib/mysql/debian-5.7.flag")

_WALK = r"""
import json, os, pwd, sys
top, rows = sys.argv[1], {}
names = {int(l.split(":")[2]): l.split(":")[0] for l in open(sys.argv[2])}
groups = {int(l.split(":")[2]): l.split(":")[0] for l in open(sys.argv[3])}
for at, dirs, files in os.walk(top):
    for name in dirs + files:
        path = os.path.join(at, name); s = os.lstat(path); shown = path[len(top):]
        who = [names.get(s.st_uid, "root"), groups.get(s.st_gid, "root")]
        kind = s.st_mode & 0o170000
        if kind == 0o120000: rows[shown] = ["l", *who, os.readlink(path)]
        elif kind == 0o040000: rows[shown] = ["d", *who, s.st_mode & 0o7777]
        elif kind == 0o100000:
            rows[shown] = ["f", *who, s.st_mode & 0o7777, int(s.st_mtime), s.st_size]
            if s.st_size < 200000 and (shown.startswith(("/etc/", "/usr/share/nginx/", "/usr/share/proftpd/", "/usr/share/php/", "/usr/lib/php/", "/lib/systemd/", "/usr/lib/systemd/", "/usr/lib/tmpfiles.d/")) or shown.startswith("/var/lib/dpkg/info/") and not shown.endswith((".md5sums", ".templates", ".symbols")) or shown.endswith("/index.html")):
                data = open(path, "rb").read()
                if b"\0" not in data: rows[shown].append(data.decode("utf-8", "surrogateescape"))
            elif s.st_mode & 0o111 and s.st_size < 200000:
                data = open(path, "rb").read()
                if data[:2] == b"#!": rows[shown].append(data.decode("utf-8", "surrogateescape"))
json.dump(rows, sys.stdout)
"""


def _stanzas(text: str):
    for stanza in text.split("\n\n"):
        if stanza.strip():
            yield dict(re.findall(r"^([A-Za-z0-9-]+): ?(.*(?:\n .*)*)", stanza, re.M)), stanza


def _names(field: str) -> list[str]:
    return [part.split()[0].removesuffix(":any") for part in field.split(",") if part.strip()]


def index(work: Path) -> dict[str, dict[str, str]]:
    """The newest entry of every package, as the release ended."""
    found: dict[str, dict[str, str]] = {}
    for suite in ("focal", "focal-updates"):
        for component in ("main", "universe"):
            kept = work / f"{suite}-{component}.gz"
            if not kept.exists():
                kept.write_bytes(urllib.request.urlopen(f"{ARCHIVE}dists/{suite}/{component}/binary-amd64/Packages.gz", timeout=120).read())
            for fields, _stanza in _stanzas(gzip.decompress(kept.read_bytes()).decode("utf-8", "replace")):
                found[fields["Package"]] = fields
    return found


def needed(wanted: tuple[str, ...], packages: dict[str, dict[str, str]], present: set[str]) -> list[str]:
    """What ``apt install`` would add to the stock server for ``wanted``."""
    provided: dict[str, str] = {}
    for name in sorted(packages):
        for offer in _names(packages[name].get("Provides", "")):
            provided.setdefault(offer, name)
    chosen: list[str] = []
    waiting = list(wanted)
    while waiting:
        name = waiting.pop(0)
        name = name if name in packages else provided.get(name, "")
        if not name or name in chosen or name in present:
            continue
        chosen.append(name)
        for field in ("Pre-Depends", "Depends", "Recommends"):
            for either in packages[name].get(field, "").split(","):
                names = [alternative.split()[0].removesuffix(":any") for alternative in either.split("|") if alternative.strip()]
                if names and not any(n in present or n in chosen for n in names):
                    waiting.append(names[0])
    return chosen


def fetch(name: str, packages: dict[str, dict[str, str]], into: Path) -> None:
    path = PINNED.get(name) or packages[name]["Filename"]
    target = into / path.rsplit("/", 1)[-1]
    if target.exists():
        return
    data = urllib.request.urlopen(ARCHIVE + path, timeout=120).read()
    if name not in PINNED and hashlib.sha256(data).hexdigest() != packages[name]["SHA256"]:
        raise SystemExit(f"{name}: not the file the archive's index describes")
    target.write_bytes(data)


def ask(root: Path, layer: Path, programs: list[str]) -> dict[str, dict[str, list]]:
    """What each new program says when it is run with nothing or asked for help."""
    lines = [f"{name} {option}".strip() for name in programs for option in ("", "--help", "--version", "-V", "-v", "-h")]
    done = subprocess.run([
        "unshare", "--user", "--map-root-user", "--map-auto", "--mount", "bwrap", "--unshare-net", "--unshare-pid", "--unshare-ipc",
        "--unshare-uts", "--die-with-parent", "--new-session", "--hostname", "srv", "--overlay-src", str(root), "--overlay-src", str(layer / "upper"),
        "--tmp-overlay", "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run", "--chdir", "/root", "--clearenv",
        "--setenv", "HOME", "/root", "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin", "/bin/bash", "-c", stock._RUNNER],
        input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=900, check=False)
    rows = []
    for row in done.stdout.splitlines():
        line, status, out, err = row.split("\t")
        rows.append((line, int(status), *(base64.b64decode(text).decode("utf-8", "replace") for text in (out, err))))
    # `-v` is no option every program was asked for; it keeps its answer whole.
    return stock.kept_texts(rows, {line for line in lines if line.endswith(" -v")})


def install(root: Path, layer: Path, database: bool) -> None:
    script = ('printf "#!/bin/sh\\nexit 101\\n" > /usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d; '
              "dpkg -i /debs/*.deb || dpkg --configure -a; " + (_MYSQL if database else ""))
    subprocess.run([
        "unshare", "--user", "--map-root-user", "--map-auto", "--mount", "bwrap", "--unshare-net", "--unshare-pid", "--unshare-ipc",
        "--unshare-uts", "--die-with-parent", "--new-session", "--hostname", "srv", "--overlay-src", str(root),
        "--overlay", str(layer / "upper"), str(layer / "work"), "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run",
        "--ro-bind", str(layer / "debs"), "/debs", "--chdir", "/root", "--clearenv", "--setenv", "HOME", "/root",
        "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin", "--setenv", "DEBIAN_FRONTEND", "noninteractive", "--setenv", "LC_ALL", "C",
        "/bin/bash", "-c", script], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, check=False)


def record(root: Path, layer: Path, before: str) -> dict:
    upper = layer / "upper"
    read = subprocess.run(["unshare", "--user", "--map-root-user", "--map-auto", sys.executable, "-I", "-c", _WALK, str(upper),
                           str(upper / "etc/passwd" if (upper / "etc/passwd").exists() else root / "etc/passwd"),
                           str(upper / "etc/group" if (upper / "etc/group").exists() else root / "etc/group")],
                          capture_output=True, text=True, check=True, errors="surrogateescape")
    rows, lists = {}, {}
    for path, row in sorted(json.loads(read.stdout).items()):
        if path.startswith("/var/lib/dpkg/info/") and path.endswith(".list") and len(row) > 6:
            lists[path.rsplit("/", 1)[-1][:-5]] = row.pop().split("\n")[:-1]
        if LEFT_OUT.match(path) or row[0] == "d" and (root / path.lstrip("/")).is_dir():
            continue
        if path.endswith(".md5sums"):
            continue
        if SECRET.search(path) and row[0] == "f":
            del row[6:]
        rows[path] = row
    known = {fields["Package"] for fields, _stanza in _stanzas(before)}
    status = (upper / "var/lib/dpkg/status").read_text("utf-8")
    programs = sorted({path.rsplit("/", 1)[-1] for path in rows if re.fullmatch(r"/usr/s?bin/[\w.+-]+", path)})
    return {"texts": ask(root, layer, programs), "status": [stanza.strip("\n") for fields, stanza in _stanzas(status) if fields["Package"] not in known], "lists": lists, "files": rows}


def icons(layer: Path) -> None:
    """The pictures Apache serves under ``/icons/``, which its listings use."""
    def plain(member: tarfile.TarInfo) -> tarfile.TarInfo:
        member.uid = member.gid = 0
        member.uname = member.gname = "root"
        return member

    top = layer / "upper/usr/share/apache2/icons"
    with tarfile.open(OUT / "apache_icons.tar.xz", "w:xz", preset=9) as archive:
        for path in sorted(top.rglob("*")):
            if path.is_file():
                archive.add(path, str(path.relative_to(top)), filter=plain)


def stock_lists(root: Path) -> None:
    """The files of every stock package, and what ``/var/lib/dpkg/info`` holds."""
    info = root / "var/lib/dpkg/info"
    lists = {path.name[:-5]: path.read_text("utf-8", "surrogateescape").split("\n")[:-1] for path in sorted(info.glob("*.list"))}
    others = {}
    for path in sorted(info.iterdir()):
        if path.suffix not in (".list", ".md5sums"):
            text = [path.read_text("utf-8", "surrogateescape")] if path.suffix in TEXTS else []
            others[path.name] = [path.stat().st_mode & 0o7777, path.stat().st_size, *text]
    _write("package_lists.json.gz", {"lists": lists, "others": others})


def _write(name: str, value) -> None:
    data = gzip.compress(json.dumps(value, sort_keys=True, separators=(",", ":")).encode(), 9, mtime=0)
    (OUT / name).write_bytes(data)
    print(f"{name}: {len(data)} bytes")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, required=True, help="unpacked Ubuntu 20.04 server root filesystem")
    parser.add_argument("--work", type=Path, required=True, help="where packages and layers are kept")
    parser.add_argument("sets", nargs="*", help=f"of {', '.join(SETS)}; all when none is given")
    args = parser.parse_args()
    root, work = args.root.expanduser().resolve(), args.work.expanduser().resolve()
    work.mkdir(parents=True, exist_ok=True)
    before = (root / "var/lib/dpkg/status").read_text("utf-8")
    present: set[str] = set()
    for fields, _stanza in _stanzas(before):
        present |= {fields["Package"], *_names(fields.get("Provides", ""))}
    packages = index(work)
    kept = OUT / "service_files.json.gz"
    found = json.loads(gzip.decompress(kept.read_bytes())) if kept.exists() else {}
    for name in args.sets or SETS:
        layer = work / "run" / name
        if not (layer / "upper/var/lib/dpkg/status").exists():
            for part in ("debs", "upper", "work"):
                os.makedirs(layer / part, exist_ok=True)
            for package in needed(SETS[name], packages, present):
                fetch(package, packages, layer / "debs")
            install(root, layer, name == "mysql")
        found[name] = record(root, layer, before)
        if name == "apache2":
            icons(layer)
        print(f"{name}: {len(found[name]['status'])} packages, {len(found[name]['files'])} files and directories")
    _write("service_files.json.gz", found)
    stock_lists(root)


if __name__ == "__main__":
    main()
