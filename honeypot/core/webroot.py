"""The web site, as one thing seen from three sides.

The files under ``/var/www/html`` in the shell, what ``curl localhost`` gets
there, and what the web decoy sends to a browser are the same site. A page a
visitor writes in the shell is served to them, one they delete is gone, and
what they asked for is in ``access.log``.

Pages that are no file (``/wp-login.php``, ``/admin``) belong to an
application on another machine, which the server passes on whatever it has no
file for; its configuration says so. PHP does not run on this host, so a
script is sent as it is written.
"""

from __future__ import annotations

import posixpath
import random
import time
import urllib.parse
from collections import OrderedDict, deque
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING, Optional

from honeypot.core import hostfacts, twin
from honeypot.core.identity import HostIdentity, get_identity

if TYPE_CHECKING:
    from honeypot.core.shell_state import ShellState

ROOT = "/var/www/html"
#: Addresses whose requests are remembered, requests of each, and how much
#: of one.
MAX_ADDRESSES = 1024
MAX_LINES = 200
MAX_LINE = 1024
_INDEXES = {
    "nginx": ("index.html", "index.htm", "index.nginx-debian.html"),
    "apache": ("index.html", "index.cgi", "index.pl", "index.php", "index.xhtml", "index.htm"),
}


# -- the site as installed -----------------------------------------------------

def application(identity: HostIdentity) -> str:
    """Where the pages come from that are no files."""
    network, _dot, own = identity.ip.rpartition(".")
    others = [number for number in range(11, 200) if number != int(own)]
    return f"{network}.{hostfacts.seeded(identity, 'portal').choice(others)}:8080"


def site_config(identity: HostIdentity) -> str:
    """The one site of the claimed server, as its configuration file."""
    if identity.http_family == "nginx":
        return ("server {\n\tlisten 80 default_server;\n\tlisten [::]:80 default_server;\n\n\troot /var/www/html;\n"
                "\tindex index.html index.htm index.nginx-debian.html;\n\n\tserver_name _;\n\n"
                "\tlocation / {\n\t\ttry_files $uri $uri/ @portal;\n\t}\n\n"
                f"\tlocation @portal {{\n\t\tproxy_pass http://{application(identity)};\n\t\tproxy_set_header Host $host;\n"
                "\t\tproxy_set_header X-Real-IP $remote_addr;\n\t\tproxy_intercept_errors on;\n\t}\n}\n")
    return ("<VirtualHost *:80>\n\tServerAdmin webmaster@localhost\n\tDocumentRoot /var/www/html\n\n"
            "\tRewriteEngine On\n\tRewriteCond %{REQUEST_URI} !^/(icons/|server-status)\n\tRewriteCond %{DOCUMENT_ROOT}%{REQUEST_URI} !-f\n\tRewriteCond %{DOCUMENT_ROOT}%{REQUEST_URI} !-d\n"
            f"\tRewriteRule ^/(.*)$ http://{application(identity)}/$1 [P,L]\n\tProxyPreserveHost On\n\tProxyErrorOverride On\n\n"
            "\tErrorLog ${APACHE_LOG_DIR}/error.log\n\tCustomLog ${APACHE_LOG_DIR}/access.log combined\n</VirtualHost>\n")


def site_files() -> dict[str, tuple[bytes, float]]:
    """What the decoy serves from files: path in the web root, bytes, time."""
    from honeypot.emulators import bait
    from honeypot.emulators.http import own_server

    server = own_server(False)
    found = {}
    for path in ("/", *server.file_paths()):
        _kind, name, content = server.resolve(path)
        found["/" + name.lstrip("/")] = content, bait.stable_mtime(name)
    return found


# -- what a visitor has made of it ---------------------------------------------

@dataclass
class Changed:
    """What is at a path of the site on one visitor's machine."""

    #: "file", "gone", "forbidden", "listing" for a directory shown as such,
    #: or "elsewhere" for one asked for without its slash.
    kind: str
    name: str = ""
    content: bytes = b""
    mtime: float = 0.0
    #: Of a listing: name, time, and size, or None for a directory.
    rows: tuple[tuple[str, float, Optional[int]], ...] = ()


def _view(address: str, shell: Optional["ShellState"]):
    from honeypot.core.returning import give_owners, returning
    from honeypot.core.shell_state import ShellState
    from honeypot.core.vfs import FsView

    if shell is not None:
        give_owners(shell)
    held = shell if shell is not None else returning.machine(address) or twin.machine(address)
    if held is None:
        return None
    if not isinstance(held, ShellState):
        state = ShellState()
        for name in ShellState.SHARED:
            if hasattr(held, name):
                setattr(state, name, getattr(held, name))
        held = state
    if not any(path.startswith("/var/www") for store in (held.contents, held.files, held.dirs, held.removed, held.attributes) for path in store):
        return None
    return FsView(held, "www-data", False)


def changed(address: str, path: str, shell: Optional["ShellState"] = None) -> Optional[Changed]:
    """What a visitor's changes put at ``path``; None where it is as installed."""
    fs = _view(address, shell)
    if fs is None:
        return None
    identity = get_identity()
    wanted = posixpath.normpath("/" + urllib.parse.unquote(path[:4096], errors="surrogateescape")).replace("//", "/")
    if "\0" in wanted:
        return None
    target = (ROOT + wanted).rstrip("/")
    entry = fs.lookup(target)
    if entry is not None and entry.kind == "dir":
        if wanted != "/" and not path.endswith("/"):
            return Changed("elsewhere", wanted + "/")
        index = next((posixpath.join(target, name) for name in _INDEXES[identity.http_family]
                      if fs.lookup(posixpath.join(target, name)) is not None), "")
        if not index:
            if identity.http_family == "nginx" or not fs.can_list(entry):
                return Changed("forbidden")
            # The packaged configuration has `Options Indexes`. It leaves out
            # what begins with a dot.
            return Changed("listing", wanted.rstrip("/") + "/", rows=tuple(
                (name, child.when(), None if child.kind == "dir" else child.size)
                for name, child in fs.listdir(target)[:1000] if not name.startswith(".")))
        target, entry = index, fs.lookup(index)
    elif path.endswith("/"):
        return None
    name = target.removeprefix(ROOT)
    if entry is None:
        return Changed("gone") if fs.vfs.nodes.get(target) is not None else None
    if entry.kind != "file" or not fs.can_read(entry):
        return Changed("forbidden")
    if not entry.session and fs.vfs.nodes.get(target) is not None and target not in fs.shell.contents:
        return None
    return Changed("file", name, fs.read(target) or b"", entry.when())


# -- who asked for what --------------------------------------------------------

_asked: "OrderedDict[str, deque[tuple[float, str]]]" = OrderedDict()


def note(address: str, line: str, when: Optional[float] = None) -> None:
    """Keep a line of ``access.log`` for the machine of ``address``."""
    lines = _asked.get(address)
    if lines is None:
        while len(_asked) >= MAX_ADDRESSES:
            _asked.popitem(last=False)
        lines = _asked[address] = deque(maxlen=MAX_LINES)
    _asked.move_to_end(address)
    when = time.time() if when is None else when
    lines.append((when, line[:MAX_LINE]))
    twin.asked(address, line, when)


def forget() -> None:
    """Nobody has asked for anything (tests)."""
    _asked.clear()


def _shown(text: str) -> str:
    """As both servers write what a client sent: nothing that is not plain."""
    nginx = get_identity().http_family == "nginx"
    out = []
    for ch in text[:MAX_LINE]:
        if ch in '"\\':
            out.append(f"\\x{ord(ch):02X}" if nginx else "\\" + ch)
        elif " " <= ch <= "~":
            out.append(ch)
        else:
            out += [f"\\x{byte:02X}" if nginx else f"\\x{byte:02x}" for byte in ch.encode("utf-8", "surrogateescape")]
    return "".join(out)


def log_line(client: str, when: float, request: str, status: int, size: int, referer: str = "", agent: str = "", user: str = "") -> str:
    """One request in the "combined" format."""
    stamp = hostfacts.local_time(get_identity(), when)
    return (f'{client} - {_shown(user) or "-"} [{stamp:%d/%b/%Y:%H:%M:%S %z}] "{_shown(request)}" {status} {size} '
            f'"{_shown(referer) or "-"}" "{_shown(agent) or "-"}"\n')


_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36",
    "Mozilla/5.0 zgrab/0.x", "python-requests/2.27.1", "Go-http-client/1.1", "curl/7.64.1",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/90.0.4430.212 Safari/537.36", "")
_WANTED = ("/", "/", "/", "/", "/favicon.ico", "/robots.txt", "/.env", "/.git/config", "/wp-login.php", "/cgi-bin/luci/;stok=/locale",
           "/boaform/admin/formLogin?username=ec8&psd=ec8", "/actuator/health", "/index.php", "/solr/admin/info/system?wt=json", "/HNAP1")
_FIRST = (45, 64, 80, 89, 91, 94, 103, 138, 141, 159, 162, 167, 178, 185, 193, 194, 205, 212)


@lru_cache(maxsize=8)
def _others(_seed: str, day: int, _family: str) -> tuple[tuple[float, str], ...]:
    """What everybody else asked for on a day: what any address on the
    Internet is sent, a few times an hour."""
    from honeypot.emulators.http import decoy_reply

    identity = get_identity()
    rng: random.Random = hostfacts.seeded(identity, f"web:{day}")
    rows, when = [], day + rng.expovariate(1 / 420)
    while when < day + 90000 and len(rows) < 600:
        client = f"{rng.choice(_FIRST)}.{rng.randint(1, 254)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        if rng.random() < 0.08:
            rows.append((when, log_line(client, when, "\x16\x03\x01", 400, 166 if identity.http_family == "nginx" else 487)))
        else:
            path, agent = rng.choice(_WANTED), rng.choice(_AGENTS)
            raw, body, status, _type = decoy_reply(path.partition("?")[0], False, identity.ip)
            size = len(body if identity.http_family == "nginx" else raw)
            rows.append((when, log_line(client, when, f"GET {path} HTTP/1.1", status, size, agent=agent)))
        when += rng.expovariate(1 / 420)
    return tuple(rows)


def access_log(address: str) -> list[tuple[float, str]]:
    """``access.log`` since it was last begun, at midnight."""
    identity, now = get_identity(), time.time()
    local = hostfacts.local_time(identity, now)
    began = int(now - (local.hour * 3600 + local.minute * 60 + local.second))
    rows = [row for row in _others(str(identity.seed), began, identity.http_family) if row[0] <= now]
    return sorted([*rows, *(row for row in (*_asked.get(address, ()), *twin.requests(address)) if began <= row[0] <= now + 1)], key=lambda row: row[0])
