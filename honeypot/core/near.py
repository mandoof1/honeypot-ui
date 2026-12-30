"""What ``curl`` and ``wget`` get from the few places that really answer.

Everything else a visitor fetches is made up (see :mod:`~.dropper`). But the
web server on this host is one they can also look at from outside, a port that
is closed here has to be closed to ``curl`` too, and "what is my address" has
one right answer.
"""

from __future__ import annotations

import time
import urllib.parse
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Optional, Union

from honeypot.core import dropper, hostnet, known_sites, webroot
from honeypot.core.config import config
from honeypot.core.fetching import Answer, Fetching
from honeypot.core.identity import get_identity

if TYPE_CHECKING:
    from honeypot.core.shell_state import ShellState

#: Services that answer with the address the request came from.
_WHAT_IS_MY_ADDRESS = frozenset(
    "ifconfig.me ipinfo.io/ip api.ipify.org api4.ipify.org icanhazip.com ipv4.icanhazip.com ident.me v4.ident.me ifconfig.co "
    "ifconfig.io ip.sb api.ip.sb/ip checkip.amazonaws.com ipecho.net/plain wtfismyip.com/text myexternalip.com/raw "
    "ifconfig.me/ip ip.42.pl/raw api.my-ip.io/ip bot.whatismyipaddress.com ipv4.ip.sb inet-ip.info".split())


#: Sites that say where an address is, which this host cannot know of its own.
#: One that has asked too often is told this instead (worded from memory).
_WHERE_AM_I = {
    "ipinfo.io": """{
  "status": 429,
  "error": {
    "title": "Rate limit exceeded",
    "message": "You've hit the daily limit for the unauthenticated API.  Create an API access token by signing up to get 50k req/month."
  }
}""",
    "ipapi.co": '{"error": true, "reason": "RateLimited", "message": "Visit https://ipapi.co/ratelimited/ for details"}',
    **dict.fromkeys("ip-api.com ipwho.is ifconfig.co api.ip.sb geoip.ubuntu.com freegeoip.app geolocation-db.com".split(), ""),
}


class Refused:
    """What is said when nothing came back, and the status."""

    def __init__(self, text: str = "", status: int = 0) -> None:
        self.text, self.status = text, status


class Found:
    """An answer, and the address it came from."""

    def __init__(self, answer: Answer, address: str = "") -> None:
        self.answer, self.address = answer, address


def fetch(run: Fetching, download: dropper.Download, hosts: str, listeners=None,
          shell: Optional["ShellState"] = None) -> Union[Refused, Found, None]:
    """The answer of one of those places, or None for anywhere else."""
    parsed = urllib.parse.urlparse(download.url)
    if download.tool not in ("curl", "wget"):
        return None
    if download.host + parsed.path.rstrip("/") in _WHAT_IS_MY_ADDRESS:
        return _my_address(run, download)
    if download.host in _WHERE_AM_I:
        body = _WHERE_AM_I[download.host].encode()
        return Found(_plain(body, "429 Too Many Requests", "application/json; charset=utf-8" if body[:1] == b"{" else "text/plain; charset=utf-8"))
    identity = get_identity()
    address = hostnet.address_of(identity, download.host, hosts)
    if address is None:
        return None
    if not hostnet.is_itself(identity, address):
        # The cloud's metadata service, on a machine that is in no cloud.
        if address.startswith("169.254."):
            return _failed(run, download, address, hostnet.SILENT)
        known = known_sites.answer(parsed.scheme, download.host, parsed.path)
        if known is None or address != known_sites.address(download.host):
            return None
        status, headers, body = known
        return Found(Answer(len(body), "\r\n".join([f"HTTP/1.1 {status}", *headers]).encode(), body), address)
    reached = hostnet.reach(identity, download.host, download.port, hosts=hosts, listeners=listeners)
    if reached.outcome != hostnet.OPEN:
        return _failed(run, download, address, reached.outcome)
    begins = run.heading(download, address) if download.tool == "wget" and not download.busybox else (
        "" if download.quiet or download.tool == "curl" else f"Connecting to {download.host} ({address}:{download.port})\n")
    if reached.program not in ("nginx", "apache2"):
        if download.tool == "curl":
            return Refused("" if download.quiet else "curl: (1) Received HTTP/0.9 when not allowed\n\n", 1)
        if download.busybox:
            return Refused(begins + "wget: error getting response\n", 1)
        return Refused(begins + ("" if download.quiet else
                                 "HTTP request sent, awaiting response... 200 No headers, assuming HTTP/0.9\n"), 0)
    if (parsed.scheme == "https") != (download.port == 443):
        if parsed.scheme == "https":
            return Refused("" if download.quiet else (
                "curl: (35) error:1408F10B:SSL routines:ssl3_get_record:wrong version number\n" if download.tool == "curl" else
                begins + "OpenSSL: error:1408F10B:SSL routines:ssl3_get_record:wrong version number\n"
                "Unable to establish SSL connection.\n"), 35 if download.tool == "curl" else 4)
    elif parsed.scheme == "https" and not download.options & {"k", "insecure", "no-check-certificate"}:
        return Refused("" if download.quiet else (
            "curl: (60) SSL certificate problem: self signed certificate\nMore details here: https://curl.haxx.se/docs/sslcerts.html\n\n"
            "curl failed to verify the legitimacy of the server and therefore could not\nestablish a secure connection to it. To learn "
            "more about this situation and\nhow to fix it, please visit the web page mentioned above.\n" if download.tool == "curl" else
            f"{begins}ERROR: cannot verify {download.host}'s certificate, issued by ‘CN={identity.hostname}’:\n  Self-signed certificate "
            f"encountered.\nTo connect to {download.host} insecurely, use `--no-check-certificate'.\n"), 60 if download.tool == "curl" else 5)
    return _page(address, parsed, download, shell)


def _plain(body: bytes, status: str = "200 OK", kind: str = "text/plain; charset=utf-8") -> Answer:
    now = f"{datetime.now(timezone.utc):%a, %d %b %Y %H:%M:%S} GMT"
    return Answer(len(body), f"HTTP/1.1 {status}\r\nDate: {now}\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\n"
                  "Connection: keep-alive".encode(), body)


def _my_address(run: Fetching, download: dropper.Download) -> Union[Refused, Found]:
    known = config.ftp_pasv_address
    if known and not known.startswith(("127.", "0.")):
        return Found(_plain(known.encode() + (b"\n" if "ipify" not in download.host and "ifconfig.me" not in download.host else b"")))
    if download.tool == "curl":
        return Refused("" if download.quiet else "curl: (52) Empty reply from server\n", 52)
    if download.busybox:
        return Refused("wget: error getting response\n", 1)
    return Refused("" if download.quiet else
                   run.heading(download) + "HTTP request sent, awaiting response... No data received.\nGiving up.\n\n", 4)


def _failed(run: Fetching, download: dropper.Download, address: str, outcome: str) -> Refused:
    message = hostnet.MESSAGES[outcome]
    if download.tool == "curl":
        return Refused("" if download.quiet and not download.options & {"S", "show-error"} else
                       f"curl: (7) Failed to connect to {download.host} port {download.port}: {message}\n", 7)
    if download.busybox:
        return Refused(("" if download.quiet else f"Connecting to {download.host} ({address}:{download.port})\n")
                       + f"wget: can't connect to remote host ({address}): {message}\n", 1)
    return Refused(run.heading(download, address, f"failed: {message}."), 4)


def _page(address: str, parsed, download: dropper.Download, shell: Optional["ShellState"]) -> Found:
    """The page the decoy's own web server has at that address."""
    from honeypot.emulators.http import decoy_reply

    raw, body, status, _content_type = decoy_reply(parsed.path or "/", parsed.scheme == "https", parsed.netloc, shell)
    if shell is not None:
        now, asked = time.time(), (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        agent = "curl/7.68.0" if download.tool == "curl" else "Wget" if download.busybox else "Wget/1.20.3 (linux-gnu)"
        webroot.note(shell.place or shell.client_ip, webroot.log_line(
            address, now, f"GET {asked} HTTP/1.1", status, len(raw if get_identity().http_family == "apache" else body), agent=agent), now)
    return Found(Answer(len(body), raw.partition(b"\r\n\r\n")[0], body), address)
