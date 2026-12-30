"""One ``wget`` or ``curl`` command, as its program tells of it.

Nothing is fetched: :mod:`~.dropper` reads what was asked for, :mod:`~.near`
knows the few places with a real answer, and this puts a transfer into the
program's words, from the first line to the last. What belongs to the command
as a whole is kept here, such as the connection left open for the next address
and the totals ``wget`` ends with.
"""

from __future__ import annotations

import base64
import posixpath
import random
import re
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from honeypot.core import dropper, hostfacts, known_sites, transfer
from honeypot.core.identity import get_identity
from honeypot.core.streams import err

_AGENT = "curl/7.68.0"
#: The first segment of an answer has this much room, its headers included.
_SEGMENT = 1448
#: What a sender may have on its way before it has heard anything back.
_FIRST_WINDOW = 14_000
_FORM = {"d", "data", "data-binary", "data-raw", "data-ascii", "data-urlencode"}
_PARTS = {"F", "form", "form-string"}
_UPLOAD = {"T", "upload-file"}
_STARTED = int(time.time())
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t"}


class Answer:
    """What a server sent: its headers, and how long its body is.

    ``body`` is None where there is none to show, which is everywhere but on
    this host.
    """

    def __init__(self, size: int, headers: bytes, body: Optional[bytes] = None) -> None:
        self.size, self.body = size, body
        self.lines = [line.decode("latin-1") for line in headers.split(b"\r\n") if line]
        self.status, _, self.reason = self.lines[0].partition(" ")[2].partition(" ")
        #: Where a 3xx answer sends the visitor on to.
        self.location = next((line.partition(":")[2].strip() for line in self.lines
                              if line.lower().startswith("location:")), "") if self.status.startswith("3") else ""
        self.kind = next((line.partition(":")[2].split(";")[0].strip() for line in self.lines
                          if line.lower().startswith("content-type:")), "")

    @property
    def headers(self) -> str:
        return "".join(line + "\r\n" for line in self.lines) + "\r\n"


class Fetching:
    def __init__(self, seed: int = 0, to_terminal: bool = False, columns: int = 0,
                 size_of: Callable[[str], Optional[int]] = lambda path: None) -> None:
        #: ``to_terminal`` is about standard output; ``columns`` is how wide
        #: the terminal on standard error is, or 0 where there is none.
        self.seed, self.to_terminal, self.columns, self.size_of = seed, to_terminal, columns, size_of
        self.began = hostfacts.local_now(get_identity())
        self.clock = 0.0
        self.connected: Optional[tuple[str, int]] = None
        self.files = self.bytes = 0
        self.seconds = 0.0

    # -- the pretended transfer ----------------------------------------------

    @property
    def stamp(self) -> str:
        return f"{self.began + timedelta(seconds=self.clock):%Y-%m-%d %H:%M:%S}"

    def _draw(self, download: "dropper.Download", what: str) -> random.Random:
        # The same for the same address here, and not the same in every
        # transcript from every deployment.
        return random.Random(f"{self.seed}:{what}:{download.url}".encode("utf-8", "surrogateescape"))

    def _lag(self, download: "dropper.Download", address: str) -> float:
        """A packet's way there and back."""
        if address.startswith("127.") or address == get_identity().ip:
            return .0002
        return random.Random(f"{self.seed}:lag:{download.host}".encode("utf-8", "surrogateescape")).uniform(.02, .24)

    def _takes(self, download: "dropper.Download", size: int, lag: float) -> float:
        """Seconds from the first byte of a body to its last."""
        rng = self._draw(download, "elapsed")
        if size <= _FIRST_WINDOW or lag < .001:
            # It arrives all at once.
            return size / rng.uniform(5e6, 4e8)
        trips, window = 0, _FIRST_WINDOW
        while size > 0:
            size, window, trips = size - window, window * 2, trips + 1
        return lag * (trips - 1 + rng.uniform(.02, .3))

    def answer(self, download: "dropper.Download", size: int) -> Answer:
        """What a server out there might say. It is the same one each time."""
        rng = random.Random(f"{self.seed}:server:{download.host}".encode("utf-8", "surrogateescape"))
        nginx, version = known_sites.is_nginx(self.seed, download.host), (rng.random(), rng.choice(("2.4.41 (Ubuntu)", "2.4.52 (Ubuntu)", "2.4.57 (Debian)")))[1]
        moment = datetime.now(timezone.utc)
        now = f"{moment:%a, %d %b %Y %H:%M:%S} GMT"
        # Put there some days before the engine started, and not since.
        made = datetime.fromtimestamp(_STARTED - self._draw(download, "made").randrange(3 * 86400, 60 * 86400), timezone.utc)
        given = download.options
        if given & (_FORM | _PARTS | _UPLOAD):
            size = 0
        name = posixpath.basename(urllib.parse.urlsplit(download.url).path)
        kind = ("text/html" if not name or name.endswith((".html", ".htm", ".php")) else "text/plain" if name.endswith(".txt") else
                "application/octet-stream" if nginx else "application/x-sh" if name.endswith(".sh") else "")
        changed = f"Last-Modified: {made:%a, %d %b %Y %H:%M:%S} GMT"
        if nginx:
            lines = ["Server: nginx/1.18.0 (Ubuntu)", f"Date: {now}", f"Content-Type: {kind}", f"Content-Length: {size}",
                     changed, "Connection: keep-alive", f'ETag: "{int(made.timestamp()):x}-{size:x}"', "Accept-Ranges: bytes"]
        else:
            lines = [f"Date: {now}", f"Server: Apache/{version}", changed,
                     f'ETag: "{size:x}-{int(made.timestamp() * 1e6):x}"', "Accept-Ranges: bytes", f"Content-Length: {size}",
                     *([f"Content-Type: {kind}"] if kind else [])]
        return Answer(size, "\r\n".join(["HTTP/1.1 200 OK", *lines]).encode())

    # -- wget ----------------------------------------------------------------

    def heading(self, download: "dropper.Download", address: str = "", outcome: str = "connected.") -> str:
        """wget's account of how it got through."""
        if download.quiet or download.terse:
            return ""
        host, port = download.host, download.port
        text = f"--{self.stamp}--  {download.whole_url}\n"
        if self.connected == (host, port):
            return text + f"Reusing existing connection to {host}:{port}.\n"
        address = address or dropper.resolved_address(host, self.seed)
        if dropper.is_ip_literal(host):
            return text + f"Connecting to {host}:{port}... {outcome}\n"
        return (f"{text}Resolving {host} ({host})... {address}\n"
                f"Connecting to {host} ({host})|{address}|:{port}... {outcome}\n")

    def moved(self, download: "dropper.Download", answer: Answer, address: str = "") -> str:
        """What wget says of an answer that sends it on; curl says nothing."""
        heading = "" if download.tool != "wget" or download.quiet or download.terse else (
            f"Connecting to {download.host} ({address}:{download.port})\n" if download.busybox else self.heading(download, address))
        self.connected = (download.host, download.port)
        if not heading or download.busybox:
            return heading
        shown = "".join(f"  {line}\n" for line in answer.lines) if download.options & {"S", "server-response"} else ""
        return (heading + "HTTP request sent, awaiting response... "
                + ("\n" + shown if shown else f"{answer.status} {answer.reason}\n") + f"Location: {answer.location} [following]\n")

    def unresolved(self, download: "dropper.Download") -> tuple[str, int]:
        """What the tool says, and its status, when the name is not in the DNS."""
        host = download.host
        self.connected = None
        if download.tool == "curl":
            return self._meter_begins(download) + self._complains(download, f"curl: (6) Could not resolve host: {host}\n"), 6
        if download.busybox or download.tool != "wget":
            return f"{download.tool}: bad address '{host}'\n", 1
        if download.quiet:
            return "", 4
        begins = "" if download.terse else (
            f"--{self.stamp}--  {download.whole_url}\nResolving {host} ({host})... failed: Name or service not known.\n")
        return f"{begins}wget: unable to resolve host address ‘{host}’\n", 4

    def wget(self, download: "dropper.Download", answer: Answer, address: str = "",
             reason: str = "", have: bool = False) -> tuple[str, str, int]:
        """What it says before the body and after it, and its status.

        ``reason`` is why the file cannot be written, and ``have`` whether all
        of it is there already.
        """
        given = download.options
        lag = self._lag(download, address)
        text = "" if "spider" not in given or download.quiet or download.terse else (
            "Spider mode enabled. Check if remote file exists.\n")
        text += self.heading(download, address)
        self.clock += lag * (1 if self.connected == (download.host, download.port) else 2)
        self.connected = (download.host, download.port)
        if given & {"S", "server-response"} and not download.quiet:
            shown = "".join(f"  {line}\n" for line in answer.lines)
        else:
            shown = ""
        if int(answer.status) >= 400:
            if not download.quiet and not download.terse:
                text += "HTTP request sent, awaiting response... " + ("\n" + shown if shown else f"{answer.status} {answer.reason}\n")
            elif download.terse:
                text += f"{download.whole_url}:\n"
            return text + ("" if download.quiet else f"{self.stamp} ERROR {answer.status}: {answer.reason}.\n"
                           + ("" if download.terse else "\n")), "", 8
        if download.terse:
            text += shown
        elif not download.quiet:
            if have and not given & {"c", "continue"}:
                return text + ("HTTP request sent, awaiting response... 304 Not Modified\n"
                               f"File ‘{download.target}’ not modified on server. Omitting download.\n\n"), "", 0
            text += "HTTP request sent, awaiting response... " + ("\n" + shown if shown else f"{answer.status} {answer.reason}\n")
            if have:
                return text + "\n    The file is already fully retrieved; nothing to do.\n\n", "", 0
            text += transfer.length(answer.size, answer.kind)
        if "spider" in given:
            if download.terse:
                text += f"{self.stamp} URL: {download.whole_url} {answer.status} {answer.reason}\n"
            elif not download.quiet:
                text += ("Remote file exists and could contain further links,\nbut recursion is disabled -- not retrieving.\n\n"
                         if answer.kind == "text/html" else "Remote file exists.\n\n")
            return text, "", 0
        if reason:
            self.connected = None
            return text + ("" if download.quiet else f"{download.target}: {reason}\n" + ("" if download.terse else "\n")
                           + f"Cannot write to ‘{download.target}’ ({reason}).\n"), "", 3
        seconds = self._takes(download, answer.size, lag)
        self.clock += seconds
        self.files, self.bytes, self.seconds = self.files + 1, self.bytes + answer.size, self.seconds + seconds
        saved_as = download.target if download.saves else None
        looks, _, style = next((value or "" for name, value in reversed(download.given) if name == "progress"), "").partition(":")
        columns = 0 if looks == "dot" else self.columns or (80 if "force" in style and looks == "bar" else 0)
        if download.terse:
            return text, f'{self.stamp} URL:{download.whole_url} [{answer.size}/{answer.size}] -> "{saved_as or "-"}" [1]\n', 0
        if download.quiet:
            if "show-progress" not in given:
                return "", "", 0
            return "", transfer.progress(download.filename if saved_as else "-", answer.size, seconds, columns, style), 0
        said = transfer.wget(download.filename, saved_as, answer.size, seconds, self.stamp, columns, style)
        saving, _, rest = said.partition("\n")
        return f"{text}{saving}\n\n", rest[1:], 0

    def wget_ends(self, last: "dropper.Download", asked: int) -> str:
        """The totals, given when there was more than one address."""
        if last.quiet or not self.files or "spider" in last.options or (
                asked < 2 and not last.options & {"r", "recursive", "m", "mirror", "p", "page-requisites", "i", "input-file"}):
            return ""
        return transfer.finished(self.stamp, self.clock, self.files, self.bytes, self.seconds)

    # -- curl ----------------------------------------------------------------

    def _shows_meter(self, download: "dropper.Download") -> bool:
        return not download.quiet and (download.saves or not self.to_terminal)

    def _meter_begins(self, download: "dropper.Download") -> str:
        if not self._shows_meter(download) or download.options & {"#", "progress-bar"}:
            return ""
        return transfer.CURL_METER + transfer.CURL_NOTHING_YET

    @staticmethod
    def _complains(download: "dropper.Download", text: str) -> str:
        return "" if download.quiet and not download.options & {"S", "show-error"} else text

    def _sends(self, download: "dropper.Download") -> tuple[int, str, str]:
        """How much goes up, what is wrong with it, and what is only odd."""
        sent, forms, odd = 0, 0, ""
        for name, value in download.given:
            value = value or ""
            if name in _FORM:
                size: Optional[int] = len(value.encode("utf-8", "surrogateescape"))
                if name == "data-urlencode":
                    key, equals, rest = value.partition("=")
                    size = len(key + equals + urllib.parse.quote(rest, safe="-._~")) if equals else len(urllib.parse.quote(value, safe="-._~"))
                elif value.startswith("@") and name != "data-raw":
                    size = self.size_of(value[1:])
                    if size is None:
                        size, odd = 0, f"Warning: Couldn't read data from file \"{value[1:]}\", this makes an empty POST.\n"
                sent, forms = sent + size + (1 if forms else 0), forms + 1
            elif name in _PARTS:
                key, _, rest = value.partition("=")
                sent = sent or 44
                size = len(rest)
                if rest[:1] in "@<" and rest and name != "form-string":
                    path = rest[1:].partition(";")[0]
                    size = self.size_of(path)
                    if size is None:
                        return 0, "curl: (26) Failed to open/read local data from file/application\n", odd
                    size += 53 + len(posixpath.basename(path)) if rest[0] == "@" else 0
                sent += 91 + len(key) + size
            elif name in _UPLOAD:
                size = self.size_of(value) if value not in ("-", ".") else 0
                if size is None:
                    return 0, (f"curl: Can't open '{value}'!\ncurl: try 'curl --help' or 'curl --manual' for more information\n"
                               "curl: (26) Failed to open/read local data from file/application\n"), odd
                sent += size
        return sent, "", odd

    def _request(self, download: "dropper.Download", sent: int) -> str:
        """The request ``curl -v`` shows."""
        given = download.options
        last = {name: value or "" for name, value in download.given}

        def option(*names: str) -> str:
            return next((last[name] for name in names if name in last), "")

        parts = urllib.parse.urlsplit(download.whole_url)
        asked = [parts.query] if parts.query else []
        if given & {"G", "get"}:
            asked += [value or "" for name, value in download.given if name in _FORM]
        path = (parts.path or "/") + (f"?{'&'.join(asked)}" if asked else "")
        method = option("X", "request") or (
            "HEAD" if given & {"I", "head"} else "PUT" if given & _UPLOAD else
            "POST" if given & (_FORM | _PARTS) and not given & {"G", "get"} else "GET")
        head = {"Host": parts.netloc.rpartition("@")[2]}
        user = option("u", "user")
        if user:
            head["Authorization"] = "Basic " + base64.b64encode(user.encode("utf-8", "surrogateescape")).decode()
        head["User-Agent"] = option("A", "user-agent") or _AGENT
        head["Accept"] = "*/*"
        if "compressed" in given:
            head["Accept-Encoding"] = "deflate, gzip, br"
        for title, value in (("Referer", option("e", "referer")), ("Cookie", option("b", "cookie"))):
            if value and (title != "Cookie" or "=" in value):
                head[title] = value
        added = {}
        for name, value in download.given:
            if name in ("H", "header") and value and not value.startswith("@"):
                key, colon, text = value.partition(":")
                same = next((known for known in head if known.lower() == key.strip().lower()), None)
                if not colon or not text.strip():
                    head.pop(same, None)
                elif same:
                    head[same] = text.strip()
                else:
                    added[key.strip()] = text.strip()
        head.update(added)
        if given & (_FORM | _PARTS | _UPLOAD) and not given & {"G", "get"}:
            head.setdefault("Content-Length", str(sent))
            if given & _PARTS:
                mark = f"{self._draw(download, 'boundary').getrandbits(64):016x}"
                head.setdefault("Content-Type", f"multipart/form-data; boundary={'-' * 24}{mark}")
            elif given & _FORM:
                head.setdefault("Content-Type", "application/x-www-form-urlencoded")
            else:
                head.setdefault("Expect", "100-continue")
        version = "1.0" if given & {"0", "http1.0"} else "1.1"
        return f"> {method} {path} HTTP/{version}\r\n" + "".join(f"> {key}: {value}\r\n" for key, value in head.items()) + "> \r\n"

    def curl(self, download: "dropper.Download", answer: Answer, address: str = "",
             reason: str = "") -> tuple[str, str, int]:
        """What it says before the body and after it, on both streams."""
        given = download.options
        sent, wrong, odd = self._sends(download)
        if wrong:
            return err(self._complains(download, wrong)), "", 26
        head_only = bool(given & {"I", "head"})
        if not download.target and download.saves:
            return err(self._complains(download, "curl: Remote file name has no length!\n"
                                       "curl: (23) Failed writing received data to disk/application\n")), "", 23
        lag = self._lag(download, address)
        again = self.connected == (download.host, download.port)
        address = address or (download.host if dropper.is_ip_literal(download.host) else dropper.resolved_address(download.host, self.seed))
        seconds = lag * (1 if again else 2) + (0 if head_only else self._takes(download, answer.size, lag))
        self.clock += seconds
        verbose = bool(given & {"v", "verbose"})
        reached = f"* Connected to {download.host} ({address}) port {download.port} (#0)\n"
        failed = int(answer.status) >= 400 and bool(given & {"f", "fail"})
        before = odd
        if verbose:
            before += (f"* Found bundle for host {download.host}: 0x{self._draw(download, 'bundle').randrange(0x550000000000, 0x56ffffffffff):x} "
                       f"[serially]\n* Can not multiplex, even if we wanted to!\n* Re-using existing connection! (#0) with host {download.host}\n"
                       + reached if again else f"*   Trying {address}:{download.port}...\n* TCP_NODELAY set\n")
        before += self._meter_begins(download)
        if verbose:
            before += "" if again else reached
            user = next((value for name, value in reversed(download.given) if name in ("u", "user") and value), "").partition(":")[0]
            before += f"* Server auth using Basic with user '{user}'\n" if user else ""
            before += self._request(download, sent)
            if sent and "G" not in given:
                before += f"}} [{sent} bytes data]\n" + (
                    "* We are completely uploaded and fine\n" if given & (_PARTS | _UPLOAD) else
                    f"* upload completely sent off: {sent} out of {sent} bytes\n")
            before += "* Mark bundle as not supporting multiuse\n" + "".join(f"< {line}\r\n" for line in answer.lines) + "< \r\n"
        self.connected = (download.host, download.port)
        if failed:
            text = f"curl: (22) The requested URL returned error: {answer.status} {answer.reason}\n"
            return err(before + ("\r" + transfer.CURL_NOTHING_YET[1:] + "\n" if self._meter_begins(download) else "")
                       + self._complains(download, text)), "", 22
        headers = answer.headers if head_only or given & {"i", "include"} or self.dumps_to(download) == "-" else ""
        got = answer.size
        if reason:
            before += "" if download.quiet else f"Warning: Failed to create the file {download.target}: {reason}\n"
            got = min(answer.size, _SEGMENT - len(answer.headers))
        after = ""
        if verbose and got and not head_only and (download.saves or not self.to_terminal):
            after += f"{{ [{got} bytes data]\n"
        if self._shows_meter(download):
            if given & {"#", "progress-bar"}:
                after += transfer.curl_hashes(self.columns) if got and not head_only else ""
            elif head_only:
                after += transfer.curl(0, seconds, 0, answer.size)
            else:
                after += transfer.curl(got, seconds, 0 if given & {"G", "get"} else sent, answer.size)
        if reason:
            return err(before), err(after + self._complains(download, f"curl: (23) Failed writing body (0 != {got})\n")), 23
        if verbose:
            after += f"* Connection #0 to host {download.host} left intact\n"
        self.seconds, self.bytes = seconds, got
        return err(before) + headers, err(after) + self._written_out(download, answer, address, seconds, lag, sent), 0

    @staticmethod
    def dumps_to(download: "dropper.Download") -> str:
        """Where ``curl -D FILE`` is to leave the headers."""
        return next((value or "" for name, value in reversed(download.given) if name in ("D", "dump-header")), "")

    def _written_out(self, download: "dropper.Download", answer: Answer, address: str, seconds: float, lag: float, sent: int) -> str:
        """``curl -w FORMAT``."""
        wanted = next((value for name, value in reversed(download.given) if name in ("w", "write-out") and value), "")
        if not wanted or wanted.startswith("@"):
            return ""
        body = 0 if download.options & {"I", "head"} else answer.size
        known = {
            "http_code": answer.status, "response_code": answer.status, "http_connect": "000", "http_version": "1.1",
            "content_type": answer.kind, "size_download": body, "size_upload": sent, "size_header": len(answer.headers),
            "size_request": 63 + len(download.host) + len(urllib.parse.urlsplit(download.whole_url).path),
            "speed_download": f"{body / seconds if seconds else 0:.3f}", "speed_upload": f"{sent / seconds if seconds else 0:.3f}",
            "num_connects": 1, "num_redirects": 0, "redirect_url": "", "ssl_verify_result": 0, "proxy_ssl_verify_result": 0,
            "url_effective": download.whole_url, "remote_ip": address, "remote_port": download.port,
            "local_ip": get_identity().ip, "local_port": self._draw(download, "port").randrange(32768, 60999),
            "scheme": urllib.parse.urlsplit(download.whole_url).scheme.upper(), "ftp_entry_path": "",
            "filename_effective": download.target if download.saves else "",
            "time_total": f"{seconds:.6f}", "time_namelookup": f"{lag / 9 if address != download.host else .000021:.6f}",
            "time_connect": f"{lag:.6f}", "time_appconnect": "0.000000", "time_pretransfer": f"{lag + .00006:.6f}",
            "time_starttransfer": f"{lag * 2:.6f}", "time_redirect": "0.000000",
        }
        out, unknown = "", ""
        for match in re.finditer(r"%%|%\{([^}]*)\}|\\(.)|[\s\S]", wanted[:2000]):
            piece = match.group()
            if piece == "%%":
                out += "%"
            elif piece.startswith("%{"):
                if match.group(1) in known:
                    out += str(known[match.group(1)])
                elif match.group(1) not in ("stderr", "stdout"):
                    unknown += f"curl: unknown --write-out variable: '{match.group(1)}'\n"
            elif match.group(2):
                out += _ESCAPES.get(match.group(2), piece)
            else:
                out += piece
        return err(unknown) + out

    # -- busybox -------------------------------------------------------------

    def busybox(self, download: "dropper.Download", answer: Answer, address: str = "", reason: str = "") -> tuple[str, str, int]:
        """The applet's ``wget``; its ``tftp`` and ``ftpget`` only complain."""
        given = download.options
        if download.tool != "wget":
            return "", f"{download.tool}: can't open '{download.target}': {reason}\n" if reason else "", 1 if reason else 0
        address = address or (download.host if dropper.is_ip_literal(download.host) else dropper.resolved_address(download.host, self.seed))
        text = "" if download.quiet else f"Connecting to {download.host} ({address}:{download.port})\n"
        if "S" in given and not download.quiet:
            text += "".join(f"  {line}\n" for line in answer.lines) + "  \n"
        if int(answer.status) >= 400:
            return f"{text}wget: server returned error: {answer.lines[0]}\n", "", 1
        if reason:
            return f"{text}wget: can't open '{download.target}': {reason}\n", "", 1
        if download.quiet or "spider" in given:
            return text, "", 0
        return text, transfer.busybox(download.filename if download.saves else "-", answer.size, self.columns), 0

    def tell(self, download: "dropper.Download", answer: Answer, address: str = "",
             reason: str = "", have: bool = False) -> tuple[str, str, int]:
        """What is printed before the body and after it, and the status."""
        if download.tool == "curl":
            return self.curl(download, answer, address, reason)
        if download.busybox or download.tool != "wget":
            before, after, status = self.busybox(download, answer, address, reason)
        else:
            before, after, status = self.wget(download, answer, address, reason, have)
        return err(before), err(after), status
