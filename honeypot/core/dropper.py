"""Emulated file retrieval — wget, curl, tftp and ftpget.

The SSH emulator answered every ``wget`` and ``curl`` with ``command not
found``. Almost every real Linux host has at least one of them, so that reply
is both a fingerprint and, more importantly, the point at which every dropper
gives up. A loader that fetches its payload gets one line into its script and
stops, and the C2 URL it was about to reveal, the payload name, the
architecture it selected and everything it would have run afterwards are never
observed. That is the single most valuable moment in an SSH honeypot session
and the emulator was throwing it away.

So the download is emulated as *succeeding*. Nothing is fetched: the URL is
parsed, recorded as an indicator, and a plausible transcript is printed. The
honeypot makes no outbound connection of any kind here, which is what keeps
the egress guarantee intact while still letting the attack chain continue.

Parsing works on the argument vector the shell lexer produced, with a table
of which options take a value. The earlier version took the first token that
did not start with a dash and split the raw line on ``|;&``: ``curl -m 30
URL`` recorded the host ``30``, ``curl -O URL`` recorded nothing because
``-O`` swallowed the URL as its value, and a quoted URL with ``?a=1&b=2`` was
cut at the ampersand.
"""

from __future__ import annotations

import hashlib
import posixpath
import random
import re
import urllib.parse
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Optional

from honeypot.core import hostfacts, known_sites, unfetched
from honeypot.core.identity import get_identity
from honeypot.core.program_texts import recorded
from honeypot.core.shell_syntax import strip_markers
from honeypot.core.streams import err

if TYPE_CHECKING:
    from honeypot.core.shell_parser import Stage

#: Bounded so a pathological command line cannot be used to build a huge reply.
MAX_URL_LENGTH = 2048
#: URLs taken from one command (``wget a b c``).
MAX_URLS = 8

#: Options that consume the next argument, per tool. Anything not listed is a
#: switch. Getting this table right is the whole of "which token is the URL".
_WGET_SHORT_VALUES = set("OoatTwPUeiQlDARIXB")
_WGET_LONG_VALUES = {
    "output-document", "output-file", "append-output", "tries", "timeout", "wait",
    "directory-prefix", "user-agent", "execute", "input-file", "header", "post-data",
    "post-file", "user", "password", "quota", "limit-rate", "level", "domains",
    "accept", "reject", "bind-address", "dns-timeout", "connect-timeout",
    "read-timeout", "referer", "load-cookies", "save-cookies", "method",
    "body-data", "ca-certificate", "certificate", "secure-protocol", "base",
    "waitretry", "http-user", "http-password", "proxy-user", "proxy-password",
}
#: wget's two-letter short switches, which must not be read as a cluster.
_WGET_PAIRS = {"-nc", "-nd", "-nv", "-nH", "-np"}
_CURL_SHORT_VALUES = set("omAHdXeuxbcTFwEKryYzCUDtQP")
_CURL_LONG_VALUES = {
    "output", "max-time", "user-agent", "header", "data", "data-binary", "data-raw",
    "data-urlencode", "request", "referer", "user", "proxy", "cookie", "cookie-jar",
    "upload-file", "form", "connect-timeout", "retry", "retry-delay",
    "retry-max-time", "write-out", "cert", "cacert", "config", "range",
    "continue-at", "interface", "resolve", "proxy-user", "limit-rate",
    "max-filesize", "dump-header", "socks5", "socks5-hostname", "key", "pass",
    "ciphers", "stderr", "trace", "trace-ascii", "max-redirs", "connect-to",
    "dns-servers", "speed-limit", "speed-time", "output-dir",
}


@dataclass
class Download:
    tool: str
    url: str
    host: str
    port: int
    filename: str
    #: Where the attacker asked for it to land, as written on the command
    #: line. Kept separate from ``filename`` so ``-O /tmp/x86`` drops the file
    #: in /tmp while the transcript still names it ``x86``.
    target: str
    #: True when the fetched content is piped straight into a shell
    #: (``curl … | sh``) — nothing is written to disk in that case.
    piped: bool
    #: True when the tool was asked to save rather than print.
    saves: bool
    #: Run as a busybox applet, whose output differs from the full tool's.
    busybox: bool = False
    #: ``-q`` or ``-s``: nothing is said about the transfer.
    quiet: bool = False
    #: ``wget -nv``: one line about it.
    terse: bool = False
    #: The names of all the options given, and each with its value in order.
    options: frozenset[str] = frozenset()
    given: tuple[tuple[str, Optional[str]], ...] = ()

    @property
    def whole_url(self) -> str:
        """The address as the tools show it, with the slash they add."""
        rest = self.url.partition("://")[2]
        return self.url if "/" in rest or "?" in rest else self.url + "/"


def _remote_name(tool: str, url: str, parsed: urllib.parse.ParseResult, busybox: bool) -> str:
    """What a file is called when the command line does not say.

    Each tool goes about it in its own way: only the full wget undoes the
    ``%20`` in a name, and curl will not make one up.
    """
    if tool != "wget" or busybox:
        last = url.partition("://")[2].partition("#")[0].partition("/")[2].rpartition("/")[2]
        return last or ("" if tool == "curl" else "index.html")
    name = posixpath.basename(parsed.path)
    name = "".join(c if c.isprintable() and c != "/" else urllib.parse.quote(c, safe="", errors="surrogateescape")
                   for c in urllib.parse.unquote(name, errors="surrogateescape"))
    # Nothing may climb out of the directory.
    name = {"": "index.html", ".": "%2E", "..": "%2E%2E"}.get(name, name)
    return (f"{name}?{parsed.query}" if parsed.query else name).replace("/", "%2F")[:255]


def sent_on(download: Download, location: str) -> Optional[Download]:
    """The request that follows a redirect: the file keeps its first name."""
    url = urllib.parse.urljoin(download.whole_url, location)[:MAX_URL_LENGTH]
    try:
        parsed = urllib.parse.urlparse(url)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    return replace(download, url=url, host=parsed.hostname, port=port or (443 if parsed.scheme == "https" else 80))


def _build(tool: str, url: str, output: Optional[str], saves: bool, piped: bool,
           busybox: bool, default_scheme: str = "http", directory: str = "") -> Optional[Download]:
    url = url.strip()[:MAX_URL_LENGTH]
    if not url:
        return None
    if "://" not in url:
        url = f"{default_scheme}://" + url
    try:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port
    except ValueError:
        return None
    if not host:
        return None
    if port is None:
        port = {"https": 443, "ftp": 21, "tftp": 69}.get(parsed.scheme, 80)
    if output is None:
        output = _remote_name(tool, url, parsed, busybox)
        if directory:
            output = posixpath.join(directory, output)
    return Download(
        tool=tool,
        url=url,
        host=host,
        port=port,
        # Never let a crafted URL escape into a path the emulator prints back.
        filename=posixpath.basename(output) or ("" if tool == "curl" else "index.html"),
        target=output,
        piped=piped,
        saves=saves and not piped,
        busybox=busybox,
    )


def _options(args: list[str], short_values: set[str], long_values: set[str],
             pairs: frozenset[str] = frozenset()) -> tuple[list[tuple[str, Optional[str]]], list[str]]:
    """Split arguments into (option, value) pairs and operands."""
    options: list[tuple[str, Optional[str]]] = []
    operands: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            operands.extend(args[i + 1:])
            break
        if arg.startswith("--") and len(arg) > 2:
            name, equals, value = arg[2:].partition("=")
            if equals:
                options.append((name, value))
            elif name in long_values and i + 1 < len(args):
                options.append((name, args[i + 1]))
                i += 1
            else:
                options.append((name, None))
        elif arg in pairs:
            options.append((arg[1:], None))
        elif arg.startswith("-") and len(arg) > 1:
            cluster = arg[1:]
            for position, flag in enumerate(cluster):
                if flag in short_values:
                    rest = cluster[position + 1:]
                    if rest:
                        options.append((flag, rest))
                    elif i + 1 < len(args):
                        options.append((flag, args[i + 1]))
                        i += 1
                    else:
                        options.append((flag, None))
                    break
                options.append((flag, None))
        else:
            operands.append(arg)
        i += 1
    return options, operands


def _parse_wget(args: list[str], piped: bool, busybox: bool) -> list[Download]:
    options, operands = _options(args, _WGET_SHORT_VALUES, _WGET_LONG_VALUES, frozenset(_WGET_PAIRS))
    output = None
    directory = ""
    saves = True
    for name, value in options:
        if name in ("O", "output-document"):
            if value == "-":
                saves = False
            elif value:
                output = value
        elif name in ("P", "directory-prefix") and value:
            directory = value
    names = {name for name, _value in options}
    # A copy of a site keeps the site's directories, under its name.
    mirrors = not busybox and names & {
        "x", "force-directories", "r", "recursive", "m", "mirror", "p", "page-requisites"} and not names & {"nd", "no-directories"}
    downloads = []
    for url in operands[:MAX_URLS]:
        under = directory
        if mirrors:
            parsed = _parsed(url if "://" in url else f"http://{url}")
            if parsed is not None:
                parts = [part for part in parsed.path.split("/")[:-1] if part not in ("", ".", "..")]
                under = posixpath.join(directory, *([] if names & {"nH", "no-host-directories"} else [parsed.netloc.rpartition("@")[2]]), *parts)
        built = _build("wget", url, output, saves, piped, busybox, directory=under)
        if built:
            built.quiet = bool(names & {"q", "quiet"})
            built.terse = bool(names & {"nv", "no-verbose"})
            built.options, built.given = frozenset(names), tuple(options)
            downloads.append(built)
    return downloads


def list_of_urls(argv: list[str]) -> Optional[str]:
    """The file ``wget -i FILE`` is to take its addresses from."""
    options, _operands = _options(argv[1:256], _WGET_SHORT_VALUES, _WGET_LONG_VALUES, frozenset(_WGET_PAIRS))
    return next((value for name, value in options if name in ("i", "input-file") and value and value != "-"), None)


def _parsed(url: str) -> Optional[urllib.parse.ParseResult]:
    try:
        return urllib.parse.urlparse(url)
    except ValueError:
        return None


def _parse_curl(args: list[str], piped: bool) -> list[Download]:
    options, operands = _options(args, _CURL_SHORT_VALUES, _CURL_LONG_VALUES)
    names = {name for name, _value in options}
    urls = [value for name, value in options if name == "url" and value] + list(operands)
    # The first `-o` or `-O` is for the first address, the second for the
    # second; an address left over is printed.
    places = [value if name in ("o", "output") else None for name, value in options
              if name in ("o", "output", "O", "remote-name")]
    downloads = []
    for at, url in enumerate(urls[:MAX_URLS]):
        remote_name = at < len(places) and places[at] is None or at >= len(places) and "remote-name-all" in names
        output = places[at] if at < len(places) else None
        built = _build("curl", url, output if output != "-" else None, bool(remote_name or output and output != "-"), piped, False)
        if built:
            built.options, built.given = frozenset(names), tuple(options)
            built.quiet = bool(names & {"s", "silent"})
            downloads.append(built)
    return downloads


def _parse_tftp(args: list[str], piped: bool, busybox: bool) -> list[Download]:
    """``tftp -g -r REMOTE [-l LOCAL] HOST [PORT]`` and ``tftp HOST -c get FILE``."""
    options, operands = _options(args, set("rlbc"), set())
    remote = local = None
    getting = False
    for name, value in options:
        if name == "r":
            remote = value
        elif name == "l":
            local = value
        elif name == "g":
            getting = True
        elif name == "c" and value == "get":
            getting = True
            if len(operands) >= 2:
                remote = operands.pop(1)
    if not operands or not remote or not getting:
        return []
    host = operands[0]
    port = operands[1] if len(operands) > 1 and operands[1].isdecimal() else "69"
    built = _build("tftp", f"tftp://{host}:{port}/{remote.lstrip('/')}", local or posixpath.basename(remote),
                   True, piped, busybox, default_scheme="tftp")
    return [built] if built else []


def _parse_ftpget(args: list[str], piped: bool, busybox: bool) -> list[Download]:
    """``ftpget [-u USER] [-p PASS] [-P PORT] HOST LOCAL [REMOTE]``."""
    options, operands = _options(args, set("upP"), {"username", "password", "port"})
    port = "21"
    for name, value in options:
        if name in ("P", "port") and value and value.isdecimal():
            port = value
    if len(operands) < 2:
        return []
    host, local = operands[0], operands[1]
    remote = operands[2] if len(operands) > 2 else local
    built = _build("ftpget", f"ftp://{host}:{port}/{remote.lstrip('/')}", local, True, piped, busybox,
                   default_scheme="ftp")
    return [built] if built else []


def parse_argv(argv: list[str], piped: bool = False, busybox: bool = False) -> list[Download]:
    """Every retrieval one command asks for, from its argument vector.

    ``argv`` is what the shell lexer produced, so quoting is already
    resolved: a quoted URL arrives whole, ampersands and all. Returns an
    empty list when the command is not a fetch that can be read.
    """
    if not argv:
        return []
    tool = posixpath.basename(argv[0])
    args = [a[:MAX_URL_LENGTH] for a in argv[1:256]]
    if tool == "wget":
        return _parse_wget(args, piped, busybox)
    if tool == "curl":
        return [] if curl_refuses(argv) else _parse_curl(args, piped)
    if tool == "tftp":
        return _parse_tftp(args, piped, busybox)
    if tool == "ftpget":
        return _parse_ftpget(args, piped, busybox)
    return []


def parse(command: str) -> Download | None:
    """Pull the retrieval intent out of a command line given as text.

    Returns ``None`` when the command is not a fetch we can emulate, so the
    caller can fall through to its normal handling.
    """
    # Imported here: the capture package imports core modules at load time.
    from honeypot.capture.shell_writes import TRANSPARENT_PREFIXES
    from honeypot.core.shell_parser import split_loosely

    statements = split_loosely(command)
    if not statements:
        return None
    pipeline = statements[0][1]
    words = list(pipeline[0].words)
    while words and words[0] in TRANSPARENT_PREFIXES:
        words.pop(0)
    busybox = bool(words) and posixpath.basename(words[0]) == "busybox"
    if busybox:
        words.pop(0)
    downloads = parse_argv(words, piped=any(runs_input(stage) for stage in pipeline[1:]), busybox=busybox)
    return downloads[0] if downloads else None


def curl_refuses(argv: list[str]) -> bool:
    """A dash alone where an address belongs, which curl takes for an option."""
    return bool(argv) and posixpath.basename(argv[0]) == "curl" and any(
        arg == "-" and (at == 0 or not argv[at].startswith("-")) for at, arg in enumerate(argv[1:]))


def without_url(argv: list[str], busybox: bool = False) -> tuple[str, int]:
    """The answer to a fetch that names nothing to fetch.

    ``wget --version`` is asked for as often as anything, to see whether the
    tool is there.
    """
    tool = argv[0]
    if not busybox:
        for asked in ("--version", "--help", "-V", "-h"):
            if asked in argv[1:4]:
                known = recorded(tool, asked)
                if known is not None:
                    return known
        if tool == "curl" and curl_refuses(argv):
            return err("curl: option -: is unknown\n" + usage_error(tool)), 2
        if tool == "curl" and len(argv) > 1 and re.match(r"-($|[579]|-)", argv[1]):
            about = (recorded("curl", "--help") or ("", 0))[0]
            if len(argv[1]) < 3 or f"{argv[1]} " not in about.replace("\n", " "):
                return err(f"curl: option {argv[1]}: is unknown\n" + usage_error(tool)), 2
        if len(argv) == 1:
            return recorded(tool) or (err(usage_error(tool, busybox)), 2 if tool == "curl" else 1)
    return err(usage_error(tool, busybox)), 2 if tool == "curl" else 1


def usage_error(tool: str, busybox: bool = False) -> str:
    """What the tool prints when it is given nothing it can fetch."""
    if tool == "wget":
        if busybox:
            return ("BusyBox v1.30.1 (Ubuntu 1:1.30.1-4ubuntu6.5) multi-call binary.\n\n"
                    "Usage: wget [-c|--continue] [--spider] [-q|--quiet] [-O|--output-document FILE]\n"
                    "\t[--header 'header: value'] [-Y|--proxy on/off] [-P DIR]\n"
                    "\t[--no-check-certificate]\n"
                    "\t[-S|--server-response] [-U|--user-agent AGENT] URL...\n\n"
                    "Retrieve files via HTTP or FTP\n\n"
                    "\t--spider\tOnly check URL existence: $? is 0 if exists\n"
                    "\t--no-check-certificate\tDon't validate the server's certificate\n"
                    "\t-c\t\tContinue retrieval of aborted transfer\n"
                    "\t-q\t\tQuiet\n"
                    "\t-P DIR\t\tSave to DIR (default .)\n"
                    "\t-S    \t\tShow server response\n"
                    "\t-O FILE\t\tSave to FILE ('-' for stdout)\n"
                    "\t-U STR\t\tUse STR for User-Agent header\n"
                    "\t-Y on/off\tUse proxy\n")
        return (
            "wget: missing URL\n"
            "Usage: wget [OPTION]... [URL]...\n\n"
            "Try `wget --help' for more options.\n"
        )
    if tool == "curl":
        return "curl: try 'curl --help' or 'curl --manual' for more information\n"
    if tool == "tftp":
        return ("BusyBox v1.30.1 (Ubuntu 1:1.30.1-4ubuntu6.5) multi-call binary.\n\n"
                "Usage: tftp [OPTIONS] HOST [PORT]\n\n"
                "Transfer a file from/to tftp server\n\n"
                "\t-l FILE\tLocal FILE\n\t-r FILE\tRemote FILE\n\t-g\tGet file\n\t-p\tPut file\n"
                "\t-b SIZE\tTransfer blocks of SIZE octets\n")
    return ("BusyBox v1.30.1 (Ubuntu 1:1.30.1-4ubuntu6.5) multi-call binary.\n\n"
            "Usage: ftpget [OPTIONS] HOST [LOCAL_FILE] REMOTE_FILE\n\n"
            "Download a file via FTP\n\n"
            "\t-c\tContinue previous transfer\n\t-v\tVerbose\n\t-u USER\tUsername\n\t-p PASS\tPassword\n\t-P NUM\tPort\n")


def size_for(download: Download, seed: int = 0) -> int:
    """How long the file is: as long as what stands in for it."""
    return unfetched.size(seed, download.url, saved_as(download))


def saved_as(download: Download) -> str:
    """The name it is saved under, where that says what the address does not."""
    return posixpath.basename(download.target) if download.saves and download.target else ""


def is_ip_literal(host: str) -> bool:
    return bool(re.fullmatch(r"[0-9.]+", host)) or ":" in host


def may_resolve(host: str) -> bool:
    """Whether a name could be in the DNS at all.

    Nothing is looked up, so any plausible name gets an address; one with no
    dot, or under a domain reserved for not existing, does not.
    """
    name = host.rstrip(".").lower()
    return "." in name and not name.endswith((".invalid", ".local", ".localdomain", ".internal", ".lan"))


def resolved_address(host: str, seed: int) -> str:
    """The address this deployment "resolves" a name to.

    Nothing is looked up — the engine makes no outbound request, DNS
    included. The address used to be the literal ``10.0.0.9`` for every name
    on every deployment, which is both a private address no public name
    resolves to and a constant anyone could match. It is now drawn from the
    deployment's seed and the name, so one name always gives one address
    here, in wget, ping and nslookup alike, and a different one elsewhere.
    """
    known = known_sites.address(host)
    if known is not None:
        return known
    digest = hashlib.sha256(f"{seed}:resolve:{host.lower()}".encode("utf-8", "surrogateescape")).digest()
    # Keep clear of private, loopback, link-local, multicast and reserved
    # ranges: a public name would not resolve into any of them.
    first = [n for n in range(23, 223) if n not in (100, 127, 169, 172, 192, 198, 203)]
    return f"{first[digest[0] % len(first)]}.{digest[1]}.{digest[2]}.{1 + digest[3] % 254}"


def transcript(download: Download, size: int, seed: int = 0, to_terminal: bool = True) -> str:
    """What the tool would have printed on a successful fetch.

    All of it is about the transfer and goes to standard error; the content
    is what would have gone to standard output, and there is none to give.
    """
    from honeypot.core.fetching import Fetching

    run = Fetching(seed, to_terminal, 80 if to_terminal else 0)
    before, after, _status = run.tell(download, run.answer(download, size))
    return before + after


#: Programs that run another one, with their options that take a value.
_RUNNERS = {
    "sudo": "ugphCrtTUR", "doas": "uC", "env": "uCS", "nice": "n", "ionice": "cnpPu", "timeout": "ks", "stdbuf": "ioe", "busybox": "",
    "nohup": "", "exec": "a", "command": "", "time": "fo", "setsid": "", "chroot": "", "unbuffer": "", "su": "scgG",
}
#: Options of a shell that take a value, among the ones given before a script.
_SHELL_VALUES = ("-o", "+o", "-O", "+O", "--rcfile", "--init-file")


def runs_input(stage: "Stage") -> bool:
    """Whether what this stage reads on its standard input is run as a program.

    ``| sh``, ``| sudo -E bash -``, ``| (cat | sh)``, and not ``| sh setup.sh``.
    """
    from honeypot.capture.shell_writes import INTERPRETERS

    held = getattr(stage.body, "statements", None)
    if held:
        return any(runs_input(inner) for _joined, pipeline in held for inner in pipeline)
    words = [strip_markers(word) for word in stage.words[:24]]
    while words and posixpath.basename(words[0]) in _RUNNERS:
        name = posixpath.basename(words.pop(0))
        while words and (words[0].startswith("-") and words[0] != "-" or "=" in words[0]):
            option = words.pop(0)
            if len(option) == 2 and option[1] in _RUNNERS[name] and words:
                words.pop(0)
        if name in ("timeout", "chroot") and words:
            words.pop(0)
    if not words or posixpath.basename(words[0]) not in INTERPRETERS:
        return False
    arguments = words[1:]
    while arguments:
        argument = arguments.pop(0)
        if argument in _SHELL_VALUES:
            arguments = arguments[1:]
        elif argument in ("-", "/dev/stdin", "/proc/self/fd/0", "/dev/fd/0") or re.fullmatch(r"-[a-z]*s[a-z]*", argument):
            return True
        elif re.fullmatch(r"-[a-zA-Z]*[cem]", argument) or not argument.startswith(("-", "+")):
            return False
    return True
