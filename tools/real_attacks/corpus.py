"""Real attack sessions from public captures, as one plain format.

Three public sources, all recorded by other people's internet-facing
honeypots (see README.md for licences and how to fetch them):

* **cyberlab**: the CyberLab honeynet dataset, ~50 nodes, May 2019 to
  February 2020 (Zenodo 3687527, CC BY 4.0). One gzip per day.
* **tty**: "Cowrie Honeypot TTY Sessions", 2,311 terminal recordings,
  April to July 2026 (CC0).
* **ctu**: the commands in CTU-HONEY-LLM-2 (Zenodo 21108705, CC BY 4.0).

Everything downstream works on :class:`Attack`: the command lines one client
sent, verbatim and in order, and how the session looked from outside.

**Templates.** A handful of botnets produce nearly all of the volume: in the
CyberLab set one script accounts for nine sessions in ten, differing only in
a random password. Counting sessions therefore measures that botnet, and
counting distinct texts does too. :func:`template` masks what varies between
two runs of the same script (addresses, passwords, random names, numbers), so
results can be given per *distinct attack* as well as per session.

Nothing here runs a command. The text is hostile: treat it as data.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, Optional

#: Longest command line kept. A few sessions paste whole binaries.
MAX_LINE = 64 * 1024

_SESSION_START = re.compile(rb'\{"[0-9a-f]{8,16}": \[')
_COMMAND_EVENT = b'"cowrie.command.input"'

_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_PROBE = re.compile(r"(busybox\s+)[A-Z]{4,8}\b")
_PIPED_SECRET = re.compile(r"""(echo\s+(?:-\w+\s+)*)("[^"]*"|'[^']*'|\S+)(\s*\|\s*(?:sudo\s+)?(?:ch)?passwd)""")
_SAVED_SECRET = re.compile(r"""(echo\s+)("[^"\s]+ [^"]+"|'[^'\s]+ [^']+')(\s*>\s*/tmp/\w+\.txt)""")
_KEY = re.compile(r"AAAA[0-9A-Za-z+/=]{20,}")
_BLOB = re.compile(r"[0-9A-Za-z+/=]{40,}")
_ESCAPES = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}){4,}")
_RANDOM = re.compile(r"\b(?=\w*\d)(?=\w*[A-Za-z])\w{8,}\b")
_RANDOM_TMP = re.compile(r"(/(?:tmp|var/tmp|dev/shm)/)\.?\w{6,12}\b")
_NUMBER = re.compile(r"\d+")


@dataclass
class Attack:
    id: str
    source: str
    start: str
    commands: list[str]
    duration: Optional[float] = None
    protocol: str = "ssh"
    client: str = ""
    logins: int = 0
    template: str = field(default="")

    def __post_init__(self) -> None:
        if not self.template:
            self.template = template(self.commands)


def template(commands: Iterable[str]) -> str:
    """A digest that two runs of the same script share."""
    text = "\n".join(commands)
    text = _KEY.sub("KEY", text)
    text = _ESCAPES.sub("BYTES", text)
    text = _BLOB.sub("BLOB", text)
    text = _PIPED_SECRET.sub(r"\1SECRET\3", text)
    text = _SAVED_SECRET.sub(r"\1SECRET\3", text)
    text = _PROBE.sub(r"\1PROBE", text)
    text = _IP.sub("IP", text)
    text = _RANDOM_TMP.sub(r"\1NAME", text)
    text = _RANDOM.sub("NAME", text)
    text = _NUMBER.sub("0", text)
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()[:16]


# -- CyberLab ---------------------------------------------------------------


def _sessions_in(path: Path) -> Iterator[bytes]:
    """The raw text of each session that contains a command.

    A day decompresses to several gigabytes of events, almost all of them
    logins that never ran anything. Sessions are cut apart on their opening
    bytes and only those holding a command event are handed on to be parsed.
    """
    with gzip.open(path, "rb") as handle:
        buffer = b""
        while True:
            chunk = handle.read(1 << 22)
            buffer += chunk
            starts = [m.start() for m in _SESSION_START.finditer(buffer)]
            if chunk and len(starts) < 2:
                continue
            ends = starts[1:] + ([] if chunk else [len(buffer)])
            for start, end in zip(starts, ends):
                if buffer.find(_COMMAND_EVENT, start, end) != -1:
                    yield buffer[start:end]
            if not chunk:
                return
            buffer = buffer[starts[-1]:]


def _parse_cyberlab(raw: bytes) -> Optional[Attack]:
    try:
        record, _ = json.JSONDecoder().raw_decode(raw.decode("utf-8", "replace"))
    except ValueError:
        return None
    (session_id, events), = record.items()
    commands: list[str] = []
    first = events[0] if events else {}
    client, duration, logins, protocol = "", None, 0, "ssh"
    for event in events:
        kind = event.get("eventid")
        if kind == "cowrie.command.input":
            message = event.get("message") or ""
            commands.append(message.removeprefix("CMD: ")[:MAX_LINE])
        elif kind == "cowrie.client.version":
            client = (event.get("ssh_client_version") or "").removeprefix("b'").rstrip("'")
        elif kind == "cowrie.session.closed":
            duration = event.get("duration")
        elif kind in ("cowrie.login.failed", "cowrie.login.success"):
            logins += 1
        elif kind == "cowrie.session.connect":
            protocol = event.get("protocol") or "ssh"
    commands = [c for c in commands if c.strip()]
    if not commands:
        return None
    return Attack(
        id=session_id, source="cyberlab", start=first.get("timestamp") or "", commands=commands,
        duration=float(duration) if duration is not None else None,
        protocol=protocol, client=client, logins=logins,
    )


def read_cyberlab(path: Path) -> Iterator[Attack]:
    for raw in _sessions_in(path):
        attack = _parse_cyberlab(raw)
        if attack is not None:
            yield attack


# -- TTY recordings ---------------------------------------------------------

_INPUT_DIRECTIONS = {"1", "3"}


def read_tty(directory: Path) -> Iterator[Attack]:
    """The recordings' input channel, one command per line as it was sent.

    Cowrie writes an ``exec`` request as one input record and an interactive
    session as one record per read, so records are joined and split on line
    ends. Uploads pasted into the terminal are kept out: a record with NUL
    bytes, or one the dataset truncated at its 2,000 character limit, is not
    a command anybody typed.
    """
    csv.field_size_limit(1 << 28)
    details = {}
    with open(directory / "sessions.csv", newline="", encoding="utf-8", errors="replace") as handle:
        for row in csv.DictReader(handle):
            details[row["session_id"]] = row
    typed: dict[str, list[str]] = {}
    with open(directory / "events.csv", newline="", encoding="utf-8", errors="replace") as handle:
        for row in csv.DictReader(handle):
            if row["direction"] not in _INPUT_DIRECTIONS:
                continue
            text = row["text"]
            if "\x00" in text or len(text) >= 2000:
                continue
            typed.setdefault(row["session_id"], []).append(text)
    for session_id, parts in typed.items():
        row = details.get(session_id, {})
        text = "\n".join(p.rstrip("\r\n") for p in parts)
        commands = [line for line in re.split(r"\r\n|\r|\n", text) if line.strip()]
        if commands:
            yield Attack(
                id=session_id[:16], source="tty", start=row.get("start", ""),
                commands=[c[:MAX_LINE] for c in commands],
                duration=float(row["duration_s"]) if row.get("duration_s") else None,
            )


# -- CTU-HONEY-LLM-2 --------------------------------------------------------


def read_ctu(path: Path) -> Iterator[Attack]:
    """The attacker's side of CTU's shell conversations.

    Published to fine-tune language models into honeypots; the 284
    conversations of ``D_new`` were built from real SSH honeypot logs. Only
    the commands are used: the replies in it are a model's or a honeypot's,
    not a real server's.
    """
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle):
            commands = [
                command
                for message in json.loads(line)["messages"] if message["role"] == "user"
                for command in message["content"].split("\n")
                if command.strip() and not message["content"].startswith("SUPERVISOR INSTRUCTION:")
            ]
            if commands:
                yield Attack(id=f"ctu-{number}", source="ctu", start="", commands=commands)


# -- the compact file the other tools read ----------------------------------


def write(attacks: Iterable[Attack], path: Path) -> dict:
    """One JSON object per template, with how many sessions it stands for."""
    kept: dict[str, dict] = {}
    sessions = 0
    for attack in attacks:
        sessions += 1
        held = kept.get(attack.template)
        if held is None:
            kept[attack.template] = {**asdict(attack), "sessions": 1}
        else:
            held["sessions"] += 1
    with open(path, "w", encoding="utf-8", errors="surrogateescape") as handle:
        for record in kept.values():
            handle.write(json.dumps(record, ensure_ascii=True) + "\n")
    return {"sessions": sessions, "templates": len(kept)}


def load(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]
