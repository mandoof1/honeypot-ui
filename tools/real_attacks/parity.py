"""Does the decoy answer real attackers' commands as a real server would?

Every distinct command line in the corpus that is safe to run is given to
the real Ubuntu 20.04 userland (:mod:`oracle`) and to the emulated shell,
and the two answers compared:

* **silent**: the server prints something and the decoy prints nothing;
* **noisy**: the decoy prints something where the server is silent;
* **status**: the exit status differs, so ``&&`` and ``||`` take another path;
* **stream**: the same text on the other stream, so a pipe or ``2>`` sees it
  differently (only once the decoy keeps the two apart);
* **text**: both print, the exit status agrees, the text differs;
* **agrees**: neither of the four above, on a command that reports the state
  of a machine, whose words cannot be compared with a sandbox's;
* **same**: the same text, status and streams.

The first four are contradictions: a script can act on them whatever the
machine is supposed to be. ``text`` is not one by itself, because two honest
servers also differ in their files, hardware and names, so it is reported
apart. Digits are masked before texts are compared.

    python -m tools.real_attacks.parity --attacks attacks.jsonl --root rootfs \\
        --out parity.json [--show 40] [--held-out]

**Held-out commands.** Three distinct commands in ten, chosen by a hash of
their text, are scored but their failures are never printed unless
``--held-out`` is given. Fixes are made against the rest, so the held-out
score says whether they generalise.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import re
import subprocess
import tempfile
import warnings
from collections import Counter, defaultdict
from pathlib import Path
from typing import Optional

from tools.real_attacks import corpus
from tools.real_attacks.oracle import HOSTNAME, SANDBOX_BOUND, Answer, Reference, kind, programs_within, refusal

CONTRADICTIONS = ("silent", "noisy", "status", "stream")
HELD_OUT_SHARE = 0.3


def is_held_out(key: str) -> bool:
    return int(hashlib.sha256(f"held-out:{key}".encode()).hexdigest()[:8], 16) / 0xFFFFFFFF < HELD_OUT_SHARE


def distinct_lines(attacks: list[dict]) -> dict[str, dict]:
    """Command lines by template, with the sessions each one stands for."""
    lines: dict[str, dict] = {}
    for attack in attacks:
        for command in {c.strip() for c in attack["commands"]}:
            if not command:
                continue
            key = corpus.template([command])
            entry = lines.setdefault(key, {"line": command, "sessions": 0, "attacks": 0, "sources": set()})
            entry["sessions"] += attack["sessions"]
            entry["attacks"] += 1
            entry["sources"].add(attack["source"])
    return lines


def words_of(line: str) -> frozenset[str]:
    """The words of a line without its numbers, however they are arranged."""
    return frozenset(re.sub(r"\d+", "0", word) for word in re.findall(r"[\w./+-]+", line))


def unlike_development(rows: list[dict]) -> list[dict]:
    """The held-out lines that no development line resembles.

    Scripts come in versions, so a line can be held out while its twin is
    not. These share neither all their words nor all their programs with one
    of the lines the engine was improved on.
    """
    known = [row for row in rows if not row["held_out"]]
    words = {words_of(row["line"]) for row in known}
    programs = {frozenset(programs_within(row["line"])) for row in known}
    return [row for row in rows if row["held_out"] and words_of(row["line"]) not in words
            and frozenset(programs_within(row["line"])) not in programs]


_SPACE = re.compile(r"[ \t]+")
#: How far a download is and how fast it goes, which no two runs agree on.
_PROGRESS = re.compile(r"^\s*\d+K[ .]+.*$|^.*\d\d:\d\d(?::\d\d)?.*--:--.*$|^Length: .*$|\(\d[\d.]* [KMG]?B/s\)|\[\d+(?:/\d+)?\]", re.MULTILINE)
#: curl's meter, whose numbers change their unit with the speed.
_METER = re.compile(r"^.*--:--:--.*$", re.MULTILINE)


def masked(text: str, hostname: str) -> Counter:
    text = text.replace(hostname, "HOST").replace("/bin/bash: line 1:", "bash:").replace("/bin/bash:", "bash:")
    text = _PROGRESS.sub("", text.replace("-bash:", "bash:"))
    text = _METER.sub(lambda line: re.sub(r"(\d)(?:\.\d)?[kMG]\b", r"\1", line.group()), text)
    return Counter(
        re.sub(r"\d+", "0", _SPACE.sub(" ", line)).strip() for line in text.splitlines() if line.strip()
    )


def compare(real: Answer, decoy: Answer, hostname: str, sandbox_bound: bool, streams: bool) -> str:
    """One of the verdicts above, ``same`` or ``agrees``."""
    if sandbox_bound and (real.status != 0 or not real.text.strip()):
        # The sandbox could not say, so agreeing with it means nothing either.
        return "not comparable"
    if real.text.strip() and not decoy.text.strip():
        return "silent"
    if decoy.text.strip() and not real.text.strip():
        return "noisy"
    if real.status != decoy.status:
        return "status"
    if streams and bool(real.stdout.strip()) != bool(decoy.stdout.strip()):
        return "stream"
    if sandbox_bound:
        # What it says is about another machine, so the words are not compared.
        return "agrees"
    return "same" if masked(real.text, HOSTNAME) == masked(decoy.text, hostname) else "text"


class Decoy:
    """The emulated shell, one fresh session per command line."""

    def __init__(self) -> None:
        from honeypot.core.identity import get_identity

        self.hostname = get_identity().hostname
        self.streams = False

    async def run(self, line: str) -> Answer:
        from honeypot.core.modes import mode_handler
        from honeypot.core.session import session_manager
        from honeypot.core.shell_state import shell_states

        session_id = await session_manager.create_session("ssh", "203.0.113.77", 44321)
        try:
            shell = shell_states.get(session_id)
            shell.cwd = "/root"
            data = {"command": line, "username": "root", "is_root": True, "pty": False, "cwd": shell.cwd}
            text = await mode_handler.handle_interaction(session_id, "ssh", "command", data) or ""
            chunks = data.get("streams")
            if chunks is None:
                return Answer(text, "", int(data.get("exit_status", 0)))
            self.streams = True
            return Answer(
                "".join(t for fd, t in chunks if fd == 1), "".join(t for fd, t in chunks if fd == 2),
                int(data.get("exit_status", 0)),
            )
        finally:
            shell_states.drop(session_id)
            session_manager._sessions.pop(session_id, None)


class SshDecoy:
    """Any SSH honeypot, asked over the wire: one login per command line.

    It asks with the stock OpenSSH client. A library that loses its footing
    when a silent command closes the channel at once would count that against
    the honeypot.

    A honeypot may remember whoever comes back, and one line that changes the
    password would answer for all the lines after it. So on a loopback
    address every line comes from a source address of its own.
    """

    def __init__(self, host: str, port: int, hostname: str, password: str = "Passw0rd-7", parallel: int = 6) -> None:
        self.hostname, self.streams = hostname, True
        self._turn = asyncio.Semaphore(parallel)
        self._folder = tempfile.TemporaryDirectory()
        answer = Path(self._folder.name) / "answer"
        answer.write_text(f"#!/bin/sh\necho '{password}'\n")
        answer.chmod(0o700)
        self._environment = {
            "PATH": os.environ.get("PATH", "/usr/bin"), "HOME": self._folder.name,
            "SSH_ASKPASS": str(answer), "SSH_ASKPASS_REQUIRE": "force",
        }
        self._argv = [
            "ssh", "-F", "none", "-T", "-n", "-p", str(port), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1",
        ]
        self._to, self._asked = [f"root@{host}", "--"], 0
        self._loopback = host.startswith("127.")
        #: Lines after which the client reported a lost connection.
        self.dropped: list[str] = []

    async def run(self, line: str) -> Answer:
        async with self._turn:
            self._asked += 1
            source = ["-b", f"127.9.{self._asked // 250}.{self._asked % 250 + 1}"] if self._loopback else []
            process = await asyncio.create_subprocess_exec(
                *self._argv, *source, *self._to, line, env=self._environment, stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            try:
                out, err = await asyncio.wait_for(process.communicate(), 20)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
                self.dropped.append(line)
                return Answer("", "", -1)
        if process.returncode == 255:
            self.dropped.append(line)
        return Answer(out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), process.returncode or 0)


def summarise(rows: list[dict]) -> dict:
    left_out = sum(r["verdict"] == "not comparable" for r in rows)
    rows = [r for r in rows if r["verdict"] != "not comparable"]
    total, sessions = len(rows), sum(r["sessions"] for r in rows)
    by = Counter(r["verdict"] for r in rows)
    weighted = Counter()
    for row in rows:
        weighted[row["verdict"]] += row["sessions"]
    wrong = sum(by[v] for v in CONTRADICTIONS)
    wrong_sessions = sum(weighted[v] for v in CONTRADICTIONS)
    return {
        "commands": total, "state_the_sandbox_lacks": left_out,
        "verdicts": dict(sorted(by.items())),
        "consistent_with_a_server": round(1 - wrong / total, 4) if total else None,
        "consistent_weighted_by_sessions": round(1 - wrong_sessions / sessions, 4) if sessions else None,
    }


def revision() -> Optional[str]:
    try:
        done = subprocess.run(["git", "describe", "--always", "--dirty"], capture_output=True, text=True, timeout=5)
        return done.stdout.strip() or None
    except OSError:
        return None


async def measure(attacks: list[dict], root: Path, decoy=None) -> tuple[list[dict], Counter]:
    reference, decoy = Reference(root), decoy or Decoy()
    refused: Counter = Counter()

    async def one(key: str, entry: dict) -> Optional[dict]:
        line = entry["line"]
        reason = refusal(line, reference.installed)
        if reason:
            refused[reason.split(":")[0]] += 1
            return None
        real = await reference.run(line)
        if real is None:
            refused["did not finish on the reference"] += 1
            return None
        answer = await decoy.run(line)
        bound = any(name.rsplit("/", 1)[-1] in SANDBOX_BOUND for name in programs_within(line))
        return {
            "key": key, "line": line, "sessions": entry["sessions"], "attacks": entry["attacks"],
            "sources": sorted(entry["sources"]), "held_out": is_held_out(key), "kind": kind(line),
            "verdict": compare(real, answer, decoy.hostname, bound, decoy.streams),
            "real": real.__dict__, "decoy": answer.__dict__,
        }

    rows = await asyncio.gather(
        *(one(k, e) for k, e in distinct_lines(attacks).items()), return_exceptions=True)
    for row in rows:
        if isinstance(row, BaseException):
            raise row
    return [row for row in rows if row], refused


def _over_ssh(args: argparse.Namespace) -> SshDecoy:
    host, _colon, port = args.ssh.rpartition(":")
    return SshDecoy(host, int(port), args.hostname or "server", args.password)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--attacks", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True, help="unpacked Ubuntu 20.04 server root filesystem")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--show", type=int, default=0, help="print this many contradictions")
    parser.add_argument("--text", action="store_true", help="with --show, print text differences instead")
    parser.add_argument("--held-out", action="store_true", help="also show held-out failures (spoils the split)")
    parser.add_argument("--ssh", metavar="HOST:PORT", help="ask this SSH honeypot instead of the engine in this checkout")
    parser.add_argument("--password", default="Passw0rd-7", help="with --ssh, what it lets root in with")
    parser.add_argument("--hostname", default="", help="with --ssh, the name that honeypot gives itself")
    args = parser.parse_args()
    logging.disable(logging.WARNING)
    warnings.simplefilter("ignore", ResourceWarning)

    attacks = corpus.load(args.attacks)
    decoy = _over_ssh(args) if args.ssh else Decoy()
    rows, refused = asyncio.run(measure(attacks, args.root, decoy))
    groups = defaultdict(list)
    for row in rows:
        groups["held_out" if row["held_out"] else "development"].append(row)
    report = {
        "git_revision": revision(), "asked": f"ssh {args.ssh}" if args.ssh else "the engine in this checkout, in process",
        "corpus": {"attacks": len(attacks), "sessions": sum(a["sessions"] for a in attacks),
                   "distinct_commands": len(rows) + sum(refused.values())},
        "connections_dropped": len(getattr(decoy, "dropped", ())),
        "compared": len(rows), "not_compared": dict(refused.most_common()),
        "all": summarise(rows), **{name: summarise(group) for name, group in sorted(groups.items())},
        "by_kind": {name: {"all": summarise(group), "held_out": summarise([r for r in group if r["held_out"]])}
                    for name in sorted({r["kind"] for r in rows}) for group in [[r for r in rows if r["kind"] == name]]},
        "held_out_unlike_development": summarise(unlike_development(rows)),
        "seen_by_a_honeypot": summarise([r for r in rows if r["sources"] != ["ctu"]]),
        "only_in_ctu": summarise([r for r in rows if r["sources"] == ["ctu"]]),
    }
    print(json.dumps(report, indent=2))
    if args.out:
        args.out.write_text(json.dumps(report, indent=2) + "\n")

    for line in getattr(decoy, "dropped", ()) if args.show else ():
        print(f"\n[no answer, or status 255] {line[:300]!r}")
    hostname = decoy.hostname
    wanted = ("text",) if args.text else CONTRADICTIONS
    shown = [r for r in rows if r["verdict"] in wanted and (args.held_out or not r["held_out"])]
    for row in sorted(shown, key=lambda r: -r["sessions"])[: args.show]:
        real, decoy = row["real"], row["decoy"]
        if args.text:
            theirs, ours = (masked(a["stdout"] + a["stderr"], name) for a, name in ((real, HOSTNAME), (decoy, hostname)))
            print(f"\n[text] x{row['sessions']}  {row['line'][:200]!r}")
            print("".join(f"  real  {text[:300]!r}\n" for text in theirs - ours) + "".join(f"  decoy {text[:300]!r}\n" for text in ours - theirs))
            continue
        print(f"\n[{row['verdict']}] x{row['sessions']}  {row['line'][:300]!r}")
        print(f"  real  {real['status']:>3} out={real['stdout'][:220]!r} err={real['stderr'][:160]!r}")
        print(f"  decoy {decoy['status']:>3} out={decoy['stdout'][:220]!r} err={decoy['stderr'][:160]!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
