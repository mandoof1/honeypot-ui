"""Real sessions in the shape the engine delivers them to the backend.

    python -m tools.real_attacks.sessions --cyberlab DAY.json.gz --share 0.2 --out-dir sessions/

:mod:`corpus` keeps only sessions that ran something, because it is about
commands. The backend also sees everything else: the client that connects
and leaves, the dictionary attack that never gets in, the login that opens a
tunnel. This keeps them all, so models that judge how a session *behaves*
can be fitted and measured on the mixture a sensor really receives.

``--share`` keeps that fraction, chosen by a hash of the session id, so the
same sessions are chosen every time.

What the source does not record is left out rather than filled in: there are
no keystroke counts, addresses are the dataset's own pseudonyms, and an exit
status is known only as "Cowrie had no such command". The output holds the
attackers' own text. Keep it out of the repository.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Iterator, Optional

from tools.real_attacks.corpus import MAX_LINE, _SESSION_START, template


def _raw_sessions(path: Path, share: float) -> Iterator[bytes]:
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
                session_id = buffer[start + 2: buffer.index(b'"', start + 2)]
                if hashlib.sha256(session_id).digest()[0] < share * 256:
                    yield buffer[start:end]
            if not chunk:
                return
            buffer = buffer[starts[-1]:] if starts else b""


def _plain(value: object) -> str:
    """The dataset wrote some fields as Python bytes literals."""
    text = str(value or "")
    return text[2:-1] if text.startswith("b'") and text.endswith("'") else text


def payload(raw: bytes) -> Optional[dict]:
    """One Cowrie session as the engine would have reported it."""
    try:
        record, _end = json.JSONDecoder().raw_decode(raw.decode("utf-8", "replace"))
    except ValueError:
        return None
    (session_id, events), = record.items()
    out: dict = {
        "session_id": session_id, "protocol": "ssh", "attacker_ip": "", "started_at": None, "duration_seconds": 0.0,
        "commands": [], "transcript": [], "credentials": [], "uploads": [], "events": [], "fingerprints": {},
    }
    unknown: set[str] = set()
    for event in events:
        kind = str(event.get("eventid") or "").removeprefix("cowrie.")
        if kind == "session.connect":
            out["protocol"] = event.get("protocol") or "ssh"
            out["attacker_ip"] = str(event.get("src_ip_identifier") or "")[:16]
            out["started_at"] = event.get("timestamp")
        elif kind == "session.closed":
            out["duration_seconds"] = float(event.get("duration") or 0.0)
        elif kind in ("login.failed", "login.success"):
            out["credentials"].append({
                "username": _plain(event.get("username")), "password": _plain(event.get("password")),
                "success": kind == "login.success",
            })
        elif kind == "command.input":
            command = str(event.get("message") or "").removeprefix("CMD: ")[:MAX_LINE]
            if command.strip():
                out["commands"].append(command)
        elif kind == "command.failed":
            unknown.add(str(event.get("message") or "").removeprefix("Command not found: ").strip())
        elif kind == "client.version":
            out["fingerprints"]["ssh_client_version"] = _plain(event.get("ssh_client_version"))
        elif kind == "client.kex" and event.get("hassh"):
            out["fingerprints"]["hassh"] = event["hassh"]
        elif kind == "session.file_download":
            out["events"].append({"event_type": "file_download", "url": event.get("url")})
        elif kind == "session.file_upload":
            out["uploads"].append({"filename": event.get("filename"), "sha256": event.get("shasum")})
        elif kind == "direct-tcpip.request":
            out["events"].append({"event_type": "direct_tcpip"})
    out["failed_logins"] = sum(not c["success"] for c in out["credentials"])
    out["transcript"] = [
        {"command": c, "output": "", "exit_code": 127 if c.strip() in unknown else 0} for c in out["commands"]
    ]
    out["campaign"] = campaign(out)
    return out


def campaign(session: dict) -> str:
    """What produced a session: its script, or how it went without one."""
    if session["commands"]:
        return "script:" + hashlib.sha256(template(session["commands"]).encode()).hexdigest()[:12]
    if any(e["event_type"] == "direct_tcpip" for e in session["events"]):
        return "tunnel"
    if session["uploads"]:
        return "upload only"
    if any(c["success"] for c in session["credentials"]):
        return "login only"
    return "failed logins" if session["credentials"] else "connect only"


def _one(job: tuple[str, float, str]) -> int:
    source, share, out = job
    count = 0
    with open(out, "w", encoding="utf-8") as handle:
        for raw in _raw_sessions(Path(source), share):
            session = payload(raw)
            if session is not None:
                handle.write(json.dumps(session) + "\n")
                count += 1
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cyberlab", type=Path, nargs="+", required=True)
    parser.add_argument("--share", type=float, default=1.0)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=3)
    args = parser.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    jobs = [(str(p), args.share, str(args.out_dir / (p.name.removesuffix(".json.gz") + ".jsonl"))) for p in args.cyberlab]
    with ProcessPoolExecutor(args.jobs) as pool:
        for (source, _share, out), count in zip(jobs, pool.map(_one, jobs)):
            print(f"{count:7} sessions  {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
