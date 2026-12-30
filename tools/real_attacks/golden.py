"""Command lines with the answer a real Ubuntu 20.04 gave, kept for the tests.

:mod:`parity` scores the decoy on what attackers typed and needs the
downloaded captures and an unpacked Ubuntu. This is the regression half: a
few hundred lines written for this project, each aimed at one thing a shell
or a text tool does, with the real output recorded once and stored beside
them. The engine's test suite replays them against the recording, so it needs
neither.

    # again, after adding lines to cases/*.txt (needs bubblewrap and a rootfs)
    python -m tools.real_attacks.golden record --root ROOTFS
    # where does the decoy differ?
    python -m tools.real_attacks.golden check [awk sed_grep ...]

A case file holds one command line per line. Lines that are known to differ,
and why, are in ``KNOWN``; anything else that differs fails the test.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import logging
import os
import re
import subprocess
import tempfile
from pathlib import Path

CASES = Path(__file__).parent / "cases"
ANSWERS = CASES / "answers.json"
MAX_OUTPUT = 6000

#: Lines the decoy answers differently, with the reason it stays that way.
KNOWN: dict[str, str] = {
    # The sandbox is in UTC and the decoy in its own time zone.
    'touch -d "2024-02-03 04:05" /tmp/a; ls --time-style=long-iso -l /tmp/a; ls --full-time /tmp/a':
        "time zone",
    "mkdir /tmp/w; cd /tmp/w; touch -d '2020-01-02 03:04:05' f; stat -c '%y' f | cut -c1-19; touch -r f g; stat -c %Y g; touch -t 201912312359 h; ls -l --time-style=long-iso h":
        "time zone",
    # A directory takes a block on the decoy's ext4 and none on tmpfs.
    'mkdir /tmp/w; cd /tmp/w; mkdir -p a/b; touch a/f a/b/g; ls -R a; ls -R; ls a a/b; ls -p a; ls -F a; ls -m a; ls -r a; ls -i a > /dev/null; ls -s a | head -1':
        "filesystem",
}


def expected_to_differ(line: str) -> bool:
    """Known differences, and lines about PHP on a decoy whose web server has
    it: the recorded server does not."""
    from honeypot.core.identity import get_identity
    from honeypot.core.package_files import sets_of

    return line in KNOWN or bool(re.search(r"\bphp\b", line)) and "php" in sets_of(get_identity())


#: Runs every line in turn and prints status, stdout and stderr in base64.
#: Each gets an empty /tmp and five seconds.
_RUNNER = """
while IFS= read -r line; do
  line=$(printf %s "$line" | base64 -d)
  rm -rf /tmp/* /tmp/.[a-z]*
  (cd /root; timeout 5 bash -c "$line" > /dev/shm/o 2> /dev/shm/e < /dev/null); status=$?
  printf '%s %s %s\\n' $status "$(head -c MAX /dev/shm/o | base64 -w0)" "$(head -c MAX /dev/shm/e | base64 -w0)"
done
""".replace("MAX", str(MAX_OUTPUT))


def case_files(only: list[str] | None = None) -> list[Path]:
    return [p for p in sorted(CASES.glob("*.txt")) if not only or p.stem in only]


def lines_of(path: Path) -> list[str]:
    return [line for line in path.read_text(encoding="utf-8").split("\n") if line and not line.startswith("#!")]


def sandbox(root: Path) -> list[str]:
    """The command that starts one with ``root`` as its filesystem.

    Everything under it is thrown away; there is no network, no device and no
    way back to the machine running it.
    """
    capabilities: list[str] = []
    for name in ("CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "SETUID", "SETGID"):
        capabilities += ["--cap-add", f"CAP_{name}"]
    return [
        "bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL", *capabilities,
        "--uid", "0", "--gid", "0", "--hostname", "srv",
        "--overlay-src", str(root), "--tmp-overlay", "/", "--ro-bind", str(root / "usr"), "/usr",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--chdir", "/root", "--clearenv",
        "--setenv", "HOME", "/root", "--setenv", "LANG", "C.UTF-8",
        "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin",
    ]


def _record(root: Path, lines: list[str]) -> list[list]:
    argv = [*sandbox(root), "/bin/bash", "-c", _RUNNER]
    given = "".join(base64.b64encode(line.encode()).decode() + "\n" for line in lines)
    done = subprocess.run(argv, input=given, capture_output=True, text=True, timeout=300)
    rows = []
    for row in done.stdout.splitlines():
        status, out, err = row.split(" ")
        rows.append([int(status), *(base64.b64decode(t).decode("utf-8", "backslashreplace") for t in (out, err))])
    if len(rows) != len(lines):
        raise SystemExit(f"the sandbox answered {len(rows)} of {len(lines)} lines: {done.stderr[:300]}")
    return rows


def record(root: Path, only: list[str] | None) -> None:
    answers = json.loads(ANSWERS.read_text(encoding="utf-8")) if ANSWERS.exists() else {}
    for path in case_files(only):
        lines = lines_of(path)
        for line, row in zip(lines, _record(root, lines)):
            answers[line] = row
        print(f"{path.stem}: {len(lines)}")
    wanted = {line for path in case_files() for line in lines_of(path)}
    answers = {line: row for line, row in sorted(answers.items()) if line in wanted}
    rows = ",\n".join(f"{json.dumps(k, ensure_ascii=False)}: {json.dumps(v, ensure_ascii=False)}" for k, v in answers.items())
    ANSWERS.write_text("{\n" + rows + "\n}\n", encoding="utf-8")


def _plain(text: str) -> str:
    """Without the line number, which counts differently inside ``bash -c``."""
    # The decoy names an earlier build of OpenSSH than the recording's.
    text = re.sub(r"(8\.2p1 Ubuntu-4ubuntu0)\.\d+", r"\1", text)
    return re.sub(r"line \d+: ", "", text)


async def decoy_answer(line: str) -> list:
    """Status, stdout and stderr of the emulated shell, in a fresh session."""
    from honeypot.capture.shell_capture import capture_command
    from honeypot.core.modes import mode_handler
    from honeypot.core.session import session_manager
    from honeypot.core.shell_state import shell_states

    session_id = await session_manager.create_session("ssh", "203.0.113.77", 44321)
    try:
        shell = shell_states.get(session_id)
        shell.home = shell.cwd = "/root"
        data = {"command": line, "username": "root", "is_root": True, "pty": False, "cwd": "/root", "shell": "command"}
        await capture_command(session_id, line, "/root", "root", True)
        await mode_handler.handle_interaction(session_id, "ssh", "command", data)
        chunks = data.get("streams") or []
        texts = ["".join(t for fd, t in chunks if fd == wanted) for wanted in (1, 2)]
        return [int(data.get("exit_status", 0)), *(
            t[:MAX_OUTPUT].encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace") for t in texts)]
    finally:
        shell_states.drop(session_id)
        session_manager._sessions.pop(session_id, None)


def differences(real: list, decoy: list) -> dict[str, tuple]:
    """What the decoy got wrong; its point release is its own affair."""
    decoy = [part.replace("20.04.5", "20.04.6") if isinstance(part, str) else part for part in decoy]
    found = {}
    for name, wanted, got in zip(("status", "stdout", "stderr"), real, decoy):
        if (_plain(wanted) != _plain(got)) if name == "stderr" else wanted != got:
            found[name] = (wanted, got)
    return found


async def check(only: list[str] | None) -> int:
    answers, wrong = json.loads(ANSWERS.read_text(encoding="utf-8")), 0
    for path in case_files(only):
        lines, same = lines_of(path), 0
        for line in lines:
            found = differences(answers[line], await decoy_answer(line))
            same += not found
            if found and not expected_to_differ(line):
                wrong += 1
                print(f"{path.stem}: {line[:200]!r}")
                for name, (wanted, got) in found.items():
                    print(f"   {name:6} real {str(wanted)[:300]!r}\n   {'':6} ours {str(got)[:300]!r}")
        print(f"== {path.stem}: {same} of {len(lines)} the same")
    return wrong


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("record", "check"))
    parser.add_argument("cases", nargs="*", help="case files, by name; all of them when none is given")
    parser.add_argument("--root", type=Path, help="unpacked Ubuntu 20.04 server root filesystem")
    args = parser.parse_args()
    if args.action == "record":
        if args.root is None:
            parser.error("record needs --root")
        record(args.root.expanduser(), args.cases or None)
        return 0
    logging.disable(logging.ERROR)
    # The answers are held to be the same whichever host the decoy is.
    os.environ.setdefault("HONEYPOT_CAPTURE_DIR", tempfile.mkdtemp(prefix="golden-"))
    from honeypot.core.config import OperationalMode
    from honeypot.core.modes import mode_handler

    mode_handler.mode = OperationalMode.ACTIVE_EMULATION
    return 1 if asyncio.run(check(args.cases or None)) else 0


if __name__ == "__main__":
    raise SystemExit(main())
