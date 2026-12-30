"""The shell's jobs: what ``&`` and Ctrl-Z left behind, and what became of it.

A command in the background is run at once and its waiting is only added up,
so the engine knows how long it would have taken before it has. The job stays
"Running" for that long, by the clock the visitor can see; then ``jobs``,
``wait``, ``ps`` and the notice before the prompt all say that it is over.
What it printed late is kept until then too.
"""

from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Optional

from honeypot.core.shell_voice import INTERACTIVE
from honeypot.core import procfs
from honeypot.core.streams import err
from honeypot.core.terminal import Suspended

if TYPE_CHECKING:
    from honeypot.core.modes import ModeHandler, _Line
    from honeypot.core.shell_state import ShellState

MAX_JOBS = 16
FOREVER = math.inf
_ENDED_BY = {1: "Hangup", 2: "Interrupt", 3: "Quit", 9: "Killed", 11: "Segmentation fault", 13: "Broken pipe", 15: "Terminated"}


@dataclass
class Job:
    number: int
    pid: int
    command: str
    #: When it is over, on the clock of :func:`time.monotonic`.
    ends: float = FOREVER
    status: int = 0
    signal: int = 0
    #: Seconds it still had to go when Ctrl-Z stopped it; None while it runs.
    stopped: Optional[float] = None
    #: When it was started, by the wall clock.
    began: float = field(default_factory=time.time)
    #: What it prints once it gets that far.
    output: list[str] = field(default_factory=list)

    @property
    def running(self) -> bool:
        return self.stopped is not None or self.ends > time.monotonic()

    @property
    def state(self) -> str:
        if self.stopped is not None:
            return "Stopped"
        if self.running:
            return "Running"
        if self.signal:
            return _ENDED_BY.get(self.signal, f"Signal {self.signal}")
        return f"Exit {self.status}" if self.status else "Done"


def add(shell: "ShellState", command: str, ends: float = FOREVER, status: int = 0, title: str = "") -> Job:
    pid = shell.spawn()
    job = Job(max((j.number for j in shell.jobs), default=0) + 1, pid, command[:1000], ends, status)
    shell.jobs.append(job)
    shell.last_job = pid
    if title:
        shell.machine.titles[pid] = title[:4096]
    while len(shell.jobs) > MAX_JOBS:
        forget(shell, shell.jobs[0])
    return job


def running(shell: "ShellState") -> list[Job]:
    return [job for job in shell.jobs if job.running]


def forget(shell: "ShellState", job: Job) -> None:
    """Take a job off the list; ``wait`` can still ask how it ended."""
    shell.jobs.remove(job)
    shell.machine.titles.pop(job.pid, None)
    shell.ended[job.pid] = job.status
    while len(shell.ended) > MAX_JOBS:
        del shell.ended[next(iter(shell.ended))]


def listed(shell: "ShellState", job: Job, pid: bool = False) -> str:
    """One line of ``jobs``."""
    ranked = sorted(shell.jobs, key=lambda j: (j.stopped is not None, j.number))
    mark = "+" if job is ranked[-1] else "-" if len(ranked) > 1 and job is ranked[-2] else " "
    before = f"[{job.number}]{mark} {job.pid} " if pid else f"[{job.number}]{mark}  "
    return f"{before}{job.state:<24}{job.command}{' &' if job.state == 'Running' else ''}\n"


def find(shell: "ShellState", spec: str) -> Optional[Job]:
    """``%1``, ``%+``, ``%-``, ``%sleep``, ``%?name`` or a process id."""
    ranked = sorted(shell.jobs, key=lambda j: (j.stopped is not None, j.number))
    if not spec.startswith("%"):
        return next((job for job in shell.jobs if str(job.pid) == spec), None)
    name = spec[1:]
    if name in ("", "+", "%"):
        return ranked[-1] if ranked else None
    if name == "-":
        return ranked[-2] if len(ranked) > 1 else ranked[-1] if ranked else None
    if name.isdecimal():
        return next((job for job in shell.jobs if str(job.number) == name), None)
    return next((job for job in shell.jobs if (name[1:] in job.command if name.startswith("?") else job.command.startswith(name))), None)


def signalled(job: Job, signal: int) -> None:
    """What a signal does to it: ends it, stops it, or nothing."""
    if signal in (19, 20, 21, 22):
        job.stopped = max(0.0, job.ends - time.monotonic()) if job.stopped is None else job.stopped
        return
    if signal == 18 and job.stopped is not None:
        job.ends, job.stopped = time.monotonic() + job.stopped, None
    if signal in (0, 17, 18, 23, 28):
        return
    job.signal, job.status, job.ends, job.stopped = signal, 128 + signal, 0.0, None
    job.output.clear()


def news(shell: "ShellState") -> str:
    """What an interactive shell says about its jobs before the next prompt."""
    out = []
    # The shell hears of a job that ends as the prompt is being printed only
    # before the next one.
    before = time.monotonic() - 0.05
    for job in [j for j in shell.jobs if not j.running and (j.ends < before or j.signal)]:
        out += job.output
        out.append(err(listed(shell, job)))
        forget(shell, job)
    return "".join(out)


def jobs(line: "_Line", args: list[str]) -> tuple[str, int]:
    shell, letters = line.shell, "".join(a[1:] for a in args if a.startswith("-"))
    wrong = next((c for c in letters if c not in "lnprs"), None)
    if wrong:
        return err(line.voice.builtin(f"jobs: -{wrong}: invalid option")
                   + "jobs: usage: jobs [-lnprs] [jobspec ...] or jobs -x command [args]\n"), 2
    chosen, out, code = [], [], 0
    for spec in (a for a in args if not a.startswith("-")):
        job = find(shell, spec)
        if job is None:
            out.append(err(line.voice.builtin(f"jobs: {spec}: no such job")))
            code = 1
        else:
            chosen.append(job)
    if not any(not a.startswith("-") for a in args):
        chosen = list(shell.jobs)
    if "r" in letters or "s" in letters:
        chosen = [job for job in chosen if job.state == ("Running" if "r" in letters else "Stopped")]
    over = [job for job in chosen if not job.running]
    if "p" in letters:
        return "".join(out) + "".join(f"{job.pid}\n" for job in chosen), code
    interactive = line.voice.mode == INTERACTIVE
    out += [listed(shell, job, "l" in letters) for job in chosen if job.running or interactive]
    for job in over:
        out[:0] = job.output
        forget(shell, job)
    return "".join(out), code


async def wait(handler: "ModeHandler", line: "_Line", args: list[str]) -> tuple[str, int]:
    """``wait [-n] [id …]``: until they are over, and how the last one ended."""
    shell, words = line.shell, [a for a in args if a != "-n"]
    out, status = [], 0
    wanted: list[Job] = []
    for word in words:
        job = find(shell, word)
        if job is not None:
            wanted.append(job)
            status = -1
        elif word.isdecimal() and int(word[:9]) in shell.ended:
            status = shell.ended[int(word[:9])]
        elif word.startswith("%"):
            out.append(err(line.voice.builtin(f"wait: {word}: no such job")))
            status = 127
        elif word.isdecimal():
            out.append(err(line.voice.builtin(f"wait: pid {word} is not a child of this shell")))
            status = 127
        else:
            out.append(err(line.voice.builtin(f"wait: `{word}': not a pid or valid job spec")))
            status = 1
    if not words:
        wanted = [job for job in shell.jobs if job.stopped is None]
        if "-n" in args:
            wanted = sorted(wanted, key=lambda job: job.ends)[:1]
            status = -1 if wanted else 127
    for job in sorted(wanted, key=lambda job: job.ends):
        await _until(handler, line, job)
        out += job.output
        if line.voice.mode == INTERACTIVE:
            out.append(err(listed(shell, job)))
        elif job.signal not in (0, 2, 13, 15):
            out.append(err(f"{line.voice.name}: line {line.voice.line + 1}: {job.pid:5d} {job.state:<24}{job.command}\n"))
        if job in shell.jobs:
            forget(shell, job)
    return "".join(out), wanted[-1].status if status == -1 else status


async def _until(handler: "ModeHandler", line: "_Line", job: Job) -> None:
    while job.running and job.stopped is None and not line.allowance.steps.waited_out:
        await handler._wait(line, min(job.ends - time.monotonic(), 3600.0) + 0.001)
        if line.behind:
            break  # nobody waits for a job in the background


async def resume(handler: "ModeHandler", line: "_Line", base: str, args: list[str]) -> tuple[str, int]:
    """``fg`` and ``bg``."""
    shell = line.shell
    if line.voice.mode != INTERACTIVE or line.depth:
        return err(line.voice.builtin(f"{base}: no job control")), 1
    job = find(shell, args[0] if args and args[0].startswith("%") else "%" + args[0] if args else "%")
    if job is None or not job.running and base == "bg":
        return err(line.voice.builtin(f"{base}: {args[0] if args else 'current'}: no such job")), 1
    if base == "bg":
        if job.stopped is None:
            return err(line.voice.builtin(f"bg: job {job.number} already in background")), 0
        mark = listed(shell, job)[: len(f"[{job.number}]+")]
        job.ends, job.stopped = time.monotonic() + job.stopped, None
        return f"{mark} {job.command} &\n", 0
    if not job.running:
        forget(shell, job)
        return err(line.voice.builtin("fg: job has terminated")) + "".join(job.output), 1
    if job.stopped is not None:
        job.ends, job.stopped = time.monotonic() + job.stopped, None
    title = shell.machine.titles.get(job.pid, "")
    forget(shell, job)
    said = f"{job.command}\n"
    if line.tty is not None:
        await line.tty.write(said)
        said = ""
    try:
        await _until(handler, line, job)
    except Suspended as again:
        again.job, job.stopped = job, max(0.0, job.ends - time.monotonic())
        shell.jobs.append(job)
        shell.machine.titles[job.pid] = title
        raise
    return said + "".join(job.output), job.status


def disown(line: "_Line", args: list[str]) -> tuple[str, int]:
    """The shell lets go of them, and they carry on."""
    shell, words = line.shell, [a for a in args if not a.startswith("-")]
    letters = "".join(a[1:] for a in args if a.startswith("-"))
    if "h" in letters:
        return "", 0
    found = [find(shell, word) for word in words] if words else list(shell.jobs) if "a" in letters or "r" in letters else [find(shell, "%")]
    out = [err(line.voice.builtin(f"disown: {word}: no such job")) for word, job in zip(words or ["current"], found) if job is None]
    for job in found:
        if job is not None and job in shell.jobs:
            title = shell.machine.titles.get(job.pid) or "-bash"
            still = job.running
            forget(shell, job)
            if still:
                user = shell.acting(shell.username, shell.username == "root")[0]
                procfs.launch(shell, line.fs, job.pid, title, user, tty=shell.seat, ends=job.ends, parent=shell.pid)
    return "".join(out), 1 if out else 0


def seconds_of(command: str) -> Optional[float]:
    """How long a plain ``sleep`` takes; None for anything else."""
    found = re.fullmatch(r"\s*sleep\s+(\d{1,9}(?:\.\d+)?)([smhd]?)\s*", command)
    return float(found.group(1)) * {"m": 60, "h": 3600, "d": 86400}.get(found.group(2), 1) if found else None
