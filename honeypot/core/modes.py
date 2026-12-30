"""The emulated shell: one command line in, what the terminal shows out.

SSH and Telnet both hand every line an attacker types to
:meth:`ModeHandler.handle_interaction`. In passive mode the line is only
noted. In active mode it is run the way a shell would run it — split into
statements and pipelines, variables and ``$(…)`` expanded, loops walked,
each stage's output fed to the next — with every command answered by the
emulation in ``core/commands.py`` and nothing executed.

A few commands are handled here rather than there because they need the
session or the event loop: fetches (``wget``, ``curl``, ``tftp``,
``ftpget``), which are recorded as indicators; anything that runs a file or
a script, which is recorded as a payload execution; ``cd``; nested shells;
and ``sleep``, which really waits, within a bound.

The capture interpreter (``capture/shell_writes.py``) reads the same line to
work out what it writes. The two share their lexer, their expansion rules
and their ``cd`` (``core/shell_syntax.py``), so the file a redirection
created is where ``ls`` and ``cat`` will look for it.
"""

from __future__ import annotations

import asyncio
import copy
import dataclasses
import functools
import logging
import posixpath
import re
import shlex
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Optional, Union

from honeypot.capture.shell_writes import INTERPRETERS, MAX_NESTING, TRANSPARENT_PREFIXES
from honeypot.core import applets, awk, canary, colour, cron, dropper, foreground, honeytokens, hostnet, jobs, mini_perl, mini_php, mini_python, near, one_liners, options, procfs, sh_words, shell_builtins, streams, sudo, unfetched
from honeypot.core.fetching import Fetching
from honeypot.core.commands import (
    MAX_OUTPUT_CHARS,
    CommandEmulator,
    base_environment,
    installed_path,
    is_builtin,
    lookup_variable,
    on_path,
    search_path,
)
from honeypot.core.commands_files import to_bytes, to_text
from honeypot.core.commands_system import signal_name, signal_number
from honeypot.core.config import OperationalMode, config
from honeypot.core.hostfacts import local_time
from honeypot.core.identity import get_identity
from honeypot.core.session import session_manager
from honeypot.core.shell_state import OWN_OUTPUT, DroppedFile, ShellState, resolve_path, shell_states
from honeypot.core.shell_parser import Parsed, Stage, mark_text, parse
from honeypot.core.shell_text import command_text
from honeypot.core.shell_syntax import (
    MAX_WORDS,
    ARRAY_SEPARATOR,
    ASSIGNMENT,
    CLOSE,
    MAX_VARIABLE_CHARS,
    OPEN,
    ArithmeticProblem,
    ExpansionProblem,
    Expander,
    change_directory,
    evaluate_arithmetic,
    split_assignment,
    strip_markers,
)
from honeypot.core.shell_voice import COMMAND, INPUT, INTERACTIVE, Voice, for_script
from honeypot.core.turns import turns
from honeypot.core.shell_walk import MAX_STEPS, Abandoned, Budget, Expand, ShellExit, ShellReturn, Walker
from honeypot.core.program_texts import recorded, said_exactly
from honeypot.core.streams import STDERR, STDOUT, err
from honeypot.core.textfilters import RegexBudget
from honeypot.core.terminal import Hangup, Interrupted, Suspended, Terminal
from honeypot.core.vfs import NAME_MAX, PROGRAMS, FsView, too_long
from honeypot.core.watchdog import Overrun, deadline, settle

logger = logging.getLogger(__name__)


_LONG_SHELL_OPTIONS = frozenset(
    "debug debugger dump-po-strings dump-strings help init-file login noediting noprofile norc posix pretty-print rcfile "
    "restricted verbose version".split())


def _shell_options(args: list[str], base: str, dash: bool) -> tuple[list[str], Optional[tuple[str, int]]]:
    """The arguments of ``sh`` or ``bash`` with ``-c`` next to its command, or
    what is wrong with one of the options.

    Options may follow ``-c`` as well, so ``bash -c "-x"`` has no command.
    """
    def wrong(what: str) -> tuple[list[str], tuple[str, int]]:
        if dash:
            return args, (err(f"{base}: 0: Illegal option {what}\n"), 2)
        usage = streams.plain((recorded("bash", "-V") or ("", 2))[0]).partition("\n")[2]
        return args, (err(f"{base}: {what}: invalid option\n{usage}"), 2)

    known = "aCefnuvxIimsVEbclo" if dash else "abefhkmnptuvxBCEHPTcilrsDoO"
    rest, kept, command = args, [], False
    while not dash and rest and rest[0][:1] == "-" and rest[0].lstrip("-") in _LONG_SHELL_OPTIONS:
        takes = 2 if rest[0].lstrip("-") in ("rcfile", "init-file") else 1
        kept, rest = kept + ["-"], rest[takes:]
    if not dash and rest and rest[0][:2] == "--" and len(rest[0]) > 2 and not kept and " " not in rest[0]:
        return wrong(rest[0])
    while rest and rest[0][:1] in ("-", "+") and len(rest[0]) > 1:
        option, rest = rest[0], rest[1:]
        if option == "--":
            break
        for letter in option[1:]:
            if letter not in known:
                first = letter.encode("utf-8", "surrogateescape")[:1].decode("utf-8", "surrogateescape")
                return wrong(("" if dash and option[0] == "+" else option[0]) + first)
        command = command or "c" in option
        if option != "-c" and option[0] == "-":
            kept.append(option.replace("c", ""))
        if option[-1] in "oO" and rest:
            letter = next((key for key, name in _OPTIONS.items() if name == rest[0]), "")
            kept, rest = kept + [f"-{letter}" if letter else f"-o {rest[0]}"], rest[1:]
    if not command:
        return args, None
    if rest[:1] == ["-"]:
        rest = rest[1:]
    return [*(k for k in kept if k != "-"), "-c", *rest], None


@functools.lru_cache(maxsize=1)
def _applets() -> frozenset[str]:
    """What this busybox can be called as, from its own list."""
    text, _status = recorded("busybox", "--help") or ("", 0)
    return frozenset(re.findall(r"[^\s,]+", text.partition("defined functions:")[2]))


#: Tools whose whole purpose is to bring a file onto the box.
FETCH_TOOLS = {"wget", "curl", "tftp", "ftpget"}
#: The ones Ubuntu has only inside busybox.
_BUSYBOX_ONLY = {"tftp", "ftpget"}
#: The other way about: called through busybox, there is no such applet.
_NO_APPLET = {"curl"}
_SHELLS = {"sh", "bash", "dash", "ash", "ksh", "zsh"}
#: What busybox's shell does itself rather than by an applet.
_ASH_BUILTINS = {"echo", "false", "kill", "printf", "pwd", "test", "true", "[", "[["}
#: Applets whose output is largely that of what they run.
_PASSED_ON = {"xargs", "find", "sh", "echo", "printf"}
#: The ones that are dash here, and word their errors its way.
_DASH = {"sh", "dash", "ash"}
#: Most of one script that is walked, or of one input split by ``xargs``.
MAX_SCRIPT_BYTES = 64 * 1024

#: Longest one ``sleep`` really waits, and the most one command line may
#: wait in total. Returning instantly from ``sleep 5`` is a tell; honouring
#: ``sleep 99999`` would let a visitor park the session for nothing.
MAX_SLEEP_SECONDS = 60.0
MAX_SLEEP_PER_LINE = 180.0

#: Wrappers that run the rest of their arguments as the command.
#: The ``PATH`` a shell gives itself when it is started without one.
_BARE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
#: Builtins whose mistakes end a ``sh`` that is reading commands.
_SPECIAL = {"export", "readonly", "set", "unset", "trap", "eval", "exec", ".", "shift", "times"}
#: Tools whose arguments name another host.
_TELLS_WHERE = FETCH_TOOLS | {"nc", "netcat", "nc.openbsd", "ncat", "telnet", "ftp", "ssh", "scp", "sftp", "rsync", "socat", "ssh-copy-id"}
_PREFIXES = TRANSPARENT_PREFIXES | {"doas", "stdbuf", "ionice", "env", "busybox-exec"}
#: What the ones that are programs say when there is no such command. The
#: rest are the shell's own words and leave the complaining to the shell.
_WRAPPER_ERRORS = {
    "nohup": "nohup: failed to run command '{0}': {1}",
    "timeout": "timeout: failed to run command ‘{0}’: {1}",
    "env": "env: ‘{0}’: {1}",
    "nice": "nice: ‘{0}’: {1}",
    "stdbuf": "stdbuf: failed to run command ‘{0}’: {1}",
    "setsid": "setsid: failed to execute {0}: {1}",
    "ionice": "ionice: failed to execute {0}: {1}",
}
#: Commands that read standard input to its end when given one, so that
#: nothing is left of it for the next command in the same loop or group.
_DRAINS_INPUT = {
    "cat", "sort", "wc", "grep", "egrep", "fgrep", "sed", "awk", "tr", "cut", "uniq", "tee", "tail",
    "xargs", "base64", "sh", "bash", "dash", "python3", "perl", "md5sum", "sha256sum", "gzip", "gunzip",
}
#: What a program says when its standard input is a directory.
_READS_DIRECTORY = {
    "cat": "cat: -: Is a directory", "head": "head: error reading 'standard input': Is a directory",
    "tail": "tail: error reading 'standard input': Is a directory", "wc": "wc: 'standard input': Is a directory",
    "grep": "grep: (standard input): Is a directory", "sort": "sort: read failed: -: Is a directory",
    "sh": "sh: 0: read error: Is a directory",
}
_OPTIONS = {"e": "errexit", "x": "xtrace", "u": "nounset", "C": "noclobber", "n": "noexec"}
_BASH_VARIABLES = {
    "BASH": "/bin/bash", "BASH_VERSION": "5.0.17(1)-release", "OSTYPE": "linux-gnu", "HOSTTYPE": "x86_64",
    "MACHTYPE": "x86_64-pc-linux-gnu", "BASH_SUBSHELL": "0", "COLUMNS": "80", "LINES": "24", "HISTSIZE": "1000",
    "BASH_VERSINFO": ARRAY_SEPARATOR.join(["5", "0", "17", "1", "release", "x86_64-pc-linux-gnu", ""]),
}
_OWN_VARIABLES = _BASH_VARIABLES.keys() | {"LINENO", "SECONDS", "OPTIND", "BASHPID", "HISTFILE", "PS1", "PS2", "PS4"}
#: Jobs one session's shell remembers.
#: Commands that run the file they are given, which may be a ``<(…)``.
_LOADS_FILE = INTERPRETERS | {"source", "."}
_SUBSTITUTION = re.compile(f"{OPEN}([cCp])([^{OPEN}{CLOSE}]*){CLOSE}")
#: Writes here go nowhere, or to one of the shell's own descriptors.
_DEVICE_STREAMS = {
    "/dev/stdout": 1, "/dev/stderr": 2, "/dev/fd/1": 1, "/dev/fd/2": 2,
    "/proc/self/fd/1": 1, "/proc/self/fd/2": 2,
}
#: What curl says rather than show a program on a terminal.
_BINARY = ('Warning: Binary output can mess up your terminal. Use "--output -" to tell \n'
           'Warning: curl to output it to your terminal anyway, or consider "--output \n'
           'Warning: <FILE>" to save to a file.\n')
#: Commands that name what they expect to find, and those that look.
_EXPECTS = {"cd", "pushd", "chmod", "sh", "bash", "dash", "nohup", "setsid", "exec", "perl", "python3", "source", ".", "mv", "cp", "screen"}
_LOOKS = {"ls", "find", "tree", "dir", "du", "stat", "file"}
_NETWORK_DEVICE = re.compile(r"/dev/(tcp|udp)/([^/\s]{1,253})/([^/\s]{1,32})")


def _name_the_length(line: "_Line", words: list[str], text: str) -> str:
    """Give an over-long name the kernel's own reason for refusing it.

    To the emulator such a file is one that is not there and cannot be made.
    """
    if not any(too_long(resolve_path(line.shell.cwd, word, line.shell.home)) for word in words[1:] if len(word) > NAME_MAX):
        return text
    return "".join(
        err(re.sub(r": (?:No such file or directory|Permission denied)$", ": File name too long", piece, flags=re.M))
        if fd == STDERR else piece for fd, piece in streams.split(text)
    )


#: Seconds of processor time one typed line may use, and one command or one
#: expansion on it. A real shell would keep going; this one shares a single
#: event loop with every other session, the heartbeat and the health check.
LINE_WORK_SECONDS = 2.0
STEP_WORK_SECONDS = 0.5


#: Tests want to see an emulated command fail; a visitor must not.
STRICT = False


class TimedOut(Exception):
    """A ``timeout`` has run out while its command was still going."""

    def __init__(self, limit: float, text: str = "") -> None:
        super().__init__(limit)
        self.limit, self.text = limit, text


@dataclass
class _Allowance:
    """What one line typed by the attacker may use, however it nests."""

    #: Seconds of emulation the line has left.
    work_left: float = LINE_WORK_SECONDS
    #: The address it is typed from, which pauses as a whole; see :mod:`.turns`.
    who: str = ""
    sleep_left: float = MAX_SLEEP_PER_LINE
    printed: int = 0
    steps: Budget = field(default_factory=Budget)
    #: The line had more to do than its share, and was stopped.
    cut: bool = False
    #: When each ``timeout`` around the current command runs out, and how far
    #: this line's clock is ahead of the real one: nobody waits for a job in
    #: the background, but time passes in it all the same.
    limits: list[float] = field(default_factory=list)
    skipped: float = 0.0
    #: What jobs in the background print after a while: shown last.
    later: list[str] = field(default_factory=list)

    def now(self) -> float:
        return time.monotonic() + self.skipped

    def charge(self, seconds: float) -> None:
        self.work_left -= seconds

    async def rest(self) -> None:
        """Let other visitors go first, for as long as this one just has."""
        if self.limits and self.now() >= min(self.limits):
            raise TimedOut(min(self.limits))
        await turns.rest(self.who)


@dataclass
class _Sink:
    """Where a descriptor points: the next stage, the client, or a file."""

    kind: str  # "pipe", "out", "err", "file", "null"
    path: str = ""
    append: bool = False
    #: Where the redirection stands in the text; see ``ShellState.claim``.
    at: int = -1


@dataclass
class _Line:
    """One shell, for as long as it reads one piece of input.

    The line typed at the prompt is one, and so is each ``sh -c``, script
    and ``$(…)`` inside it. It is what :class:`~.shell_walk.Walker` walks in.
    """

    session_id: str
    shell: ShellState
    data: dict
    username: str
    is_root: bool
    depth: int
    emulator: CommandEmulator
    voice: Voice
    allowance: _Allowance
    expander: Optional[Expander] = None
    walker: Optional[Walker] = None
    #: The fetch feeding the current pipeline, if any: ``curl … | sh``.
    fetch: Optional[dropper.Download] = None
    pipes_to_shell: bool = False
    #: The redirections being applied are for something that runs its input.
    feeding: bool = False
    pty: bool = True
    fs: FsView = field(default=None)  # type: ignore[assignment]
    arguments: list[str] = field(default_factory=list)
    #: Standard input of the compound command being run, less what ``read``
    #: has taken from it.
    input: Optional[bytes] = None
    #: Set by ``exit`` and ``return``; the walk unwinds when it sees it.
    unwind: Optional[ShellExit] = None
    #: Inside a pipeline or the background, where nothing done to the shell
    #: outlives the stage.
    apart: bool = False
    #: In the background, where nothing is waited for.
    behind: bool = False
    #: Error output of ``$(…)``, which belongs to no stage's redirections.
    stray: str = ""
    #: Whether the words of the current command held a ``$(…)``, whose status
    #: is then the status of a bare assignment.
    substituted: bool = False
    #: Whether output that goes nowhere else reaches a terminal; not so
    #: inside a group that is itself piped or redirected.
    terminal: bool = True
    #: The terminal itself, for commands that read it, and whether what the
    #: line prints is shown there as it is made.
    tty: Optional[Terminal] = None
    shows: bool = False
    #: The command running now has the terminal for both its outputs.
    direct: bool = False
    #: Its error output does, whatever became of the other.
    seen: bool = False
    #: Running a file with ``source``, where ``return`` is allowed.
    sourced: bool = False
    #: ``set -e`` and the like; the login shell's are the session's.
    options: set[str] = field(default_factory=set)
    #: Names are busybox's applets before they are programs, as they are for
    #: whatever ``busybox timeout`` and the like run.
    applets: bool = False
    #: The applet a shell is being started as.
    started_as: str = ""
    #: What ``trap`` was given, by signal.
    traps: dict[str, str] = field(default_factory=dict)
    #: ``trap '…' EXIT``: run as this shell ends.
    on_exit: str = ""
    #: An expansion failed, so the command it was for is not run.
    failed: bool = False
    #: What each running function has made ``local``, with the value before.
    frames: list[dict[str, Optional[str]]] = field(default_factory=list)
    #: The descriptor the current command reads from, when it is not 0.
    reading: Optional[int] = None
    #: What ``time`` has to say, which no redirection of its command catches.
    timing: str = ""
    #: ``$SECONDS`` counts from here in a shell that is not the login one.
    began: float = field(default_factory=time.time)

    @property
    def stops_on_error(self) -> bool:
        return "errexit" in self.options

    @property
    def functions(self) -> dict[str, Stage]:
        return self.shell.functions

    def refuse_name(self, name: str) -> int:
        """Complain of a name no function or loop variable can have."""
        self.stray += err(self.voice.error(f"`{name[:200]}': not a valid identifier"))
        return 1

    def _own(self, name: str) -> Optional[str]:
        """The variables bash keeps for itself."""
        shell, voice = self.shell, self.voice
        if name == "LINENO":
            return str(len(shell.history) if voice.mode == INTERACTIVE else voice.line + (voice.mode == INPUT or voice.dash))
        if voice.dash:
            return {"PS1": "# " if self.is_root else "$ ", "PS2": "> ", "PS4": "+ ", "OPTIND": "1"}.get(name)
        if name == "SECONDS":
            return str(int(time.time() - (shell.counting or (shell.login_time if voice.mode == INTERACTIVE else self.began))))
        if name == "OPTIND":
            return "1"
        if name == "BASHPID":
            return str(shell.asking_pid)
        if name in ("COLUMNS", "LINES") and voice.mode == INTERACTIVE:
            return str(self.shell.size[name == "LINES"])
        if name in ("COLUMNS", "LINES", "HISTFILE", "HISTSIZE") and voice.mode != INTERACTIVE:
            return None
        if name == "PS2":
            return "> " if voice.mode == INTERACTIVE else None
        return {"HISTFILE": shell.home + "/.bash_history", "PS4": "+ "}.get(name) or _BASH_VARIABLES.get(name)

    def lookup(self, name: str) -> Optional[str]:
        if name[:1] == "~":
            if name in ("~+", "~-"):
                return self.shell.cwd if name == "~+" else self.shell.previous_cwd
            return self.shell.home if name == "~" else home_of(self.fs, name[1:])
        if name in _OWN_VARIABLES and name not in self.shell.variables and name not in self.shell.env:
            return self._own(name)
        if name == "?":
            return str(self.walker.status if self.walker is not None else self.shell.last_status)
        if name in ("@", "*"):
            return "".join(a + ARRAY_SEPARATOR for a in self.arguments)
        if name == "#":
            return str(len(self.arguments))
        if name == "0":
            return self.voice.name
        if name.isdecimal():
            index = int(name[:4]) - 1
            return self.arguments[index] if index < len(self.arguments) else None
        if name == "!":
            return str(self.shell.last_job) if self.shell.last_job else None
        if name == "-":
            return ("himBH" if self.voice.mode == INTERACTIVE else "hBc") + "".join(
                letter for letter, option in _OPTIONS.items() if option in self.options)
        if name == "PIPESTATUS":
            return "".join(f"{status}{ARRAY_SEPARATOR}" for status in self.shell.pipe_statuses)
        return lookup_variable(self.shell, get_identity(), self.username, self.is_root, name)

    def assign(self, name: str, value: str) -> None:
        shell = self.shell
        if name in shell.readonly:
            return
        if name == "SECONDS":
            # It goes on counting from what it was given.
            given = value.strip()
            shell.counting = time.time() - (int(given) if re.fullmatch(r"-?\d{1,12}", given) else 0)
            return
        kind = shell.kinds.get(name, "")
        if kind and ARRAY_SEPARATOR not in value:
            value = str(evaluate_arithmetic(value, self.lookup) or 0) if "i" in kind else value.upper() if "u" in kind else value.lower()
        if name in shell.variables or len(shell.variables) < 256:
            shell.variables[name] = value[:MAX_VARIABLE_CHARS]
        if name in shell.env:
            shell.env[name] = value[:MAX_VARIABLE_CHARS]

    def added(self, name: str, assignment: str, value: str) -> str:
        """``x+=3`` adds when ``x`` was declared a number."""
        more = re.match(r"\w+\+=(.*)", assignment, re.DOTALL)
        if more and "i" in self.shell.kinds.get(name, ""):
            return f"({self.lookup(name) or 0})+({more.group(1) or 0})"
        return value

    def arithmetic(self, expression: str) -> Optional[int]:
        return evaluate_arithmetic(expression, self.lookup, self.assign)

    def push(self) -> tuple:
        shell = self.shell
        return (
            shell.cwd, shell.previous_cwd, dict(shell.variables), dict(shell.env),
            self.data.get("cwd_after"), dict(shell.sinks), self.apart, self._set_trap(""),
            dict(shell.functions), set(shell.readonly), dict(shell.kinds), dict(shell.hashed),
        )

    def pop(self, saved: tuple) -> None:
        shell = self.shell
        shell.cwd, shell.previous_cwd, shell.variables, shell.env, after, shell.sinks, self.apart, self.on_exit, *rest = saved
        shell.functions, shell.readonly, shell.kinds, shell.hashed = rest
        if after is None:
            self.data.pop("cwd_after", None)
        else:
            self.data["cwd_after"] = after

    def _set_trap(self, command: str) -> str:
        before, self.on_exit = self.on_exit, command
        return before

    def leaving(self) -> list:
        """What a subshell runs as it ends: its own ``trap … EXIT``."""
        command = self._set_trap("")
        return parse(command, mark=True, dash=self.voice.dash, ash=self.voice.ash).statements if command else []

    def call(self, arguments: list[str]) -> list[str]:
        before, self.arguments = self.arguments, arguments
        self.frames.append({})
        return before

    def end_call(self, saved: list[str]) -> None:
        self.arguments = saved
        for name, value in self.frames.pop().items():
            if value is None:
                self.shell.variables.pop(name, None)
            else:
                self.shell.variables[name] = value

    def trace_loop(self, loop) -> None:
        """What ``set -x`` prints on each round of a ``for``."""
        if "xtrace" in self.options and not self.voice.dash:
            words = " ".join(shown_word(strip_markers(word)) for word in loop.words or ['"$@"'])
            self.stray += err(f"+ for {loop.name} in {words}\n")

    def menu(self, values: list[str]) -> Optional[str]:
        """``select``: list the choices and read one; None at the end of input."""
        listing = "".join(f"{number}) {value}\n" for number, value in enumerate(values, start=1))
        self.stray += err(f"{listing}#? ")
        if not self.input:
            self.stray += "\n"
            return None
        reply, _newline, self.input = self.input.partition(b"\n")
        reply = to_text(reply).strip()
        self.assign("REPLY", reply)
        return values[int(reply) - 1] if reply.isdecimal() and 0 < int(reply[:6]) <= len(values) else ""


def home_of(fs: FsView, account: str) -> Optional[str]:
    """Where ``~account`` is, or None when there is no such account."""
    for entry in to_text(fs.read("/etc/passwd") or b"").splitlines():
        fields = entry.split(":")
        if fields[0] == account and len(fields) == 7:
            return fields[5]
    return None


def _shebang_options(words: list[str]) -> tuple:
    """``#!/bin/sh -e``: what the script's shell is started with."""
    letters = "".join(w[1:] for w in words if w.startswith("-") and not w.startswith("--"))
    return tuple(option for letter, option in _OPTIONS.items() if letter in letters)


def quoted(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def shown_word(word: str) -> str:
    """A word as it would have to be typed, which is how ``set -x`` shows it."""
    if word and re.fullmatch(r"[\w@%+=:,./\[\]!~{}-]+", word):
        return word
    return "'" + word.replace("'", "'\\''") + "'"


def session_variables(shell: ShellState, username: str, is_root: bool) -> dict[str, str]:
    """Every variable a ``$NAME`` could expand to right now, as a snapshot."""
    identity = get_identity()
    variables = base_environment(shell, identity, username, is_root)
    variables.update(shell.env)
    variables.update(shell.variables)
    for special in ("$", "#", "0", "UID", "EUID", "HOSTNAME", "PPID", "IFS"):
        value = lookup_variable(shell, identity, username, is_root, special)
        if value is not None:
            variables[special] = value
    return variables


def substitute_command(shell: ShellState, username: str, is_root: bool, text: str, depth: int = 0) -> str:
    """The output of ``$(text)``, for commands that only read.

    Synchronous and free of side effects on purpose: the capture interpreter
    calls it for a substitution the emulator is about to run for real, so it
    must leave nothing behind. One that fetches, runs a script or changes
    directory yields nothing.
    """
    if depth >= MAX_NESTING:
        return ""
    # What it stops, kills or renames, it does to a copy.
    shell = dataclasses.replace(shell, machine=copy.deepcopy(shell.machine), jobs=copy.deepcopy(shell.jobs), ended=dict(shell.ended))
    identity = get_identity()
    emulator = CommandEmulator(identity, terminal=False)
    expander = Expander(
        lambda name: lookup_variable(shell, identity, username, is_root, name),
        lambda inner: substitute_command(shell, username, is_root, inner, depth + 1),
    )
    out: list[str] = []
    for _connector, pipeline in parse(text[:4096], mark=True).statements[:8]:
        piped: Optional[bytes] = None
        result: Optional[str] = ""
        for stage in pipeline:
            words = expander.words(list(stage.words))
            while words and words[0] in TRANSPARENT_PREFIXES:
                words.pop(0)
            if not words:
                continue
            base = posixpath.basename(words[0])
            if base in FETCH_TOOLS or base in INTERPRETERS or base in _SIDE_EFFECTS:
                result = ""
                break
            result, _status = emulator.run(
                [base if "/" in words[0] and emulator.can_run(base) else words[0]] + words[1:],
                shell, username, is_root, piped,
            )
            result = streams.only(result or "", STDOUT)
            if any(r.fd == 1 and r.op in (">", ">>") for r in stage.redirects):
                result = ""
            piped = to_bytes(result)
        if result:
            out.append(result)
    return "".join(out)[:MAX_VARIABLE_CHARS]


#: Commands that change the session, which looking ahead must not do.
_SIDE_EFFECTS = {
    "cd", "busybox", "sleep", "eval", "source", ".", "rm", "mv", "cp", "mkdir", "rmdir", "touch", "chmod",
    "export", "unset", "read", "declare", "history", "useradd", "userdel", "usermod",
    "adduser", "deluser", "groupadd", "groupdel", "chpasswd", "passwd", canary.MARKER_PROGRAM,
}


def probe_status(shell: ShellState, username: str, is_root: bool, words: list[str], cwd: str) -> int:
    """The exit status of ``[ … ]`` asked from ``cwd``."""
    there = dataclasses.replace(shell, cwd=cwd)
    return CommandEmulator(get_identity(), terminal=False).run(words, there, username, is_root, None)[1]


def capture_context(session_id: str, username: str, is_root: bool) -> dict:
    """What the capture interpreter needs to agree with this emulator.

    The session's variables (as a snapshot it may change freely), the
    directories that exist, the functions defined, and the evaluators for
    ``$(…)`` and ``[ … ]``.
    """
    shell = shell_states.get(session_id)
    name = username or ("root" if is_root else "user")
    return {
        "env": session_variables(shell, name, is_root),
        "dirs": FsView(shell, name, is_root),
        "substitute": lambda text: substitute_command(shell, name, is_root, text),
        "functions": shell.functions,
        "probe": lambda words, cwd: probe_status(shell, name, is_root, words, cwd),
    }


class ModeHandler:
    def __init__(self):
        self._mode = config.operational_mode

    @property
    def mode(self) -> OperationalMode:
        return self._mode

    @mode.setter
    def mode(self, value: OperationalMode):
        self._mode = value

    def is_active(self) -> bool:
        return self._mode == OperationalMode.ACTIVE_EMULATION

    def is_passive(self) -> bool:
        return self._mode == OperationalMode.PASSIVE_MONITORING

    async def handle_interaction(
        self,
        session_id: str,
        protocol: str,
        interaction_type: str,
        data: Optional[dict] = None,
    ) -> str:
        if self.is_passive():
            if data:
                await self._log_passive(session_id, protocol, interaction_type, data)
            return ""
        # Only the shell is answered from here. FTP and the web decoys build
        # their own responses; the template responders this class used to
        # carry for them were never called.
        if protocol != "ssh":
            return ""
        return await self._ssh_response(session_id, interaction_type, data if data is not None else {})

    async def _log_passive(
        self, session_id: str, protocol: str, interaction_type: str, data: dict
    ):
        """Record an interaction that the emulator itself does not capture.

        Emulators already persist commands, credentials, keystrokes and
        network events as they read them off the wire, so passive mode only
        needs to note that a request arrived and was deliberately not answered.
        Re-recording here would duplicate every command in the session.
        """
        await session_manager.record_network_event(
            session_id,
            "passive_observation",
            {
                "protocol": protocol,
                "interaction_type": interaction_type,
                "responded": False,
            },
        )

    # -- login banner and prompt -------------------------------------------

    def _welcome(self, data: dict, shell: "ShellState") -> str:
        """The MOTD and the "Last login" line, as Ubuntu 20.04 prints them.

        The identity decides the OS, and the login line shows the *previous*
        login — a plausible earlier session from somewhere else — rather than
        the attacker's own address at the current instant, which no real sshd
        would show on a first connection and which was a giveaway here.
        """
        identity = shell.machine.view(get_identity())
        before, origin = shell.login_before
        when = local_time(identity, before)
        welcome = (
            f"Welcome to Ubuntu {identity.os_version} LTS "
            f"(GNU/Linux {identity.kernel} {identity.arch})\n\n"
            " * Documentation:  https://help.ubuntu.com\n"
            " * Management:     https://landscape.canonical.com\n"
            " * Support:        https://ubuntu.com/advantage\n\n"
            f"Last login: {when.strftime('%a %b %d %H:%M:%S %Y')} from {origin}\n"
        )
        # Advance the stored last-login so a second connection sees this one.
        source_ip = data.get("source_ip")
        if source_ip:
            get_identity().note_login(source_ip)
        return welcome

    @staticmethod
    def _who(data: dict) -> tuple[str, bool]:
        is_root = bool(data.get("is_root"))
        return data.get("username") or ("root" if is_root else "user"), is_root

    def _prompt(self, session_id: str, data: dict) -> str:
        identity = get_identity()
        username, is_root = self._who(data)
        shell = shell_states.get(session_id)
        shell.home = "/root" if is_root else identity.home_for(username)
        # A shell reads the host's name as it starts: a change shows in the
        # next one, which may be the next visit's.
        found = shell.restored.machine.hostname if shell.restored is not None else ""
        host = (shell.machine.hostname if shell.nested else found) or identity.hostname
        written = shell.variables.get("PS1", shell.env.get("PS1"))
        if written is None:
            return "" if "PS1" in shell.unset else f"{username}@{host.split('.')[0]}:{shell.display_cwd()}{'#' if is_root else '$'} "
        facts = {
            "u": username, "h": host.split(".")[0], "H": host, "w": shell.display_cwd(), "$": "#" if is_root else "$",
            "W": "~" if shell.cwd == shell.home else posixpath.basename(shell.cwd) or "/", "j": str(len(shell.jobs)), "l": "0",
            "s": (shell.nested[-1] if shell.nested else "-bash"), "v": "5.0", "V": "5.0.17", "n": "\n", "r": "\r", "a": "\a", "e": "\x1b",
            "\\": "\\", "[": "", "]": "", "!": str(len(shell.history) + 1), "#": str(len(shell.history) + 1),
        }
        if posixpath.basename(shell.nested[-1] if shell.nested else "bash").lstrip("-") not in _DASH - {"ash"}:
            written = colour.decoded_prompt(written, facts, lambda: local_time(identity, time.time()).timetuple())
        if "$" not in written and "`" not in written:
            return written
        expander = Expander(
            lambda name: lookup_variable(shell, identity, username, is_root, name),
            lambda text: streams.plain(substitute_command(shell, username, is_root, text, 1)))
        return expander.text(mark_text(written))

    async def _ssh_response(self, session_id: str, interaction_type: str, data: dict) -> str:
        if interaction_type in ("welcome", "auth_success"):
            identity, shell = get_identity(), shell_states.get(session_id)
            if not shell.login_before[1]:
                shell.login_before = identity.last_login_time, identity.last_login_ip
            return self._welcome(data, shell)
        if interaction_type == "prompt":
            return self._prompt(session_id, data)
        if interaction_type == "command":
            # Case preserved: lowercasing corrupts base64 payloads and the
            # case-sensitive paths a dropper checks (``./Mozi.m``).
            text = await self._typed(session_id, data.get("command", ""), data)
            # The string shows both streams, as a terminal does; a transport
            # that keeps them apart reads the pieces.
            data["streams"] = streams.split(text)
            return streams.plain(text)
        return ""

    # -- one command line --------------------------------------------------

    async def _typed(self, session_id: str, raw: str, data: dict) -> str:
        """Run one line as the login shell would, and note what it leaves."""
        shell = shell_states.get(session_id)
        identity = get_identity()
        username, is_root = self._who(data)
        shell.home = "/root" if is_root else identity.home_for(username)
        shell.username = username
        pty = bool(data.get("pty", True))
        mode = data.get("shell") or (INTERACTIVE if pty else COMMAND)
        if mode == INTERACTIVE:
            # Only an interactive shell keeps a history.
            shell.remember(raw.strip())
        # A planted secret typed back at us, in any command.
        for hit in honeytokens.scan_text(raw):
            await session_manager.record_network_event(session_id, "honeytoken_used", hit)

        if shell.nested:
            name = shell.nested[-1].removeprefix("busybox ")
            voice = Voice(name, INTERACTIVE if pty else INPUT, dash=name in _DASH, ash=name != shell.nested[-1])
            shell.nested_lines += 1
            voice.offset = shell.nested_lines - 1
        else:
            voice = Voice("bash" if mode == COMMAND else "-bash", mode)
            voice.offset = int(data.get("line") or 0)
            if mode == COMMAND and raw[:1] in ("-", "+"):
                # sshd runs `bash -c LINE`, and bash takes this for an option.
                raw = f"bash -c {shlex.quote(raw)}"
        data["pending"], shell.pending = shell.pending, []
        line = self._line(session_id, shell, data, username, is_root, voice, _Allowance(who=shell.client_ip), pty=pty)
        line.input = data.get("stdin")
        line.options = shell.options
        line.tty = data.get("terminal")
        line.shows = line.tty is not None
        if line.tty is not None:
            line.tty.can_stop = voice.mode == INTERACTIVE and not voice.dash
        # Every captured write is made as the line reaches it. If the line
        # was stopped short the rest are made here: the visitor's shell would
        # have got to them.
        finished, began = False, time.monotonic()
        try:
            try:
                await self._cron(line)
                text, status = await self._run_text(line, raw)
                await self._cron(line)
            except Interrupted:
                text, status = "\n", 130
            except Suspended as held:
                job = held.job
                if job is None:
                    left = jobs.seconds_of(raw)
                    job = jobs.add(shell, raw.strip(), title=raw.strip())
                    job.stopped = jobs.FOREVER if left is None else max(0.0, left - (time.monotonic() - began))
                text, status = "\n" + err(jobs.listed(shell, job)), 148
            # A command stopped at the very end of the share fails, which ends
            # a loop as if it had been done.
            finished = not line.allowance.cut and line.allowance.work_left > 0 and line.allowance.steps.steps < MAX_STEPS
            if not finished:
                await session_manager.record_network_event(session_id, "shell_line_cut", {
                    "reason": "work allowance", "pipelines": line.allowance.steps.steps})
        finally:
            from honeypot.capture.shell_capture import hand_over, make_writes, report_refused

            waiting = data.pop("pending")
            if finished:
                for write in waiting:
                    shell.set_aside(write)
                waiting = []
            await report_refused(session_id, data.pop("refused", []) + make_writes(shell, waiting))
            await hand_over(session_id)
        if line.unwind is not None and not isinstance(line.unwind, Abandoned):
            if shell.leave() is None:
                data["left"] = status
        data["exit_status"] = shell.last_status = status
        news = jobs.news(shell) if voice.mode == INTERACTIVE and not voice.dash else ""
        return text + "".join(line.allowance.later) + news

    @staticmethod
    def _line(session_id: str, shell: ShellState, data: dict, username: str, is_root: bool,
              voice: Voice, allowance: _Allowance, pty: bool, depth: int = 0,
              budget: Optional[RegexBudget] = None) -> _Line:
        line = _Line(
            session_id=session_id, shell=shell, data=data, username=username, is_root=is_root,
            depth=depth, pty=pty, voice=voice, allowance=allowance,
            emulator=CommandEmulator(get_identity(), budget or RegexBudget(), terminal=pty, voice=voice),
        )
        line.fs = FsView(shell, username, is_root)
        line.expander = Expander(
            line.lookup,
            lambda text: substitute_command(shell, username, is_root, text, depth + 1),
            lambda pattern: line.fs.glob(pattern, shell.cwd, shell.home),
            assign=line.assign,
        )
        line.expander.complain, line.expander.dash = True, voice.dash and not voice.ash
        return line

    def _nested(self, line: _Line, voice: Voice, username: Optional[str] = None,
                is_root: Optional[bool] = None) -> _Line:
        """A shell started by this one, drawing on the same allowance."""
        inner = self._line(
            line.session_id, line.shell, line.data, username or line.username,
            line.is_root if is_root is None else is_root, voice, line.allowance,
            pty=line.pty, depth=line.depth + 1, budget=line.emulator.budget,
        )
        inner.terminal = line.terminal
        inner.tty, inner.shows, inner.behind = line.tty, line.shows and line.direct, line.behind
        inner.pipes_to_shell = line.pipes_to_shell
        return inner

    async def _leave(self, line: _Line) -> str:
        """Run what ``trap … EXIT`` asked for, once, as the shell ends."""
        command, line.on_exit = line.on_exit, ""
        if not command or line.voice.mode == INTERACTIVE:
            return ""
        unwinding, line.unwind = line.unwind, None
        if unwinding is not None:
            line.walker.status = unwinding.status
        text, _status = await self._inline(line, command)
        line.unwind = unwinding
        return text

    async def _run_text(self, line: _Line, raw: str) -> tuple[str, int]:
        """Read ``raw`` and run it: (marked output, exit status)."""
        started = time.perf_counter()
        try:
            parsed = parse(raw, mark=True, dash=line.voice.dash, ash=line.voice.ash)
        except Exception:
            logger.warning("Could not parse a command line; nothing in it is run", exc_info=True)
            parsed = Parsed([])
        line.allowance.charge(time.perf_counter() - started)
        line.walker = Walker(line, budget=line.allowance.steps)
        if line.depth == 0:
            line.walker.status = line.shell.last_status
        if "noexec" in line.options:
            parsed.statements = []
        text, status = await self._walk(line, line.walker.run(parsed.statements))
        if line.unwind is not None:
            return text + await self._leave(line), status
        if parsed.problem is not None:
            lines = raw.count("\n") + (0 if raw.endswith("\n") and not line.voice.dash else 1)
            message, status = line.voice.syntax(parsed.problem, lines)
            text += err(message)
        elif parsed.open_delimiters and not line.voice.dash:
            wanted = parsed.open_delimiters[-1][0]
            text = err(line.voice.error(
                f"warning: here-document at line {line.voice.line} delimited by end-of-file (wanted `{wanted}')"
            )) + text
        return text + await self._leave(line), status

    async def _walk(self, line: _Line, walk) -> tuple[str, int]:
        """Take a walk to its end, running each pipeline it asks for."""
        allowance = line.allowance
        out: list[str] = []
        status = line.walker.status
        answer = None

        def show(text: str) -> None:
            if text and allowance.printed < MAX_OUTPUT_CHARS:
                text = streams.truncate(text, MAX_OUTPUT_CHARS - allowance.printed)
                allowance.printed += len(text)
                out.append(text)

        async def flush() -> None:
            if line.shows and line.terminal and not line.apart and out:
                await line.tty.write(streams.plain("".join(out)))
                out.clear()

        while True:
            try:
                if line.unwind is not None:
                    unwinding, line.unwind = line.unwind, None
                    step = walk.throw(unwinding)
                else:
                    step = walk.send(answer)
            except StopIteration as finished:
                status = finished.value or 0
                break
            except ShellExit as left:
                line.unwind, status = left, left.status
                break
            if allowance.work_left <= 0:
                # One line has had its share; what it produced so far is
                # returned.
                walk.close()
                allowance.cut = True
                status = 130
                break
            if isinstance(step, Expand):
                answer = await self._expand(line, step.words, step.whole)
                continue
            try:
                await allowance.rest()
                text, answer = await self._run_pipeline(line, step.stages)
            except TimedOut as late:
                # What it had printed by then stands.
                walk.close()
                show(line.stray + late.text)
                line.stray, late.text = "", "".join(out)
                raise
            stray, line.stray = line.stray, ""
            show(stray + text)
            await flush()
        stray, line.stray = line.stray, ""
        show(stray)
        return "".join(out), status

    # -- expansion ---------------------------------------------------------

    async def _expand(self, line: _Line, words: list[str], whole: bool = False) -> list[str]:
        """Expand words, running the substitutions in them first.

        Expansion itself is synchronous, and a substitution may fetch: each
        one is run here, its output kept, and a marker for the result put
        where the substitution stood.
        """
        if any(_SUBSTITUTION.search(word) for word in words):
            # What is made of the output: `bash <(…)`, `sh -c "$(…)"`, `$(…)`
            # as the command itself.
            name = posixpath.basename(words[0]) if words else ""
            loads = line.feeding or any(posixpath.basename(word) in _LOADS_FILE for word in words[:4])
            told = name == "eval" or "-c" in words and any(posixpath.basename(word) in INTERPRETERS for word in words[:words.index("-c")])
            words = [await self._run_substitutions(line, word, loads, told or not (place or whole) and bool(_SUBSTITUTION.match(word)))
                     for place, word in enumerate(words)]
        line.expander.strict = "nounset" in line.options
        started = time.perf_counter()
        try:
            with deadline(STEP_WORK_SECONDS):
                if whole:
                    return [line.expander.text(word) for word in words]
                return line.expander.words(words)
        except Overrun:
            logger.warning("Expanding a command took too long; the line is stopped")
            line.allowance.work_left = 0
            return [""] * len(words)
        except ExpansionProblem as problem:
            # bash gives up on everything it was reading: the rest of the
            # line at a prompt, the whole shell otherwise.
            said = str(problem)
            if line.voice.dash:
                said = getattr(problem, "plain", "") or said.removeprefix("$").replace("unbound variable", "parameter not set")
            line.stray += err(line.voice.error(said))
            line.failed = True
            line.unwind = Abandoned(1) if line.voice.mode == INTERACTIVE else ShellExit(
                2 if line.voice.dash else problem.status if line.voice.mode == COMMAND else 1)
            return [""] * len(words)
        finally:
            line.expander.results.clear()
            line.allowance.charge(time.perf_counter() - started)

    async def _run_substitutions(self, line: _Line, word: str, loads: bool = False, told: bool = False) -> str:
        """Run them; ``loads`` and ``told``: the file, or the text, will be run."""
        out: list[str] = []
        position = 0
        for match in _SUBSTITUTION.finditer(word):
            out.append(word[position:match.start()])
            position = match.end()
            results = line.expander.results
            if match.group(1) == "p":
                out.append(await self._process_substitution(line, match.group(2), loads))
                continue
            produced, _fetch = await self._substitute(line, match.group(2), runs=told)
            kind = "R" if match.group(1).isupper() else "r"
            out.append(f"{OPEN}{kind}{len(results)}{CLOSE}")
            results.append(produced)
        out.append(word[position:])
        return "".join(out)

    async def _process_substitution(self, line: _Line, text: str, loads: bool) -> str:
        """``<(text)``: run it and name a descriptor its output is read from.

        ``bash <(curl -s URL)`` is a loader's one-liner, and the fetch is
        remembered with the descriptor so that running it can be recorded.
        """
        produced, fetch = await self._substitute(line, text, trim=False, runs=loads)
        fds = line.shell.fds
        path = f"/dev/fd/{63 - len(fds) % 50}"
        fds[path] = (to_bytes(produced), fetch)
        return path

    async def _substitute(self, line: _Line, text: str, trim: bool = True, runs: bool = False) -> tuple[str, Optional[dropper.Download]]:
        """What ``$(text)`` puts on the command line, and the fetch behind it."""
        if line.depth >= MAX_NESTING:
            return "", None
        file = re.fullmatch(r"\s*<\s*([^\s;|&<>$`'\"]+)\s*", text)
        if file:
            content = line.fs.read(resolve_path(line.shell.cwd, file.group(1), line.shell.home))
            return to_text(content or b"").rstrip("\n")[:MAX_VARIABLE_CHARS], None
        saved = line.push()
        await self._capture(line, text)
        inner = self._nested(line, line.voice)
        inner.arguments, inner.terminal, inner.input = line.arguments, False, line.input
        inner.pipes_to_shell = runs
        inner.options = line.options - {"errexit"}
        produced, status = await self._run_text(inner, text)
        line.pop(saved)
        line.walker.status = line.shell.last_status = status
        line.substituted = True
        line.stray += err(streams.only(produced, STDERR))
        produced = streams.only(produced, STDOUT)
        if trim:
            produced = produced.replace("\0", "").rstrip("\n")[:MAX_VARIABLE_CHARS]
        return produced, inner.fetch

    async def _capture(self, line: _Line, text: str) -> None:
        """Record what a script or substitution writes, as for a typed line."""
        from honeypot.capture.shell_capture import capture_command

        await capture_command(line.session_id, text, line.shell.home, line.username, line.is_root)
        # Ahead of the line's own, which come after this in any case.
        line.data["pending"][:0] = line.shell.pending
        line.shell.pending = []

    # -- pipelines ---------------------------------------------------------

    async def _run_pipeline(self, line: _Line, pipeline: list[Stage]) -> tuple[str, int]:
        """Run a single pipeline (stages joined by ``|``)."""
        shell = line.shell
        background = pipeline[0].background
        apart = background or len(pipeline) > 1
        saved = line.push() if apart else None
        line.apart = line.apart or apart
        line.direct = False
        allowance, waiting = line.allowance, (
            line.behind, line.allowance.sleep_left, line.allowance.steps.waited_out, line.allowance.steps.endless)
        skipped, limits = allowance.skipped, allowance.limits
        if background and not line.behind:
            # A `timeout` ends what it started, which is not waiting for this.
            allowance.limits = []
            line.behind, allowance.sleep_left, allowance.steps.endless = True, MAX_SLEEP_SECONDS, False
        held, ends = [], jobs.FOREVER
        began, work = time.monotonic(), allowance.work_left
        line.fetch = None
        # A fetch piped into an interpreter (``curl … | sh``) is the loader
        # handing its payload straight to a shell; the download recorder needs
        # to know even though the ``| sh`` is a later stage.
        piped_before = line.pipes_to_shell
        # The output goes where the whole pipeline's does, to begin with:
        # `(curl a || wget b) | sh`. A redirection sends it elsewhere.
        runs = [dropper.runs_input(stage) for stage in pipeline]
        display: list[str] = []
        piped: Optional[bytes] = None
        status = 0
        statuses: list[int] = []
        fds = dict(shell.fds)
        # Whether what flows through this pipeline is the visitor's own
        # text, however it was changed on the way, or ours: a file it ends
        # in is evidence in one case only.
        given_before = line.data.get("given", False)
        line.data["given"] = False
        try:
            for index, stage in enumerate(pipeline):
                line.emulator.beside = [
                    self._as_listed(line, other) for other in pipeline if other is not stage] if len(pipeline) > 1 else []
                if index:
                    await turns.rest(line.allowance.who)
                line.voice.line = line.voice.offset + stage.line
                last = index == len(pipeline) - 1
                sinks = {1: _Sink("out") if last else _Sink("pipe"), 2: _Sink("err")}
                for fd, sink in shell.sinks.items():
                    if fd != 1 or last:
                        sinks[fd] = sink
                opened: dict[int, bytes] = {}
                line.reading, line.feeding = None, runs[index]
                stdin, failure = await self._redirect(line, stage, piped, sinks, opened)
                line.feeding = False
                line.pipes_to_shell = (piped_before if last and sinks[1].kind == "out" else
                                       sinks[1].kind == "pipe" and any(runs[index + 1:]))
                reading = line.reading
                if failure is not None:
                    text, status = err(failure), 2 if line.voice.dash and not line.voice.ash else 1
                    if line.voice.dash and stage.words:
                        sh_words.ends(line, strip_markers(stage.words[0]), 2)
                elif stage.words == ["exec"]:
                    # `exec 2>/dev/null` redirects the shell itself.
                    shell.sinks = {fd: s for fd, s in sinks.items() if s.kind not in ("out", "err", "pipe") or fd > 2
                                   or (fd, s.kind) not in ((1, "out"), (2, "err"), (1, "pipe"))}
                    shell.sources.update(opened)
                    if stdin is not None and piped is None:
                        line.input = stdin
                    text, status = "", 0
                    # Opened once: from here on everything adds to it.
                    for fd, sink in shell.sinks.items():
                        if sink.kind == "file" and sinks[fd] is sink:
                            self._store(line, sink.path, b"", sink.append, sink.at)
                            shell.sinks[fd] = sinks[fd] = replace(sink, append=True)
                else:
                    # What a command is given beside its output, it hands on
                    # to whatever it runs: `{ echo a >&3; echo b >&3; } 3> f`.
                    given = {fd: sink for fd, sink in sinks.items() if fd > 2 and shell.sinks.get(fd) is not sink}
                    before = {fd: shell.sinks[fd] for fd in given if fd in shell.sinks}
                    for fd, sink in given.items():
                        if sink.kind == "file":
                            self._store(line, sink.path, b"", sink.append, sink.at)
                            sinks[fd] = sink = replace(sink, append=True)
                        shell.sinks[fd] = sink
                    to_terminal = line.pty and line.terminal and sinks[1].kind == "out"
                    line.direct = to_terminal and not line.apart and sinks[2].kind == "err"
                    line.seen = line.pty and line.terminal and sinks[2].kind == "err"
                    text, status = await self._stage(line, stage, stdin, to_terminal, background)
                    for fd in given:
                        shell.sinks.pop(fd, None)
                    shell.sinks.update(before)
                    if reading in shell.sources:
                        # `read x <&3` leaves the rest for the next one.
                        shell.sources[reading] = (
                            shell.sources[reading].partition(b"\n")[2] if stage.words[:1] == ["read"] else b"")
                if line.apart and line.unwind is not None:
                    # It left the subshell it was in, not this shell.
                    status, line.unwind = line.unwind.status, None
                statuses.append(status)
                piped = self._route(line, text, sinks, display)
            if pipeline[0].timed:
                line.timing += self._time_taken(pipeline, time.monotonic() - began, work - allowance.work_left)
            if line.timing:
                display.append(err(line.timing))
                line.timing = ""
        finally:
            shell.fds = fds
            line.data["given"] = line.data["given"] or given_before
            line.pipes_to_shell = piped_before
            if line.behind and not waiting[0]:
                took = allowance.skipped - skipped
                allowance.skipped, allowance.limits = skipped, limits
                if not allowance.steps.endless and not allowance.cut:
                    ends = time.monotonic() + took
                line.behind, allowance.sleep_left, allowance.steps.waited_out, allowance.steps.endless = waiting
                if took and display:
                    # Shown when it gets that far, or with the last of the
                    # line when no prompt comes after it.
                    held = list(display) if ends < jobs.FOREVER and line.voice.mode == INTERACTIVE and line.depth == 0 else []
                    allowance.later += [] if held else display
                    display.clear()
            if saved is not None:
                line.pop(saved)
        shell.pipe_statuses = statuses[:64]
        if "pipefail" in line.options:
            status = next((s for s in reversed(statuses) if s), 0)
        if background:
            title = ""
            if len(pipeline) == 1 and pipeline[0].body is None:
                words = [strip_markers(w) for w in pipeline[0].words[:64]]
                while words and (words[0] in ("nohup", "setsid", "exec", "command") or ASSIGNMENT.match(words[0])):
                    words.pop(0)
                title = " ".join(words)
            job = jobs.add(shell, command_text(pipeline), ends, status, title)
            procfs.note_program(shell, line.fs, job.pid, title)
            job.output, status = held, 0
            if line.voice.mode == INTERACTIVE and line.depth == 0 and not line.voice.dash:
                display.insert(0, err(f"[{job.number}] {job.pid}\n"))
        return "".join(display), status

    @staticmethod
    def _as_listed(line: _Line, stage: Stage) -> str:
        """Another stage of the pipeline as ``ps`` shows it, running alongside."""
        words = [strip_markers(w) for w in stage.words[:64]]
        if words[:1] and words[0] in ("grep", "egrep", "fgrep") and line.voice.mode == INTERACTIVE:
            words.insert(1, "--color=auto")
        return " ".join(words)[:4096]

    async def _redirect(self, line: _Line, stage: Stage, piped: Optional[bytes], sinks: dict[int, _Sink],
                        opened: dict[int, bytes]) -> tuple[Optional[bytes], Optional[str]]:
        """Apply a stage's redirections: (its standard input, or an error).

        ``opened`` is given what descriptors other than 0 can be read for.

        Left to right, as bash does them, so ``2>&1 >f`` and ``>f 2>&1``
        come out different. The first that fails stops the command.
        """
        stdin = piped
        voice = line.voice
        if stage.heredoc is not None:
            line.data["given"] = True
            stdin = stage.heredoc
            if stage.heredoc_text is not None:
                stdin = to_bytes((await self._expand(line, [stage.heredoc_text], whole=True))[0])
        for redirect in stage.redirects:
            if redirect.op == "<&":
                if redirect.target == "-":
                    stdin = b""
                elif int(redirect.target[:3]) in line.shell.sources:
                    line.reading = int(redirect.target[:3])
                    stdin = line.shell.sources[line.reading]
                elif int(redirect.target[:3]) > 2:
                    return None, voice.error(f"{redirect.target}: Bad file descriptor")
                continue
            if redirect.op == ">&":
                if redirect.target == "-" and redirect.fd > 2:
                    sinks.pop(redirect.fd, None)
                    line.shell.sources.pop(redirect.fd, None)
                elif redirect.target == "-":
                    sinks[redirect.fd] = _Sink("null")
                elif int(redirect.target[:3]) in sinks:
                    sinks[redirect.fd] = sinks[int(redirect.target[:3])]
                elif redirect.target != "0":
                    return None, voice.error(f"{redirect.target}: Bad file descriptor")
                continue
            words = await self._expand(line, [redirect.target], whole=redirect.op == "<<<")
            if redirect.op == "<<<":
                stdin = to_bytes(words[0]) + b"\n"
                line.data["given"] = True
                continue
            if len(words) != 1:
                return None, voice.error(f"{strip_markers(redirect.target)}: ambiguous redirect")
            target = words[0]
            device = _NETWORK_DEVICE.fullmatch(target)
            if device:
                answer = await self._network_device(line, *device.groups())
                if isinstance(answer, str):
                    return None, answer
                if redirect.op in ("<", "<>"):
                    opened[redirect.fd] = answer
                    if redirect.fd == 0:
                        stdin = opened.pop(0)
                if redirect.op != "<":
                    sinks[redirect.fd] = _Sink("null")
                continue
            path = resolve_path(line.shell.cwd, target, line.shell.home) if target else ""
            if redirect.op == "<":
                entry = line.fs.lookup(path) if path else None
                if entry is None:
                    return None, voice.cannot_open(target, "No such file or directory", writing=False)
                if not line.fs.can_read(entry):
                    return None, voice.cannot_open(target, "Permission denied", writing=False)
                if redirect.fd == 0:
                    program = posixpath.basename(strip_markers(stage.words[0])) if stage.words else ""
                    if entry.kind == "dir" and program in _READS_DIRECTORY:
                        return None, _READS_DIRECTORY[program] + "\n"
                    stdin = line.fs.read(path) or b""
                    line.data["given"] = line.data["given"] or line.shell.is_theirs(path)
                else:
                    opened[redirect.fd] = line.fs.read(path) or b""
                continue
            if path in _DEVICE_STREAMS:
                sinks[redirect.fd] = sinks[_DEVICE_STREAMS[path]]
                continue
            reason = self._cannot_write(line, path, append=redirect.op == ">>")
            if reason:
                return None, voice.cannot_open(target, reason, writing=True)
            if path.startswith(("/proc/", "/sys/")) and not line.fs.exists(path):
                return None, voice.cannot_open(target, "No such file or directory", writing=True)
            if path in ("/dev/tty", f"/dev/{line.shell.tty}") and line.pty:
                sinks[redirect.fd] = _Sink("out")
                continue
            if line.fs.is_device(path) and not path.startswith("/proc/sys/"):
                sinks[redirect.fd] = _Sink("null")
                continue
            if redirect.op == "<>":
                # Open both ways, and neither emptied nor read yet.
                if not line.fs.exists(path):
                    self._store(line, path, b"", False)
                opened[redirect.fd] = line.fs.read(path) or b""
                if redirect.fd == 0:
                    stdin = opened.pop(0)
                    continue
            elif redirect.op == ">" and "noclobber" in line.options and not redirect.clobber and line.fs.is_file(path):
                return None, voice.cannot_open(target, "cannot overwrite existing file", writing=True)
            sinks[redirect.fd] = _Sink("file", path, redirect.op != ">", redirect.at)
        return stdin, None

    @staticmethod
    def _cannot_write(line: _Line, path: str, append: bool = False) -> str:
        """Why the shell cannot open ``path`` for writing, or ``""``."""
        if not path:
            return "No such file or directory"
        entry = line.fs.lookup(path)
        if entry is not None and entry.kind == "dir":
            return "Is a directory"
        if too_long(path):
            return "File name too long"
        if path in line.shell.immutable or path in line.shell.append_only and not append:
            return "Operation not permitted"
        parent = line.fs.lookup(posixpath.dirname(path))
        if parent is None:
            return "No such file or directory"
        if parent.kind != "dir":
            return "Not a directory"
        return "" if line.fs.can_write(path) or entry is not None and entry.kind == "char" else "Permission denied"

    async def _network_device(self, line: _Line, kind: str, host: str, port: str) -> Union[str, bytes]:
        """``>& /dev/tcp/HOST/PORT``: bash's own way to open a connection.

        It is how a reverse shell is usually started, so where it was going
        is worth more than anything else on the line. Nothing is connected:
        an attempt to leave this host takes a while and fails, as one through
        an egress filter would. A port that is open here answers with the
        first thing its service says. Returns that, or the complaint.
        """
        number = int(port[:6]) if port.isascii() and port.isdecimal() else None
        reached = await foreground.connect(self, line, host, number, f"/dev/{kind}", protocol=kind)
        shown = f"/dev/{kind}/{host}/{port}"
        if reached.outcome == hostnet.NO_NAME:
            return line.voice.error(f"{host}: Name or service not known") + line.voice.error(f"{shown}: Invalid argument")
        if reached.outcome == hostnet.OPEN:
            return foreground.banner(reached.program)
        if kind == "udp" and reached.outcome == hostnet.SILENT:
            return b""
        reason = hostnet.MESSAGES[reached.outcome]
        return line.voice.error(f"connect: {reason}") + line.voice.error(f"{shown}: {reason}")

    def _route(self, line: _Line, text: Optional[str], sinks: dict[int, _Sink], display: list[str]) -> bytes:
        """Send a stage's output where its descriptors point; return the pipe's."""
        piped: list[str] = []
        files: dict[tuple[str, bool, int], list[str]] = {}
        for sink in sinks.values():
            if sink.kind == "file":
                files.setdefault((sink.path, sink.append, sink.at), [])
        for fd, piece in streams.split(text or ""):
            sink = sinks[fd]
            if sink.kind == "pipe":
                piped.append(piece)
            elif sink.kind == "out":
                display.append(piece)
            elif sink.kind == "err":
                display.append(err(piece))
            elif sink.kind == "file":
                files[(sink.path, sink.append, sink.at)].append(piece)
        for (path, append, at), pieces in files.items():
            self._store(line, path, to_bytes("".join(pieces)), append, at)
        return to_bytes("".join(piped))

    @staticmethod
    def _store(line: _Line, path: str, data: bytes, append: bool, at: int = -1) -> None:
        """Leave a command's output in a file, for later commands to find.

        Bytes the attacker put on the line were read off it beforehand by
        the capture layer, and are written as captured: it keeps all of a
        long payload where the emulator works on the first part. The rest —
        ``ps aux > /tmp/p`` — is our own text, not evidence, and is marked so
        that it is never recorded as a captured file.
        """
        shell = line.shell
        if line.fetch is not None and not line.fetch.saves:
            # `curl URL > f`: the file is what was fetched, had it been.
            stands_in = unfetched.content(get_identity().seed, line.fetch.url)
            if data in (b"", stands_in):
                name = posixpath.basename(path)
                shell.add_file(path, DroppedFile(
                    name=name, size=unfetched.size(get_identity().seed, line.fetch.url, name), source_url=line.fetch.url, saved_as=name,
                ))
                shell.forget_content(path)
                return
        method = OWN_OUTPUT
        if data and line.data.get("given"):
            method = "stdin" if data == line.data.get("stdin") else line.data.get("by") or "shell"
        captured = shell.claim(line.data["pending"], path, append, at)
        if captured is not None:
            method = captured.method
            if captured.content != data:
                if captured.content.startswith(data) or len(data) >= MAX_OUTPUT_CHARS:
                    data = captured.content
                elif captured.content not in data:
                    # The two read the line differently. The file is what the
                    # shell would have made; the other reading is kept too.
                    shell.set_aside(captured)
        if append and not data and line.fs.exists(path):
            return
        shell.note_append(path, append, line.fs)
        if not shell.write_content(path, data, append, method):
            if method != OWN_OUTPUT:
                line.data.setdefault("refused", []).append((path, data, method))
            line.stray += err(line.voice.error("write error: No space left on device"))

    # -- one stage ---------------------------------------------------------

    async def _stage(self, line: _Line, stage: Stage, stdin: Optional[bytes], to_terminal: bool,
                     background: bool = False) -> tuple[str, int]:
        if stage.body is None and not line.walker.is_call(stage):
            return await self._run_stage(line, stage.words, stdin, to_terminal, background, stage.bare)
        # A group, loop or function call with its own redirections: walked
        # here, its commands reading from what was redirected into it.
        before = line.input, line.terminal, line.shows
        if stdin is not None:
            line.input = stdin
        line.terminal, line.shows = to_terminal, line.shows and line.direct
        try:
            return await self._walk(line, line.walker.nested(stage))
        finally:
            line.input, line.terminal, line.shows = before

    async def _run_stage(self, line: _Line, raw_words: list[str], stdin: Optional[bytes],
                         to_terminal: bool, background: bool = False, bare: bool = True) -> tuple[str, int]:
        shell = line.shell
        line.substituted = False
        # `ll` is `ls -alF`, whose `ls` is an alias again; a name written
        # with a quote or a backslash is none.
        used: set[str] = set()
        while bare and line.voice.mode == INTERACTIVE and raw_words and raw_words[0] in shell.aliases.keys() - used:
            used.add(raw_words[0])
            replaced = self._unaliased(shell, raw_words)
            if isinstance(replaced, str):
                return await self._inline(line, replaced)
            raw_words = replaced
        # Inside [[ ]] nothing is split and no wildcard is matched to files.
        words = await self._expand(line, raw_words, whole=raw_words[:1] == ["[["])
        if line.failed:
            line.failed = False
            return "", 1
        if "xtrace" in line.options and words:
            plain = line.voice.dash and not line.voice.ash
            line.stray += err("+ " + " ".join(word if plain else shown_word(word) for word in words) + "\n")
        assignments = []
        while words and split_assignment(words[0], line.lookup) and not (line.voice.dash and re.match(r"\w+\+=|\w+\[", words[0])):
            assignments.append(words.pop(0))
        if not words:
            # `NAME=value` alone sets a shell variable.
            for assignment in assignments:
                name, value = split_assignment(assignment, line.lookup)
                value = line.added(name, assignment, value)
                if name in shell.readonly:
                    if line.voice.dash or line.voice.mode != INPUT:
                        line.unwind = Abandoned(1) if line.voice.mode == INTERACTIVE else ShellExit(2 if line.voice.dash else 1)
                    return err(line.voice.error(f"{name}: {'is read only' if line.voice.dash else 'readonly variable'}")), 1
                line.assign(name, value)
            return "", line.walker.status if line.substituted else 0
        # In front of a command it applies to that command only.
        before = None
        if assignments:
            before = dict(shell.env), dict(shell.variables)
            for assignment in assignments:
                name, value = split_assignment(assignment, line.lookup)
                shell.env[name] = value[:MAX_VARIABLE_CHARS]
                shell.variables.pop(name, None)
        if words[0] == "read" and "-u" in words[:-1]:
            words = list(words)
            at = words.index("-u")
            line.reading = int(words[at + 1][:3]) if words[at + 1].isdecimal() else None
            stdin = shell.sources.get(line.reading, b"")
            shell.sources[line.reading] = stdin.partition(b"\n")[2]
            del words[at:at + 2]
        inherited = stdin is None and line.input is not None
        if inherited:
            stdin = line.input
        line.data["by"] = posixpath.basename(words[0])
        if shell.unpacked:
            self._expected(line, line.data["by"], words)
        if (
            words[0] in ("echo", "printf") and len(words) > 1 and not line.substituted
            or inherited and stdin and line.data["by"] in _DRAINS_INPUT
            or any(shell.is_theirs(resolve_path(shell.cwd, word, shell.home)) for word in words[1:64] if word)
        ):
            line.data["given"] = True
        try:
            text, status = await self._dispatch(
                line, words, stdin, to_terminal, line.username, line.is_root, background=background
            )
        except (Hangup, Interrupted, Suspended, TimedOut):
            raise
        except Exception:
            if STRICT:
                raise
            # One command of ours going wrong must not take the rest of the
            # visitor's line, or their session, with it.
            logger.exception("The emulation of %s failed", posixpath.basename(words[0])[:32])
            text, status = "", 1
        finally:
            settle()
            if before is not None:
                self._forget(shell, before, [split_assignment(a, line.lookup)[0] for a in assignments])
        if inherited and line.input is not None:
            if words[0] == "read":
                line.input = line.input.partition(b"\n")[2]
            elif posixpath.basename(words[0]) in _DRAINS_INPUT:
                line.input = b""
        if text and any(len(word) > NAME_MAX for word in words):
            text = _name_the_length(line, words, text)
        return text or "", status

    @staticmethod
    def _forget(shell: ShellState, before: tuple[dict, dict], names: list[str]) -> None:
        """Undo ``NAME=value command``, but not what the command itself set."""
        for held, was in zip((shell.env, shell.variables), before):
            for name in names:
                if name in was:
                    held[name] = was[name]
                else:
                    held.pop(name, None)

    @staticmethod
    def _unaliased(shell: ShellState, words: list[str]) -> Union[str, list[str]]:
        """A command with its alias put in: words, or a line to read again."""
        value = shell.aliases[words[0]]
        if re.search(r"[;|&<>$`(){}\n]", value):
            return value + " " + " ".join(shown_word(strip_markers(word)) for word in words[1:])
        try:
            return shlex.split(value) + words[1:]
        except ValueError:
            return words

    def _not_run(self, line: _Line, name: str) -> tuple[str, int]:
        """Why a wrapper cannot run this and what it ends with, or ``("", 0)``."""
        if not self._exists(line, name):
            there = "/" in name and line.fs.exists(resolve_path(line.shell.cwd, name, line.shell.home))
            return ("Permission denied", 126) if there else ("No such file or directory", 127)
        if "/" in name:
            entry = line.fs.lookup(line.fs.through_links(resolve_path(line.shell.cwd, name, line.shell.home)))
            if entry is not None and not entry.executable:
                return "Permission denied", 126
        return "", 0

    def _exists(self, line: _Line, name: str) -> bool:
        """Whether a wrapper such as ``nohup`` would find this program."""
        if "/" in name:
            entry = line.fs.lookup(resolve_path(line.shell.cwd, name, line.shell.home))
            return entry is not None and entry.kind != "dir"
        if installed_path(line.shell, line.fs, name) is not None:
            return True
        if self._out_of_reach(line, name):
            return False
        return name in PROGRAMS or name in FETCH_TOOLS - _BUSYBOX_ONLY or name in _PREFIXES or name == "busybox" or (
            line.emulator.can_run(name)
        )

    @staticmethod
    def _out_of_reach(line: _Line, name: str) -> str:
        """Why a program the host ships cannot be run by name, or ``""``."""
        shell = line.shell
        if name not in PROGRAMS or not (shell.removed or shell.attributes or shell.variables or shell.env or shell.unset):
            return ""
        if not search_path(shell):
            return "No such file or directory"
        entry = line.fs.lookup(PROGRAMS[name])
        if entry is None or not on_path(shell, name):
            return "command not found"
        return "" if entry.executable else "Permission denied"

    async def _dispatch(self, line: _Line, words: list[str], stdin: Optional[bytes],
                        to_terminal: bool, username: str, is_root: bool,
                        busybox: bool = False, background: bool = False, told: bool = False) -> tuple[Optional[str], int]:
        shell = line.shell
        voice = line.voice
        name = called = words[0]
        base = posixpath.basename(name)
        by_path = False
        if (voice.ash or line.applets) and not busybox and "/" not in name and name in _applets() and not (
                voice.ash and name in _ASH_BUILTINS):
            return await self._busybox(line, ["busybox", *words], stdin, to_terminal, username, is_root)

        if voice.dash and not told and base in sh_words.builtins(voice) and name not in shell.functions:
            text, status = await self._dispatch(line, words, stdin, to_terminal, username, is_root, busybox, background, told=True)
            return (text, status) if text is None else sh_words.finished(line, base, words[1:], text, status)

        # A path names a file: something the host ships, or something the
        # attacker put there. Bare names are looked up as commands.
        if "/" in name or name.startswith("~"):
            path = resolve_path(shell.cwd, name, shell.home)
            entry = line.fs.lookup(path)
            if entry is None:
                return err(voice.cannot_run(name, "No such file or directory")), 127
            if entry.kind == "dir":
                return err(voice.cannot_run(name, "Is a directory")), 126
            if entry.session:
                return await self._run_dropped(line, name, path, entry, words[1:], username, is_root)
            if not entry.executable:
                return err(voice.cannot_run(name, "Permission denied")), 126
            by_path, words = True, [base] + words[1:]
            name = base
        elif not is_builtin(name):
            installed = installed_path(shell, line.fs, name)
            if installed is not None:
                entry = line.fs.lookup(installed)
                return await self._run_dropped(line, name, installed, entry, words[1:], username, is_root)
            reason = self._out_of_reach(line, name)
            if reason == "command not found":
                return err(voice.command_not_found(name, is_root)), 127
            if reason:
                shown = name if reason.startswith("No such") else PROGRAMS[name]
                return err(voice.cannot_run(shown, reason)), 126 if reason.startswith("Perm") else 127

        if name in PROGRAMS and not is_builtin(name):
            shell.hashed[name] = shell.hashed.get(name, 0) + 1
        wrong = None if busybox else self._refused(line, called, base, words[1:])
        if wrong is not None:
            return wrong
        if stdin is None and line.tty is not None:
            stdin = await foreground.typed_input(line, base, words[1:])
            if stdin is not None and base in ("cat", "tee") and line.direct:
                # Each line was shown as it was typed.
                text, status = self._emulate(line, words, shell, username, is_root, stdin, to_terminal)
                return err(streams.only(text or "", STDERR)), status
        control = await self._shell_word(line, base, words, stdin, to_terminal, username, is_root)
        if control is not None:
            return control

        if base in ("sudo", "doas"):
            asked = sudo.taken_apart(words[1:])
            rest, said, target = asked.words, "", self._sudo_user(words[1:])
            while rest and ASSIGNMENT.match(rest[0]):
                rest = rest[1:]
            shown = bool(asked.options & {"i", "s"}) and not rest
            if asked.options & {"k", "K"}:
                shell.proven.discard("sudo")
            if not is_root and (rest and self._exists(line, rest[0]) or shown or "l" in asked.options):
                program = None if "l" in asked.options and not rest else (
                    "/bin/bash" if shown else rest[0] if rest[0].startswith("/") else "/usr/bin/" + rest[0])
                refusal, said, stdin = await sudo.decide(line, asked, program, target, username, stdin)
                if refusal is not None:
                    return refusal
            if rest[:1] == ["kill"]:
                rest[0] = "/usr/bin/kill"
            if not rest:
                if shown and stdin is None:
                    # A root shell, which `exit` leaves again.
                    foreground.become(line, target, "i" in asked.options)
                    return said, 0
                return self._emulate(line, ["sudo"] + words[1:], shell, username, is_root, stdin, to_terminal)
            if not self._exists(line, rest[0]):
                return err(f"sudo: {rest[0]}: command not found\n"), 1
            if home_of(line.fs, target) is None:
                return err(f"sudo: unknown user: {target}\nsudo: unable to initialize policy plugin\n"), 1
            text, status = await self._dispatch(line, rest, stdin, to_terminal, target, target == "root")
            return said + (text or ""), status

        if base == "su" and (is_root or username == "root"):
            done = await self._su(line, words[1:], stdin, username)
            if done is not None:
                return done

        if base in _PREFIXES or base == "timeout":
            return await self._wrapped(line, base, words, stdin, to_terminal, username, is_root, background)

        if base in FETCH_TOOLS:
            return await self._emulate_download(line, [base] + words[1:], busybox, to_terminal)

        if base == "busybox":
            return await self._busybox(line, words, stdin, to_terminal, username, is_root)

        if base == "xargs" and (stdin is not None or any(w.startswith(("-a", "--arg-file")) for w in words[1:])):
            return await self._xargs(line, words[1:], stdin or b"", to_terminal, username, is_root)

        if base == "find" and any(w in ("-exec", "-execdir", "-ok") for w in words):
            return await self._find_exec(line, words, stdin, to_terminal, username, is_root)

        if base in ("awk", "gawk", "mawk", "nawk", "sed"):
            return await self._awk(line, words, stdin, to_terminal, username, is_root)

        if base in INTERPRETERS:
            return await self._interpreter(line, base, words[1:], stdin, username, is_root)

        if base == "git" and "clone" in words[1:4]:
            return await self._git_clone(line, words)

        if base == "wait":
            return await jobs.wait(self, line, words[1:])
        if base in ("fg", "bg"):
            return await jobs.resume(self, line, base, words[1:])
        if base == "sleep":
            return await self._sleep(line, words[1:])

        done = await foreground.run(self, line, base, words[1:], stdin, username, is_root, to_terminal)
        if done is not None:
            return done

        line.emulator.by_path = by_path
        text, status = self._emulate(line, words, shell, username, is_root, stdin, to_terminal)
        if base in ("kill", "pkill", "killall") and shell.machine.killed:
            text, status = self._killed(line, text or "", status)
        if line.emulator.canary_hit is not None:
            await session_manager.record_network_event(
                line.session_id, "ai_canary_triggered", line.emulator.canary_hit
            )
            line.emulator.canary_hit = None
        return text, status

    @staticmethod
    def _killed(line: _Line, text: str, status: int) -> tuple[str, int]:
        """End the shell that has killed itself: ``kill -9 $$`` leaves no history."""
        machine, shell = line.shell.machine, line.shell
        own = {shell.front_pid, shell.pid, shell.pid - 1, shell.pid - 2} & machine.killed
        if not own:
            return text, status
        machine.killed -= own
        signal = line.emulator.signal
        if signal not in (1, 9) and line.voice.mode != COMMAND and shell.pid - 2 not in own:
            return text, status  # an interactive shell ignores the rest
        line.unwind = ShellExit(128 + signal)
        return text, 128 + signal

    async def _su(self, line: _Line, args: list[str], stdin: Optional[bytes], username: str) -> Optional[tuple[str, int]]:
        """``su``, asked by root, who needs no password: a shell as someone."""
        command = None
        operands: list[str] = []
        position = 0
        while position < len(args):
            arg = args[position]
            position += 1
            if arg in ("-c", "--command", "-s", "--shell", "-g", "-G", "-w"):
                value = args[position] if position < len(args) else ""
                position += 1
                command = value if arg in ("-c", "--command") else command
            elif arg.startswith("--command="):
                command = arg.split("=", 1)[1]
            elif not arg.startswith("-"):
                operands.append(arg)
        name = operands[0] if operands else "root"
        known = [e.split(":") for e in to_text(line.fs.read("/etc/passwd") or b"").splitlines()]
        account = next((e for e in known if len(e) == 7 and e[0] == name), None)
        if account is None:
            return None  # the emulator words the refusal
        if account[6].endswith(("nologin", "false")) and "-s" not in args:
            return "This account is currently not available.\n" if account[6].endswith("nologin") else "", 1
        if command is not None or stdin:
            shell, before = line.shell, (line.shell.cwd, line.shell.home)
            if any(a in ("-", "-l", "--login") for a in args):
                shell.cwd = shell.home = account[5] if line.fs.is_dir(account[5]) else "/"
            program = posixpath.basename(account[6]) or "sh"
            try:
                if command is None:
                    return await self._run_script(line, stdin or b"", Voice(program, INPUT, dash=program in _DASH), [], name, name == "root")
                return await self._run_script(
                    line, to_bytes(command), Voice(program, COMMAND, dash=program in _DASH), operands[1:], name, name == "root", stdin=stdin)
            finally:
                shell.cwd, shell.home = before
        foreground.become(line, name, any(a in ("-", "-l", "--login") for a in args))
        return "", 0

    @staticmethod
    def _expected(line: _Line, base: str, words: list[str]) -> None:
        """See ``FsView.appear``: the names a command takes for granted."""
        if base in _LOOKS:
            line.shell.unpacked.clear()
            return
        named = [w for w in words[1:9] if not w.startswith("-") and not re.fullmatch(r"[0-7]{3,4}|[ugoa]*[+=][rwxst]+", w)]
        named = named[:1] if base not in ("chmod", "nohup", "setsid", "exec") else named
        for word in [words[0]] * ("/" in words[0]) + named * (base in _EXPECTS):
            line.fs.appear(resolve_path(line.shell.cwd, word, line.shell.home), base in ("cd", "pushd"))

    @staticmethod
    def _sudo_user(args: list[str]) -> str:
        """Who ``sudo`` is asked to run the command as."""
        for position, arg in enumerate(args):
            if not arg.startswith("-"):
                break
            if arg in ("-u", "--user") and position + 1 < len(args):
                return args[position + 1].lstrip("#") or "root"
            if arg.startswith(("-u", "--user=")) and arg != "-u":
                return arg.split("=", 1)[1] if arg.startswith("--") else arg[2:]
        return "root"

    @staticmethod
    def _refused(line: _Line, called: str, base: str, args: list[str]) -> Optional[tuple[str, int]]:
        """What it says to an option it does not have; None when they are fine."""
        if "/" not in called and is_builtin(base):
            if args[:1] == ["--help"] and not line.voice.dash and base not in ("echo", "test", "[", "true", "false", ":"):
                about = options.builtin_help(base)
                if about:
                    return about, 2 if base != "help" else 0
            wrong = options.refused_by_shell(base, args, line.voice.dash)
            if wrong is None:
                return None
            if line.voice.dash and base in _SPECIAL:
                line.unwind = ShellExit(2)
            return err(line.voice.builtin(wrong[0]) + wrong[1]), 2
        if base in _TELLS_WHERE and any("." in arg for arg in args):
            # Refused or not, where it was told to connect is worth reading.
            return None
        return options.refused(base, args, called)

    async def _shell_word(self, line: _Line, base: str, words: list[str], stdin: Optional[bytes],
                          to_terminal: bool, username: str, is_root: bool) -> Optional[tuple[str, int]]:
        """The builtins that act on the shell running them; None for the rest."""
        shell, voice, args = line.shell, line.voice, words[1:]
        if voice.dash and is_builtin(base):
            if base not in sh_words.builtins(voice):
                return None if base in PROGRAMS else (err(voice.command_not_found(base, is_root)), 127)
            answer = sh_words.answer(line, base, args, stdin)
            if answer is not None:
                return answer
        answer = shell_builtins.run(line, base, args, stdin)
        if answer is not None:
            return answer
        if base == "builtin" and not voice.dash:
            if not args:
                return "", 0
            if not is_builtin(args[0]):
                return err(voice.builtin(f"builtin: {args[0]}: not a shell builtin")), 1
            return await self._dispatch(line, args, stdin, to_terminal, username, is_root)
        if base == "cd":
            target, error = change_directory(args, shell.cwd, shell.home, shell.previous_cwd, line.fs)
            if target is None:
                return err(voice.builtin(error)), 2 if voice.dash else 1
            shell.previous_cwd, shell.cwd = shell.cwd, target
            line.data["cwd_after"] = target
            return (target + "\n" if args[:1] == ["-"] else ""), 0

        if base in ("exit", "logout", "return"):
            status = line.walker.status
            complaint = ""
            if args:
                if re.fullmatch(r"[+-]?\d{1,18}", args[0]):
                    status = int(args[0]) & 0xFF
                else:
                    complaint, status = err(voice.builtin(f"{base}: {args[0]}: numeric argument required")), 2
            if base == "return":
                if not line.walker.calls and not line.sourced:
                    return err(voice.builtin("return: can only `return' from a function or sourced script")), 1
                line.unwind = ShellReturn(status)
            else:
                line.unwind = ShellExit(status)
            return complaint, status

        if base == "eval":
            if line.depth >= MAX_NESTING:
                return "", 0
            return await self._inline(line, " ".join(args), within="eval")

        if base in ("source", "."):
            if not args and voice.dash:
                return "", 0
            if not args:
                shown = "source" if base == "source" else "."
                return err(voice.builtin(f"{shown}: filename argument required")
                           + f"{shown}: usage: {shown} filename [arguments]\n"), 2
            path = resolve_path(shell.cwd, args[0], shell.home)
            entry = line.fs.lookup(path)
            if entry is None and voice.dash:
                sh_words.ends(line, ".", 2)
                missing = f"can't open '{args[0]}': No such file or directory" if voice.ash else f"Can't open {args[0]}"
                return err(voice.builtin(f"{base}: {missing if '/' in args[0] else args[0] + ': not found'}")), 2
            if entry is not None and entry.kind == "dir" and voice.dash:
                return "", 0
            if entry is None or entry.kind == "dir":
                reason = "Is a directory" if entry is not None else "No such file or directory"
                return err(voice.cannot_run(args[0], reason)), 1
            content, source_url = self._script_at(line, path, entry)
            if content is None and source_url is None or line.depth >= MAX_NESTING:
                return "", 0
            text = to_text(bytes((content or b"")[:MAX_SCRIPT_BYTES]))
            if entry.session or path in shell.fds:
                await self._record_execution(line, path, source_url, len(content or b"") or entry.size, "bash")
                await self._capture(line, text)
            before, line.sourced = line.sourced, True
            arguments = line.arguments
            line.arguments = args[1:] or arguments
            try:
                output = await self._inline(line, text)
            finally:
                line.sourced = before
                line.arguments = arguments if args[1:] else line.arguments
            if isinstance(line.unwind, ShellReturn):
                line.unwind = None
            return output

        if base in ("((", "let"):
            if not args:
                return err(voice.builtin("let: expression expected")), 1
            value = None
            for expression in args:
                try:
                    value = evaluate_arithmetic(expression, line.lookup, line.assign, complain=True)
                except ArithmeticProblem as problem:
                    return err(voice.error(f"{base}: {problem}")), 1
            return "", int(not value)

        if base in ("break", "continue"):
            return err(voice.builtin(f"{base}: only meaningful in a `for', `while', or `until' loop")), 0

        if base == "trap":
            return self._trap(line, args)

        if base == "set" and args:
            position = 0
            while position < len(args) and re.fullmatch(r"[-+][A-Za-z]+", args[position]):
                change = line.options.add if args[position][0] == "-" else line.options.discard
                for letter in args[position][1:]:
                    named = letter == "o" and position + 1 < len(args)
                    position += named
                    if letter == "H" or named and args[position] == "histexpand":
                        # The only one that is on at a prompt to begin with.
                        (line.options.discard if change == line.options.add else line.options.add)("nohistexpand")
                    elif named:
                        change(args[position])
                    elif letter in _OPTIONS:
                        change(_OPTIONS[letter])
                position += 1
            if position < len(args):
                line.arguments = args[position + 1:] if args[position] in ("--", "-") else args[position:]
            return "", 0
        if base == "shift":
            count = int(args[0][:4]) if args and args[0].isdecimal() else 1
            if count > len(line.arguments):
                return "", 1
            line.arguments = line.arguments[count:]
            return "", 0
        return None

    @staticmethod
    def _trap(line: _Line, args: list[str]) -> tuple[str, int]:
        """``trap``: what is to be done on leaving is, the rest is only listed."""
        dash = line.voice.dash
        args = args[1:] if args[:1] == ["--"] else args
        if args[:1] == ["-l"] and not dash:
            return line.emulator.run(["kill", "-l"], line.shell, line.username, line.is_root, None)
        if not args or args[0] == "-p" and not dash:
            order = sorted(line.traps, key=lambda name: signal_number(name) or 0)
            shown = {name: name if dash or name in ("EXIT", "ERR", "DEBUG", "RETURN") else f"SIG{name}" for name in order}
            return "".join(f"trap -- {quoted(line.traps[name])} {shown[name]}\n" for name in order), 0
        # One operand that is a signal puts that one back.
        action, signals = ("-", args) if len(args) == 1 else (args[0], args[1:])
        out, status = "", 0
        for asked in signals[:64]:
            number = signal_number(asked)
            name = signal_name(number) if number else "EXIT" if number == 0 else asked if asked in ("ERR", "DEBUG", "RETURN") and not dash else None
            if name is None:
                out += err(f"trap: {asked}: bad trap\n") if dash and not line.voice.ash else err(
                    line.voice.builtin(f"trap: {asked}: invalid signal specification"))
                status = 1
                continue
            if action == "-":
                line.traps.pop(name, None)
            else:
                line.traps[name] = action
            if name == "EXIT":
                line.on_exit = "" if action == "-" else action
        return out, status

    @staticmethod
    def _script_at(line: _Line, path: str, entry) -> tuple[Optional[bytes], Optional[str]]:
        """A script's text, as far as it is known, and where it was fetched."""
        if path in line.shell.fds:
            content, fetch = line.shell.fds[path]
            return content, fetch.url if fetch is not None else None
        if not entry.session:
            data = line.fs.read(path, MAX_SCRIPT_BYTES)
            return data if data and b"\0" not in data[:4096] else None, None
        content = line.shell.contents.get(line.fs.through_links(path))
        return None if content is None else bytes(content), entry.source_url

    async def _inline(self, line: _Line, text: str, within: str = "") -> tuple[str, int]:
        """Run text in the shell itself: ``eval`` and ``source``."""
        voice = line.voice
        parsed = parse(text, mark=True, dash=voice.dash, ash=voice.ash)
        before, voice.within = voice.within, f"{within}: " if within and voice.dash else voice.within
        line.depth += 1
        try:
            output, status = await self._walk(line, line.walker.run(parsed.statements))
            if parsed.problem is not None and line.unwind is None:
                message, status = voice.syntax(parsed.problem, text.count("\n") + 1, within)
                output += err(message)
                status = 2
                if voice.dash:
                    sh_words.ends(line, "eval", status)
        finally:
            line.depth -= 1
            voice.within = before
        return output, status

    async def _wrapped(self, line: _Line, base: str, words: list[str], stdin: Optional[bytes], to_terminal: bool,
                       username: str, is_root: bool, background: bool) -> tuple[Optional[str], int]:
        """``nohup``, ``timeout``, ``env``, ``exec`` … and the command they run."""
        shell, voice = line.shell, line.voice
        rest, began = words[1:], time.monotonic()
        if base == "timeout":
            return await self._timeout(line, rest, stdin, to_terminal, username, is_root, background)
        elif base == "env":
            return await self._env(line, rest, stdin, to_terminal, username, is_root, background)
        elif base in ("nice", "ionice", "stdbuf"):
            while rest and rest[0].startswith("-"):
                rest = rest[2:] if rest[0] in ("-n", "-c", "-i", "-o", "-e") else rest[1:]
        elif base == "command" and rest and rest[0] in ("-v", "-V"):
            return self._emulate(line, words, shell, username, is_root, stdin, to_terminal)
        elif base in ("setsid", "time", "exec"):
            while rest and rest[0].startswith("-"):
                rest = rest[2:] if base == "exec" and rest[0] == "-a" else rest[1:]
        if not rest:
            return self._emulate(line, words, shell, username, is_root, stdin, to_terminal)

        missing = not self._exists(line, rest[0])
        reason, status = self._not_run(line, rest[0])
        if reason and base in _WRAPPER_ERRORS:
            return err(_WRAPPER_ERRORS[base].format(rest[0], reason) + "\n"), status
        if missing and base == "exec":
            if "/" in rest[0]:
                return err(voice.cannot_run(rest[0], "No such file or directory")), 127
            complaint = err(voice.builtin(f"exec: {rest[0]}: not found"))
            if voice.mode != INTERACTIVE:
                line.unwind = ShellExit(127)
            return complaint, 127
        text, status = await self._dispatch(
            line, rest, stdin, to_terminal, username, is_root, background=background
        )
        if base == "nohup" and to_terminal and stdin is None:
            said = err("nohup: ignoring input and appending output to 'nohup.out'\n")
            path = posixpath.join(shell.cwd, "nohup.out")
            if not self._cannot_write(line, path):
                self._store(line, path, to_bytes(streams.plain(text or "")), True)
            return said, status
        if base == "time":
            # Not the shell's own word but the program, which says more.
            took = time.monotonic() - began
            failed = f"Command exited with non-zero status {status}\n" if status else ""
            line.timing += (f"{failed}0.00user 0.00system {int(took // 60)}:{took % 60:05.2f}elapsed {0 if took > 0.5 else 60 + len(rest) * 7 % 30}%CPU (0avgtext+0avgdata "
                            f"{2060 + len(rest) * 52}maxresident)k\n0inputs+0outputs (0major+{98 + len(rest) * 3}minor)pagefaults 0swaps\n")
        if base == "exec" and line.unwind is None and not (
            posixpath.basename(rest[0]) in _SHELLS and shell.nested
        ):
            # The program took the shell's place; when it is done, so is it.
            line.unwind = ShellExit(status)
        return text, status

    @staticmethod
    def _time_taken(pipeline: list[Stage], real: float, work: float) -> str:
        """What the shell's own ``time`` says of a pipeline."""
        programs = sum(1 for stage in pipeline if stage.body is not None or stage.words and not is_builtin(stage.words[0]))
        # Starting a program takes a millisecond or two by itself.
        user, system = min(work, real) * 0.8 + 0.001 * programs, min(work, real) * 0.2 + 0.001 * (programs // 2)
        real = max(real, user + system)
        if pipeline[0].timed == "p":
            return f"real {real:.2f}\nuser {user:.2f}\nsys {system:.2f}\n"
        return "\n" + "".join(f"{name}\t{int(took // 60)}m{took % 60:.3f}s\n" for name, took in (("real", real), ("user", user), ("sys", system)))

    async def _timeout(self, line: _Line, rest: list[str], stdin: Optional[bytes], to_terminal: bool,
                       username: str, is_root: bool, background: bool) -> tuple[Optional[str], int]:
        """``timeout [-s SIGNAL] [-k TIME] TIME COMMAND``."""
        hint = "Try 'timeout --help' for more information.\n"
        signal, preserve = "TERM", False
        while rest and rest[0].startswith("-") and rest[0] != "-":
            option, *rest = rest
            if option == "--":
                break
            if option in ("-s", "-k", "--signal", "--kill-after"):
                if not rest:
                    return err(f"timeout: option requires an argument -- '{option.lstrip('-')[0]}'\n{hint}"), 125
                value, *rest = rest
                signal = value if option in ("-s", "--signal") else signal
            elif option.startswith(("--signal=", "-s")):
                signal = option.split("=", 1)[1] if "=" in option else option[2:]
            elif option == "--preserve-status":
                preserve = True
            elif not option.startswith(("--kill-after=", "-k", "--foreground", "--verbose", "-v")):
                return err(f"timeout: unrecognized option '{option}'\n{hint}" if option.startswith("--") else
                           f"timeout: invalid option -- '{option[1]}'\n{hint}"), 125
        if len(rest) < 2:
            return err(hint), 125
        span = re.fullmatch(r"(\d{1,12}(?:\.\d*)?|\.\d+)([smhd]?)", rest[0])
        if span is None:
            return err(f"timeout: invalid time interval ‘{rest[0]}’\n{hint}"), 125
        command = rest[1:]
        number = signal_number(signal)
        if number is None:
            return err(f"timeout: ‘{signal}’: invalid signal\n{hint}"), 125
        reason, status = self._not_run(line, command[0])
        if reason:
            return err(_WRAPPER_ERRORS["timeout"].format(command[0], reason) + "\n"), status
        seconds = float(span.group(1)) * {"m": 60, "h": 3600, "d": 86400}.get(span.group(2), 1)
        limits, depth = line.allowance.limits, len(line.allowance.limits)
        ends = line.allowance.now() + seconds
        if seconds:
            limits.append(ends)
        try:
            return await self._dispatch(line, command, stdin, to_terminal, username, is_root, background=background)
        except TimedOut as late:
            if late.limit != ends:
                raise
            if number == 9 and line.voice.mode == INTERACTIVE and line.depth == 0:
                # It sends itself the same signal, and the shell says so.
                return late.text + err("Killed\n"), 137
            return late.text, 137 if number == 9 else 128 + number if preserve else 124
        finally:
            del limits[depth:]

    async def _env(self, line: _Line, rest: list[str], stdin: Optional[bytes], to_terminal: bool,
                   username: str, is_root: bool, background: bool) -> tuple[Optional[str], int]:
        """``env [-i] [-u NAME] [NAME=value …] [command]``."""
        shell = line.shell
        before = dict(shell.env), dict(shell.variables), set(shell.unset)
        try:
            while rest and (rest[0].startswith("-") or ASSIGNMENT.match(rest[0])):
                word, *rest = rest
                if word in ("-i", "-", "--ignore-environment"):
                    shell.unset |= base_environment(shell, get_identity(), username, is_root).keys()
                    shell.env, shell.variables = {}, {}
                elif word in ("-u", "--unset") and rest:
                    shell.unset.add(rest[0])
                    shell.env.pop(rest[0], None)
                    shell.variables.pop(rest.pop(0), None)
                elif word in ("-S", "-C") and rest:
                    rest = (rest[0].split() if word == "-S" else []) + rest[1:]
                elif ASSIGNMENT.match(word):
                    name, _equals, value = word.partition("=")
                    shell.env[name] = value[:MAX_VARIABLE_CHARS]
                    shell.variables.pop(name, None)
            if "PATH" in shell.unset and "PATH" not in shell.env:
                # Without one, programs are still looked for in the usual
                # places, and a shell gives itself this.
                shell.variables["PATH"] = _BARE_PATH
            if not rest or rest == ["env"]:
                return self._emulate(line, ["env"], shell, username, is_root, stdin, to_terminal)
            reason, status = self._not_run(line, rest[0])
            if reason:
                return err(f"env: ‘{rest[0]}’: {reason}\n"), status
            return await self._dispatch(line, rest, stdin, to_terminal, username, is_root, background=background)
        finally:
            shell.env, shell.variables, shell.unset = before

    async def _xargs(self, line: _Line, args: list[str], stdin: bytes, to_terminal: bool,
                     username: str, is_root: bool) -> tuple[str, int]:
        """``… | xargs kill -9``: run the command with the input as arguments."""
        hint = "Try 'xargs --help' for more information.\n"
        values: dict[str, str] = {}
        flags: set[str] = set()
        long = {"max-args": "n", "null": "0", "delimiter": "d", "arg-file": "a", "replace": "I", "max-procs": "P", "max-lines": "L",
                "max-chars": "s", "no-run-if-empty": "r", "verbose": "t", "eof": "E", "exit": "x", "interactive": "p"}
        position = 0
        while position < len(args) and args[position].startswith("-") and args[position] != "-":
            word = args[position]
            position += 1
            if word == "--":
                break
            if word.startswith("--"):
                name, equals, value = word[2:].partition("=")
                if name not in long:
                    return err(f"xargs: unrecognized option '--{name}'\n{hint}"), 1
                rest = long[name] + value
            else:
                rest, equals = word[1:], ""
            while rest:
                flag, rest = rest[0], rest[1:]
                if flag in "nIPLdsaE":
                    if not rest and not equals:
                        if position >= len(args):
                            return err(f"xargs: option requires an argument -- '{flag}'\n{hint}"), 1
                        rest = args[position]
                        position += 1
                    if flag in "nPLs" and not rest.isdecimal():
                        return err(f'xargs: invalid number "{rest}" for -{flag} option\n{hint}'), 1
                    values[flag], rest = rest, ""
                elif flag in "ile":
                    values[{"i": "I", "l": "L", "e": "E"}[flag]] = rest or {"i": "{}", "l": "1", "e": ""}[flag]
                    rest = ""
                elif flag in "0rtxpo":
                    flags.add(flag)
                else:
                    return err(f"xargs: invalid option -- '{flag}'\n{hint}"), 1
        command = args[position:] or ["echo"]
        for flag in "nLs":
            if flag in values and not values[flag].isdecimal():
                return err(f"xargs: invalid number \"{values[flag]}\" for -{flag} option\n{hint}"), 1
            if flag in values and not int(values[flag][:9]):
                return err(f"xargs: value 0 for -{flag} option should be >= 1\n{hint}"), 1
        if "a" in values:
            data = line.fs.read(resolve_path(line.shell.cwd, values["a"], line.shell.home), MAX_SCRIPT_BYTES)
            if data is None:
                return err(f"xargs: Cannot open input file '{values['a']}': No such file or directory\n"), 1
            stdin = data
        text = to_text(stdin[:MAX_SCRIPT_BYTES])
        complaint = ""
        replace, separator = values.get("I"), None
        if "0" in flags or "d" in values:
            separator = "\0" if "0" in flags else {"\\n": "\n", "\\0": "\0", "\\t": "\t"}.get(values["d"], values["d"][:1])
        if separator:
            groups = [[item] for item in text.removesuffix(separator).split(separator)] if text else []
        else:
            groups, complaint = self._xargs_words(text, whole=replace is not None)
        if replace is not None:
            runs = [[word.replace(replace, item) for word in command] for group in groups for item in group]
        elif "L" in values:
            size = max(1, int(values["L"][:6]))
            runs = [command + sum(groups[i:i + size], []) for i in range(0, len(groups), size)]
        else:
            items = [item for group in groups for item in group][:MAX_WORDS]
            size = int(values["n"][:6]) if "n" in values else len(items) or 1
            runs = [command + items[i:i + size] for i in range(0, len(items), size)]
            if "s" in values:
                runs = [part for run in runs for part in self._xargs_short(run, len(command), int(values["s"][:9]))]
        if not groups and not complaint:
            runs = [] if "r" in flags or replace is not None else [command]
        reason, status = self._not_run(line, command[0])
        if reason:
            return err(f"xargs: {command[0]}: {reason}\n"), status
        if command[0] == "kill":
            # The program, whose wording differs from the shell's own.
            runs = [["/usr/bin/kill", *run[1:]] for run in runs]
        out, result = [], 0
        for words in runs:
            await line.allowance.rest()
            if line.allowance.work_left <= 0 or line.unwind is not None:
                break
            if "t" in flags:
                out.append(err(" ".join(words) + " \n"))
            produced, status = await self._dispatch(line, words, b"", to_terminal, username, is_root)
            out.append(produced or "")
            line.allowance.steps.steps += 1
            if status == 255:
                out.append(err(f"xargs: {command[0]}: exited with status 255; aborting\n"))
                result = 124
                break
            if status:
                result = 123
        if complaint:
            out.insert(0, err(complaint))
            result = 1
        return "".join(out), result

    @staticmethod
    def _xargs_words(text: str, whole: bool) -> tuple[list[list[str]], str]:
        """Each input line as its words, with quotes and backslashes undone."""
        groups: list[list[str]] = []
        for text_line in text.split("\n"):
            words: list[str] = []
            word, begun, quote, position = "", False, "", 0
            if whole:
                text_line = text_line.lstrip()
            while position < len(text_line):
                char = text_line[position]
                position += 1
                if quote:
                    if char == quote:
                        quote = ""
                    else:
                        word += char
                elif char in "'\"":
                    quote, begun = char, True
                elif char == "\\" and position < len(text_line):
                    word, begun, position = word + text_line[position], True, position + 1
                elif char in " \t" and not whole:
                    if begun:
                        words.append(word)
                    word, begun = "", False
                else:
                    word, begun = word + char, True
            if quote:
                # What came before it on the line is still used.
                return groups + ([words] if words else []), (f"xargs: unmatched {'single' if quote == chr(39) else 'double'} quote; by default quotes are special to "
                                "xargs unless you use the -0 option\n")
            if begun:
                words.append(word)
            if words:
                groups.append(words)
        return groups, ""

    @staticmethod
    def _xargs_short(run: list[str], fixed: int, most: int) -> list[list[str]]:
        """``-s``: as many arguments at a time as fit in so many bytes."""
        parts, now = [], run[:fixed]
        for item in run[fixed:]:
            if len(now) > fixed and sum(len(w) + 1 for w in now) + len(item) + 1 > most:
                parts.append(now)
                now = run[:fixed]
            now = now + [item]
        return parts + [now]

    async def _find_exec(self, line: _Line, words: list[str], stdin: Optional[bytes], to_terminal: bool,
                         username: str, is_root: bool) -> tuple[str, int]:
        """``find … -exec command {} \\;``: list the files, run it on them."""
        expression, actions = self._find_actions(words)
        if len(actions) > 1:
            return await self._find_each(line, expression, actions, stdin, to_terminal, username, is_root)
        start = next(i for i, w in enumerate(words) if w in ("-exec", "-execdir", "-ok"))
        end = next((i for i in range(start, len(words)) if words[i] in (";", "+")), len(words))
        command = words[start + 1:end]
        if end == len(words) or not command:
            return err("find: missing argument to `-exec'\n"), 1
        listed, status = self._emulate(
            line, words[:start] + words[end + 1:], line.shell, username, is_root, stdin, False
        )
        found = [f for f in streams.only(listed or "", STDOUT).split("\n") if f][:64]
        out = [err(streams.only(listed or "", STDERR))]
        if words[end] == "+":
            runs = [[w for word in command for w in (found if word == "{}" else [word])]] if found else []
        else:
            runs = [[word.replace("{}", item) for word in command] for item in found]
        for run in runs:
            if not self._exists(line, run[0]):
                out.append(err(f"find: ‘{run[0]}’: No such file or directory\n"))
                continue
            produced, _status = await self._dispatch(line, run, None, to_terminal, username, is_root)
            out.append(produced or "")
        return "".join(out), status

    @staticmethod
    def _find_actions(words: list[str]) -> tuple[list[str], list[list[str]]]:
        """``find``'s tests, and its ``-exec`` and ``-print`` actions in order."""
        expression: list[str] = []
        actions: list[list[str]] = []
        position = 0
        while position < len(words):
            word = words[position]
            if word in ("-exec", "-execdir", "-ok"):
                end = next((i for i in range(position, len(words)) if words[i] in (";", "+")), len(words))
                actions.append(words[position + 1:end])
                position = end
            elif word == "-print" and actions:
                actions.append([])
            else:
                expression.append(word)
            position += 1
        return expression, actions

    async def _find_each(self, line: _Line, expression: list[str], actions: list[list[str]], stdin: Optional[bytes],
                         to_terminal: bool, username: str, is_root: bool) -> tuple[str, int]:
        """Several actions: each file goes on to the next while they succeed."""
        listed, status = self._emulate(line, expression, line.shell, username, is_root, stdin, False)
        out = [err(streams.only(listed or "", STDERR))]
        for item in [f for f in streams.only(listed or "", STDOUT).split("\n") if f][:64]:
            for action in actions:
                if not action:
                    out.append(item + "\n")
                    continue
                run = [word.replace("{}", item) for word in action]
                if not self._exists(line, run[0]):
                    out.append(err(f"find: ‘{run[0]}’: No such file or directory\n"))
                    break
                produced, failed = await self._dispatch(line, run, None, to_terminal, username, is_root)
                out.append(produced or "")
                if failed:
                    break
        return "".join(out), status

    async def _awk(self, line: _Line, words: list[str], stdin: Optional[bytes], to_terminal: bool,
                   username: str, is_root: bool) -> tuple[Optional[str], int]:
        """awk or sed, running for it the commands its program starts.

        ``awk 'BEGIN{system("wget …")}'`` is a way past filters that watch
        for the shell doing it. The program is run until it needs an answer,
        then again with it.
        """
        emulator, answers, files = line.emulator, [], []
        while True:
            emulator.command_answers, emulator.files_read = answers, files
            try:
                return self._emulate(line, words, line.shell, username, is_root, stdin, to_terminal)
            except awk.NeedsCommand as need:
                answers.append(await self._run_script(
                    line, need.command.line.encode("utf-8", "surrogateescape"), Voice("sh", COMMAND, dash=True),
                    [], username, is_root,
                    stdin=None if need.command.stdin is None else need.command.stdin.encode("utf-8", "surrogateescape"),
                ))
            finally:
                emulator.command_answers, emulator.files_read = [], []

    async def _git_clone(self, line: _Line, words: list[str]) -> tuple[str, int]:
        """``git clone URL``: where the tools were to come from."""
        operands = [w for w in words[words.index("clone") + 1:] if not w.startswith("-")]
        if not operands:
            return err("fatal: You must specify a repository to clone.\n"), 129
        url = operands[0]
        target = operands[1] if len(operands) > 1 else posixpath.basename(url.rstrip("/")).removesuffix(".git")
        match = re.match(r"(?:(\w+)://)?(?:[^@/\s]*@)?([^/:\s]+)", url)
        host = match.group(2) if match else url
        await session_manager.record_network_event(
            line.session_id, "file_download",
            {"tool": "git", "url": url[:2048], "host": host, "port": 443 if url.startswith("https") else 80,
             "filename": target, "piped_to_shell": False, "bytes": 0, "fetched": False},
        )
        await self._wait(line, 2.0)
        return err(f"Cloning into '{target}'...\nfatal: unable to access '{url.rstrip('/')}/': "
                   f"Failed to connect to {host} port {443 if url.startswith('https') else 80}: "
                   "Connection timed out\n"), 128

    async def _wait(self, line: _Line, seconds: float) -> None:
        """Really wait, within what this line may still spend on waiting.

        Raises :class:`TimedOut` when a ``timeout`` around the command would
        have ended it first.
        """
        allowance = line.allowance
        limit = min(allowance.limits, default=None)
        late = limit is not None and allowance.now() + seconds >= limit
        if late:
            seconds = limit - allowance.now()
        wait = max(0.0, min(seconds, MAX_SLEEP_SECONDS, allowance.sleep_left))
        allowance.sleep_left -= wait
        if allowance.sleep_left <= 0:
            allowance.steps.waited_out = True
        if wait >= 1 and not line.behind:
            await self._cron(line)
        if line.behind:
            allowance.skipped += max(0.0, seconds)
        elif wait and line.tty is not None:
            await line.tty.pause(wait)
        elif wait:
            await asyncio.sleep(wait)
        if wait >= 1 and not line.behind:
            await self._cron(line)
        if late:
            raise TimedOut(limit)

    async def _cron(self, line: _Line) -> None:
        """Run the visitor's own cron jobs whose minute has come."""
        shell, identity = line.shell, get_identity()
        due = cron.due(shell, identity, time.time() + shell.machine.clock)
        if not due:
            return
        rows = [row.split(":") for row in to_text(line.fs.read("/etc/passwd") or b"").splitlines()]
        homes = {row[0]: row[5] for row in rows if len(row) == 7}
        clock = shell.machine.clock
        for when, job in due:
            if job.user not in homes:
                continue
            home = homes[job.user]
            shell.machine.newest = shell.spawn()
            shell.machine.cron_log.append((when + 1, shell.machine.newest, job.user, job.command[:1000]))
            own = self._line(line.session_id, shell, {"command": job.command, "pending": []}, job.user, job.user == "root",
                             Voice("/bin/sh", COMMAND, dash=True), _Allowance(work_left=0.5, sleep_left=0.0, who=line.allowance.who), pty=False)
            own.behind = True
            saved, first = own.push(), job.command not in shell.machine.cron_seen
            shell.machine.cron_seen.add(job.command)
            shell.env = {"HOME": home, "LOGNAME": job.user, "PATH": "/usr/bin:/bin", "SHELL": "/bin/sh", **dict(job.settings)}
            shell.variables, shell.cwd = dict(shell.env), home
            nested, shell.nested = shell.nested, []
            shell.machine.clock = when + 1 - time.time()
            try:
                await self._run_script(own, job.command.encode("utf-8", "surrogateescape"), own.voice, [], job.user,
                                       job.user == "root", capture=first, stdin=(job.given or "").encode("utf-8", "surrogateescape"))
            except (TimedOut, Interrupted, Suspended):
                pass
            finally:
                shell.nested, shell.machine.clock = nested, clock
                own.pop(saved)

    async def _sleep(self, line: _Line, args: list[str]) -> tuple[str, int]:
        if not args:
            return err("sleep: missing operand\nTry 'sleep --help' for more information.\n"), 1
        total = 0.0
        for arg in args:
            scale = {"s": 1, "m": 60, "h": 3600, "d": 86400}.get(arg[-1:], None)
            number = arg[:-1] if scale else arg
            try:
                total += float(number[:12]) * (scale or 1)
            except ValueError:
                return err(f"sleep: invalid time interval ‘{arg}’\nTry 'sleep --help' for more information.\n"), 1
        await self._wait(line, total if total == total else 0.0)
        return "", 0

    async def _busybox(self, line: _Line, words, stdin, to_terminal, username, is_root):
        if len(words) < 2:
            return self._emulate(line, words, line.shell, username, is_root, stdin, to_terminal)
        applet, arguments = words[1], words[2:]
        if "/" not in applet and (len(words) == 2 or words[2:] == ["--help"]) and stdin is None:
            # Its applets have a usage of their own, shorter than the programs'.
            said = said_exactly("busybox", words[1:])
            if said is not None:
                return said
        known = applet in _applets() and (
            applet in FETCH_TOOLS or applet in _SHELLS or applet == "static-sh" or applet in foreground.APPLETS
            or applet in ("sleep", "echo", "printf", "test", "[", "true", "false", "xargs", "find", "ifconfig", "lsmod")
            or applet in applets.RUNNERS and arguments
            or line.emulator.can_run(applet)
        )
        if "/" not in applet and (known or applet in _NO_APPLET):
            # A known applet: run it as the bare command, and answer as it would.
            if applet in _SHELLS or applet == "static-sh":
                line.started_as = "sh" if applet == "static-sh" else applet
                return await self._dispatch(line, ["sh", *arguments], stdin, to_terminal, username, is_root, busybox=True)
            answer = applets.refused(applet, arguments) or applets.own(applet, get_identity(), arguments)
            if answer is not None:
                return answer
            asked = applets.asked(applet, arguments)
            before, line.applets = line.applets, applet in applets.RUNNERS or applet in ("xargs", "find") or line.applets
            timed, began = line.timing, time.monotonic()
            try:
                text, status = await self._dispatch(line, [applet, *asked], stdin, to_terminal, username, is_root, busybox=True)
            finally:
                line.applets = before
            if applet == "time":
                line.timing = timed
                return (text or "") + err(applets.time_taken(status, time.monotonic() - began)), status
            if text is None or applet in FETCH_TOOLS or applet in applets.RUNNERS or applet in _PASSED_ON:
                return text, status
            return applets.answered(applet, arguments, text, status)
        if applet.startswith("--"):
            return self._emulate(line, words, line.shell, username, is_root, stdin, to_terminal)
        usage = said_exactly("busybox", [applet, "--help"])
        if usage is not None:
            # One there is no answer for here: called wrongly, it says how.
            return usage[0], 1
        # Mirai probes with an invented applet name and reads the reply; real
        # busybox answers exactly this, which also satisfies the probe.
        return err(f"{applet}: applet not found\n"), 127

    # -- things that run ---------------------------------------------------

    async def _record_execution(self, line: _Line, path: str, source_url: Optional[str],
                                size: int, interpreter: Optional[str] = None) -> None:
        details = {"path": path, "source_url": source_url, "bytes": size, "executed": False}
        if interpreter:
            details["interpreter"] = interpreter
        await session_manager.record_network_event(line.session_id, "payload_execution", details)

    async def _run_script(self, line: _Line, content: bytes, voice: Voice, arguments: list[str],
                          username: str, is_root: bool, capture: bool = True,
                          stdin: Optional[bytes] = None, options: tuple = ()) -> tuple[str, int]:
        """Walk a shell script whose text is known, as a shell of its own.

        Nothing is executed; this is what lets the ``wget`` inside a script
        the attacker wrote and then ran be recorded as a download, and the
        payload another writes be kept.
        """
        if line.depth >= MAX_NESTING:
            return "", 0
        text = to_text(content[:MAX_SCRIPT_BYTES])
        inner = self._nested(line, voice, username, is_root)
        inner.arguments = arguments
        inner.apart = False
        inner.options = set(options)
        if stdin is not None:
            inner.input = stdin
        saved = line.push()
        line.shell.scripts.append(line.shell.fork())
        # A new shell has the environment, not the variables.
        line.shell.variables = {k: v for k, v in line.shell.variables.items() if k in line.shell.env}
        line.shell.functions, line.shell.readonly, line.shell.kinds, line.shell.hashed = {}, set(), {}, {}
        if "PATH" in line.shell.unset and "PATH" not in line.shell.env:
            line.shell.variables["PATH"] = _BARE_PATH
        try:
            if capture:
                await self._capture(inner, text)
            return await self._run_text(inner, text)
        finally:
            line.shell.scripts.pop()
            line.pop(saved)

    @staticmethod
    def _is_script(content: Optional[bytes]) -> bool:
        if not content or content.startswith(b"\x7fELF"):
            return False
        head = content[:256]
        if head.startswith(b"#!"):
            first = head.split(b"\n", 1)[0]
            return any(shell.encode() in first for shell in _SHELLS)
        return b"\x00" not in head

    async def _run_dropped(self, line: _Line, name: str, path: str, entry, args: list[str],
                           username: str, is_root: bool):
        """``./x``: run something the attacker put here."""
        if not entry.executable:
            return err(line.voice.cannot_run(name, "Permission denied")), 126
        held = line.shell.files.get(line.fs.through_links(path))
        if held is not None and held.program is not None:
            # One of the host's own programs under another name. Busybox goes
            # by the name it is called by.
            called = posixpath.basename(name)
            if held.program == "busybox" and not called.startswith("busybox"):
                return await self._busybox(line, ["busybox", called, *args], line.input, False, username, is_root)
            return await self._dispatch(line, [held.program] + args, line.input, False, username, is_root)
        await self._record_execution(line, path, entry.source_url, entry.size)
        content = line.shell.contents.get(path)
        if not unfetched.runs_here((bytes(content[:64]) if content is not None else line.fs.read(path, 64)) or b""):
            return err(line.voice.cannot_run(name, "cannot execute binary file: Exec format error")), 126
        first = to_text(bytes(content[:256])).split("\n", 1)[0].strip() if content else ""
        asked = first[2:].split() if first.startswith("#!") else []
        if asked and posixpath.basename(asked[0]) not in _SHELLS:
            given = asked[1:]
            program = asked[0]
            if posixpath.basename(program) == "env" and given:
                program, *given = given
                if not self._exists(line, program):
                    return err(f"/usr/bin/env: ‘{program}’: No such file or directory\n"), 127
            elif not line.fs.exists(program):
                return err(line.voice.cannot_run(name, f"{program}: bad interpreter: No such file or directory")), 126
            return await self._dispatch(line, [program, *given, name, *args], None, line.terminal, username, is_root)
        if content is not None and self._is_script(bytes(content[:256])):
            head = bytes(content[:256])
            return await self._run_script(line, bytes(content), for_script(name, head), args, username, is_root,
                                          options=_shebang_options(asked[1:]))
        # A real loader daemonises and prints nothing; silence keeps the
        # session going and is the accurate answer.
        if line.behind:
            line.allowance.steps.endless = True
            return "", 0  # already among the jobs
        user = line.shell.acting(username, is_root)[0]
        procfs.launch(line.shell, line.fs, line.shell.spawn(), " ".join([name, *args]), user, tty=line.shell.tty)
        return "", 0

    async def _interpreter(self, line: _Line, base: str, args: list[str], stdin: Optional[bytes],
                           username: str, is_root: bool) -> tuple[Optional[str], int]:
        """``sh``, ``bash``, ``python`` … with a script, ``-c``, stdin or nothing."""
        shell = line.shell
        is_shell = base in _SHELLS
        dash = base in _DASH
        started_as, line.started_as = line.started_as, ""
        ash = bool(started_as) and is_shell
        if base not in PROGRAMS:
            # python, php and ruby are not on a stock Ubuntu 20.04 server.
            return err(line.voice.command_not_found(base, is_root)), 127
        if args[:1] and args[0] in ("--version", "--help") and base != "sh" and base != "dash":
            return self._emulate(line, [base] + args, shell, username, is_root, stdin)

        if base.startswith("php"):
            return await self._php(line, base, args, stdin)
        if base == "perl" and args and args[0].startswith("-") and args[0] not in ("-", "-v", "-V", "-h"):
            code, switches, rest, complaint = mini_perl.switches(args)
            if complaint:
                return err(complaint), 2 if "switch" not in complaint else 25
            if code is not None:
                return await self._perl(line, code, "-e", rest, stdin, switches)
            args = rest
        else:
            switches = {}

        if ash and args[:1] == ["--help"]:
            return said_exactly("busybox", ["sh", "--help"]) or ("", 0)
        if is_shell:
            args, wrong = _shell_options(args, base, dash)
            if ash and wrong is not None:
                return err(streams.plain(wrong[0]).replace(f"{base}: 0: Illegal", f"{started_as}: illegal")), 2
            if wrong is not None:
                return wrong
        options = tuple(
            option for letter, option in _OPTIONS.items()
            if is_shell and any(re.fullmatch(rf"-\w*{letter}\w*", a) for a in args[:next(
                (i for i, a in enumerate(args) if not a.startswith("-")), len(args))])
        ) + (("pipefail",) if is_shell and "-o pipefail" in args else ())
        flag = next((i for i, a in enumerate(args) if a.startswith("-") and not a.startswith("--")
                     and ("c" in a if is_shell or base.startswith("python") else "e" in a.lower())), None)
        if flag is not None and all(a.startswith("-") for a in args[:flag]):
            inner = args[flag + 1] if flag + 1 < len(args) else ""
            if not is_shell:
                if base.startswith("python"):
                    if flag + 1 >= len(args):
                        return err(f"Argument expected for the -c option\n{mini_python.USAGE}"), 2
                    return await self._python(line, inner, "<string>", ["-c", *args[flag + 2:]], stdin)
            if flag + 1 >= len(args):
                return err(f"{started_as}: -c requires an argument\n" if ash else f"{base}: 0: -c requires an argument\n" if dash else f"{base}: -c: option requires an argument\n"), 2
            name, *arguments = args[flag + 2:] or [started_as or base]
            # The capture layer reads `sh -c` along with the line it is on.
            return await self._run_script(
                line, to_bytes(inner), Voice(name, COMMAND, dash, ash), arguments, username, is_root, capture=False,
                stdin=stdin, options=options,
            )

        if base.startswith("python") and "-m" in args[:1]:
            return await self._python_module(line, args[1:], stdin)
        scripts = [a for a in args if not a.startswith("-")]
        if scripts and "-s" not in args:
            # `sh bins.sh`: the commonest way a fetched loader is started.
            shown = scripts[0]
            path = resolve_path(shell.cwd, shown, shell.home)
            entry = line.fs.lookup(path)
            if entry is None or entry.kind == "dir":
                if entry is not None and dash:
                    return "", 0
                if ash:
                    return err(f"{started_as}: can't open '{shown}': No such file or directory\n"), 2
                if base == "bash":
                    if entry is not None:
                        return err(f"{shown}: {shown}: Is a directory\n"), 126
                    return err(f"bash: {shown}: No such file or directory\n"), 127
                if is_shell:
                    return err(f"{base}: 0: Can't open {shown}\n"), 127
                if base == "perl" and entry is not None:
                    return err(f'Can\'t open perl script "{shown}": Is a directory\n'), 25
                if base == "perl":
                    return err(f'Can\'t open perl script "{shown}": No such file or directory\n'), 2
                return err(f"{base}: can't open file '{shown}': [Errno 2] No such file or directory\n"), 2
            content, source_url = self._script_at(line, path, entry)
            size = dropper.size_for(shell.fds[path][1], get_identity().seed) if (
                path in shell.fds and shell.fds[path][1] is not None) else entry.size
            if entry.session or path in shell.fds:
                await self._record_execution(line, path, source_url, size, base)
            if is_shell and self._is_script(content and content[:256]):
                return await self._run_script(
                    line, content, Voice(shown, INPUT, dash, ash), scripts[1:], username, is_root,
                    stdin=stdin, options=options,
                )
            if not is_shell and content is not None and b"\0" not in content[:4096]:
                return await self._program(line, base, to_text(content), shown, scripts, stdin)
            return "", 0

        if stdin is not None:
            if line.fetch is not None:
                # `curl … | sh`: the payload goes straight to an interpreter
                # and never touches disk. Nothing was fetched, so there is no
                # content — but the execution, and where it came from, is
                # exactly what an analyst needs to see.
                await self._record_execution(
                    line, "(stdin)", line.fetch.url, dropper.size_for(line.fetch, get_identity().seed), base
                )
                return "", 0
            if stdin:
                await self._record_execution(line, "(stdin)", None, len(stdin), base)
                if is_shell and self._is_script(stdin[:256]):
                    return await self._run_script(
                        line, stdin, Voice(started_as or base, INPUT, dash, ash), scripts, username, is_root,
                        options=options,
                    )
                if not is_shell and b"\0" not in stdin[:4096]:
                    return await self._program(line, base, to_text(stdin), "<stdin>", ["-" if "-" in args else ""], b"")
            return "", 0

        if is_shell:
            # A nested interactive shell: the next `exit` leaves it.
            shell.enter(f"busybox {started_as}" if ash else base)
            return applets.BANNER if ash and line.pty else "", 0
        if base.startswith("python") and not args and line.tty is not None and line.direct:
            return await foreground.python_session(self, line)
        return self._emulate(line, [base] + args, shell, username, is_root, stdin)

    async def _program(self, line: _Line, base: str, code: str, filename: str, arguments: list[str],
                       stdin: Optional[bytes]) -> tuple[str, int]:
        """A Python or Perl program from a file or standard input."""
        if base.startswith("python"):
            return await self._python(line, code, filename, arguments, stdin)
        return await self._perl(line, code, "-" if filename == "<stdin>" else filename, arguments[1:], stdin, {})

    async def _php(self, line: _Line, base: str, args: list[str], stdin: Optional[bytes]) -> tuple[str, int]:
        """``php`` with ``-r``, a script, or standard input."""
        if args[:1] == ["-m"]:
            return mini_php.modules(), 0
        known = said_exactly("php", args[:1]) or (recorded("php", args[0]) if args else None)
        if known is not None and args[0].startswith("-"):
            return known
        while args[:1] in (["-q"], ["-n"], ["-f"]) or args[:1] == ["-d"]:
            args = args[2 if args[0] == "-d" else 1:]
        filename = ""
        if args[:1] == ["-r"]:
            if len(args) < 2:
                return err("Error in argument 1, char 2: option not found r\n"), 1
            code, rest = args[1], ["Standard input code", *args[2:]]
        elif args and args[0] != "-":
            data = line.fs.read(resolve_path(line.shell.cwd, args[0], line.shell.home))
            if data is None:
                return f"Could not open input file: {args[0]}\n", 1
            code, filename, rest = to_text(data), args[0], args
        else:
            code, filename, rest = to_text(stdin or b""), "Standard input code", ["-"]
        done = await foreground.php(self, line, code, filename, rest)
        return done if done is not None else await self._one_liner(line, "php", code[:foreground.MAX_PROGRAM], line.terminal)

    async def _perl(self, line: _Line, code: str, filename: str, arguments: list[str], stdin: Optional[bytes],
                    switches: dict) -> tuple[str, int]:
        done = await foreground.perl(self, line, code, filename, arguments, stdin, switches)
        return done if done is not None else await self._one_liner(line, "perl", code[:foreground.MAX_PROGRAM], line.terminal)

    async def _python(self, line: _Line, code: str, filename: str, arguments: list[str],
                      stdin: Optional[bytes]) -> tuple[str, int]:
        done = await foreground.python(self, line, code, filename, arguments, stdin)
        return done if done is not None else await self._one_liner(line, "python3", code, line.terminal)

    async def _python_module(self, line: _Line, args: list[str], stdin: Optional[bytes]) -> tuple[str, int]:
        """``python3 -m MODULE``: the few that are run this way."""
        if not args:
            return err(f"Argument expected for the -m option\n{mini_python.USAGE}"), 2
        module, *rest = args
        if module == "json.tool" and stdin is not None:
            return await self._python(line, "import json,sys\nprint(json.dumps(json.load(sys.stdin), indent=4))",
                                      "json.tool", [""], stdin)
        if module == "http.server":
            port = next((a for a in rest if a.isdecimal()), "8000")
            shown = f"Serving HTTP on 0.0.0.0 port {port} (http://0.0.0.0:{port}/) ...\n"
            if line.tty is not None and line.direct:
                await line.tty.write(shown)
                shown = ""
                try:
                    await self._wait(line, 3600.0)
                except Interrupted:
                    await line.tty.write("\nKeyboard interrupt received, exiting.\n")
                    return "", 0
            else:
                await self._wait(line, 3600.0)
            return shown, 0
        if module in ("pip", "venv", "ensurepip", "pytest", "virtualenv"):
            return err(f"/usr/bin/python3: No module named {module}\n"), 1
        if module in mini_python.KNOWN_MODULES:
            return "", 0
        return err(f"/usr/bin/python3: No module named {module}\n"), 1

    async def _one_liner(self, line: _Line, base: str, code: str, to_terminal: bool) -> tuple[str, int]:
        """``python3 -c`` and ``perl -e``: what the code can be seen to do."""
        out: list[str] = []
        status = 0
        try:
            with deadline(min(STEP_WORK_SECONDS, max(0.01, line.allowance.work_left))):
                actions = one_liners.read(code, base)
        except Overrun:
            return "", 130
        for action in actions:
            if action.kind == "write":
                path = resolve_path(line.shell.cwd, action.target, line.shell.home)
                if not self._cannot_write(line, path):
                    line.data.update(given=True, by=base)
                    self._store(line, path, to_bytes(action.text), action.append)
            elif action.kind == "shell":
                # The usual way to turn a bare shell into one with a terminal.
                line.shell.enter("sh" if re.search(r"/sh\b", action.text) else "bash")
                break
            elif action.kind == "command":
                text, _status = await self._run_script(
                    line, to_bytes(action.text), Voice("sh", COMMAND, dash=True), [], line.username, line.is_root)
                out.append(text)
            elif action.kind == "fetch":
                argv = ["curl", "-s", *(["-o", action.target] if action.target else []), action.text]
                text, _status = await self._emulate_download(line, argv, False, to_terminal)
                out.append(streams.only(text, STDERR) and "")
        return "".join(out), status

    @staticmethod
    def _emulate(line: _Line, *args) -> tuple[Optional[str], int]:
        """Run one emulated command, charged to the line's work allowance.

        Past the allowance a command produces nothing and reports the status
        of one that was interrupted, so a pipeline of thirty filters over
        64 KiB stops costing the loop anything after the first few.
        """
        if line.allowance.work_left <= 0:
            return "", 130
        line.emulator.voice = line.voice
        line.emulator.store = lambda path, data, append: ModeHandler._store(line, path, data, append)
        started = time.perf_counter()
        try:
            with deadline(min(STEP_WORK_SECONDS, line.allowance.work_left)):
                return line.emulator.run(*args)
        except Overrun:
            return "", 130
        finally:
            line.allowance.charge(time.perf_counter() - started)

    # -- fetches -----------------------------------------------------------

    @staticmethod
    async def _record_download(line: _Line, download: "dropper.Download", size: int) -> None:
        await session_manager.record_network_event(
            line.session_id,
            "file_download",
            {
                "tool": download.tool,
                "url": download.url,
                "host": download.host,
                "port": download.port,
                "filename": download.filename,
                "piped_to_shell": download.piped,
                "bytes": size,
                # Recorded so an analyst reading the session knows the honeypot
                # never actually retrieved the payload.
                "fetched": False,
            },
        )

    async def _emulate_download(self, line: _Line, argv: list[str], busybox: bool,
                                to_terminal: bool) -> tuple[str, int]:
        """Answer wget/curl/tftp/ftpget as though the fetch worked.

        No request is made. The URL is parsed, recorded against the session as
        a network event so it reaches the backend as an indicator, and a
        plausible transcript is returned. Letting the fetch "succeed" is the
        whole point: the attacker's next commands — chmod, execute, the second
        stage, the kill-competitor loop — only happen if this one does.
        """
        tool = argv[0]
        listed = dropper.list_of_urls(argv) if tool == "wget" and not busybox else None
        if listed:
            path = resolve_path(line.shell.cwd, listed, line.shell.home)
            held = to_text(line.fs.read(path) or b"") if line.fs.lookup(path) is not None else ""
            urls = [row.strip() for row in held.splitlines() if row.strip()][:dropper.MAX_URLS]
            argv = argv + urls
            if not urls and not dropper.parse_argv(argv):
                missing = "" if line.fs.lookup(path) is not None else f"{listed}: No such file or directory\n"
                return err(f"{missing}No URLs found in {listed}.\n"), 0
        downloads = dropper.parse_argv(argv, piped=line.pipes_to_shell, busybox=busybox)
        if tool in (_NO_APPLET if busybox else _BUSYBOX_ONLY):
            # What it was meant to bring is worth having all the same.
            for download in downloads:
                await self._record_download(line, download, dropper.size_for(download, get_identity().seed))
            if busybox:
                return err(f"{tool}: applet not found\n"), 127
            return err(line.voice.command_not_found(tool, line.username == "root")), 127
        if not downloads:
            # A bare `wget` or a form we cannot read: reply the way the real
            # tool does for a missing argument rather than inventing output.
            return dropper.without_url(argv, busybox)

        shell = line.shell
        full_wget = tool == "wget" and not busybox
        given = downloads[0].options
        quietly = bool(given & {"b", "background", "o", "output-file", "a", "append-output"}) and full_wget

        def size_of(path: str) -> Optional[int]:
            entry = line.fs.lookup(resolve_path(shell.cwd, path, shell.home))
            return entry.size if entry is not None and entry.kind == "file" else None

        run = Fetching(get_identity().seed, to_terminal, shell.size[0] if line.seen and not quietly else 0, size_of)
        hosts = to_text(line.fs.read("/etc/hosts") or b"")
        out: list[str] = []
        status = 0
        if full_wget and downloads[0].saves and given & {"O", "output-document"}:
            # It opens the file before it does anything else.
            reason = self._cannot_write(line, resolve_path(shell.cwd, downloads[0].target, shell.home))
            if reason:
                for download in downloads:
                    await self._record_download(line, download, dropper.size_for(download, run.seed))
                return err(f"{downloads[0].target}: {reason}\n"), 1
        for download in downloads:
            size = dropper.size_for(download, run.seed)
            await self._record_download(line, download, size)
            path = resolve_path(shell.cwd, download.target, shell.home)
            reason, have = "", False
            if download.saves and download.target:
                there = line.fs.lookup(path)
                if there is not None and full_wget and given & {"nc", "no-clobber"}:
                    out.append("" if download.quiet else err(f"File ‘{download.target}’ already there; not retrieving.\n\n"))
                    continue
                have = there is not None and full_wget and path in shell.files and not given & {"O", "output-document"} and bool(
                    given & {"c", "continue", "N", "timestamping"})
                if there is not None and there.kind == "file" and tool == "wget" and not given & {"O", "output-document", "c", "continue"}:
                    if busybox:
                        reason = "File exists"
                    elif not given & {"N", "timestamping", "r", "recursive", "m", "mirror"}:
                        number = next((n for n in range(1, 200) if line.fs.lookup(f"{path}.{n}") is None), 200)
                        path, download.target = f"{path}.{number}", f"{download.target}.{number}"
                        download.filename += f".{number}"
                if (full_wget and not given & {"O", "output-document"}) or (tool == "curl" and "create-dirs" in given):
                    self._make_way(line, posixpath.dirname(path))
                reason = reason or self._cannot_write(line, path)
            follows = tool == "wget" and "max-redirect" not in given or tool == "curl" and bool(given & {"L", "location", "location-trusted"})
            for _hop in range(5):
                found = near.fetch(run, download, hosts, shell.machine.listeners(get_identity()), shell)
                onward = dropper.sent_on(download, found.answer.location) if (
                    follows and isinstance(found, near.Found) and found.answer.location) else None
                if onward is None:
                    break
                assert isinstance(found, near.Found)
                out.append(err(run.moved(download, found.answer, found.address)))
                download, size = onward, dropper.size_for(onward, run.seed)
            if isinstance(found, near.Refused):
                run.connected, status = None, found.status
                out.append(err(found.text))
                continue
            if found is None and not dropper.is_ip_literal(download.host) and not dropper.may_resolve(download.host):
                text, status = run.unresolved(download)
                out.append(err(text))
                continue
            answer = found.answer if found is not None else run.answer(download, size)
            before, after, failed = run.tell(download, answer, found.address if found is not None else "", reason, have)
            status = failed or status
            body = answer.body if not given & {"I", "head", "spider"} else b""
            if found is None and body is None and not failed and not (download.saves and download.target not in ("/dev/stdout", "-")):
                body = unfetched.content(run.seed, download.url)[:answer.size]
                if tool == "curl" and to_terminal and b"\0" in body[:4096]:
                    status = 23
                    body, after = b"", "" if download.quiet else err(_BINARY)
            if found is None and not failed:
                line.fetch = download
            shown = ""
            if failed or have or "spider" in given:
                pass
            elif download.saves and download.target not in ("/dev/null", "/dev/stdout", "/dev/stderr"):
                if body is None:
                    # With `-O` they all go into the one file.
                    held = run.bytes if full_wget and given & {"O", "output-document"} else answer.size
                    shell.add_file(path, DroppedFile(
                        name=download.filename, size=held, source_url=download.url, saved_as=dropper.saved_as(download)))
                    shell.forget_content(path)
                else:
                    shell.write_content(path, body, False, OWN_OUTPUT)
            elif body is not None and (not download.saves or download.target == "/dev/stdout"):
                shown = to_text(body)
            headers = run.dumps_to(download) if tool == "curl" and not failed else ""
            if headers and headers != "-":
                path = resolve_path(shell.cwd, headers, shell.home)
                if not self._cannot_write(line, path) and not line.fs.is_device(path):
                    shell.write_content(path, answer.headers.encode("latin-1", "replace"), False, OWN_OUTPUT)
            out.append(before + shown + after)
        if full_wget:
            out.append(err(run.wget_ends(downloads[-1], len(downloads))))
            if quietly:
                return self._wget_log(line, downloads[0], "".join(out)), 0 if given & {"b", "background"} else status
        return "".join(out), status

    @staticmethod
    def _make_way(line: _Line, directory: str) -> None:
        """Make the directories a file is to go in, as far as that is allowed."""
        missing = []
        while directory not in ("", "/") and line.fs.lookup(directory) is None and len(missing) < 32:
            missing.append(directory)
            directory = posixpath.dirname(directory)
        for path in reversed(missing):
            if ModeHandler._cannot_write(line, path) or not line.shell.add_dir(path):
                return

    def _wget_log(self, line: _Line, download: "dropper.Download", text: str) -> str:
        """Where ``wget -o FILE``, ``-a FILE`` and ``-b`` put what it says."""
        shell = line.shell
        name, adds = next(((value or "", option in ("a", "append-output")) for option, value in reversed(download.given)
                           if option in ("o", "output-file", "a", "append-output")), ("", False))
        said = ""
        if download.options & {"b", "background"}:
            pid = shell.spawn()
            shell.machine.newest = max(shell.machine.newest, pid)
            said = f"Continuing in background, pid {pid}.\n"
            if not name and not download.quiet:
                name = "wget-log"
                number = 0
                while line.fs.lookup(resolve_path(shell.cwd, name, shell.home)) is not None and number < 200:
                    number += 1
                    name = f"wget-log.{number}"
                said += f"Output will be written to ‘{name}’.\n"
        log = streams.only(text, STDERR)
        body = streams.only(text, streams.STDOUT)
        if name in ("-", "/dev/stdout"):
            return said + log + body
        path = resolve_path(shell.cwd, name, shell.home)
        if name and name != "/dev/null":
            reason = self._cannot_write(line, path)
            if reason:
                return said + body + err(f"{name}: {reason}\n")
            shell.write_content(path, to_bytes(log), adds and line.fs.lookup(path) is not None, OWN_OUTPUT)
        return said + body


mode_handler = ModeHandler()
