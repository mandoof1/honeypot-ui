"""A read-only emulation of the commands an SSH visitor runs.

Nothing here executes anything. Each handler returns the text a real command
would have printed, rendered from the session's :class:`HostIdentity` so that
``uname``, ``hostname``, ``free``, ``cat /proc/cpuinfo`` and the shell prompt
all describe one consistent machine, and from the per-session shell state so
that a file the attacker wrote a moment ago is there when they look for it.

The point is to keep the session going. A loader that runs ``uname -m`` to
pick an architecture, or checks ``nproc`` before starting a miner, or reads
``/proc/cpuinfo`` to decide whether the box is worth keeping, stops the moment
it gets ``command not found`` — and the C2 host, the second stage and the
objective go unrecorded. Answering plausibly is what buys the rest of the
transcript.

A handler returns ``(stdout, exit_code)``. Output destined for stderr is
returned in the same string (the SSH channel folds them), but the exit code is
tracked so ``&&`` / ``||`` and ``$?`` behave.

The handlers are split by subject: the filesystem and text tools are in
``commands_files.py``, the machine, its processes and its network in
``commands_system.py``, and the shell's own builtins here. All of them read
the filesystem through one :class:`~honeypot.core.vfs.FsView` and take their
standard input from ``self.stdin``, so a command behaves the same at the head
of a pipeline, in the middle of one, and inside ``$(…)``.
"""

from __future__ import annotations

import posixpath
import random
import re
import time
from datetime import datetime
from typing import Optional

from honeypot.capture import shell_writes
from honeypot.core import canary, sudo
from honeypot.core.colour import colours_for
from honeypot.core.commands_accounts import AccountCommands
from honeypot.core.commands_files import FileCommands
from honeypot.core.commands_host import HostCommands
from honeypot.core.commands_inspect import InspectCommands, moment_of
from honeypot.core.commands_packages import PackageCommands
from honeypot.core.commands_services import ServiceCommands
from honeypot.core.commands_system import SystemCommands
from honeypot.core.identity import HostIdentity
from honeypot.core.options import builtin_help
from honeypot.core.shell_state import OWN_OUTPUT, DroppedFile, ShellState, resolve_path
from honeypot.core.shell_syntax import ARRAY_SEPARATOR, ASSIGNMENT, MAX_VARIABLE_CHARS, elements, glob_match
from honeypot.core.shell_text import function_text
from honeypot.core.shell_voice import INTERACTIVE, Voice
from honeypot.core.streams import err, truncate
from honeypot.core.commands_text import TextCommands
from honeypot.core.textfilters import MAX_LINE_CHARS, MAX_PATTERN_CHARS, RegexBudget, SafePattern
from honeypot.core.program_texts import recorded, said_exactly
from honeypot.core.terminal_modes import stty
from honeypot.core.vfs import PROGRAMS, FsView, too_long

#: Most text one command may return. A real ``cat`` of a large file would
#: send all of it; this sends enough to be convincing and stops, because the
#: alternative is letting ``cat f f f f …`` build gigabytes in memory.
MAX_OUTPUT_CHARS = 4 * 1024 * 1024

#: Shell builtins — ``which x`` fails for these on a real system, ``type`` names them.
_BUILTINS = {"readonly", "typeset", "let", "shift", "return", "break", "continue", "times", "enable",
             "builtin", "bind", "dirs", "disown", "getopts", "hash", "mapfile", "popd", "pushd", "suspend", "cd", "echo", "pwd", "export", "alias", "unalias", "set", "unset",
             "source", ".", "exit", "logout", "history", "type", "umask", "read",
             "test", "[", "true", "false", "jobs", "fg", "bg", "wait", "kill", "help",
             "printf", "eval", "exec", "trap", "shopt", "ulimit", "local", "declare",
             "command", ":"}

#: Programs that only explain themselves when given nothing.
_NEEDS_ARGUMENTS = frozenset("tar cut ip nc nc.openbsd busybox chmod chown chgrp cp mv ln rm rmdir gpasswd".split())
#: Options answered from the recording made of another spelling.
_SAID_THE_SAME = {("nc", "-h"): "-h", ("perl", "-v"): "--version", ("busybox", "--list"): "--list"}
_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"


def to_text(data: bytes) -> str:
    """Bytes as shell text; undecodable bytes survive the round trip."""
    return data.decode("utf-8", errors="surrogateescape")


def to_bytes(text: str) -> bytes:
    return text.encode("utf-8", errors="surrogateescape")


def base_environment(shell: ShellState, identity: HostIdentity, username: str, is_root: bool) -> dict[str, str]:
    """What ``env`` prints in a fresh login shell on this host."""
    user = username or ("root" if is_root else "user")
    uid = 0 if is_root else identity.uid_for(user)
    # Telnet leaves no port behind.
    over_ssh = bool(shell.client_ip and shell.client_port)
    env = {
        "SHELL": "/bin/bash",
        "PWD": shell.cwd,
        "LOGNAME": user,
        "XDG_SESSION_TYPE": "tty",
        "MOTD_SHOWN": "pam",
        "HOME": shell.home,
        "LANG": "en_US.UTF-8",
        "LS_COLORS": colours_for(shell.term) if shell.styled else None,
        "SSH_CONNECTION": f"{shell.client_ip} {shell.client_port} {identity.ip} 22" if over_ssh else None,
        "LESSCLOSE": "/usr/bin/lesspipe %s %s" if shell.styled else None,
        "XDG_SESSION_CLASS": "user",
        "TERM": shell.term or None,
        "LESSOPEN": "| /usr/bin/lesspipe %s" if shell.styled else None,
        "USER": user,
        "SHLVL": str(1 + len(shell.nested)),
        "XDG_SESSION_ID": "214",
        "XDG_RUNTIME_DIR": f"/run/user/{uid}",
        "SSH_CLIENT": f"{shell.client_ip} {shell.client_port} 22" if over_ssh else None,
        "XDG_DATA_DIRS": "/usr/local/share:/usr/share:/var/lib/snapd/desktop" if shell.styled else None,
        "PATH": _DEFAULT_PATH,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{uid}/bus",
        "SSH_TTY": f"/dev/{shell.tty}" if over_ssh and shell.term else None,
    }
    return {name: value for name, value in env.items() if value is not None and name not in shell.unset}


def lookup_variable(shell: ShellState, identity: HostIdentity, username: str, is_root: bool, name: str) -> Optional[str]:
    """The value ``$name`` expands to in this session, or None when unset."""
    if name in shell.variables:
        return shell.variables[name]
    if name in shell.env:
        return shell.env[name]
    if name == "?":
        return str(shell.last_status)
    if name == "$":
        return str(shell.asking_pid)
    if name == "#":
        return "0"
    if name == "0":
        return "-bash"
    if name == "RANDOM":
        return str(random.randint(0, 32767))
    if name in ("UID", "EUID"):
        return str(0 if is_root else identity.uid_for(username or "user"))
    if name == "HOSTNAME":
        return shell.machine.hostname if shell.nested and shell.machine.hostname else identity.hostname
    if name == "IFS":
        return " \t\n"
    if name == "OLDPWD":
        return shell.previous_cwd
    if name == "PPID" and shell.scripts:
        return str(shell.scripts[-2] if len(shell.scripts) > 1 else shell.front_pid)
    if name == "PPID":
        return str(shell.front_pid - 9 if shell.nested else max(2, shell.pid - (2 if shell.username == "root" else 1)))
    return base_environment(shell, identity, username, is_root).get(name)


def installed_path(shell: ShellState, fs: "FsView", name: str) -> Optional[str]:
    """A program they put in a directory on their ``PATH``: ``cp x /usr/bin/y; y``."""
    if not shell.files or "/" in name:
        return None
    for directory in search_path(shell).split(":")[:32]:
        path = resolve_path(shell.cwd, posixpath.join(directory or ".", name), shell.home)
        entry = fs.lookup(path) if path in shell.files or path.replace("/bin/", "/usr/bin/", 1) in shell.files else None
        if entry is not None and entry.executable:
            return path
    return None


def is_builtin(name: str) -> bool:
    return name in _BUILTINS or name in _KEYWORDS or name == "(("


def search_path(shell: ShellState) -> str:
    """The session's ``PATH``; empty once they have unset it."""
    for held in (shell.variables, shell.env):
        if "PATH" in held:
            return held["PATH"]
    return "" if "PATH" in shell.unset else _DEFAULT_PATH


def on_path(shell: ShellState, name: str) -> bool:
    """Whether the directory a stock program lives in is still searched."""
    home = posixpath.dirname(PROGRAMS.get(name, "/usr/bin/x"))
    # /bin and /sbin are links to the ones under /usr.
    return any(
        d in (home, home.removeprefix("/usr")) for d in (p.rstrip("/") for p in search_path(shell).split(":")[:64])
    )


def _changed_mode(mode: int, wanted: str, is_dir: bool) -> int:
    """``mode`` after ``chmod wanted``: octal, or ``u+x,go-w``."""
    if wanted[:1].isdecimal():
        return int(wanted, 8) & 0o7777
    for clause in wanted.split(","):
        who = re.match(r"[ugoa]*", clause).group()
        targets = [shift for letter, shift in (("u", 6), ("g", 3), ("o", 0)) if letter in who or "a" in who or not who]
        for operator, letters in re.findall(r"([-+=])([rwxXstugo]*)", clause[len(who):]):
            bits = 0
            for letter in letters:
                if letter in "ugo":
                    bits |= (mode >> {"u": 6, "g": 3, "o": 0}[letter]) & 7
                elif letter == "X":
                    bits |= 1 if is_dir or mode & 0o111 else 0
                else:
                    bits |= {"r": 4, "w": 2, "x": 1}.get(letter, 0)
            for shift in targets:
                if operator == "=":
                    mode &= ~(7 << shift)
                mode = mode & ~(bits << shift) if operator == "-" else mode | bits << shift
            special = (0o4000 if 6 in targets else 0) | (0o2000 if 3 in targets else 0) if "s" in letters else 0
            special |= 0o1000 if "t" in letters else 0
            mode = mode & ~special if operator == "-" else mode | special
    return mode & 0o7777


_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_KEYWORDS = frozenset("if then else elif fi for while until do done in case esac { } ! [[ ]] function select time coproc".split())


class _BadTest(ValueError):
    """A ``[ … ]`` that is not a test; the message is bash's."""


#: Outside ``/usr/sbin``, but they turn other users away before reading on.
_FOR_ROOT = {"dpkg", "apt", "apt-get", "mount", "umount", "systemctl", "passwd", "chage"}


class CommandEmulator(AccountCommands, FileCommands, InspectCommands, PackageCommands, ServiceCommands, SystemCommands, TextCommands, HostCommands):
    """Answer one command segment against a session's shell and identity."""

    def __init__(self, identity: HostIdentity, budget: Optional[RegexBudget] = None,
                 terminal: bool = True, voice: Optional[Voice] = None) -> None:
        self._host = self.identity = identity
        #: Words the shell's own complaints; see shell_voice.
        self.voice = voice or Voice()
        #: Shared by every pattern on the command line; see textfilters.
        self.budget = budget or RegexBudget()
        #: Whether output is going to a terminal. ``ls`` prints columns to one
        #: and a name per line to a pipe, as the real one does.
        self.terminal = terminal
        self._as_root = True
        #: Whether the command was called by its path, the last signal sent, and
        #: what runs alongside in the same pipeline.
        self.by_path = False
        self.signal = 15
        self.beside: list[str] = []
        self.stdin: Optional[bytes] = None
        self.shell: Optional[ShellState] = None
        self.fs: Optional[FsView] = None
        #: Details for an ``ai_canary_triggered`` event, when the last command
        #: was the marker. The caller records it; this module has no session.
        self.canary_hit: Optional[dict] = None

    def can_run(self, name: str) -> bool:
        """Whether ``name`` is a command this emulator has an answer for."""
        return self._handler(posixpath.basename(name)) is not None

    def _handler(self, base: str):
        attribute = "_cmd_" + base.replace("-", "_").replace(".", "_")
        if base == "[":
            attribute = "_bracket_test"
        elif base == ":":
            attribute = "_cmd_true"
        elif base == "[[" and not self.voice.dash:
            attribute = "_cmd_double_bracket"
        return getattr(self, attribute, None)

    def run(self, argv: list[str], shell: ShellState, username: str,
            is_root: bool, stdin: Optional[bytes], to_terminal: Optional[bool] = None) -> tuple[Optional[str], int]:
        """Return (text, exit_code); text is None when stdout is unknowable."""
        if not argv:
            return "", 0
        self.identity = shell.machine.view(self._host)
        name = argv[0]
        base = posixpath.basename(name)
        handler = self._handler(base)
        asked = argv[1] if len(argv) == 2 else ""
        if base not in _BUILTINS and base in PROGRAMS and (
            asked in ("--help", "--version") or (base, asked) in _SAID_THE_SAME or len(argv) == 1 and base in _NEEDS_ARGUMENTS
        ):
            text = recorded(base, _SAID_THE_SAME.get((base, asked), asked))
            if text is not None:
                return text
        if base in PROGRAMS and (base not in _BUILTINS or "/" in name) and stdin is None and not (base == "screen" and shell.sessions):
            # Recorded as root: another user is refused first.
            refused = not is_root and ("/sbin/" in PROGRAMS[base] or base in _FOR_ROOT)
            exact = None if refused else said_exactly(base, argv[1:])
            if exact is not None:
                if shell.machine.hostname:
                    return exact[0].replace(self._host.hostname, self.identity.hostname), exact[1]
                return exact
        if handler is None and base in PROGRAMS and "/" not in name:
            # On the PATH, with nothing here to stand in for it. What it says
            # about itself is known; for the rest, a quiet success is an
            # answer such a tool can give and "not found" is not.
            return recorded(base, " ".join(argv[1:])[:64]) or (recorded(base) if len(argv) == 1 else None) or ("", 0)
        if handler is None:
            # A path that is not a known program: ./x, /tmp/x, ../x.
            if name.startswith(("./", "/", "../")) or name.startswith("~"):
                return None, 127  # caller handles execution of dropped files
            return self._not_found(base), 127
        previous = (self.stdin, self.shell, self.fs, self.terminal)
        self.stdin, self.shell, self._as_root = stdin, shell, is_root
        self.fs = FsView(shell, username or ("root" if is_root else "user"), is_root)
        if to_terminal is not None:
            self.terminal = to_terminal
        try:
            text, status = handler(argv[1:], shell, username, is_root)
        finally:
            self.stdin, self.shell, self.fs, self.terminal = previous
        if text is not None and len(text) > MAX_OUTPUT_CHARS:
            text = truncate(text, MAX_OUTPUT_CHARS)
        return text, status

    # -- shared helpers ----------------------------------------------------

    def _stdin_text(self) -> Optional[str]:
        return None if self.stdin is None else to_text(self.stdin)

    def _env(self, shell, username, is_root) -> dict[str, str]:
        env = base_environment(shell, self.identity, username, is_root)
        env.update(shell.env)
        return env

    # -- users -----------------------------------------------------------

    def _cmd_groups(self, args, shell, username, is_root):
        def of(name: str) -> str:
            return " ".join(label for _gid, label in self._groups_of(name, self._known_users().get(name, (0, 0))[1]))

        names = [a for a in args if not a.startswith("-")]
        if not names:
            return of("root" if is_root else username or "user") + "\n", 0
        accounts = {"root", username or "user"} | {account[0] for account in self._accounts()}
        missing = [name for name in names if name not in accounts]
        return ("".join(f"{name} : {of(name)}\n" for name in names if name in accounts)
                + err(f"groups: ‘{name}’: no such user" for name in missing)), 1 if missing else 0

    def _cmd_sudo(self, args, shell, username, is_root):
        # `sudo <command>` is unwrapped before it reaches here (see modes);
        # what arrives is sudo on its own or with only flags.
        if any(a in ("-l", "--list") for a in args):
            return sudo.listing(sudo.rules_for(FsView(shell, "root", True), "root"), "root", self.identity.hostname)
        if not args or all(a.startswith("-") for a in args):
            if any(a in ("-i", "-s") or a.startswith("-u") for a in args):
                return "", 0
            if any(a in ("-n", "-v", "-k", "-K") for a in args):
                return "", 0
            return err("usage: sudo -h | -K | -k | -V\nusage: sudo -v [-AknS] [-g group] [-h host] [-p prompt] [-u user]\n"), 1
        return "", 0

    def _cmd_su(self, args, shell, username, is_root):
        # Root becomes someone else, or runs a command as them, in modes;
        # what arrives here is refused.
        name = next((a for a in args if not a.startswith("-")), "root")
        if name not in {"root", username} | {account[0] for account in self._accounts()}:
            return err(f"su: user {name} does not exist\n"), 1
        if is_root:
            return "", 0
        # No terminal to ask for a password on, and no password would be
        # right: fail the way su does when authentication does.
        return err("su: Authentication failure\n"), 1

    # -- the shell's own -------------------------------------------------

    def _cmd_pwd(self, args, shell, username, is_root):
        return shell.cwd + "\n", 0

    def _cmd_echo(self, args, shell, username, is_root):
        # The same function the capture interpreter uses, so what an
        # attacker sees printed and what `> file` stores cannot differ.
        plain = self.voice.dash and not self.voice.ash
        return to_text((shell_writes._echo_of_dash if plain else shell_writes._echo)(list(args))), 0

    def _cmd_printf(self, args, shell, username, is_root):
        args, name = list(args), None
        if args[:1] == ["-v"] and len(args) > 2:
            name, args = args[1], args[2:]
        if args[:1] == ["--"]:
            args = args[1:]
        if not args:
            return err("printf: usage: printf [-v var] format [arguments]\n"), 2
        complaints: list[str] = []
        produced = to_text((shell_writes._printf(args, complaints) or b"")[:MAX_OUTPUT_CHARS])
        said = err("".join(self.voice.builtin(f"printf: {text}") for text in complaints))
        if name is not None:
            shell.variables[name] = produced[:MAX_VARIABLE_CHARS]
            produced = ""
        return said + produced, int(bool(complaints))

    def _cmd_true(self, args, shell, username, is_root):
        return "", 0

    def _cmd_false(self, args, shell, username, is_root):
        return "", 1

    def _cmd_test(self, args, shell, username, is_root):
        return self._checked("test", list(args), shell)

    def _bracket_test(self, args, shell, username, is_root):
        if not args or args[-1] != "]":
            return err(self.voice.builtin("[: missing `]'")), 2
        return self._checked("[", list(args[:-1]), shell)

    def _checked(self, name: str, args: list[str], shell: ShellState) -> tuple[str, int]:
        """Run a test, complaining the way bash does about one it cannot."""
        try:
            return "", 0 if self._test(args, shell) else 1
        except _BadTest as bad:
            return err(self.voice.builtin(f"{name}: {bad}")), 2

    def _cmd_double_bracket(self, args, shell, username, is_root):
        words = list(args[:-1]) if args and args[-1] == "]]" else list(args)
        try:
            return "", 0 if self._condition(words, shell) else 1
        except _BadTest as bad:
            return err(self.voice.error(f"[[: {bad}")), 1

    def _condition(self, words: list[str], shell: ShellState, depth: int = 0) -> bool:
        """``[[ … ]]``: ``||``, ``&&``, ``!`` and brackets over single tests."""
        if depth > 16:
            return False
        for joiner in ("||", "&&"):
            level = 0
            for index, word in enumerate(words):
                level += (word == "(") - (word == ")")
                if word == joiner and level == 0:
                    left = self._condition(words[:index], shell, depth + 1)
                    if left == (joiner == "||"):
                        return left
                    return self._condition(words[index + 1:], shell, depth + 1)
        if words[:1] == ["!"]:
            return not self._condition(words[1:], shell, depth + 1)
        if words[:1] == ["("] and words[-1:] == [")"]:
            return self._condition(words[1:-1], shell, depth + 1)
        if len(words) == 3:
            left, operator, right = words
            if operator in ("=", "==", "!="):
                return glob_match(right[:MAX_PATTERN_CHARS], left[:MAX_LINE_CHARS]) == (operator != "!=")
            if operator == "=~":
                found = SafePattern(right, self.budget, extended=True).matches(left[:MAX_LINE_CHARS])
                parts = [left[slice(*found[0][0])], *(part or "" for part in found[0][1])] if found else []
                shell.variables["BASH_REMATCH"] = "".join(part + ARRAY_SEPARATOR for part in parts)
                return bool(found)
            if operator in ("<", ">"):
                return left < right if operator == "<" else left > right
        return self._test(words, shell)

    def _test(self, args: list[str], shell: ShellState) -> bool:
        """``test`` / ``[``: the file, string and integer checks."""
        if not args:
            return False
        if args[0] == "!" and len(args) > 1:
            return not self._test(args[1:], shell)
        if args[0] == "(" and args[-1] == ")" and len(args) > 2:
            return self._test(args[1:-1], shell)
        for joiner in ("-o", "-a"):
            if joiner in args[1:-1]:
                index = args.index(joiner, 1)
                left, right = self._test(args[:index], shell), self._test(args[index + 1:], shell)
                return (left or right) if joiner == "-o" else (left and right)
        if len(args) == 1:
            return args[0] != ""
        if len(args) == 2:
            flag, operand = args
            if flag == "-z":
                return operand == ""
            if flag == "-n":
                return operand != ""
            entry = self.fs.lookup(resolve_path(shell.cwd, operand, shell.home))
            if flag in ("-e", "-a"):
                return entry is not None
            if flag == "-f":
                return entry is not None and entry.kind == "file"
            if flag == "-d":
                return entry is not None and entry.kind == "dir"
            if flag in ("-L", "-h"):
                link = self.fs.lookup(resolve_path(shell.cwd, operand, shell.home), follow=False)
                return link is not None and link.kind == "link"
            if flag == "-x":
                return entry is not None and (entry.executable or entry.kind == "dir")
            if flag == "-s":
                return entry is not None and entry.size > 0
            if flag in ("-r", "-w"):
                return entry is not None and (self.fs.can_read(entry) if flag == "-r" else self.fs.can_write(operand))
            if flag == "-t":
                return self.terminal
            if len(flag) == 2 and flag[0] == "-" and flag[1] in "bcgkopuGNOSv":
                if flag[1] == "v":
                    return operand in shell.variables or operand in shell.env
                return entry is not None and self._is_special(flag[1], entry)
            raise _BadTest(f"{flag}: unary operator expected")
        if len(args) == 3:
            left, operator, right = args
            if operator in ("=", "=="):
                return left == right
            if operator == "!=":
                return left != right
            if operator in ("<", ">"):
                return left < right if operator == "<" else left > right
            if operator in ("-nt", "-ot", "-ef"):
                paths = [resolve_path(shell.cwd, operand, shell.home) for operand in (left, right)]
                one, two = (self.fs.lookup(path) for path in paths)
                if operator == "-ef":
                    return one is not None and two is not None and self.fs.real_path(paths[0]) == self.fs.real_path(paths[1])
                if operator == "-ot":
                    one, two = two, one
                return one is not None and (two is None or one.when() > two.when())
            if operator not in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge"):
                raise _BadTest(f"{operator}: binary operator expected")
            numbers = []
            for operand in (left, right):
                if not re.fullmatch(r"\s*[+-]?\d{1,18}\s*", operand):
                    raise _BadTest(f"{operand}: integer expression expected")
                numbers.append(int(operand))
            a, b = numbers
            return {
                "-eq": a == b, "-ne": a != b, "-lt": a < b,
                "-le": a <= b, "-gt": a > b, "-ge": a >= b,
            }[operator]
        raise _BadTest("too many arguments")

    def _cmd_which(self, args, shell, username, is_root):
        flags, _values, names = self._split_flags(args)
        out, code = [], 0 if names else 1
        for name in names:
            # `which` is a program: it finds builtins only where a binary of
            # the same name exists on the PATH.
            if "/" in name:
                entry = self.fs.lookup(self._path(name))
                found = [name] if entry is not None and entry.executable and entry.kind != "dir" else []
            else:
                found = self._program_paths(name, shell, username, is_root)
            out += found if "a" in flags else found[:1]
            code = code if found else 1
        return "".join(path + "\n" for path in out), code

    def _cmd_whereis(self, args, shell, username, is_root):
        out = []
        for a in args:
            if a.startswith("-"):
                continue
            path = PROGRAMS.get(a)
            out.append(f"{a}: {path}" if path else f"{a}:")
        return "\n".join(out) + ("\n" if out else ""), 0

    def _cmd_command(self, args, shell, username, is_root):
        if args and args[0] in ("-v", "-V") and len(args) > 1:
            if args[0] == "-V":
                return self._cmd_type(args[1:], shell, username, is_root)
            out, code = [], 1
            for name in args[1:]:
                found = name if name in _BUILTINS or name in shell.functions or name in _KEYWORDS else (
                    self._program_path(name, shell, username, is_root) if "/" not in name
                    else name if self.fs.exists(self._path(name)) else None)
                if found:
                    out.append(found + "\n")
                    code = 0
            return "".join(out), code
        if args:
            return self.run(list(args), shell, username, is_root, self.stdin)
        return "", 0

    def _cmd_type(self, args, shell, username, is_root):
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        out, code = [], 0
        for a in (a for a in args if not a.startswith("-")):
            kinds = []
            if a in shell.aliases and self.voice.mode == INTERACTIVE:
                kinds.append(("alias", f"{a} is aliased to `{shell.aliases[a]}'"))
            if a in _KEYWORDS:
                kinds.append(("keyword", f"{a} is a shell keyword"))
            if a in shell.functions:
                kinds.append(("function", f"{a} is a function\n" + function_text(a, shell.functions[a]).rstrip("\n")))
            if a in _BUILTINS:
                kinds.append(("builtin", f"{a} is a shell builtin"))
            paths = self._program_paths(a, shell, username, is_root)
            path = paths[0] if paths else None
            if a in shell.hashed and "a" not in flags and not kinds and paths:
                kinds.append(("file", f"{a} is a tracked alias for {path}" if self.voice.dash else f"{a} is hashed ({path})"))
                shell.hashed[a] += 1
            kinds.extend(("file", f"{a} is {found}") for found in paths)
            if "P" in flags or "p" in flags:
                if path and ("P" in flags or kinds[0][0] == "file"):
                    out.append(path + "\n")
                code = code if path else 1
                continue
            if not kinds:
                code = 1
                if "t" not in flags:
                    out.append(err(self.voice.builtin(f"type: {a}: not found")))
            for kind, sentence in kinds if "a" in flags else kinds[:1]:
                out.append((kind if "t" in flags else sentence) + "\n")
        return "".join(out), code

    def _program_paths(self, name: str, shell, username, is_root) -> list[str]:
        """Everywhere ``PATH`` finds a command, in the order it looks."""
        fs = FsView(shell, username, is_root)
        installed = installed_path(shell, fs, name)
        found = [installed] if installed is not None else []
        home = posixpath.dirname(PROGRAMS.get(name, ""))
        if home and fs.lookup(PROGRAMS[name]) is not None:
            # /bin and /sbin are links to the ones under /usr.
            found += [f"{d}/{name}" for d in (p.rstrip("/") for p in search_path(shell).split(":")[:64])
                      if d in (home, home.removeprefix("/usr"))]
        return found

    def _program_path(self, name: str, shell, username, is_root) -> Optional[str]:
        """Where a command is found: what the host ships, or they installed."""
        return next(iter(self._program_paths(name, shell, username, is_root)), None)

    def _cmd_env(self, args, shell, username, is_root):
        # `env NAME=value command` is unwrapped by the caller; here it lists.
        env = self._env(shell, username, is_root)
        if "PATH" not in shell.unset:
            env["_"] = "/usr/bin/env"
        return "".join(f"{k}={v}\n" for k, v in env.items())[:MAX_OUTPUT_CHARS], 0

    def _cmd_printenv(self, args, shell, username, is_root):
        env = self._env(shell, username, is_root)
        names = [a for a in args if not a.startswith("-")]
        if names:
            found = [env[name] for name in names if name in env]
            return "".join(v + "\n" for v in found), 0 if len(found) == len(names) else 1
        env["_"] = "/usr/bin/printenv"
        return "".join(f"{k}={v}\n" for k, v in env.items())[:MAX_OUTPUT_CHARS], 0

    def _cmd_export(self, args, shell, username, is_root):
        if not args or args == ["-p"]:
            env = self._env(shell, username, is_root)
            return "".join(f'declare -x {k}="{v}"\n' for k, v in sorted(env.items()))[:MAX_OUTPUT_CHARS], 0
        complaints: list[str] = []
        for a in args:
            if a.startswith("-"):
                continue
            match = ASSIGNMENT.match(a)
            if match:
                name, value = match.group(1), match.group(2)[:MAX_VARIABLE_CHARS]
                shell.variables[name] = value
            elif not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", a):
                complaints.append(self.voice.builtin(f"export: `{a[:200]}': not a valid identifier"))
                continue
            else:
                name, value = a, shell.variables.get(a)
            if value is not None and (name in shell.env or len(shell.env) < 256):
                shell.env[name] = value
        return err("".join(complaints)), int(bool(complaints))

    def _cmd_unset(self, args, shell, username, is_root):
        for a in args:
            shell.env.pop(a, None)
            shell.variables.pop(a, None)
            if a == "PATH":
                shell.unset.add(a)
        return "", 0

    def _cmd_read(self, args, shell, username, is_root):
        text = self._stdin_text()
        if not text:
            return "", 1
        for name, value in shell_writes.read_fields(args, text.split("\n", 1)[0]):
            if name in shell.variables or len(shell.variables) < 256:
                shell.variables[name] = value[:MAX_VARIABLE_CHARS]
        return "", 0

    def _cmd_history(self, args, shell, username, is_root):
        if args and args[0] == "-c":
            shell.history.clear()
            return "", 0
        lines = [f"{idx + 1:5d}  {cmd}" for idx, cmd in enumerate(shell.history)]
        if args and args[0].isdecimal():
            lines = lines[-int(args[0][:6]):] if int(args[0][:6]) else []
        return "\n".join(lines) + ("\n" if lines else ""), 0

    def _cmd_set(self, args, shell, username, is_root):
        if args:
            return "", 0
        merged = dict(self._env(shell, username, is_root))
        merged.update(shell.variables)
        shown = (f"{k}={self._quoted(v)}\n" for k, v in sorted(merged.items()))
        return "".join(shown)[:MAX_OUTPUT_CHARS], 0

    @staticmethod
    def _quoted(value: str) -> str:
        """A value as ``set`` prints it."""
        if ARRAY_SEPARATOR in value:
            return "(" + " ".join(f'[{i}]="{e}"' for i, e in enumerate(elements(value))) + ")"
        return value if re.fullmatch(r"[\w@%+=:,./~-]*", value) else "'" + value.replace("'", "'\\''") + "'"

    def _cmd_umask(self, args, shell, username, is_root):
        given = [a for a in args if not a.startswith("-") or re.fullmatch(r"-[rwx]+", a)]
        if given and given[0].isdecimal():
            if re.search(r"[89]", given[0]) or int(given[0][:9], 8) > 0o7777:
                return err(self.voice.builtin(f"umask: {given[0]}: octal number out of range")), 1
            shell.umask = f"{int(given[0], 8):04o}"
            return "", 0
        allowed = 0o777 & ~int(shell.umask, 8)
        if given and not re.fullmatch(r"[ugoa]*(?:[-+=][rwxXstugo]*)+(?:,[ugoa]*(?:[-+=][rwxXstugo]*)+)*", given[0]):
            wrong = re.sub(r"^[ugoa]*", "", given[0])[:1] or " "
            return err(self.voice.builtin(f"umask: `{wrong}': invalid symbolic mode operator")), 1
        if given:
            shell.umask = f"{0o777 & ~_changed_mode(allowed, given[0], False):04o}"
            return "", 0
        if "-S" in args:
            return ",".join(
                who + "=" + "".join(letter for bit, letter in ((4, "r"), (2, "w"), (1, "x")) if allowed >> shift & bit)
                for who, shift in (("u", 6), ("g", 3), ("o", 0))
            ) + "\n", 0
        return ("umask " if "-p" in args else "") + shell.umask + "\n", 0

    def _cmd_ulimit(self, args, shell, username, is_root):
        processes = self.identity.mem_kb // 256
        limits = (
            ("core file size", "blocks, ", "c", "0"), ("data seg size", "kbytes, ", "d", "unlimited"),
            ("scheduling priority", "", "e", "0"), ("file size", "blocks, ", "f", "unlimited"),
            ("pending signals", "", "i", processes), ("max locked memory", "kbytes, ", "l", "65536"),
            ("max memory size", "kbytes, ", "m", "unlimited"),
            ("open files", "", "n", "1048576" if any("H" in a for a in args) else "1024"),
            ("pipe size", "512 bytes, ", "p", "8"), ("POSIX message queues", "bytes, ", "q", "819200"),
            ("real-time priority", "", "r", "0"),
            ("stack size", "kbytes, ", "s", "unlimited" if any("H" in a for a in args) else "8192"),
            ("cpu time", "seconds, ", "t", "unlimited"), ("max user processes", "", "u", processes),
            ("virtual memory", "kbytes, ", "v", "unlimited"), ("file locks", "", "x", "unlimited"),
        )
        letters = "".join(a[1:] for a in args if re.fullmatch(r"-[A-Za-z]+", a)).replace("H", "").replace("S", "")
        if "a" in letters:
            return "".join(f"{name:<21}{f'({unit}-{letter})':>18} {value}\n" for name, unit, letter, value in limits), 0
        if any(not a.startswith("-") for a in args):
            return "", 0
        values = {letter: value for _name, _unit, letter, value in limits}
        wrong = next((letter for letter in letters if letter not in values), None)
        if wrong is not None:
            return err(self.voice.builtin(f"ulimit: -{wrong}: invalid option")
                       + "ulimit: usage: ulimit [-SHabcdefiklmnpqrstuvxPT] [limit]\n"), 2
        return "".join(f"{values[letter]}\n" for letter in letters or "f"), 0

    def _cmd_alias(self, args, shell, username, is_root):
        known = shell.aliases
        out, code = [], 0
        for arg in args:
            name, equals, value = arg.partition("=")
            if arg == "-p":
                continue
            if equals and len(shell.aliases) < 128:
                shell.aliases[name] = value[:MAX_VARIABLE_CHARS]
            elif name in known:
                out.append(f"alias {name}='{known[name]}'\n")
            elif not equals:
                out.append(err(self.voice.builtin(f"alias: {name}: not found")))
                code = 1
        if not [a for a in args if a != "-p"]:
            out = [f"alias {name}='{value}'\n" for name, value in sorted(known.items())]
        return "".join(out), code

    def _cmd_unalias(self, args, shell, username, is_root):
        if "-a" in args:
            shell.aliases.clear()
        out, code = [], 0
        for name in (a for a in args if a != "-a"):
            if shell.aliases.pop(name, None) is None:
                out.append(err(self.voice.builtin(f"unalias: {name}: not found")))
                code = 1
        return "".join(out), code

    def _cmd_shopt(self, args, shell, username, is_root):
        return "", 0

    def _cmd_trap(self, args, shell, username, is_root):
        # Traps on leaving are kept by the evaluator; no signal arrives here.
        return "", 0

    def _cmd_help(self, args, shell, username, is_root):
        topics = [a for a in args if not a.startswith("-")]
        if not topics:
            return builtin_help() or "", 0
        found = [builtin_help(topic) for topic in topics]
        if not any(found):
            return err(self.voice.builtin(
                f"help: no help topics match `{topics[-1]}'.  Try `help help' or `man -k {topics[-1]}' or `info {topics[-1]}'.")), 1
        if "-s" in args:
            return "".join(text.split("\n", 1)[0] + "\n" for text in found if text), 0
        return "".join(text for text in found if text), 0

    def _cmd_clear(self, args, shell, username, is_root):
        kind = shell.env.get("TERM") or ("xterm" if self.voice.mode == INTERACTIVE else "")
        if not kind:
            return err("TERM environment variable not set.\n"), 1
        return "" if kind == "dumb" else "\x1b[H\x1b[2J\x1b[3J", 0

    def _cmd_reset(self, args, shell, username, is_root):
        return "\x1bc", 0

    def _cmd_tty(self, args, shell, username, is_root):
        return (f"/dev/{shell.tty}\n", 0) if self.terminal and self.stdin is None else ("not a tty\n", 1)

    def _cmd_stty(self, args, shell, username, is_root):
        if not shell.seated or self.stdin is not None or self.voice.mode != INTERACTIVE and not shell.term:
            return err("stty: 'standard input': Inappropriate ioctl for device\n"), 1
        return stty(list(args), shell)

    # -- the canary --------------------------------------------------------

    def _cmd_ops_session(self, args, shell, username, is_root):
        if not canary.enabled():
            return self._not_found(canary.MARKER_PROGRAM), 127
        self.canary_hit = canary.check([canary.MARKER_PROGRAM] + list(args), self.identity)
        if "--register" in args and len(args) >= 2:
            return "ops-session: registered\n", 0
        return err("usage: ops-session --register TOKEN\n"), 2

    # -- writes the capture layer does not model -----------------------------

    def _cmd_touch(self, args, shell, username, is_root):
        """Create, and set times: ``touch -r /bin/ls x`` hides what is new."""
        flags, values, operands = self._split_flags(
            [f"-d{a[7:]}" if a.startswith("--date=") else f"-r{a[12:]}" if a.startswith("--reference=") else a for a in args],
            "dtr")
        if not operands:
            return err("touch: missing file operand\nTry 'touch --help' for more information.\n"), 1
        when: Optional[float] = None
        if "r" in values:
            model = self.fs.lookup(self._path(values["r"]))
            if model is None:
                return err(f"touch: failed to get attributes of '{values['r']}': No such file or directory\n"), 1
            when = model.when()
        elif "t" in values or "d" in values:
            given = values.get("t", values.get("d", ""))
            when = moment_of(given, "t" in values, self._tz())
            if when is None:
                return err(f"touch: invalid date format ‘{given}’\n"), 1
        out = []
        for a in operands:
            path = self._path(a)
            entry = self.fs.lookup(path)
            if entry is None:
                if "c" in flags:
                    continue
                if not self.fs.is_dir(posixpath.dirname(path)):
                    out.append(f"touch: cannot touch '{a}': No such file or directory")
                    continue
                if not self.fs.can_write(path):
                    out.append(f"touch: cannot touch '{a}': Permission denied")
                    continue
                shell.add_file(path, DroppedFile(name=posixpath.basename(path), size=0))
            elif not is_root and entry.owner != username:
                out.append(f"touch: cannot touch '{a}': Permission denied")
                continue
            if when is not None or entry is not None:
                shell.attributes_of(path).mtime = time.time() if when is None else when
        return err(out), 1 if out else 0

    def _is_special(self, letter: str, entry) -> bool:
        """The rarer file tests: ``-b -c -p -S``, the mode bits and ``-O -G``."""
        kinds = {"b": "block", "c": "char", "p": "fifo", "S": "socket"}
        bits = {"u": 0o4000, "g": 0o2000, "k": 0o1000}
        if letter in kinds:
            return entry.kind == kinds[letter]
        if letter in bits:
            return bool(entry.mode & bits[letter])
        return (entry.owner if letter == "O" else entry.group) == ("root" if self._as_root else self.fs.username)

    def _make_fifo(self, tool: str, name: str, mode: str) -> tuple[str, int]:
        path = self._path(name)
        said = "cannot create fifo '{}'" if tool == "mkfifo" else "{}"
        parent = posixpath.dirname(path)
        problem = ("File exists" if self.fs.exists(path) else "No such file or directory" if not self.fs.exists(parent)
                   else "Not a directory" if not self.fs.is_dir(parent) else "" if self.fs.can_write(path) else "Permission denied")
        if problem:
            return err(f"{tool}: {said.format(name)}: {problem}\n"), 1
        self.shell.add_file(path, DroppedFile(name=posixpath.basename(path), size=0, fifo=True))
        if re.fullmatch(r"0?[0-7]{3}", mode):
            self.shell.attributes_of(path).mode = int(mode, 8)
        return "", 0

    def _cmd_mkfifo(self, args, shell, username, is_root):
        _flags, values, names = self._split_flags([re.sub(r"^--mode=", "-m", a) for a in args], "m")
        if not names:
            return err("mkfifo: missing operand\nTry 'mkfifo --help' for more information.\n"), 1
        made = [self._make_fifo("mkfifo", name, values.get("m", "")) for name in names]
        return "".join(said for said, _status in made), max(status for _said, status in made)

    def _cmd_mknod(self, args, shell, username, is_root):
        _flags, values, names = self._split_flags([re.sub(r"^--mode=", "-m", a) for a in args], "m")
        more = "Try 'mknod --help' for more information.\n"
        pipe = names[1:2] == ["p"]
        wanted = 2 if pipe or len(names) < 2 else 4
        if len(names) < wanted:
            return err("mknod: missing operand" + (f" after ‘{names[-1]}’" if names else "") + "\n" + (
                "Special files require major and minor device numbers.\n" if len(names) == 2 else "") + more), 1
        if len(names) > wanted:
            return err(f"mknod: extra operand ‘{names[wanted]}’\n" + (
                "Fifos do not have major and minor device numbers.\n" if pipe and len(names) == 4 else "") + more), 1
        if pipe:
            return self._make_fifo("mknod", names[0], values.get("m", ""))
        if names[1] not in ("b", "c", "u"):
            return err(f"mknod: invalid device type ‘{names[1]}’\n{more}"), 1
        if not is_root:
            return err(f"mknod: {names[0]}: Operation not permitted\n"), 1
        return "", 0

    def _cmd_mkdir(self, args, shell, username, is_root):
        parents = any(a.startswith("-") and "p" in a for a in args)
        aloud = any(re.fullmatch(r"-\w*v\w*|--verbose", a) for a in args)
        if not [a for a in args if not a.startswith("-")]:
            return err("mkdir: missing operand\nTry 'mkdir --help' for more information.\n"), 1
        out, said, code = [], [], 0
        flags, values, operands = self._split_flags(args, "m")
        mode = values.get("m") or next((a[7:] for a in args if a.startswith("--mode=")), None)
        if mode is not None and not re.fullmatch(r"[0-7]{1,4}|[ugoa]*[-+=][rwxXst,ugoa=+-]*", mode):
            return err(f"mkdir: invalid mode ‘{mode}’\n"), 1
        for a in operands:
            path = resolve_path(shell.cwd, a, shell.home)
            if self.fs.exists(path):
                if not parents:
                    out.append(f"mkdir: cannot create directory ‘{a}’: File exists")
                    code = 1
                continue
            if too_long(path):
                out.append(f"mkdir: cannot create directory ‘{a}’: File name too long")
                code = 1
                continue
            missing = []
            walk = path
            while walk != "/" and not self.fs.exists(walk):
                missing.append(walk)
                walk = posixpath.dirname(walk)
            if len(missing) > 1 and not parents:
                out.append(f"mkdir: cannot create directory ‘{a}’: No such file or directory")
                code = 1
                continue
            if not self.fs.is_dir(walk):
                out.append(f"mkdir: cannot create directory ‘{a}’: Not a directory")
                code = 1
                continue
            if not self.fs.can_write(missing[-1]):
                out.append(f"mkdir: cannot create directory ‘{a}’: Permission denied")
                code = 1
                continue
            for made in reversed(missing):
                shell.add_dir(made)
                if mode is not None and made == path:
                    shell.attributes_of(path).mode = _changed_mode(0o777, mode, True)
                if aloud:
                    shown = a if made == path else posixpath.relpath(made, shell.cwd) if not a.startswith("/") else made
                    said.append(f"mkdir: created directory '{shown}'\n")
        return "".join(said) + err(out), code

    def _cmd_rm(self, args, shell, username, is_root):
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        recursive = "r" in flags or "R" in flags or "--recursive" in args
        force = "f" in flags or "--force" in args
        out, code, said = [], 0, ""
        operands = [a for i, a in enumerate(args) if not a.startswith("-") or a == "-" or "--" in args[:i]]
        if not operands and not force:
            return err("rm: missing operand\nTry 'rm --help' for more information.\n"), 1
        for a in operands:
            path = resolve_path(shell.cwd, a, shell.home)
            entry = self.fs.lookup(path, follow=False)
            if entry is None:
                if not force:
                    out.append(f"rm: cannot remove '{a}': No such file or directory")
                    code = 1
                continue
            if entry.kind == "dir" and not recursive:
                out.append(f"rm: cannot remove '{a}': Is a directory")
                code = 1
                continue
            if not self.fs.can_write(path) or (not is_root and not entry.session and entry.owner != username):
                out.append(f"rm: cannot remove '{a}': Permission denied")
                code = 1
                continue
            if shell.is_fixed(path):
                out.append(f"rm: cannot remove '{a}': Operation not permitted")
                code = 1
                continue
            if "v" in flags or "--verbose" in args:
                said += self._removed(a, path, entry)
            shell.remove_path(path, recursive)
        return said + err(out), code

    def _removed(self, shown: str, path: str, entry) -> str:
        """What ``rm -v`` says of one operand, contents first."""
        if entry.kind != "dir":
            return f"removed '{shown}'\n"
        inside = "".join(
            self._removed(posixpath.join(shown, name), posixpath.join(path, name), child)
            for name, child in self.fs.listdir(path)[:4096])
        return f"{inside}removed directory '{shown}'\n"

    def _cmd_rmdir(self, args, shell, username, is_root):
        out, code = [], 0
        for a in args:
            if a.startswith("-"):
                continue
            path = resolve_path(shell.cwd, a, shell.home)
            if not self.fs.exists(path):
                out.append(f"rmdir: failed to remove '{a}': No such file or directory")
                code = 1
            elif not self.fs.is_dir(path):
                out.append(f"rmdir: failed to remove '{a}': Not a directory")
                code = 1
            elif self.fs.listdir(path):
                out.append(f"rmdir: failed to remove '{a}': Directory not empty")
                code = 1
            else:
                shell.remove_path(path, False)
        return err(out), code

    def _copy(self, args, shell, username, is_root, verb: str, move: bool):
        flags, values, operands = self._split_flags(args, "tS")
        flags += "r" if {"--recursive", "--archive"} & set(args) else ""
        recursive = move or bool(set(flags) & set("rRa"))
        if "t" in values:
            operands.append(values["t"])
        if len(operands) < 2:
            missing = f"missing destination file operand after '{operands[0]}'" if operands else "missing file operand"
            return err(f"{verb}: {missing}\nTry '{verb} --help' for more information.\n"), 1
        *sources, destination = operands
        target_dir = resolve_path(shell.cwd, destination, shell.home)
        into_directory = self.fs.is_dir(target_dir)
        out, said, code = [], [], 0
        if len(sources) > 1 and not into_directory:
            return err(f"{verb}: target '{destination}' is not a directory\n"), 1
        for source in sources[:32]:
            path = resolve_path(shell.cwd, source, shell.home)
            entry = self.fs.lookup(path, follow=not move)
            shown = posixpath.join(destination, posixpath.basename(path)) if into_directory else destination
            target = posixpath.join(target_dir, posixpath.basename(path)) if into_directory else target_dir
            problem = ""
            if entry is None:
                problem = f"cannot stat '{source}': No such file or directory"
            elif entry.kind == "dir" and not recursive:
                problem = f"-r not specified; omitting directory '{source}'"
            elif path == target:
                problem = f"'{source}' and '{shown}' are the same file"
            elif target.startswith(path.rstrip("/") + "/"):
                problem = (f"cannot move '{source}' to a subdirectory of itself, '{shown}'" if move
                           else f"cannot copy a directory, '{source}', into itself, '{shown}'")
            elif entry.kind != "dir" and not self.fs.can_read(entry):
                problem = f"cannot open '{source}' for reading: Permission denied"
            elif shell.is_fixed(path) and move:
                problem = f"cannot move '{source}' to '{shown}': Operation not permitted"
            elif not self.fs.is_dir(posixpath.dirname(target)):
                kind = "directory" if entry.kind == "dir" else "regular file"
                problem = (f"cannot move '{source}' to '{shown}'" if move else f"cannot create {kind} '{shown}'")
                problem += ": No such file or directory"
            elif shell.is_fixed(target) or not self.fs.can_write(target):
                reason = "Operation not permitted" if shell.is_fixed(target) else "Permission denied"
                problem = f"cannot create regular file '{shown}': {reason}"
            if problem:
                out.append(f"{verb}: {problem}")
                code = 1
                continue
            if entry.kind == "dir":
                for label, inner, found, _depth in list(self._walk(path, "", 32))[:4096]:
                    if found.kind == "dir":
                        shell.add_dir(target + label.rstrip("/"))
                    else:
                        self.fs.copy_file(inner, target + label, found, verb)
            else:
                self.fs.copy_file(path, target, entry, verb)
            if "v" in flags:
                said.append(f"{'renamed ' if move else ''}'{source}' -> '{shown}'\n")
            if move:
                shell.remove_path(path, entry.kind == "dir")
        return "".join(said) + err(out), code

    def _cmd_cp(self, args, shell, username, is_root):
        return self._copy(args, shell, username, is_root, "cp", move=False)

    def _cmd_mv(self, args, shell, username, is_root):
        return self._copy(args, shell, username, is_root, "mv", move=True)

    def _cmd_ln(self, args, shell, username, is_root):
        flags, values, operands = self._split_flags(args, "tS")
        symbolic, force = "s" in flags or "--symbolic" in args, "f" in flags or "--force" in args
        if not operands:
            return err("ln: missing file operand\nTry 'ln --help' for more information.\n"), 1
        source = self._path(operands[0])
        shown = values.get("t") or (operands[1] if len(operands) > 1 else posixpath.basename(source))
        target = self._path(shown)
        entry = self.fs.lookup(source)
        if entry is None and not symbolic:
            return err(f"ln: failed to access '{operands[0]}': No such file or directory\n"), 1
        if entry is not None and entry.kind == "dir" and not symbolic:
            return err(f"ln: {operands[0]}: hard link not allowed for directory\n"), 1
        if self.fs.is_dir(target) and "n" not in flags and "T" not in flags:
            target = posixpath.join(target, posixpath.basename(source))
        kind = "symbolic" if symbolic else "hard"
        if self.fs.lookup(target, follow=False) is not None:
            if not force:
                return err(f"ln: failed to create {kind} link '{shown}': File exists\n"), 1
            if shell.is_fixed(target):
                return err(f"ln: cannot remove '{shown}': Operation not permitted\n"), 1
            shell.remove_path(target, False)
        parent = posixpath.dirname(target)
        reason = "" if self.fs.is_dir(parent) else "No such file or directory"
        if reason or not self.fs.can_write(target):
            return err(f"ln: failed to create {kind} link '{shown}': {reason or 'Permission denied'}\n"), 1
        if symbolic:
            shell.add_file(target, DroppedFile(
                name=posixpath.basename(target), size=len(operands[0]), link=operands[0][:1024]))
        else:
            self.fs.copy_file(source, target, entry, OWN_OUTPUT)
        return "", 0

    def _cmd_chmod(self, args, shell, username, is_root):
        end = args.index("--") if "--" in args else len(args)
        args, after = args[:end], args[end + 1:]
        recursive = any(re.fullmatch(r"-[Rcvf]+|--recursive|--verbose|--changes|--quiet|--silent", a) and
                        ("R" in a or a == "--recursive") for a in args)
        operands = [a for a in args if not re.fullmatch(r"-[Rcvf]+|--\w[\w-]*(=.*)?", a)] + after
        if len(operands) < 2:
            missing = f"missing operand after ‘{operands[0]}’" if operands else "missing operand"
            return err(f"chmod: {missing}\nTry 'chmod --help' for more information.\n"), 1
        wanted, *targets = operands
        if not re.fullmatch(r"[0-7]{1,5}|([ugoa]*[-+=][rwxXstugo]*)+(,[ugoa]*[-+=][rwxXstugo]*)*", wanted):
            return err(f"chmod: invalid mode: ‘{wanted}’\nTry 'chmod --help' for more information.\n"), 1
        out, code = [], 0
        for target in targets:
            top = self._path(target)
            if self.fs.lookup(top) is None:
                out.append(f"chmod: cannot access '{target}': No such file or directory")
                code = 1
                continue
            paths = [(target, top)]
            if recursive:
                paths += [(label, path) for label, path, _e, _d in self._walk(top, target, 16)][1:512]
            for label, path in paths:
                entry = self.fs.lookup(path)
                if entry is None:
                    continue
                if not is_root and entry.owner != username or path in shell.immutable:
                    out.append(f"chmod: changing permissions of '{label}': Operation not permitted")
                    code = 1
                    continue
                mode = _changed_mode(entry.mode, wanted, entry.kind == "dir")
                shell.attributes_of(path).mode = mode
                file = shell.files.get(path)
                if file is not None:
                    file.executable = bool(mode & 0o111)
        return err(out), code

    def _cmd_chown(self, args, shell, username, is_root, verb: str = "chown"):
        operands = [a for a in args if not a.startswith("-")]
        if len(operands) < 2:
            missing = f"missing operand after ‘{operands[0]}’" if operands else "missing operand"
            return err(f"{verb}: {missing}\nTry '{verb} --help' for more information.\n"), 1
        owner, _colon, group = operands[0].replace(".", ":", 1).partition(":") if verb == "chown" else ("", "", operands[0])
        accounts = {"root", "www-data", "nobody", "daemon", "bin", "sys", "syslog", "mysql"} | {
            a[0] for a in self._accounts()}
        for name, what in ((owner, "user"), (group, "group")):
            if name and not name.isdecimal() and name not in accounts | {"adm", "sudo", "shadow", "nogroup", "tty", "disk"}:
                shown = name if what == "group" and verb == "chgrp" else operands[0]
                return err(f"{verb}: invalid {what}: ‘{shown}’\n"), 1
        out, code = [], 0
        for target in operands[1:]:
            path = self._path(target)
            if not self.fs.exists(path):
                out.append(f"{verb}: cannot access '{target}': No such file or directory")
                code = 1
            elif not is_root or path in shell.immutable:
                out.append(f"{verb}: changing {'ownership' if verb == 'chown' else 'group'} of '{target}': Operation not permitted")
                code = 1
            else:
                changed = shell.attributes_of(path)
                names = {"0": "root"}
                changed.owner = names.get(owner, owner) or changed.owner
                changed.group = names.get(group, group) or changed.group
        return err(out), code

    def _cmd_chgrp(self, args, shell, username, is_root):
        return self._cmd_chown(args, shell, username, is_root, "chgrp")

    def _cmd_chattr(self, args, shell, username, is_root):
        targets = [a for a in args if a[:1] not in ("-", "+", "=")]
        missing = [t for t in targets if not self.fs.exists(resolve_path(shell.cwd, t, shell.home))]
        if missing:
            return err(f"chattr: No such file or directory while trying to stat {t}" for t in missing), 1
        if is_root:
            paths = {resolve_path(shell.cwd, t, shell.home) for t in targets}
            if any(a[:1] == "-" and "R" in a for a in args):
                paths |= {p for p in shell.immutable | shell.append_only if any(p.startswith(top.rstrip("/") + "/") for top in paths)}
                paths |= {posixpath.join(top, name) for top in paths if self.fs.is_dir(top) for name, _entry in self.fs.listdir(top)[:256]}
            for letter, marked in (("i", shell.immutable), ("a", shell.append_only)):
                for change in (a for a in args if a[:1] in ("-", "+", "=")):
                    if letter in change[1:] and change[0] != "-":
                        marked |= paths if len(marked) < 256 else set()
                    elif letter in change[1:] or change[0] == "=":
                        marked -= paths
        return ("", 0) if is_root else (
            err(f"chattr: Operation not permitted while setting flags on {t}" for t in targets), 1)

    # -- not-found -------------------------------------------------------

    def _not_found(self, base: str) -> str:
        return err(self.voice.command_not_found(base, self._as_root))
