"""The builtins of ``sh`` where they are not bash's.

``/bin/sh`` is dash here, and ``busybox sh`` is ash. Both are far smaller
than bash: no ``help``, no ``declare``, no ``[[`` in dash; a mistake in a
special builtin ends the script; and nearly every complaint is worded
differently. A loader is started as ``sh x.sh`` more often than any other
way, so this is what most scripts are answered by.

Read off dash 0.5.10 and busybox 1.30.1 on Ubuntu 20.04.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Optional

from honeypot.core import jobs
from honeypot.core.commands_system import signal_name, signal_number
from honeypot.core.shell_state import resolve_path
from honeypot.core.shell_voice import INTERACTIVE, Voice
from honeypot.core.streams import STDERR, err, join, split

if TYPE_CHECKING:
    from honeypot.core.modes import _Line

Answer = tuple[str, int]

#: Builtins, by the shell that has them. Everything else is looked for as a
#: program, and is not one.
SPECIAL = {"break", "continue", "eval", "exec", "exit", "export", "local", "readonly", "return", "set", "shift", "times", "trap", "unset", ".", ":"}
_COMMON = SPECIAL | {
    "alias", "bg", "cd", "command", "echo", "false", "fg", "getopts", "hash", "jobs", "kill", "printf", "pwd", "read", "test", "true",
    "type", "ulimit", "umask", "unalias", "wait", "["}
_ASH = _COMMON | {"[[", "help", "history", "let", "source"}

_KEYWORDS = {"!", "case", "do", "done", "elif", "else", "esac", "fi", "for", "if", "in", "then", "until", "while", "{", "}"}

_DASH_SETTINGS = "errexit noglob ignoreeof interactive monitor noexec stdin xtrace verbose vi emacs noclobber allexport notify nounset priv nolog debug"
_ASH_SETTINGS = "errexit noglob ignoreeof interactive monitor noexec stdin xtrace verbose noclobber allexport notify nounset vi pipefail"

_DASH_LIMITS = [
    ("time(seconds)", "unlimited"), ("file(blocks)", "unlimited"), ("data(kbytes)", "unlimited"), ("stack(kbytes)", "8192"),
    ("coredump(blocks)", "0"), ("memory(kbytes)", "unlimited"), ("locked memory(kbytes)", "65536"), ("process", "15480"),
    ("nofiles", "1024"), ("vmemory(kbytes)", "unlimited"), ("locks", "unlimited"), ("rtprio", "0"),
]

#: What bash's builtins say, and what dash's do, with the status.
_DASH: list[tuple[str, str, Optional[int]]] = [
    (r"(test|\[): (.*): integer expression expected", r"\1: Illegal number: \2", 2),
    (r"\[: missing `\]'", "[: missing ]", 2),
    (r"local: not in a function", "local: not in a function", 2),
    (r".*option requires an argument -- (.)", "\0No arg for -\\1 option", None),
    (r".*illegal option -- (.)", "\0Illegal option -\\1", None),
    (r"(export|readonly|unset|local|read): `([^=']*).*': not a valid identifier", r"\1: \2: bad variable name", 2),
    (r"(unset): (.*): bad variable name", r"\1: \2: bad variable name", 2),
    (r"exit: (.*): numeric argument required", r"exit: Illegal number: \1", 2),
    (r"return: (.*): numeric argument required", r"return: Illegal number: \1", 2),
    (r"kill: (.*): arguments must be process or job IDs", r"kill: Illegal number: \1", 2),
    (r"kill: (.*): invalid signal specification", r"kill: invalid signal number or name: \1", 2),
    (r"kill: (%.*): no such job", r"kill: No such job: \1", 2),
    (r"printf: (.*): invalid number", r"printf: \1: expected numeric value", 1),
    (r"printf: `(.*)': .*", r"printf: \1: invalid directive", 2),
    (r"umask: .*octal number.*", r"umask: Illegal number: {first}", 2),
    (r"umask: (?!Illegal option).*", r"umask: Illegal mode: {first}", 2),
    (r"(fg|bg): no job control", r"\1: No current job", 2),
    (r"(alias|unalias): (.*): not found", r"\1: \2 not found", 1),
]
_ASH_WORDS: list[tuple[str, str, Optional[int]]] = [
    (r"(test|\[): (.+): integer expression expected", r"\1: \2: bad number", 2),
    (r"(test|\[): : integer expression expected", r"\1: bad number", 2),
    (r"(\[): missing `\]'", r"\1: missing ]", 2),
    (r"local: not in a function", "local: not in a function", 2),
    (r".*option requires an argument -- (.)", "\0No arg for -\\1 option", None),
    (r".*illegal option -- (.)", "\0Illegal option -\\1", None),
    (r"(export|readonly|unset|local|read): `([^=']*).*': not a valid identifier", r"\1: \2: bad variable name", 2),
    (r"(exit|return): (.*): numeric argument required", r"\1: Illegal number: \2", 2),
    (r"kill: (.*): invalid signal specification", r"kill: bad signal name '\1'", 1),
    (r"umask: (?!Illegal option).*", r"umask: illegal mode: {first}", 1),
    (r"trap: (.*): invalid signal specification", r"trap: \1: invalid signal specification", 1),
    (r"let: .*\(error token is .*", "let: arithmetic syntax error", 2),
    (r"let: expression expected", "let: expression expected", 2),
    (r"(fg|bg): no job control", r"\1: No current job", 1),
]
_COMPILED = {name: [(re.compile(old, re.S), new, status) for old, new, status in rows] for name, rows in (("dash", _DASH), ("ash", _ASH_WORDS))}


def builtins(voice: Voice) -> set[str]:
    return _ASH if voice.ash else _COMMON


def _reworded(voice: Voice, base: str, args: list[str], message: str) -> tuple[str, Optional[int]]:
    operands = [a for a in args if a != "]"] + ["", ""]
    if voice.ash and message.startswith("kill: invalid number"):
        message = f"kill: {args[1] if args[:1] == ['-s'] else operands[0].lstrip('-')}: invalid signal specification" if (
            args[:1] == ["-s"] or operands[0].startswith("-")) else message
    if voice.ash and not message.startswith(f"{base}: "):
        # Already without the builtin's name in front of it.
        message = f"{base}: {message}"
    elif voice.ash:
        message = re.sub(r"^(\S+): line \d+: ", r"\1: ", message)
    for old, new, status in _COMPILED["ash" if voice.ash else "dash"]:
        if old.fullmatch(message):
            said = old.sub(new, message)
            return said.replace("{first}", operands[0]).replace("{second}", operands[1]), status
    return message, None


def _export(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    if args not in ([], ["-p"]):
        return None
    env = line.emulator._env(line.shell, line.username, line.is_root)
    return "".join(f"export {name}='{value}'\n" for name, value in sorted(env.items())), 0


def finished(line: "_Line", base: str, args: list[str], said: str, status: int) -> Answer:
    """A builtin's answer, worked out as bash's, in this shell's words.

    A mistake in a special builtin is the end of a script.
    """
    voice, changed = line.voice, None
    opening = re.compile(rf"{re.escape(voice.name)}: (?:line )?\d+: |{re.escape(voice.name)}: ")
    pieces = []
    for fd, text in split(said):
        if fd == STDERR and voice.name in text:
            lines = []
            for row in text.splitlines(keepends=True):
                found = opening.match(row)
                message, end = (row[found.end():].rstrip("\n"), row[-1:]) if found else (row.rstrip("\n"), row[-1:])
                told, new = _reworded(voice, base, args, message)
                if told.startswith("\0"):
                    row = told[1:] + end
                elif new is not None:
                    changed = new
                    row = voice.builtin(told) if end == "\n" else told
                lines.append(row)
            text = "".join(lines)
        pieces.append((fd, text))
    if changed is not None:
        status = changed
        ends(line, base, status)
    return join(pieces), status


def ends(line: "_Line", base: str, status: int) -> None:
    """The end of the script, when ``base`` is a special builtin."""
    from honeypot.core.modes import ShellExit

    if base in SPECIAL and line.voice.mode != INTERACTIVE:
        line.unwind = ShellExit(status)


def _wrong(line: "_Line", message: str, status: int) -> Answer:
    base = message.partition(":")[0]
    ends(line, base, status)
    return err(line.voice.builtin(message)), status


# -- the ones that are their own ------------------------------------------------------

def _described(line: "_Line", name: str, shown: bool) -> Optional[str]:
    """What ``name`` is: for ``type`` when ``shown``, else for ``command -v``."""
    from honeypot.core import applets

    shell, voice = line.shell, line.voice
    if name in _KEYWORDS:
        return f"{name} is a shell keyword" if shown else name
    if name in shell.aliases:
        return f"{name} is an alias for {shell.aliases[name]}" if shown else f"alias {name}='{shell.aliases[name]}'"
    if name in shell.functions:
        return f"{name} is a {'' if voice.ash else 'shell '}function" if shown else name
    if name in builtins(voice):
        special = "special " if name in SPECIAL - {"local"} else ""
        return f"{name} is a {special}shell builtin" if shown else name
    if voice.ash and applets.has(name):
        return f"{name} is {name}" if shown else name
    if "/" in name:
        found = name if line.fs.lookup(resolve_path(shell.cwd, name, shell.home)) is not None else None
    else:
        found = line.emulator._program_path(name, shell, line.username, line.is_root)
    if found is None:
        return None
    if "/" not in name:
        # Having looked, it remembers.
        if shown and name in shell.hashed and not voice.ash:
            return f"{name} is a tracked alias for {found}"
        shell.hashed.setdefault(name, 0)
    return f"{name} is {found}" if shown else found


def _type(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    out, status = [], 0
    for name in args:
        said = _described(line, name, True)
        out.append(said or f"{name}: not found")
        status = status if said else 127
    return "".join(row + "\n" for row in out), status


def _command(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    if args[:1] == ["-v"]:
        said = _described(line, args[1], False) if len(args) > 1 else None
        return (said + "\n", 0) if said else ("", 127)
    if args[:1] == ["-V"]:
        return _type(line, args[1:2], stdin)
    return ("", 0) if not args else None


def _alias(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    shell = line.shell
    if not args:
        return "".join(f"{name}='{value}'\n" for name, value in sorted(shell.aliases.items())), 0
    said, status = "", 0
    for arg in args:
        name, equals, value = arg.partition("=")
        if equals:
            if len(shell.aliases) < 128:
                shell.aliases[name] = value[:4096]
        elif name in shell.aliases:
            said += f"{name}='{shell.aliases[name]}'\n"
        else:
            said, status = said + err(f"alias: {name} not found\n"), 1
    return said, status


def _unalias(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    if args[:1] == ["-a"]:
        line.shell.aliases.clear()
        return "", 0
    missing = [name for name in args if line.shell.aliases.pop(name, None) is None]
    return err([f"unalias: {name} not found" for name in missing]), int(bool(missing))


def _set(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    if args != ["-o"]:
        return None
    names = (_ASH_SETTINGS if line.voice.ash else _DASH_SETTINGS).split()
    return ("" if line.voice.ash else "Current option settings\n") + "".join(
        f"{name:<15} {'on' if name in line.options else 'off'}\n" for name in names), 0


def _ulimit(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    if "-a" not in args or line.voice.ash:
        return None
    return "".join(f"{name:<20} {value}\n" for name, value in _DASH_LIMITS), 0


def _kill(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    ash = line.voice.ash
    if args[:1] == ["-l"]:
        if len(args) == 1:
            numbers = [n for n in range(0 if not ash else 1, 65) if n == 0 or signal_name(n)]
            return "".join((f"{n:>2}) {signal_name(n)}" if ash else signal_name(n) or "0") + "\n" for n in numbers), 0
        given = args[1]
        number = int(given) & 127 if given.isdecimal() and len(given) < 6 else None
        name = signal_name(number) if number is not None else None
        if ash:
            if number is not None:
                return (name or given) + "\n", 0
            number = signal_number(given)
            return (f"{number}\n", 0) if number is not None else _wrong(line, f"unknown signal '{given}'", 1)
        if name:
            return name + "\n", 0
        return _wrong(line, f"kill: invalid signal number or exit status: {given}" if given.isdecimal() else f"kill: Illegal number: {given}", 2)
    targets = args[2:] if args[:1] == ["-s"] else args[1:] if args[:1] and args[0].startswith("-") else args
    if targets:
        return None
    if ash:
        return err(f"{line.voice.name}: you need to specify whom to kill\n"), 1
    return err(line.voice.builtin("kill: Usage: kill [-s sigspec | -signum | -sigspec] [pid | job]... or\nkill -l [exitstatus]")), 2


def _getopts(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    if len(args) >= 2:
        return None
    return _wrong(line, "getopts: Usage: getopts optstring var [arg]", 2)


def _printf(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    if not args:
        return _wrong(line, "printf: usage: printf format [arg ...]", 2)
    if not line.voice.ash and re.match(r"-[^-]", args[0]):
        return _wrong(line, f"printf: Illegal option {args[0][:2]}", 2)
    return None


def _read(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    if args and re.fullmatch(r"-?\w+", args[0]) and not re.match(r"-|[A-Za-z_]", args[0]):
        return _wrong(line, f"read: {args[0]}: bad variable name", 2)
    if args or line.voice.ash:
        return None
    return _wrong(line, "read: arg count", 2)


#: Of ``test``; ``==`` is not one of dash's.
_UNARY = {f"-{letter}" for letter in "bcdefghknoprstuwxzLOGS"}
_BINARY = {"=", "!=", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef", "-a", "-o"}


def _test(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    return _tested(line, "test", args)


def _bracket(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    return _tested(line, "[", args[:-1]) if args[-1:] == ["]"] else None


def _tested(line: "_Line", base: str, words: list[str]) -> Optional[Answer]:
    """What is wrong with a test; None when it is one."""
    binary = _BINARY | ({"==", "=~"} if line.voice.ash else set())
    if len(words) not in (2, 3, 4) or words[0] in ("!", "(") or "-a" in words[1:-1] or "-o" in words[1:-1]:
        return None
    if len(words) == 2:
        if words[0] in _UNARY:
            return None
        if words[1] in ("-a", "-o"):
            return ("", 1) if not line.voice.ash else _wrong(line, f"{base}: argument expected", 2)
        if words[1] in binary:
            return _wrong(line, f"{base}: {words[1]}: argument expected", 2)
        odd = 0
    elif words[1] in binary and len(words) == 3:
        return None
    else:
        odd = 1 if words[0] in _UNARY else 0
    if line.voice.ash:
        return _wrong(line, f"{base}: {words[1 if words[0] not in _UNARY else 2]}: unknown operand", 2)
    return _wrong(line, f"{base}: {words[odd]}: unexpected operator", 2)


def _return(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    """Outside a function it is ``exit``."""
    from honeypot.core.modes import ShellExit

    if line.walker.calls or line.sourced or args and not args[0].isdecimal():
        return None
    status = int(args[0][:6]) & 0xFF if args else line.walker.status
    line.unwind = ShellExit(status)
    return "", status


def _shift(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    count = int(args[0][:6]) if args and args[0].isdecimal() else 1
    if count <= len(line.arguments):
        return None
    return ("", 1) if line.voice.ash else _wrong(line, "shift: can't shift that many", 2)


def _exec(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    if not args or not args[0].startswith("-") or args[0] == "--":
        return None
    return _wrong(line, f"exec: {args[0]}: not found", 127)


def _silent(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    return "", 0


def _wait(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    unknown = [a for a in args if a.isdecimal() and not any(job.pid == int(a) for job in line.shell.jobs)]
    if unknown:
        return "", 127
    # One that has ended is still known by its number, until it is asked for.
    over = line.shell.ended and all(re.fullmatch(r"%\d+", a) for a in args) and args
    return ("", 0) if over and not any(jobs.find(line.shell, a) for a in args) else None


def _help(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    from honeypot.core import applets

    return applets.shell_help(), 0


def _double(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    """ash's ``[[``, which is ``[`` with another end."""
    return line.emulator.run(["[", *args[:-1], "]"], line.shell, line.username, line.is_root, stdin) if args[-1:] == ["]]"] else (
        err(f"{line.voice.name}: missing ]]\n"), 2)


def _cd(line: "_Line", args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    del args[1:]  # the rest are not looked at
    return None


_OWN = {
    "type": _type, "command": _command, "alias": _alias, "unalias": _unalias, "set": _set, "ulimit": _ulimit, "kill": _kill,
    "getopts": _getopts, "printf": _printf, "read": _read, "return": _return, "shift": _shift, "break": _silent, "continue": _silent,
    "wait": _wait, "export": _export, "test": _test, "[": _bracket, "exec": _exec, "help": _help, "[[": _double, "cd": _cd,
}


def answer(line: "_Line", base: str, args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    """This shell's own answer; None where bash's will do, or is reworded."""
    handler = _OWN.get(base)
    return handler(line, args, stdin) if handler is not None else None
