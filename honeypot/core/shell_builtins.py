"""Builtins that work on the state of the shell running them.

``modes`` keeps the ones that decide what runs next — ``exit``, ``eval``,
``source`` — and :class:`~.commands.CommandEmulator` the ones that only
print. The rest are here: each takes the running shell (``modes._Line``), its
arguments and its standard input, and returns output and status.
"""

from __future__ import annotations

import re
from typing import Callable, Optional

from honeypot.core import jobs
from honeypot.core.shell_text import function_text
from honeypot.core.shell_syntax import (
    ARRAY_SEPARATOR,
    EMPTY_MAP,
    MAX_VARIABLE_CHARS,
    change_directory,
    elements,
    evaluate_arithmetic,
    keys,
    split_assignment,
)
from honeypot.core.streams import err
from honeypot.core.vfs import PROGRAMS

Answer = tuple[str, int]

_NAME = re.compile(r"[A-Za-z_]\w*")
#: dash has none of these.
_BASH_ONLY = {
    "declare", "typeset", "mapfile", "readarray", "pushd", "popd", "dirs", "disown", "builtin", "enable", "shopt",
    "bind", "caller", "compgen", "complete", "logout", "suspend",
}
_MAX_ARRAY = 1024


def run(line, name: str, args: list[str], stdin: Optional[bytes]) -> Optional[Answer]:
    """Run one of them; None when ``name`` is not one."""
    handler = _HANDLERS.get(name)
    if handler is None or (line.voice.dash and name in _BASH_ONLY):
        return None
    return handler(line, name, args, stdin)


def known(name: str, dash: bool) -> bool:
    return name in _HANDLERS and not (dash and name in _BASH_ONLY)


def _split(args: list[str]) -> tuple[str, list[str]]:
    """Option letters, and what is not an option."""
    flags = ""
    for index, arg in enumerate(args):
        if arg == "--":
            return flags, args[index + 1:]
        if not re.fullmatch(r"-[A-Za-z]+", arg):
            return flags, args[index:]
        flags += arg[1:]
    return flags, []


# -- variables ----------------------------------------------------------------

def shown_value(value: str) -> str:
    """A value the way ``declare -p`` writes it."""
    def quoted(text: str) -> str:
        return '"' + re.sub(r'(["\\$`])', r"\\\1", text) + '"'

    if ARRAY_SEPARATOR not in value:
        return quoted(value)
    pairs = zip(keys(value), elements(value))
    if value.startswith(EMPTY_MAP):
        return "(" + "".join(f"[{key}]={quoted(held)} " for key, held in pairs) + ")"
    return "(" + " ".join(f"[{key}]={quoted(held)}" for key, held in pairs) + ")"


def _listed(line, names: list[str], only_readonly: bool = False) -> Answer:
    shell = line.shell
    out, status = "", 0
    for name in names or sorted(shell.variables):
        value = shell.variables.get(name, shell.env.get(name))
        if value is None:
            out += err(line.voice.builtin(f"declare: {name}: not found"))
            status = 1
            continue
        if only_readonly and name not in shell.readonly:
            continue
        letters = "A" if value.startswith(EMPTY_MAP) else "a" if ARRAY_SEPARATOR in value else ""
        kind = shell.kinds.get(name, "")
        letters += ("i" if "i" in kind else "") + ("r" if name in shell.readonly else "") + ("x" if name in shell.env else "")
        letters += kind.replace("i", "")
        if line.voice.dash:
            quoted = value.replace("'", "'\"'\"'")
            out += f"{'readonly' if only_readonly else 'export'} {name}='{quoted}'\n"
            continue
        out += f"declare -{letters or '-'} {name}={shown_value(value)}\n"
    return out, status


def _declare(line, base: str, args: list[str], stdin: Optional[bytes]) -> Answer:
    """``declare``, ``typeset``, ``local`` and ``readonly``."""
    shell, voice = line.shell, line.voice
    flags, operands = _split([a for a in args if not a.startswith("+")])
    dropped = "".join(a[1:] for a in args if a.startswith("+"))
    if base == "local" and not line.frames:
        return err(voice.builtin("local: can only be used in a function" if not voice.dash else "local: not in a function")), 1
    if "f" in flags or "F" in flags:
        names = operands or sorted(shell.functions)
        if operands and not all(name in shell.functions for name in operands):
            return "", 1
        if "F" in flags:
            return "".join(f"{name}\n" if operands else f"declare -f {name}\n" for name in names), 0
        return "".join(function_text(name, shell.functions[name]) for name in names), 0
    if "p" in flags or not operands:
        return _listed(line, operands, only_readonly=base == "readonly" or "r" in flags)
    out, status = "", 0
    for operand in operands[:_MAX_ARRAY]:
        match = _NAME.match(operand)
        if match is None or not re.match(r"(\[[^\]]*\])?\+?=|$", operand[match.end():]):
            out += err(voice.builtin(f"{base}: `{operand[:200]}': not a valid identifier"))
            status = 1
            continue
        name = match.group()
        if name in shell.readonly and "=" in operand:
            out += err(voice.builtin(f"{base}: {name}: readonly variable") if not voice.dash
                       else voice.error(f"{base}: {name}: is read only"))
            status = 1
            continue
        if line.frames and base != "readonly" and "g" not in flags and name not in line.frames[-1]:
            line.frames[-1][name] = shell.variables.get(name)
            if "=" not in operand:
                shell.variables.pop(name, None)
        if "A" in flags and not (line.lookup(name) or "").startswith(EMPTY_MAP):
            line.assign(name, EMPTY_MAP)
        kind = "".join(letter for letter in "ilu" if (letter in flags or letter in shell.kinds.get(name, "")) and letter not in dropped)
        shell.kinds.pop(name, None)
        if kind and len(shell.kinds) < 256:
            shell.kinds[name] = kind
        change = split_assignment(operand, line.lookup)
        if change is not None:
            line.assign(name, line.added(name, operand, change[1]))
        if "x" in flags and len(shell.env) < 256:
            shell.env[name] = shell.variables.get(name, "")
        if (base == "readonly" or "r" in flags) and len(shell.readonly) < 256:
            shell.readonly.add(name)
    return out, status


def _unset(line, base: str, args: list[str], stdin: Optional[bytes]) -> Answer:
    shell = line.shell
    flags, operands = _split(args)
    out, status = "", 0
    for operand in operands[:_MAX_ARRAY]:
        element = re.fullmatch(r"([A-Za-z_]\w*)\[([^\]]+)\]", operand)
        name = element.group(1) if element else operand
        if name in shell.readonly and "f" not in flags:
            out += err(line.voice.builtin(f"unset: {name}: cannot unset: readonly variable"))
            status = 1
        elif element:
            held = shell.variables.get(name, "")
            if held.startswith(EMPTY_MAP):
                line.assign(name, EMPTY_MAP + "".join(
                    part + ARRAY_SEPARATOR for key, part in zip(keys(held), held.split(ARRAY_SEPARATOR)[1:-1])
                    if key != element.group(2)))
            elif element.group(2).isdecimal():
                line.assign(name, "".join(
                    e + ARRAY_SEPARATOR for i, e in enumerate(elements(held)) if i != int(element.group(2))))
        elif "f" in flags or (name in shell.functions and name not in shell.variables and "v" not in flags):
            shell.functions.pop(name, None)
        elif not re.fullmatch(r"[A-Za-z_]\w*", name):
            if "f" not in flags:
                out += err(line.voice.builtin(f"unset: {name[:200]}: bad variable name") if line.voice.dash
                           else line.voice.builtin(f"unset: `{name[:200]}': not a valid identifier"))
                status = 2 if line.voice.dash else 1
        else:
            shell.env.pop(name, None)
            shell.variables.pop(name, None)
            shell.kinds.pop(name, None)
            if len(shell.unset) < 256:
                shell.unset.add(name)
    return out, status


def _read(line, base: str, args: list[str], stdin: Optional[bytes]) -> Answer:
    """``read``: one line of the input into variables."""
    from honeypot.capture.shell_writes import read_fields

    if not stdin:
        # Nothing to read, or a terminal nobody is typing at.
        for name, _value in read_fields(args, "", " "):
            line.assign(name, "")
        return "", 1
    ends = b"\n"
    most = None
    for index, arg in enumerate(args[:-1]):
        if re.fullmatch(r"-\w*d", arg):
            ends = args[index + 1].encode("utf-8", "surrogateescape")[:1] or b"\0"
        elif re.fullmatch(r"-\w*[nN]", arg) and args[index + 1].isdecimal():
            most = int(args[index + 1][:6])
    text, found, _rest = stdin.partition(ends)
    for name, value in read_fields(args, text[:most].decode("utf-8", "surrogateescape"), line.lookup("IFS")):
        line.assign(name, value)
    return "", 0 if found or most is not None else 1


def _mapfile(line, base: str, args: list[str], stdin: Optional[bytes]) -> Answer:
    trim, most, name = False, _MAX_ARRAY, "MAPFILE"
    position = 0
    while position < len(args):
        arg = args[position]
        if arg == "-t":
            trim = True
        elif arg[:2] in ("-n", "-d", "-O", "-s", "-u", "-C", "-c"):
            value = arg[2:]
            if not value:
                position += 1
                value = args[position] if position < len(args) else ""
            if arg[1] == "n" and value.isdecimal():
                most = min(most, int(value[:6]) or most)
        else:
            name = arg
        position += 1
    found = (stdin or b"").decode("utf-8", "surrogateescape").splitlines(keepends=True)[:most]
    line.assign(name, "".join((text.rstrip("\n") if trim else text) + ARRAY_SEPARATOR for text in found))
    return "", 0


def _getopts(line, base: str, args: list[str], stdin: Optional[bytes]) -> Answer:
    voice = line.voice
    if len(args) < 2:
        return err("getopts: usage: getopts optstring name [arg]\n"), 2
    wanted, name, given = args[0], args[1], args[2:] or line.arguments
    index = line.lookup("OPTIND") or "1"
    index = int(index[:6]) if index.isdecimal() else 1
    at = line.shell.option_at if line.shell.option_at[0] == index else (index, 1)
    word = given[index - 1] if 0 < index <= len(given) else ""
    line.shell.variables.pop("OPTARG", None)

    def left() -> Answer:
        line.assign(name, "?")
        return "", 1

    if word == "--":
        line.assign("OPTIND", str(index + 1))
        return left()
    if len(word) < 2 or word[0] != "-":
        return left()
    letter = word[at[1]]
    position = at[1] + 1
    index, position = (index, position) if position < len(word) else (index + 1, 1)
    out = ""
    silent = wanted.startswith(":")
    spot = wanted.find(letter)
    if spot == -1 or letter == ":":
        out = "" if silent else err(f"{voice.name}: illegal option -- {letter}\n")
        if silent:
            line.assign("OPTARG", letter)
        letter = "?"
    elif wanted[spot + 1:spot + 2] == ":":
        if position > 1:
            value, index, position = word[position:], index + 1, 1
        elif index <= len(given):
            value, index = given[index - 1], index + 1
        else:
            value = None
        if value is not None:
            line.assign("OPTARG", value)
        elif silent:
            line.assign("OPTARG", letter)
            letter = ":"
        else:
            out = err(f"{voice.name}: option requires an argument -- {letter}\n")
            letter = "?"
    line.shell.option_at = (index, position)
    line.assign("OPTIND", str(index))
    line.assign(name, letter)
    return out, 0


# -- directories ---------------------------------------------------------------

def _shown_stack(line) -> str:
    home = line.shell.home
    return " ".join(
        "~" + path[len(home):] if path == home or path.startswith(home + "/") else path
        for path in [line.shell.cwd, *line.shell.stack]
    ) + "\n"


def _move(line, target: str) -> Optional[str]:
    """Change directory; the complaint when that cannot be done."""
    shell = line.shell
    path, error = change_directory([target], shell.cwd, shell.home, shell.previous_cwd, line.fs)
    if path is None:
        return error
    shell.previous_cwd, shell.cwd = shell.cwd, path
    line.data["cwd_after"] = path
    return None


def _pushd(line, base: str, args: list[str], stdin: Optional[bytes]) -> Answer:
    shell = line.shell
    if not args:
        if not shell.stack:
            return err(line.voice.builtin("pushd: no other directory")), 1
        target = shell.stack.pop(0)
    else:
        target = args[-1]
    before = shell.cwd
    error = _move(line, target)
    if error is not None:
        return err(line.voice.builtin(error.replace("cd: ", "pushd: ", 1))), 1
    shell.stack.insert(0, before)
    del shell.stack[64:]
    return _shown_stack(line), 0


def _popd(line, base: str, args: list[str], stdin: Optional[bytes]) -> Answer:
    if not line.shell.stack:
        return err(line.voice.builtin("popd: directory stack empty")), 1
    error = _move(line, line.shell.stack.pop(0))
    if error is not None:
        return err(line.voice.builtin(error.replace("cd: ", "popd: ", 1))), 1
    return _shown_stack(line), 0


def _dirs(line, base: str, args: list[str], stdin: Optional[bytes]) -> Answer:
    if "-c" in args:
        line.shell.stack.clear()
        return "", 0
    if "-l" in args:
        return " ".join([line.shell.cwd, *line.shell.stack]) + "\n", 0
    return _shown_stack(line).replace(" ", "\n") if "-p" in args else _shown_stack(line), 0


# -- the rest --------------------------------------------------------------------

def _bash_bucket(name: str) -> int:
    """Where bash keeps a command it remembers, which is the order it lists them."""
    number = 2166136261
    for byte in name.encode("utf-8", "surrogateescape"):
        number = (number * 16777619 & 0xFFFFFFFF) ^ byte
    return number & 63


def _dash_bucket(name: str) -> int:
    held = name.encode("utf-8", "surrogateescape")
    return ((held[0] << 4) + sum(held) & 0x7FFF) % 31


def _hash(line, base: str, args: list[str], stdin: Optional[bytes]) -> Answer:
    shell = line.shell
    flags, operands = _split(args)
    if "r" in flags:
        shell.hashed.clear()
        return "", 0
    if "d" in flags or "t" in flags:
        missing = [name for name in operands if name not in shell.hashed]
        found = [name for name in operands if name in shell.hashed and name in PROGRAMS]
        shown = "" if "d" in flags else "".join((f"{name}\t" if len(operands) > 1 else "") + f"{PROGRAMS[name]}\n" for name in found)
        for name in found if "d" in flags else ():
            del shell.hashed[name]
        return shown + err("".join(line.voice.builtin(f"hash: {name}: not found") for name in missing)), 1 if missing else 0
    out, status = "", 0
    for name in operands:
        if name in PROGRAMS:
            shell.hashed.setdefault(name, 0)
        else:
            out += err(line.voice.builtin(f"hash: {name}: not found"))
            status = 1
    if operands:
        return out, status
    if not shell.hashed:
        return "" if line.voice.dash else "hash: hash table empty\n", 0
    names = sorted((name for name in shell.hashed if name in PROGRAMS), key=_dash_bucket if line.voice.dash else _bash_bucket)
    if line.voice.dash:
        return "".join(f"{PROGRAMS[name]}\n" for name in names), 0
    rows = "".join(f"{shell.hashed[name]:4d}\t{PROGRAMS[name]}\n" for name in names)
    return "hits\tcommand\n" + rows, 0


def _times(line, base: str, args: list[str], stdin: Optional[bytes]) -> Answer:
    ran = len(line.shell.history)
    return f"0m0.0{20 + ran % 60:02d}s 0m0.00{ran % 10}s\n0m0.0{10 + ran * 3 % 80:02d}s 0m0.00{ran * 7 % 10}s\n", 0


def _disown(line, base: str, args: list[str], stdin: Optional[bytes]) -> Answer:
    return jobs.disown(line, args)


def _jobs(line, base: str, args: list[str], stdin: Optional[bytes]) -> Answer:
    return jobs.jobs(line, args)


def _quiet(line, base: str, args: list[str], stdin: Optional[bytes]) -> Answer:
    return "", 0


#: The ones a shell started as `sh` would treat specially.
_SPECIAL = (".", ":", "break", "continue", "eval", "exec", "exit", "export", "readonly", "return", "set", "shift", "source", "times",
            "trap", "unset")
_ALL = sorted({
    *_SPECIAL, "[", "alias", "bg", "bind", "builtin", "caller", "cd", "command", "compgen", "complete", "compopt", "declare", "dirs",
    "disown", "echo", "enable", "false", "fc", "fg", "getopts", "hash", "help", "history", "jobs", "kill", "let", "local", "logout",
    "mapfile", "popd", "printf", "pushd", "pwd", "read", "readarray", "shopt", "suspend", "test", "true", "type", "typeset", "ulimit",
    "umask", "unalias", "wait"})


def _enable(line, base: str, args: list[str], stdin: Optional[bytes]) -> Answer:
    flags = {letter for a in args if a.startswith("-") for letter in a[1:]}
    names = [a for a in args if not a.startswith("-")]
    if "f" in flags:
        path = names[0] if names else ""
        return err(line.voice.builtin(f"enable: cannot open shared object {path}: {path}: cannot open shared object file: "
                                      "No such file or directory")), 1
    if names:
        unknown = [name for name in names if name not in _ALL]
        return err("".join(line.voice.builtin(f"enable: {name}: not a shell builtin") for name in unknown)), int(bool(unknown))
    if "n" in flags and "a" not in flags:
        return "", 0
    return "".join(f"enable {name}\n" for name in (_SPECIAL if "s" in flags else _ALL)), 0


_HANDLERS: dict[str, Callable[..., Answer]] = {
    "declare": _declare, "typeset": _declare, "local": _declare, "readonly": _declare, "unset": _unset,
    "read": _read, "mapfile": _mapfile, "readarray": _mapfile, "getopts": _getopts,
    "pushd": _pushd, "popd": _popd, "dirs": _dirs,
    "hash": _hash, "times": _times, "disown": _disown, "jobs": _jobs,
    "bind": _quiet, "enable": _enable, "complete": _quiet, "compgen": _quiet, "suspend": _quiet,
}
