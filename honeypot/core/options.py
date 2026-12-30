"""How a program or a shell builtin refuses an option it does not have.

Almost every program here reads its options the same way (``getopt``), so
one table says for each of them which letters it refuses, which want a value
and what it prints; ``tools/real_attacks/record.py`` fills it from a stock
Ubuntu 20.04. A handler then only ever sees options the real program takes.

Anything the table is unsure of is let through: a wrong refusal of a command
that works is worse than a missing one.
"""

from __future__ import annotations

import gzip
import json
import logging
from functools import lru_cache
from pathlib import Path
from typing import Optional

from honeypot.core.streams import err

logger = logging.getLogger("honeypot.options")

_DATA = Path(__file__).parent / "recorded" / "options.json.gz"
_MAX_SHOWN = 200


@lru_cache(maxsize=1)
def _table() -> dict[str, dict]:
    try:
        with gzip.open(_DATA, "rt", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        logger.warning("No recorded options; wrong ones will be let through")
        return {"programs": {}, "builtins": {"bash": {}, "sh": {}}}


def _wrong_letter(word: str, bad: str, needs: str, rest: str, last: bool) -> tuple[str, str, bool]:
    """(what is wrong, the letter, whether the next word is a value)."""
    for index, letter in enumerate(word, start=1):
        if letter in bad:
            return "invalid", letter, False
        if letter in needs:
            if index < len(word):
                return "", "", False
            return ("missing", letter, False) if last else ("", "", True)
        if letter in rest or not (letter.isascii() and letter.isalnum()):
            return "", "", False
    return "", "", False


def _long(word: str, known: list[str], last: bool) -> tuple[str, bool]:
    """(the complaint, whether the next word is a value) for ``--word``."""
    name, given, _value = word.partition("=")
    if f"{name[:1]}*" in known:
        return "", False
    found = [option.rstrip("=") for option in known if option.startswith(name)]
    if not found:
        return f"unrecognized option '--{word[:_MAX_SHOWN]}'", False
    if name not in found and len(found) > 1:
        return f"option '--{name}' is ambiguous; possibilities: " + " ".join(f"'--{o}'" for o in found), False
    name = name if name in found else found[0]
    if given or name in known or f"{name}=" not in known:
        return "", False
    return (f"option '--{name}' requires an argument", False) if last else ("", True)


def refused(program: str, args: list[str], called: str = "") -> Optional[tuple[str, int]]:
    """(marked output, status) of a program given an option it does not take."""
    row = _table()["programs"].get(program)
    if row is None:
        return None
    letter, bad, needs, rest, permutes, (status, out, error), known, long = row
    called = called or program

    def answer(what: str, text: str, code: int, instead: str) -> tuple[str, int]:
        text = text.replace(instead, what, 1)
        if called != program:
            text = text.replace(f"{program}: ", f"{called}: ", 1).replace(f"'{program} --help'", f"'{called} --help'")
        return text, code

    position = 0
    while position < len(args):
        arg = args[position]
        position += 1
        if arg == "--":
            return None
        if arg == "-" or not arg.startswith("-"):
            if not permutes:
                return None
            continue
        last = position >= len(args)
        if arg.startswith("--"):
            if not known:
                return None
            what, takes_next = _long(arg[2:], known, last)
            if what:
                text, code = answer(what, long[2] or long[1], long[0], "unrecognized option '--nosuchoption'")
                return (err(text) if long[2] else text), code
        else:
            wrong, which, takes_next = _wrong_letter(arg[1:], bad, needs, rest, last)
            if wrong:
                what = f"invalid option -- '{which}'" if wrong == "invalid" else f"option requires an argument -- '{which}'"
                text, code = answer(what, error or out, status, f"invalid option -- '{letter}'")
                return (err(text) if error else text), code
        position += takes_next
    return None


def builtin_help(name: str = "") -> Optional[str]:
    """What bash's own ``help`` says: about one builtin, or the list of them."""
    return _table().get("help", {}).get(name)


def refused_by_shell(builtin: str, args: list[str], dash: bool) -> Optional[tuple[str, str]]:
    """(the complaint, the usage line under it) of a builtin, or None."""
    row = _table()["builtins"]["sh" if dash else "bash"].get(builtin)
    if row is None:
        return None
    bad, needs, usage = row[:3]
    position = 0
    while position < len(args):
        arg = args[position]
        position += 1
        if len(arg) < 2 or arg[0] != "-" or arg == "--":
            return None
        if arg.startswith("--"):
            return (f"{builtin}: Illegal option --", "") if dash else (f"{builtin}: --: invalid option", f"{usage}\n" if usage else "")
        wrong, which, takes_next = _wrong_letter(arg[1:], bad, needs, "", position >= len(args))
        if wrong and dash:
            return (f"{builtin}: Illegal option -{which}" if wrong == "invalid" else f"{builtin}: No arg for -{which} option"), ""
        if wrong:
            what = "invalid option" if wrong == "invalid" else "option requires an argument"
            return f"{builtin}: -{which}: {what}", f"{usage}\n" if usage else ""
        position += takes_next
    return None
