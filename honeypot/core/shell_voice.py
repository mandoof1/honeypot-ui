"""How the shell words its own complaints.

The same mistake reads differently depending on how the shell was started,
and a client that asked for ``ssh host 'nosuch'`` and got back ``nosuch:
command not found`` has not been talking to bash, which would have said
``bash: nosuch: command not found``. The forms here were read off bash 5.0
and dash 0.5.10 on Ubuntu 20.04, run each way:

======================  ==========================================
at a prompt             ``-bash: cd: /x: No such file or directory``
``ssh host 'cd /x'``    ``bash: line 0: cd: /x: No such …``
``ssh host < script``   ``-bash: line 3: cd: /x: No such …``
``./x.sh``              ``./x.sh: line 3: cd: /x: No such …``
``sh -c 'cd /x'``       ``sh: 1: cd: can't cd to /x``
``busybox sh -c …``     ``sh: cd: line 1: can't cd to /x: No such …``
======================  ==========================================

With ``-c`` bash counts lines from zero, and leaves the number out on the
first line unless a builtin is the one complaining.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Optional

from honeypot.core.shell_parser import SyntaxProblem

from honeypot.core.program_texts import suggestion

INTERACTIVE = "interactive"
COMMAND = "command"  # -c
INPUT = "input"      # a script, from a file or from standard input

_DASH_FILE = {
    "No such file or directory": "not found",
    "Is a directory": "Permission denied",
}
#: What dash was waiting for when the input ended.
_DASH_TOKENS = {"newline": "newline", "redirection": "redirection"}
#: What it says when the input ends before one of these is closed.
_DASH_UNFINISHED = {
    "'": "Unterminated quoted string", '"': "Unterminated quoted string", "`": "EOF in backquote substitution", "}": "Missing '}'",
    "))": "Missing '))'",
    ")": 'end of file unexpected (expecting ")")',
}
_SHORT_ESCAPES = {"\a": "\\a", "\b": "\\b", "\t": "\\t", "\n": "\\n", "\v": "\\v", "\f": "\\f", "\r": "\\r", "\x1b": "\\E",
                  "\\": "\\\\", "'": "\\'"}


def _as_bash_shows(token: str) -> str:
    """A token as bash names it: in ``$'…'`` when some of it cannot be printed.

    It puts a mark of its own before two of the control characters, and shows
    that as well.
    """
    token = re.sub(r"\$(?=['\"])", "", re.sub("([\x01\x7f])", "\x01\\1", token))

    def printable(ch: str) -> bool:
        return unicodedata.category(ch) not in ("Cc", "Cs", "Cn", "Zl", "Zp")

    if all(map(printable, token)):
        return token
    return "$'" + "".join(
        _SHORT_ESCAPES.get(ch) or (ch if printable(ch) else "".join(f"\\{byte:03o}" for byte in ch.encode("utf-8", "surrogateescape")))
        for ch in token) + "'"


_RESERVED_WORDS = set("if then elif else fi for while until do done case esac { } !".split())


class Voice:
    def __init__(self, name: str = "-bash", mode: str = INTERACTIVE, dash: bool = False, ash: bool = False) -> None:
        self.name = name
        self.mode = mode
        #: ``ash`` is busybox's shell: dash's grammar, with words of its own.
        self.dash = dash or ash
        self.ash = ash
        #: The builtin whose text is being run: ``eval`` is named in a complaint.
        self.within = ""
        #: Lines of the same input that came before the text being run.
        self.offset = 0
        #: The line of the input the running statement is on, from zero.
        self.line = 0

    def _prefix(self, builtin: bool) -> str:
        if self.ash:
            place = f"line {self.line + 1}: " if self.within or self.mode == INPUT and "." in self.name else ""
            return f"{self.name}: {self.within}{place}"
        if self.dash:
            return f"{self.name}: {self.line + 1}: {self.within}"
        if self.mode == INTERACTIVE:
            return f"{self.name}: "
        if self.mode == INPUT:
            return f"{self.name}: line {self.line + 1}: "
        if builtin or self.line:
            return f"{self.name}: line {self.line}: "
        return f"{self.name}: "

    def builtin(self, message: str) -> str:
        """A builtin's complaint: ``kill: (9) - No such process``."""
        if self.ash:
            return self._from_ash(message)
        if self.dash and message.startswith("cd: ") and ": " in message[4:]:
            message = "cd: can't cd to " + message[4:].rsplit(": ", 1)[0]
        elif self.dash and message.startswith("kill: ("):
            message = "kill: " + message.rsplit(" - ", 1)[-1] + "\n"
        return self._prefix(True) + message + "\n"

    def _from_ash(self, message: str) -> str:
        """``name: cd: line 3: …``, and for its applets no name of the builtin."""
        base, _colon, rest = message.partition(": ")
        killed = re.fullmatch(r"\((-?\d+)\) - (.*)", rest)
        if base == "kill":
            said = (f"can't kill pid {killed[1]}: {killed[2]}" if killed else "you need to specify whom to kill" if rest.startswith("usage")
                    else f"invalid number '{rest.partition(':')[0]}'")
            return f"{self.name}: {said}\n"
        if base in ("test", "["):
            return f"{self.name}: {rest}\n"
        if base == "cd" and ": " in rest:
            rest = f"can't cd to {rest}"
        place = "" if self.mode == INTERACTIVE else f"line {self.line + 1}: "
        return f"{self.name}: {base}: {place}{rest}\n" if rest else f"{self.name}: {place}{message}\n"

    def command_not_found(self, name: str, is_root: bool = True) -> str:
        if self.dash:
            return self._prefix(False) + f"{name}: not found\n"
        if self.mode == INTERACTIVE:
            # Ubuntu's command-not-found hook answers here, without a prefix.
            return suggestion(name, is_root) or f"{name}: command not found\n"
        return self._prefix(False) + f"{name}: command not found\n"

    def cannot_run(self, name: str, reason: str) -> str:
        """``./x``: missing, a directory, or not executable."""
        if self.dash:
            reason = _DASH_FILE.get(reason, reason)
        return self._prefix(False) + f"{name}: {reason}\n"

    def cannot_open(self, name: str, reason: str, writing: bool) -> str:
        """A redirection that failed."""
        if self.ash:
            reason = {"No such file or directory": "nonexistent directory" if writing else "no such file"}.get(reason, reason)
            return self._prefix(False) + f"can't {'create' if writing else 'open'} {name}: {reason}\n"
        if self.dash:
            if reason == "No such file or directory":
                reason = "Directory nonexistent" if writing else "No such file"
            return self._prefix(False) + f"cannot {'create' if writing else 'open'} {name}: {reason}\n"
        return self._prefix(False) + f"{name}: {reason}\n"

    def _as_dash(self) -> "Voice":
        voice = Voice(self.name, self.mode, True)
        voice.offset, voice.line = self.offset, self.line
        return voice

    def error(self, message: str) -> str:
        return self._prefix(False) + message + "\n"

    def syntax(self, problem: SyntaxProblem, lines: int, within: str = "") -> tuple[str, int]:
        """The message for a line that does not parse, and its exit status.

        ``lines`` is how many lines the input has; bash names the one after
        the last when it reached the end still looking for something.
        """
        if self.dash:
            number = problem.line + 1 if problem.kind in ("token", "name") else lines
            place = f"{self.name}: {self.offset + number}: {self.within}"
            if self.ash:
                said, status = self._as_dash().syntax(problem, lines, within)
                place = f"{self.name}: line {self.offset + number}: " if self.mode == INPUT and "." in self.name else f"{self.name}: "
                told = said.partition("Syntax error: ")[2].replace("Unterminated quoted string", "unterminated quoted string")
                told = re.sub(r"^(.*) unexpected( \(expecting .*)?$", r"unexpected \1\2", told)
                told = re.sub(r"^(?:Bad|Missing)", lambda m: m.group().lower(), told)
                return f"{place}syntax error: {told}", status
            wanted = f' (expecting "{problem.expecting}")' if problem.expecting else ""
            wanted = wanted.replace('"word"', "word")
            if problem.expecting == "a variable":
                return f"{place}Syntax error: Bad for loop variable\n", 2
            if problem.kind == "match" and problem.detail in _DASH_UNFINISHED:
                return f"{place}Syntax error: {_DASH_UNFINISHED[problem.detail]}\n", 2
            if problem.kind == "name":
                return f"{place}Syntax error: Bad function name\n", 2
            if problem.kind == "token":
                token = _DASH_TOKENS.get(problem.detail, f'"{problem.detail}"')
                if problem.expecting and not re.match(r"[;|&<>()]", problem.detail) and problem.detail not in {"newline", *_RESERVED_WORDS}:
                    token = "word"
                return f"{place}Syntax error: {token} unexpected{wanted}\n", 2
            return f"{place}Syntax error: end of file unexpected{wanted}\n", 2

        first = self.offset
        name = self.name
        if within:
            name += f": {within}"
        elif self.mode == COMMAND:
            name += ": -c"
        elif self.mode == INPUT:
            first += 1
        status = 1 if self.mode == COMMAND else 2

        def place(line: int) -> str:
            return f"{name}: " if self.mode == INTERACTIVE and not within else f"{name}: line {line + first}: "

        if problem.kind == "token":
            text = f"{place(problem.line)}syntax error near unexpected token `{_as_bash_shows(problem.detail)}'\n"
            if self.mode != INTERACTIVE or within:
                text += f"{place(problem.line)}`{problem.text}'\n"
            return text, status
        text = ""
        if problem.kind == "match":
            text = f"{place(problem.line)}unexpected EOF while looking for matching `{problem.detail}'\n"
            if problem.expecting == "elements":
                return text, status
        return text + f"{place(lines)}syntax error: unexpected end of file\n", status


def for_script(name: str, first_line: Optional[bytes]) -> Voice:
    """The voice of ``./name``: its interpreter line decides which shell."""
    head = (first_line or b"").split(b"\n", 1)[0]
    dash = head.startswith(b"#!") and head.rstrip().endswith((b"/sh", b"/dash", b"env sh"))
    return Voice(name, INPUT, dash)
