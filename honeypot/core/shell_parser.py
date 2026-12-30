"""Read a command line the way bash does, without running any of it.

The emulator used to work from a flat list of statements split on ``;``
``&&`` ``||`` and ``|``, with ``for``, ``while`` and ``if`` recognised
afterwards by looking at the first word of each. Everything the list could
not express came out as an unknown command, and that was not only a matter of
looks. ``{ wget http://…; }`` and ``(wget … || curl …) | sh`` are how loaders
are really written; the first recorded no download at all and the second
recorded the URL with the closing bracket on the end of it.

This is a recursive-descent parser for the part of the grammar attackers use:
lists, pipelines, redirections, here-documents, ``( )`` and ``{ }`` groups,
``if``/``elif``/``else``, ``for`` (both forms), ``while``, ``until``,
``case``, functions, ``[[ ]]`` and ``(( ))``. What bash rejects it rejects,
at the same token, because a shell that accepts ``ls )`` is not bash.

A statement is a pair ``(connector, stages)``: how it joins the one before it
(``;``, ``&&`` or ``||``) and the :class:`Stage` objects of its pipeline. A
stage is a simple command, or a compound one held in ``body``.

Nothing here expands anything. With ``mark`` the expansions found outside
single quotes are wrapped in markers for :class:`~.shell_syntax.Expander` to
resolve when the statement runs: ``X=1; echo $X`` is read before the
assignment has happened.
"""

from __future__ import annotations

import itertools
import logging
import re
from dataclasses import dataclass, field
from typing import Optional, Union

from honeypot.core.shell_syntax import ARRAY_KEY, ARRAY_SEPARATOR, CLOSE, GLOB, MAX_WORDS, OPEN, scrub, strip_markers
from honeypot.core.watchdog import Overrun, deadline

logger = logging.getLogger(__name__)

#: Bounds on how much structure one command line may carry. A line with
#: thousands of statements is an attempt to make the parser the expensive part.
MAX_STATEMENTS = 8192
MAX_STAGES = 32
#: Compound commands inside compound commands.
MAX_DEPTH = 24
#: Words one ``{a,b}`` or ``{1..9}`` may become.
MAX_BRACES = 131_072
#: And how many characters they may come to, together.
MAX_BRACE_CHARS = 2 * 1024 * 1024
#: Braces inside braces.
MAX_BRACE_DEPTH = 16
#: Seconds one line may take to read. Nothing known comes near it.
PARSE_SECONDS = 1.0
#: Most bytes kept of one here-document.
MAX_HEREDOC_BYTES = 16 * 1024 * 1024
#: Longest here-document whose variables are expanded.
MAX_MARKED_HEREDOC = 256 * 1024


# --------------------------------------------------------------------------
# What a line parses to
# --------------------------------------------------------------------------


@dataclass
class Redirect:
    #: ``>`` ``>>`` ``<`` ``<<<``, or ``>&`` for ``2>&1`` and ``2>&-``, whose
    #: target is then the descriptor copied from, or ``-``.
    op: str
    fd: int
    target: str
    #: Where in the text it stands. The capture interpreter and the emulator
    #: each parse the line; this is how they know a write to be the same one.
    at: int = -1
    #: ``>|``, which ``set -C`` does not stop.
    clobber: bool = False


@dataclass
class Stage:
    words: list[str] = field(default_factory=list)
    redirects: list[Redirect] = field(default_factory=list)
    heredoc: Optional[bytes] = None
    #: The here-document with its expansions marked, when it has any and its
    #: delimiter was not quoted.
    heredoc_text: Optional[str] = None
    body: Optional["Compound"] = None
    #: Line of the input this stage starts on, counting from zero.
    line: int = 0
    #: On the first stage of a pipeline: ``! a | b`` and ``a | b &``.
    negate: bool = False
    background: bool = False
    #: ``time`` stood in front: "t", or "p" for ``time -p``.
    timed: str = ""
    #: Whether the command's name was written without quoting any of it.
    bare: bool = True
    #: Where it stands: the text read, and from where to where in it.
    span: tuple[str, int, int] = field(default=("", 0, 0), repr=False, compare=False)


Statements = list[tuple[str, list[Stage]]]


@dataclass
class Block:
    """``{ …; }``, or ``( … )`` when it runs in a subshell."""

    statements: Statements
    subshell: bool = False


@dataclass
class For:
    """``for name in words``; ``words`` is None for ``for name; do``."""

    name: str
    words: Optional[list[str]]
    body: Statements
    #: ``select``, which asks for each value.
    select: bool = False


@dataclass
class ArithmeticFor:
    """``for ((start; condition; step))``."""

    start: str
    condition: str
    step: str
    body: Statements


@dataclass
class While:
    condition: Statements
    body: Statements
    until: bool = False


@dataclass
class If:
    branches: list[tuple[Statements, Statements]]
    otherwise: Optional[Statements] = None


@dataclass
class Case:
    word: str
    branches: list[tuple[list[str], Statements]]
    #: Branches ended with ``;;&``, after which the patterns below are tried.
    open_ended: set[int] = field(default_factory=set)


@dataclass
class Function:
    name: str
    body: Stage


Compound = Union[Block, For, ArithmeticFor, While, If, Case, Function]


def inner_statements(stage: Stage) -> list[Statements]:
    """The statement lists directly inside a compound command, if it is one."""
    body = stage.body
    if isinstance(body, Function):
        return inner_statements(body.body) if body.body.body is not None else [[("", [body.body])]]
    if isinstance(body, Block):
        return [body.statements]
    if isinstance(body, (For, ArithmeticFor)):
        return [body.body]
    if isinstance(body, While):
        return [body.condition, body.body]
    if isinstance(body, If):
        parts = [part for branch in body.branches for part in branch]
        return parts + ([body.otherwise] if body.otherwise else [])
    if isinstance(body, Case):
        return [statements for _patterns, statements in body.branches]
    return []


@dataclass
class SyntaxProblem:
    """Why a line does not parse, with what bash needs to say so."""

    #: ``name`` — ``detail`` will not do as the name of a function;
    #: ``token`` — an unexpected ``detail``; ``match`` — the end of the input
    #: came while looking for a closing ``detail``; ``end`` — it came inside a
    #: compound command.
    kind: str
    detail: str
    line: int
    #: The text of the offending line, which bash prints back.
    text: str = ""
    #: What ``sh`` says it wanted instead.
    expecting: str = ""

    @property
    def unfinished(self) -> bool:
        """Whether an interactive shell would ask for more instead."""
        return self.kind not in ("token", "name")


class _Problem(Exception):
    def __init__(self, kind: str, detail: str, line: int, expecting: str = "") -> None:
        super().__init__(f"{kind}: {detail}")
        self.problem = SyntaxProblem(kind, detail, line, expecting=expecting)


@dataclass
class Parsed:
    #: What runs: everything, or with a problem, the complete lines before it.
    statements: Statements
    problem: Optional[SyntaxProblem] = None
    #: A here-document was opened but its delimiter never arrived. An
    #: interactive shell keeps reading lines until it does.
    incomplete: bool = False
    #: The delimiters still owed, in order, with whether leading tabs are
    #: stripped before comparing (``<<-``).
    open_delimiters: list[tuple[str, bool]] = field(default_factory=list)


# --------------------------------------------------------------------------
# Escapes
# --------------------------------------------------------------------------

_SIMPLE_ESCAPES = {
    "a": b"\a", "b": b"\b", "e": b"\x1b", "E": b"\x1b", "f": b"\f",
    "n": b"\n", "r": b"\r", "t": b"\t", "v": b"\v", "\\": b"\\",
    "'": b"'", '"': b'"', "?": b"?",
}


def text_to_bytes(text: str) -> bytes:
    """Encode a word back to the bytes the shell would have had.

    ``surrogateescape`` round-trips any byte an ANSI-C escape produced.
    """
    return text.encode("utf-8", errors="surrogateescape")


def ansi_c(body: str) -> str:
    """The text of ``$'body'``."""
    data = interpret_escapes(text_to_bytes(body), octal_prefix_zero=False)[0]
    return data.decode("utf-8", errors="surrogateescape")


def interpret_escapes(data: bytes, octal_prefix_zero: bool) -> tuple[bytes, bool]:
    """Interpret backslash escapes as ``echo -e`` / ``printf`` do.

    Returns the bytes and whether a ``\\c`` asked for output to stop there.
    ``echo -e`` writes octal as ``\\0nnn``; ``printf`` and ``$'…'`` as ``\\nnn``.
    """
    out = bytearray()
    i, n = 0, len(data)
    while i < n:
        byte = data[i]
        if byte != 0x5C or i + 1 >= n:  # backslash
            out.append(byte)
            i += 1
            continue
        esc = chr(data[i + 1])
        if esc == "c":
            return bytes(out), True
        if esc == "x":
            digits = re.match(rb"[0-9A-Fa-f]{1,2}", data[i + 2:i + 4])
            if digits:
                out.append(int(digits.group(0), 16))
                i += 2 + len(digits.group(0))
                continue
            out += b"\\x"
            i += 2
            continue
        if esc in ("u", "U"):
            width = 4 if esc == "u" else 8
            digits = re.match(rb"[0-9A-Fa-f]{1,%d}" % width, data[i + 2:i + 2 + width])
            if digits:
                try:
                    out += chr(int(digits.group(0), 16)).encode("utf-8", "surrogatepass")
                except (ValueError, OverflowError):
                    pass
                i += 2 + len(digits.group(0))
                continue
        if esc.isdecimal() and esc < "8":
            # ``echo -e`` needs the leading zero; ``printf`` does not.
            if octal_prefix_zero:
                if esc == "0":
                    digits = re.match(rb"[0-7]{0,3}", data[i + 2:i + 5])
                    value = digits.group(0) if digits else b""
                    out.append(int(value, 8) & 0xFF if value else 0)
                    i += 2 + len(value)
                    continue
            else:
                digits = re.match(rb"[0-7]{1,3}", data[i + 1:i + 4])
                if digits:
                    out.append(int(digits.group(0), 8) & 0xFF)
                    i += 1 + len(digits.group(0))
                    continue
        simple = _SIMPLE_ESCAPES.get(esc)
        if simple is not None:
            out += simple
        else:
            out += b"\\" + bytes([data[i + 1]])
        i += 2
    return bytes(out), False


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

#: Characters that mean nothing to the lexer: not a separator, a quote, an
#: escape, an expansion or a wildcard.
_PLAIN_RUN = re.compile(r"[^ \t\r\n;|&<>()\\'\"$`*?\[{},]+")
#: ``$NAME`` and the single-character parameters ``$?`` ``$$`` ``$#`` ``$1``…
_VARIABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[?$#!@*0-9-]")
_RESERVED = re.compile(
    r"(?:if|then|elif|else|fi|for|while|until|do|done|case|esac|select|function|\{|\}|!|\[\[)"
    r"(?=[ \t\r\n;|&<>()]|$)"
)
_TIME = re.compile(r"time(?=[ \t\r\n;|&<>()]|$)([ \t]+-p(?=[ \t\r\n;|&<>()]|$))?")
_FUNCTION = re.compile(r"""((?:[^ \t\r\n;|&<>()'"`\\$=]|\\.|'[^']*'|"[^"`$]*"|\$\w+)+)[ \t]*\([ \t]*\)""")
#: What ``sh`` will have for the name of one.
_GOOD_NAME = re.compile(r"[A-Za-z_]\w*")
_SUBSCRIPT = re.compile(r"[A-Za-z_]\w*\[")
_ARRAY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=$")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_OPERATOR = re.compile(r";;|;|&&|&>>|&>|&|\|\||\|&|\||<<<|<<-|<<|<&|<>|<|>>|>&|>\||>|\(|\)|\n")
_ASSIGNS = re.compile(r"[A-Za-z_]\w*=")
_LATER_TILDE = re.compile(r":(~[\w.-]*)(?=[/:]|$)")
_TILDE = re.compile(r"([A-Za-z_]\w*=)?(~(?:[+-]|[\w.-]*))(?=[/ \t\r\n;|&<>():]|$)")
_WORD_TOKEN = re.compile(r"[^ \t\r\n;|&<>()]+")

#: Stand for an unquoted ``{`` ``,`` ``}`` until the word is complete, so
#: that ``{a,b}`` expands and ``"{a,b}"`` does not. Private-use characters,
#: which the input is scrubbed of.
_BRACE_OPEN, _BRACE_COMMA, _BRACE_CLOSE = "\ue003", "\ue004", "\ue005"
_BRACES = str.maketrans({_BRACE_OPEN: "{", _BRACE_COMMA: ",", _BRACE_CLOSE: "}"})
_QUOTE = "\ue007"
_PRIVATE = re.compile(f"[{_BRACE_OPEN}{_BRACE_COMMA}{_BRACE_CLOSE}{ARRAY_SEPARATOR}{ARRAY_KEY}{_QUOTE}]")


@dataclass
class _Pending:
    stage: Stage
    delimiter: str
    strip_tabs: bool
    quoted: bool = False


class Parser:
    def __init__(self, text: str, mark: bool = False, dash: bool = False, ash: bool = False) -> None:
        #: busybox's shell is dash with some of bash's additions.
        self.ash = ash
        self.mark = mark
        self.dash = dash
        self.text = _PRIVATE.sub("\ufffd", scrub(text)) if mark else text
        self.pos = 0
        self.line = 0
        #: How far the subscript of an array element being read goes.
        self._subscript_end = 0
        #: The quote :meth:`_matching` last reached the end inside.
        self._open_quote = ""
        self._pending: list[_Pending] = []
        self._words = 0
        self._statements = 0
        self._depth = 0
        self.incomplete = False
        self.open_delimiters: list[tuple[str, bool]] = []

    # -- entry points -----------------------------------------------------

    def parse(self) -> Parsed:
        """The whole input, a complete line at a time as bash reads it.

        A mistake on the third line of a script does not stop the first two
        from running.
        """
        done: Statements = []
        problem = None
        while self.pos < len(self.text):
            started = self.pos
            try:
                done.extend(self._line_of_statements())
            except _Problem as found:
                problem = found.problem
                self._describe(problem, started)
                break
            except RecursionError:  # pragma: no cover - _enter() comes first
                problem = SyntaxProblem("token", "(", self.line)
                break
        if self._pending:
            self.incomplete = True
            self.open_delimiters.extend((p.delimiter, p.strip_tabs) for p in self._pending)
        return Parsed(done, problem, self.incomplete, self.open_delimiters)

    def _describe(self, problem: SyntaxProblem, started: int) -> None:
        if problem.kind == "token":
            position = min(self.pos, len(self.text))
            # The line the token is on; a newline token belongs to the line
            # it ends.
            begin = self.text.rfind("\n", 0, position) + 1
            end = self.text.find("\n", position)
            problem.text = self.text[begin:end if end != -1 else len(self.text)]
            problem.line = self.text.count("\n", 0, position)
        elif problem.kind == "match":
            problem.text = self.text[started:]

    # -- helpers ----------------------------------------------------------

    def _enter(self) -> None:
        self._depth += 1
        if self._depth > MAX_DEPTH:
            raise _Problem("token", "(", self.line)

    def _leave(self) -> None:
        self._depth -= 1

    def _at(self, literal: str) -> bool:
        return self.text.startswith(literal, self.pos)

    def _blank(self) -> None:
        """Skip blanks, joined lines and a comment, but not a newline."""
        text = self.text
        while self.pos < len(text):
            ch = text[self.pos]
            if ch in " \t\r":
                self.pos += 1
            elif ch == "\\" and text.startswith("\\\n", self.pos):
                self.pos += 2
                self.line += 1
            elif ch == "#" and (self.pos == 0 or text[self.pos - 1] in " \t\r\n;|&()"):
                end = text.find("\n", self.pos)
                self.pos = len(text) if end == -1 else end
            else:
                return

    def _newline(self) -> None:
        self.pos += 1
        self.line += 1
        self._read_heredoc_bodies()

    def _skip_newlines(self) -> None:
        self._blank()
        while self.pos < len(self.text) and self.text[self.pos] == "\n":
            self._newline()
            self._blank()

    def _unexpected(self, expecting: str = "") -> _Problem:
        """The problem of whatever is here not belonging here."""
        self._blank()
        if self.dash and expecting == ";;" and self.text[self.pos - 1:self.pos + 1] == ";&":
            return _Problem("token", "&", self.line)
        if self.pos >= len(self.text):
            return _Problem("end", "", self.line, expecting)
        operator = _OPERATOR.match(self.text, self.pos)
        if operator:
            token = operator.group(0)
            return _Problem("token", "newline" if token == "\n" else token, self.line, expecting)
        # The shell has read the whole word by now, so a quote left open in it
        # is what it complains of.
        started, line = self.pos, self.line
        self._word()
        word = self.text[started:self.pos] or self.text[started]
        self.pos, self.line = started, line
        return _Problem("token", word, self.line, expecting)

    def _reserved(self) -> str:
        """The reserved word here, or ``""``. It is not consumed."""
        match = _RESERVED.match(self.text, self.pos)
        word = match.group(0) if match else ""
        return "" if self.dash and (word in ("[[", "select") or word == "function" and not self.ash) else word

    def _expect(self, word: str) -> None:
        self._skip_newlines()
        if self._reserved() != word:
            raise self._unexpected(word)
        self.pos += len(word)

    # -- lists ------------------------------------------------------------

    def _line_of_statements(self) -> Statements:
        """One newline-terminated list at the top level."""
        self._blank()
        if self.pos < len(self.text) and self.text[self.pos] == "\n":
            self._newline()
            return []
        if self.pos >= len(self.text):
            return []
        statements = self._list(frozenset(), one_line=True)
        if self.pos < len(self.text) and self.text[self.pos] == "\n":
            self._newline()
        return statements

    def _list(self, stop: frozenset, closer: str = "", one_line: bool = False) -> Statements:
        """Statements up to a reserved word in ``stop`` or the ``closer``.

        The terminator is left for the caller, who knows what it means. A
        list that ends with nothing in it is a mistake wherever a list is
        required, and bash says so at the terminator.
        """
        out: Statements = []
        connector = ";"
        wanted = closer or ("fi" if "fi" in stop else "".join(stop))
        began = self.pos
        while True:
            if one_line:
                self._blank()
                if self.pos < len(self.text) and self.text[self.pos] == "\n":
                    return out
            else:
                self._skip_newlines()
            if self.pos >= len(self.text):
                if one_line:
                    return out
                raise _Problem("end", "", self.line, wanted if out or "\n" not in self.text[began:] else "")
            if closer and self._at(closer):
                if not out and closer != ";;":
                    raise self._unexpected()
                return out
            if closer == ";;" and self._reserved() == "esac":
                return out
            word = self._reserved()
            if word in stop and word:
                if not out:
                    raise self._unexpected()
                return out
            if out and not self._starts_command():
                raise self._unexpected(wanted)

            stages = self._pipeline()
            self._statements += 1
            if self._statements <= MAX_STATEMENTS:
                out.append((connector, stages))
            connector = ";"

            self._blank()
            if self._at("&&") or self._at("||"):
                connector = self.text[self.pos:self.pos + 2]
                self.pos += 2
                self._skip_newlines()
                if self.pos >= len(self.text):
                    raise _Problem("end", "", self.line)
                if not self._starts_command():
                    raise self._unexpected()
                # Straight on to the right-hand side, past the checks for a
                # terminator above: `a && done` is a mistake at `done`.
                while True:
                    stages = self._pipeline()
                    self._statements += 1
                    if self._statements <= MAX_STATEMENTS:
                        out.append((connector, stages))
                    connector = ";"
                    self._blank()
                    if not (self._at("&&") or self._at("||")):
                        break
                    connector = self.text[self.pos:self.pos + 2]
                    self.pos += 2
                    self._skip_newlines()
                    if self.pos >= len(self.text):
                        raise _Problem("end", "", self.line)
                connector = ";"
            if self.pos >= len(self.text):
                continue
            ch = self.text[self.pos]
            if ch == "\n" or (closer and self._at(closer)):
                continue
            if self._at(";;"):
                raise self._unexpected()
            if ch == ";" or ch == "&":
                if ch == "&" and out:
                    out[-1][1][0].background = True
                self.pos += 1
                continue
            raise self._unexpected()

    def _starts_command(self) -> bool:
        if self.pos >= len(self.text):
            return False
        ch = self.text[self.pos]
        if ch in "\n;|)" or (ch == "&" and not (self._at("&>") and (self.ash or not self.dash))):
            return False
        return self._reserved() not in ("then", "elif", "else", "fi", "do", "done", "esac", "}")

    def _pipeline(self) -> list[Stage]:
        negate, timed = False, ""
        self._blank()
        while True:
            if self._reserved() == "!":
                negate = not negate
                self.pos += 1
            elif not self.dash and (word := _TIME.match(self.text, self.pos)) is not None:
                # A word of the shell's, which times whatever follows: a
                # loop, a group, a whole pipeline.
                timed = "p" if word[1] else "t"
                self.pos = word.end()
            else:
                break
            self._blank()
        stages = [Stage(words=[":"]) if timed and not self._starts_command() else self._command()]
        stages[0].negate, stages[0].timed = negate, timed
        while True:
            self._blank()
            if not self._at("|") or self._at("||"):
                return stages
            self.pos += 1
            if self._at("&"):
                if self.dash:
                    raise _Problem("token", "&", self.line)
                # `a |& b` is `a 2>&1 | b`.
                self.pos += 1
                stages[-1].redirects.append(Redirect(">&", 2, "1"))
            self._skip_newlines()
            stage = self._command()
            if len(stages) < MAX_STAGES:
                stages.append(stage)

    # -- commands ---------------------------------------------------------

    def _command(self) -> Stage:
        self._blank()
        if not self._starts_command():
            raise self._unexpected()
        line, started = self.line, self.pos
        if self._at("("):
            stage = self._arithmetic() if self._at("((") and not self.dash else None
            if stage is None:
                stage = Stage(body=Block(self._bracketed("(", ")"), subshell=True))
        else:
            word = self._reserved()
            if word == "{":
                stage = Stage(body=Block(self._bracketed("{", "}")))
            elif word == "if":
                stage = Stage(body=self._if())
            elif word in ("while", "until"):
                stage = Stage(body=self._while(word))
            elif word in ("for", "select"):
                stage = Stage(body=self._for(word))
            elif word == "case":
                stage = Stage(body=self._case())
            elif word == "[[":
                stage = self._test()
            else:
                function = self._function(word)
                if function is not None:
                    function.line = line
                    return function
                stage = self._simple()
                stage.line, stage.span = line, (self.text, started, self.pos)
                return stage
        stage.line = line
        # What follows a compound command may only redirect it.
        while True:
            self._blank()
            if not self._redirect(stage):
                break
        if self.pos < len(self.text) and self.text[self.pos] not in "\n;|&)":
            raise self._unexpected()
        stage.span = self.text, started, self.pos
        return stage

    def _bracketed(self, opening: str, closing: str) -> Statements:
        self._enter()
        self.pos += len(opening)
        if closing == ")":
            statements = self._list(frozenset(), closer=")")
        else:
            statements = self._list(frozenset({"}"}))
        self.pos += 1
        self._leave()
        return statements

    def _do_group(self) -> Statements:
        self._expect("do")
        body = self._list(frozenset({"done"}))
        self.pos += len("done")
        return body

    def _if(self) -> If:
        self._enter()
        branches = []
        otherwise = None
        self.pos += len("if")
        while True:
            condition = self._list(frozenset({"then"}))
            self.pos += len("then")
            body = self._list(frozenset({"elif", "else", "fi"}))
            branches.append((condition, body))
            word = self._reserved()
            self.pos += len(word)
            if word == "elif":
                continue
            if word == "else":
                otherwise = self._list(frozenset({"fi"}))
                self.pos += len("fi")
            self._leave()
            return If(branches, otherwise)

    def _while(self, word: str) -> While:
        self._enter()
        self.pos += len(word)
        condition = self._list(frozenset({"do"}))
        body = self._do_group()
        self._leave()
        return While(condition, body, until=word == "until")

    def _for(self, word: str) -> Union[For, ArithmeticFor]:
        self._enter()
        self.pos += len(word)
        self._blank()
        if self._at("(("):
            if self.dash:
                raise _Problem("token", "(", self.line, "a variable")  # its word for it
            end = self.text.find("))", self.pos)
            if end == -1:
                raise _Problem("match", ")", self.line)
            parts = (self.text[self.pos + 2:end].split(";") + ["", ""])[:3]
            self.pos = end + 2
            self._blank()
            if self._at(";"):
                self.pos += 1
            body = self._do_group()
            self._leave()
            return ArithmeticFor(parts[0].strip(), parts[1].strip(), parts[2].strip(), body)
        name = _WORD_TOKEN.match(self.text, self.pos)
        if name is None:
            raise _Problem("token", "newline", self.line, "a variable") if self.pos >= len(self.text) else self._unexpected("a variable")
        if self.dash and not _GOOD_NAME.fullmatch(name.group(0)):
            raise self._unexpected("a variable")
        self.pos = name.end()
        self._skip_newlines()
        words: Optional[list[str]] = None
        if re.compile(r"in(?=[ \t\r\n;]|$)").match(self.text, self.pos):
            self.pos += 2
            words = []
            while True:
                self._blank()
                found = self._word_list()
                if found is None:
                    break
                words.extend(found)
            if self.pos >= len(self.text):
                raise _Problem("end", "", self.line)
            if self.text[self.pos] not in ";\n":
                raise self._unexpected()
        if self._at(";") and not self._at(";;"):
            self.pos += 1
        self._skip_newlines()
        if self._reserved() == "{":
            # An old form bash still takes: `for i in a b; { …; }`.
            body = self._bracketed("{", "}")
        else:
            body = self._do_group()
        self._leave()
        return For(name.group(0), words, body, select=word == "select")

    def _case(self) -> Case:
        self._enter()
        self.pos += len("case")
        self._blank()
        word = self._word()
        if word is None:
            raise self._unexpected("word")
        self._skip_newlines()
        if not re.compile(r"in(?=[ \t\r\n;]|$)").match(self.text, self.pos):
            raise self._unexpected("in")
        self.pos += 2
        branches: list[tuple[list[str], Statements]] = []
        open_ended: set[int] = set()
        while True:
            self._skip_newlines()
            if self.pos >= len(self.text):
                raise _Problem("end", "", self.line, ")")
            if self._reserved() == "esac":
                self.pos += len("esac")
                self._leave()
                return Case(word, branches, open_ended)
            if self._at("("):
                self.pos += 1
            patterns = []
            while True:
                self._blank()
                pattern = self._word()
                if pattern is None:
                    raise self._unexpected()
                patterns.append(pattern)
                self._blank()
                if self._at("|") and not self._at("||"):
                    self.pos += 1
                    continue
                break
            if not self._at(")"):
                raise self._unexpected(")")
            self.pos += 1
            body = self._list(frozenset(), closer=";;")
            branches.append((patterns, body))
            if self._at(";;"):
                self.pos += 2
                if self._at("&"):
                    self.pos += 1
                    open_ended.add(len(branches) - 1)

    def _function(self, word: str) -> Optional[Stage]:
        """``name() { …; }`` or ``function name { …; }``, or None."""
        started = self.pos
        if word == "function":
            self.pos += len("function")
            self._blank()
            found = _WORD_TOKEN.match(self.text, self.pos)
            if found is None:
                raise self._unexpected()
            name = found.group(0)
            self.pos = found.end()
            self._blank()
            brackets = re.compile(r"\([ \t]*\)").match(self.text, self.pos)
            if brackets:
                self.pos = brackets.end()
        else:
            found = _FUNCTION.match(self.text, self.pos)
            if found is None:
                return None
            name = found.group(1)
            self.pos = found.end()
            if self.dash and not _GOOD_NAME.fullmatch(name):
                raise _Problem("name", name, self.line)
        self._skip_newlines()
        if self.pos >= len(self.text):
            raise _Problem("end", "", self.line)
        # Any command will do as the body for dash; bash wants a compound one.
        if self.dash and self.text[self.pos] in ";|&)":
            raise self._unexpected()
        if not self.dash and not self._at("(") and self._reserved() not in ("{", "if", "while", "until", "for", "case", "[["):
            if word == "function" and self.pos == started:  # pragma: no cover - defensive
                return None
            raise self._unexpected()
        self._enter()
        body = self._command()
        self._leave()
        return Stage(body=Function(name, body))

    def _arithmetic(self) -> Optional[Stage]:
        """``(( expression ))``, or None when it is a nested subshell."""
        end = self.text.find("))", self.pos + 2)
        if end == -1 or "\n" in self.text[self.pos:end]:
            return None
        inside = self.text[self.pos + 2:end]
        if inside.count("(") != inside.count(")") or ";" in inside or "|" in inside.replace("||", ""):
            return None
        self.pos = end + 2
        return Stage(words=["((", inside.strip()])

    def _test(self) -> Stage:
        """``[[ … ]]``: ``&&``, ``||``, ``<`` and brackets are its own."""
        self.pos += 2
        words = ["[["]
        while True:
            self._blank()
            if self.pos >= len(self.text):
                raise _Problem("end", "", self.line)
            if re.compile(r"\]\](?=[ \t\r\n;|&<>)]|$)").match(self.text, self.pos):
                self.pos += 2
                return Stage(words=words + ["]]"])
            operator = re.compile(r"&&|\|\||[()<>\n]").match(self.text, self.pos)
            if operator:
                if operator.group(0) == "\n":
                    self._newline()
                    continue
                words.append(operator.group(0))
                self.pos = operator.end()
                continue
            if words[-1] == "=~":
                # A pattern may hold brackets and bars unquoted.
                pattern = re.compile(r"[^ \t\n]+").match(self.text, self.pos)
                if pattern:
                    words.append(self._unquoted(pattern.group(0)))
                    self.pos = pattern.end()
                    continue
            word = self._word()
            if word is None:
                raise self._unexpected()
            words.append(word)

    def _unquoted(self, text: str) -> str:
        """A ``[[ =~ ]]`` pattern as a word, its expansions marked."""
        if "$" not in text and "'" not in text and '"' not in text:
            return text
        parser = Parser(text.replace("(", "\\(").replace(")", "\\)").replace("|", "\\|"), self.mark)
        return parser._word() or text

    def _simple(self) -> Stage:
        stage = Stage()
        text = self.text
        while True:
            self._blank()
            if self.pos >= len(text):
                break
            ch = text[self.pos]
            if ch in "\n;|)" or (ch == "&" and not (self._at("&>") and (self.ash or not self.dash))):
                break
            if self._redirect(stage):
                continue
            if ch == "(":
                if len(stage.words) == 1 and not stage.redirects and not _ASSIGNS.match(strip_markers(stage.words[0])):
                    # `echo (a)`: read as the start of a function definition,
                    # so it is the word inside that is unexpected.
                    self.pos += 1
                    self._blank()
                    if self._at(")"):
                        self.pos += 1
                    elif self.dash:
                        raise self._unexpected(")")
                raise self._unexpected()
            started = self.pos
            if not self.dash and _SUBSCRIPT.match(text, started) and all(_ASSIGNS.match(strip_markers(w)) for w in stage.words):
                self._subscript_end = self._matching(text.index("[", started), "[", "]") + 1
                if not self._subscript_end:
                    raise _Problem("match", self._open_quote or "]", self.line)
            words = self._word_list()
            if words is None:
                raise self._unexpected()
            if not stage.words:
                stage.bare = not re.search(r"[\\'\"]", text[started:self.pos])
            if self._at("(") and len(words) == 1 and _ARRAY.search(words[0]) and not self.dash:
                words = [words[0] + self._array()]
            for word in words:
                # Whatever came before, a command has its first few.
                if self._words < MAX_WORDS or len(stage.words) < 16:
                    stage.words.append(word)
                    self._words += 1
        if not stage.words and not stage.redirects and stage.heredoc is None and not any(
            p.stage is stage for p in self._pending
        ):
            raise self._unexpected()
        return stage

    def _array(self) -> str:
        """``(a b c)`` after ``name=``, as the string such a variable holds."""
        self.pos += 1
        elements: list[str] = []
        while True:
            self._skip_newlines()
            if self.pos >= len(self.text):
                raise _Problem("match", ")", self.line, "elements")
            if self._at(")"):
                self.pos += 1
                return "".join(element + ARRAY_SEPARATOR for element in elements)
            found = self._word_list()
            if found is None:
                raise self._unexpected()
            elements.extend(found)

    # -- redirections -----------------------------------------------------

    def _redirect(self, stage: Stage) -> bool:
        """Consume a redirection operator and its target, if one starts here."""
        text, pos = self.text, self.pos
        fd = None
        if pos + 1 < len(text) and text[pos].isdecimal() and text[pos + 1] in "<>":
            fd = int(text[pos])
            pos += 1
        if pos >= len(text) or text[pos] not in "<>&":
            return False
        both = clobber = False
        at = pos
        if text.startswith("&>>", pos) and (self.ash or not self.dash):
            op, both, pos = ">>", True, pos + 3
        elif text.startswith("&>", pos) and (self.ash or not self.dash):
            op, both, pos = ">", True, pos + 2
        elif text[pos] == "&":
            return False
        elif text.startswith(("<(", ">("), pos):
            if self.dash:
                raise _Problem("token", "(", self.line)
            self.pos = pos
            stage.words.append(self._process())
            return True
        else:
            op = next(o for o in ("<<<", "<<-", "<<", ">>", ">|", ">&", "<&", "<>", ">", "<") if text.startswith(o, pos))
            if op == "<<<" and self.dash:
                raise _Problem("token", "redirection", self.line)
            pos += len(op)
            clobber = op == ">|"
            if clobber:
                op = ">"
        self.pos = pos
        if op in (">&", "<&"):
            digits = re.compile(r"[0-9]+|-").match(text, pos)
            if digits:
                self.pos = digits.end()
                if op == "<&" and (fd or 0) == 0:
                    stage.redirects.append(Redirect("<&", 0, digits.group(0)))
                    return True
                stage.redirects.append(Redirect(">&", 1 if fd is None else fd, digits.group(0)))
                return True
            if op == "<&":
                return True
            op, both = ">", True

        self._blank()
        if self.pos >= len(text):
            self.pos = len(text)
            raise _Problem("end" if self.dash else "token", "newline", self.line)
        began = self.pos
        target = self._process() if text.startswith(("<(", ">("), self.pos) else self._word()
        if target is None:
            raise self._unexpected()

        if op in ("<<", "<<-"):
            # A delimiter is compared with the lines that follow as text; it
            # is never expanded.
            quoted = any(ch in text[began:self.pos] for ch in "'\"\\")
            self._pending.append(_Pending(stage, strip_markers(target), op == "<<-", quoted))
            return True
        if fd is None:
            fd = 0 if op in ("<", "<<<", "<>") else 1
        stage.redirects.append(Redirect(op, fd, target, at, clobber))
        if both:
            stage.redirects.append(Redirect(">&", 2, "1"))
        return True

    def _process(self) -> str:
        """``<(…)``: a file name that stands for the output of a command."""
        text, pos = self.text, self.pos
        end = self._matching_paren(pos + 1)
        if end == -1:
            raise _Problem("match", self._open_quote or ")", self.line)
        self.pos = end + 1
        self.line += text.count("\n", pos, end)
        return OPEN + "p" + text[pos + 2:end] + CLOSE if self.mark else text[pos:end + 1]

    def _read_heredoc_bodies(self) -> None:
        """Consume the lines after a newline that belong to pending heredocs."""
        for pending in self._pending:
            lines: list[str] = []
            size = 0
            terminated = False
            while self.pos < len(self.text):
                end = self.text.find("\n", self.pos)
                if end == -1:
                    line, self.pos = self.text[self.pos:], len(self.text)
                else:
                    line, self.pos = self.text[self.pos:end], end + 1
                    self.line += 1
                candidate = line.lstrip("\t") if pending.strip_tabs else line
                if candidate.rstrip("\r") == pending.delimiter:
                    terminated = True
                    break
                size += len(candidate) + 1
                if size > MAX_HEREDOC_BYTES:
                    continue
                lines.append(candidate)
            body = "".join(line + "\n" for line in lines)
            pending.stage.heredoc = text_to_bytes(body)
            if self.mark and not pending.quoted and any(ch in body for ch in "$`\\") and size <= MAX_MARKED_HEREDOC:
                pending.stage.heredoc_text = mark_text(body)
            if not terminated:
                self.incomplete = True
                self.open_delimiters.append((pending.delimiter, pending.strip_tabs))
        self._pending = []

    # -- words ------------------------------------------------------------

    def _word_list(self) -> Optional[list[str]]:
        """The word here with its braces expanded, or None."""
        if self.dash:
            word = self._word()
            return None if word is None else [word]
        word = self._word(braces=True)
        if word is None:
            return None
        if _BRACE_OPEN not in word:
            return [word.translate(_BRACES)] if _BRACE_COMMA in word or _BRACE_CLOSE in word else [word]
        return [found.translate(_BRACES) for found in _expand_braces(word)]

    def _word(self, braces: bool = False) -> Optional[str]:
        """Read one shell word, removing quotes the way the shell would."""
        out: list[str] = []
        text = self.text
        started = self.pos
        has_glob = False
        tilde = _TILDE.match(text, self.pos) if self.mark else None
        tildes = self.mark and _ASSIGNS.match(text, self.pos) is not None
        if tilde:
            # `~`, `~name` and `X=~`, unquoted: a home directory.
            out.append(f"{tilde.group(1) or ''}{OPEN}V{tilde.group(2)}{CLOSE}")
            self.pos = tilde.end()
        while self.pos < len(text):
            # A run of ordinary characters is taken in one step. Character by
            # character, a 256 KiB base64 argument was a quarter of a million
            # trips round this loop, three times per command, on the event
            # loop.
            plain = _PLAIN_RUN.match(text, self.pos)
            if plain:
                run = plain.group(0)
                if tildes and ":~" in run:
                    # PATH=$PATH:~/bin
                    run = _LATER_TILDE.sub(lambda m: f":{OPEN}V{m.group(1)}{CLOSE}", run)
                out.append(run)
                self.pos = plain.end()
                continue
            ch = text[self.pos]
            if ch in " \t\r\n;|&<>()":
                if self.pos >= self._subscript_end:
                    break
                # `a[1 + 2]=x`: all one word up to the bracket.
                out.append(ch)
                self.pos += 1
                continue
            if ch in "{,}":
                out.append({"{": _BRACE_OPEN, ",": _BRACE_COMMA, "}": _BRACE_CLOSE}[ch] if braces else ch)
                self.pos += 1
                continue
            if ch == "$" and text.startswith("$'", self.pos) and (self.ash or not self.dash):
                end = self._ansi_c_end(self.pos + 2)
                out.append(ansi_c(text[self.pos + 2:end]))
                self.line += text.count("\n", self.pos, end)
                self.pos = end + 1
                continue
            if ch == "$" and text.startswith('$"', self.pos) and (self.ash or not self.dash):
                self.pos += 1
                continue
            if ch in "$`":
                expansion = self._expansion(quoted=False)
                if expansion is not None:
                    out.append(expansion)
                    continue
            if self.mark and ch in "*?[":
                has_glob = True
            if ch == "\\":
                if self.pos + 1 < len(text):
                    nxt = text[self.pos + 1]
                    if nxt != "\n":
                        out.append(nxt)
                    else:
                        self.line += 1
                    self.pos += 2
                else:
                    self.pos += 1
                    out.append("\\")
                continue
            if ch == "'":
                end = text.find("'", self.pos + 1)
                if end == -1:
                    raise _Problem("match", "'", self.line)
                out.append(text[self.pos + 1:end])
                self.line += text.count("\n", self.pos, end)
                self.pos = end + 1
                continue
            if ch == '"':
                self._double_quoted(out)
                continue
            out.append(ch)
            self.pos += 1
        if self.pos == started:
            return None
        word = "".join(out)
        return GLOB + word if has_glob else word

    def _double_quoted(self, out: list[str]) -> None:
        text = self.text
        line = self.line
        self.pos += 1
        plain = re.compile(r'[^"\\$`\n]+')
        while True:
            if self.pos >= len(text):
                raise _Problem("match", '"', line)
            run = plain.match(text, self.pos)
            if run:
                out.append(run.group(0))
                self.pos = run.end()
                continue
            ch = text[self.pos]
            if ch == '"':
                self.pos += 1
                return
            if ch == "\\" and self.pos + 1 < len(text) and text[self.pos + 1] in '"\\$`\n':
                if text[self.pos + 1] != "\n":
                    out.append(text[self.pos + 1])
                else:
                    self.line += 1
                self.pos += 2
                continue
            if ch in "$`":
                expansion = self._expansion(quoted=True)
                if expansion is not None:
                    out.append(expansion)
                    continue
            if ch == "\n":
                self.line += 1
            out.append(ch)
            self.pos += 1

    def _expansion(self, quoted: bool) -> Optional[str]:
        """Consume ``$NAME``, ``${…}``, ``$(…)``, ``$((…))`` or backticks.

        Returns the marker that stands for it — or the text itself when
        expansions are not being marked — or None, with the position
        untouched, when what is here is just a dollar sign.
        """
        text, pos = self.text, self.pos

        def found(kind: str, body: str, end: int) -> str:
            self.line += text.count("\n", pos, end)
            self.pos = end
            if not self.mark:
                return text[pos:end]
            return OPEN + (kind.upper() if quoted else kind) + body + CLOSE

        if text[pos] == "`":
            end = pos + 1
            while end < len(text) and text[end] != "`":
                end += 2 if text[end] == "\\" else 1
            if end >= len(text):
                raise _Problem("match", "`", self.line)
            return found("c", re.sub(r"\\([`\\$])", r"\1", text[pos + 1:end]), end + 1)
        if text.startswith("$((", pos):
            end = self._matching_paren(pos + 1)
            if end != -1 and text[end - 1] == ")":
                return found("a", text[pos + 3:end - 1], end + 1)
            if end == -1 and self.dash:
                raise _Problem("match", "))", self.line)
        if text.startswith("$[", pos):
            end = text.find("]", pos)
            if end != -1:
                return found("a", text[pos + 2:end], end + 1)
        if text.startswith("$(", pos):
            end = self._matching_paren(pos + 1)
            if end == -1:
                raise _Problem("match", self._open_quote or ")", self.line)
            return found("c", text[pos + 2:end], end + 1)
        if text.startswith("${", pos):
            end = self._matching_brace(pos + 1)
            if end == -1:
                raise _Problem("match", self._open_quote or "}", self.line)
            return found("v", text[pos + 2:end], end + 1)
        name = _VARIABLE_NAME.match(text, pos + 1)
        if name:
            return found("v", name.group(0), name.end())
        return None

    def _matching_paren(self, start: int) -> int:
        """Index of the ``)`` closing the ``(`` at ``start``, or -1."""
        return self._matching(start, "(", ")")

    def _matching_brace(self, start: int) -> int:
        return self._matching(start, "{", "}")

    def _matching(self, start: int, opening: str, closing: str) -> int:
        """Scan for the closing bracket, quotes and nesting respected.

        One pass with an explicit stack: a line of ten thousand ``$(`` costs
        ten thousand steps, not a scan to the end of the line for each.
        """
        text = self.text
        stack = [closing]
        pos = start + 1
        self._open_quote = ""
        while pos < len(text):
            ch = text[pos]
            top = stack[-1]
            if ch == "\\":
                pos += 2
                continue
            if ch == top:
                stack.pop()
                if not stack:
                    return pos
            elif text.startswith("$(", pos) or text.startswith("${", pos):
                stack.append(")" if text[pos + 1] == "(" else "}")
                pos += 2
                continue
            elif ch == '"' and top != '"':
                stack.append('"')
            elif ch == "'" and top != '"':
                pos = text.find("'", pos + 1)
                if pos == -1:
                    self._open_quote = "'"
                    return -1
            elif ch == "(" and top == ")":
                stack.append(")")
            pos += 1
        # An open quote inside is noticed before the bracket round it.
        self._open_quote = '"' if '"' in stack else ""
        return -1

    def _ansi_c_end(self, start: int) -> int:
        pos = start
        while pos < len(self.text):
            if self.text[pos] == "\\":
                pos += 2
                continue
            if self.text[pos] == "'":
                return pos
            pos += 1
        raise _Problem("match", "'", self.line)


_BRACE_MARK = re.compile(f"[{re.escape(_BRACE_OPEN + _BRACE_COMMA + _BRACE_CLOSE)}]")
_SEQUENCE = re.compile(r"(-?\d{1,9})\.\.(-?\d{1,9})(?:\.\.(-?\d{1,6}))?|([A-Za-z])\.\.([A-Za-z])")


def _match_braces(word: str) -> dict[int, tuple[int, list[int]]]:
    """For each brace that is closed: where, and the commas directly in it."""
    found: dict[int, tuple[int, list[int]]] = {}
    open_at: list[tuple[int, list[int]]] = []
    for mark in _BRACE_MARK.finditer(word):
        ch, index = mark.group(), mark.start()
        if ch == _BRACE_OPEN:
            open_at.append((index, []))
        elif not open_at:
            continue
        elif ch == _BRACE_COMMA:
            open_at[-1][1].append(index)
        else:
            opening, commas = open_at.pop()
            found[opening] = (index, commas)
    return found


def _expand_braces(word: str, depth: int = 0) -> list[str]:
    """``x{a,b}y`` and ``{1..3}``, at most ``MAX_BRACES`` words."""
    prefix = ""
    if word.startswith(GLOB):
        prefix, word = GLOB, word[len(GLOB):]
    results = [""]
    #: Where the text not yet in ``results`` starts, and where to look on.
    pos = look = 0
    matches = _match_braces(word) if depth < MAX_BRACE_DEPTH else {}
    while pos < len(word):
        opening = word.find(_BRACE_OPEN, look)
        if opening == -1:
            results = [r + word[pos:] for r in results]
            break
        look = opening + 1
        if opening not in matches:
            continue
        closing, commas = matches[opening]
        if commas:
            edges = [opening] + commas + [closing]
            choices = []
            for left, right in zip(edges, edges[1:]):
                choices.extend(_expand_braces(word[left + 1:right], depth + 1))
        else:
            choices = _sequence(word[opening + 1:closing]) if closing - opening < 64 else None
            if choices is None:
                continue
        lead = word[pos:opening]
        room = MAX_BRACE_CHARS // (max(map(len, results)) + len(lead) + max(map(len, choices), default=0) + 1)
        results = list(itertools.islice(
            (r + lead + choice for r in results for choice in choices), min(MAX_BRACES, max(room, 1))))
        pos = look = closing + 1
    # An empty word a brace produced disappears, as an unquoted one does.
    return [prefix + r for r in results if r] or [prefix + word]


def _sequence(text: str) -> Optional[list[str]]:
    match = _SEQUENCE.fullmatch(text)
    if match is None:
        return None
    if match.group(4):
        first, last = ord(match.group(4)), ord(match.group(5))
        step = 1 if last >= first else -1
        return [chr(c) for c in range(first, last + step, step)][:MAX_BRACES]
    first, last = int(match.group(1)), int(match.group(2))
    step = abs(int(match.group(3) or 1)) or 1
    if last < first:
        step = -step
    width = max(len(match.group(1).lstrip("-")), len(match.group(2).lstrip("-")))
    padded = any(g.lstrip("-").startswith("0") and len(g.lstrip("-")) > 1 for g in match.group(1, 2))
    out = []
    for value in range(first, last + (1 if step > 0 else -1), step):
        out.append(str(value).zfill(width) if padded else str(value))
        if len(out) >= MAX_BRACES:
            break
    return out


# --------------------------------------------------------------------------
# Reading a line that does not parse
# --------------------------------------------------------------------------


def split_loosely(text: str, mark: bool = False) -> Statements:
    """A line as flat statements, whatever is wrong with it.

    For recording, not for answering: a truncated or mistyped loader still
    names the file it wanted, and that is worth having even though the shell
    it was sent to refuses the line. Quotes are closed at the end of the
    text and brackets and stray keywords are read as separators.
    """
    statements: Statements = []
    connector = ";"
    parser = Parser(text, mark)
    source = parser.text
    stages = [Stage()]

    def finish(next_connector: str) -> None:
        nonlocal stages, connector
        kept = [s for s in stages if s.words or s.redirects or s.heredoc is not None]
        if kept and len(statements) < MAX_STATEMENTS:
            statements.append((connector, kept))
        connector = next_connector
        stages = [Stage()]

    while parser.pos < len(source):
        parser._blank()
        if parser.pos >= len(source):
            break
        before = parser.pos
        ch = source[parser.pos]
        try:
            if ch == "\n":
                finish(";")
                parser._newline()
            elif parser._at("&&") or parser._at("||"):
                finish(source[parser.pos:parser.pos + 2])
                parser.pos += 2
            elif ch in ";()" or (ch == "&" and not parser._at("&>")):
                finish(";")
                parser.pos += 1
            elif ch == "|":
                parser.pos += 1
                if len(stages) < MAX_STAGES:
                    stages.append(Stage())
            elif parser._redirect(stages[-1]):
                pass
            elif not stages[-1].words and parser._reserved() and parser._reserved() != "[[":
                parser.pos += len(parser._reserved())
            else:
                words = parser._word_list()
                for word in words or []:
                    if parser._words < MAX_WORDS:
                        stages[-1].words.append(word)
                        parser._words += 1
        except _Problem:
            # An unclosed quote or bracket: the rest, up to the end of the
            # line, is one literal word.
            parser.pos = before
            rest = re.compile(r"[^\n]*").match(source, before)
            literal = rest.group(0).strip("'\"") if rest else ""
            parser.pos = rest.end() if rest else before + 1
            for word in literal.split()[: MAX_WORDS - parser._words]:
                stages[-1].words.append(word.strip("'\""))
                parser._words += 1
        if parser.pos == before:
            parser.pos += 1
    finish(";")
    return statements


def mark_text(text: str) -> str:
    """Mark the expansions in text read as if between double quotes."""
    out: list[str] = []
    parser = Parser(text, mark=True)
    # A double quote is an ordinary character here; only the end closes it.
    parser.text = parser.text.replace('"', _QUOTE) + '"'
    parser.pos = -1
    try:
        parser._double_quoted(out)
    except _Problem:
        return text
    return "".join(out).replace(_QUOTE, '"')


def parse(text: str, mark: bool = False, dash: bool = False, ash: bool = False) -> Parsed:
    try:
        with deadline(PARSE_SECONDS):
            return Parser(text, mark, dash, ash).parse()
    except Overrun:
        logger.warning("Reading a line of %d characters took too long; nothing in it is run", len(text))
        return Parsed([])


def read(text: str, mark: bool = False) -> Statements:
    """Every statement in ``text``, parsed where it parses, loosely where not."""
    parsed = parse(text, mark)
    if parsed.problem is None:
        return parsed.statements
    lines = text.split("\n")
    complete = parsed.problem.line if parsed.problem.kind == "token" else 0
    if parsed.problem.kind != "token":
        # Everything from the start of the unfinished command.
        return split_loosely(text, mark)
    if not parsed.statements:
        return split_loosely(text, mark)
    return parsed.statements + split_loosely("\n".join(lines[complete:]), mark)
