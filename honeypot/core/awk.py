"""A bounded awk, worded like the gawk an Ubuntu server has.

awk is the tool bot scripts reach for to pick a value out of ``/proc`` —
``awk '{print $4,$5,$6}'`` alone was in five sessions out of six in the
recorded corpus — and what they pick decides what they do next. The earlier
version was a regular expression that knew ``print`` and a row condition, and
answered everything else with silence.

This one parses the language and runs it. Three things keep that safe on an
engine whose event loop every connection shares: a program gets a fixed number
of steps, a fixed amount of output, and the command line's remaining time for
regular expressions (:class:`~honeypot.core.textfilters.RegexBudget`).
Running out of any of them ends the program quietly, with what it had printed.

awk can also start programs. Nothing here does: :class:`NeedsCommand` is
raised with the command line, the shell evaluator runs it the way it runs any
other (and so records any download in it), and the awk program is run again
from the top with the answer in hand. A program has no effect until it has
finished, so running it twice cannot be told from running it once.
"""

from __future__ import annotations

import math
import operator
import random
import re
import time
from typing import Callable, NamedTuple, Optional

from honeypot.core.streams import err
from honeypot.core.textfilters import MAX_LINE_CHARS, MAX_OUTPUT_CHARS, RegexBudget, SafePattern

MAX_PROGRAM_CHARS = 16 * 1024
MAX_STEPS = 3_000_000
#: Steps one new array element counts for, which is what it takes in memory.
_ELEMENT = 30
MAX_CALL_DEPTH = 40
MAX_NESTING = 60
MAX_FIELDS = 4096
MAX_FORMAT_WIDTH = 4096
#: Commands one program may start, each of which means running it again.
MAX_COMMANDS = 8
#: Files one program may open, each time it is run.
MAX_READS = 2048

VERSION = (
    "GNU Awk 5.0.1, API: 2.0 (GNU MPFR 4.0.2, GNU MP 6.2.0)\n"
    "Copyright (C) 1989, 1991-2019 Free Software Foundation.\n\n"
    "This program is free software; you can redistribute it and/or modify\n"
    "it under the terms of the GNU General Public License as published by\n"
    "the Free Software Foundation; either version 3 of the License, or\n"
    "(at your option) any later version.\n\n"
    "This program is distributed in the hope that it will be useful,\n"
    "but WITHOUT ANY WARRANTY; without even the implied warranty of\n"
    "MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the\n"
    "GNU General Public License for more details.\n\n"
    "You should have received a copy of the GNU General Public License\n"
    "along with this program. If not, see http://www.gnu.org/licenses/.\n"
)

USAGE = """\
Usage: awk [POSIX or GNU style options] -f progfile [--] file ...
Usage: awk [POSIX or GNU style options] [--] 'program' file ...
POSIX options:		GNU long options: (standard)
	-f progfile		--file=progfile
	-F fs			--field-separator=fs
	-v var=val		--assign=var=val
Short options:		GNU long options: (extensions)
	-b			--characters-as-bytes
	-c			--traditional
	-C			--copyright
	-d[file]		--dump-variables[=file]
	-D[file]		--debug[=file]
	-e 'program-text'	--source='program-text'
	-E file			--exec=file
	-g			--gen-pot
	-h			--help
	-i includefile		--include=includefile
	-l library		--load=library
	-L[fatal|invalid|no-ext]	--lint[=fatal|invalid|no-ext]
	-M			--bignum
	-N			--use-lc-numeric
	-n			--non-decimal-data
	-o[file]		--pretty-print[=file]
	-O			--optimize
	-p[file]		--profile[=file]
	-P			--posix
	-r			--re-interval
	-s			--no-optimize
	-S			--sandbox
	-t			--lint-old
	-V			--version

To report bugs, see node `Bugs' in `gawk.info'
which is section `Reporting Problems and Bugs' in the
printed version.  This same information may be found at
https://www.gnu.org/software/gawk/manual/html_node/Bugs.html.
PLEASE do NOT try to report bugs by posting in comp.lang.awk,
or by using a web forum such as Stack Overflow.

gawk is a pattern scanning and processing language.
By default it reads standard input and writes standard output.

Examples:
	gawk '{ sum += $1 }; END { print sum }' file
	gawk -F: '{ print $1 }' /etc/passwd
"""


class Command(NamedTuple):
    """A command an awk program starts, and what it writes to it."""

    line: str
    stdin: Optional[str]


class NeedsCommand(Exception):
    """The program cannot go on without the output of a command."""

    def __init__(self, command: Command) -> None:
        super().__init__(command.line)
        self.command = command


class AwkSyntaxError(Exception):
    """A program gawk would refuse; ``report`` is what it prints."""

    def __init__(self, report: str) -> None:
        super().__init__(report)
        self.report = report


class _Fatal(Exception):
    pass


class OutOfBudget(Exception):
    pass


class _Next(Exception):
    pass


class _Exit(Exception):
    pass


class _Break(Exception):
    pass


class _Continue(Exception):
    pass


class _Return(Exception):
    def __init__(self, value) -> None:
        super().__init__()
        self.value = value


class StrNum(str):
    """Input that looks like a number, and so compares like one."""


_NUMBER_PREFIX = re.compile(r"\s*([+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)")
_LOOKS_NUMERIC = re.compile(r"\s*[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?\s*\Z")


def from_input(text: str):
    """A value read from outside the program."""
    return StrNum(text) if len(text) < 64 and _LOOKS_NUMERIC.match(text) else text


# -- reading the program ----------------------------------------------------

_KEYWORDS = {
    "BEGIN", "END", "function", "func", "if", "else", "while", "for", "do", "break", "continue", "next",
    "nextfile", "exit", "return", "delete", "in", "getline", "print", "printf",
}
_FUNCTIONS = {
    "length", "substr", "index", "split", "sub", "gsub", "match", "sprintf", "sin", "cos", "atan2", "exp",
    "log", "sqrt", "int", "rand", "srand", "tolower", "toupper", "system", "close", "fflush", "strftime",
    "systime", "strtonum", "and", "or", "xor", "lshift", "rshift", "gensub", "asort", "asorti",
}
_OPERATORS = (
    "**=", "&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "^=", "**", "==", "<=", ">=", "!=", "!~", ">>",
    "|&", "{", "}", "(", ")", "[", "]", ";", ",", "+", "-", "*", "/", "%", "^", "!", ">", "<", "|", "?", ":",
    "~", "$", "=",
)
_WORD = re.compile(r"[A-Za-z_]\w*")
_NUMBER = re.compile(r"0[xX][0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "\\": "\\", '"': '"'}
_ASSIGNMENTS = {"=", "+=", "-=", "*=", "/=", "%=", "^=", "**="}


class _Token(NamedTuple):
    kind: str  # word, func, number, string, op, newline, end
    text: str
    start: int
    value: object = None


def unescape(text: str, warn: Optional[Callable[[str], None]] = None) -> str:
    """The escapes of an awk string constant."""
    out, i = [], 0
    while i < len(text):
        char = text[i]
        if char != "\\" or i + 1 >= len(text):
            out.append(char)
            i += 1
            continue
        following = text[i + 1]
        i += 2
        if following in _ESCAPES:
            out.append(_ESCAPES[following])
        elif following == "\n":
            continue
        elif following in "01234567":
            digits = following
            while len(digits) < 3 and i < len(text) and text[i] in "01234567":
                digits += text[i]
                i += 1
            out.append(chr(int(digits, 8) & 0xFF))
        elif following == "x" and i < len(text) and re.match(r"[0-9a-fA-F]", text[i]):
            digits = re.match(r"[0-9a-fA-F]{1,2}", text[i:]).group()
            i += len(digits)
            out.append(chr(int(digits, 16)))
        elif following == "/":
            out.append("/")
            if warn:
                warn("escape sequence `\\/' treated as plain `/'")
        elif following in ".+*?()[]{}|^$&":
            # Meant for a regular expression held in a string.
            out.append("\\" + following)
        else:
            out.append(following)
            if warn:
                warn(f"escape sequence `\\{following}' treated as plain `{following}'")
    return "".join(out)


class _Parser:
    """Source text to a tree of tuples, the first item naming the node."""

    def __init__(self, source: str) -> None:
        self.source = source
        self.position = 0
        self.warnings: list[str] = []
        self.functions: dict[str, tuple[list[str], tuple]] = {}
        self.depth = 0
        self.braces = 0
        self.no_in = False
        self.no_greater = False
        self.token = self._scan()

    # tokens

    def _line_of(self, position: int) -> tuple[int, str, int]:
        begin = self.source.rfind("\n", 0, position) + 1
        end = self.source.find("\n", position)
        line = self.source[begin:] if end == -1 else self.source[begin:end]
        return self.source.count("\n", 0, position) + 1, line, position - begin

    def complain(self, position: int, message: str) -> str:
        number, line, column = self._line_of(position)
        lead = f"awk: cmd. line:{number}: "
        return f"{lead}{line}\n{lead}{' ' * column}^ {message}\n"

    def fail(self, token: Optional[_Token] = None) -> AwkSyntaxError:
        token = token or self.token
        if token.kind == "end" or (token.kind == "newline" and not self.source[token.start:].strip()):
            return AwkSyntaxError(self.complain(token.start, "unexpected newline or end of string"))
        if token.kind == "newline":
            return AwkSyntaxError(self.complain(token.start, "unexpected newline or end of string"))
        report = self.complain(token.start, "syntax error")
        if self.braces > 0 and token.text != "{":
            report += self.complain(len(self.source), "unexpected newline or end of string")
        return AwkSyntaxError(report)

    def _scan(self) -> _Token:
        source, i = self.source, self.position
        while i < len(source):
            if source[i] in " \t\r":
                i += 1
            elif source.startswith("\\\n", i):
                i += 2
            elif source[i] == "#":
                while i < len(source) and source[i] != "\n":
                    i += 1
            else:
                break
        start = i
        if i >= len(source):
            self.position = i
            return _Token("end", "", len(source))
        char = source[i]
        if char == "\n":
            self.position = i + 1
            return _Token("newline", "\n", start)
        if char == '"':
            i += 1
            while i < len(source) and source[i] != '"':
                if source[i] == "\n":
                    break
                i += 2 if source[i] == "\\" else 1
            if i >= len(source) or source[i] != '"':
                raise AwkSyntaxError(
                    self.complain(start, "unterminated string") + self.complain(start, "syntax error"))
            self.position = i + 1
            number, _line, _column = self._line_of(start)
            value = unescape(source[start + 1:i], lambda text: self.warnings.append(
                f"awk: cmd. line:{number}: warning: {text}\n"))
            return _Token("string", source[start:i + 1], start, value)
        match = _NUMBER.match(source, i)
        if match:
            text = match.group()
            self.position = match.end()
            if text[:2] in ("0x", "0X"):
                value = float(int(text[:18], 16))
            elif re.fullmatch(r"0[0-7]+", text):
                value = float(int(text[:24], 8))
            else:
                value = float(text[:320])
            return _Token("number", text, start, value)
        match = _WORD.match(source, i)
        if match:
            text = match.group()
            self.position = match.end()
            if text in _KEYWORDS:
                return _Token("op", "function" if text == "func" else text, start)
            if text in _FUNCTIONS:
                return _Token("func", text, start)
            return _Token("word", text, start)
        for operator in _OPERATORS:
            if source.startswith(operator, i):
                self.position = i + len(operator)
                return _Token("op", {"**": "^", "**=": "^="}.get(operator, operator), start)
        raise AwkSyntaxError(self.complain(start, f"invalid char '{char}' in expression"))

    def take(self) -> _Token:
        token = self.token
        self.token = self._scan()
        return token

    def at(self, *texts: str) -> bool:
        return self.token.kind == "op" and self.token.text in texts

    def expect(self, text: str) -> _Token:
        if not self.at(text):
            raise self.fail()
        return self.take()

    def newlines(self) -> None:
        while self.token.kind == "newline":
            self.take()

    def separators(self) -> None:
        while self.token.kind == "newline" or self.at(";"):
            self.take()

    # program

    def program(self) -> list[tuple]:
        rules = []
        self.separators()
        while self.token.kind != "end":
            rules.append(self.rule())
            if self.token.kind not in ("newline", "end") and not self.at(";"):
                # Rules may follow one another with nothing between them,
                # but only where one ended with its action.
                if rules[-1][2] is None:
                    raise self.fail()
            self.separators()
        return [rule for rule in rules if rule[0] != "function"]

    def rule(self) -> tuple:
        if self.at("function"):
            self.take()
            name = self.take()
            if name.kind != "word":
                raise self.fail(name)
            self.expect("(")
            names = []
            while not self.at(")"):
                if self.token.kind != "word":
                    raise self.fail()
                names.append(self.take().text)
                if self.at(","):
                    self.take()
                    self.newlines()
            self.take()
            self.newlines()
            self.functions[name.text] = (names, self.block())
            return "function", None, ()
        if self.at("BEGIN", "END"):
            kind = self.take().text
            if not self.at("{"):
                raise self.fail()
            return kind, None, self.block()
        first = second = None
        if not self.at("{"):
            first = self.expression()
            if self.at(","):
                self.take()
                self.newlines()
                second = self.expression()
        action = self.block() if self.at("{") else None
        return ("range", (first, second), action) if second is not None else ("rule", first, action)

    def block(self) -> tuple:
        self.expect("{")
        self.braces += 1
        self._deeper()
        statements = []
        self.separators()
        while not self.at("}"):
            if self.token.kind == "end":
                raise self.fail()
            statements.append(self.statement())
            self.separators()
        self.take()
        self.braces -= 1
        self.depth -= 1
        return "block", statements

    def _deeper(self) -> None:
        self.depth += 1
        if self.depth > MAX_NESTING:
            raise AwkSyntaxError("awk: cmd. line:1: memory exhausted\n")

    def simple_end(self) -> None:
        """A simple statement ends at ``;``, a newline, or its block's ``}``."""
        if self.at(";") or self.token.kind == "newline":
            self.take()
        elif not self.at("}"):
            raise self.fail()

    def body(self) -> tuple:
        self.newlines()
        if self.at(";"):
            self.take()
            return "block", []
        return self.statement()

    def statement(self) -> tuple:
        if self.at("{"):
            return self.block()
        self._deeper()
        try:
            return self._statement()
        finally:
            self.depth -= 1

    def _statement(self) -> tuple:
        if self.at("if"):
            self.take()
            self.expect("(")
            condition = self.inside()
            self.expect(")")
            then = self.body()
            saved = self.position, self.token
            self.separators()
            if self.at("else"):
                self.take()
                return "if", condition, then, self.body()
            self.position, self.token = saved
            return "if", condition, then, None
        if self.at("while"):
            self.take()
            self.expect("(")
            condition = self.inside()
            self.expect(")")
            return "while", condition, self.body()
        if self.at("do"):
            self.take()
            body = self.body()
            self.separators()
            self.expect("while")
            self.expect("(")
            condition = self.inside()
            self.expect(")")
            self.simple_end()
            return "do", condition, body
        if self.at("for"):
            return self._for()
        node = self.simple_statement()
        self.simple_end()
        return node

    def _for(self) -> tuple:
        self.take()
        self.expect("(")
        if self.token.kind == "word":
            saved = self.position, self.token
            name = self.take().text
            if self.at("in"):
                self.take()
                if self.token.kind == "word":
                    array = self.take().text
                    if self.at(")"):
                        self.take()
                        return "each", name, array, self.body()
            self.position, self.token = saved
        start = None if self.at(";") else self.simple_statement()
        self.expect(";")
        self.newlines()
        condition = None if self.at(";") else self.inside()
        self.expect(";")
        self.newlines()
        step = None if self.at(")") else self.simple_statement()
        self.expect(")")
        return "for", start, condition, step, self.body()

    def simple_statement(self) -> tuple:
        token = self.token
        if self.at("print", "printf"):
            return self._print()
        if self.at("next", "nextfile", "break", "continue"):
            return (self.take().text,)
        if self.at("exit", "return"):
            self.take()
            ends = self.token.kind in ("newline", "end") or self.at(";", "}")
            return token.text, None if ends else self.expression()
        if self.at("delete"):
            self.take()
            name = self.take()
            if name.kind != "word":
                raise self.fail(name)
            if self.at("["):
                self.take()
                subscript = self.expressions("]")
                self.expect("]")
                return "delete", name.text, subscript
            return "delete", name.text, None
        return "do_expression", self.expression()

    def _print(self) -> tuple:
        kind = self.take().text
        values: list[tuple] = []
        if self.at("("):
            # `print (a, b) > "f"` against `print (a)(b)`.
            saved = self.position, self.token
            self.take()
            inner = self.expressions(")")
            self.expect(")")
            if self.token.kind in ("newline", "end") or self.at(";", "}", ">", ">>", "|", "|&"):
                values = inner
            else:
                self.position, self.token = saved
        if not values and self.token.kind not in ("newline", "end") and not self.at(";", "}", ">", ">>", "|"):
            before, self.no_greater = self.no_greater, True
            values = self.expressions(None)
            self.no_greater = before
        target = None
        if self.at(">", ">>", "|", "|&"):
            operator = self.take().text
            before, self.no_greater = self.no_greater, True
            target = operator, self.concatenation()
            self.no_greater = before
        if kind == "printf" and not values:
            raise self.fail()
        return kind, values, target

    # expressions

    def inside(self) -> tuple:
        """An expression within brackets, where ``>`` always compares."""
        before = self.no_greater, self.no_in
        self.no_greater = self.no_in = False
        node = self.expression()
        self.no_greater, self.no_in = before
        return node

    def expressions(self, closer: Optional[str]) -> list[tuple]:
        """A comma-separated list, up to ``closer`` when it has one."""
        if closer is not None and self.at(closer):
            return []
        found = []
        while True:
            if closer is not None:
                self.newlines()
            found.append(self.expression() if closer is None else self.inside())
            if closer is not None:
                self.newlines()
            if not self.at(","):
                return found
            self.take()
            self.newlines()

    def expression(self) -> tuple:
        self._deeper()
        left = self.alternation()
        if self.at("?"):
            self.take()
            self.newlines()
            first = self.expression()
            self.newlines()
            self.expect(":")
            self.newlines()
            left = "ternary", left, first, self.expression()
        elif self.token.kind == "op" and self.token.text in _ASSIGNMENTS and left[0] in ("name", "field", "item"):
            operator = self.take().text
            self.newlines()
            left = "assign", operator[:-1], left, self.expression()
        self.depth -= 1
        return left

    def alternation(self) -> tuple:
        left = self.conjunction()
        while self.at("||"):
            self.take()
            self.newlines()
            left = "or", left, self.conjunction()
        return left

    def conjunction(self) -> tuple:
        left = self.membership()
        while self.at("&&"):
            self.take()
            self.newlines()
            left = "and", left, self.membership()
        return left

    def membership(self) -> tuple:
        left = self.matching()
        while self.at("in") and not self.no_in:
            self.take()
            if self.token.kind != "word":
                raise self.fail()
            left = "in", left[1] if left[0] == "group" else [left], self.take().text
        if left[0] == "group":
            raise self.fail()
        return left

    def matching(self) -> tuple:
        left = self.comparison()
        while self.at("~", "!~"):
            operator = self.take().text
            left = "match", operator == "~", left, self.comparison()
        return left

    def comparison(self) -> tuple:
        left = self.concatenation()
        if self.at("<", "<=", "==", "!=", ">=") or (self.at(">") and not self.no_greater):
            operator = self.take().text
            left = "compare", operator, left, self.concatenation()
        while self.at("|"):
            saved = self.position, self.token
            self.take()
            if not self.at("getline"):
                self.position, self.token = saved
                break
            self.take()
            left = "getline", "command", left, self._optional_target()
        return left

    def _begins_operand(self) -> bool:
        token = self.token
        if token.kind in ("number", "string", "word", "func"):
            return True
        return self.at("$", "!", "(", "-", "+", "++", "--") and not self.at("+", "-")

    def concatenation(self) -> tuple:
        left = self.additive()
        while self._begins_operand() and left[0] != "group":
            left = "concat", left, self.additive()
        return left

    def additive(self) -> tuple:
        left = self.multiplicative()
        while self.at("+", "-"):
            operator = self.take().text
            left = "math", operator, left, self.multiplicative()
        return left

    def multiplicative(self) -> tuple:
        left = self.unary()
        while self.at("*", "/", "%"):
            token = self.take()
            right = self.unary()
            if token.text in "/%" and right == ("number", 0.0) and left[0] == "number":
                number, _line, _column = self._line_of(token.start)
                wording = "division by zero attempted" + (" in `%'" if token.text == "%" else "")
                raise AwkSyntaxError(f"awk: cmd. line:{number}: error: {wording}\n")
            left = "math", token.text, left, right
        return left

    def unary(self) -> tuple:
        if self.at("!", "-", "+"):
            self._deeper()
            operator = self.take().text
            node = "unary", operator, self.unary()
            self.depth -= 1
            return node
        return self.power()

    def power(self) -> tuple:
        left = self.postfix()
        if self.at("^"):
            self._deeper()
            self.take()
            right = self.unary() if self.at("-", "+", "!") else self.power()
            self.depth -= 1
            return "math", "^", left, right
        return left

    def postfix(self) -> tuple:
        node = self.primary()
        if self.at("++", "--") and node[0] in ("name", "field", "item"):
            return "step", self.take().text, False, node
        return node

    def _optional_target(self) -> Optional[tuple]:
        if self.at("$") or self.token.kind == "word":
            return self.primary()
        return None

    def primary(self) -> tuple:
        token = self.token
        if token.kind in ("number", "string"):
            self.take()
            return token.kind, token.value
        if self.at("/", "/="):
            return "regex", self._regex(token)
        if self.at("$"):
            self.take()
            if self.at("++", "--"):
                operator = self.take().text
                return "field", ("step", operator, True, self.primary())
            if self.at("-", "+", "!"):
                return "field", self.unary()
            return "field", self.primary()
        if self.at("++", "--"):
            self.take()
            target = self.primary()
            if target[0] not in ("name", "field", "item"):
                raise self.fail(token)
            return "step", token.text, True, target
        if self.at("("):
            self.take()
            values = self.expressions(")")
            if not values:
                raise self.fail()
            self.expect(")")
            return ("group", values) if len(values) > 1 else ("paren", values[0])
        if self.at("getline"):
            self.take()
            target = self._optional_target()
            if self.at("<"):
                self.take()
                return "getline", "file", self.primary(), target
            return "getline", "input", None, target
        if token.kind == "func":
            self.take()
            values = []
            if self.at("("):
                self.take()
                values = self.expressions(")")
                self.expect(")")
            elif token.text != "length":
                raise self.fail()
            return "builtin", token.text, values
        if token.kind == "word":
            # A call has its bracket right against the name.
            is_call = self.source[token.start + len(token.text):][:1] == "("
            self.take()
            if is_call:
                self.take()
                values = self.expressions(")")
                self.expect(")")
                return "call", token.text, values, self._line_of(token.start)[0]
            if self.at("["):
                self.take()
                subscript = self.expressions("]")
                self.expect("]")
                return "item", token.text, subscript
            return "name", token.text
        raise self.fail()

    def _regex(self, token: _Token) -> str:
        source, i, bracket = self.source, token.start + 1, False
        while i < len(source) and (source[i] != "/" or bracket) and source[i] != "\n":
            if source[i] == "\\":
                i += 1
            elif source[i] == "[" and not bracket:
                bracket = True
                if source[i + 1:i + 2] == "^":
                    i += 1
                if source[i + 1:i + 2] == "]":
                    i += 1
            elif source[i] == "]":
                bracket = False
            i += 1
        if i >= len(source) or source[i] != "/":
            raise AwkSyntaxError(
                self.complain(token.start, "unterminated regexp")
                + self.complain(len(source), "unexpected newline or end of string"))
        text = source[token.start + 1:i].replace("\\/", "/")
        self.position = i + 1
        self.token = self._scan()
        return text


# -- running it -------------------------------------------------------------

class _Ref:
    """An unset variable handed to a function that may make it an array."""

    def __init__(self, scope: dict, name: str) -> None:
        self.scope, self.name = scope, name


_COMPARISONS = {
    "<": operator.lt, "<=": operator.le, "==": operator.eq, "!=": operator.ne, ">": operator.gt, ">=": operator.ge,
}


class Awk:
    """One program, ready to run over its input."""

    def __init__(
        self, source: str, budget: RegexBudget, *,
        environment: Optional[dict[str, str]] = None,
        read_file: Optional[Callable[[str], Optional[str]]] = None,
        answers: Optional[list[tuple[str, int]]] = None,
        seed: int = 0, now: Optional[float] = None,
    ) -> None:
        parser = _Parser(source[:MAX_PROGRAM_CHARS])
        try:
            self.rules = parser.program()
        except RecursionError:
            raise AwkSyntaxError("awk: cmd. line:1: memory exhausted\n") from None
        self.functions = parser.functions
        self.warnings = "".join(parser.warnings)
        self.budget = budget
        self.read_file = read_file
        self.now = time.time() if now is None else now
        self._random = random.Random(seed)
        self._seed = 0.0
        self._answers = list(answers or [])
        self._asked = 0
        self.globals: dict = {
            "FS": " ", "OFS": " ", "ORS": "\n", "RS": "\n", "NR": 0.0, "FNR": 0.0, "SUBSEP": "\x1c",
            "CONVFMT": "%.6g", "OFMT": "%.6g", "RSTART": 0.0, "RLENGTH": -1.0, "FILENAME": "",
            "ENVIRON": {k: from_input(v) for k, v in (environment or {}).items()},
        }
        self._frames: list[dict] = []
        self._record = ""
        self._fields: Optional[list] = []
        self._stale = False
        self._patterns: dict[str, SafePattern] = {}
        self._out: list[str] = []
        self._size = 0
        self._steps = 0
        self.status = 0
        #: Files the program wrote: path to (text, whether it appended).
        self.files: dict[str, tuple[str, bool]] = {}
        self._pipes: dict[str, list[str]] = {}
        self._reading: dict[str, list[str]] = {}
        self._pending: list[tuple[str, Optional[str]]] = []
        self._records: list[str] = []
        self._next_record = 0
        self._active: set[int] = set()
        #: Set when an input could not be opened: said when its turn comes.
        self.unreadable = ""

    @property
    def reads_input(self) -> bool:
        """Whether the program looks at any input: one of only ``BEGIN`` does not."""
        return any(kind != "BEGIN" for kind, _pattern, _action in self.rules) or self._uses_getline(self.rules)

    def _uses_getline(self, node) -> bool:
        if isinstance(node, tuple) and node[:2] == ("getline", "input"):
            return True
        return isinstance(node, (tuple, list)) and any(self._uses_getline(part) for part in node)

    def run(self, inputs: list[tuple[str, Optional[str]]], arguments: Optional[list[str]] = None) -> tuple[str, int]:
        """Run over ``inputs`` (name, text), returning marked output and status.

        A name of the form ``x=1`` with no text is an assignment made when
        its turn comes, as on awk's command line.
        """
        self._pending = list(inputs)
        self.globals["ARGC"] = float(1 + len(arguments or []))
        self.globals["ARGV"] = {"0": "awk", **{str(i): from_input(a) for i, a in enumerate(arguments or [], 1)}}
        try:
            try:
                self._run_rules("BEGIN")
                if any(kind != "BEGIN" for kind, _pattern, _action in self.rules):
                    while self._advance():
                        try:
                            self._one_record()
                        except _Next:
                            pass
            except _Exit:
                pass
            try:
                self._run_rules("END")
            except _Exit:
                pass
            self._close_pipes()
        except (OutOfBudget, RecursionError):
            pass
        except _Fatal as fatal:
            self._out.append(err(str(fatal)))
            self.status = 2
        except (_Next, _Break, _Continue, _Return):
            pass
        return err(self.warnings) + "".join(self._out), self.status

    def fatal(self, message: str) -> _Fatal:
        """A run-time error, naming the record it happened on."""
        where = ""
        if self.globals["NR"]:
            name = self._text(self.globals["FILENAME"]) or "-"
            where = f"(FILENAME={name} FNR={self._text(self.globals['FNR'])}) "
        return _Fatal(f"awk: cmd. line:1: {where}fatal: {message}\n")

    def _run_rules(self, kind: str) -> None:
        for rule_kind, _pattern, action in self.rules:
            if rule_kind == kind:
                self._do(action)

    def _one_record(self) -> None:
        for index, (kind, pattern, action) in enumerate(self.rules):
            if kind == "rule":
                if pattern is not None and not self._truth(self._value(pattern)):
                    continue
            elif kind == "range":
                if index not in self._active:
                    if not self._truth(self._value(pattern[0])):
                        continue
                    self._active.add(index)
                if self._truth(self._value(pattern[1])):
                    self._active.discard(index)
            else:
                continue
            if action is None:
                self._emit(self._whole() + self._text(self.globals["ORS"]))
            else:
                self._do(action)

    # input

    def _advance(self) -> bool:
        """Move to the next record; False when the input has run out."""
        text = self._next_text()
        if text is None:
            return False
        self._set_record(text)
        return True

    def _next_text(self) -> Optional[str]:
        self._spend()
        while self._next_record >= len(self._records):
            if not self._pending:
                if self.unreadable:
                    raise _Fatal(self.unreadable)
                return None
            name, text = self._pending.pop(0)
            if text is None:
                variable, _equals, value = name.partition("=")
                self.globals[variable] = from_input(unescape(value))
                continue
            self.globals["FILENAME"] = name
            self.globals["FNR"] = 0.0
            self._records = self._split_records(text)
            self._next_record = 0
        text = self._records[self._next_record]
        self._next_record += 1
        self.globals["NR"] = self._number(self.globals["NR"]) + 1
        self.globals["FNR"] = self._number(self.globals["FNR"]) + 1
        return text

    def _split_records(self, text: str) -> list[str]:
        separator = self._text(self.globals["RS"])
        if separator == "":
            return [part.strip("\n") for part in re.split(r"\n\n+", text.strip("\n")) if part]
        if len(separator) > 1:
            pattern, records, position = self._pattern(separator), [], 0
            for start, end in pattern.spans(text):
                if end > start:
                    records.append(text[position:start])
                    position = end
            if position < len(text):
                records.append(text[position:])
            return records
        records = text.split(separator)
        if records[-1] == "":
            records.pop()
        return records

    def _set_record(self, text) -> None:
        self._record, self._fields, self._stale = text, None, False

    def _split(self, text: str, separator: str) -> list[str]:
        if separator == " ":
            return text.split()
        if not text:
            return []
        if separator == "":
            return list(text)
        if len(separator) == 1 and separator != "\\":
            return text.split(separator)
        parts, position = [], 0
        for start, end in self._pattern(separator).spans(text[:MAX_LINE_CHARS]):
            if end > start:
                parts.append(text[position:start])
                position = end
        return parts + [text[position:]]

    def _need_fields(self) -> list:
        if self._fields is None:
            found = self._split(str(self._record), self._text(self.globals["FS"]))[:MAX_FIELDS]
            self._fields = [from_input(part) for part in found]
        return self._fields

    def _whole(self) -> str:
        if self._stale:
            separator = self._text(self.globals["OFS"])
            self._record = separator.join(self._text(field) for field in self._need_fields())
            self._stale = False
        return self._text(self._record)

    def _get_field(self, index: float):
        if index < 0:
            raise self.fatal(f"attempt to access field {int(index)}")
        if index < 1:
            return from_input(self._whole())
        fields = self._need_fields()
        return fields[int(index) - 1] if index - 1 < len(fields) and int(index) <= len(fields) else None

    def _set_field(self, index: float, value) -> None:
        if index < 1:
            self._set_record(self._text(value))
            return
        fields, position = self._need_fields(), min(int(index), MAX_FIELDS)
        while len(fields) < position:
            fields.append("")
        fields[position - 1] = value
        self._stale = True

    # values

    def _spend(self, steps: int = 1) -> None:
        self._steps += steps
        if self._steps > MAX_STEPS or self._size > MAX_OUTPUT_CHARS:
            raise OutOfBudget

    @staticmethod
    def _number(value) -> float:
        if isinstance(value, float):
            return value
        if not value or isinstance(value, (dict, _Ref)):
            return 0.0
        match = _NUMBER_PREFIX.match(value)
        return float(match.group(1)[:320]) if match else 0.0

    def _text(self, value, form: str = "CONVFMT") -> str:
        if isinstance(value, float):
            if value.is_integer() and abs(value) < 1e300:
                return str(int(value))
            if not math.isfinite(value):
                return ("-" if value < 0 or math.copysign(1, value) < 0 else "+") + (
                    "nan" if math.isnan(value) else "inf")
            return self._format(str(self.globals.get(form) or "%.6g"), [value])
        if value is None or isinstance(value, _Ref):
            return ""
        if isinstance(value, dict):
            raise self.fatal("attempt to use array in a scalar context")
        return value

    def _truth(self, value) -> bool:
        if isinstance(value, float):
            return value != 0
        if isinstance(value, StrNum):
            return self._number(value) != 0
        return bool(value) and not isinstance(value, _Ref)

    def _pattern(self, source: str) -> SafePattern:
        found = self._patterns.get(source)
        if found is None:
            if len(self._patterns) > 64:
                self._patterns.clear()
            translated = re.sub(r"\\([yB<>])", lambda m: {"B": "\\B"}.get(m.group(1), "\\b"), source)
            found = self._patterns[source] = SafePattern(translated, self.budget, extended=True)
        return found

    def _pattern_of(self, node: tuple) -> SafePattern:
        return self._pattern(node[1] if node[0] == "regex" else self._text(self._value(node)))

    def _scope(self, name: str) -> dict:
        if self._frames and name in self._frames[-1]:
            return self._frames[-1]
        return self.globals

    def _array(self, name: str) -> dict:
        scope = self._scope(name)
        value = scope.get(name)
        while isinstance(value, _Ref):
            # The caller's variable becomes the array, and this one names it.
            origin = value.scope.get(value.name)
            if origin is None:
                origin = value.scope[value.name] = {}
            scope[name] = origin
            value = origin
        if value is None:
            value = scope[name] = {}
        if not isinstance(value, dict):
            raise self.fatal(f"attempt to use scalar `{name}' as an array")
        return value

    def _subscript(self, nodes: list[tuple]) -> str:
        return self._text(self.globals["SUBSEP"]).join(self._text(self._value(node)) for node in nodes)

    def _get(self, target: tuple):
        if target[0] == "field":
            return self._get_field(self._number(self._value(target[1])))
        if target[0] == "item":
            array, key = self._array(target[1]), self._subscript(target[2])
            if key not in array:
                self._spend(_ELEMENT)
                array[key] = None
            return array[key]
        if target[1] == "NF":
            return float(len(self._need_fields()))
        return self._scope(target[1]).get(target[1])

    def _set(self, target: tuple, value) -> None:
        if isinstance(value, str) and len(value) > MAX_OUTPUT_CHARS:
            raise OutOfBudget
        if target[0] == "field":
            self._set_field(self._number(self._value(target[1])), value)
        elif target[0] == "item":
            array, key = self._array(target[1]), self._subscript(target[2])
            if key not in array:
                self._spend(_ELEMENT)
            array[key] = value
        elif target[1] == "NF":
            fields, count = self._need_fields(), max(0, min(int(self._number(value)), MAX_FIELDS))
            fields[count:] = [""] * (count - len(fields)) if count > len(fields) else []
            self._stale = True
        else:
            self._scope(target[1])[target[1]] = value

    def _value(self, node: tuple):
        # The path every expression takes, thousands of times a loop.
        self._steps += 1
        if self._steps > MAX_STEPS or self._size > MAX_OUTPUT_CHARS:
            raise OutOfBudget
        kind = node[0]
        if kind == "number":
            return node[1]
        return _EXPRESSIONS[kind](self, node)

    def _x_number(self, node):
        return node[1]

    _x_string = _x_number

    def _x_regex(self, node):
        return float(self._pattern(node[1]).search(self._whole()) is not None)

    def _x_paren(self, node):
        return self._value(node[1])

    def _x_name(self, node):
        value = self._get(node)
        if isinstance(value, dict):
            raise self.fatal(f"attempt to use array `{node[1]}' in a scalar context")
        return value

    _x_field = _x_item = lambda self, node: self._get(node)

    def _x_ternary(self, node):
        return self._value(node[2] if self._truth(self._value(node[1])) else node[3])

    def _x_or(self, node):
        return float(self._truth(self._value(node[1])) or self._truth(self._value(node[2])))

    def _x_and(self, node):
        return float(self._truth(self._value(node[1])) and self._truth(self._value(node[2])))

    def _x_in(self, node):
        key = self._subscript(node[1])
        return float(key in self._array(node[2]))

    def _x_match(self, node):
        found = self._pattern_of(node[3]).search(self._text(self._value(node[2]))) is not None
        return float(found == node[1])

    def _x_compare(self, node):
        left, right = self._value(node[2]), self._value(node[3])
        numeric = all(value is None or isinstance(value, (float, StrNum)) for value in (left, right))
        if numeric and not (left is None and right is None):
            a, b = self._number(left), self._number(right)
        else:
            a, b = self._text(left), self._text(right)
        return float(_COMPARISONS[node[1]](a, b))

    def _x_concat(self, node):
        left = self._text(self._value(node[1]))
        joined = left + self._text(self._value(node[2]))
        if len(joined) > MAX_OUTPUT_CHARS:
            raise OutOfBudget
        self._spend(len(joined) >> 8)
        return joined

    def _calculate(self, operator: str, a: float, b: float) -> float:
        try:
            if operator == "+":
                return a + b
            if operator == "-":
                return a - b
            if operator == "*":
                return a * b
            if operator in "/%":
                if b == 0:
                    raise self.fatal("division by zero attempted" + (" in `%'" if operator == "%" else ""))
                return a / b if operator == "/" else math.fmod(a, b)
            result = a ** b
            return math.nan if isinstance(result, complex) else float(result)
        except (OverflowError, ValueError):
            return math.inf
        except ZeroDivisionError:
            return math.inf

    def _x_math(self, node):
        left = self._number(self._value(node[2]))
        return self._calculate(node[1], left, self._number(self._value(node[3])))

    def _x_unary(self, node):
        value = self._value(node[2])
        if node[1] == "!":
            return float(not self._truth(value))
        number = self._number(value)
        return -number if node[1] == "-" else number

    def _x_step(self, node):
        _kind, operator, before, target = node
        old = self._number(self._get(target))
        new = old + (1 if operator == "++" else -1)
        self._set(target, new)
        return new if before else old

    def _x_assign(self, node):
        _kind, operator, target, source = node
        value = self._value(source)
        if operator:
            value = self._calculate(operator, self._number(self._get(target)), self._number(value))
        if isinstance(value, _Ref):
            value = None
        self._set(target, value)
        return value

    def _x_group(self, node):
        raise self.fatal("syntax error")

    def _x_getline(self, node):
        _kind, source, operand, target = node
        if source == "input":
            text = self._next_text()
        else:
            name = self._text(self._value(operand))
            key = source + name
            if key not in self._reading:
                if source == "command":
                    content: Optional[str] = self._ask(name, None)[0]
                else:
                    content = self.read_file(name) if self.read_file is not None else None
                if content is None:
                    return -1.0
                self._reading[key] = self._split_records(content)
            records = self._reading[key]
            text = records.pop(0) if records else None
            if text is not None and source == "command":
                self.globals["NR"] = self._number(self.globals["NR"]) + 1
        if text is None:
            return 0.0
        if target is None:
            self._set_record(text)
        else:
            self._set(target, from_input(text))
        return 1.0

    def _x_call(self, node):
        _kind, name, values, number = node
        if name not in self.functions:
            raise _Fatal(f"awk: cmd. line:{number}: fatal: function `{name}' not defined\n")
        names, body = self.functions[name]
        if len(self._frames) >= MAX_CALL_DEPTH:
            raise OutOfBudget
        frame: dict = dict.fromkeys(names)
        for parameter, value in zip(names, values):
            if value[0] == "name" and value[1] != "NF":
                scope = self._scope(value[1])
                held = scope.get(value[1])
                frame[parameter] = _Ref(scope, value[1]) if held is None else held
            else:
                frame[parameter] = self._value(value)
        self._frames.append(frame)
        try:
            self._do(body)
        except _Return as result:
            return result.value
        finally:
            self._frames.pop()
        return None

    def _x_builtin(self, node):
        _kind, name, values = node
        handler = getattr(self, "_f_" + name, None)
        if handler is not None:
            return handler(values)
        arguments = [self._value(value) for value in values]
        numbers = [self._number(value) for value in arguments] + [0.0, 0.0]
        a, b = numbers[0], numbers[1]
        try:
            if name in ("sin", "cos", "exp", "log", "sqrt"):
                return getattr(math, name)(a)
            if name == "atan2":
                return math.atan2(a, b)
            if name in ("and", "or", "xor"):
                whole, other = int(a), int(b)
                return float({"and": whole & other, "or": whole | other, "xor": whole ^ other}[name])
            if name in ("lshift", "rshift"):
                places = max(0, min(int(b), 64))
                return float(int(a) << places if name == "lshift" else int(a) >> places)
        except OverflowError:
            return math.inf
        except ValueError:
            return -math.inf if name == "log" and a == 0 else math.nan
        text = self._text(arguments[0]) if arguments else ""
        if name == "int":
            return float(math.trunc(a)) if math.isfinite(a) else a
        if name == "tolower":
            return text.lower()
        if name == "toupper":
            return text.upper()
        if name == "strtonum":
            match = re.match(r"\s*0[xX]([0-9a-fA-F]{1,16})", text)
            return float(int(match.group(1), 16)) if match else a
        return 0.0

    def _f_length(self, values):
        if values and values[0][0] == "name":
            held = self._scope(values[0][1]).get(values[0][1])
            if isinstance(held, _Ref):
                held = held.scope.get(held.name)
            if isinstance(held, dict):
                return float(len(held))
        return float(len(self._text(self._value(values[0])) if values else self._whole()))

    def _f_substr(self, values):
        text = self._text(self._value(values[0]))
        # gawk 5.0.1 cuts fractions off, and starts at 1 at the earliest.
        start = max(1, self._whole_number(values[1], len(text))) if len(values) > 1 else 1
        if len(values) < 3:
            return text[start - 1:]
        return text[start - 1:start - 1 + max(0, self._whole_number(values[2], len(text)))]

    def _whole_number(self, node: tuple, most: int) -> int:
        number = self._number(self._value(node))
        return int(max(-1.0, min(number, most + 1.0))) if not math.isnan(number) else 0

    def _f_index(self, values):
        text, wanted = (self._text(self._value(value)) for value in values[:2])
        return float(text.find(wanted) + 1)

    def _f_split(self, values):
        text = self._text(self._value(values[0]))
        array = self._array(values[1][1])
        if len(values) > 2:
            node = values[2]
            separator = node[1] if node[0] == "regex" else self._text(self._value(node))
            if node[0] == "regex" and len(separator) == 1:
                separator = f"[{separator}]" if separator not in "^\\]" else separator
        else:
            separator = self._text(self.globals["FS"])
        parts = self._split(text, separator)
        self._spend(len(parts))
        array.clear()
        array.update({str(i): from_input(part) for i, part in enumerate(parts, 1)})
        return float(len(parts))

    def _f_match(self, values):
        text = self._text(self._value(values[0]))
        span = self._pattern_of(values[1]).search(text)
        self.globals["RSTART"] = float(span[0] + 1) if span else 0.0
        self.globals["RLENGTH"] = float(span[1] - span[0]) if span else -1.0
        return self.globals["RSTART"]

    def _substitute(self, values, everywhere: bool):
        pattern = self._pattern_of(values[0])
        replacement = self._text(self._value(values[1]))
        target = values[2] if len(values) > 2 else ("field", ("number", 0.0))
        text = self._text(self._value(target))
        pieces, position, count = [], 0, 0
        for start, end in pattern.spans(text):
            if start == end and count and start == position:
                # Nothing, right after something: not a match of its own.
                continue
            found = text[start:end]
            pieces.append(text[position:start])
            pieces.append(re.sub(
                r"\\\\&|\\&|&",
                lambda m, found=found: {"&": found, "\\&": "&"}.get(m.group(), "\\" + found), replacement))
            position = end
            count += 1
            self._spend()
            if not everywhere:
                break
        if count and target[0] in ("name", "field", "item"):
            self._set(target, "".join(pieces) + text[position:])
        return float(count)

    def _f_sub(self, values):
        return self._substitute(values, False)

    def _f_gsub(self, values):
        return self._substitute(values, True)

    def _f_gensub(self, values):
        pattern, how = self._pattern_of(values[0]), self._text(self._value(values[2])) if len(values) > 2 else "g"
        text = self._text(self._value(values[3])) if len(values) > 3 else self._whole()
        replacement = re.sub(r"\\0", "&", self._text(self._value(values[1])))
        return pattern.substitute(replacement, text, how[:1] in "gG")[0]

    def _f_sprintf(self, values):
        found = [self._value(value) for value in values]
        return self._format(self._text(found[0]), found[1:]) if found else ""

    def _f_rand(self, _values):
        return self._random.random()

    def _f_srand(self, values):
        before, self._seed = self._seed, self._number(self._value(values[0])) if values else float(int(self.now))
        self._random.seed(self._seed)
        return before

    def _f_systime(self, _values):
        return float(int(self.now))

    def _f_strftime(self, values):
        form = self._text(self._value(values[0])) if values else "%a %b %e %H:%M:%S UTC %Y"
        moment = self._number(self._value(values[1])) if len(values) > 1 else self.now
        try:
            return time.strftime(form[:256], time.gmtime(moment))
        except (ValueError, OverflowError, OSError):
            return ""

    def _f_fflush(self, _values):
        return 0.0

    def _f_close(self, values):
        name = self._text(self._value(values[0])) if values else ""
        if name in self._pipes:
            self._finish_pipe(name)
            return 0.0
        for kind in ("command", "file"):
            if self._reading.pop(kind + name, None) is not None:
                return 0.0
        return 0.0 if name in self.files else -1.0

    def _f_system(self, values):
        text, status = self._ask(self._text(self._value(values[0])) if values else "", None)
        self._emit(text, marked=True)
        return float(status)

    # running commands

    def _ask(self, command: str, stdin: Optional[str]) -> tuple[str, int]:
        """The answer to a command, once the shell has run it."""
        if self._asked >= MAX_COMMANDS or not command.strip():
            return "", 0
        self._asked += 1
        if self._asked > len(self._answers):
            raise NeedsCommand(Command(command, stdin))
        return self._answers[self._asked - 1]

    def _finish_pipe(self, command: str) -> None:
        text = "".join(self._pipes.pop(command))
        self._emit(self._ask(command, text)[0], marked=True)

    def _close_pipes(self) -> None:
        for command in list(self._pipes):
            self._finish_pipe(command)

    # statements

    def _emit(self, text: str, marked: bool = False) -> None:
        self._size += len(text)
        self._out.append(text)
        if self._size > MAX_OUTPUT_CHARS and not marked:
            raise OutOfBudget

    def _do(self, node: tuple) -> None:
        self._spend()
        _STATEMENTS[node[0]](self, node)

    def _s_block(self, node) -> None:
        for statement in node[1]:
            self._do(statement)

    def _s_do_expression(self, node) -> None:
        self._value(node[1])

    def _s_if(self, node) -> None:
        if self._truth(self._value(node[1])):
            self._do(node[2])
        elif node[3] is not None:
            self._do(node[3])

    def _loop(self, condition: Optional[tuple], body: tuple, step: Optional[tuple], first: bool) -> None:
        while first or condition is None or self._truth(self._value(condition)):
            first = False
            try:
                self._do(body)
            except _Break:
                return
            except _Continue:
                pass
            if step is not None:
                self._do(step)

    def _s_while(self, node) -> None:
        self._loop(node[1], node[2], None, False)

    def _s_do(self, node) -> None:
        self._loop(node[1], node[2], None, True)

    def _s_for(self, node) -> None:
        if node[1] is not None:
            self._do(node[1])
        self._loop(node[2], node[4], node[3], False)

    def _s_each(self, node) -> None:
        _kind, name, array, body = node
        for key in list(self._array(array)):
            self._scope(name)[name] = from_input(key)
            try:
                self._do(body)
            except _Break:
                return
            except _Continue:
                continue

    def _s_next(self, _node) -> None:
        raise _Next

    def _s_nextfile(self, _node) -> None:
        self._next_record = len(self._records)
        raise _Next

    def _s_break(self, _node) -> None:
        raise _Break

    def _s_continue(self, _node) -> None:
        raise _Continue

    def _s_exit(self, node) -> None:
        if node[1] is not None:
            self.status = int(self._number(self._value(node[1]))) & 0xFF
        raise _Exit

    def _s_return(self, node) -> None:
        raise _Return(self._value(node[1]) if node[1] is not None else None)

    def _s_delete(self, node) -> None:
        array = self._array(node[1])
        if node[2] is None:
            array.clear()
        else:
            array.pop(self._subscript(node[2]), None)

    def _s_print(self, node) -> None:
        if node[1]:
            separator = self._text(self.globals["OFS"])
            text = separator.join(self._text(self._value(value), "OFMT") for value in node[1])
        else:
            text = self._whole()
        self._write(text + self._text(self.globals["ORS"]), node[2])

    def _s_printf(self, node) -> None:
        values = [self._value(value) for value in node[1]]
        self._write(self._format(self._text(values[0]), values[1:]), node[2])

    def _write(self, text: str, target: Optional[tuple]) -> None:
        if target is None:
            self._emit(text)
            return
        operator, node = target
        name = self._text(self._value(node))
        if operator in ("|", "|&"):
            self._size += len(text)
            self._pipes.setdefault(name, []).append(text)
        elif name in ("/dev/stdout", "-"):
            self._emit(text)
        elif name == "/dev/stderr":
            self._emit(err(text))
        elif name:
            self._size += len(text)
            before, appended = self.files.get(name, ("", operator == ">>"))
            self.files[name] = before + text, appended
        self._spend()

    # printf

    _SPEC = re.compile(r"%([-+ #0']*)(\*|\d+)?(?:\.(\*|\d*))?[hlLqjzt]*(.)", re.S)

    def _format(self, form: str, values: list) -> str:
        out, position, used = [], 0, 0

        def following(at: int):
            nonlocal used
            if used >= len(values):
                raise self.fatal(
                    "not enough arguments to satisfy format string\n"
                    f"\t`{form}'\n\t{' ' * (at + 1)}^ ran out for this one")
            used += 1
            return values[used - 1]

        for match in self._SPEC.finditer(form):
            out.append(form[position:match.start()])
            position = match.end()
            flags, width, precision, kind = match.groups()
            if kind == "%":
                out.append("%")
                continue
            if width == "*":
                size = int(self._number(following(match.end() - 2)))
                flags, width = flags + ("-" if size < 0 else ""), str(abs(size))
            if precision == "*":
                precision = str(max(0, int(self._number(following(match.end() - 2)))))
            size = min(int(width[:6]), MAX_FORMAT_WIDTH) if width else 0
            digits = min(int(precision[:6] or 0), 512) if precision is not None else None
            if kind not in "diouxXeEfFgGcsaA":
                out.append(match.group())
                continue
            value = following(match.end() - 2)
            out.append(self._one(kind, flags, size, digits, value))
        out.append(form[position:])
        return "".join(out)

    def _one(self, kind: str, flags: str, size: int, digits: Optional[int], value) -> str:
        left, plain = "-" in flags, "".join(f for f in "+ #" if f in flags)
        if kind == "c":
            if isinstance(value, float):
                code = int(value) if math.isfinite(value) else 0
                text = chr(code) if 0 <= code < 0x110000 and not 0xD800 <= code < 0xE000 else ""
            else:
                text = self._text(value)[:1]
            return text.ljust(size) if left else text.rjust(size)
        if kind == "s":
            text = self._text(value)
            text = text if digits is None else text[:digits]
            return text.ljust(size) if left else text.rjust(size)
        number = self._number(value)
        if not math.isfinite(number):
            text = self._text(number)
            return text.ljust(size) if left else text.rjust(size)
        if kind in "diouxX" and abs(number) < 1e300:
            whole = math.trunc(number)
            text = f"%{plain}{'.' + str(digits) if digits is not None else ''}{'d' if kind in 'iu' else kind}" % whole
        else:
            text = f"%{plain}{'.' + str(digits) if digits is not None else ''}{'g' if kind in 'aAdioux' else kind}" % number
        if "0" in flags and not left and digits is None or "0" in flags and not left and kind in "eEfFgG":
            sign = text[:1] if text[:1] in "+- " else ""
            return sign + text[len(sign):].rjust(size - len(sign), "0")
        return text.ljust(size) if left else text.rjust(size)


#: The evaluator of each kind of expression and statement.
_EXPRESSIONS = {name[3:]: method for name, method in vars(Awk).items() if name.startswith("_x_")}
_STATEMENTS = {name[3:]: method for name, method in vars(Awk).items() if name.startswith("_s_")}
