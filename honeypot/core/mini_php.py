"""A small PHP, for ``php -r`` and scripts on the hosts that have it.

Nothing is executed: expressions are worked out here, and what a program
asks of the machine (a command, a connection, a fetch) is answered by the
emulated one, as for :mod:`mini_python`, whose way of asking this shares.
What it does not know raises :class:`~honeypot.core.mini_python.Unknown`.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import json
import posixpath
import random
import re
import shlex
import time
import urllib.parse
import zlib
from pathlib import Path
from typing import Any, Callable, Optional

from honeypot.core.mini_python import Endless, Host, Outcome, Replayed, Unknown
from honeypot.core.streams import err

MAX_STEPS = 60_000
MAX_VALUE = 256 * 1024
MAX_OUT = 256 * 1024
VERSION = "7.4.3-4ubuntu2.28"

_TOKEN = re.compile(r"""
    (?P<space>\s+|\#[^\n]*|//[^\n]*|/\*.*?\*/)
  | (?P<var>\$\w+)
  | (?P<number>0x[0-9a-fA-F]+|0b[01]+|\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)
  | (?P<single>'(?:[^'\\]|\\.)*')
  | (?P<double>"(?:[^"\\]|\\.)*")
  | (?P<tick>`(?:[^`\\]|\\.)*`)
  | (?P<word>[A-Za-z_\\][\w\\]*)
  | (?P<op><=>|===|!==|<<=|>>=|\.\.\.|\?\?=|\*\*|\+\+|--|->|=>|::|==|!=|<>|<=|>=|&&|\|\||\?\?|\.=|\+=|-=|\*=|/=|%=|<<|>>|[-+*/%.=<>!?:;,(){}\[\]@&|^~])
""", re.X | re.S)
_BINARY = {
    "or": 1, "and": 2, "??": 5, "||": 6, "&&": 7, "|": 8, "^": 9, "&": 10, "==": 11, "!=": 11, "<>": 11, "===": 11, "!==": 11, "<=>": 11,
    "<": 12, ">": 12, "<=": 12, ">=": 12, "<<": 14, ">>": 14, "+": 15, "-": 15, ".": 15, "*": 16, "/": 16, "%": 16, "**": 18,
}
_ASSIGN = {"=", ".=", "+=", "-=", "*=", "/=", "%=", "??="}
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "v": "\v", "e": "\x1b", "f": "\f", "\\": "\\", "$": "$", '"': '"', "`": "`"}
_ERRNO = {"ENOENT": "No such file or directory", "EACCES": "Permission denied", "EISDIR": "Is a directory"}
_MODULES = ("calendar Core ctype date exif FFI fileinfo filter ftp gettext hash iconv json libxml openssl pcntl pcre PDO Phar posix readline "
            "Reflection session shmop sockets sodium SPL standard sysvmsg sysvsem sysvshm tokenizer Zend\\ OPcache zlib")


class ParseError(Exception):
    """What PHP says is wrong, and on which line."""

    def __init__(self, text: str, line: int) -> None:
        super().__init__(text)
        self.text, self.line = text, line


#: What the kinds of tokens are called in its complaints.
_TOKEN_NAMES = {"var": "T_VARIABLE", "number": "T_LNUMBER", "single": "T_CONSTANT_ENCAPSED_STRING", "double": "T_CONSTANT_ENCAPSED_STRING", "word": "T_STRING"}
_RESERVED = frozenset(
    "echo if else elseif while do for foreach as break continue switch case default function return class new try catch finally throw print include require eval exit "
    "unset isset empty array list global static namespace use const and or xor public private protected interface extends goto".split())
#: Text that compares as the number it is.
_NUMERIC = re.compile(r"\s*[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?")
_IN_QUOTES = "syntax error, unexpected end of file, expecting variable (T_VARIABLE) or ${ (T_DOLLAR_OPEN_CURLY_BRACES) or {$ (T_CURLY_OPEN)"


class _NotOpen(Exception):
    """A function of open files was given something else."""


class _Exit(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


class _Shell(Exception):
    """The program becomes a shell for the visitor to use."""

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.name = name


class _Jump(Exception):
    def __init__(self, kind: str, value: Any = None) -> None:
        super().__init__(kind)
        self.kind, self.value = kind, value


def modules() -> str:
    names = [name.replace("\\", " ") for name in _MODULES.replace("\\ ", "\\").split()]
    return "[PHP Modules]\n" + "\n".join(names) + "\n\n[Zend Modules]\nZend OPcache\n\n"


# -- reading ------------------------------------------------------------------

def _tokens(code: str) -> list[tuple[str, str]]:
    found, at = [], 0
    line = 1
    while at < len(code):
        match = _TOKEN.match(code, at)
        if match is None:
            line = 1 + code.count("\n")
            quote = code[at]
            raise ParseError(_IN_QUOTES if quote == '"' else f"syntax error, unexpected '{quote}'", line)
        at = match.end()
        if match.lastgroup != "space":
            found.append((match.lastgroup or "", match.group(), line))
        line += match.group().count("\n")
        if len(found) > 20_000:
            raise Unknown
    return found


class _Parser:
    def __init__(self, tokens: list[tuple[str, str, int]], last: int = 1) -> None:
        self.tokens, self.at, self.depth, self.last = tokens, 0, 0, last

    def peek(self) -> str:
        return self.tokens[self.at][1] if self.at < len(self.tokens) else ""

    def wrong(self, wanted: str = "") -> ParseError:
        """The complaint about the token that comes next."""
        after = f", expecting {wanted}" if wanted else ""
        if self.at >= len(self.tokens):
            return ParseError(f"syntax error, unexpected end of file{after}", self.last)
        kind, text, line = self.tokens[self.at]
        called = "T_DNUMBER" if kind == "number" and "." in text else f"T_{text.upper()}" if text.lower() in _RESERVED else _TOKEN_NAMES.get(kind, "")
        return ParseError(f"syntax error, unexpected '{text}'{f' ({called})' if called else ''}{after}", line)

    def take(self, wanted: str = "", said: str = "") -> str:
        if self.at >= len(self.tokens) or wanted and self.tokens[self.at][1].lower() != wanted:
            raise self.wrong(said)
        self.at += 1
        return self.tokens[self.at - 1][1]

    def block(self) -> list:
        if self.peek() == "{":
            self.take()
            body = []
            while self.peek() != "}":
                body.append(self.statement())
            self.take()
            return body
        return [self.statement()]

    def statement(self) -> tuple:
        self.depth += 1
        if self.depth > 40:
            raise Unknown
        try:
            line = self.tokens[self.at][2] if self.at < len(self.tokens) else 1
            return ("line", line, self._statement())
        finally:
            self.depth -= 1

    def _end(self, said: str = "") -> None:
        self.take(";", said)

    def _named(self) -> list:
        """The names of a function's parameters, with what they are otherwise."""
        self.take("(")
        names: list = []
        while self.peek() != ")":
            while self.at < len(self.tokens) and self.tokens[self.at][0] == "word" or self.peek() == "?":
                self.take()  # a type
            if not self.peek().startswith("$"):
                raise Unknown
            name, otherwise = self.take()[1:], None
            if self.peek() == "=":
                self.take()
                otherwise = self.expression()
            names.append((name, otherwise))
            if self.peek() == ",":
                self.take()
            elif self.peek() != ")":
                raise self.wrong()
        self.take()
        return names

    def _statement(self) -> tuple:
        word = self.peek().lower()
        if word == ";":
            self.take()
            return ("nothing",)
        if word == "{":
            return ("block", self.block())
        if word == "echo":
            self.take()
            values = [self.expression()]
            while self.peek() == ",":
                self.take()
                values.append(self.expression())
            self._end("';' or ','")
            return ("echo", values)
        if word == "if":
            self.take()
            self.take("(")
            test = self.expression()
            self.take(")")
            body, other = self.block(), []
            if self.peek().lower() == "elseif":
                self.tokens[self.at] = ("word", "if", self.tokens[self.at][2])
                other = [self.statement()]
            elif self.peek().lower() == "else":
                self.take()
                other = self.block()
            return ("if", test, body, other)
        if word == "while":
            self.take()
            self.take("(")
            test = self.expression()
            self.take(")")
            return ("for", [], [test], [], self.block())
        if word == "for":
            self.take()
            self.take("(")
            parts = []
            for end in (";", ";", ")"):
                part = []
                while self.peek() != end:
                    part.append(self.expression())
                    if self.peek() == ",":
                        self.take()
                self.take(end)
                parts.append(part)
            return ("for", *parts, self.block())
        if word == "foreach":
            self.take()
            self.take("(")
            over = self.expression()
            self.take("as")
            names = [self.take()]
            if self.peek() == "=>":
                self.take()
                names.append(self.take())
            self.take(")")
            if any(not name.startswith("$") for name in names):
                raise Unknown
            return ("foreach", over, names, self.block())
        if word in ("break", "continue"):
            self.take()
            if self.peek() not in (";", "1"):
                raise Unknown
            if self.peek() == "1":
                self.take()
            self._end()
            return (word,)
        if word == "do":
            self.take()
            body = self.block()
            self.take("while")
            self.take("(")
            test = self.expression()
            self.take(")")
            self._end()
            return ("do", body, test)
        if word == "switch":
            return self._switch()
        if word == "try":
            self.take()
            body = self.block()
            while self.peek().lower() == "catch":
                self.take()
                while self.take() != ")":
                    pass
                self.block()  # nothing here throws
            if self.peek().lower() == "finally":
                self.take()
                body = [*body, *self.block()]
            return ("block", body)
        if word == "return":
            self.take()
            value = ("text", None) if self.peek() == ";" else self.expression()
            self._end()
            return ("return", value)
        if word == "global":
            self.take()
            names = [self.take()]
            while self.peek() == ",":
                self.take()
                names.append(self.take())
            self._end()
            return ("global", [name[1:] for name in names])
        if word == "unset":
            self.take()
            if self.peek() != "(":
                raise self.wrong("'('")
            targets = self._list(")")
            self._end()
            return ("unset", targets)
        if word == "function" and self.at + 1 < len(self.tokens) and self.tokens[self.at + 1][0] == "word":
            self.take()
            name = self.take()
            parameters = self._named()
            if self.peek() == ":":
                raise Unknown
            return ("function", name.lower(), parameters, self.block())
        if word in ("function", "class", "namespace", "use", "static", "abstract", "final", "interface", "trait", "const", "declare", "goto", "throw"):
            raise Unknown
        if self.at < len(self.tokens) and self.tokens[self.at][0] == "op" and word not in ("(", "[", "!", "-", "+", "~", "@", "&", "++", "--"):
            raise self.wrong("end of file" if self.depth == 1 else "")
        value = self.expression()
        self._end()
        return ("value", value)

    def _switch(self) -> tuple:
        self.take()
        self.take("(")
        over = self.expression()
        self.take(")")
        self.take("{")
        cases: list = []
        while self.peek() != "}":
            word = self.take().lower()
            if word not in ("case", "default"):
                self.at -= 1
                raise self.wrong("case (T_CASE) or default (T_DEFAULT) or '}'")
            test = self.expression() if word == "case" else None
            if self.peek() not in (":", ";"):
                raise self.wrong("':' or ';'")
            self.take()
            body = []
            while self.peek().lower() not in ("case", "default", "}"):
                body.append(self.statement())
            cases.append((test, body))
        self.take()
        return ("switch", over, cases)

    def expression(self, least: int = 0) -> tuple:
        self.depth += 1
        if self.depth > 60:
            raise Unknown
        left = self._unary()
        while True:
            sign = self.peek().lower()
            if sign in _ASSIGN and least <= 4:
                if left[0] not in ("var", "at", "list", "array"):
                    raise self.wrong()
                self.take()
                left = ("assign", sign, left, self.expression(3))
            elif sign == "?" and least <= 4:
                self.take()
                middle = None if self.peek() == ":" else self.expression()
                self.take(":")
                left = ("choose", left, middle, self.expression(5))
            elif sign in _BINARY and _BINARY[sign] >= max(least, 1):
                self.take()
                left = ("binary", sign, left, self.expression(_BINARY[sign] + (sign not in ("**", "??"))))
            else:
                self.depth -= 1
                return left

    def _unary(self) -> tuple:
        sign = self.peek()
        if sign in ("!", "-", "+", "~", "@", "&"):
            self.take()
            return ("unary", sign, self.expression(13 if sign == "!" else 17))
        if sign in ("++", "--"):
            self.take()
            return ("step", sign, self._unary(), True)
        if sign == "(" and self.at + 2 < len(self.tokens) and self.tokens[self.at + 2][1] == ")" and self.tokens[self.at + 1][1].lower() in (
                "int", "integer", "string", "bool", "float", "array"):
            self.take()
            kind = self.take().lower()
            self.take()
            return ("cast", kind, self._unary())
        value = self._primary()
        while True:
            if self.peek() == "[":
                self.take()
                if self.peek() in (";", ")"):
                    raise self.wrong("']'")
                key = None if self.peek() == "]" else self.expression()
                self.take("]", "']'")
                value = ("at", value, key)
            elif self.peek() == "(":
                value = ("call", value, self._list(")"))
            elif self.peek() in ("++", "--"):
                value = ("step", self.take(), value, False)
            elif self.peek() in ("->", "::"):
                raise Unknown
            else:
                return value

    def _list(self, end: str) -> list:
        self.at += 1
        values = []
        while self.peek() != end:
            values.append(self.expression())
            if self.peek() == ",":
                self.take()
            elif self.peek() != end:
                raise self.wrong(f"'{end}'")
        self.take(end)
        return values

    def _primary(self) -> tuple:
        if self.at >= len(self.tokens):
            raise self.wrong()
        kind, text, _line = self.tokens[self.at]
        if kind == "op":
            if text == "(":
                self.take()
                value = self.expression()
                self.take(")")
                return value
            if text == "[":
                return self._array("]")
            raise self.wrong()
        self.take()
        if kind == "var":
            return ("var", text[1:])
        if kind == "number":
            if re.fullmatch(r"0\d+", text) and not re.fullmatch("[0-7]+", text):
                raise ParseError("Invalid numeric literal", _line)
            base = {"0x": 16, "0b": 2}.get(text[:2].lower()) or (8 if re.fullmatch("0[0-7]+", text) else 0)
            return ("text", _fits(int(text, base)) if base else number(text))
        if kind == "single":
            return ("text", re.sub(r"\\([\\'])", r"\1", text[1:-1]))
        if kind == "double":
            return ("mixed", _parts(text[1:-1]))
        if kind == "tick":
            return ("call", ("word", "shell_exec"), [("mixed", _parts(text[1:-1]))])
        lowered = text.lower()
        if lowered == "list" and self.peek() == "(":
            return ("list", self._list(")"))
        if lowered == "array" and self.peek() == "(":
            return self._array(")")
        if lowered in ("print", "include", "require", "include_once", "require_once"):
            return ("call", ("word", lowered), [self.expression(3)])
        if lowered in ("exit", "die"):
            return ("call", ("word", "exit"), self._list(")") if self.peek() == "(" else [])
        if lowered in ("new", "function", "fn"):
            raise Unknown
        return ("word", text.lstrip("\\"))

    def _array(self, end: str) -> tuple:
        self.at += 1
        items = []
        while self.peek() != end:
            value = self.expression()
            if self.peek() == "=>":
                self.take()
                items.append((value, self.expression()))
            else:
                items.append((None, value))
            if self.peek() == ",":
                self.take()
            elif self.peek() != end:
                raise self.wrong(f"'{end}'")
        self.take(end)
        return ("array", items)


def _parts(text: str) -> list:
    """A string in double quotes: text, and the variables in it."""
    found: list = []
    for match in re.finditer(r"\\x([0-9a-fA-F]{1,2})|\\([0-7]{1,3})|\\(.)|\{\$(\w+)(?:\[['\"]?(\w+)['\"]?\])?\}|\$(\w+)(?:\[(\w+)\])?|([^\\{$]+|.)", text, re.S):
        hexed, octal, escaped, braced, braced_key, name, key, plain = match.groups()
        if hexed or octal:
            found.append(chr(int(hexed, 16) if hexed else int(octal, 8) & 255))
        elif escaped is not None:
            found.append(_ESCAPES.get(escaped, "\\" + escaped))
        elif braced or name:
            node: tuple = ("var", braced or name)
            wanted = braced_key or key
            found.append(("at", node, ("text", int(wanted) if wanted.isdecimal() else wanted)) if wanted else node)
        else:
            found.append(plain)
    return found


# -- values -------------------------------------------------------------------

def shown(value: Any) -> str:
    if value is None or value is False:
        return ""
    if value is True:
        return "1"
    if isinstance(value, float):
        if value != value or abs(value) == float("inf"):
            return "NAN" if value != value else "INF" if value > 0 else "-INF"
        if not value:
            return "-0" if str(value) == "-0.0" else "0"
        return str(int(value)) if value.is_integer() and abs(value) < 1e15 else re.sub(r"^(-?\d)E", r"\1.0E", f"{value:.14G}").replace("E+0", "E+").replace("E-0", "E-")
    if isinstance(value, _Handle):
        return f"Resource id #{value.number}"
    return "Array" if isinstance(value, dict) else str(value)


def number(value: Any) -> Any:
    if isinstance(value, bool) or value is None:
        return int(bool(value))
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        found = re.match(r"\s*[-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?", value)
        return 0 if found is None else _fits(int(found.group())) if len(found.group()) < 40 and not re.search(r"[.eE]", found.group()) else float(found.group())
    raise Unknown


def _fits(value: int) -> Any:
    """An integer of 64 bits, or what PHP makes of one that is larger."""
    return value if -(1 << 63) <= value < 1 << 63 else float(value)


def whole(value: Any) -> int:
    """``(int)``: no infinity, and nothing beyond 64 bits."""
    value = number(value)
    if isinstance(value, float):
        value = 0 if value != value or abs(value) == float("inf") else int(value)
    return (value + (1 << 63)) % (1 << 64) - (1 << 63)


def truth(value: Any) -> bool:
    return bool(value) and value != "0"


class _Handle:
    """What ``fopen`` returns."""

    def __init__(self, number_: int, path: str, mode: str, data: bytes = b"") -> None:
        self.number, self.path, self.mode, self.data = number_, path, mode, data
        self.at, self.open, self.ended = 0, True, False

    def __deepcopy__(self, _memo) -> "_Handle":
        return self


def _listed(values) -> dict:
    return dict(enumerate(values))


class Php(Replayed):
    """One run of one program."""

    def __init__(self, host: Host, journal: list, arguments: Optional[list[str]] = None, filename: str = "Command line code") -> None:
        self._replay(host, journal)
        self.filename = filename
        self.names: dict[str, Any] = {"argv": _listed(arguments or ["-"]), "argc": len(arguments or ["-"]), "_GET": {}, "_POST": {}, "_REQUEST": {},
                                      "_SERVER": {**host.environment, "REQUEST_TIME": int(self.host.now())}, "_ENV": {}}
        #: The names outside every function, and those a function shares.
        self.globals, self.shared = self.names, set()
        self.functions: dict[str, tuple] = {}
        self.nested = 0
        self.out: list[str] = []
        self.steps = self.length = 0
        self.line = 1
        self.constants: dict[str, Any] = {name: _Handle(n, f"php://{name.lower()}", "r" if n == 1 else "w")
                                          for n, name in enumerate(("STDIN", "STDOUT", "STDERR"), 1)}
        self.opened = 4
        self.luck: Optional[random.Random] = None
        self.cwd = host.cwd
        #: What was fetched, and from where.
        self.fetched: dict[str, str] = {}
        self.endless = False
        #: Whether a shell started from here would be the visitor's to type in.
        self.interactive = False

    # -- the machine -------------------------------------------------------

    def _say(self, text: str) -> None:
        self.length += len(text)
        if self.length > MAX_OUT:
            raise Endless
        self.out.append(text)

    def warn(self, text: str, level: str = "Warning") -> None:
        self._say(err(f"PHP {level}:  {text} in {self.filename} on line {self.line}\n"))

    # -- running -----------------------------------------------------------

    def run(self, code: str) -> Outcome:
        status = 0
        try:
            try:
                self._block(self._read(code))
            except _Jump as jump:
                if jump.kind != "return":
                    raise
        except _Exit as left:
            status = left.status
        except _Shell as shell:
            return Outcome("".join(self.out), 0, shell.name)
        except (Endless, _Jump):
            self.endless = True
        except ParseError as wrong:
            self.out.append(err(f"PHP Parse error:  {wrong.text} in {self.filename} on line {wrong.line}\n"))
            status = 254 if self.filename == "Command line code" else 255
        return Outcome("".join(self.out), status)

    def run_file(self, text: str) -> Outcome:
        """A script: what is outside ``<?php ?>`` is printed as it is."""
        code, start = "", 1
        if text.startswith("#!"):
            text, start = text.partition("\n")[2], 2
        parts = re.split(r"<\?(php\b|=)?", text)
        for number_, (tag, part) in enumerate(zip([None, *parts[1::2]], parts[::2])):
            inside, _mark, after = part.partition("?>") if number_ else ("", "", part)
            # Everything stays on the line it is on in the file.
            code += "\n" * (start - 1 - code.count("\n"))
            start += part.count("\n")
            if number_:
                code += ("echo " if tag == "=" else "") + inside.rstrip()
                code += "\n;" if re.search("//|#", inside.rpartition("\n")[2]) else ";"
            if after.removeprefix("\n"):
                plain = (after.removeprefix("\n") if number_ else after).replace("\\", "\\\\").replace("'", "\\'")
                code += f"echo '{plain}';"
        return self.run(code)

    @staticmethod
    def _read(code: str) -> list:
        parser, body = _Parser(_tokens(code), code.count("\n") + 1), []
        while parser.peek():
            body.append(parser.statement())
        return body

    def _block(self, body: list) -> None:
        for statement in body:
            if statement[0] == "line" and statement[2][0] == "function":
                # Known from the start, wherever it is written.
                self.functions.setdefault(statement[2][1], statement[2][2:])
        for statement in body:
            self._run(statement)

    def _run(self, node: tuple) -> None:
        self._tick()
        if node[0] == "line":
            self.line, node = node[1], node[2]
        kind = node[0]
        if kind == "value":
            self.value(node[1])
        elif kind == "echo":
            for part in node[1]:
                self._say(shown(self.value(part)))
        elif kind == "block":
            self._block(node[1])
        elif kind == "if":
            self._block(node[2] if truth(self.value(node[1])) else node[3])
        elif kind == "for":
            for part in node[1]:
                self.value(part)
            while all([truth(self.value(part)) for part in node[2]][-1:]):
                if self._body(node[4]):
                    break
                for part in node[3]:
                    self.value(part)
        elif kind == "foreach":
            over = self.value(node[1])
            for key, item in list(over.items()) if isinstance(over, dict) else []:
                self.names[node[2][-1][1:]] = item
                if len(node[2]) > 1:
                    self.names[node[2][0][1:]] = key
                if self._body(node[3]):
                    break
        elif kind == "do":
            while not self._body(node[1]) and truth(self.value(node[2])):
                pass
        elif kind == "switch":
            self._chosen(self.value(node[1]), node[2])
        elif kind == "return":
            raise _Jump("return", self.value(node[1]))
        elif kind == "global":
            for name in node[1]:
                if self.names is not self.globals:
                    # Seen and changed there: kept in step when the call ends.
                    self.shared.add(name)
                    self.names[name] = self.globals.get(name)
        elif kind == "unset":
            for target in node[1]:
                if target[0] == "var":
                    self.names.pop(target[1], None)
                elif target[0] == "at" and target[2] is not None:
                    within, key = self.value(target[1]), self._key(self.value(target[2]))
                    if isinstance(within, dict) and key in within:
                        self._put(target[1], {k: v for k, v in within.items() if k != key})
        elif kind in ("break", "continue"):
            raise _Jump(kind)

    def _chosen(self, value: Any, cases: list) -> None:
        """A ``switch``: from the case that fits on, until it is left."""
        fits = next((n for n, (test, _body) in enumerate(cases) if test is not None and self._joined("==", value, self.value(test))), None)
        if fits is None:
            fits = next((n for n, (test, _body) in enumerate(cases) if test is None), len(cases))
        try:
            for _test, body in cases[fits:]:
                self._block(body)
        except _Jump as jump:
            if jump.kind == "return":
                raise

    def _own(self, name: str, values: list) -> Any:
        """A function of the program itself."""
        parameters, body = self.functions[name]
        self.nested += 1
        if self.nested > 60:
            raise Endless
        names, shared = self.names, self.shared
        given = {}
        for at, (parameter, otherwise) in enumerate(parameters):
            if at >= len(values) and otherwise is None:
                raise self._fatal(f"ArgumentCountError: Too few arguments to function {name}(), {len(values)} passed in {self.filename} on line {self.line} "
                                  f"and {'exactly' if all(o is None for _n, o in parameters) else 'at least'} {sum(o is None for _n, o in parameters)} expected",
                                  f"{name}({', '.join(repr(v) if isinstance(v, str) else shown(v) for v in values)})")
            given[parameter] = values[at] if at < len(values) else self.value(otherwise)
        self.names, self.shared = given, set()
        try:
            self._block(body)
        except _Jump as jump:
            if jump.kind != "return":
                raise
            return jump.value
        finally:
            self.globals.update({key: self.names.get(key) for key in self.shared})
            self.names, self.shared = names, shared
            self.nested -= 1
        return None

    def _body(self, body: list) -> bool:
        """Once through a loop; whether it was left."""
        self._tick()
        try:
            self._block(body)
        except _Jump as jump:
            if jump.kind == "return":
                raise
            return jump.kind == "break"
        return False

    def _tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise Endless

    def value(self, node: tuple) -> Any:
        self._tick()
        kind = node[0]
        if kind == "text":
            return node[1]
        if kind == "mixed":
            return "".join(part if isinstance(part, str) else shown(self.value(part)) for part in node[1])
        if kind == "var":
            if node[1] not in self.names:
                self.warn(f"Undefined variable: {node[1]}", "Notice")
            return self.names.get(node[1])
        if kind == "word":
            return self._constant(node[1])
        if kind == "array":
            made: dict = {}
            for key, item in node[1]:
                made[self._next(made) if key is None else self._key(self.value(key))] = self.value(item)
            return made
        if kind == "at":
            within, key = self.value(node[1]), None if node[2] is None else self._key(self.value(node[2]))
            if isinstance(within, str) and isinstance(key, int):
                if -len(within) <= key < len(within):
                    return within[key]
                self.warn(f"Uninitialized string offset: {key}", "Notice")
                return ""
            if isinstance(within, dict) and key not in within:
                self.warn(f"Undefined offset: {key}" if isinstance(key, int) else f"Undefined index: {key}", "Notice")
            return within.get(key) if isinstance(within, dict) else None
        if kind == "assign":
            return self._assign(node)
        if kind == "step":
            before = number(self.value(node[2]))
            after = before + (1 if node[1] == "++" else -1)
            self._put(node[2], after)
            return after if node[3] else before
        if kind == "choose":
            test = self.value(node[1])
            return (test if node[2] is None else self.value(node[2])) if truth(test) else self.value(node[3])
        if kind == "cast":
            value = self.value(node[2])
            return {"int": lambda: whole(value), "integer": lambda: whole(value), "string": lambda: shown(value),
                    "bool": lambda: truth(value), "float": lambda: float(number(value)),
                    "array": lambda: value if isinstance(value, dict) else {0: value}}[node[1]]()
        if kind == "unary":
            if node[1] == "@":
                kept = len(self.out)
                value = self.value(node[2])
                self.out[kept:] = [part for part in self.out[kept:] if "PHP Warning:" not in part and "PHP Notice:" not in part]
                return value
            value = self.value(node[2])
            return {"!": lambda: not truth(value), "-": lambda: -number(value), "+": lambda: number(value), "~": lambda: ~whole(value),
                    "&": lambda: value}[node[1]]()
        if kind == "binary":
            return self._binary(node[1], node[2], node[3])
        return self._call(node[1], node[2])

    @staticmethod
    def _key(value: Any) -> Any:
        """As an array keeps it: ``"7"`` and ``7`` are one key."""
        if isinstance(value, (bool, int, float)) or isinstance(value, str) and re.fullmatch(r"-?[1-9]\d{0,17}|0", value):
            return int(value)
        return value or ""

    @staticmethod
    def _next(made: dict) -> int:
        return max((key for key in made if isinstance(key, int)), default=-1) + 1

    def _assign(self, node: tuple) -> Any:
        _kind, sign, target, source = node
        if target[0] in ("list", "array"):
            value = self.value(source)
            targets = target[1] if target[0] == "list" else [item for key, item in target[1] if key is None]
            if sign != "=" or not isinstance(value, dict) or target[0] == "array" and len(targets) != len(target[1]):
                raise Unknown
            for at, one in enumerate(targets):
                self._put(one, value.get(at))
            return value
        if sign == "??=":
            now = self.names.get(target[1]) if target[0] == "var" else self.value(target)
            return now if now is not None else self._put(target, self.value(source))
        value = self.value(source)
        if sign != "=":
            value = self._joined(sign[:-1], self.value(target), value)
        return self._put(target, dict(value) if isinstance(value, dict) else value)

    def _put(self, target: tuple, value: Any) -> Any:
        if isinstance(value, str) and len(value) > MAX_VALUE or isinstance(value, dict) and len(value) > 5000:
            raise Endless
        if target[0] == "var":
            if len(self.names) > 500:
                raise Endless
            self.names[target[1]] = value
            return value
        within = self.value(target[1]) if target[0] == "at" and (target[1][0] != "var" or target[1][1] in self.names) else {}
        if target[0] != "at" or not isinstance(within, dict):
            raise Unknown
        within[self._next(within) if target[2] is None else self._key(self.value(target[2]))] = value
        self._put(target[1], within)
        return value

    def _binary(self, sign: str, left: tuple, right: tuple) -> Any:
        if sign in ("&&", "and"):
            return truth(self.value(left)) and truth(self.value(right))
        if sign in ("||", "or"):
            return truth(self.value(left)) or truth(self.value(right))
        if sign == "??":
            kept = len(self.out)
            value = self.value(left)
            del self.out[kept:]
            return value if value is not None else self.value(right)
        return self._joined(sign, self.value(left), self.value(right))

    def _joined(self, sign: str, a: Any, b: Any) -> Any:
        if sign == ".":
            if len(shown(a)) + len(shown(b)) > MAX_VALUE:
                raise Endless
            return shown(a) + shown(b)
        if sign in ("===", "!=="):
            return (type(a) is type(b) and a == b) == (sign == "===")
        if sign in ("==", "!=", "<>", "<", ">", "<=", ">=", "<=>"):
            if isinstance(a, str) and isinstance(b, str):
                if a != b and _NUMERIC.fullmatch(a) and _NUMERIC.fullmatch(b):
                    a, b = number(a), number(b)
            elif isinstance(a, bool) or isinstance(b, bool) or a is None or b is None:
                a, b = truth(a), truth(b)
            elif not isinstance(a, dict) or not isinstance(b, dict):
                a, b = number(a), number(b)
            elif sign not in ("==", "!=", "<>"):
                raise Unknown
            return {"==": lambda: a == b, "!=": lambda: a != b, "<>": lambda: a != b, "<": lambda: a < b, ">": lambda: a > b,
                    "<=": lambda: a <= b, ">=": lambda: a >= b, "<=>": lambda: (a > b) - (a < b)}[sign]()
        a, b = number(a), number(b)
        if sign == "%" and not whole(b):
            raise self._fatal("DivisionByZeroError: Modulo by zero")
        if sign == "/" and not b:
            self.warn("Division by zero")
            return float("nan") if not a else float("inf") if a > 0 else float("-inf")
        if sign in ("%", "<<", ">>", "|", "&", "^"):
            a, b = whole(a), whole(b)
        if sign == "**" and (abs(b) > 64 or abs(a) > 1e6):
            return float("inf") if b > 0 else 0.0
        if sign in ("<<", ">>") and not 0 <= b < 64:
            return 0
        made = {"+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b, "/": lambda: a // b if isinstance(a, int) and isinstance(b, int) and a % b == 0 else a / b,
                "%": lambda: abs(a) % abs(b) * (1 if a >= 0 else -1), "**": lambda: a ** b, "<<": lambda: whole(a << b) if a >= 0 else -whole(-a << b),
                ">>": lambda: a >> b, "|": lambda: a | b, "&": lambda: a & b, "^": lambda: a ^ b}[sign]()
        return _fits(made) if isinstance(made, int) else made

    def _fatal(self, error: str, within: str = "") -> _Exit:
        """Say what an uncaught error says, and what to raise after it."""
        trace = f"#0 {self.filename}({self.line}): {within}\n#1 {{main}}" if within else "#0 {main}"
        self._say(err(f"PHP Fatal error:  Uncaught {error} in {self.filename}:{self.line}\nStack trace:\n"
                      f"{trace}\n  thrown in {self.filename} on line {self.line}\n"))
        return _Exit(255)

    def _constant(self, name: str) -> Any:
        known = {
            "true": True, "false": False, "null": None, "PHP_VERSION": VERSION, "PHP_OS": "Linux", "PHP_OS_FAMILY": "Linux", "PHP_EOL": "\n",
            "PHP_INT_MAX": (1 << 63) - 1, "PHP_INT_SIZE": 8, "DIRECTORY_SEPARATOR": "/", "PHP_BINARY": "/usr/bin/php7.4", "PHP_SAPI": "cli",
            "PHP_MAJOR_VERSION": 7, "PHP_MINOR_VERSION": 4, "__FILE__": self.filename, "__DIR__": posixpath.dirname(self.filename) or self.cwd,
            "__LINE__": self.line, "FILE_APPEND": 8, "LOCK_EX": 2, "E_ALL": 32767, "LOCK_SH": 1, "LOCK_UN": 3, "LOCK_NB": 4,
            "M_PI": 3.1415926535898, "E_WARNING": 2, "E_NOTICE": 8, "E_ERROR": 1, "SEEK_SET": 0, "SEEK_CUR": 1, "SEEK_END": 2, "PATHINFO_EXTENSION": 4,
            "PHP_INT_MIN": -(1 << 63), "PHP_MAXPATHLEN": 4096, "PHP_RELEASE_VERSION": 3, "PHP_VERSION_ID": 70403, "ENT_QUOTES": 3, "JSON_PRETTY_PRINT": 128,
            **self.constants,
        }
        for wanted in (name, name.lower(), name.upper()):
            if wanted in known and (wanted == name or wanted.lower() in ("true", "false", "null")):
                return known[wanted]
        self.warn(f"Use of undefined constant {name} - assumed '{name}' (this will throw an Error in a future version of PHP)")
        return name

    def _call(self, called: tuple, arguments: list) -> Any:
        name = called[1] if called[0] == "word" else shown(self.value(called))
        if name.lower() in ("isset", "empty"):
            kept = len(self.out)
            values = [self.value(node) for node in arguments]
            del self.out[kept:]
            return all(value is not None for value in values) if name.lower() == "isset" else not truth(values[0] if values else None)
        if name.lower() in ("system", "passthru") and len(arguments) > 1 and arguments[1][0] == "var":
            result = getattr(self, f"_f_{name.lower()}")(self.value(arguments[0]))
            self.names[arguments[1][1]] = self.names.get(" status", 0)
            return result
        if name.lower() in ("exec", "fsockopen", "preg_match") and len(arguments) > 1:
            # Those that write to what they are given.
            values = [self.value(node) for node in arguments[:2 if name.lower() != "exec" else 1]]
            answer = getattr(self, f"_f_{name.lower()}", None)
            if answer is None:
                raise Unknown
            result, given = answer(*values), self.names.pop(" given", None)
            for node, value in zip(arguments[len(values):], given or ()):
                if node[0] == "var":
                    self.names[node[1]] = value
            return result
        method = getattr(self, f"_f_{name.lower()}", None)
        values = [self.value(node) for node in arguments]
        if name.lower() in self.functions:
            return self._own(name.lower(), values)
        if name.lower() in _BY_REFERENCE and arguments and arguments[0][0] in ("var", "at"):
            result, left = self._bounded(_BY_REFERENCE[name.lower()], values)
            self._put(arguments[0], left)
            return result
        self.called = name.lower()
        if method is not None:
            try:
                return self._bounded(method, values)
            except _NotOpen:
                return None if self.called.startswith("fclose") else False
        simple = _SIMPLE.get(name.lower())
        if simple is None:
            if re.fullmatch(r"\w+", name) and name.lower() not in _KNOWN:
                raise self._fatal(f"Error: Call to undefined function {name}()")
            raise Unknown
        return self._bounded(simple, values)

    @staticmethod
    def _bounded(function: Callable, values: list) -> Any:
        try:
            made = function(*values)
        except (TypeError, ValueError, AttributeError, KeyError, IndexError, OverflowError, binascii.Error, zlib.error):
            raise Unknown from None
        if isinstance(made, str) and len(made) > MAX_VALUE:
            raise Endless
        return made

    # -- functions that ask the machine ------------------------------------

    def _command(self, command: str) -> tuple[str, str]:
        """(output, what it wrote to standard error), and the status kept."""
        if self.interactive and re.fullmatch(r"\s*(?:exec\s+)?(?:/usr)?(?:/bin/)?(?:ba|da)?sh(?:\s+-[il]+)*\s*", command):
            raise _Shell("bash" if "bash" in command else "sh")
        out, errors, self.names[" status"] = self._ask("command", command, None, True)
        if errors:
            self._say(err(errors.decode("utf-8", "surrogateescape")))
        return out.decode("utf-8", "surrogateescape"), ""

    def _f_system(self, command, *_rest):
        out, _errors = self._command(shown(command))
        self._say(out)
        return out.rstrip("\n").rpartition("\n")[2]

    def _f_passthru(self, command, *_rest):
        self._say(self._command(shown(command))[0])

    def _f_shell_exec(self, command):
        return self._command(shown(command))[0] or None

    def _f_exec(self, command):
        lines = [row.rstrip() for row in self._command(shown(command))[0].splitlines()]
        self.names[" given"] = [_listed(lines), self.names.get(" status", 0)]
        return lines[-1] if lines else ""

    def _f_fsockopen(self, host, port=-1):
        host = re.sub(r"^\w+://", "", shown(host))
        outcome, _banner = self._ask("connect", host, whole(port), 60.0)
        self.names[" given"] = [0, ""]
        if outcome == "open":
            return "Resource id #3"
        said = {"refused": "Connection refused", "unknown": "php_network_getaddresses: getaddrinfo failed: Name or service not known"}.get(
            outcome, "Connection timed out")
        self.warn(f"fsockopen(): unable to connect to {host}:{shown(port)} ({said})")
        return False

    def _f_sleep(self, seconds=0):
        if not self._ask("sleep", max(0.0, float(number(seconds)))):
            raise Endless
        return 0

    def _f_usleep(self, micros=0):
        self._f_sleep(number(micros) / 1e6)

    def _path(self, path: Any) -> str:
        return posixpath.normpath(posixpath.join(self.cwd, shown(path)))

    def _read_all(self, path: Any, called: str) -> Any:
        """A file's text or what an address answers; False after saying why not."""
        path, elsewhere = shown(path), False
        if path in ("php://stdin", "php://input"):
            raise Unknown
        if re.match(r"(?:https?|ftps?)://", path, re.I):
            data, elsewhere = self._ask("contents", path)
        elif path.startswith("data:") or "://" in path and not path.startswith("file://"):
            raise Unknown
        else:
            data = self.host.read(self._path(path.removeprefix("file://")))
        if isinstance(data, bytes):
            text = _from(data[:MAX_VALUE])
            if elsewhere:
                self.fetched[text] = path
            return text
        self.warn(f"{called}({path}): failed to open stream: {_ERRNO.get(data, data)}")
        return False

    def _f_file_get_contents(self, path, *_rest):
        return self._read_all(path, "file_get_contents")

    def _f_readfile(self, path, *_rest):
        text = self._read_all(path, "readfile")
        self._say(shown(text))
        return len(text) if isinstance(text, str) else False

    def _f_file(self, path, flags=0, *_rest):
        text = self._read_all(path, "file")
        if not isinstance(text, str):
            return False
        rows = text.splitlines(keepends=not whole(flags) & 2)
        return _listed([row for row in rows if row or not whole(flags) & 4][:5000])

    def _store(self, path: str, text: str, append: bool) -> str:
        """Write to a file, and the errno name of what is wrong, or ""."""
        source = self.fetched.get(text) if not append else None
        if source is not None:
            # Known to be what was downloaded, and shown as such.
            wrong = self.host.write(self._path(path), b"", False)
            if not wrong:
                self._ask("saved", source, self._path(path))
            return wrong
        return self.host.write(self._path(path), _raw(text), append)

    def _f_file_put_contents(self, path, text, flags=0):
        if isinstance(text, _Handle):
            text = self._f_stream_get_contents(text)
        data, path = "".join(shown(v) for v in text.values()) if isinstance(text, dict) else shown(text), shown(path)
        if path.startswith("php://"):
            self._to_stream(path, data)
            return len(data)
        wrong = self._store(path, data, bool(whole(flags) & 8))
        if wrong:
            self.warn(f"file_put_contents({path}): failed to open stream: {_ERRNO.get(wrong, 'Permission denied')}")
            return False
        return len(_raw(data))

    # Files that are open.

    def _f_fopen(self, path, mode="r", *_rest):
        path, mode = shown(path), shown(mode)
        if not re.fullmatch(r"[rwaxc][bt+]{0,2}", mode):
            raise Unknown
        data = b""
        if path.startswith("php://"):
            if path == "php://stdin":
                raise Unknown
        elif mode[0] == "r":
            text = self._read_all(path, "fopen")
            if text is False:
                return False
            data = _raw(text)
        else:
            wrong = "EEXIST" if mode[0] == "x" and self.host.kind(self._path(path)) else self.host.write(self._path(path), b"", mode[0] != "w")
            if wrong:
                self.warn(f"fopen({path}): failed to open stream: {_ERRNO.get(wrong, 'Permission denied')}")
                return False
        self.opened += 1
        return _Handle(self.opened, path, mode, data)

    def _open(self, handle: Any) -> _Handle:
        if handle is None or isinstance(handle, (bool, int, float, str, dict)):
            given = {type(None): "null", bool: "bool", int: "int", float: "float", str: "string", dict: "array"}[type(handle)]
            self.warn(f"{self.called}() expects parameter 1 to be resource, {given} given")
            raise _NotOpen
        if not isinstance(handle, _Handle) or not handle.open or handle.path == "php://stdin":
            raise Unknown
        return handle

    def _to_stream(self, path: str, text: str) -> None:
        self._say(err(text) if path == "php://stderr" else text)

    def _f_fwrite(self, handle, text, most=None):
        handle, text = self._open(handle), shown(text)[:None if most is None else max(0, whole(most))]
        if handle.path.startswith("php://"):
            self._to_stream(handle.path, text)
        elif handle.mode[0] == "r" and "+" not in handle.mode:
            self.warn("fwrite(): write of 0 bytes failed with errno=9 Bad file descriptor", "Notice")
            return 0
        elif text and self.fetched.get(text) and not handle.at:
            self._ask("saved", self.fetched[text], self._path(handle.path))
        elif text:
            self.host.write(self._path(handle.path), _raw(text), True)
        handle.at += len(_raw(text))
        return len(_raw(text))

    _f_fputs = _f_fwrite

    def _taken(self, handle: Any, end: int) -> Any:
        handle = self._open(handle)
        if handle.at >= len(handle.data):
            handle.ended = True
            return False
        data, handle.at = handle.data[handle.at:end], min(end, len(handle.data))
        handle.ended = end > len(handle.data)
        return _from(data)

    def _f_fgets(self, handle, most=None):
        handle = self._open(handle)
        end = handle.data.find(b"\n", handle.at) + 1 or len(handle.data) + 1
        return self._taken(handle, end if most is None else min(end, handle.at + max(1, whole(most) - 1)))

    def _f_fgetc(self, handle):
        return self._taken(handle, self._open(handle).at + 1)

    def _f_fread(self, handle, size):
        got = self._taken(handle, self._open(handle).at + max(1, whole(size)))
        return "" if got is False else got

    def _f_stream_get_contents(self, handle, *_rest):
        got = self._taken(handle, len(self._open(handle).data) + 1)
        return "" if got is False else got

    def _f_fpassthru(self, handle):
        text = self._f_stream_get_contents(handle)
        self._say(text)
        return len(text)

    def _f_feof(self, handle):
        return self._open(handle).ended

    def _f_rewind(self, handle):
        handle = self._open(handle)
        handle.at, handle.ended = 0, False
        return True

    def _f_ftell(self, handle):
        return self._open(handle).at

    def _f_fclose(self, handle):
        self._open(handle).open = False
        return True

    _f_pclose = _f_fclose

    def _f_popen(self, command, _mode="r"):
        self.opened += 1
        return _Handle(self.opened, "(pipe)", "r", _raw(self._command(shown(command))[0]))

    def _f_error_log(self, text, kind=0, path=""):
        if whole(kind) == 3:
            return not self.host.write(self._path(path), _raw(text), True)
        self._say(err(shown(text) + "\n"))
        return True

    # What there is, and what it is like.

    def _f_file_exists(self, path):
        return bool(self.host.kind(self._path(path)))

    def _f_is_file(self, path):
        return self.host.kind(self._path(path)) == "file"

    def _f_is_dir(self, path):
        return self.host.kind(self._path(path)) == "dir"

    def _test(self, letter: str, path: Any) -> bool:
        return self._ask("command", f"test -{letter} {_quoted(self._path(path))}", None, True)[2] == 0

    def _f_is_readable(self, path):
        return self._test("r", path)

    def _f_is_writable(self, path):
        return self._test("w", path)

    _f_is_writeable = _f_is_writable

    def _f_is_executable(self, path):
        return self._test("x", path)

    def _f_is_link(self, path):
        return self._test("L", path)

    def _facts(self, path: Any, called: str) -> Optional[list[int]]:
        out, _errors, status = self._ask("command", f"stat -L -c '%d %i %f %h %u %g 0 %s %X %Y %Z' {_quoted(self._path(path))}", None, True)
        if status:
            self.warn(f"{called}(): stat failed for {shown(path)}")
            return None
        device, inode, mode, *rest = out.split()
        return [int(device), int(inode), int(mode, 16), *map(int, rest), 4096, -(-int(rest[4]) // 4096) * 8]

    def _fact(self, path: Any, called: str, place: int) -> Any:
        found = self._facts(path, called)
        return False if found is None else found[place]

    def _f_filesize(self, path):
        return self._fact(path, "filesize", 7)

    def _f_filemtime(self, path):
        return self._fact(path, "filemtime", 9)

    def _f_filectime(self, path):
        return self._fact(path, "filectime", 10)

    def _f_fileatime(self, path):
        return self._fact(path, "fileatime", 8)

    def _f_fileperms(self, path):
        return self._fact(path, "fileperms", 2)

    def _f_fileowner(self, path):
        return self._fact(path, "fileowner", 4)

    def _f_filegroup(self, path):
        return self._fact(path, "filegroup", 5)

    def _f_stat(self, path):
        found = self._facts(path, "stat")
        names = "dev ino mode nlink uid gid rdev size atime mtime ctime blksize blocks".split()
        return False if found is None else {**_listed(found), **dict(zip(names, found))}

    def _f_realpath(self, path):
        out, _errors, status = self._ask("command", f"readlink -e {_quoted(self._path(path))}", None, True)
        return False if status else _from(out).rstrip("\n")

    def _f_md5_file(self, path):
        text = self._read_all(path, "md5_file")
        return text and _hashed("md5", text)

    def _f_sha1_file(self, path):
        text = self._read_all(path, "sha1_file")
        return text and _hashed("sha1", text)

    def _f_hash_file(self, kind, path):
        text = self._read_all(path, "hash_file")
        return text and _hashed(kind, text)

    def _f_scandir(self, path, *_rest):
        kind = self.host.kind(self._path(path))
        if kind != "dir":
            reason = "Not a directory" if kind else "No such file or directory"
            self.warn(f"scandir({shown(path)}): failed to open dir: {reason}")
            self.warn(f"scandir(): (errno {20 if kind else 2}): {reason}")
            return False
        return _listed([".", "..", *sorted(self.host.listdir(self._path(path)))])

    def _f_glob(self, pattern, *_rest):
        out, _errors, _status = self._ask("command", f"cd {_quoted(self.cwd)}; for f in {re.sub(r'[^A-Za-z0-9_./*?\\[\\]~+,@%=:-]', '?', shown(pattern))}; do test -e \"$f\" && echo \"$f\"; done", None, True)
        return _listed(_from(out).splitlines())

    # What changes the disk, by the program that does the same.

    def _tool(self, words: list[str], said: str) -> bool:
        _out, errors, status = self._ask("command", " ".join(map(_quoted, words)), None, True)
        if status:
            self.warn(said.replace("%s", _from(errors).strip().rpartition(": ")[2] or "Permission denied"))
        return not status

    def _f_unlink(self, path, *_rest):
        return self._tool(["rm", "--", self._path(path)], f"unlink({shown(path)}): %s")

    def _f_rmdir(self, path, *_rest):
        return self._tool(["rmdir", "--", self._path(path)], f"rmdir({shown(path)}): %s")

    def _f_mkdir(self, path, _mode=0o777, deep=False, *_rest):
        if truth(deep) and self.host.kind(self._path(path)):
            self.warn("mkdir(): File exists")
            return False
        return self._tool(["mkdir", *(["-p"] if truth(deep) else []), "--", self._path(path)], "mkdir(): %s")

    def _f_chmod(self, path, mode):
        return self._tool(["chmod", f"{whole(mode) & 0o7777:o}", "--", self._path(path)], "chmod(): %s")

    def _f_chown(self, path, owner):
        if isinstance(owner, str) and not self._ask("command", f"id -u {_quoted(owner)}", None, True)[0]:
            self.warn(f"chown(): Unable to find uid for {owner}")
            return False
        return self._tool(["chown", shown(owner), "--", self._path(path)], "chown(): %s")

    def _f_chgrp(self, path, group):
        return self._tool(["chgrp", shown(group), "--", self._path(path)], "chgrp(): %s")

    def _f_touch(self, path, when=None, *_rest):
        stamp = [] if when is None else ["-d", f"@{whole(when)}"]
        return self._tool(["touch", *stamp, "--", self._path(path)], f"touch(): Unable to create file {shown(path)} because %s")

    def _f_symlink(self, target, link):
        return self._tool(["ln", "-sT", "--", shown(target), self._path(link)], "symlink(): %s")

    def _f_link(self, target, link):
        return self._tool(["ln", "-T", "--", self._path(target), self._path(link)], "link(): %s")

    def _f_rename(self, old, new):
        return self._tool(["mv", "-T", "--", self._path(old), self._path(new)], f"rename({shown(old)},{shown(new)}): %s")

    def _f_copy(self, old, new):
        if "://" in shown(old):
            return isinstance(self._ask("fetch", shown(old), self._path(new)), int)
        return self._tool(["cp", "-T", "--", self._path(old), self._path(new)], f"copy({shown(old)}): failed to open stream: %s")

    def _f_chdir(self, path):
        if self.host.kind(self._path(path)) != "dir":
            self.warn("chdir(): No such file or directory (errno 2)")
            return False
        self.cwd = self._path(path)
        return True

    def _f_tempnam(self, directory="/tmp", start=""):
        out, _errors, _status = self._ask("command", f"mktemp {_quoted(posixpath.join(self._path(directory), shown(start)[:63] + 'XXXXXX'))}", None, True)
        return _from(out).rstrip("\n") or False

    def _f_include(self, path):
        text = self._f_file_get_contents(path)
        if isinstance(text, str):
            inner = Php(self._given, [], filename=shown(path))
            inner.names, inner.steps, inner.globals, inner.functions = self.names, self.steps, self.globals, self.functions
            inner._carry_on(self)
            outcome = inner.run_file(text)
            self._carry_on(inner)
            self.steps = inner.steps
            self._say(outcome.text)
        return isinstance(text, str)

    _f_require = _f_include_once = _f_require_once = _f_include

    def _f_eval(self, code):
        if shown(code).removeprefix("?>") in self.fetched:
            # What was downloaded is worth knowing, and does nothing.
            self._ask("ran", self.fetched[shown(code).removeprefix("?>")], "php")
            return
        self._block(self._read(shown(code)))

    def _f_assert(self, code):
        if isinstance(code, str):
            self._block(self._read(code))
        return True

    # -- functions about the program and the host --------------------------

    def _f_print(self, value):
        self._say(shown(value))
        return 1

    def _f_exit(self, value=0):
        if isinstance(value, str):
            self._say(value)
        raise _Exit(value & 255 if isinstance(value, int) else 0)

    def _f_printf(self, form, *values):
        text = _formatted(form, *values)
        self._say(text)
        return len(text)

    def _f_print_r(self, value, back=False):
        text = _tree(value)
        if back:
            return text
        self._say(text)
        return True

    def _f_var_export(self, value, back=False):
        text = _exported(value)
        if back:
            return text
        self._say(text)

    def _f_var_dump(self, *values):
        for value in values:
            self._say(_dumped(value))

    def _f_phpinfo(self, *_what):
        self._say(f"phpinfo()\nPHP Version => {VERSION}\n\nSystem => {self._f_php_uname()}\nServer API => Command Line Interface\n"
                  "Configuration File (php.ini) Path => /etc/php/7.4/cli\nLoaded Configuration File => /etc/php/7.4/cli/php.ini\n"
                  "Scan this dir for additional .ini files => /etc/php/7.4/cli/conf.d\nThread Safety => disabled\n"
                  "disable_functions => no value => no value\n")
        return True

    def _f_php_uname(self, what="a"):
        host = self.host
        parts = {"s": "Linux", "n": host.hostname, "r": host.release, "v": host.version, "m": "x86_64"}
        return parts.get(what) or " ".join(parts.values())

    def _f_posix_uname(self):
        return {"sysname": "Linux", "nodename": self.host.hostname, "release": self.host.release, "version": self.host.version, "machine": "x86_64"}

    def _account(self, field: int, wanted: Any) -> Any:
        for row in _from(self.host.read("/etc/passwd")).splitlines():
            fields = row.split(":")
            if len(fields) == 7 and fields[field] == shown(wanted):
                return {"name": fields[0], "passwd": "x", "uid": int(fields[2]), "gid": int(fields[3]), "gecos": fields[4], "dir": fields[5], "shell": fields[6]}
        return False

    def _f_posix_getpwuid(self, number_):
        return self._account(2, number_)

    def _f_posix_getpwnam(self, name):
        return self._account(0, name)

    def _chance(self) -> random.Random:
        """The same luck each time the program is run again."""
        if self.luck is None:
            self.luck = random.Random(f"{self.host.pid}:{self.host.now()}")
        return self.luck

    def _f_rand(self, least=0, most=2147483647):
        least, most = whole(least), whole(most)
        return self._chance().randint(min(least, most), max(least, most))

    _f_mt_rand = _f_random_int = _f_rand

    def _f_mt_srand(self, *_seed):
        return None

    _f_srand = _f_mt_srand

    def _f_uniqid(self, start="", *_rest):
        now = self.host.now()
        return f"{shown(start)}{int(now):08x}{int(now % 1 * 1e6):05x}"

    def _f_random_bytes(self, size):
        return _from(self._chance().randbytes(min(whole(size), MAX_VALUE)))

    def _f_str_shuffle(self, text):
        return "".join(self._chance().sample(shown(text), len(shown(text))))

    def _f_array_rand(self, values, count=1):
        if whole(count) != 1:
            raise Unknown
        return self._chance().choice(list(values))

    def _f_getcwd(self):
        return self.cwd

    def _f_get_current_user(self):
        return self.host.user

    def _f_gethostname(self):
        return self.host.hostname

    def _f_getmypid(self):
        return self.host.pid

    def _f_getenv(self, name=None):
        return dict(self.host.environment) if name is None else self.host.environment.get(shown(name), False)

    def _f_posix_getuid(self):
        return self.host.uid

    _f_posix_geteuid = _f_getmyuid = _f_posix_getuid

    def _f_time(self):
        return int(self.host.now())

    def _f_microtime(self, as_float=False):
        now = self.host.now()
        return now if as_float else f"{now % 1:.8f} {int(now)}"

    def _f_date(self, form, when=None):
        moment = time.gmtime(whole(when) if when is not None else self.host.now())
        marks = {"Y": "%Y", "m": "%m", "d": "%d", "H": "%H", "i": "%M", "s": "%S", "y": "%y", "D": "%a", "l": "%A", "M": "%b", "F": "%B", "N": "%u"}
        return "".join(time.strftime(marks[c], moment) if c in marks else c for c in shown(form)[:256])

    def _f_function_exists(self, name):
        name = shown(name).lower()
        return name in self.functions or name in _SIMPLE or name in _KNOWN

    def _f_is_callable(self, name):
        return self._f_function_exists(name)

    def _f_define(self, name, value, *_rest):
        if len(self.constants) > 500:
            raise Endless
        if shown(name) in self.constants:
            self.warn(f"Constant {shown(name)} already defined", "Notice")
            return False
        self.constants[shown(name)] = value
        return True

    def _f_defined(self, name):
        kept = len(self.out)
        self._constant(shown(name))
        known = len(self.out) == kept
        del self.out[kept:]
        return known

    def _f_constant(self, name):
        return self._constant(shown(name))


# -- functions of their arguments ----------------------------------------------

_quoted = shlex.quote


def _hashed(kind: Any, text: Any) -> str:
    return hashlib.new(shown(kind), _raw(text), usedforsecurity=False).hexdigest()


def _raw(value: Any) -> bytes:
    return shown(value).encode("utf-8", "surrogateescape")


def _from(data: bytes) -> str:
    return data.decode("utf-8", "surrogateescape")


def _inflated(data: Any, wbits: int) -> str:
    return _from(zlib.decompressobj(wbits).decompress(_raw(data), MAX_VALUE))


def _formatted(form: Any, *values: Any) -> str:
    waiting = list(values)

    def one(match: re.Match) -> str:
        flags, wide, exact, kind = match.groups()
        if kind == "%":
            return "%"
        value = waiting.pop(0) if waiting else ""
        fill = "0" if "0" in re.sub("'.", "", flags) else flags[flags.index("'") + 1] if "'" in flags else " "
        places = min(int(exact or 6), 40)
        text = {"d": lambda: str(whole(value)), "s": lambda: shown(value)[:int(exact) if exact else None], "x": lambda: f"{whole(value):x}",
                "X": lambda: f"{whole(value):X}", "c": lambda: chr(whole(value) & 255), "o": lambda: f"{whole(value):o}", "b": lambda: f"{whole(value):b}",
                "u": lambda: str(whole(value)), "f": lambda: f"{float(number(value)):.{places}f}",
                "e": lambda: re.sub(r"e([-+])0(?=\d$)", r"e\1", f"{float(number(value)):.{places}e}")}[kind]()
        if "+" in flags and kind in "df" and not text.startswith("-"):
            text = "+" + text
        width = min(int(wide or 0), 1000)
        return text.ljust(width, fill if fill != "0" else " ") if "-" in flags else text.rjust(width, fill)

    return re.sub(r"%((?:[-+0 ]|'.)*)(\d*)(?:\.(\d+))?([dsxXcobufe%])", one, shown(form))


def _tree(value: Any, depth: int = 0) -> str:
    if not isinstance(value, dict):
        return shown(value)
    if depth > 8:
        raise Unknown
    pad = " " * 8 * depth
    rows = "".join(f"{pad}    [{key}] => {_tree(item, depth + 1)}\n" for key, item in value.items())
    return f"Array\n{pad}(\n{rows}{pad})\n"


def _exported(value: Any, depth: int = 0) -> str:
    if value is None or isinstance(value, bool):
        return "NULL" if value is None else str(value).lower()
    if isinstance(value, str):
        return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"
    if isinstance(value, dict):
        if depth > 8:
            raise Unknown
        pad = "  " * depth
        rows = "".join(f"{pad}  {_exported(key)} => {chr(10) + pad + '  ' if isinstance(item, dict) else ''}{_exported(item, depth + 1)},\n" for key, item in value.items())
        return f"array (\n{rows}{pad})"
    text = shown(value)
    return text + ".0" if isinstance(value, float) and re.fullmatch(r"-?\d+", text) else text


def _dumped(value: Any, depth: int = 0) -> str:
    pad = "  " * depth
    if isinstance(value, dict):
        if depth > 8:
            raise Unknown
        rows = "".join(f"{pad}  [{key if isinstance(key, int) else chr(34) + key + chr(34)}]=>\n{_dumped(item, depth + 1)}" for key, item in value.items())
        return f"{pad}array({len(value)}) {{\n{rows}{pad}}}\n"
    if value is None:
        return f"{pad}NULL\n"
    if isinstance(value, bool):
        return f"{pad}bool({str(value).lower()})\n"
    if isinstance(value, _Handle):
        return f"{pad}resource({value.number}) of type ({'stream' if value.open else 'Unknown'})\n"
    if isinstance(value, str):
        return f'{pad}string({len(_raw(value))}) "{value}"\n'
    return f"{pad}{'int' if isinstance(value, int) else 'float'}({shown(value)})\n"


def _substr(text, start, length=None):
    text, start = shown(text), whole(start)
    start = max(0, len(text) + start) if start < 0 else start
    end = len(text) if length is None else start + whole(length) if number(length) >= 0 else len(text) + whole(length)
    return text[start:max(start, end)]


def _replaced(old, new, text):
    olds = list(old.values()) if isinstance(old, dict) else [old]
    news = list(new.values()) if isinstance(new, dict) else [new] * len(olds)
    text = shown(text)
    for number_, one in enumerate(olds[:100]):
        if shown(one):
            put = shown(news[number_]) if number_ < len(news) else ""
            if text.count(shown(one)) * len(put) > MAX_VALUE:
                raise Endless
            text = text.replace(shown(one), put)
    return text


def _repeated(text, times):
    if len(shown(text)) * max(0, whole(times)) > MAX_VALUE:
        raise Endless
    return shown(text) * whole(times)


def _position(text, part, start=0):
    found = shown(text).find(shown(part), whole(start))
    return found if found >= 0 else False


def _json(value: Any) -> str:
    def plain(item: Any) -> Any:
        if isinstance(item, dict):
            return [plain(v) for v in item.values()] if list(item) == list(range(len(item))) else {str(k): plain(v) for k, v in item.items()}
        return item
    return json.dumps(plain(value), separators=(",", ":")).replace("/", "\\/")


_SIMPLE: dict[str, Callable[..., Any]] = {
    "phpversion": lambda extension=None: VERSION, "php_sapi_name": lambda: "cli", "sys_get_temp_dir": lambda: "/tmp",
    "md5": lambda t: hashlib.md5(_raw(t), usedforsecurity=False).hexdigest(), "sha1": lambda t: hashlib.sha1(_raw(t), usedforsecurity=False).hexdigest(),
    "crc32": lambda t: binascii.crc32(_raw(t)), "base64_encode": lambda t: base64.b64encode(_raw(t)).decode(),
    "hash": _hashed,
    "base64_decode": lambda t, strict=False: _from(base64.b64decode(re.sub(rb"[^A-Za-z0-9+/]", b"", _raw(t)) + b"===")),
    "bin2hex": lambda t: _raw(t).hex(), "hex2bin": lambda t: _from(bytes.fromhex(shown(t))), "strrev": lambda t: shown(t)[::-1],
    "gzinflate": lambda t, size=0: _inflated(t, -15), "gzuncompress": lambda t, size=0: _inflated(t, 15), "gzdecode": lambda t, size=0: _inflated(t, 31),
    "gzdeflate": lambda t, level=-1: _from(zlib.compress(_raw(t), 6)[2:-4]), "str_rot13": lambda t: codecs.encode(shown(t), "rot13"),
    "strtoupper": lambda t: shown(t).upper(), "strtolower": lambda t: shown(t).lower(), "ucfirst": lambda t: shown(t)[:1].upper() + shown(t)[1:],
    "strlen": lambda t: len(_raw(t)), "trim": lambda t, chars=" \t\n\r\0\x0b": shown(t).strip(shown(chars)), "rtrim": lambda t, chars=" \t\n\r\0\x0b": shown(t).rstrip(shown(chars)),
    "ltrim": lambda t, chars=" \t\n\r\0\x0b": shown(t).lstrip(shown(chars)), "chop": lambda t: shown(t).rstrip(), "nl2br": lambda t: shown(t).replace("\n", "<br />\n"),
    "str_repeat": _repeated, "str_replace": _replaced, "substr": _substr, "strpos": _position, "stripos": lambda t, p, s=0: _position(shown(t).lower(), shown(p).lower(), s),
    "strstr": lambda t, p: shown(t)[shown(t).find(shown(p)):] if shown(p) in shown(t) else False,
    "implode": lambda glue, parts=None: shown(glue).join(shown(v) for v in parts.values()) if parts is not None else "".join(shown(v) for v in glue.values()),
    "explode": lambda by, t, most=-1: _listed(shown(t).split(shown(by), int(most) - 1 if int(most) > 0 else -1)),
    "str_split": lambda t, size=1: _listed(re.findall(f".{{1,{max(1, whole(size))}}}", shown(t), re.S)[:5000]),
    "count": lambda v: len(v) if isinstance(v, dict) else 1, "sizeof": lambda v: len(v), "array_keys": lambda v: _listed(v), "array_values": lambda v: _listed(v.values()),
    "in_array": lambda n, v, strict=False: n in v.values(), "array_merge": lambda *vs: _listed([item for v in vs for item in v.values()]),
    "array_reverse": lambda v: _listed(reversed(list(v.values()))), "array_sum": lambda v: sum(number(item) for item in v.values()),
    "range": lambda a, b: _listed(range(whole(a), whole(b) + 1)) if 0 <= number(b) - number(a) < 5000 else _listed(()),
    "urlencode": lambda t: urllib.parse.quote_plus(_raw(t)), "urldecode": lambda t: urllib.parse.unquote_plus(shown(t)),
    "rawurlencode": lambda t: urllib.parse.quote(_raw(t), safe="~"), "rawurldecode": lambda t: urllib.parse.unquote(shown(t)),
    "chr": lambda n: chr(whole(n) & 255), "ord": lambda t: (_raw(t) or b"\0")[0], "dechex": lambda n: f"{whole(n):x}", "hexdec": lambda t: int(shown(t), 16),
    "decbin": lambda n: f"{whole(n):b}", "bindec": lambda t: int(shown(t), 2), "octdec": lambda t: int(shown(t), 8),
    "intval": lambda v, base=10: whole(v), "floatval": lambda v: float(number(v)), "strval": shown, "abs": lambda v: abs(number(v)),
    "floor": lambda v: float(number(v) // 1), "ceil": lambda v: float(-(-number(v) // 1)), "round": lambda v, n=0: round(float(number(v)), int(n)),
    "max": lambda *v: max(number(n) for n in v), "min": lambda *v: min(number(n) for n in v), "sprintf": _formatted, "json_encode": lambda v, flags=0: _json(v),
    "basename": lambda p, end="": posixpath.basename(shown(p).rstrip("/")).removesuffix(shown(end)), "dirname": lambda p: posixpath.dirname(shown(p)) or ".",
    "is_string": lambda v: isinstance(v, str), "is_array": lambda v: isinstance(v, dict), "is_numeric": lambda v: bool(re.fullmatch(r"\s*[-+]?\d+(\.\d+)?", shown(v))),
    "is_null": lambda v: v is None, "is_resource": lambda v: isinstance(v, _Handle) and v.open or isinstance(v, str) and v.startswith("Resource id"),
    "gettype": lambda v: {bool: "boolean", int: "integer", float: "double", str: "string", dict: "array", type(None): "NULL"}[type(v)],
    "ini_get": lambda name: {"disable_functions": "", "memory_limit": "-1", "max_execution_time": "0", "open_basedir": "", "allow_url_fopen": "1"}.get(shown(name), False),
    "extension_loaded": lambda name: shown(name).lower() in _MODULES.lower().split(), "escapeshellarg": lambda t: "'" + shown(t).replace("'", "'\\''") + "'",
    "gethostbyname": lambda name: shown(name), "stripslashes": lambda t: re.sub(r"\\(.)", r"\1", shown(t)), 
    **{name: (lambda *_a: True) for name in "set_time_limit ignore_user_abort error_reporting ini_set flush ob_start ob_end_clean ob_end_flush fflush flock "
       "stream_set_blocking stream_set_timeout date_default_timezone_set header setlocale clearstatcache gc_collect_cycles".split()},
}
_SIMPLE.update({
    "array_key_exists": lambda key, v: Php._key(key) in v, "array_slice": lambda v, at, n=None: _renumbered(_part(list(v.items()), at, n)),
    "array_unique": lambda v: dict(reversed(list({shown(item): (key, item) for key, item in reversed(list(v.items()))}.values()))),
    "array_search": lambda n, v, strict=False: next((key for key, item in v.items() if item == n), False), "array_flip": lambda v: {Php._key(item): key for key, item in v.items()},
    "array_combine": lambda a, b: dict(zip(map(Php._key, a.values()), b.values())), "array_fill": lambda at, n, v: {whole(at) + i: v for i in range(min(whole(n), 5000))},
    "array_column": lambda v, key: _listed([row[key] for row in v.values() if key in row]), "array_key_first": lambda v: next(iter(v), None),
    "array_filter": lambda v: {key: item for key, item in v.items() if truth(item)}, "array_key_last": lambda v: next(reversed(v), None),
    "is_int": lambda v: type(v) is int, "is_integer": lambda v: type(v) is int, "is_bool": lambda v: isinstance(v, bool), "is_float": lambda v: isinstance(v, float),
    "is_scalar": lambda v: isinstance(v, (bool, int, float, str)), "boolval": truth, "is_object": lambda v: False,
    "ucwords": lambda t: re.sub(r"(^|[ \t\r\n\f\v])([a-z])", lambda m: m.group(1) + m.group(2).upper(), shown(t)),
    "strtr": lambda t, a, b=None: _swapped(shown(t), a, b), "number_format": lambda v, n=0, dot=".", comma=",": f"{float(number(v)):,.{min(max(whole(n), 0), 40)}f}".translate({44: shown(comma), 46: shown(dot)}),
    "parse_url": lambda t, part=-1: _parsed(shown(t)), "http_build_query": lambda v: urllib.parse.urlencode({shown(k): shown(i) for k, i in v.items()}),
    "parse_ini_string": lambda t: dict(re.findall(r"^(\w+)\s*=\s*\"?(.*?)\"?$", shown(t), re.M)), "json_decode": lambda t, whole_=False, *_r: _unpacked_json(shown(t), whole_),
    "htmlspecialchars": lambda t, *_r: _escaped(shown(t)), "htmlentities": lambda t, *_r: _escaped(shown(t)), "nl2br": lambda t: shown(t).replace("\n", "<br />\n"),
    "strip_tags": lambda t: re.sub(r"<[^>]*>", "", shown(t)), "addslashes": lambda t: re.sub(r"([\\'\"])", r"\\\1", shown(t)),
    "crc32": lambda t: zlib.crc32(_raw(t)), "ctype_digit": lambda t: isinstance(t, str) and bool(re.fullmatch("[0-9]+", t)),
    "ctype_alpha": lambda t: isinstance(t, str) and bool(re.fullmatch("[A-Za-z]+", t)), "ctype_alnum": lambda t: isinstance(t, str) and bool(re.fullmatch("[A-Za-z0-9]+", t)),
    "ip2long": lambda t: int.from_bytes(bytes(map(int, shown(t).split("."))), "big") if re.fullmatch(r"\d+(\.\d+){3}", shown(t)) else False,
    "long2ip": lambda n: ".".join(map(str, (whole(n) & 0xffffffff).to_bytes(4, "big"))), "pathinfo": lambda p, *_r: _path_parts(shown(p)) if not _r else
    _path_parts(shown(p)).get({1: "dirname", 2: "basename", 4: "extension", 8: "filename"}.get(whole(_r[0]), ""), ""),
    "substr_count": lambda t, w: shown(t).count(shown(w)), "ucfirst": lambda t: shown(t)[:1].upper() + shown(t)[1:], "lcfirst": lambda t: shown(t)[:1].lower() + shown(t)[1:],
    "sqrt": lambda v: number(v) ** 0.5 if number(v) >= 0 else float("nan"), "pow": lambda a, b: _fits(number(a) ** number(b)) if abs(number(b)) <= 64 and abs(number(a)) <= 1e6 else float("inf"),
    "intdiv": lambda a, b: int(whole(a) / whole(b)) if whole(b) else None, "decoct": lambda n: f"{whole(n):o}", "base_convert": lambda t, a, b: _in_base(int(shown(t), whole(a)), whole(b)),
    "version_compare": lambda a, b, sign=None: _compared(shown(a), shown(b), sign), "php_ini_loaded_file": lambda: "/etc/php/7.4/cli/php.ini", "php_sapi_name": lambda: "cli",
    "phpversion": lambda *_a: VERSION, "zend_version": lambda: "3.4.0", "sys_get_temp_dir": lambda: "/tmp", "memory_get_usage": lambda *_a: 393496, "memory_get_peak_usage": lambda *_a: 431808,
    "get_loaded_extensions": lambda *_a: _listed(name.replace("\\", " ") for name in _MODULES.replace("\\ ", "\\").split()), "ini_get_all": lambda *_a: {}, "umask": lambda *_a: 0o22,
})


def _part(rows: list, at: Any, most: Any) -> list:
    at, end = whole(at), None if most is None else whole(most)
    at = max(0, len(rows) + at) if at < 0 else at
    return rows[at:None if end is None else at + end if end >= 0 else end]


def _swapped(text: str, a: Any, b: Any) -> str:
    if not isinstance(a, dict):
        return text.translate(dict(zip(map(ord, shown(a)), shown(b))))
    pairs = {shown(key): shown(value) for key, value in a.items() if shown(key)}
    longest = sorted(pairs, key=len, reverse=True)[:200]
    return re.sub("|".join(map(re.escape, longest)), lambda match: pairs[match.group()], text) if pairs else text


def _parsed(text: str) -> Any:
    at = urllib.parse.urlsplit(text)
    found = {"scheme": at.scheme, "host": at.hostname, "port": at.port, "user": at.username, "pass": at.password, "path": at.path, "query": at.query, "fragment": at.fragment}
    return {name: value for name, value in found.items() if value}


def _unpacked_json(text: str, arrays: Any) -> Any:
    def made(value: Any) -> Any:
        if isinstance(value, list):
            return _listed(map(made, value))
        if isinstance(value, dict):
            if not truth(arrays):
                raise Unknown  # an object
            return {Php._key(key): made(item) for key, item in value.items()}
        return value

    try:
        return made(json.loads(text))
    except (ValueError, RecursionError):
        return None


def _escaped(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _path_parts(path: str) -> dict:
    name = posixpath.basename(path.rstrip("/"))
    stem, dot, extension = name.rpartition(".")
    return {**({"dirname": posixpath.dirname(path) or "."} if path else {}), "basename": name, **({"extension": extension} if dot else {}), "filename": stem if dot else name}


def _in_base(value: int, base: int) -> str:
    if not 2 <= base <= 36:
        raise Unknown
    digits = ""
    while value or not digits:
        value, digit = divmod(value, base)
        digits = "0123456789abcdefghijklmnopqrstuvwxyz"[digit] + digits
    return digits


def _compared(a: str, b: str, sign: Any) -> Any:
    first, second = ([int(n) for n in re.findall(r"\d+", v)] for v in (a, b))
    order = (first > second) - (first < second)
    return order if sign is None else {"<": order < 0, "lt": order < 0, "<=": order <= 0, "le": order <= 0, ">": order > 0, "gt": order > 0, ">=": order >= 0, "ge": order >= 0,
                                       "==": not order, "eq": not order, "!=": bool(order), "ne": bool(order)}[shown(sign)]


#: Those that change what they are given: the result, and what is left there.
_BY_REFERENCE: dict[str, Callable] = {
    "sort": lambda v, *_f: (True, _listed(_sorted(v.values()))), "rsort": lambda v, *_f: (True, _listed(reversed(_sorted(v.values())))),
    "ksort": lambda v, *_f: (True, dict(sorted(v.items(), key=lambda row: (isinstance(row[0], str), row[0])))),
    "asort": lambda v, *_f: (True, dict(sorted(v.items(), key=lambda row: _rank(row[1])))),
    "array_push": lambda v, *more: (len(v) + len(more), {**v, **dict(enumerate(more, Php._next(v)))}),
    "array_pop": lambda v: (list(v.values())[-1] if v else None, dict(list(v.items())[:-1])),
    "array_shift": lambda v: (next(iter(v.values()), None), _renumbered(list(v.items())[1:])),
    "array_unshift": lambda v, *more: (len(v) + len(more), _renumbered([*enumerate(more), *v.items()])),
    "settype": lambda v, kind: (True, {"int": whole, "integer": whole, "string": shown, "bool": truth, "boolean": truth, "float": number}[shown(kind)](v)),
}


def _rank(value: Any) -> tuple:
    return (0, number(value), "") if not isinstance(value, str) or re.fullmatch(r"\s*[-+]?\d+(\.\d+)?", value) else (1, 0, value)


def _sorted(values) -> list:
    return sorted(values, key=_rank)


def _renumbered(rows: list) -> dict:
    made: dict = {}
    for key, value in rows:
        made[Php._next(made) if isinstance(key, int) else key] = value
    return made


#: Every function of the real one; what is not worked out here ends the
#: program in silence instead of being called undefined.
_KNOWN = frozenset((Path(__file__).parent / "recorded" / "php_functions.txt").read_text(encoding="ascii").split())
