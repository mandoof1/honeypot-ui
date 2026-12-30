"""The answers ``perl`` gives, worked out without running anything.

Perl is on every Ubuntu server, and it is what loaders fall back on where
there is no Python: to edit a file in place, to test for an interpreter, to
open a connection back. This parses such a program and works out what the
common part of the language does. It is to Perl what :mod:`.mini_python` is
to Python and keeps to the same rules: every operation is one this module
names, large results are measured before they are made, what is not covered
raises :class:`~.mini_python.Unknown`, and what has to be done to the host
goes through the journal.

Text is held as Perl holds it without ``use utf8``: one character per byte.
"""

from __future__ import annotations

import base64
import hashlib
import math
import posixpath
import random
import re
import shlex
import struct
import time
from typing import Any, Callable, Optional

from honeypot.core import hostnet
from honeypot.core.commands_files import to_bytes, to_text
from honeypot.core.mini_python import Endless, Host, Outcome, Replayed, Unknown
from honeypot.core.streams import err
from honeypot.core.textfilters import RegexBudget

try:
    import regex as _regex
except ImportError:  # pragma: no cover - it is in the requirements
    _regex = None

MAX_STEPS = 300_000
MAX_TEXT = 1024 * 1024
MAX_ITEMS = 200_000
MAX_CALLS = 40
MAX_DEPTH = 80

_INC = ("/etc/perl /usr/local/lib/x86_64-linux-gnu/perl/5.30.0 /usr/local/share/perl/5.30.0 /usr/lib/x86_64-linux-gnu/perl5/5.30 "
        "/usr/share/perl5 /usr/lib/x86_64-linux-gnu/perl/5.30 /usr/share/perl/5.30 /usr/local/lib/site_perl "
        "/usr/lib/x86_64-linux-gnu/perl-base")
#: What ``use`` finds: the language's own library.
_MODULES = frozenset(
    "strict warnings vars utf8 feature integer bytes constant lib parent base overload bigint sigtrap threads Socket IO::Socket "
    "IO::Socket::INET IO::Socket::IP IO::Socket::UNIX IO::Handle IO::File IO::Select IO::Pipe IO::Poll File::Basename File::Path "
    "File::Copy File::Temp File::Find File::Spec File::Spec::Functions File::stat File::Glob Cwd POSIX Data::Dumper Time::HiRes "
    "Time::Local Time::Piece List::Util Scalar::Util MIME::Base64 Digest::MD5 Digest::SHA Getopt::Long Getopt::Std Sys::Hostname "
    "Storable Carp Encode Config Env FindBin Tie::File JSON::PP Text::Wrap Text::ParseWords HTTP::Tiny Term::ANSIColor IPC::Open2 "
    "IPC::Open3 Errno Fcntl Symbol Benchmark Math::BigInt Math::BigFloat Math::Trig Compress::Zlib IO::Compress::Gzip Thread::Queue "
    "threads::shared Unicode::Normalize autodie English DB_File Archive::Tar Net::FTP Net::SMTP Net::Ping Net::hostent Test::More "
    "Term::ReadLine Safe Opcode attributes charnames diagnostics fields filetest if less locale mro open ops re sort subs version".split())

_ERRNO = {"EPERM": (1, "Operation not permitted"), "ENOENT": (2, "No such file or directory"), "EACCES": (13, "Permission denied"),
          "EEXIST": (17, "File exists"), "ENOTDIR": (20, "Not a directory"), "EISDIR": (21, "Is a directory"),
          "ENAMETOOLONG": (36, "File name too long"), "ENOTEMPTY": (39, "Directory not empty"), "EBADF": (9, "Bad file descriptor"),
          "ENETUNREACH": (101, "Network is unreachable"), "ETIMEDOUT": (110, "Connection timed out"),
          "ECONNREFUSED": (111, "Connection refused"), "EHOSTUNREACH": (113, "No route to host")}

#: Operators that take one argument and bind tighter than a comparison.
_UNARY = frozenset(
    "defined ref scalar lc uc lcfirst ucfirst length chr ord int abs sqrt log exp sin cos hex oct rand srand exists delete each keys "
    "values shift pop undef quotemeta chdir rmdir readlink stat exit umask sleep localtime gmtime alarm require caller chomp chop "
    "close eof fc lock usleep readline fileno getprotobyname gethostbyname inet_aton inet_ntoa hostname getpwuid getpwnam closedir "
    "readdir".split())
#: Those that work on ``$_`` when given nothing.
_ON_TOPIC = frozenset("lc uc lcfirst ucfirst length chr ord int abs sqrt log exp sin cos hex oct quotemeta chomp chop unlink "
                      "defined ref rmdir readlink stat print say split fc".split())
_NO_ARGUMENTS = frozenset("time times wait wantarray getppid fork getcwd cwd hostname setsid PF_INET AF_INET SOCK_STREAM SOCK_DGRAM "
                          "SOCK_RAW IPPROTO_TCP IPPROTO_UDP INADDR_ANY SOL_SOCKET SO_REUSEADDR SOMAXCONN WNOHANG LOCK_EX LOCK_NB "
                          "O_RDWR O_RDONLY O_WRONLY O_CREAT".split())
_LIST = frozenset(
    "print say printf sprintf join split push unshift splice reverse sort map grep die warn return unlink open system exec kill pack "
    "unpack index rindex substr atan2 sprintf chmod chown rename mkdir utime binmode bless wantarray socket connect send recv "
    "setsockopt bind listen accept shutdown select sockaddr_in pack_sockaddr_in unpack_sockaddr_in waitpid read sysread syswrite seek "
    "tell opendir link symlink basename dirname sum sum0 max min first uniq encode_base64 decode_base64 md5_hex sha1_hex sha256_hex "
    "strftime floor ceil Dumper copy move croak confess carp flock lstat glob local fork make_path mkpath rmtree exit".split())
_NAMES = _UNARY | _LIST | _NO_ARGUMENTS
_PAIRS = {"(": ")", "[": "]", "{": "}", "<": ">"}
_WORD = re.compile(r"[A-Za-z_]\w*(?:(?:::|')[A-Za-z_]\w*)*")
_NUMBER = re.compile(r"0[xX][\da-fA-F_]+|0[bB][01_]+|(?:\d[\d_]*)?\.(?!\.)\d[\d_]*(?:[eE][-+]?\d+)?|\d[\d_]*(?:\.(?![.\w])\d*)?(?:[eE][-+]?\d+)?")
_LEADING = re.compile(r"\s*([-+]?(?:\d+\.?\d*(?:[eE][-+]?\d+)?|\.\d+(?:[eE][-+]?\d+)?))")
_SHELL = re.compile(r"\s*(?:/usr)?(?:/bin/)?((?:ba|da)?sh)(?:\s+-i)?\s*")


class Bad(Exception):
    """The program does not parse; ``str()`` is what perl says."""


class Died(Exception):
    def __init__(self, value: Any) -> None:
        super().__init__(value)
        self.value = value


class _Exit(Exception):
    pass


class _Leave(Exception):
    """``last``, ``next`` and ``redo``."""


class _Return(Exception):
    pass


class _Becomes(Exception):
    """The program turns into a shell."""


class Cell:
    """A scalar variable."""

    __slots__ = ("v",)

    def __init__(self, v: Any = None) -> None:
        self.v = v


class Ref:
    """A reference: to a list, a dict, a :class:`Cell`, :class:`Code` or :class:`Handle`."""

    __slots__ = ("to", "blessed")

    def __init__(self, to: Any, blessed: str = "") -> None:
        self.to, self.blessed = to, blessed

    @property
    def kind(self) -> str:
        return {list: "ARRAY", dict: "HASH", Cell: "SCALAR", Code: "CODE", Handle: "GLOB"}.get(type(self.to), "SCALAR")

    def __str__(self) -> str:
        shown = f"{self.kind}(0x55{(id(self.to) * 2654435761) & 0xFFFFFFFF:08x}{id(self.to) & 0xFF:02x})"
        return f"{self.blessed}={shown}" if self.blessed else shown


class Code:
    def __init__(self, name: str, body: list, scope: "Scope") -> None:
        self.name, self.body, self.scope = name, body, scope


class Handle:
    def __init__(self, name: str, mode: str = "<", data: str = "", path: str = "") -> None:
        self.name, self.mode, self.path, self.data = name, mode, path, data
        self.at = self.lines = 0
        self.written: list[str] = []
        self.append = False
        self.open = True


class Scope:
    __slots__ = ("names", "outer")

    def __init__(self, outer: Optional["Scope"] = None) -> None:
        self.names: dict[str, Any] = {}
        self.outer = outer

    def find(self, name: str) -> Any:
        scope: Optional[Scope] = self
        while scope is not None:
            if name in scope.names:
                return scope.names[name]
            scope = scope.outer
        return None


# -- reading -------------------------------------------------------------------

class Reader:
    """The program as nested tuples, read a character at a time as perl does.

    Whether ``/`` divides or begins a pattern depends on what came before,
    so there are no tokens apart from the grammar.
    """

    def __init__(self, text: str, name: str, line: int = 1) -> None:
        self.text, self.name, self.first = text, name, line
        self.at = self.depth = 0
        #: Where the term read last begins, and whether ``say`` is a word.
        self.began = 0
        self.says = re.search(r"\buse\s+(?:feature\b|v?5\.[01]?[1-9])", text) is not None
        self.heredocs: list[tuple[str, bool, bool, list]] = []

    def line(self, at: Optional[int] = None) -> int:
        return self.first + self.text.count("\n", 0, self.at if at is None else at)

    def where(self) -> str:
        return f"at {self.name} line {self.line()}"

    def fail(self) -> Bad:
        self.space()
        rest, before, found = self.text[self.at:], self.text[self.began:self.at], ""
        if not rest.strip():
            near = "at EOF"
        else:
            # What perl quotes begins with the word before the one it minds.
            shown = rest if "\n" in before or len(before) > 200 else before + rest
            near = f'near "{shown[:200]}"'
            if rest[0] in "\"'" and before.strip():
                try:
                    self.quoted(rest[0])
                except Bad:
                    pass
                upto = self.text[self.at - (self.at - self.began):self.at]
                found = (f'String found where operator expected {self.where()}, near "{upto}"\n'
                         f"\t(Missing operator before  {upto[len(before):]}?)\n")
        return Bad(f"{found}syntax error {self.where()}, {near}\nExecution of {self.name} aborted due to compilation errors.\n")

    def unknown(self) -> Unknown:
        return Unknown(self.text[self.at:self.at + 40])

    def space(self) -> None:
        text, size = self.text, len(self.text)
        while self.at < size:
            char = text[self.at]
            if char == "\n":
                self.at += 1
                if self.heredocs:
                    self._heredoc_bodies()
                if text.startswith("=", self.at) and re.compile(r"=[a-z]").match(text, self.at):
                    end = re.compile(r"^=cut.*$", re.M).search(text, self.at)
                    self.at = end.end() if end else size
            elif char in " \t\r\f":
                self.at += 1
            elif char == "#":
                self.at = (text.find("\n", self.at) + size + 1) % (size + 1)
            else:
                return

    def peek(self, *signs: str) -> Optional[str]:
        self.space()
        for sign in signs:
            if self.text.startswith(sign, self.at):
                return sign
        return None

    def take(self, *signs: str) -> Optional[str]:
        sign = self.peek(*signs)
        if sign is not None:
            self.at += len(sign)
        return sign

    def need(self, sign: str) -> None:
        if self.take(sign) is None:
            raise self.fail()

    def word(self) -> str:
        """The identifier here, not taken."""
        self.space()
        found = _WORD.match(self.text, self.at)
        return found.group() if found else ""

    def keyword(self, *words: str) -> Optional[str]:
        word = self.word()
        if word in words:
            self.at += len(word)
            return word
        return None

    # -- statements

    def program(self) -> list:
        found = self.statements()
        self.space()
        if self.at < len(self.text):
            if self.text[self.at] == "}":
                rest = self.text[self.at if "\n" in self.text[self.began:self.at] else self.began:]
                raise Bad(f"Unmatched right curly bracket {self.where()}, at end of line\nsyntax error {self.where()}, near \"{rest[:200]}\"\n"
                          f"Execution of {self.name} aborted due to compilation errors.\n")
            raise self.fail()
        return found

    def statements(self) -> list:
        found = []
        while True:
            self.space()
            if self.at >= len(self.text) or self.text[self.at] == "}":
                return found
            if self.keyword("__END__", "__DATA__"):
                self.at = len(self.text)
                return found
            statement = self.statement()
            if statement is not None:
                found.append(statement)

    def block(self) -> list:
        self.need("{")
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise Unknown
        began = self.line()
        body = self.statements()
        if self.take("}") is None:
            raise Bad(f"Missing right curly or square bracket {self.where()}, at end of line\nsyntax error at {self.name} line "
                      f"{max(began, self.line())}, at EOF\nExecution of {self.name} aborted due to compilation errors.\n")
        self.depth -= 1
        return body

    def statement(self):
        if self.take(";"):
            return None
        number = self.line()
        if self.peek("{"):
            return "block", number, self.block()
        label = re.compile(r"[A-Z_][A-Z0-9_]*\s*:(?!:)").match(self.text, self.at)
        if label:
            self.at = label.end()
            return self.statement()
        start, word = self.at, self.keyword("sub", "if", "unless", "while", "until", "for", "foreach", "use", "no", "package", "BEGIN", "END")
        if word == "sub":
            name = self.word()
            if not name:
                self.at = start
            else:
                self.at += len(name)
                if self.take("("):  # a prototype
                    self.at = self.text.index(")", self.at) + 1
                return "sub", number, name, self.block()
        elif word in ("BEGIN", "END"):
            if self.peek("{"):
                return ("block" if word == "BEGIN" else "end"), number, self.block()
            self.at = start
        elif word == "package":
            self.at += len(self.word())
            self.take(";")
            return None
        elif word in ("use", "no"):
            return self._use(word, number)
        elif word in ("if", "unless"):
            tests = [(self.bracketed(word == "unless"), self.block())]
            while self.keyword("elsif"):
                tests.append((self.bracketed(), self.block()))
            return "if", number, tests, self.block() if self.keyword("else") else []
        elif word in ("while", "until"):
            self.need("(")
            test = ("number", 1) if self.peek(")") else self.expression()
            self.need(")")
            return "while", number, self._reading(test), word == "until", self.block(), None
        elif word:
            return self._for(number)
        value = self.expression()
        while True:
            word = self.keyword("if", "unless", "while", "until", "for", "foreach")
            if word in ("if", "unless"):
                test = self.expression()
                value = "and" if word == "if" else "or", test, value
            elif word in ("while", "until"):
                test = self._reading(self.expression())
                if value[0] == "do":
                    value = "dowhile", value[1], test, word == "until"
                    continue
                return self._ended(("while", number, test, word == "until", [("do", number, value)], None))
            elif word:
                return self._ended(("foreach", number, None, self.expression(), [("do", number, value)]))
            else:
                return self._ended(("do", number, value))

    def _ended(self, statement):
        self.space()
        if self.at < len(self.text) and self.text[self.at] != "}" and not self.take(";"):
            raise self.fail()
        return statement

    @staticmethod
    def _reading(test):
        """``while (<F>)`` puts each line in ``$_`` and stops at the last."""
        if test[0] == "readline":
            return "defined", ("assign", "=", ("$", "_"), test)
        if test[0] == "assign" and test[1] == "=" and test[3][0] in ("readline",):
            return "defined", test
        return test

    def bracketed(self, negated: bool = False):
        self.need("(")
        test = self.expression()
        self.need(")")
        return ("!", test) if negated else test

    def _for(self, number: int):
        variable = None
        if self.keyword("my", "our") or self.peek("$"):
            self.need("$")
            name = self.word()
            self.at += len(name)
            variable = name
        self.need("(")
        first = None if self.peek(";", ")") else self.expression()
        if variable is None and self.take(";"):
            test = ("number", 1) if self.peek(";") else self.expression()
            self.need(";")
            after = None if self.peek(")") else self.expression()
            self.need(")")
            loop = "while", number, self._reading(test), False, self.block(), after
            return ("block", number, [("do", number, first), loop]) if first else loop
        self.need(")")
        return "foreach", number, variable, first or ("list", []), self.block()

    def _use(self, word: str, number: int):
        self.space()
        version = re.compile(r"v?[\d._]+").match(self.text, self.at)
        if version:
            self.at = version.end()
            self.take(";")
            return None
        name = self.word()
        if not name:
            raise self.fail()
        self.at += len(name)
        given = None if self.peek(";", "}") or self.at >= len(self.text) else self.expression()
        self.take(";")
        return "use", number, name, given if word == "use" else None, ""

    # -- expressions, loosest first

    def expression(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise Unknown
        left = self._low_and()
        while True:
            word = self.keyword("or", "xor")
            if word is None:
                self.depth -= 1
                return left
            left = word, left, self._low_and()

    def _low_and(self):
        left = self._low_not()
        while self.keyword("and"):
            left = "and", left, self._low_not()
        return left

    def _low_not(self):
        return ("!", self._low_not()) if self.keyword("not") else self.comma()

    _ENDS = re.compile(r"[)\]};:]|$|(?:if|unless|while|until|for|foreach|or|and|xor)\b")

    def ended(self) -> bool:
        self.space()
        return self._ENDS.match(self.text, self.at) is not None

    def comma(self):
        first = self.assignment()
        if not self.peek(",", "=>"):
            return first
        items = [first]
        while self.take(",", "=>"):
            if self.ended():
                break
            items.append(self.assignment())
        return "list", items

    def assignment(self):
        left = self._ternary()
        sign = self._sign(re.compile(r"(?:\*\*|\|\||&&|//|<<|>>|[-+*/.%x&|^])?=(?![=~>])"))
        if sign is None:
            return left
        if left[0] not in ("$", "@", "%", "my", "list", "index", "key", "@*", "%*", "$*", "local", "slice", "kslice", "?", "$#", "call"):
            raise Unknown
        return "assign", sign, left, self.assignment()

    def _sign(self, pattern: re.Pattern) -> Optional[str]:
        self.space()
        found = pattern.match(self.text, self.at)
        if not found or not found.group():
            return None
        self.at = found.end()
        return found.group()

    def _ternary(self):
        test = self._range()
        if not self.take("?"):
            return test
        yes = self.assignment()
        self.need(":")
        return "?", test, yes, self.assignment()

    def _range(self):
        left = self._level(0)
        if self.take("...", ".."):
            return "range", left, self._level(0)
        return left

    _LEVELS = tuple(re.compile(p) for p in (
        r"\|\|(?!=)|//(?!=)", r"&&(?!=)", r"\|(?![|=])|\^(?!=)", r"&(?![&=])", r"==|!=|<=>|(?:eq|ne|cmp)\b(?!\s*=>)",
        r"<=(?!>)|>=|<(?![<=])|>(?!>)|(?:lt|gt|le|ge)\b(?!\s*=>)", r"<<(?!=)|>>(?!=)", r"\+(?![+=])|-(?![-=])|\.(?![.=])",
        r"\*(?![*=])|/(?![/=])|%(?!=)|x(?=\d|\b)(?!\s*=(?!=))(?!\s*=>)", r"=~|!~"))
    _TIGHT = 6  # what a named unary operator's argument may hold

    def _level(self, level: int):
        if level == len(self._LEVELS):
            return self._unary()
        left = self._level(level + 1)
        while True:
            sign = self._sign(self._LEVELS[level])
            if sign is None:
                return left
            left = {"||": "or", "&&": "and", "%": "mod"}.get(sign, sign), left, self._level(level + 1)

    def _unary(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise Unknown
        try:
            if self.take("++"):
                return "change", 1, self._unary(), True
            if self.take("--"):
                return "change", -1, self._unary(), True
            tested = re.compile(r"-([edfrwxszl])(?=\s*[\"'$(/]|\s+[\"'$(/\w])(?!\s*=>)").match(self.text, self.at) if self.peek("-") else None
            if tested:
                self.at = tested.end()
                return "test", tested.group(1), self._level(self._TIGHT)
            sign = self._sign(re.compile(r"!(?!~)|~(?!~)|\\|-|\+"))
            if sign == "+":
                return self._unary()
            if sign == "-":
                word = self.word()
                if word and word not in _NAMES:
                    self.at += len(word)
                    return "text", "-" + word
            if sign:
                return {"!": "!", "~": "~", "\\": "ref", "-": "minus"}[sign], self._unary()
            value = self.postfix(self.term())
            if self.take("++"):
                value = "change", 1, value, False
            elif self.peek("--"):
                self.at += 2
                value = "change", -1, value, False
            if self._sign(re.compile(r"\*\*(?!=)")):
                return "**", value, self._unary()
            return value
        finally:
            self.depth -= 1

    # -- subscripts

    def postfix(self, value, adjacent: bool = False):
        """``[…]``, ``{…}``, ``->…`` after a value; inside a string, only those written against it."""
        while True:
            if not adjacent:
                self.space()
            text, at = self.text, self.at
            subscripted = value[0] in ("index", "key") or value[0] == "invoke"
            if text.startswith("->", at):
                after = text[at + 2:at + 3]
                if after == "[" or after == "{":
                    self.at += 2
                    value = self._subscript(value, after)
                    continue
                if adjacent:
                    return value
                self.at += 2
                self.space()
                if self.take("("):
                    value = "invoke", value, self._arguments(")")
                elif self.take("@*"):
                    value = "@*", value
                elif self.take("%*"):
                    value = "%*", value
                elif self.peek("[", "{"):
                    value = self._subscript(value, self.text[self.at])
                else:
                    name = self.word()
                    if not name:
                        raise self.unknown()
                    self.at += len(name)
                    value = "method", value, name, self._arguments(")") if self.take("(") else []
            elif subscripted and text[at:at + 1] in ("[", "{"):
                value = self._subscript(value, text[at])
            elif subscripted and not adjacent and text[at:at + 1] == "(":
                self.at += 1
                value = "invoke", value, self._arguments(")")
            else:
                return value

    def _subscript(self, value, kind: str):
        self.at += 1
        if kind == "[":
            return "index", ("@*", value), self._closed("]")
        return "key", ("%*", value), self.key()

    def _closed(self, sign: str):
        value = self.expression()
        self.need(sign)
        return value

    def key(self):
        """What is between the braces of a hash's key: a bare word is text."""
        plain = re.compile(r"\s*(-?\w+)\s*\}").match(self.text, self.at)
        if plain and not plain.group(1).isdecimal():
            self.at = plain.end()
            return "text", plain.group(1)
        return self._closed("}")

    def _arguments(self, close: str) -> list:
        if self.take(close):
            return []
        value = self._closed(close)
        return value[1] if value[0] == "list" else [value]

    # -- terms

    def term(self):
        self.space()
        text, at = self.text, self.at
        if at >= len(text):
            raise self.fail()
        self.began = at
        char = text[at]
        if char == "$":
            return self._scalar()
        if char == "@":
            return self._array()
        if char == "%":
            self.at += 1
            return ("%*", self._referred()) if text[self.at:self.at + 1] in "${" else ("%", self._name())
        if char == "&":
            self.at += 1
            if text[self.at:self.at + 1] in ("$", "{"):
                called = self._referred()
                return "invoke", called, self._arguments(")") if self.take("(") else [("@", "_")]
            name = self._name()
            return "call", name, self._arguments(")") if self.take("(") else [("@", "_")], self.line(at)
        if char == "(":
            self.at += 1
            items = self._arguments(")")
            value = "list", items
            if self.peek("["):
                self.at += 1
                return "pick", value, self._closed("]")
            return value
        if char == "[":
            self.at += 1
            return "anon[", self._arguments("]")
        if char == "{":
            self.at += 1
            return "anon{", self._arguments("}")
        number = _NUMBER.match(text, at)
        if number and number.group():
            self.at = number.end()
            return "number", _literal(number.group().replace("_", ""))
        if char == "'":
            return "text", _single(self.quoted("'"), "'")
        if char == '"':
            return self.interpolated(self.quoted('"'))
        if char == "`":
            return "qx", self.interpolated(self.quoted("`"))
        if char == "/":
            return self._match(self.quoted("/"), "/")
        if char == "<":
            return self._angled()
        word = self.word()
        if not word:
            raise self.fail()
        return self._named(word)

    def _name(self) -> str:
        found = re.compile(r"\^\w|(?:::)?\w+(?:::\w+)*|[^\s\w{]").match(self.text, self.at)
        if not found:
            raise self.fail()
        self.at = found.end()
        return found.group().removeprefix("main::").removeprefix("::")

    def _referred(self):
        """After a sigil: ``$name``, or ``{…}``: what is being dereferenced."""
        if self.text.startswith("{", self.at):
            self.at += 1
            named = re.compile(r"\s*(\^?\w+)\s*\}").match(self.text, self.at)
            if named:
                self.at = named.end()
                return "named", named.group(1)
            value = self._closed("}") if not self.peek("\\") else self._closed("}")
            return value
        self.at += 1  # the inner $
        if self.text[self.at:self.at + 1] == "$" and re.compile(r"\$[\w{$]").match(self.text, self.at):
            return "$*", self._referred()
        return "$", self._name()

    def _scalar(self, adjacent: bool = False):
        text = self.text
        self.at += 1
        if text.startswith("#", self.at) and re.compile(r"#[\w{$]").match(text, self.at):
            self.at += 1
            if text[self.at] in "{$":
                inner = self._referred()
                return "$#", ("@", inner[1]) if inner[0] == "named" else ("@*", inner)
            return "$#", ("@", self._name())
        if text[self.at:self.at + 1] == "{" or re.compile(r"\$[\w{$:]").match(text, self.at):
            inner = self._referred()
            if inner[0] == "named":
                name = inner[1]
            else:
                if not adjacent:
                    self.space()
                after = text[self.at:self.at + 1]
                if after == "[" and (not adjacent or self._indexes()):
                    self.at += 1
                    return "index", ("@*", inner), self._closed("]")
                if after == "{":
                    self.at += 1
                    return "key", ("%*", inner), self.key()
                return "$*", inner
        else:
            name = self._name()
        if not adjacent and name.isidentifier():
            self.space()
        after = text[self.at:self.at + 1]
        if after == "[" and (not adjacent or self._indexes()):
            self.at += 1
            return "index", ("@", name), self._closed("]")
        if after == "{" and (name.replace("::", "").isidentifier() or name in "+!"):
            self.at += 1
            return "key", ("%", name), self.key()
        return "$", name

    def _indexes(self) -> bool:
        """Inside a string, whether ``[`` begins an index or is just text."""
        return re.compile(r"\[(?:-?\d+|\$#?\w+(?:\s*[-+]\s*\d+)?)\]").match(self.text, self.at) is not None

    def _array(self):
        self.at += 1
        if self.text[self.at:self.at + 1] in ("$", "{"):
            inner = self._referred()
            array, table = (("@", inner[1]), ("%", inner[1])) if inner[0] == "named" else (("@*", inner), ("%*", inner))
        else:
            name = self._name()
            array, table = ("@", name), ("%", name)
        if self.text.startswith("[", self.at):
            self.at += 1
            return "slice", array, self._closed("]")
        if self.text.startswith("{", self.at) and array != ("@", "_"):
            self.at += 1
            return "kslice", table, self._closed("}")
        return array

    def quoted(self, open_: str) -> str:
        """The text up to the matching delimiter, which is taken as well."""
        close, depth, at, text = _PAIRS.get(open_, open_), 1, self.at + 1, self.text
        while at < len(text):
            char = text[at]
            if char == "\\":
                at += 2
                continue
            if char == close and (close == open_ or depth == 1):
                found = text[self.at + 1:at]
                self.at = at + 1
                return found
            depth += (char == open_) - (char == close)
            at += 1
        what = {"/": "Search pattern not terminated"}.get(open_)
        shown = f"'{close}'" if close != "'" else '"\'"'
        raise Bad(f"{what or f'Can{chr(39)}t find string terminator {shown} anywhere before EOF'} {self.where()}.\n")

    def _delimited(self) -> tuple[str, str]:
        if self.text[self.at:self.at + 1].isspace():
            self.space()
        if self.at >= len(self.text):
            raise self.fail()
        sign = self.text[self.at]
        return self.quoted(sign), sign

    def _flags(self) -> str:
        found = re.compile(r"[a-z]*").match(self.text, self.at)
        self.at = found.end()
        return found.group()

    def _match(self, pattern: str, sign: str):
        flags = self._flags()
        return "m", None if sign == "'" else self.interpolated(pattern, True), pattern, flags

    def _angled(self):
        heredoc = re.compile(r"<<(~?)(?:\"([^\"\n]*)\"|'([^'\n]*)'|([A-Za-z_]\w*))").match(self.text, self.at)
        if heredoc:
            self.at = heredoc.end()
            tag = next(g for g in heredoc.groups()[1:] if g is not None)
            slot = ["heredoc", None]
            self.heredocs.append((tag, heredoc.group(3) is None, bool(heredoc.group(1)), slot))
            return slot
        found = re.compile(r"<(\$?\w*)>").match(self.text, self.at)
        if found is None:
            raise Unknown
        self.at = found.end()
        name = found.group(1)
        return "readline", ("$", name[1:]) if name.startswith("$") else ("text", name)

    def _heredoc_bodies(self) -> None:
        for tag, expands, indented, slot in self.heredocs:
            lines, found = [], False
            while self.at < len(self.text):
                end = self.text.find("\n", self.at)
                end = len(self.text) if end < 0 else end
                one = self.text[self.at:end]
                self.at = min(end + 1, len(self.text))
                if (one.strip() if indented else one) == tag:
                    found = True
                    break
                lines.append(one)
            if not found:
                raise Bad(f'Can\'t find string terminator "{tag}" anywhere before EOF {self.where()}.\n')
            if indented:
                least = min((len(one) - len(one.lstrip()) for one in lines if one.strip()), default=0)
                lines = [one[least:] for one in lines]
            text = "".join(one + "\n" for one in lines)
            slot[1] = self.interpolated(text) if expands else ("text", text)
        self.heredocs = []

    def interpolated(self, text: str, pattern: bool = False):
        """A double-quoted string as the parts it is joined from."""
        parts: list = []
        plain: list[str] = []
        reader = Reader(text, self.name, self.line())
        reader.depth = self.depth + 1
        if reader.depth > MAX_DEPTH:
            raise Unknown
        cases: list[str] = []

        def flush() -> None:
            if plain:
                parts.append(("text", "".join(plain)))
                plain.clear()

        while reader.at < len(text):
            char = text[reader.at]
            if char == "\\" and reader.at + 1 < len(text):
                after = text[reader.at + 1]
                if after in "ULQEul" and not (pattern and after in "u"):
                    flush()
                    reader.at += 2
                    parts.append(("case", after))
                    cases.append(after)
                    continue
                if pattern:
                    plain.append(char + after)
                    reader.at += 2
                else:
                    piece, reader.at = _escape(text, reader.at + 1)
                    plain.append(piece)
                continue
            ahead = text[reader.at + 1:reader.at + 2]
            if char == "$" and (ahead.isalnum() or ahead in "_{" and ahead or ahead == ":" and text[reader.at + 2:reader.at + 3] == ":"
                                or ahead and ahead in "&@!$0;,./\\?" and not pattern or ahead == "&"
                                or ahead == "^" and text[reader.at + 2:reader.at + 3].isupper() and not pattern
                                or ahead == "#" and re.match(r"#[{$\w]", text[reader.at + 1:]) and not pattern
                                or ahead == "$" and re.match(r"\$\w", text[reader.at + 1:])):
                flush()
                if ahead == "$" and not re.match(r"\$[\w{]", text[reader.at + 1:]):
                    reader.at += 2
                    parts.append(("$", "$"))
                    continue
                value = reader._scalar(True)
                if pattern and value[0] == "key" and re.fullmatch(r"\d+(?:,\d*)?", str(value[2][1])):
                    raise Unknown
                parts.append(reader.postfix(value, True))
                continue
            if char == "@" and (ahead.isalpha() or ahead and ahead in "_{$"):
                flush()
                parts.append(("joined", reader._array()))
                continue
            plain.append(char)
            reader.at += 1
        flush()
        if cases:
            return "cased", parts
        if not parts:
            return "text", ""
        return parts[0] if len(parts) == 1 and parts[0][0] == "text" else ("interpolated", parts)

    # -- words

    def _named(self, word: str):
        start = self.at
        self.at += len(word)
        after = re.compile(r"\s*=>").match(self.text, self.at)
        if after:
            return "text", word
        if word in ("q", "qq", "qw", "qx", "m", "qr", "s", "tr", "y") and re.compile(r"\s*[^\w\s,;)=]|\s*=[^=>~\s]").match(self.text, self.at):
            return self._quotelike(word)
        if word in ("my", "our", "local", "state"):
            if word == "local":
                return "local", self._unary()
            if self.take("("):
                return "my", self._arguments(")")
            return "my", [self._scalar_name()]
        if word == "sub":
            return "code", self.block()
        if word == "do":
            return ("do", self.block()) if self.peek("{") else ("call", "do", [self._unary()], self.line(start))
        if word == "eval":
            if self.peek("{"):
                return "eval", self.block()
            return "evaltext", ("$", "_") if self.ended() else self._level(self._TIGHT)
        if word in ("last", "next", "redo"):
            label = re.compile(r"\s+[A-Z_]+\b").match(self.text, self.at)
            self.at = label.end() if label else self.at
            return word,
        if word == "return":
            return "return", ("list", []) if self.ended() else self.expression_list()
        if word in ("__FILE__", "__LINE__", "__PACKAGE__"):
            return "text", {"__FILE__": self.name, "__LINE__": str(self.line(start)), "__PACKAGE__": "main"}[word]
        if word in ("STDIN", "STDOUT", "STDERR"):
            return "text", word
        if self.text.startswith("->", self.at) or self.text.startswith("::", self.at):
            self.take("::")
            return "text", word
        if word == "new" and re.compile(r"\s+[A-Z]\w*(?:::\w+)*").match(self.text, self.at):
            self.space()
            name = self.word()
            self.at += len(name)
            return "method", ("text", name), "new", self._arguments(")") if self.take("(") else []
        number = self.line(start)
        if word in ("print", "printf") or word == "say" and self.says:
            return self._print(word, number)
        if word in ("sort", "map", "grep", "first", "any", "all", "none"):
            return self._over(word, number)
        short = word.rsplit("::", 1)[-1] if word.startswith(("POSIX::", "Time::HiRes::", "Socket::", "List::Util::", "File::Basename::",
                                                             "MIME::Base64::", "Digest::MD5::", "Cwd::")) else word
        if short in _NO_ARGUMENTS and short not in _LIST:
            if self.peek("("):
                self.take("(")
                self.need(")")
            return "call", short, [], number
        if self.peek("("):
            self.at += 1
            return "call", short, self._arguments(")"), number
        if short in _UNARY:
            if self.ended() or self.peek(",", "=", "?", ".", "*", "==", "!=", "&&", "||", ">", "+", "|"):
                return "call", short, [], number
            if short in ("shift", "pop") and not self.peek("@", "$", "{"):
                return "call", short, [], number
            return "call", short, [self._level(self._TIGHT)], number
        if short in _LIST and short != "say":
            if self.ended():
                return "call", short, [], number
            items = self.expression_list()
            return "call", short, items[1] if items[0] == "list" else [items], number
        if re.compile(r"[\"'$@\\]").match(self.text, self.at) and not self.text[self.at - 1:self.at].isspace():
            raise self.fail()
        self.space()
        if re.compile(r"[\"'$@\\\da-zA-Z_]").match(self.text, self.at) and not re.compile(
                r"(?:x|eq|ne|lt|gt|le|ge|cmp|if|unless|while|until|for|foreach|and|or|xor)\b").match(self.text, self.at):
            # foo "x": a list operator only once foo has been declared.
            if re.search(rf"\bsub\s+{re.escape(word)}\b", self.text[:start]):
                items = self.expression_list()
                return "call", word, items[1] if items[0] == "list" else [items], number
            after = self.word()
            if after and after not in _NAMES and after not in ("x", "eq", "ne", "lt", "gt", "le", "ge", "cmp"):
                self.at += len(after)  # `hello world` is world->hello
                return "method", ("text", after), word, []
            rest = self.text[start:]
            kind = "String" if self.text[self.at] in "\"'" else "Number" if self.text[self.at].isdecimal() else "Scalar" if self.text[self.at] == "$" else ""
            found = f'{kind} found where operator expected at {self.name} line {number}, near "{rest[:self.at - start + 1 + 200].splitlines()[0]}"\n' \
                    f"\t(Do you need to predeclare {word}?)\n" if kind else ""
            raise Bad(f'{found}syntax error at {self.name} line {number}, near "{rest[:200]}"\n'
                      f"Execution of {self.name} aborted due to compilation errors.\n")
        return "bare", word, number

    def _scalar_name(self):
        self.space()
        sigil = self.text[self.at:self.at + 1]
        if sigil not in ("$", "@", "%"):
            raise self.fail()
        self.at += 1
        return sigil, self._name()

    def expression_list(self):
        return self.comma()

    def _quotelike(self, word: str):
        if word in ("q", "qq", "qw", "qx"):
            text, sign = self._delimited()
            if word == "q":
                return "text", _single(text, sign)
            if word == "qw":
                return "list", [("text", part) for part in text.split()]
            inner = self.interpolated(text)
            return ("qx", inner) if word == "qx" else inner
        if word in ("m", "qr"):
            pattern, sign = self._delimited()
            found = self._match(pattern, sign)
            return found if word == "m" else ("qr", *found[1:])
        first, sign = self._delimited()
        if sign in _PAIRS:
            second, _sign = self._delimited()
        else:
            self.at -= 1
            second = self.quoted(sign)
        flags = self._flags()
        if word in ("tr", "y"):
            return "tr", ("$", "_"), first, second, flags
        if "e" in flags:
            reader = Reader(second, self.name, self.line())
            replacement = "do", reader.program()
        else:
            replacement = ("text", second) if sign == "'" else self.interpolated(second)
        return "s", None if sign == "'" else self.interpolated(first, True), first, replacement, flags

    def _print(self, word: str, number: int):
        bracket = self.take("(")
        self.space()
        handle = None
        found = re.compile(r"\{\s*\$(\w+)\s*\}|(STDOUT|STDERR|[A-Z][A-Z0-9_]*)\b(?!\s*(?:[,.;()=]|->|::|$))|(STDOUT|STDERR)\b|"
                           r"\$(\w+)(?=\s+[\"'$@\w<])(?!\s+(?:x|eq|ne|lt|gt|le|ge|cmp|if|unless|for|foreach|while|and|or)\b)").match(self.text, self.at)
        if found:
            self.at = found.end()
            name = found.group(2) or found.group(3)
            handle = ("text", name) if name else ("$", found.group(1) or found.group(4))
        if bracket:
            items = self._arguments(")")
        else:
            items = [] if self.ended() else self.expression_list()
            if isinstance(items, tuple):
                items = items[1] if items[0] == "list" and items[1] and len(items) == 2 else [items]
        return "print", word, handle, items, number

    def _over(self, word: str, number: int):
        """``sort {…} LIST``, ``map EXPR, LIST`` and their like."""
        bracket = self.take("(")
        body = None
        if self.peek("{"):
            body = self.block()
            self.take(",")
        elif word == "sort":
            named = re.compile(r"\s*(\$?[a-z_]\w*)\s+[@(]").match(self.text, self.at)
            if named and named.group(1) not in _NAMES and named.group(1) not in ("map", "grep", "keys", "values"):
                self.at += len(named.group(0)) - 1
                body = [("do", number, ("invoke", ("$", named.group(1)[1:]) if named.group(1).startswith("$") else ("bare", named.group(1), number), []))]
        items = self._arguments(")") if bracket else [] if self.ended() else self.expression_list()
        if isinstance(items, tuple):
            items = items[1] if items[0] == "list" else [items]
        if body is None and word != "sort":
            if not items:
                raise self.fail()
            body, items = [("do", number, items[0])], items[1:]
        return "over", word, body, items


def _literal(text: str):
    lowered = text.lower()
    if lowered.startswith("0x"):
        return int(text, 16)
    if lowered.startswith("0b"):
        return int(text, 2)
    if len(text) > 1 and text[0] == "0" and text.isdecimal():
        return int(text, 8) if not re.search("[89]", text) else 0
    if text.isdecimal():
        return int(text) if len(text) < 19 else float(text)
    return float(text)


def _single(text: str, sign: str) -> str:
    return re.sub(r"\\([\\" + re.escape(sign + _PAIRS.get(sign, "")) + r"])", r"\1", text)


_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "e": "\x1b", "f": "\f", "b": "\b"}


def _escape(text: str, at: int) -> tuple[str, int]:
    """The character written at ``text[at]``, after its backslash, and where it ends."""
    found = re.compile(r"x\{([\da-fA-F]{1,6})\}|x([\da-fA-F]{0,2})|([0-7]{1,3})|c(.)").match(text, at)
    if found is None:
        return _ESCAPES.get(text[at], text[at]), at + 1
    if found.group(4):
        return chr(ord(found.group(4).upper()) ^ 64), found.end()
    code = int(found.group(3), 8) if found.group(3) else int(found.group(1) or found.group(2) or "0", 16)
    return chr(min(code, 0x10FFFF)), found.end()


# -- values ----------------------------------------------------------------------

def number(value: Any):
    if type(value) in (int, float):
        return value
    if value is None:
        return 0
    if isinstance(value, Ref):
        return id(value.to)
    if isinstance(value, Handle):
        return 1
    if value.isdecimal() and len(value) < 19 and value.isascii():
        return int(value)
    found = _LEADING.match(value[:400])
    if found is None:
        lowered = value.strip()[:9].lower()
        return math.inf if lowered.startswith("inf") else math.nan if lowered.startswith("nan") else 0
    text = found.group(1)
    if re.fullmatch(r"[-+]?\d{1,18}", text):
        return int(text)
    return float(text)


def text_of(value: Any) -> str:
    if type(value) is str:
        return value
    if value is None:
        return ""
    if type(value) is int:
        return str(value) if abs(value) < 1 << 64 else f"{float(value):.15g}"
    if type(value) is float:
        if value != value:
            return "NaN"
        if math.isinf(value):
            return "Inf" if value > 0 else "-Inf"
        if value == int(value) and abs(value) < 1e15:
            return str(int(value))
        return f"{value:.15g}"
    if isinstance(value, Handle):
        return f"GLOB(0x55{id(value) & 0xFFFFFFFFFF:010x})"
    return str(value)


def truth(value: Any) -> bool:
    return not (value is None or value == "" or value == "0" or type(value) in (int, float) and value == 0)


def _tidy(value: float):
    """A result as a whole number when it is one, as perl keeps it."""
    if type(value) is float and value == value and abs(value) < 1e15 and value == int(value):
        return int(value)
    return value


_FORMAT = re.compile(r"%(?:%|([-+ 0#]*)(\*|\d+)?(?:\.(\*|\d+))?(?:ll|[hlqLV])?([a-zA-Z]))")


def formatted(form: str, values: list) -> str:
    rest = list(reversed(values))

    def one(match: re.Match) -> str:
        if match.group() == "%%":
            return "%"
        flags, width, places, kind = match.groups()
        if width == "*":
            size = int(number(rest.pop() if rest else 0))
            flags, width = flags + ("-" if size < 0 else ""), str(abs(size))
        if places == "*":
            places = str(int(number(rest.pop() if rest else 0)))
        if int(width or 0) > MAX_TEXT // 8 or int(places or 0) > 5000:
            raise Unknown
        value = rest.pop() if rest else None
        shape = f"%{flags}{width or ''}{'.' + places if places is not None else ''}"
        if kind == "s":
            return f"{shape}s" % text_of(value)
        if kind == "c":
            return f"%{flags}{width or ''}s" % chr(max(0, int(number(value))))
        if kind in "di":
            amount = number(value)
            return f"{shape}d" % (int(amount) if amount == amount and not math.isinf(amount) else -1)
        if kind in "uxXo":
            amount = int(number(value))
            return (f"{shape}{'d' if kind == 'u' else kind}" % (amount % (1 << 64))).replace("0o", "0")
        if kind in "bB":
            shown = f"{int(number(value)) % (1 << 64):b}"
            shown = shown.rjust(int(places or 0), "0")
            return shown.ljust(int(width or 0)) if "-" in flags else shown.rjust(int(width or 0), "0" if "0" in flags else " ")
        if kind in "eEfFgG":
            return f"{shape}{kind}" % float(number(value))
        return match.group()

    return _FORMAT.sub(one, form)


# -- running ---------------------------------------------------------------------

class Perl(Replayed):
    """One program, run once with the answers there are so far."""

    def __init__(self, host: Host, journal: list, *, name: str = "-e", arguments: Optional[list[str]] = None,
                 stdin: Optional[bytes] = None, seed: int = 0, terminal: bool = False) -> None:
        self.terminal, self.flushed = terminal, 0
        self._replay(host, journal)
        self.name = name
        self.out: list[str] = []
        self.size = self.steps = self.now_at = self.calls = 0
        self.budget = RegexBudget()
        #: Whether each sub being run was called for a list.
        self.wants: list[bool] = []
        self.random = random.Random(seed)
        self.top = Scope()
        self.scope = self.top
        self.subs: dict[str, Code] = {}
        self.ends: list[list] = []
        self.groups: tuple = ()
        self.whole = self.before = self.after = ""
        self.cwd = host.cwd
        #: It went on in a child of its own and left the shell free.
        self.detached = False
        #: It was still going when its share of work ran out.
        self.endless = False
        self.handles: dict[str, Handle] = {
            "STDIN": Handle("STDIN", "<", _bytes(stdin or b"")), "STDOUT": Handle("STDOUT", ">"), "STDERR": Handle("STDERR", ">")}
        self.names: dict[str, str] = {}
        self.pos: dict[int, int] = {}
        #: ``-i``: where printing goes while a file is edited.
        self.redirected: Optional[list[str]] = None
        self.inplace: Optional[str] = None
        names = self.top.names
        names["@ARGV"] = [_plain(a) for a in arguments or []]
        names["%ENV"] = {_plain(k): _plain(v) for k, v in host.environment.items()}
        names["@INC"], names["%INC"] = _INC.split(), {}
        names["$_"], names["$,"], names["$\\"], names["$/"], names["$\""] = Cell(), Cell(), Cell(), Cell("\n"), Cell(" ")
        names["$0"], names["$!"], names["$@"], names["$?"], names["$;"] = Cell(name), Cell(0), Cell(""), Cell(0), Cell("\x1c")
        names["$a"], names["$b"], names["$."], names["$|"] = Cell(), Cell(), Cell(), Cell(0)

    def run(self, code: str, switches: Optional[dict] = None) -> Outcome:
        """Run a whole program. Raises ``Unknown`` and ``Needs``."""
        switches = switches or {}
        status = 0
        try:
            reader = Reader(_plain(code), self.name)
            reader.says = reader.says or "E" in switches
            if switches.get("bad"):
                return Outcome(err(switches["bad"]), 2)
            body = reader.program()
            if switches.get("check"):
                return Outcome(err(f"{self.name} syntax OK\n"), 0)
            try:
                self._declare(body)
                self._around(body, switches)
            except _Exit as leaving:
                status = leaving.args[0]
            except _Return:
                raise Unknown from None
            for block in reversed(self.ends):
                self._block(block)
        except Bad as problem:
            return Outcome("".join(self.out) + err(_shown(str(problem))), 255)
        except Died as problem:
            self._complain(_shown(text_of(problem.value)))
            status = getattr(problem, "status", 0) or 255
        except _Exit as leaving:
            status = leaving.args[0]
        except _Becomes as shell:
            return Outcome("".join(self.out), 0, str(shell))
        except Endless:
            status, self.endless = 0 if self.detached else 130, True
        except (RecursionError, OverflowError, re.error, struct.error, IndexError, AttributeError, TypeError, ValueError):
            # Something no rule here foresaw: say what the code can be seen
            # to do, not a half-right answer.
            raise Unknown from None
        for handle in list(self.handles.values()):
            self._flush(handle)
        return Outcome("".join(self.out), int(status) & 0xFF)

    @property
    def title(self) -> str:
        """What ``ps`` calls it: many a bot sets ``$0``."""
        return text_of(self.top.names["$0"].v)

    # -- the -n, -p, -i, -l and -a switches

    def _around(self, body: list, switches: dict) -> None:
        if "l" in switches:
            self.top.names["$\\"].v = "\n"
        if "0" in switches:
            self.top.names["$/"].v = switches["0"]
        for name in switches.get("modules", []):
            self._use(name, None, "")
        if not switches.get("loop"):
            self._block(body, own=False)
            return
        files, topic = [text_of(a) for a in self.top.names["@ARGV"]], self.top.names["$_"]
        separator, self.top.names["@ARGV"] = switches.get("F", " "), []
        for path in files or ["-"]:
            data = self._contents(path)
            if isinstance(data, str):
                self._say(err(f"Can't open {path}: {_ERRNO[data][1]}{', <> line ' + str(self.top.names['$.'].v) if self.top.names['$.'].v else ''}.\n"))
                continue
            editing = switches.get("i") is not None and path != "-"
            if editing:
                self.redirected = []
            handle = Handle("ARGV", "<", _bytes(data))
            while (one := self._line(handle)) is not None:
                self.top.names["$."].v = (self.top.names["$."].v or 0) + 1
                topic.v = one.removesuffix("\n") if "l" in switches else one
                if "a" in switches:
                    self.top.names["@F"] = self._split(separator, topic.v, 0)
                try:
                    self._block(body, own=False)
                except _Leave as leaving:
                    if leaving.args[0] == "last":
                        break
                    if switches["loop"] == "n":
                        continue
                if switches["loop"] == "p":
                    self._print([topic.v])
            if editing:
                text, self.redirected = "".join(self.redirected), None
                if switches["i"]:
                    self._store(path + switches["i"], _bytes(data), False)
                self._store(path, text, False)

    def _contents(self, path: str):
        """A file's bytes, or the name of the error."""
        if path == "-":
            return _raw(self.handles["STDIN"].data)
        return self.host.read(self._path(path))

    def _path(self, path: str) -> str:
        return posixpath.normpath(posixpath.join(self.cwd, _shown(path)))

    # -- bookkeeping

    def _say(self, text: str) -> None:
        self.size += len(text)
        self.out.append(text)
        if self.size > MAX_TEXT:
            raise Endless

    def _complain(self, text: str) -> None:
        """To standard error, ahead of what standard output still holds back:
        a line without its end on a terminal, everything on a pipe."""
        if truth(self.top.names["$|"].v):
            self._say(err(text))
            return
        at = len(self.out)
        while at > self.flushed and not (self.terminal and self.out[at - 1].endswith("\n")):
            at -= 1
        self.out.insert(at, err(text))
        self.flushed = at + 1

    def _charge(self, steps: int = 1) -> None:
        self.steps += steps
        if self.steps > MAX_STEPS:
            raise Endless

    def _where(self) -> str:
        read = self.top.names["$."].v
        return f" at {self.name} line {self.now_at}" + (f", <STDIN> line {read}" if read and self.handles["STDIN"].lines else "") + ".\n"

    def _fault(self, message: str) -> Died:
        return Died(message + self._where())

    def _errno(self, name: str) -> None:
        self.top.names["$!"].v = name

    # -- statements

    def _declare(self, body: list) -> None:
        for statement in body:
            if statement[0] == "sub":
                self.subs[statement[2]] = Code(statement[2], statement[3], self.scope)

    def _block(self, body: list, own: bool = True) -> Any:
        """Run statements; the value is the last one's node, for ``do`` and ``sub``."""
        outer = self.scope
        if own:
            self.scope = Scope(outer)
            if any(s[0] == "sub" for s in body):
                self._declare(body)
        try:
            for statement in body:
                self._statement(statement)
        finally:
            self.scope = outer

    def _value_of(self, body: list, listed: bool):
        """Run a block for what its last statement is worth."""
        outer, self.scope = self.scope, Scope(self.scope)
        try:
            for statement in body[:-1]:
                self._statement(statement)
            if not body:
                return [] if listed else None
            last = body[-1]
            self.now_at = last[1]
            if last[0] == "do":
                return self.items(last[2]) if listed else self.value(last[2])
            if last[0] == "if":
                for test, inner in last[2]:
                    if truth(self.value(test)):
                        return self._value_of(inner, listed)
                return self._value_of(last[3], listed) if last[3] else [] if listed else None
            self._statement(last)
            return [] if listed else None
        finally:
            self.scope = outer

    def _statement(self, statement: tuple) -> None:
        self._charge()
        kind, self.now_at = statement[0], statement[1]
        if kind == "do":
            value = statement[2]
            if value[0] in ("list", "my") or value[0] == "over":
                self.items(value)
            else:
                self.value(value)
        elif kind == "if":
            for test, body in statement[2]:
                if truth(self.value(test)):
                    self._block(body)
                    return
            self._block(statement[3])
        elif kind == "block":
            try:
                self._block(statement[2])
            except _Leave as leaving:
                if leaving.args[0] == "redo":
                    raise Unknown from None
        elif kind == "while":
            self._while(*statement[2:])
        elif kind == "foreach":
            self._foreach(*statement[2:])
        elif kind == "use":
            self._use(*statement[2:])
        elif kind == "end":
            self.ends.append(statement[2])

    def _while(self, test, until: bool, body: list, after) -> None:
        outer, self.scope = self.scope, Scope(self.scope)
        try:
            while truth(self.value(test)) != until:
                self._charge()
                try:
                    self._block(body)
                except _Leave as leaving:
                    if leaving.args[0] == "last":
                        break
                if after is not None:
                    self.value(after)
        finally:
            self.scope = outer

    def _foreach(self, variable: Optional[str], over, body: list) -> None:
        array = self._array(over) if over[0] in ("@", "@*") else None
        if array is None and over[0] == "list" and len(over[1]) == 1 and over[1][0][0] in ("@", "@*"):
            array = self._array(over[1][0])
        values = array if array is not None else self.items(over)
        outer, self.scope = self.scope, Scope(self.scope)
        name = "$" + (variable or "_")
        try:
            for index in range(len(values)):
                self._charge()
                if index >= len(values):
                    break
                cell = Cell(values[index])
                before = self.top.names.get(name) if variable is None else None
                if variable is None:
                    self.top.names[name] = cell
                else:
                    self.scope.names[name] = cell
                try:
                    self._block(body)
                except _Leave as leaving:
                    if leaving.args[0] == "last":
                        break
                finally:
                    if array is not None and index < len(array):
                        array[index] = cell.v  # the variable is the element
                    if variable is None:
                        self.top.names[name] = before
        finally:
            self.scope = outer

    def _use(self, name: str, given, note: str) -> None:
        if name in ("lib", "constant") and given is not None:
            if name == "constant":
                values = self.items(given)
                if values and isinstance(values[0], Ref) and isinstance(values[0].to, dict):
                    pairs = list(values[0].to.items())
                else:
                    pairs = [(values[0], values[1] if len(values) == 2 else None)] if values else []
                for key, value in pairs:
                    self.subs[text_of(key)] = Code(text_of(key), [("do", 0, ("value", value))], self.top)
            return
        if name in _MODULES:
            self.top.names["%INC"][name.replace("::", "/") + ".pm"] = f"/usr/share/perl/5.30/{name.replace('::', '/')}.pm"
            return
        path, place = name.replace("::", "/"), "" if note == "" and self.now_at == 0 else f" at {self.name} line {self.now_at}"
        problem = Died(f"Can't locate {path}.pm in @INC (you may need to install the {name} module) (@INC contains: {_INC}){place}.\n"
                       f"BEGIN failed--compilation aborted{place}.\n")
        problem.status = 2
        raise problem

    # -- variables

    def _cell(self, name: str) -> Cell:
        found = self.scope.find("$" + name)
        if found is None:
            found = self.top.names["$" + name] = Cell()
        return found

    def _get(self, name: str) -> Any:
        if name.isdecimal() and name != "0":
            index = int(name[:4]) - 1
            return self.groups[index] if index < len(self.groups) else None
        special = {"$": lambda: self.host.pid, "&": lambda: self.whole, "`": lambda: self.before, "'": lambda: self.after,
                   "<": lambda: self.host.uid, ">": lambda: self.host.uid, "^O": lambda: "linux", "^X": lambda: "/usr/bin/perl",
                   "^T": lambda: int(self.host.now()), "^V": lambda: "v5.30.0", "]": lambda: "5.030000", "^W": lambda: 0,
                   "(": lambda: " ".join([str(self.host.uid)] * 2), ")": lambda: " ".join([str(self.host.uid)] * 2)}.get(name)
        if special is not None and name not in ("a",):
            return special()
        if name == "!":
            code = self.top.names["$!"].v
            return _ERRNO[code][1] if code in _ERRNO else "" if not code else text_of(code)
        return self._cell(name).v

    def _container(self, sigil: str, name: str):
        found = self.scope.find(sigil + name)
        if found is None:
            found = self.top.names[sigil + name] = [] if sigil == "@" else {}
        return found

    def _array(self, node) -> list:
        if node[0] == "@":
            return self._container("@", node[1])
        if node[0] == "my":
            self._mine(node)
            return self._array(node[1][0])
        return self._followed(node[1], list)

    def _hash(self, node) -> dict:
        if node[0] == "%":
            return self._container("%", node[1])
        if node[0] == "my":
            self._mine(node)
            return self._hash(node[1][0])
        return self._followed(node[1], dict)

    def _followed(self, node, kind: type):
        """What a reference refers to, made on the spot when there is none."""
        if node[0] == "named":
            return self._container("@" if kind is list else "%", node[1])
        value = self.value(node)
        if value is None and node[0] in ("$", "index", "key", "my", "$*"):
            value = Ref(kind())
            self.assign(node, value)
        if isinstance(value, Ref) and isinstance(value.to, kind):
            return value.to
        if isinstance(value, Ref):
            raise self._fault(f"Not {'an ARRAY' if kind is list else 'a HASH'} reference")
        if value is None:
            raise self._fault(f"Can't use an undefined value as {'an ARRAY' if kind is list else 'a HASH'} reference")
        raise Unknown  # a symbolic reference

    def _mine(self, node) -> None:
        for sigil, *name in node[1]:
            if sigil in ("$", "@", "%"):
                self.scope.names[sigil + name[0]] = Cell() if sigil == "$" else [] if sigil == "@" else {}
            elif sigil != "call":
                raise Unknown

    def assign(self, node, value: Any) -> None:
        """Put a scalar where ``node`` says."""
        kind = node[0]
        if kind == "$":
            if node[1] == "0":
                self.top.names["$0"].v = value
            else:
                self._cell(node[1]).v = value
        elif kind == "my":
            self._mine(node)
            self.assign(node[1][0], value)
        elif kind == "local":
            self._localised(node[1])
            self.assign(node[1], value)
        elif kind == "index":
            array, index = self._array(node[1]), int(number(self.value(node[2])))
            index += len(array) if index < 0 else 0
            if index < 0:
                raise self._fault("Modification of non-creatable array value attempted, subscript " + str(index - len(array)))
            if index >= MAX_ITEMS:
                raise Endless
            array.extend([None] * (index + 1 - len(array)))
            array[index] = value
        elif kind == "key":
            table = self._hash(node[1])
            if len(table) > MAX_ITEMS:
                raise Endless
            table[self._key(node[2])] = value
        elif kind == "$*":
            target = self.value(node[1])
            if not isinstance(target, Ref) or not isinstance(target.to, Cell):
                raise Unknown
            target.to.v = value
        elif kind == "?":
            self.assign(node[2] if truth(self.value(node[1])) else node[3], value)
        elif kind == "$#":
            array, size = self._array(node[1]), int(number(value)) + 1
            if size > MAX_ITEMS:
                raise Endless
            del array[max(0, size):]
            array.extend([None] * (size - len(array)))
        elif kind == "call" and node[1] == "substr":
            self._call_substr([*node[2][:2], *(node[2][2:3] or [("number", 1 << 30)]), ("value", value)])
        elif not (kind == "call" and node[1] == "undef"):
            raise Unknown

    def _localised(self, node) -> None:
        """``local $x``: given back when the block ends, near enough for the
        programs this is for: a copy in the scope being run."""
        nodes = node[1] if node[0] == "list" else [node]
        for one in nodes:
            if one[0] == "$" and ("$" + one[1]) in self.top.names and one[1] in "_,\\/\"|":
                self.top.names["$" + one[1]] = Cell()
            elif one[0] in ("$", "@", "%"):
                self._mine(("my", [one]))
            elif one[0] != "key":
                raise Unknown

    def _key(self, node) -> str:
        if node[0] == "list":
            return "\x1c".join(text_of(v) for v in self.items(node))
        return text_of(self.value(node))

    def _assigned(self, sign: str, target, given, listed: bool):
        """An assignment, and what it is worth."""
        kind = target[0]
        if kind == "local":
            self._localised(target[1])
            target, kind = target[1], target[1][0]
        plural = kind in ("@", "%", "@*", "%*", "list", "slice", "kslice") or kind == "my" and (
            len(target[1]) != 1 or target[1][0][0] != "$" or self._was_list(target))
        if sign != "=":
            if kind in ("@", "@*") and sign == "x=":
                array = self._array(target)
                array[:] = self._repeat_list(array, int(number(self.value(given))))
                return array if listed else len(array)
            before = self.value(target)
            operator = sign[:-1]
            if operator in ("||", "&&", "//"):
                keep = truth(before) if operator == "||" else not truth(before) if operator == "&&" else before is not None
                if keep:
                    return before
                result = self.value(given)
            else:
                result = self._reckon(operator, before, self.value(given))
            self.assign(target, result)
            return result
        if not plural:
            value = self.value(given)
            self.assign(target, value)
            return value
        values = list(self.items(given))
        if kind == "my":
            self._mine(target)
        places = target[1] if kind in ("my", "list") else [target]
        rest = values
        for place in places:
            if place[0] in ("@", "@*"):
                self._array(place)[:] = rest
                rest = []
            elif place[0] in ("%", "%*"):
                table = self._hash(place)
                table.clear()
                table.update({text_of(rest[n]): rest[n + 1] if n + 1 < len(rest) else None for n in range(0, len(rest), 2)})
                rest = []
            elif place[0] in ("slice", "kslice"):
                keys = self.items(place[2])
                for n, key in enumerate(keys):
                    node = "index" if place[0] == "slice" else "key"
                    self.assign((node, place[1], ("value", key)), rest[n] if n < len(rest) else None)
                rest = rest[len(keys):]
            else:
                if place[0] == "my":
                    self._mine(place)
                    place = place[1][0]
                self.assign(place, rest[0] if rest else None)
                rest = rest[1:]
        return values if listed else len(values)

    @staticmethod
    def _was_list(target) -> bool:
        return False if len(target[1]) == 1 and len(target) == 2 else True

    # -- expressions

    def value(self, node) -> Any:
        """The value in scalar context."""
        self._charge()
        kind = node[0]
        if kind in ("text", "number", "value"):
            return node[1]
        if kind == "$":
            return self._get(node[1])
        if kind in self._BINARY:
            return self._reckon(kind, self.value(node[1]), self.value(node[2]))
        method = getattr(self, "_v_" + self._SPELLED.get(kind, kind), None)
        if method is not None:
            return method(node)
        found = self.items(node)
        return found[-1] if found else None

    def items(self, node) -> list:
        """The values in list context."""
        self._charge()
        method = getattr(self, "_l_" + self._SPELLED.get(node[0], node[0]), None)
        return method(node) if method is not None else [self.value(node)]

    _BINARY = frozenset("+ - * / mod ** . x == != < > <= >= <=> eq ne lt gt le ge cmp & | ^ << >>".split())
    _SPELLED = {"@": "array", "%": "hash", "@*": "array", "%*": "hash", "?": "either", "!": "not", "~": "flip", "=~": "bind", "!~": "bind",
                "//": "dor", "$*": "scalar", "$#": "last_index", "anon[": "anon_array", "anon{": "anon_hash", "and": "both", "or": "any",
                "assign": "assign", "return": "leave_sub", "do": "do_block", "eval": "try", "last": "jump", "next": "jump", "redo": "jump"}

    def _reckon(self, operator: str, a: Any, b: Any) -> Any:
        if operator == ".":
            a, b = text_of(a), text_of(b)
            if len(a) + len(b) > MAX_TEXT:
                raise Endless
            return a + b
        if operator == "x":
            text, times = text_of(a), int(number(b)) if not isinstance(number(b), float) or math.isfinite(number(b)) else 0
            if len(text) * max(0, times) > MAX_TEXT:
                raise Endless
            return text * max(0, times)
        if operator in ("eq", "ne", "lt", "gt", "le", "ge", "cmp"):
            a, b = text_of(a), text_of(b)
            if operator == "cmp":
                return (a > b) - (a < b)
            return 1 if {"eq": a == b, "ne": a != b, "lt": a < b, "gt": a > b, "le": a <= b, "ge": a >= b}[operator] else ""
        x, y = number(a), number(b)
        if operator in ("==", "!=", "<", ">", "<=", ">=", "<=>"):
            if operator == "<=>":
                return (x > y) - (x < y) if x == x and y == y else None
            return 1 if {"==": x == y, "!=": x != y, "<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[operator] else ""
        if operator == "/":
            if y == 0:
                raise self._fault("Illegal division by zero")
            return x // y if type(x) is int and type(y) is int and x % y == 0 else _tidy(x / y)
        if operator in ("%", "mod"):
            x, y = int(x), int(y)
            if y == 0:
                raise self._fault("Illegal modulus zero")
            return x % y
        if operator == "**":
            if type(x) is int and type(y) is int and 0 <= y < 64 and abs(x) ** y < 1 << 64:
                return x ** y
            try:
                result = float(x) ** y
                return _tidy(result) if isinstance(result, float) else math.nan
            except OverflowError:
                return math.inf
            except ZeroDivisionError:
                return math.inf
        if operator in ("&", "|", "^") and type(a) is str and type(b) is str:
            size = min(len(a), len(b)) if operator == "&" else max(len(a), len(b))
            act = {"&": lambda m, n: m & n, "|": lambda m, n: m | n, "^": lambda m, n: m ^ n}[operator]
            return "".join(chr(act(ord(m) & 255, ord(n) & 255)) for m, n in zip(a.ljust(size, "\0"), b.ljust(size, "\0")))[:size]
        if operator in ("&", "|", "^", "<<", ">>"):
            x, y = int(x) % (1 << 64), int(y) % (1 << 64)
            if operator in ("<<", ">>"):
                return (x << y) % (1 << 64) if operator == "<<" and y < 64 else x >> y if y < 64 else 0
            return {"&": x & y, "|": x | y, "^": x ^ y}[operator]
        result = x + y if operator == "+" else x - y if operator == "-" else x * y
        if type(result) is int and abs(result) >= 1 << 64:
            return float(result)
        return _tidy(result)

    def _v_minus(self, node):
        value = self.value(node[1])
        if type(value) is str and value[:1].isalpha():
            return "-" + value
        return -number(value)

    def _v_not(self, node):
        return "" if truth(self.value(node[1])) else 1

    def _v_flip(self, node):
        return ~int(number(self.value(node[1]))) % (1 << 64)

    def _v_any(self, node):
        first = self.value(node[1])
        return first if truth(first) else self.value(node[2])

    def _v_both(self, node):
        first = self.value(node[1])
        return self.value(node[2]) if truth(first) else first

    def _v_xor(self, node):
        return 1 if truth(self.value(node[1])) != truth(self.value(node[2])) else ""

    def _v_dor(self, node):
        first = self.value(node[1])
        return first if first is not None else self.value(node[2])

    def _v_either(self, node):
        return self.value(node[2] if truth(self.value(node[1])) else node[3])

    def _l_either(self, node):
        return self.items(node[2] if truth(self.value(node[1])) else node[3])

    def _l_any(self, node):
        first = self.value(node[1])
        return [first] if truth(first) else self.items(node[2])

    def _l_both(self, node):
        first = self.value(node[1])
        return self.items(node[2]) if truth(first) else [first]

    def _v_list(self, node):
        last = None
        for one in node[1]:
            last = self.value(one)
        return last

    def _l_list(self, node):
        found: list = []
        for one in node[1]:
            found += self.items(one)
            if len(found) > MAX_ITEMS:
                raise Endless
        return found

    def _l_x(self, node):
        """``(1, 2) x 3`` repeats the list."""
        if node[1][0] != "list":
            return [self.value(node)]
        return self._repeat_list(self.items(node[1]), int(number(self.value(node[2]))))

    @staticmethod
    def _repeat_list(values: list, times: int) -> list:
        if len(values) * max(0, times) > MAX_ITEMS:
            raise Endless
        return values * max(0, times)

    def _l_range(self, node):
        first, last = self.value(node[1]), self.value(node[2])
        if type(first) is str and first and not _LEADING.fullmatch(first):
            found, now = [], first
            end = text_of(last)
            while len(found) < MAX_ITEMS and len(now) <= len(end):
                found.append(now)
                if now == end:
                    break
                now = _next_text(now)
                self._charge()
            return found
        low, high = int(number(first)), int(number(last))
        if high - low > MAX_ITEMS:
            raise Endless
        return list(range(low, high + 1))

    def _v_range(self, node):
        raise Unknown  # the flip-flop operator

    def _v_array(self, node):
        return len(self._array(node))

    def _l_array(self, node):
        return list(self._array(node))

    def _v_hash(self, node):
        return len(self._hash(node))

    def _l_hash(self, node):
        return [one for pair in self._hash(node).items() for one in pair]

    def _v_index(self, node):
        array, index = self._array(node[1]), int(number(self.value(node[2])))
        return array[index] if -len(array) <= index < len(array) else None

    def _v_key(self, node):
        return self._hash(node[1]).get(self._key(node[2]))

    def _l_slice(self, node):
        array = self._array(node[1])
        return [array[n] if -len(array) <= n < len(array) else None for n in (int(number(v)) for v in self.items(node[2]))]

    def _l_kslice(self, node):
        table = self._hash(node[1])
        return [table.get(text_of(key)) for key in self.items(node[2])]

    def _l_pick(self, node):
        values = self.items(node[1])
        return [values[n] if -len(values) <= n < len(values) else None for n in (int(number(v)) for v in self.items(node[2]))]

    def _v_last_index(self, node):
        return len(self._array(node[1])) - 1

    def _v_scalar(self, node):
        target = self.value(node[1])
        if isinstance(target, Ref) and isinstance(target.to, Cell):
            return target.to.v
        raise Unknown

    def _v_ref(self, node):
        inner = node[1]
        if inner[0] in ("@", "@*"):
            return Ref(self._array(inner))
        if inner[0] in ("%", "%*"):
            return Ref(self._hash(inner))
        if inner[0] == "$":
            return Ref(self._cell(inner[1]))
        if inner[0] == "my":
            self._mine(inner)
            return self._v_ref(("ref", inner[1][0]))
        if inner[0] == "call" and inner[1] in self.subs and inner[2] == [("@", "_")]:
            return Ref(self.subs[inner[1]])
        return Ref(Cell(self.value(inner)))

    def _v_anon_array(self, node):
        return Ref(self._l_list((0, node[1])))

    def _v_anon_hash(self, node):
        values = self._l_list((0, node[1]))
        return Ref({text_of(values[n]): values[n + 1] if n + 1 < len(values) else None for n in range(0, len(values), 2)})

    def _v_code(self, node):
        return Ref(Code("__ANON__", node[1], self.scope))

    def _v_my(self, node):
        self._mine(node)
        return None

    def _l_my(self, node):
        self._mine(node)
        return []

    def _v_local(self, node):
        self._localised(node[1])
        return None

    def _v_assign(self, node):
        return self._assigned(node[1], node[2], node[3], False)

    def _l_assign(self, node):
        found = self._assigned(node[1], node[2], node[3], True)
        return found if isinstance(found, list) else [found]

    def _v_change(self, node):
        _kind, by, target, first = node
        before = self.value(target)
        if by == 1 and type(before) is str and re.fullmatch(r"[a-zA-Z]+\d*", before):
            after: Any = _next_text(before)
        else:
            before = number(before)
            after = before + by
        self.assign(target, after)
        return after if first else before

    def _v_heredoc(self, node):
        if node[1] is None:
            raise Bad(f"Can't find string terminator anywhere before EOF at {self.name} line {self.now_at}.\n")
        return self.value(node[1])

    def _v_interpolated(self, node):
        found = "".join(text_of(self.value(part)) for part in node[1])
        if len(found) > MAX_TEXT:
            raise Endless
        return found

    def _v_joined(self, node):
        return text_of(self.top.names['$"'].v).join(text_of(v) for v in self.items(node[1]))

    def _v_cased(self, node):
        r"""``\U…\E``, ``\Q…\E`` and their like."""
        out, modes, once = [], [], ""
        for part in node[1]:
            if part[0] == "case":
                if part[1] == "E":
                    modes = modes[:-1]
                elif part[1] in "ul":
                    once = part[1]
                else:
                    modes.append(part[1])
                continue
            text = text_of(self.value(part))
            for mode in modes:
                text = text.upper() if mode == "U" else text.lower() if mode == "L" else re.sub(r"(\W)", r"\\\1", text)
            if once and text:
                text, once = (text[0].upper() if once == "u" else text[0].lower()) + text[1:], ""
            out.append(text)
        return "".join(out)

    def _v_do_block(self, node):
        return self._value_of(node[1], False)

    def _l_do_block(self, node):
        return self._value_of(node[1], True)

    def _v_dowhile(self, node):
        while True:
            self._charge()
            self._block(node[1])
            if truth(self.value(node[2])) == node[3]:
                return None

    def _tried(self, act: Callable[[], Any], failed: Any):
        problem = self.top.names["$@"]
        scope, calls = self.scope, self.calls
        try:
            found = act()
        except Died as died:
            self.scope, self.calls = scope, calls
            problem.v = died.value
            return failed
        except Bad as bad:
            problem.v = str(bad)
            return failed
        problem.v = ""
        return found

    def _v_try(self, node):
        return self._tried(lambda: self._value_of(node[1], False), None)

    def _l_try(self, node):
        return self._tried(lambda: self._value_of(node[1], True), [])

    def _v_evaltext(self, node):
        text = text_of(self.value(node[1]))

        def act():
            body = Reader(text, "(eval 1)").program()
            self._declare(body)
            return self._value_of(body, False)
        return self._tried(act, None)

    def _v_jump(self, node):
        raise _Leave(node[0])

    def _v_leave_sub(self, node):
        raise _Return(self.items(node[1]) if self.wants and self.wants[-1] else self.value(node[1]))

    def _v_bare(self, node):
        word = node[1]
        if word in self.subs:
            return self._run_sub(self.subs[word], [], False)
        if word in _MODULES or word[:1].isupper():
            return word
        return word

    def _l_bare(self, node):
        return self._run_sub(self.subs[node[1]], [], True) if node[1] in self.subs else [node[1]]

    # -- subs

    def _run_sub(self, code: Code, given: list, listed: bool):
        if self.calls >= MAX_CALLS:
            raise Endless
        self._charge(5)
        outer, self.scope, at = self.scope, Scope(code.scope), self.now_at
        self.scope.names["@_"] = given
        self.calls += 1
        self.wants.append(listed)
        try:
            return self._value_of(code.body, listed)
        except _Return as leaving:
            return leaving.args[0]
        finally:
            self.wants.pop()
            self.scope, self.now_at = outer, at
            self.calls -= 1

    def _code_of(self, node) -> Code:
        value = self.value(node) if node[0] != "bare" else self.subs.get(node[1])
        if isinstance(value, Ref) and isinstance(value.to, Code):
            return value.to
        if isinstance(value, Code):
            return value
        raise self._fault("Not a CODE reference")

    def _v_invoke(self, node):
        return self._run_sub(self._code_of(node[1]), self._l_list((0, node[2])), False)

    def _l_invoke(self, node):
        return self._run_sub(self._code_of(node[1]), self._l_list((0, node[2])), True)

    def _v_method(self, node):
        name, given = node[2], self._l_list((0, node[3]))
        target = self.value(node[1])
        if isinstance(target, Ref) and isinstance(target.to, Handle) or isinstance(target, Handle) or target in ("STDOUT", "STDERR", "STDIN"):
            handle = self._handle(target)
            if name in ("print", "say", "printf", "send", "write", "syswrite"):
                return self._print(given, handle, name)
            if name in ("getline", "readline"):
                return self._line(handle)
            if name in ("close", "shutdown"):
                return self._close(handle)
            if name in ("autoflush", "blocking", "binmode", "timeout", "flush", "sockopt"):
                return 1
            if name in ("connected", "opened"):
                return 1 if handle.open else ""
            raise Unknown
        if name == "new" and text_of(target) in ("IO::Socket::INET", "IO::Socket::IP", "IO::Socket"):
            return self._socket_new({text_of(given[n]).lstrip("-"): given[n + 1] for n in range(0, len(given) - 1, 2)}
                                    if len(given) > 1 else {"PeerAddr": given[0]} if given else {})
        if name in ("import", "unimport"):
            return None
        code = self.subs.get(f"{target.blessed if isinstance(target, Ref) else text_of(target)}::{name}") or self.subs.get(name)
        if code is not None:
            return self._run_sub(code, [target, *given], False)
        if isinstance(target, str):
            raise self._fault(f'Can\'t locate object method "{name}" via package "{target}"'
                              + ("" if target in _MODULES else f' (perhaps you forgot to load "{target}"?)'))
        raise Unknown

    # -- patterns

    def _pattern(self, node, flags: str):
        parts, source = node[1], node[2]
        if parts is not None:
            source = "".join(self._in_pattern(part) for part in (parts[1] if parts[0] in ("interpolated",) else [parts]))\
                if parts[0] != "cased" else self._v_cased(parts)
        if _regex is None or len(source) > 4096:
            raise Unknown
        source = re.sub(r"\\z", r"\\Z", re.sub(r"\\Z", r"(?=\\n?\\Z)", source))
        source = re.sub(r"(?<!\\)\$(?=$|\)|\|)", r"(?=\\n?\\Z)", source) if "m" not in flags else source
        given = 0
        for flag, name in (("i", "IGNORECASE"), ("m", "MULTILINE"), ("s", "DOTALL"), ("x", "VERBOSE")):
            given |= getattr(_regex, name) if flag in flags else 0
        try:
            return _regex.compile(source, given | _regex.ASCII)
        except Exception:
            raise Unknown from None

    def _in_pattern(self, part) -> str:
        value = self.value(part)
        return value.to.v if isinstance(value, Ref) and value.blessed == "Regexp" else text_of(value)

    def _search(self, pattern, text: str, at: int = 0):
        if self.budget.exhausted:
            raise Endless
        started = time.perf_counter()
        try:
            return pattern.search(text, at, timeout=max(0.001, self.budget.remaining))
        except TimeoutError:
            self.budget.exhaust()
            raise Endless from None
        finally:
            self.budget.spend(time.perf_counter() - started)

    def _found(self, match, text: str) -> None:
        self.groups, self.whole = match.groups(), match.group()
        self.before, self.after = text[:match.start()], text[match.end():]
        if match.groupdict():
            self.top.names["%+"] = {k: v for k, v in match.groupdict().items() if v is not None}

    def _v_qr(self, node):
        self._pattern(node, node[3])
        parts = node[1]
        source = node[2] if parts is None else "".join(self._in_pattern(p) for p in (parts[1] if parts[0] == "interpolated" else [parts]))
        flags = "".join(sorted(f for f in node[3] if f in "imsx"))
        return Ref(Cell(f"(?{flags}:{source})"), "Regexp")

    def _v_m(self, node, target=("$", "_")):
        pattern, text = self._pattern(node, node[3]), text_of(self.value(target))
        key = hash(repr(target))
        at = self.pos.get(key, 0) if "g" in node[3] else 0
        match = self._search(pattern, text, at) if at <= len(text) else None
        if match is None:
            self.pos.pop(key, None)
            return ""
        if "g" in node[3]:
            self.pos[key] = match.end() + (match.end() == match.start())
        self._found(match, text)
        return 1

    def _l_m(self, node, target=("$", "_")):
        if "g" not in node[3]:
            found = self._v_m(node, target)
            return [] if not found else list(self.groups) if self.groups else [1]
        pattern, text, at, out = self._pattern(node, node[3]), text_of(self.value(target)), 0, []
        while at <= len(text) and (match := self._search(pattern, text, at)) is not None:
            self._charge()
            self._found(match, text)
            out += match.groups() if match.groups() else [match.group()]
            at = match.end() + (match.end() == match.start())
        return out

    def _v_s(self, node, target=("$", "_")):
        _kind, _parts, _source, replacement, flags = node
        pattern, text = self._pattern(node, flags), text_of(self.value(target))
        out, at, from_, count = [], 0, 0, 0
        while at <= len(text) and (match := self._search(pattern, text, at)) is not None:
            self._charge()
            count += 1
            self._found(match, text)
            out += [text[from_:match.start()], text_of(self.value(replacement))]
            from_ = match.end()
            at = match.end() + (match.end() == match.start())
            if "g" not in flags:
                break
        result = "".join(out) + text[from_:]
        if len(result) > MAX_TEXT:
            raise Endless
        if "r" in flags:
            return result
        if count:
            self.assign(target, result)
        return count or ""

    def _v_tr(self, node, target=None):
        _kind, topic, first, second, flags = node
        target = target or topic
        text = text_of(self.value(target))
        source, wanted = _spread(first), _spread(second)
        if "c" in flags:
            inside = set(source)
            hit = {c for c in text if c not in inside}
            table = {c: "" if "d" in flags and not wanted else wanted[-1] if wanted else c for c in hit}
        else:
            if not wanted and "d" not in flags:
                wanted = source
            if len(wanted) < len(source) and "d" not in flags:
                wanted += wanted[-1:] * (len(source) - len(wanted))
            table = {}
            for n, char in enumerate(source):
                table.setdefault(char, wanted[n] if n < len(wanted) else "")
        count = sum(c in table for c in text)
        out: list[str] = []
        for char in text:
            new = table.get(char, char)
            if "s" in flags and char in table and out and out[-1] == new:
                continue
            out.append(new)
        if "r" in flags:
            return "".join(out)
        if "".join(out) != text:
            self.assign(target, "".join(out))
        return count

    def _bound(self, node, listed: bool):
        sign, target, pattern = node
        kind = pattern[0]
        if kind == "s" and target[0] == "assign":
            self.value(target)
            target = target[2]
            target = target[1][0] if target[0] == "my" else target
        if kind == "m":
            found = self._l_m(pattern, target) if listed and sign == "=~" else self._v_m(pattern, target)
        elif kind == "s":
            found = self._v_s(pattern, target)
        elif kind == "tr":
            found = self._v_tr(pattern, target)
        else:
            value = self.value(pattern)
            text = value.to.v if isinstance(value, Ref) and value.blessed == "Regexp" else text_of(value)
            given = "m", None, text, ""
            found = self._l_m(given, target) if listed and sign == "=~" else self._v_m(given, target)
        if sign == "!~":
            return "" if truth(found) else 1
        return found

    def _v_bind(self, node):
        return self._bound(node, False)

    def _l_bind(self, node):
        found = self._bound(node, True)
        return found if isinstance(found, list) else [found]

    # -- printing and files

    def _v_print(self, node):
        _kind, word, handle, items, _line = node
        if handle is None and len(items) == 1 and items[0][0] == "bare" and items[0][1] not in self.subs:
            return ""  # `print foo` prints $_ to a handle that is not open
        values = self._l_list((0, items)) if items else [self._get("_")]
        return self._print(values, self._handle(self.value(handle)) if handle else None, word)

    def _print(self, values: list, handle: Optional[Handle] = None, word: str = "print") -> Any:
        if word == "printf":
            text = formatted(text_of(values[0]), values[1:]) if values else ""
        else:
            between = self.top.names["$,"].v
            text = text_of(between).join(text_of(v) for v in values) + ("\n" if word == "say" else text_of(self.top.names["$\\"].v))
        if handle is None or handle.name == "STDOUT":
            if self.redirected is not None:
                self.redirected.append(text)
            else:
                self._say(_shown(text))
        elif handle.name == "STDERR":
            self._complain(_shown(text))
        elif not handle.open or handle.mode == "<":
            return ""
        else:
            handle.written.append(text)
            self.size += len(text)
            if self.size > MAX_TEXT:
                raise Endless
        return 1

    def _handle(self, value: Any, make: bool = False) -> Handle:
        if isinstance(value, Ref) and isinstance(value.to, Handle):
            return value.to
        if isinstance(value, Handle):
            return value
        name = text_of(value).lstrip("*").removeprefix("main::")
        if name not in self.handles:
            if not make and name not in ("", "ARGV"):
                return Handle(name, "<", "")
            self.handles[name] = Handle(name)
        return self.handles[name]

    def _store(self, path: str, text: str, append: bool) -> str:
        return self.host.write(self._path(path), _raw(text), append)

    def _flush(self, handle: Handle) -> None:
        if handle.written and handle.mode in (">", ">>", "+<") and handle.path:
            text, handle.written = "".join(handle.written), []
            self._store(handle.path, text, handle.append)
            handle.append = True
        elif handle.written and handle.mode == "|":
            text, handle.written = "".join(handle.written), []
            shown, status = self._ask("command", _shown(handle.path), _raw(text), False)
            self._say(shown or "")
            self.top.names["$?"].v = status << 8

    def _close(self, handle: Handle) -> Any:
        if not handle.open:
            return ""
        self._flush(handle)
        handle.open = False
        handle.at = len(handle.data)
        return 1

    def _line(self, handle: Handle) -> Optional[str]:
        """The next line, with its ending, or None after the last."""
        if handle.at >= len(handle.data):
            return None
        ending = self.top.names["$/"].v
        if ending is None:
            end = len(handle.data)
        else:
            mark = text_of(ending) or "\n\n"
            found = handle.data.find(mark, handle.at)
            end = len(handle.data) if found < 0 else found + len(mark)
        text, handle.at = handle.data[handle.at:end], end
        handle.lines += 1
        return text

    def _source(self, node) -> Handle:
        """The handle ``<…>`` reads: the files named as arguments, for ``<>``."""
        name = self.value(node[1])
        if name == "" or name == "ARGV":
            handle = self.handles.get("ARGV")
            if handle is None:
                files, texts = [text_of(a) for a in self.top.names["@ARGV"]], []
                self.top.names["@ARGV"].clear()
                for path in files or ["-"]:
                    data = self._contents(path)
                    if isinstance(data, str):
                        self._say(err(f"Can't open {path}: {_ERRNO[data][1]} at {self.name} line {self.now_at}.\n"))
                    else:
                        texts.append(_bytes(data))
                handle = self.handles["ARGV"] = Handle("ARGV", "<", "".join(texts))
            return handle
        return self._handle(name)

    def _v_readline(self, node):
        handle = self._source(node)
        found = self._line(handle)
        if found is not None:
            self.top.names["$."].v = handle.lines
        return found

    def _l_readline(self, node):
        handle, out = self._source(node), []
        while (one := self._line(handle)) is not None:
            self._charge()
            out.append(one)
        self.top.names["$."].v = handle.lines
        return out

    def _v_test(self, node):
        path = self._path(text_of(self.value(node[2])))
        kind = self.host.kind(path)
        letter = node[1]
        if letter in "sz":
            data = self.host.read(path)
            size = len(data) if not isinstance(data, str) else 0
            return (size or "") if letter == "s" else 1 if kind and not size else ""
        if letter == "l":
            raise Unknown
        if letter in "rwx":
            if letter == "r":
                return "" if self.host.read(path) in ("ENOENT", "EACCES") else 1
            raise Unknown
        return 1 if kind and (letter == "e" or letter == "f" and kind == "file" or letter == "d" and kind == "dir") else ""

    # -- the host

    def _run(self, command: str, apart: bool, stdin: Optional[bytes] = None):
        """A command as ``system`` runs it: (text, status) or (bytes, status)."""
        words = command.split()
        self.flushed = len(self.out)
        if not re.search(r"[$&*(){}\[\]'\";\\|?<>~`\n]", command) and (not words or not self.host.program(_shown(words[0]))):
            self._errno("ENOENT")
            return (b"" if apart else ""), -1
        if apart:
            out, errors, status = self._ask("command", _shown(command), stdin, True)
            self._say(err(to_text(errors)) if errors else "")
            return out, status
        return self._ask("command", _shown(command), stdin, False)

    def _v_qx(self, node):
        out, status = self._run(text_of(self.value(node[1])), True)
        self.top.names["$?"].v = status << 8 if status >= 0 else -1
        return _bytes(out) if status >= 0 else None

    def _l_qx(self, node):
        found = self._v_qx(node)
        return found.splitlines(True) if found else []

    def _reach(self, host: str, port: int) -> str:
        """Try to connect; the name of the error, or ``""``."""
        outcome, _banner = self._ask("connect", _shown(host), port, None)
        return {hostnet.OPEN: "", hostnet.REFUSED: "ECONNREFUSED", hostnet.NO_NAME: "ENOENT", hostnet.SILENT: "ETIMEDOUT"}.get(outcome, "ETIMEDOUT")

    def _socket_new(self, given: dict) -> Any:
        peer = text_of(given.get("PeerAddr") or given.get("PeerHost") or "")
        if not peer:
            handle = Handle("socket", "+<")
            return Ref(handle, "IO::Socket::INET")
        host, _colon, port = peer.partition(":") if peer.count(":") == 1 else (peer, "", "")
        port = text_of(given.get("PeerPort") or port)
        digits = re.search(r"\d+", port)
        problem = self._reach(host, int(digits.group()[:6]) if digits else {"http": 80, "https": 443, "ircd": 6667}.get(port, 0))
        if problem:
            self._errno(problem)
            self.top.names["$@"].v = f"IO::Socket::INET: connect: {_ERRNO[problem][1]}"
            return None
        return Ref(Handle("socket", "+<"), "IO::Socket::INET")

    # -- lists worked through one by one

    def _l_over(self, node):
        _kind, word, body, items = node
        if word == "sort":
            return self._sorted(body, self._l_list((0, items)))
        array = self._array(items[0]) if len(items) == 1 and items[0][0] in ("@", "@*") else None
        values = array if array is not None else self._l_list((0, items))
        out, before = [], self.top.names["$_"]
        try:
            for index, one in enumerate(list(values)):
                self._charge()
                cell = self.top.names["$_"] = Cell(one)
                if word == "map":
                    out += self._value_of(body, True)
                    if len(out) > MAX_ITEMS:
                        raise Endless
                elif truth(self._value_of(body, False)):
                    out.append(one)
                    if word in ("first", "any"):
                        break
                if array is not None and index < len(array) and cell.v is not one:
                    array[index] = cell.v
        finally:
            self.top.names["$_"] = before
        return out

    def _v_over(self, node):
        found, word = self._l_over(node), node[1]
        if word == "first":
            return found[0] if found else None
        if word == "any":
            return 1 if found else ""
        if word in ("all", "none"):
            total = len(self._l_list((0, node[3])))
            return 1 if len(found) == (total if word == "all" else 0) else ""
        return len(found)

    def _sorted(self, body, values: list) -> list:
        import functools

        if body is None:
            return sorted(values, key=text_of)
        a, b = self._cell("a"), self._cell("b")

        def compare(x, y) -> int:
            a.v, b.v = x, y
            found = number(self._value_of(body, False))
            return (found > 0) - (found < 0)
        return sorted(values, key=functools.cmp_to_key(compare))

    # -- functions

    def _v_defined(self, node):
        return "" if self.value(node[1]) is None else 1

    def _v_call(self, node):
        found = self._called(node, False)
        if isinstance(found, list):
            return found[-1] if found else None
        return found

    def _l_call(self, node):
        found = self._called(node, True)
        return found if isinstance(found, list) else [found]

    def _called(self, node, listed: bool):
        _kind, name, given, self.now_at = node
        if name in self.subs:
            return self._run_sub(self.subs[name], self._l_list((0, given)), listed)
        special = getattr(self, "_call_" + name, None)
        if special is not None:
            return special(given)
        plural = getattr(self, "_many_" + name, None)
        if plural is not None:
            return plural(given, listed)
        plain = getattr(self, "_f_" + name, None)
        if plain is None:
            if name in _NAMES:
                raise Unknown
            raise self._fault(f"Undefined subroutine &main::{name} called")
        if not given and name in _ON_TOPIC:
            return plain(self._get("_"))
        if name in _UNARY:
            return plain(*[self.value(one) for one in given])
        return plain(*self._l_list((0, given)))

    # Those that need the node and not its value.

    def _call_defined(self, given):
        if not given:
            return "" if self._get("_") is None else 1
        node = given[0]
        if node[0] in ("@", "%"):
            return 1 if self.value(node) else ""
        if node[0] == "call" and node[2] == [("@", "_")]:
            return 1 if node[1] in self.subs else ""
        return "" if self.value(node) is None else 1

    def _call_scalar(self, given):
        return self.value(given[0])

    def _call_exists(self, given):
        node = given[0]
        if node[0] == "key":
            return 1 if self._key(node[2]) in self._hash(node[1]) else ""
        if node[0] == "index":
            return 1 if -len(self._array(node[1])) <= int(number(self.value(node[2]))) < len(self._array(node[1])) else ""
        raise Unknown

    def _call_delete(self, given):
        node = given[0]
        if node[0] == "key":
            return self._hash(node[1]).pop(self._key(node[2]), None)
        raise Unknown

    def _call_undef(self, given):
        if given:
            node = given[0]
            if node[0] in ("@", "@*"):
                self._array(node).clear()
            elif node[0] in ("%", "%*"):
                self._hash(node).clear()
            else:
                self.assign(node, None)
        return None

    def _call_shift(self, given, last: bool = False):
        node = given[0] if given else ("@", "_") if self.calls else ("@", "ARGV")
        array = self._array(node)
        return (array.pop() if last else array.pop(0)) if array else None

    def _call_pop(self, given):
        return self._call_shift(given, True)

    def _call_push(self, given, front: bool = False):
        array, values = self._array(given[0]), self._l_list((0, given[1:]))
        if len(array) + len(values) > MAX_ITEMS:
            raise Endless
        array[0 if front else len(array):0 if front else len(array)] = values
        return len(array)

    def _call_unshift(self, given):
        return self._call_push(given, True)

    def _many_splice(self, given, listed):
        array, rest = self._array(given[0]), self._l_list((0, given[1:]))
        at = int(number(rest[0])) if rest else 0
        at += len(array) if at < 0 else 0
        size = int(number(rest[1])) if len(rest) > 1 else len(array) - at
        size = max(0, size if size >= 0 else len(array) - at + size)
        taken = array[at:at + size]
        array[at:at + size] = rest[2:]
        return taken if listed else taken[-1] if taken else None

    def _many_keys(self, given, listed, which: int = 0):
        node = given[0]
        if node[0] in ("@", "@*"):
            array = self._array(node)
            found: list = list(array) if which else list(range(len(array)))
        else:
            table = self._hash(node if node[0] in ("%", "%*") else ("%*", node))
            found = list(table.values()) if which else list(table)
        return found if listed else len(found)

    def _many_values(self, given, listed):
        return self._many_keys(given, listed, 1)

    def _many_each(self, given, listed):
        table = self._hash(given[0])
        at = self.pos.get(id(table), 0)
        pairs = list(table.items())
        if at >= len(pairs):
            self.pos.pop(id(table), None)
            return [] if listed else None
        self.pos[id(table)] = at + 1
        return list(pairs[at]) if listed else pairs[at][0]

    def _many_reverse(self, given, listed):
        values = self._l_list((0, given)) if given else [self._get("_")]
        return values[::-1] if listed else "".join(text_of(v) for v in values)[::-1]

    def _many_split(self, given, listed):
        if not given:
            given = [("text", " ")]
        pattern = given[0]
        text = text_of(self.value(given[1])) if len(given) > 1 else text_of(self._get("_"))
        limit = int(number(self.value(given[2]))) if len(given) > 2 else 0
        separator = pattern if pattern[0] == "m" else text_of(self.value(pattern))
        found = self._split(separator, text, limit)
        return found if listed else len(found)

    def _split(self, separator, text: str, limit: int) -> list:
        if separator == " ":
            text = text.lstrip()
            separator = "m", None, r"\s+", ""
        elif isinstance(separator, str):
            separator = "m", None, separator, ""
        pattern, out, at, from_ = self._pattern(separator, separator[3]), [], 0, 0
        while text and at <= len(text) and (limit <= 0 or len(out) < limit - 1):
            match = self._search(pattern, text, at)
            if match is None or match.end() >= len(text) and match.end() == match.start():
                break
            self._charge()
            if match.end() == match.start():
                if match.start() == from_:
                    at = from_ + 1
                    if at > len(text):
                        break
                    match = self._search(pattern, text, at)
                    if match is None or match.start() >= len(text):
                        break
            if match.end() == 0:
                break
            if not (match.start() == 0 and match.end() == match.start()):
                out.append(text[from_:match.start()])
                out += match.groups()
            from_ = at = match.end()
        if text:
            out.append(text[from_:])
        while limit == 0 and out and out[-1] in ("", None):
            out.pop()
        return out

    def _call_chomp(self, given, only: str = "\n"):
        node = given[0] if given else ("$", "_")
        if node[0] == "assign":
            self.value(node)
            node = node[2]
            node = node[1][0] if node[0] == "my" else node
        if node[0] in ("@", "@*"):
            array = self._array(node)
            array[:] = [text_of(v).removesuffix("\n") for v in array]
            return len(array)
        text = text_of(self.value(node))
        shorter = text.removesuffix("\n") if only else text[:-1]
        if shorter != text:
            self.assign(node, shorter)
        return len(text) - len(shorter) if only else text[-1:]

    def _call_chop(self, given):
        return self._call_chomp(given, "")

    def _call_substr(self, given):
        text, at = text_of(self.value(given[0])), int(number(self.value(given[1])))
        size = int(number(self.value(given[2]))) if len(given) > 2 else len(text)
        at = max(0, at + len(text)) if at < 0 else at
        if at > len(text):
            return None
        end = min(len(text), at + size) if size >= 0 else len(text) + size
        if len(given) > 3:
            self.assign(given[0], text[:at] + text_of(self.value(given[3])) + text[max(at, end):])
        return text[at:max(at, end)]

    def _call_open(self, given):
        target = given[0]
        mode = text_of(self.value(given[1])) if len(given) > 1 else ""
        if len(given) > 2:
            path, mode = text_of(self.value(given[2])), re.sub(r":.*", "", mode).strip()
            if len(given) > 3:
                path = " ".join([path, *(shlex.quote(text_of(self.value(g))) for g in given[3:])])
        else:
            found = re.fullmatch(r"\s*(\+?[<>]{1,2}&?=?|\|)?\s*(.*?)\s*(\|)?\s*", mode, re.S)
            path, mode = found.group(2), found.group(1) or ("-|" if found.group(3) else "<")
        if len(given) > 2 and given[2][0] == "ref":
            raise Unknown  # a file in memory
        if mode.startswith((">&", "<&", ">>&")):
            handle = Handle("socket" if path.strip("=") not in ("STDOUT", "STDERR", "1", "2") else path.strip("="), ">")
            return self._opened(target, handle)
        if mode in ("-|", "|", "|-"):
            if mode == "-|":
                out, status = self._run(path, True)
                if status < 0:
                    return None
                return self._opened(target, Handle("pipe", "<", _bytes(out)))
            return self._opened(target, Handle("pipe", "|", path=path))
        mode = {"+>": ">", "+>>": ">>"}.get(mode, mode)
        handle = Handle("file", mode, path=path)
        if mode in ("<", "+<"):
            data = self._contents(path)
            if isinstance(data, str):
                if data == "EISDIR":
                    data = b""
                else:
                    self._errno(data)
                    return None
            handle.data = _bytes(data)
        elif mode in (">", ">>"):
            problem = self._store(path, "", mode == ">>")
            if problem:
                self._errno(problem)
                return None
            handle.append = True
        else:
            raise self._fault(f"Unknown open() mode '{mode}'")
        return self._opened(target, handle)

    def _opened(self, target, handle: Handle) -> int:
        if target[0] in ("text", "bare"):
            handle.name = target[1] if handle.name in ("file", "pipe") else handle.name
            self.handles[target[1]] = handle
        else:
            self.handles[f"#{len(self.handles)}"] = handle
            self.assign(target, Ref(handle))
        return 1

    def _call_close(self, given):
        return self._close(self._handle(self.value(given[0]))) if given else ""

    def _call_eof(self, given):
        handle = self._handle(self.value(given[0])) if given and given[0] != ("list", []) else self.handles.get("ARGV") or self.handles["STDIN"]
        return 1 if handle.at >= len(handle.data) else ""

    def _call_binmode(self, given):
        return 1

    def _call_select(self, given):
        if len(given) == 4:
            self._f_sleep(self.value(given[3]))
            return 0
        return "main::STDOUT"

    def _call_socket(self, given):
        self._opened(given[0], Handle("socket", "+<"))
        return 1

    def _call_connect(self, given):
        address = text_of(self.value(given[1]))
        if len(address) < 8:
            raise Unknown
        port, packed = struct.unpack("!H", _raw(address[2:4]))[0], address[4:8]
        problem = self._reach(self.names.get(packed) or ".".join(str(ord(c)) for c in packed), port)
        if problem:
            self._errno(problem)
            return ""
        return 1

    def _call_do(self, given):
        raise Unknown

    def _call_require(self, given):
        name = given[0][1] if given and given[0][0] in ("bare", "text") else ""
        if not name:
            raise Unknown
        if name in _MODULES:
            return 1
        path = name.replace("::", "/") + ("" if name.endswith((".pl", ".pm")) else ".pm")
        hint = f" (you may need to install the {name} module)" if path.endswith(".pm") else ""
        problem = self._fault(f"Can't locate {path} in @INC{hint} (@INC contains: {_INC})")
        problem.status = 2
        raise problem

    def _call_wantarray(self, given):
        return (1 if self.wants[-1] else 0) if self.wants else None

    # Those that take values.

    def _f_length(self, value=None):
        return None if value is None else len(text_of(value))

    def _f_lc(self, value=None):
        return re.sub(r"[A-Z]", lambda m: m.group().lower(), text_of(value))

    _f_fc = _f_lc

    def _f_uc(self, value=None):
        return re.sub(r"[a-z]", lambda m: m.group().upper(), text_of(value))

    def _f_ucfirst(self, value=None):
        return self._f_uc(text_of(value)[:1]) + text_of(value)[1:]

    def _f_lcfirst(self, value=None):
        return self._f_lc(text_of(value)[:1]) + text_of(value)[1:]

    def _f_ord(self, value=None):
        return ord(text_of(value)[:1] or "\0")

    def _f_chr(self, value=None):
        return chr(min(max(0, int(number(value))), 0x10FFFF))

    def _f_hex(self, value=None):
        return int(re.match(r"(?:0?[xX])?([\da-fA-F_]{0,16})", text_of(value)).group(1).replace("_", "") or "0", 16)

    def _f_oct(self, value=None):
        text = text_of(value).strip().replace("_", "")[:70]
        if re.match(r"0?x", text, re.I):
            return self._f_hex(text)
        if re.match(r"0?b", text, re.I):
            return int(re.match(r"0?[bB]([01]*)", text).group(1) or "0", 2)
        return int(re.match(r"[0-7]{0,22}", text).group() or "0", 8)

    def _f_int(self, value=None):
        amount = number(value)
        return int(amount) if type(amount) is int or math.isfinite(amount) else amount

    def _f_abs(self, value=None):
        return abs(number(value))

    def _f_sqrt(self, value=None):
        if number(value) < 0:
            raise self._fault(f"Can't take sqrt of {text_of(number(value))}")
        return _tidy(math.sqrt(number(value)))

    def _f_log(self, value=None):
        if number(value) <= 0:
            raise self._fault(f"Can't take log of {text_of(number(value))}")
        return _tidy(math.log(number(value)))

    def _f_exp(self, value=None):
        return _tidy(math.exp(min(700.0, number(value))))

    def _f_sin(self, value=None):
        return _tidy(math.sin(number(value)))

    def _f_cos(self, value=None):
        return _tidy(math.cos(number(value)))

    def _f_atan2(self, y=None, x=None):
        return _tidy(math.atan2(number(y), number(x)))

    def _f_rand(self, most=None):
        return self.random.random() * (number(most) or 1)

    def _f_srand(self, seed=None):
        self.random.seed(number(seed) if seed is not None else 0)
        return seed or 0

    def _f_quotemeta(self, value=None):
        return re.sub(r"(\W)", r"\\\1", text_of(value))

    def _f_join(self, between=None, *values):
        found = text_of(between).join(text_of(v) for v in values)
        if len(found) > MAX_TEXT:
            raise Endless
        return found

    def _f_sprintf(self, form=None, *values):
        return formatted(text_of(form), list(values))

    def _f_index(self, text=None, wanted=None, at=0):
        return text_of(text).find(text_of(wanted), max(0, int(number(at))))

    def _f_rindex(self, text=None, wanted=None, at=None):
        end = len(text_of(text)) if at is None else int(number(at)) + len(text_of(wanted))
        return text_of(text).rfind(text_of(wanted), 0, max(0, end))

    def _f_ref(self, value=None):
        return (value.blessed or value.kind) if isinstance(value, Ref) else ""

    def _f_bless(self, value=None, name="main"):
        value.blessed = text_of(name)
        return value

    def _f_die(self, *values):
        if len(values) == 1 and isinstance(values[0], Ref):
            raise Died(values[0])
        message = "".join(text_of(v) for v in values) or "Died"
        problem = Died(message if message.endswith("\n") else message + self._where())
        code = self.top.names["$!"].v
        problem.status = _ERRNO[code][0] if code in _ERRNO else (int(number(self.top.names["$?"].v)) >> 8) & 255
        raise problem

    _f_croak = _f_confess = _f_die

    def _f_warn(self, *values):
        message = "".join(text_of(v) for v in values) or "Warning: something's wrong"
        self._complain(_shown(message if message.endswith("\n") else message + self._where()))
        return 1

    _f_carp = _f_warn

    def _f_exit(self, status=0):
        raise _Exit(int(number(status)) & 0xFF)

    def _f_time(self):
        return int(self.host.now())

    def _many_localtime(self, given, listed):
        moment = time.gmtime(number(self.value(given[0])) if given else self.host.now())
        if not listed:
            return time.strftime("%a %b ", moment) + f"{moment.tm_mday:2d}" + time.strftime(" %H:%M:%S %Y", moment)
        return [moment.tm_sec, moment.tm_min, moment.tm_hour, moment.tm_mday, moment.tm_mon - 1, moment.tm_year - 1900,
                (moment.tm_wday + 1) % 7, moment.tm_yday - 1, 0]

    _many_gmtime = _many_localtime

    def _f_strftime(self, form=None, *parts):
        sec, minute, hour, day, month, year = (int(number(p)) for p in parts[:6])
        moment = time.gmtime(__import__("calendar").timegm((year + 1900, month + 1, day, hour, minute, sec)))
        return time.strftime(text_of(form)[:256], moment)

    def _f_sleep(self, seconds=None):
        amount = float(number(seconds))
        if amount > 0 and not self._ask("sleep", min(amount, 86400.0)):
            raise Endless
        return int(amount)

    def _f_usleep(self, amount=None):
        return self._f_sleep(number(amount) / 1e6)

    def _command(self, values) -> str:
        return text_of(values[0]) if len(values) == 1 else " ".join(shlex.quote(text_of(v)) for v in values)

    def _f_system(self, *values):
        command = self._command(values)
        if _SHELL.fullmatch(command):
            raise _Becomes(_SHELL.fullmatch(command).group(1))
        text, status = self._run(command, False)
        self._say(text or "")
        self.top.names["$?"].v = status << 8 if status >= 0 else -1
        return self.top.names["$?"].v

    def _f_exec(self, *values):
        command = self._command(values)
        if _SHELL.fullmatch(command):
            raise _Becomes(_SHELL.fullmatch(command).group(1))
        text, status = self._run(command, False)
        if status < 0:
            return ""
        self._say(text or "")
        raise _Exit(status)

    def _f_fork(self):
        """The child is the one worth following: it is what does the work."""
        self.detached = True
        return 0

    def _f_setsid(self):
        return self.host.pid

    def _f_wait(self):
        return -1

    def _f_waitpid(self, *_values):
        return -1

    def _f_alarm(self, *_values):
        return 0

    def _f_umask(self, *_values):
        return 18

    def _f_getppid(self):
        return self.host.ppid or max(1, self.host.pid - 7)

    def _f_kill(self, signal=None, *pids):
        name = text_of(signal).removeprefix("SIG").removeprefix("-")
        for pid in pids:
            self._run(f"kill -{shlex.quote(name)} {int(number(pid))} 2>/dev/null", True)
        return len(pids)

    def _f_unlink(self, *paths):
        count = 0
        for path in paths:
            if self.host.kind(self._path(text_of(path))) == "file":
                count += self._shelled(f"rm -f -- {shlex.quote(text_of(path))}") == 1
            else:
                self._errno("EISDIR" if self.host.kind(self._path(text_of(path))) else "ENOENT")
        return count

    def _shelled(self, command: str) -> int:
        """Whether a file tool did as asked; its complaint becomes ``$!``."""
        _out, errors, status = self._ask("command", _shown(command), None, True)
        if status:
            self._errno(next((code for code, (_n, text) in _ERRNO.items() if text.encode() in errors), "ENOENT"))
        return 1 if status == 0 else ""

    def _f_mkdir(self, path=None, _mode=None):
        if self.host.kind(self._path(text_of(path))):
            self._errno("EEXIST")
            return ""
        return self._shelled(f"mkdir -- {shlex.quote(text_of(path))}")

    def _f_make_path(self, *paths):
        return sum(1 for path in paths if not isinstance(path, Ref) and self._shelled(f"mkdir -p -- {shlex.quote(text_of(path))}"))

    _f_mkpath = _f_make_path

    def _f_rmdir(self, path=None):
        return self._shelled(f"rmdir -- {shlex.quote(text_of(path))}")

    def _f_rename(self, old=None, new=None):
        return self._shelled(f"mv -f -- {shlex.quote(text_of(old))} {shlex.quote(text_of(new))}")

    _f_move = _f_rename

    def _f_copy(self, old=None, new=None):
        return self._shelled(f"cp -- {shlex.quote(text_of(old))} {shlex.quote(text_of(new))}")

    def _f_chmod(self, mode=None, *paths):
        return sum(1 for path in paths if self._shelled(f"chmod {int(number(mode)):o} -- {shlex.quote(text_of(path))}"))

    def _f_chdir(self, path=None):
        wanted = self._path(text_of(path) if path is not None else self.host.home)
        if self.host.kind(wanted) != "dir":
            self._errno("ENOENT")
            return ""
        self.cwd = wanted
        return 1

    def _many_glob(self, given, listed):
        out, _status = self._run(f"ls -d -- {text_of(self.value(given[0]))} 2>/dev/null", True)
        found = _bytes(out).split("\n")[:-1]
        return found if listed else found[0] if found else None

    def _call_opendir(self, given):
        path = self._path(text_of(self.value(given[1])))
        if self.host.kind(path) != "dir":
            self._errno("ENOENT")
            return ""
        names = [".", "..", *(_plain(n) for n in self.host.listdir(path))]
        return self._opened(given[0], Handle("dir", "<", "\0".join(names)))

    def _many_readdir(self, given, listed):
        handle = self._handle(self.value(given[0]))
        names = handle.data.split("\0")
        if listed:
            found, handle.lines = names[handle.lines:], len(names)
            return found
        handle.lines += 1
        return names[handle.lines - 1] if handle.lines <= len(names) else None

    def _f_closedir(self, *_values):
        return 1

    def _f_getcwd(self):
        return self.cwd

    _f_cwd = _f_getcwd

    def _f_hostname(self):
        return self.host.hostname

    def _many_getpwuid(self, given, listed):
        if int(number(self.value(given[0]))) != self.host.uid:
            raise Unknown
        return [self.host.user, "x", self.host.uid, self.host.uid, "", "", self.host.user, self.host.home, "/bin/bash"] if listed else self.host.user

    def _f_basename(self, path=None, *endings):
        name = posixpath.basename(text_of(path).rstrip("/"))
        for ending in endings:
            name = name.removesuffix(text_of(ending)) if name != text_of(ending) else name
        return name

    def _f_dirname(self, path=None):
        return posixpath.dirname(text_of(path).rstrip("/")) or ("/" if text_of(path).startswith("/") else ".")

    def _f_sum(self, *values):
        total: Any = None
        for value in values:
            total = self._reckon("+", total, value)
        return total

    def _f_sum0(self, *values):
        return self._f_sum(0, *values)

    def _f_max(self, *values):
        return max(map(number, values), default=None)

    def _f_min(self, *values):
        return min(map(number, values), default=None)

    def _many_uniq(self, given, listed):
        found = list({text_of(v): v for v in reversed(self._l_list((0, given)))}.values())[::-1]
        return found if listed else len(found)

    def _f_floor(self, value=None):
        return math.floor(number(value))

    def _f_ceil(self, value=None):
        return math.ceil(number(value))

    def _f_encode_base64(self, value=None, ending="\n"):
        text = base64.b64encode(_raw(text_of(value))).decode()
        return "".join(text[n:n + 76] + text_of(ending) for n in range(0, len(text), 76))

    def _f_decode_base64(self, value=None):
        text = re.sub(r"[^A-Za-z0-9+/]", "", text_of(value).split("=")[0])
        return _bytes(base64.b64decode(text[: len(text) - (len(text) % 4 == 1)] + "=" * (-len(text) % 4)))

    def _f_md5_hex(self, *values):
        return hashlib.md5(_raw("".join(text_of(v) for v in values)), usedforsecurity=False).hexdigest()

    def _f_sha1_hex(self, *values):
        return hashlib.sha1(_raw("".join(text_of(v) for v in values)), usedforsecurity=False).hexdigest()

    def _f_sha256_hex(self, *values):
        return hashlib.sha256(_raw("".join(text_of(v) for v in values))).hexdigest()

    # -- sockets by hand

    def _f_getprotobyname(self, name=None):
        return {"tcp": 6, "udp": 17, "icmp": 1}.get(text_of(name))

    def _f_inet_aton(self, name=None):
        text = text_of(name)
        parts = text.split(".")
        if len(parts) == 4 and all(p.isdecimal() and int(p) < 256 for p in parts):
            return "".join(chr(int(p)) for p in parts)
        if text == "localhost":
            return "\x7f\0\0\x01"
        packed = _bytes(hashlib.sha256(_raw(text)).digest()[:4])
        self.names[packed] = text
        return packed

    _f_gethostbyname = _f_inet_aton

    def _f_inet_ntoa(self, packed=None):
        return ".".join(str(ord(c)) for c in text_of(packed)[:4])

    def _f_sockaddr_in(self, port=None, address=None):
        return "\x02\0" + _bytes(struct.pack("!H", int(number(port)) & 0xFFFF)) + text_of(address)[:4].ljust(4, "\0") + "\0" * 8

    _f_pack_sockaddr_in = _f_sockaddr_in

    def _constant(value):  # noqa: N805 - makes the methods below
        return lambda self: value

    _f_PF_INET = _f_AF_INET = _constant(2)
    _f_SOCK_STREAM, _f_SOCK_DGRAM, _f_SOCK_RAW = _constant(1), _constant(2), _constant(3)
    _f_IPPROTO_TCP, _f_IPPROTO_UDP, _f_INADDR_ANY = _constant(6), _constant(17), _constant("\0\0\0\0")
    _f_SOL_SOCKET, _f_SO_REUSEADDR, _f_SOMAXCONN, _f_WNOHANG = _constant(1), _constant(2), _constant(4096), _constant(1)
    _f_LOCK_EX, _f_LOCK_NB = _constant(2), _constant(4)
    _f_O_RDONLY, _f_O_WRONLY, _f_O_RDWR, _f_O_CREAT = _constant(0), _constant(1), _constant(2), _constant(64)

    def _f_setsockopt(self, *_values):
        return 1

    _f_shutdown = _f_flock = _f_utime = _f_setsockopt

    def _call_send(self, given):
        return len(text_of(self.value(given[1]))) if len(given) > 1 else 0

    _call_syswrite = _call_send

    _PACKED = {"n": "!H", "N": "!I", "v": "<H", "V": "<I", "C": "B", "c": "b", "S": "<H", "s": "<h", "L": "<I", "l": "<i", "Q": "<Q",
               "q": "<q", "I": "<I", "i": "<i", "j": "<q", "J": "<Q", "d": "<d", "f": "<f"}

    def _f_pack(self, form=None, *values):
        rest, out = list(values), []
        for letter, count in re.findall(r"([a-zA-Z])\s*(\*|\d+)?", text_of(form)[:512]):
            if letter in "aAZHh":
                text = text_of(rest.pop(0)) if rest else ""
                if letter in "Hh":
                    size = len(text) if count == "*" else int(count or 1)
                    digits = re.sub(r"[^\da-fA-F]", "0", text)[:size].ljust(size + size % 2, "0")
                    out.append("".join(chr(int(digits[n:n + 2][::-1 if letter == "h" else 1], 16)) for n in range(0, len(digits), 2)))
                else:
                    size = len(text) + (letter == "Z") if count == "*" else min(int(count or 1), MAX_TEXT)
                    out.append(text[:size].ljust(size, " " if letter == "A" else "\0"))
            elif letter == "x":
                out.append("\0" * min(int(count or 1) if count != "*" else 0, 65536))
            elif letter in "UW":
                times = len(rest) if count == "*" else int(count or 1)
                out += [chr(int(number(rest.pop(0))) if rest else 0) for _ in range(min(times, MAX_ITEMS))]
            elif letter in self._PACKED:
                times = len(rest) if count == "*" else min(int(count or 1), MAX_ITEMS)
                shape = self._PACKED[letter]
                for _ in range(times):
                    value = number(rest.pop(0)) if rest else 0
                    bits = 8 * struct.calcsize(shape)
                    if letter not in "df":
                        value = int(value) % (1 << bits)
                        value -= (1 << bits) if shape[-1].islower() and value >= 1 << bits - 1 else 0
                    out.append(_bytes(struct.pack(shape, value)))
            else:
                raise Unknown
        return "".join(out)

    def _many_unpack(self, given, listed):
        form = text_of(self.value(given[0]))
        data, at, out = text_of(self.value(given[1])) if len(given) > 1 else text_of(self._get("_")), 0, []
        if "%" in form or "(" in form:
            raise Unknown
        for letter, count in re.findall(r"([a-zA-Z])\s*(\*|\d+)?", form[:512]):
            if letter in "aAZ":
                size = len(data) - at if count == "*" else int(count or 1)
                piece, at = data[at:at + size], at + size
                out.append(piece if letter == "a" else piece.rstrip(" \0\n") if letter == "A" else piece.split("\0")[0])
            elif letter in "Hh":
                size = 2 * (len(data) - at) if count == "*" else int(count or 1)
                piece = "".join(f"{ord(c):02x}"[::-1 if letter == "h" else 1] for c in data[at:at + (size + 1) // 2])
                out.append(piece[:size])
                at += (size + 1) // 2
            elif letter == "x":
                at += int(count or 1)
            elif letter in self._PACKED:
                size = struct.calcsize(self._PACKED[letter])
                times = (len(data) - at) // size if count == "*" else int(count or 1)
                for _ in range(min(times, MAX_ITEMS)):
                    if at + size > len(data):
                        break
                    out.append(struct.unpack(self._PACKED[letter], _raw(data[at:at + size]))[0])
                    at += size
            else:
                raise Unknown
        return out if listed else out[0] if out else None

    def _f_Dumper(self, *values):
        out = []
        for n, value in enumerate(values, 1):
            terse, indent = truth(self._get("Data::Dumper::Terse")), self._get("Data::Dumper::Indent")
            text = self._dumped(value, 0 if terse or indent is not None and number(indent) < 2 else 8)
            if indent is not None and number(indent) == 1:
                text = re.sub(r"(?m)^ +", lambda m: "  " * self._levels(text, m.start()), text)
            elif indent is not None and not truth(indent):
                text = re.sub(r"\n *", "", text)
            out.append(text + "\n" if terse else f"$VAR{n} = {text};" + ("" if indent is not None and not truth(indent) else "\n"))
        return "".join(out)

    @staticmethod
    def _levels(text: str, at: int) -> int:
        """How many brackets are open where a line of a dump begins."""
        plain = re.sub(r"'(?:\\.|[^'\\])*'", lambda m: " " * len(m.group()), text)
        closing = plain[at:].lstrip(" ")[:1] in ("]", "}")
        return sum(plain.count(c, 0, at) for c in "[{") - sum(plain.count(c, 0, at) for c in "]}") - closing

    def _dumped(self, value: Any, indent: int) -> str:
        self._charge()
        if indent > 400:
            raise Unknown
        pad = " " * (indent + 2)
        if isinstance(value, Ref) and isinstance(value.to, list):
            return "[" + ",".join(f"\n{pad}{self._dumped(v, indent + 2)}" for v in value.to) + ("\n" + " " * indent if value.to else "") + "]"
        if isinstance(value, Ref) and isinstance(value.to, dict):
            return "{" + ",".join(f"\n{pad}'{k}' => {self._dumped(v, indent + 4 + len(str(k)) + 4)}"
                                  for k, v in (sorted(value.to.items()) if truth(self._get("Data::Dumper::Sortkeys")) else value.to.items())) + (
                "\n" + " " * indent if value.to else "") + "}"
        if value is None:
            return "undef"
        if isinstance(value, Ref):
            raise Unknown
        text = text_of(value)
        if type(value) is not str and re.fullmatch(r"-?\d{1,9}", text):
            return text
        return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


# -- text as bytes -----------------------------------------------------------------

def _bytes(data: bytes) -> str:
    return data.decode("latin-1")


def _raw(text: str) -> bytes:
    try:
        return text.encode("latin-1")
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace")


def _plain(text: str) -> str:
    return _bytes(to_bytes(text))


def _shown(text: str) -> str:
    return to_text(_raw(text))


def _next_text(text: str) -> str:
    """``"az"++`` is ``"ba"`` and ``"Zz"++`` is ``"AAa"``."""
    chars, at = list(text), len(text) - 1
    while at >= 0:
        char = chars[at]
        if char not in "zZ9":
            chars[at] = chr(ord(char) + 1)
            return "".join(chars)
        chars[at] = {"z": "a", "Z": "A", "9": "0"}[char]
        at -= 1
    return {"a": "a", "A": "A", "0": "1"}[chars[0]] + "".join(chars)


def _spread(text: str) -> list[str]:
    """``a-z`` written out, for ``tr``."""
    chars: list[tuple[str, bool]] = []
    at = 0
    while at < len(text):
        if text[at] == "\\" and at + 1 < len(text):
            piece, at = _escape(text, at + 1)
            chars.append((piece, True))
        else:
            chars.append((text[at], False))
            at += 1
    out: list[str] = []
    n = 0
    while n < len(chars):
        if n + 2 < len(chars) and chars[n + 1] == ("-", False):
            out += [chr(c) for c in range(ord(chars[n][0]), min(ord(chars[n + 2][0]), ord(chars[n][0]) + 70_000) + 1)]
            n += 3
        else:
            out.append(chars[n][0])
            n += 1
    return out


# -- the command line -----------------------------------------------------------------

VERSION = "v5.30.0"


def switches(args: list[str]) -> tuple[Optional[str], dict, list[str], str]:
    """Read perl's own arguments: (code or None, switches, the rest, a complaint)."""
    code: list[str] = []
    found: dict = {"modules": []}
    at = 0
    while at < len(args):
        word = args[at]
        if word == "--":
            at += 1
            break
        if not word.startswith("-") or word == "-":
            break
        at += 1
        rest = word[1:]
        while rest:
            letter, rest = rest[0], rest[1:]
            if letter in "eE":
                if rest or at < len(args):
                    text = rest
                    if not rest:
                        text, at = args[at], at + 1
                    code.append(text)
                    found.update({"E": True} if letter == "E" else {})
                    rest = ""
                else:
                    return None, found, [], f"No code specified for -{letter}.\n"
            elif letter in "np":
                found["loop"] = "p" if letter == "p" or found.get("loop") == "p" else "n"
            elif letter == "l":
                found["l"] = True
                rest = rest.lstrip("01234567")
            elif letter == "a":
                found["a"], found["loop"] = True, found.get("loop") or "n"
            elif letter == "F":
                pattern = rest[1:-1] if len(rest) > 2 and rest[0] == rest[-1] and rest[0] in "/\"'" else rest
                found.update(F=pattern, a=True, loop=found.get("loop") or "n")
                rest = ""
            elif letter == "i":
                found["i"], rest = rest, ""
            elif letter == "0":
                digits = re.match(r"[0-7]*", rest).group()
                rest = rest[len(digits):]
                found["0"] = None if digits == "777" else "" if digits == "0" else chr(int(digits or "0", 8) & 255)
            elif letter in "mM":
                name = re.match(r"-?([\w:]+)", rest)
                if name is None:
                    return None, found, [], f"Missing argument to -{letter}\n"
                found["modules"].append(name.group(1))
                rest = ""
            elif letter == "c":
                found["check"] = True
            elif letter == "I":
                at += not rest
                rest = ""
            elif letter in "wWXTtuUsSx-":
                continue
            else:
                return None, found, [], f"Unrecognized switch: -{letter}{rest}  (-h will show valid options).\n"
    return ("\n".join(code) if code else None), found, args[at:], ""
