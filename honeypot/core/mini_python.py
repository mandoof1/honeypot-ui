"""The answers ``python3`` gives, worked out without running anything.

A visitor who types ``python3 -c 'print(6*7)'`` expects 42, and the tools
that drive a shell by language model test for an interpreter in just that
way. This walks the syntax tree of such a program and works out what the
common part of the language does: arithmetic, text, lists, loops, functions,
exceptions, and the few modules a visitor to a server reaches for.

The visitor's code is never handed to Python. Every operation is one this
module names: an attribute is looked up in a table, never on an object, and
an operation whose result could be large is measured before it is made.
What is not covered raises :class:`Unknown`, and the caller falls back to
reading the code for what it carries (see ``one_liners``).

What the program does to the host goes through a journal. A command, a
written file or a connection has to be carried out by the caller, some of
them after a wait, so the program stops there with :class:`Needs` and is run
again from the start with the answer in the journal, as awk is.
"""

from __future__ import annotations

import ast
import base64
import binascii
import hashlib
import json
import math
import operator
import posixpath
import random
import re
import stat
import string
import sys
import time
from typing import Any, Callable, NamedTuple, Optional

from honeypot.core.streams import err

MAX_STEPS = 400_000
MAX_TEXT = 1024 * 1024
MAX_BITS = 14_000
MAX_WIDTH = 4096
MAX_CALLS = 40

VERSION = "3.8.10"
BUILD = f"{VERSION} (default, Mar 18 2025, 20:04:55) \n[GCC 9.4.0]"
BANNER = f"Python {BUILD} on linux\nType \"help\", \"copyright\", \"credits\" or \"license\" for more information.\n"

#: Third-party modules a stock Ubuntu 20.04 server has, beside the library.
_INSTALLED = frozenset(
    "apport apt apt_pkg aptsources attr automat blinker certifi chardet click cloudinit colorama configobj cryptography "
    "dbus debconf debian distro distro_info entrypoints gi hamcrest httplib2 hyperlink idna importlib_metadata jinja2 "
    "jsonpatch jsonpointer jsonschema jwt keyring launchpadlib lsb_release markupsafe more_itertools nacl netifaces oauthlib "
    "OpenSSL pexpect pkg_resources ptyprocess pyasn1 pymacaroons pyparsing requests requests_unixsocket secretstorage serial "
    "service_identity setuptools simplejson six systemd twisted ufw urllib3 yaml zipp zope".split())
_GONE = frozenset("asynchat asyncore binhex distutils formatter imp macpath parser smtpd symbol".split())
#: Modules this knows something about.
KNOWN_MODULES = frozenset("base64 binascii getpass hashlib json math os os.path platform pty random requests shutil socket stat string "
                   "subprocess sys time urllib urllib.request".split())


USAGE = ("usage: python3 [option] ... [-c cmd | -m mod | file | -] [arg] ...\n"
         "Try `python -h' for more information.\n")


class Unknown(Exception):
    """Something this does not work out."""


class Endless(Exception):
    """The program has had its share of work; what it printed stands."""


class Needs(Exception):
    """The caller has to do something and run the program again.

    ``kind`` is ``command``, ``connect``, ``sleep``, ``fetch``, ``contents``, or ``saved`` or
    ``ran`` for what is then done with what a fetch brought.
    """

    def __init__(self, kind: str, *what: Any) -> None:
        super().__init__(kind)
        self.kind, self.what = kind, what


class Raised(Exception):
    """A Python exception, in the visitor's program."""

    def __init__(self, name: str, text: str = "", args: Optional[tuple] = None, value: Any = None) -> None:
        super().__init__(name, text)
        self.name, self.text, self.value = name, text, value
        self.arguments = (text,) if args is None and text else args or ()
        #: Where it was raised, innermost first: (line, function).
        self.frames: list[tuple[int, str]] = []


class _Exit(Exception):
    def __init__(self, status: Any) -> None:
        super().__init__(status)
        self.status = status


class _Shell(Exception):
    """The program becomes a shell: ``pty.spawn("/bin/bash")``."""


class _Break(Exception):
    pass


class _Continue(Exception):
    pass


class _Return(Exception):
    def __init__(self, value: Any) -> None:
        super().__init__()
        self.value = value


class Outcome(NamedTuple):
    text: str
    status: int
    #: The shell the program turned into, if it did.
    shell: Optional[str] = None
    #: ``exit()`` was called, which is what ends an interactive session.
    left: bool = False


class Host(NamedTuple):
    """What the program can ask about the machine, all of it emulated."""

    user: str
    uid: int
    home: str
    cwd: str
    pid: int
    environment: dict[str, str]
    hostname: str
    release: str
    version: str
    cores: int
    #: A file's bytes, or the errno name that says why not.
    read: Callable[[str], Any]
    #: "file", "dir" or "" for a path.
    kind: Callable[[str], str]
    listdir: Callable[[str], list[str]]
    #: Write (path, data, append); the errno name that says why not, or "".
    write: Callable[[str, bytes, bool], str]
    #: Whether a program of that name is there to be run.
    program: Callable[[str], bool]
    now: Callable[[], float] = time.time
    #: The shell it was started from.
    ppid: int = 0


class Replayed:
    """A program that is run again from the start each time it needs something.

    Whatever the host said or did is kept in a journal, in the order the
    program asked, and a later run is told the same. That has to hold for
    looking as well as for changing: a program that finds no file, makes it
    and starts a command must not find it on the next run.
    """

    #: How often it may change something or wait, and how often look.
    MAX_ASKED, MAX_LOOKS = 256, 4096
    #: How much of what it read is kept.
    MAX_KEPT = 16 * 1024 * 1024

    def _replay(self, host: Host, journal: list) -> None:
        self.journal, self.asked, self.looked, self._given = journal, 0, 0, host
        self._kept: dict[Any, Any] = {}
        self._weight = 0
        self.host = host._replace(
            read=lambda path: self._look(("read", path), lambda: host.read(path)),
            kind=lambda path: self._look(("kind", path), lambda: host.kind(path)),
            listdir=lambda path: self._look(("list", path), lambda: host.listdir(path)),
            program=lambda name: self._look(("program", name), lambda: host.program(name)),
            now=lambda: self._look(("now", ""), host.now),
            write=lambda path, data, append: self._once(lambda: host.write(path, data, append)))

    @property
    def changed(self) -> int:
        """How many things it has had done."""
        return self.asked - self.looked

    def _carry_on(self, other: "Replayed") -> None:
        """Take over where another part of the same program has got to."""
        self.journal, self.asked, self.looked = other.journal, other.asked, other.looked
        self._kept, self._weight = other._kept, other._weight

    def _count(self) -> None:
        self.asked += 1
        if self.changed > self.MAX_ASKED or self.looked > self.MAX_LOOKS:
            raise Endless

    def _ask(self, kind: str, *what: Any) -> Any:
        """The answer to something the caller has to do."""
        self._count()
        if self.asked > len(self.journal):
            raise Needs(kind, *what)
        found = self.journal[self.asked - 1]
        for part in found if isinstance(found, tuple) else (found,):
            if isinstance(part, (bytes, str)):
                self._weigh(len(part))
        return found

    def _weigh(self, size: int) -> None:
        self._weight += size
        if self._weight > self.MAX_KEPT:
            raise Endless

    def _once(self, act: Callable[[], Any]) -> Any:
        """Do something to the host the first time only."""
        self._count()
        if self.asked > len(self.journal):
            self.journal.append(act())
        return self.journal[self.asked - 1]

    def _look(self, what: Any, act: Callable[[], Any]) -> Any:
        self.looked += 1
        self._count()
        before = self._kept.get(what)
        if self.asked > len(self.journal):
            found = act()
            # The same file over and over is kept once.
            self.journal.append(before if found == before and type(found) is type(before) else found)
        found = self.journal[self.asked - 1]
        if isinstance(found, (bytes, list)) and found is not before:
            self._weigh(len(found) * (1 if isinstance(found, bytes) else 64))
            self._kept[what] = found
        return list(found) if isinstance(found, list) else found


# -- values that are not plain ---------------------------------------------------

class _Named:
    """Something with a name and a ``repr`` and nothing else."""

    def __init__(self, shown: str) -> None:
        self.shown = shown

    def __repr__(self) -> str:
        return self.shown


class _Module(_Named):
    def __init__(self, name: str) -> None:
        base = {"os.path": "posixpath", "urllib.request": "urllib/request"}.get(name, name)
        package = name in ("json", "urllib", "requests")
        where = "/usr/lib/python3/dist-packages" if name in _INSTALLED else "/usr/lib/python3.8"
        shown = (f"<module '{name}' (built-in)>" if name in ("sys", "time", "math")
                 else f"<module '{base.replace('/', '.')}' from '{where}/{base}{'/__init__' if package else ''}.py'>")
        super().__init__(shown)
        self.name = name


class _Native(_Named):
    """A function this module provides."""

    def __init__(self, name: str, call: Callable, kind: str = "built-in function") -> None:
        super().__init__(f"<class '{name}'>" if kind == "class" else f"<{kind} {name}>")
        self.name, self.call = name, call


class _Function(_Named):
    def __init__(self, name: str, node: Any, scope: "_Scope", defaults: list, keyword_defaults: dict) -> None:
        super().__init__(f"<function {name} at 0x7f{abs(hash(name)) % 0xffffffff:010x}>")
        self.name, self.node, self.scope = name, node, scope
        self.defaults, self.keyword_defaults = defaults, keyword_defaults


class _Error(_Named):
    """An exception class, and with arguments an exception."""

    def __init__(self, name: str, arguments: Optional[tuple] = None, text: Optional[str] = None) -> None:
        self.name, self.arguments, self.text = name, arguments, text
        super().__init__("")

    def __repr__(self) -> str:
        if self.arguments is None:
            return f"<class '{self.name}'>"
        inner = ", ".join(repr(a) for a in self.arguments)
        return f"{self.name}({inner})"

    def __str__(self) -> str:
        if self.arguments is None:
            return repr(self)
        if self.text is not None:
            return self.text
        return str(self.arguments[0]) if len(self.arguments) == 1 else str(self.arguments) if self.arguments else ""


class _Record(_Named):
    """An object with fixed attributes: a finished process, ``os.uname()``."""

    def __init__(self, shown: str, attributes: dict[str, Any], items: Optional[tuple] = None) -> None:
        super().__init__(shown)
        self.attributes, self.items = attributes, items


class _File(_Record):
    def __init__(self, path: str, mode: str, data: bytes = b"") -> None:
        shown = (f"<_io.BufferedReader name='{path}'>" if "b" in mode
                 else f"<_io.TextIOWrapper name='{path}' mode='{mode}' encoding='UTF-8'>")
        super().__init__(shown, {"name": path, "mode": mode})
        self.path, self.mode, self.data, self.at = path, mode, data, 0


class _Opaque(_Named):
    """What a fetch brought back, or a part of it.

    Nothing was fetched, so there is no content: it prints as nothing, as it
    does from ``curl``, but it is true, has a length, can be saved and can be
    run, so the program goes on to show what it wanted it for.
    """

    def __init__(self, url: str = "", size: int = 0) -> None:
        super().__init__("")
        self.url, self.size = url, size


#: What is known of an answer without having it.
_OF_AN_ANSWER = {"status_code": 200, "status": 200, "code": 200, "ok": True, "reason": "OK", "encoding": "utf-8", "is_redirect": False}


_PLAIN = (int, float, str, bytes, bool, type(None), list, tuple, dict, set, frozenset, range,
          type({}.keys()), type({}.values()), type({}.items()))
_PARENTS = {
    "FileNotFoundError": "OSError", "PermissionError": "OSError", "IsADirectoryError": "OSError",
    "NotADirectoryError": "OSError", "FileExistsError": "OSError", "ConnectionRefusedError": "ConnectionError",
    "ConnectionError": "OSError", "TimeoutError": "OSError", "socket.timeout": "OSError", "socket.gaierror": "OSError",
    "OSError": "Exception", "KeyError": "LookupError", "IndexError": "LookupError", "LookupError": "Exception",
    "ZeroDivisionError": "ArithmeticError", "OverflowError": "ArithmeticError", "ArithmeticError": "Exception",
    "UnicodeDecodeError": "ValueError", "UnicodeEncodeError": "ValueError", "ValueError": "Exception",
    "ModuleNotFoundError": "ImportError", "ImportError": "Exception", "NameError": "Exception",
    "UnboundLocalError": "NameError", "TypeError": "Exception", "AttributeError": "Exception", "EOFError": "Exception",
    "RecursionError": "RuntimeError", "NotImplementedError": "RuntimeError", "RuntimeError": "Exception",
    "AssertionError": "Exception", "StopIteration": "Exception", "SyntaxError": "Exception", "MemoryError": "Exception",
    "json.decoder.JSONDecodeError": "ValueError", "binascii.Error": "ValueError",
    "subprocess.CalledProcessError": "Exception", "urllib.error.URLError": "OSError",
    "Exception": "BaseException", "KeyboardInterrupt": "BaseException", "SystemExit": "BaseException", "BaseException": "",
}
_ERRNO = {
    "ENOENT": (2, "No such file or directory", "FileNotFoundError"), "EACCES": (13, "Permission denied", "PermissionError"),
    "EPERM": (1, "Operation not permitted", "PermissionError"), "EISDIR": (21, "Is a directory", "IsADirectoryError"),
    "ENOTDIR": (20, "Not a directory", "NotADirectoryError"), "EEXIST": (17, "File exists", "FileExistsError"),
    "EINVAL": (22, "Invalid argument", "OSError"), "ENOSPC": (28, "No space left on device", "OSError"), "ENAMETOOLONG": (36, "File name too long", "OSError"),
    "ECONNREFUSED": (111, "Connection refused", "ConnectionRefusedError"),
    "ETIMEDOUT": (110, "Connection timed out", "TimeoutError"), "EHOSTUNREACH": (113, "No route to host", "OSError"),
    "ENETUNREACH": (101, "Network is unreachable", "OSError"),
}


def _wide(number: str) -> bool:
    return len(number) > 4 or int(number) > MAX_WIDTH


def _os_error(code: str, path: Optional[str] = None) -> Raised:
    number, text, name = _ERRNO[code]
    shown = f"[Errno {number}] {text}" + (f": {path!r}" if path is not None else "")
    return Raised(name, shown, (number, text))


# -- which methods of plain values may be called ----------------------------------

_METHODS: dict[type, frozenset[str]] = {
    str: frozenset(
        "capitalize casefold count endswith find index isalnum isalpha isdecimal isdigit isidentifier islower isnumeric "
        "isprintable isspace istitle isupper join lower lstrip partition replace rfind rindex rpartition rsplit rstrip "
        "split splitlines startswith strip swapcase title upper center ljust rjust zfill encode".split()),
    bytes: frozenset("count decode endswith find hex index join lower lstrip partition replace rfind rpartition rsplit "
                     "rstrip split splitlines startswith strip upper".split()),
    list: frozenset("append clear copy count extend index insert pop remove reverse".split()),
    tuple: frozenset({"count", "index"}),
    dict: frozenset("clear copy get items keys pop popitem setdefault update values".split()),
    set: frozenset("add clear copy difference discard intersection isdisjoint issubset issuperset pop remove "
                   "symmetric_difference union update".split()),
    int: frozenset({"bit_length"}), float: frozenset({"is_integer"}), bool: frozenset(), range: frozenset({"count", "index"}),
}
_CODECS = frozenset({"utf-8", "utf8", "ascii", "latin-1", "latin1", "iso-8859-1", "utf-16", "utf-16le", "utf-16-le", "cp1252"})
_BINARY = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Pow: operator.pow, ast.LShift: operator.lshift,
    ast.RShift: operator.rshift, ast.BitOr: operator.or_, ast.BitAnd: operator.and_, ast.BitXor: operator.xor,
}
_COMPARE = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt,
    ast.GtE: operator.ge, ast.Is: operator.is_, ast.IsNot: operator.is_not,
    ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b,
}
_NATIVE_ERRORS = (ArithmeticError, AttributeError, LookupError, TypeError, ValueError, RuntimeError)


class _Scope:
    __slots__ = ("names", "outer", "shared")

    def __init__(self, outer: Optional["_Scope"] = None) -> None:
        self.names: dict[str, Any] = {}
        self.outer = outer
        #: Names declared ``global`` or ``nonlocal`` and whose they are.
        self.shared: dict[str, "_Scope"] = {}


class Python(Replayed):
    """One program, run once with the answers there are so far."""

    def __init__(
        self, host: Host, journal: list, *, arguments: Optional[list[str]] = None, stdin: Optional[bytes] = None,
        filename: str = "<string>", seed: int = 0,
    ) -> None:
        self._replay(host, journal)
        self.filename = filename
        self.arguments = arguments or [""]
        self.stdin = _File("<stdin>", "r", stdin or b"")
        self.interactive = stdin is None
        self.out: list[str] = []
        #: Standard output is a terminal; what came before this is out already.
        self.terminal, self.flushed = True, 0
        #: It was still going when its share of work ran out.
        self.endless = False
        self.held: list[str] = []
        self.size = 0
        self.steps = 0
        self.calls = ["<module>"]
        self.source: list[str] = []
        self.random = random.Random(seed)
        self.cwd = host.cwd
        self.top = _Scope()
        self.top.names["__name__"] = "__main__"
        self.builtins = self._builtins()
        self.echo = False
        self.slept = 0.0

    # -- running -----------------------------------------------------------

    def run(self, code: str) -> Outcome:
        """Run a whole program. Raises :class:`Unknown` and :class:`Needs`."""
        self.source = code.split("\n")
        try:
            tree = self.parse(code)
        except SyntaxError as problem:
            return Outcome(err(syntax_error(code, problem, self.filename)), 1)
        status, shell, left = self.perform(tree)
        return Outcome("".join(self.out + self.held), status, shell, left)

    @staticmethod
    def parse(code: str, mode: str = "exec"):
        try:
            return ast.parse(code, mode=mode, feature_version=(3, 8))
        except (ValueError, RecursionError, MemoryError) as problem:
            if isinstance(problem, SyntaxError):
                raise
            raise Unknown from None

    def perform(self, tree: ast.Module) -> tuple[int, Optional[str], bool]:
        try:
            self._block(tree.body, self.top)
        except Raised as problem:
            self._aside("".join(self.held) + err(self.traceback(problem)))
            self.held.clear()
            return 1, None, False
        except _Exit as leaving:
            status = leaving.status
            if status is None or isinstance(status, int):
                return int(status or 0) & 0xFF, None, True
            self._aside(err(f"{status}\n"))
            return 1, None, True
        except _Shell as shell:
            return 0, str(shell), False
        except Endless:
            self.endless = True
            return 130, None, False
        except RecursionError:
            raise Unknown from None
        return 0, None, False

    def traceback(self, problem: Raised) -> str:
        lines = ["Traceback (most recent call last):\n"]
        frames = list(reversed(problem.frames)) or [(1, "<module>")]
        for number, function in frames[:20]:
            lines.append(f'  File "{self.filename}", line {number}, in {function}\n')
            if not self.filename.startswith("<") and 0 < number <= len(self.source):
                lines.append(f"    {self.source[number - 1].strip()}\n")
        return "".join(lines) + f"{problem.name}{': ' if problem.text else ''}{problem.text}\n"

    def _emit(self, text: str) -> None:
        self.size += len(text)
        self.out.append(text)
        if self.size > MAX_TEXT:
            raise Endless

    def _aside(self, text: str) -> None:
        """What does not go through the program's own buffer: its errors, and
        what the commands it starts print. On a pipe that comes out ahead of
        everything ``print`` has said; on a terminal, of an unfinished line."""
        at = len(self.out)
        while at > self.flushed and not (self.terminal and self.out[at - 1].endswith("\n")):
            at -= 1
        self.size += len(text)
        self.out.insert(at, text)
        self.flushed = at + 1
        if self.size > MAX_TEXT:
            raise Endless

    def _charge(self, steps: int = 1) -> None:
        self.steps += steps
        if self.steps > MAX_STEPS:
            raise Endless

    # -- statements --------------------------------------------------------

    def _block(self, body: list[ast.stmt], scope: _Scope) -> None:
        for statement in body:
            self._charge()
            method = getattr(self, "_s_" + type(statement).__name__, None)
            if method is None:
                raise Unknown
            try:
                method(statement, scope)
            except Raised as problem:
                if len(problem.frames) < len(self.calls) and not getattr(problem, "placed", False):
                    problem.frames.append((statement.lineno, self.calls[-1]))
                    problem.placed = True
                raise
            except _NATIVE_ERRORS as problem:
                raised = self._translated(problem)
                raised.frames.append((statement.lineno, self.calls[-1]))
                raised.placed = True
                raise raised from None

    @staticmethod
    def _translated(problem: Exception) -> Raised:
        text = repr(problem.args[0]) if isinstance(problem, KeyError) and problem.args else str(problem)
        if "honeypot" in text or "_Native" in text or "_Named" in text or "_Opaque" in text or "_Record" in text:
            raise Unknown
        return Raised(type(problem).__name__, text)

    def _s_Expr(self, node, scope) -> None:
        value = self._value(node.value, scope)
        if self.echo and len(self.calls) == 1 and value is not None:
            self._emit(self._shown(value, repr) + "\n")

    def _s_Pass(self, node, scope) -> None:
        pass

    def _s_Assign(self, node, scope) -> None:
        value = self._value(node.value, scope)
        for target in node.targets:
            self._assign(target, value, scope)

    def _s_AnnAssign(self, node, scope) -> None:
        if node.value is not None:
            self._assign(node.target, self._value(node.value, scope), scope)

    def _s_AugAssign(self, node, scope) -> None:
        old = self._value(node.target, scope)
        value = self._value(node.value, scope)
        if isinstance(old, list) and isinstance(node.op, ast.Add):
            old.extend(self._items(value))
            return
        self._assign(node.target, self._binary(node.op, old, value), scope)

    def _s_If(self, node, scope) -> None:
        self._block(node.body if self._truth(self._value(node.test, scope)) else node.orelse, scope)

    def _s_While(self, node, scope) -> None:
        while self._truth(self._value(node.test, scope)):
            self._charge()
            try:
                self._block(node.body, scope)
            except _Break:
                return
            except _Continue:
                continue
        self._block(node.orelse, scope)

    def _s_For(self, node, scope) -> None:
        for item in self._each(self._value(node.iter, scope)):
            self._charge()
            self._assign(node.target, item, scope)
            try:
                self._block(node.body, scope)
            except _Break:
                return
            except _Continue:
                continue
        self._block(node.orelse, scope)

    def _s_Break(self, node, scope) -> None:
        raise _Break

    def _s_Continue(self, node, scope) -> None:
        raise _Continue

    def _s_Return(self, node, scope) -> None:
        raise _Return(None if node.value is None else self._value(node.value, scope))

    def _s_Delete(self, node, scope) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                if scope.names.pop(target.id, scope) is scope:
                    raise Raised("NameError", f"name '{target.id}' is not defined")
            elif isinstance(target, ast.Subscript):
                holder = self._value(target.value, scope)
                if not isinstance(holder, (dict, list)):
                    raise Unknown
                del holder[self._index(target.slice, scope)]
            else:
                raise Unknown

    def _s_Global(self, node, scope) -> None:
        for name in node.names:
            scope.shared[name] = self.top

    def _s_Nonlocal(self, node, scope) -> None:
        for name in node.names:
            outer = scope.outer
            while outer is not None and name not in outer.names:
                outer = outer.outer
            scope.shared[name] = outer or self.top

    def _s_Assert(self, node, scope) -> None:
        if not self._truth(self._value(node.test, scope)):
            text = "" if node.msg is None else self._shown(self._value(node.msg, scope), str)
            raise Raised("AssertionError", text)

    def _s_Import(self, node, scope) -> None:
        for alias in node.names:
            self._module(alias.name)
            first = alias.name.partition(".")[0]
            scope.names[alias.asname or first] = _Module(alias.name if alias.asname else first)

    def _s_ImportFrom(self, node, scope) -> None:
        if node.level or node.module is None:
            raise Raised("ImportError", "attempted relative import with no known parent package")
        self._module(node.module)
        for alias in node.names:
            if alias.name == "*":
                if node.module not in KNOWN_MODULES:
                    raise Unknown
                raise Unknown
            whole = f"{node.module}.{alias.name}"
            scope.names[alias.asname or alias.name] = (
                _Module(whole) if whole in KNOWN_MODULES else self._attribute(_Module(node.module), alias.name))

    def _module(self, name: str) -> None:
        first = name.partition(".")[0]
        if first not in sys.stdlib_module_names and first not in _GONE and first not in _INSTALLED:
            raise Raised("ModuleNotFoundError", f"No module named '{first}'")

    def _s_FunctionDef(self, node, scope) -> None:
        if node.decorator_list or any(isinstance(n, (ast.Yield, ast.YieldFrom, ast.Await)) for n in ast.walk(node)):
            raise Unknown
        scope.names[node.name] = self._function(node.name, node, scope)

    def _function(self, name: str, node, scope) -> _Function:
        return _Function(
            name, node, scope, [self._value(d, scope) for d in node.args.defaults],
            {a.arg: self._value(d, scope) for a, d in zip(node.args.kwonlyargs, node.args.kw_defaults) if d is not None})

    def _s_Raise(self, node, scope) -> None:
        if node.exc is None:
            raise Unknown
        value = self._value(node.exc, scope)
        if not isinstance(value, _Error):
            raise Raised("TypeError", "exceptions must derive from BaseException")
        if value.name == "SystemExit":
            raise _Exit((value.arguments or (None,))[0])
        raise Raised(value.name, str(value) if value.arguments is not None else "", value.arguments)

    def _s_Try(self, node, scope) -> None:
        depth = len(self.calls)
        try:
            try:
                self._block(node.body, scope)
            except Raised as problem:
                del self.calls[depth:]
                for handler in node.handlers:
                    if handler.type is None or self._catches(self._value(handler.type, scope), problem.name):
                        if handler.name:
                            scope.names[handler.name] = _Error(problem.name, tuple(problem.arguments), problem.text)
                        self._block(handler.body, scope)
                        break
                else:
                    raise
            except _Exit as leaving:
                for handler in node.handlers:
                    if handler.type is None or self._catches(self._value(handler.type, scope), "SystemExit"):
                        if handler.name:
                            scope.names[handler.name] = _Error("SystemExit", (leaving.status,))
                        self._block(handler.body, scope)
                        break
                else:
                    raise
            else:
                self._block(node.orelse, scope)
        finally:
            if not isinstance(sys.exc_info()[1], (Needs, Endless, Unknown)):
                self._block(node.finalbody, scope)

    @staticmethod
    def _catches(kind: Any, name: str) -> bool:
        kinds = kind if isinstance(kind, tuple) else (kind,)
        if not all(isinstance(k, _Error) for k in kinds):
            raise Unknown
        wanted = {"OSError" if k.name in ("IOError", "EnvironmentError", "socket.error") else k.name for k in kinds}
        while name:
            if name in wanted:
                return True
            name = _PARENTS.get(name, "Exception")
        return False

    def _s_With(self, node, scope) -> None:
        for item in node.items:
            value = self._value(item.context_expr, scope)
            if not isinstance(value, (_File, _Opaque)) and not (isinstance(value, _Record) and "connect" in value.attributes):
                raise Unknown
            if item.optional_vars is not None:
                self._assign(item.optional_vars, value, scope)
        self._block(node.body, scope)

    def _assign(self, target: ast.expr, value: Any, scope: _Scope) -> None:
        if isinstance(target, ast.Name):
            scope.shared.get(target.id, scope).names[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            items, starred = self._items(value), [i for i, t in enumerate(target.elts) if isinstance(t, ast.Starred)]
            if starred:
                before, after = starred[0], len(target.elts) - starred[0] - 1
                if len(items) < before + after:
                    raise Raised("ValueError", f"not enough values to unpack (expected at least {before + after}, got {len(items)})")
                end = len(items) - after
                items = [*items[:before], items[before:end], *items[end:]]
            if len(items) > len(target.elts):
                raise Raised("ValueError", f"too many values to unpack (expected {len(target.elts)})")
            if len(items) < len(target.elts):
                raise Raised("ValueError", f"not enough values to unpack (expected {len(target.elts)}, got {len(items)})")
            for inner, item in zip(target.elts, items):
                self._assign(inner.value if isinstance(inner, ast.Starred) else inner, item, scope)
        elif isinstance(target, ast.Subscript):
            holder = self._value(target.value, scope)
            index = self._index(target.slice, scope)
            if not isinstance(holder, (list, dict)):
                if isinstance(holder, (str, tuple, bytes, range)):
                    raise Raised("TypeError", f"'{type(holder).__name__}' object does not support item assignment")
                raise Unknown
            self._weigh(index)
            holder[index] = self._items(value) if isinstance(index, slice) else value
        else:
            raise Unknown

    # -- expressions -------------------------------------------------------

    def _value(self, node: ast.expr, scope: _Scope) -> Any:
        self._charge()
        method = getattr(self, "_x_" + type(node).__name__, None)
        if method is None:
            raise Unknown
        return method(node, scope)

    def _x_Constant(self, node, scope):
        if isinstance(node.value, (complex, type(...))):
            raise Unknown
        return node.value

    def _x_Name(self, node, scope):
        name = node.id
        at: Optional[_Scope] = scope.shared.get(name, scope)
        while at is not None:
            if name in at.names:
                return at.names[name]
            at = at.outer
        if name in self.builtins:
            return self.builtins[name]
        known = name if name in _PARENTS else {"IOError": "OSError", "EnvironmentError": "OSError"}.get(name)
        if known and "." not in known:
            return _Error(known)
        if name in _PYTHON_NAMES:
            raise Unknown
        raise Raised("NameError", f"name '{name}' is not defined")

    def _x_Tuple(self, node, scope):
        return tuple(self._several(node.elts, scope))

    def _x_List(self, node, scope):
        return self._several(node.elts, scope)

    def _x_Set(self, node, scope):
        return self._as_set(self._several(node.elts, scope))

    def _as_set(self, items: list) -> set:
        self._weigh(*items)
        return set(items)

    def _several(self, nodes, scope) -> list:
        out = []
        for node in nodes:
            if isinstance(node, ast.Starred):
                out.extend(self._items(self._value(node.value, scope)))
            else:
                out.append(self._value(node, scope))
        return out

    def _x_Dict(self, node, scope):
        out = {}
        for key, value in zip(node.keys, node.values):
            if key is None:
                more = self._value(value, scope)
                if not isinstance(more, dict):
                    raise Unknown
                out.update(more)
            else:
                held = self._value(key, scope)
                self._weigh(held)
                out[held] = self._value(value, scope)
        return out

    def _x_IfExp(self, node, scope):
        return self._value(node.body if self._truth(self._value(node.test, scope)) else node.orelse, scope)

    def _x_BoolOp(self, node, scope):
        value = None
        for part in node.values:
            value = self._value(part, scope)
            if self._truth(value) != isinstance(node.op, ast.And):
                break
        return value

    def _x_UnaryOp(self, node, scope):
        value = self._value(node.operand, scope)
        if isinstance(node.op, ast.Not):
            return not self._truth(value)
        self._plain(value)
        return {ast.USub: operator.neg, ast.UAdd: operator.pos, ast.Invert: operator.invert}[type(node.op)](value)

    def _x_BinOp(self, node, scope):
        return self._binary(node.op, self._value(node.left, scope), self._value(node.right, scope))

    def _binary(self, kind: ast.operator, a: Any, b: Any) -> Any:
        self._plain(a, b)
        if isinstance(kind, ast.Mult):
            for held, times in ((a, b), (b, a)):
                if isinstance(held, (str, bytes, list, tuple)) and isinstance(times, int):
                    self._room(len(held) * max(0, times), isinstance(held, (str, bytes)))
            if isinstance(a, int) and isinstance(b, int) and a.bit_length() + b.bit_length() > MAX_BITS:
                raise Unknown
        elif isinstance(kind, ast.Pow) and isinstance(a, int) and isinstance(b, int):
            if b > 0 and a.bit_length() * b > MAX_BITS:
                raise Unknown
        elif isinstance(kind, ast.LShift) and isinstance(a, int) and isinstance(b, int) and a.bit_length() + b > MAX_BITS:
            raise Unknown
        elif isinstance(kind, ast.Add) and isinstance(a, (str, bytes, list, tuple)) and isinstance(b, type(a)):
            self._room(len(a) + len(b), isinstance(a, (str, bytes)))
        elif isinstance(kind, ast.Mod) and isinstance(a, (str, bytes)):
            return self._percent(a, b)
        try:
            value = _BINARY[type(kind)](a, b)
        except KeyError:
            raise Unknown from None
        if isinstance(value, complex):
            raise Unknown
        return value

    def _percent(self, form, values):
        text = form if isinstance(form, str) else form.decode("latin-1")
        if "*" in text or any(_wide(n) for n in re.findall(r"%[^a-zA-Z%]*?(\d+)", text)):
            raise Unknown
        self._weigh(values)
        self._room(len(text) + sum(len(str(v)) for v in (values if isinstance(values, tuple) else (values,))), True)
        return form % values

    def _room(self, size: int, text: bool) -> None:
        """Before something of ``size`` characters or elements is made."""
        if size > (MAX_TEXT if text else MAX_STEPS):
            raise Unknown
        self._charge(size >> 6 if text else size)

    @staticmethod
    def _plain(*values: Any) -> None:
        if not all(isinstance(v, _PLAIN) for v in values):
            raise Unknown

    def _weigh(self, *values: Any) -> None:
        """Charge for everything inside ``values``, before all of it is visited.

        ``a = [a, a]`` a hundred times over is a hundred small lists, and
        more than any machine could print or compare.
        """
        waiting = [v for v in values if isinstance(v, (list, tuple, dict, set, frozenset))]
        while waiting:
            held = waiting.pop()
            self._charge(len(held))
            inside = (*held.keys(), *held.values()) if isinstance(held, dict) else held
            waiting.extend(v for v in inside if isinstance(v, (list, tuple, dict, set, frozenset)))

    def _x_Compare(self, node, scope):
        left = self._value(node.left, scope)
        for kind, right_node in zip(node.ops, node.comparators):
            right = self._value(right_node, scope)
            if isinstance(left, _Opaque) or isinstance(right, _Opaque):
                if isinstance(kind, (ast.Eq, ast.In, ast.Is)):
                    return False
                left = right
                continue
            if not isinstance(kind, (ast.Is, ast.IsNot)):
                self._weigh(left, right)
            if isinstance(kind, (ast.In, ast.NotIn)):
                if isinstance(right, _Record) or isinstance(right, range) and not isinstance(left, int):
                    raise Unknown
                self._charge(len(right) >> 6 if isinstance(right, _PLAIN) and hasattr(right, "__len__") else 0)
            if not _COMPARE[type(kind)](left, right):
                return False
            left = right
        return True

    def _truth(self, value: Any) -> bool:
        return bool(value) if isinstance(value, _PLAIN) else True

    def _x_JoinedStr(self, node, scope):
        return self._text("".join(self._value(part, scope) for part in node.values))

    def _x_FormattedValue(self, node, scope):
        value = self._value(node.value, scope)
        if node.conversion != -1:
            value = {"s": str, "r": repr, "a": ascii}[chr(node.conversion)](self._shown(value, lambda v: v))
        return self._format(value, "" if node.format_spec is None else self._value(node.format_spec, scope))

    def _format(self, value: Any, spec: str) -> str:
        if any(_wide(n) for n in re.findall(r"\d+", spec)):
            raise Unknown
        if not spec:
            return self._shown(value, str)
        if not isinstance(value, (int, float, str)):
            raise Raised("TypeError", f"unsupported format string passed to {type(value).__name__}.__format__")
        return self._text(format(value, spec))

    def _text(self, text: str) -> str:
        self._room(len(text), True)
        return text

    def _shown(self, value: Any, how: Callable) -> Any:
        if isinstance(value, _Opaque):
            return ""
        self._weigh(value)
        return how(value)

    def _x_Subscript(self, node, scope):
        holder = self._value(node.value, scope)
        index = self._index(node.slice, scope)
        if isinstance(holder, _Record) and holder.items is not None:
            return holder.items[index]
        if isinstance(holder, _Opaque):
            return holder
        self._plain(holder)
        self._weigh(index)
        if isinstance(holder, (list, str, bytes, tuple)) and isinstance(index, slice):
            self._room(len(holder), not isinstance(holder, (list, tuple)))
        return holder[index]

    def _index(self, node, scope):
        if isinstance(node, ast.Slice):
            parts = [None if p is None else self._value(p, scope) for p in (node.lower, node.upper, node.step)]
            return slice(*parts)
        return self._value(node, scope)

    def _x_Lambda(self, node, scope):
        return self._function("<lambda>", node, scope)

    def _x_NamedExpr(self, node, scope):
        value = self._value(node.value, scope)
        self._assign(node.target, value, scope)
        return value

    def _comprehended(self, node, scope, make: Callable[[_Scope], None]) -> None:
        inner = _Scope(scope)

        def each(position: int) -> None:
            if position == len(node.generators):
                self._charge()
                make(inner)
                return
            part = node.generators[position]
            if part.is_async:
                raise Unknown
            for item in self._each(self._value(part.iter, inner)):
                self._charge()
                self._assign(part.target, item, inner)
                if all(self._truth(self._value(test, inner)) for test in part.ifs):
                    each(position + 1)

        each(0)

    def _x_ListComp(self, node, scope):
        out: list = []
        self._comprehended(node, scope, lambda inner: out.append(self._value(node.elt, inner)))
        return out

    _x_GeneratorExp = _x_ListComp

    def _x_SetComp(self, node, scope):
        return self._as_set(self._x_ListComp(node, scope))

    def _x_DictComp(self, node, scope):
        out: dict = {}

        def add(inner: _Scope) -> None:
            key = self._value(node.key, inner)
            self._weigh(key)
            out[key] = self._value(node.value, inner)

        self._comprehended(node, scope, add)
        return out

    def _each(self, value: Any):
        """What a loop over ``value`` goes through."""
        if isinstance(value, _File):
            return self._lines(value)
        if isinstance(value, _Opaque):
            return ()
        if isinstance(value, _Record) and value.items is not None:
            return value.items
        if not isinstance(value, _PLAIN):
            raise Unknown
        return iter(value)

    def _items(self, value: Any) -> list:
        out = []
        for item in self._each(value):
            self._charge()
            out.append(item)
        return out

    # -- calls -------------------------------------------------------------

    def _x_Call(self, node, scope):
        function = self._value(node.func, scope)
        arguments = self._several(node.args, scope)
        named = {}
        for keyword in node.keywords:
            value = self._value(keyword.value, scope)
            if keyword.arg is None:
                if not isinstance(value, dict):
                    raise Unknown
                named.update(value)
            else:
                named[keyword.arg] = value
        return self._call(function, arguments, named)

    def _call(self, function: Any, arguments: list, named: Optional[dict] = None) -> Any:
        named = named or {}
        if isinstance(function, _Native):
            try:
                return function.call(*arguments, **named)
            except TypeError as problem:
                if "()" in str(problem) and "argument" in str(problem):
                    # About this module's own function, not the visitor's.
                    raise Unknown from None
                raise
        if isinstance(function, _Error):
            return _Error(function.name, tuple(arguments))
        if isinstance(function, _Opaque):
            return function
        if not isinstance(function, _Function):
            if isinstance(function, _Record):
                raise Unknown
            shown = "module" if isinstance(function, _Module) else type(function).__name__
            raise Raised("TypeError", f"'{shown}' object is not callable")
        return self._call_function(function, arguments, named)

    def _call_function(self, function: _Function, arguments: list, named: dict) -> Any:
        if len(self.calls) > MAX_CALLS:
            raise Unknown
        node, scope = function.node, _Scope(function.scope)
        names = [a.arg for a in (*node.args.posonlyargs, *node.args.args)]
        if len(arguments) > len(names) and node.args.vararg is None:
            count = f"{len(names)} positional argument{'' if len(names) == 1 else 's'}"
            raise Raised("TypeError", f"{function.name}() takes {count} but {len(arguments)} "
                                      f"{'was' if len(arguments) == 1 else 'were'} given")
        scope.names.update(zip(names, arguments))
        if node.args.vararg is not None:
            scope.names[node.args.vararg.arg] = tuple(arguments[len(names):])
        extra = {}
        for key, value in named.items():
            if key in scope.names:
                raise Raised("TypeError", f"{function.name}() got multiple values for argument '{key}'")
            if key in names or key in [a.arg for a in node.args.kwonlyargs]:
                scope.names[key] = value
            elif node.args.kwarg is not None:
                extra[key] = value
            else:
                raise Raised("TypeError", f"{function.name}() got an unexpected keyword argument '{key}'")
        if node.args.kwarg is not None:
            scope.names[node.args.kwarg.arg] = extra
        for name, value in [*zip(names[len(names) - len(function.defaults):], function.defaults),
                            *function.keyword_defaults.items()]:
            scope.names.setdefault(name, value)
        missing = [n for n in names if n not in scope.names]
        if missing:
            listed = " and ".join(f"'{n}'" for n in missing) if len(missing) < 3 else ", ".join(
                f"'{n}'" for n in missing[:-1]) + f", and '{missing[-1]}'"
            raise Raised("TypeError", f"{function.name}() missing {len(missing)} required positional "
                                      f"argument{'' if len(missing) == 1 else 's'}: {listed}")
        self.calls.append(function.name)
        try:
            if isinstance(node, ast.Lambda):
                return self._value(node.body, scope)
            self._block(node.body, scope)
        except _Return as done:
            return done.value
        except Raised as problem:
            problem.placed = False
            raise
        finally:
            self.calls.pop()
        return None

    # -- attributes --------------------------------------------------------

    def _x_Attribute(self, node, scope):
        return self._attribute(self._value(node.value, scope), node.attr)

    def _attribute(self, value: Any, name: str) -> Any:
        if isinstance(value, _Opaque):
            if name == "getcode":
                return _Native("getcode", lambda: 200)
            return _OF_AN_ANSWER.get(name, value)
        if isinstance(value, _Module):
            found = self._of_module(value.name, name)
            if found is not None:
                return found
            if value.name == "string" and hasattr(string, name) and isinstance(getattr(string, name), str):
                return getattr(string, name)
            raise Unknown
        if isinstance(value, _File):
            method = getattr(self, "_file_" + name, None)
            if method is not None:
                return _Native(name, lambda *a: method(value, *a), "built-in method")
        if isinstance(value, _Record):
            if name in value.attributes:
                return value.attributes[name]
            raise Unknown
        if isinstance(value, _Error) and value.arguments is not None:
            if name == "args":
                return value.arguments
            if name in ("errno", "strerror") and len(value.arguments) == 2:
                return value.arguments[name == "strerror"]
            raise Unknown
        if isinstance(value, _PLAIN):
            return self._method(value, name)
        raise Unknown

    def _method(self, value: Any, name: str) -> Any:
        special = getattr(self, f"_m_{type(value).__name__}_{name}", None)
        if special is not None:
            return _Native(name, lambda *a, **k: special(value, *a, **k), "built-in method")
        allowed = _METHODS.get(type(value), frozenset())
        if name not in allowed:
            if not hasattr(type(value), name):
                raise Raised("AttributeError", f"'{type(value).__name__}' object has no attribute '{name}'")
            raise Unknown

        def call(*arguments, **named):
            self._plain(*arguments)
            if name in ("count", "index", "remove", "get", "pop", "setdefault", "add", "discard", "update") or isinstance(value, set):
                self._weigh(*arguments)
                if any(isinstance(a, (list, tuple, dict)) for a in arguments):
                    self._weigh(value)
            self._measure(value, name, arguments)
            result = getattr(value, name)(*arguments, **named)
            if isinstance(result, (str, bytes)):
                self._room(len(result), True)
            elif isinstance(result, (list, tuple, dict, set)):
                self._charge(len(result))
            return result

        return _Native(name, call, "built-in method")

    def _measure(self, value: Any, name: str, arguments: tuple) -> None:
        """Refuse a call whose result would be out of proportion."""
        if isinstance(value, (str, bytes)):
            if name in ("center", "ljust", "rjust", "zfill") and arguments and isinstance(arguments[0], int):
                self._room(arguments[0], True)
            elif name == "replace" and len(arguments) >= 2 and isinstance(arguments[1], type(value)):
                self._room(len(value) + (value.count(arguments[0]) + 1) * len(arguments[1]), True)
            elif name == "join" and arguments:
                parts = arguments[0]
                self._room(sum(len(p) + len(value) for p in parts if isinstance(p, (str, bytes))), True)
            elif name in ("encode", "decode") and arguments:
                if str(arguments[0]).lower() not in _CODECS or str(arguments[1:2] or "strict") not in (
                        "strict", "('ignore',)", "('replace',)", "('strict',)"):
                    raise Unknown
        elif name in ("extend", "update") and arguments and hasattr(arguments[0], "__len__"):
            self._charge(len(arguments[0]))

    def _m_str_format(self, value: str, *arguments, **named) -> str:
        out, automatic = [], 0
        for literal, name, spec, conversion in string.Formatter().parse(value):
            out.append(literal)
            if name is None:
                continue
            if spec and "{" in spec or re.search(r"[.\[]", name):
                raise Unknown
            if name == "":
                name, automatic = str(automatic), automatic + 1
            if name.isdecimal():
                if int(name) >= len(arguments):
                    raise Raised("IndexError", "Replacement index %s out of range for positional args tuple" % name)
                shown = arguments[int(name)]
            else:
                shown = named[name]
            if conversion:
                shown = {"s": str, "r": repr, "a": ascii}[conversion](self._shown(shown, lambda v: v))
            out.append(self._format(shown, spec or ""))
        return self._text("".join(out))

    def _m_list_sort(self, value: list, key=None, reverse=False) -> None:
        value[:] = self._sorted(value, key, reverse)

    # -- files -------------------------------------------------------------

    def _open(self, path, mode="r", *_rest, **_named) -> _File:
        if not isinstance(path, str) or not isinstance(mode, str) or not re.fullmatch(r"[rwaxbt+]{1,4}", mode):
            raise Unknown
        whole = self._path(path)
        if mode[0] in "wax":
            if mode[0] == "x" and self.host.kind(whole):
                raise _os_error("EEXIST", path)
            refused = self.host.write(whole, b"", mode[0] == "a")
            if refused:
                raise _os_error(refused, path)
            return _File(path, mode)
        data = self.host.read(whole)
        if isinstance(data, str):
            raise _os_error(data, path)
        return _File(path, mode, data)

    def _path(self, path: str) -> str:
        return posixpath.normpath(posixpath.join(self.cwd, path))

    @staticmethod
    def _as_read(file: _File, data: bytes):
        return data if "b" in file.mode else data.decode("utf-8", "replace")

    def _file_read(self, file: _File, size: Optional[int] = None):
        end = len(file.data) if size is None or size < 0 else file.at + size
        data, file.at = file.data[file.at:end], min(end, len(file.data))
        self._room(len(data), True)
        return self._as_read(file, data)

    def _file_readline(self, file: _File):
        end = file.data.find(b"\n", file.at) + 1 or len(file.data)
        data, file.at = file.data[file.at:end], end
        return self._as_read(file, data)

    def _lines(self, file: _File):
        while file.at < len(file.data):
            yield self._file_readline(file)

    def _file_readlines(self, file: _File):
        return self._items(file)

    def _file_write(self, file: _File, data) -> int:
        if file.path in ("<stdout>", "<stderr>"):
            text = data if isinstance(data, str) else bytes(data).decode("utf-8", "surrogateescape")
            if file.path == "<stderr>" and self.terminal:
                self._aside(err(text))
            elif file.path == "<stderr>":
                self.held.append(err(text))  # Python 3.8 buffers this on a pipe, too
            else:
                self._emit(text)
            return len(data)
        if file.mode[0] == "r" and "+" not in file.mode:
            raise Raised("io.UnsupportedOperation", "not writable" if "b" not in file.mode else "write")
        if isinstance(data, _Opaque):
            self._ask("saved", data.url, self._path(file.path))
            return data.size
        if isinstance(data, str) == ("b" in file.mode):
            raise Raised("TypeError", "a bytes-like object is required, not 'str'" if isinstance(data, str)
                         else f"write() argument must be str, not {type(data).__name__}")
        raw = data.encode("utf-8", "surrogateescape") if isinstance(data, str) else bytes(data)
        refused = self.host.write(self._path(file.path), raw, True) if raw else ""
        if refused:
            raise _os_error(refused)
        return len(data)

    def _file_writelines(self, file: _File, lines) -> None:
        for line in self._items(lines):
            self._file_write(file, line)

    def _file_flush(self, file: _File) -> None:
        if file.path == "<stdout>":
            self.flushed = len(self.out)
        elif file.path == "<stderr>":
            self._aside("".join(self.held))
            self.held.clear()
        return None

    _file_close = _file_flush

    def _file_fileno(self, file: _File) -> int:
        return {"<stdin>": 0, "<stdout>": 1, "<stderr>": 2}.get(file.path, 3)

    def _file_isatty(self, file: _File) -> bool:
        return False

    # -- builtins ----------------------------------------------------------

    def _builtins(self) -> dict[str, Any]:
        classes = {
            "int": self._int, "float": float, "str": self._str, "bool": self._truth, "list": self._list,
            "tuple": lambda v=(): tuple(self._items(v)), "set": lambda v=(): self._as_set(self._items(v)), "dict": self._dict,
            "bytes": self._bytes, "range": range, "enumerate": lambda v, start=0: list(enumerate(self._items(v), start)),
            "zip": lambda *v: list(zip(*(self._items(x) for x in v))), "type": self._type,
            "map": lambda f, *v: [self._call(f, list(a)) for a in zip(*(self._items(x) for x in v))],
            "filter": lambda f, v: [x for x in self._items(v) if self._truth(x if f is None else self._call(f, [x]))],
            "reversed": lambda v: self._items(v)[::-1],
        }
        plain = {
            "print": self._print, "len": self._len, "abs": abs, "round": self._round, "divmod": divmod,
            "chr": chr, "ord": ord, "hex": hex, "oct": oct, "bin": bin, "repr": lambda v: self._shown(v, repr),
            "ascii": lambda v: self._shown(v, ascii), "sum": lambda v, start=0: self._sum(v, start),
            "min": lambda *v, **k: self._extreme(min, v, **k), "max": lambda *v, **k: self._extreme(max, v, **k),
            "sorted": lambda v, key=None, reverse=False: self._sorted(self._items(v), key, reverse),
            "any": lambda v: any(self._truth(x) for x in self._items(v)),
            "all": lambda v: all(self._truth(x) for x in self._items(v)),
            "pow": lambda a, b, m=None: self._binary(ast.Pow(), a, b) if m is None else self._modular(a, b, m),
            "open": self._open, "input": self._input, "isinstance": self._isinstance, "callable": lambda v: isinstance(v, (_Native, _Function)),
            "format": self._format, "exec": self._exec, "eval": self._eval,
            "__import__": self._import, "iter": lambda v: self._items(v), "hash": self._refuse, "id": self._refuse,
        }
        return {
            **{n: _Native(n, f, "class") for n, f in classes.items()}, **{n: _Native(n, f) for n, f in plain.items()},
            "exit": _Native("exit", self._leave), "quit": _Native("quit", self._leave),
        }

    @staticmethod
    def _refuse(*_a, **_k):
        raise Unknown

    @staticmethod
    def _leave(status=None):
        raise _Exit(status)

    @staticmethod
    def _round(value, places=None):
        if places is not None and not (isinstance(places, int) and abs(places) < 400):
            raise Unknown
        return round(value, places)

    @staticmethod
    def _modular(a, b, m):
        if not all(isinstance(v, int) and abs(v).bit_length() <= 512 for v in (a, b, m)):
            raise Unknown
        return pow(a, b, m)

    def _print(self, *values, sep=" ", end="\n", file=None, flush=False) -> None:
        text = (" " if sep is None else sep).join(self._shown(v, str) for v in values) + ("\n" if end is None else end)
        half = re.search("[\ud800-\udc7f\udd00-\udfff]", text)
        if half:
            raise Raised("UnicodeEncodeError", f"'utf-8' codec can't encode character '\\u{ord(half[0]):x}' in position {half.start()}: surrogates not allowed")
        if file is None:
            self._emit(text)
        elif isinstance(file, _File):
            self._file_write(file, text)
        else:
            raise Unknown
        if flush is True:
            self.flushed = len(self.out)

    def _int(self, value=0, base=None):
        if isinstance(value, _Opaque):
            raise Raised("ValueError", "invalid literal for int() with base 10: ''")
        self._plain(value)
        return int(value) if base is None else int(value, base)

    def _str(self, value="", encoding=None, errors="strict"):
        if encoding is not None:
            return self._call(self._method(value, "decode"), [encoding])
        return self._shown(value, str)

    def _bytes(self, value=b"", encoding=None):
        if isinstance(value, str) and encoding is not None:
            return self._call(self._method(value, "encode"), [encoding])
        if isinstance(value, int):
            self._room(value, True)
            return bytes(value)
        return bytes(self._items(value)) if not isinstance(value, bytes) else value

    def _list(self, value=()):
        return self._items(value)

    def _dict(self, value=(), **named):
        self._weigh(value)
        return dict(value if isinstance(value, dict) else self._items(value), **named)

    def _type(self, value):
        if isinstance(value, _PLAIN):
            name = type(value).__name__
            return self.builtins.get(name) or _Named(f"<class '{name}'>")
        if isinstance(value, _Error) and value.arguments is not None:
            return _Error(value.name)
        kinds = {_Module: "module", _Function: "function", _Native: "builtin_function_or_method"}
        if type(value) not in kinds:
            raise Unknown
        return _Named(f"<class '{kinds[type(value)]}'>")

    def _isinstance(self, value, kinds) -> bool:
        names = [k.name if isinstance(k, (_Native, _Error)) else self._refuse() for k in (kinds if isinstance(kinds, tuple) else (kinds,))]
        if isinstance(value, _Error):
            return self._catches(tuple(k for k in (kinds if isinstance(kinds, tuple) else (kinds,)) if isinstance(k, _Error)), value.name)
        return type(value).__name__ in names or isinstance(value, bool) and "int" in names

    def _len(self, value):
        if isinstance(value, _Opaque):
            return value.size
        if isinstance(value, _Record) and value.items is not None:
            return len(value.items)
        if not isinstance(value, _PLAIN):
            raise Unknown
        return len(value)

    def _sum(self, value, start):
        for item in self._each(value):
            self._charge()
            start = self._binary(ast.Add(), start, item)
        return start

    def _extreme(self, which, values, key=None, **named):
        items = self._items(values[0]) if len(values) == 1 else list(values)
        self._plain(*items)
        self._weigh(*items)
        if "default" in named and not items:
            return named["default"]
        if not items:
            raise Raised("ValueError", f"{which.__name__}() arg is an empty sequence")
        return which(items, key=None if key is None else lambda v: self._call(key, [v]))

    def _sorted(self, items, key, reverse):
        items = list(items)
        self._charge(len(items) * max(1, len(items).bit_length()) >> 2)
        keys = items if key is None else [self._call(key, [v]) for v in items]
        self._plain(*keys)
        self._weigh(*keys)
        order = sorted(range(len(items)), key=keys.__getitem__, reverse=bool(reverse))
        return [items[i] for i in order]

    def _input(self, prompt=""):
        self._emit(self._shown(prompt, str))
        line = self._file_readline(self.stdin)
        if not line:
            raise Raised("EOFError", "EOF when reading a line")
        return line.rstrip("\n")

    def _exec(self, code, *_scopes):
        if isinstance(code, _Opaque):
            self._ran(code, "python3")
            return
        self._program(code, "exec")

    def _eval(self, code, *_scopes):
        return self._program(code, "eval")

    def _program(self, code, mode: str):
        if isinstance(code, bytes):
            code = code.decode("utf-8", "replace")
        if not isinstance(code, str) or len(self.calls) > MAX_CALLS:
            raise Unknown
        self._charge(len(code) >> 4)
        try:
            tree = self.parse(code.strip() if mode == "eval" else code, mode)
        except SyntaxError:
            raise Unknown from None
        if mode == "eval":
            return self._value(tree.body, self.top)
        self._block(tree.body, self.top)
        return None

    def _import(self, name, *_rest):
        if not isinstance(name, str):
            raise Unknown
        self._module(name)
        return _Module(name.partition(".")[0])

    # -- modules -----------------------------------------------------------

    def _of_module(self, module: str, name: str) -> Any:
        """An attribute of a module, or None when this does not have it."""
        maker = getattr(self, "_in_" + module.replace(".", "_"), None)
        if f"{module}.{name}" in KNOWN_MODULES:
            return _Module(f"{module}.{name}")
        if maker is None:
            return None
        found = maker().get(name)
        if callable(found) and not isinstance(found, _Named):
            return _Native(name, found, "function" if module != "math" else "built-in function")
        return found

    def _in_sys(self) -> dict[str, Any]:
        return {
            "argv": list(self.arguments), "version": BUILD, "platform": "linux", "maxsize": 9223372036854775807,
            "version_info": _Record("sys.version_info(major=3, minor=8, micro=10, releaselevel='final', serial=0)",
                                    {"major": 3, "minor": 8, "micro": 10}, (3, 8, 10, "final", 0)),
            "executable": "/usr/bin/python3", "exit": self._leave, "byteorder": "little", "prefix": "/usr",
            "path": ["", "/usr/lib/python38.zip", "/usr/lib/python3.8", "/usr/lib/python3.8/lib-dynload",
                     "/usr/local/lib/python3.8/dist-packages", "/usr/lib/python3/dist-packages"],
            "stdin": self.stdin, "stdout": _File("<stdout>", "w"), "stderr": _File("<stderr>", "w"),
            "getdefaultencoding": lambda: "utf-8", "getrecursionlimit": lambda: 1000,
        }

    def _in_os(self) -> dict[str, Any]:
        host = self.host
        return {
            "name": "posix", "sep": "/", "linesep": "\n", "environ": dict(host.environment),
            "getenv": lambda key, default=None: host.environment.get(key, default),
            "getcwd": lambda: self.cwd, "getpid": lambda: host.pid, "getppid": lambda: host.ppid or host.pid - 1,
            "getuid": lambda: host.uid, "geteuid": lambda: host.uid, "getgid": lambda: host.uid, "getegid": lambda: host.uid,
            "getlogin": lambda: host.user, "cpu_count": lambda: host.cores, "chdir": self._chdir,
            "uname": self._uname, "system": self._system, "popen": self._popen, "listdir": self._listdir,
            "setuid": self._become, "setgid": self._become, "dup2": lambda a, b: b, "putenv": lambda a, b: None,
            "remove": lambda p: self._tool("rm", p), "unlink": lambda p: self._tool("rm", p),
            "mkdir": lambda p, *_m: self._tool("mkdir", p), "rmdir": lambda p: self._tool("rmdir", p),
            "makedirs": lambda p, *_m, **_k: self._tool("mkdir -p", p), "rename": lambda a, b: self._tool("mv", a, b),
            "chmod": lambda p, m: self._tool(f"chmod {m:o}", p), "getloadavg": self._loads,
            "execl": self._execl, "execv": lambda p, a: self._become_command(self._items(a)),
            "execve": lambda p, a, e: self._become_command(self._items(a)),
            "execvp": lambda p, a: self._become_command(self._items(a)), "execlp": self._execl,
            "stat": lambda p, **_k: self._stat(p), "lstat": lambda p, **_k: self._stat(p, False), "access": self._access,
            "F_OK": 0, "R_OK": 4, "W_OK": 2, "X_OK": 1, "readlink": self._readlink, "symlink": lambda a, b, *_r: self._linked("ln -s", a, b),
            "link": lambda a, b, **_k: self._linked("ln", self._path(a), b), "umask": lambda mask: 18, "getpgrp": lambda: host.pid,
        }

    def _facts(self, path, follow: bool = True) -> Optional[list[int]]:
        """The ten numbers of ``stat``, or None when there is no such file."""
        if not isinstance(path, (str, bytes)):
            raise Unknown
        out, _errors, status = self._ask(
            "command", f"stat {'-L ' if follow else ''}-c '%f %i %d %h %u %g %s %X %Y %Z' -- {self._quoted([self._path(path)])}", None, True)
        words = out.split()
        if status or len(words) != 10:
            return None
        return [int(words[0], 16), *(int(float(word)) for word in words[1:])]

    def _stat(self, path, follow: bool = True) -> _Record:
        held = self._facts(path, follow)
        if held is None:
            raise _os_error("ENOENT", path)
        names = ("st_mode", "st_ino", "st_dev", "st_nlink", "st_uid", "st_gid", "st_size", "st_atime", "st_mtime", "st_ctime")
        shown = ", ".join(f"{name}={value}" for name, value in zip(names, held))
        attributes: dict[str, Any] = dict(zip(names, held))
        attributes.update({name: float(attributes[name]) for name in names[7:]}, st_blksize=4096, st_blocks=-(-held[6] // 4096) * 8)
        return _Record(f"os.stat_result({shown})", attributes, tuple(held))

    def _access(self, path, mode, **_named) -> bool:
        if not isinstance(mode, int) or not 0 <= mode <= 7:
            raise Unknown
        tests = "".join(f" && test -{letter} \"$p\"" for bit, letter in ((4, "r"), (2, "w"), (1, "x")) if mode & bit)
        _out, _errors, status = self._ask("command", f"p={self._quoted([self._path(path)])}; test -e \"$p\"{tests}", None, True)
        return status == 0

    def _readlink(self, path) -> str:
        out, _errors, status = self._ask("command", f"readlink -- {self._quoted([self._path(path)])}", None, True)
        if status:
            raise _os_error("EINVAL" if self.host.kind(self._path(path)) else "ENOENT", path)
        return out.decode("utf-8", "surrogateescape").rstrip("\n")

    def _linked(self, tool: str, target, path) -> None:
        if self._facts(path, False) is not None:
            raise _os_error("EEXIST", target)
        _out, _errors, status = self._ask("command", f"{tool} -- {self._quoted([target, self._path(path)])}", None, True)
        if status:
            raise _os_error("ENOENT", target)

    def _in_stat(self) -> dict[str, Any]:
        bits = {name: getattr(stat, name) for name in dir(stat) if name.startswith("S_I") and isinstance(getattr(stat, name), int)}

        def ask(name: str) -> Callable[[int], Any]:
            return lambda mode: getattr(stat, name)(mode) if isinstance(mode, int) and 0 <= mode < 1 << 32 else self._refuse()
        return {**bits, **{name: ask(name) for name in ("S_ISREG", "S_ISDIR", "S_ISLNK", "S_ISCHR", "S_ISBLK", "S_ISFIFO", "S_ISSOCK", "S_IMODE", "S_IFMT",
                                                       "filemode")}, "ST_MODE": 0, "ST_UID": 4, "ST_SIZE": 6, "ST_MTIME": 8}

    def _loads(self):
        data = self.host.read("/proc/loadavg")
        return tuple(float(x) for x in data.split()[:3]) if isinstance(data, bytes) else self._refuse()

    def _become(self, number) -> None:
        if self.host.uid != 0:
            raise _os_error("EPERM")

    def _uname(self) -> _Record:
        items = ("Linux", self.host.hostname, self.host.release, self.host.version, "x86_64")
        names = ("sysname", "nodename", "release", "version", "machine")
        shown = ", ".join(f"{n}={v!r}" for n, v in zip(names, items))
        return _Record(f"posix.uname_result({shown})", dict(zip(names, items)), items)

    def _chdir(self, path) -> None:
        whole = self._path(path)
        kind = self.host.kind(whole)
        if kind != "dir":
            raise _os_error("ENOTDIR" if kind else "ENOENT", path)
        self.cwd = whole

    def _listdir(self, path=".") -> list[str]:
        whole = self._path(path)
        kind = self.host.kind(whole)
        if kind != "dir":
            raise _os_error("ENOTDIR" if kind else "ENOENT", path)
        return self.host.listdir(whole)

    def _in_os_path(self) -> dict[str, Any]:
        kind = self.host.kind
        return {
            "exists": lambda p: bool(kind(self._path(p))), "isfile": lambda p: kind(self._path(p)) == "file",
            "isdir": lambda p: kind(self._path(p)) == "dir", "join": lambda *p: posixpath.join(*p),
            "basename": lambda p: posixpath.basename(p), "dirname": lambda p: posixpath.dirname(p),
            "abspath": self._path, "realpath": self._realpath, "splitext": lambda p: posixpath.splitext(p),
            "expanduser": lambda p: self.host.home + p[1:] if p[:1] == "~" and p[1:2] in ("", "/") else p,
            "getsize": lambda p: self._stat(p).attributes["st_size"], "getmtime": lambda p: self._stat(p).attributes["st_mtime"],
            "getatime": lambda p: self._stat(p).attributes["st_atime"], "getctime": lambda p: self._stat(p).attributes["st_ctime"],
            "islink": lambda p: stat.S_ISLNK((self._facts(p, False) or [0])[0]), "lexists": lambda p: self._facts(p, False) is not None,
            "isabs": lambda p: posixpath.isabs(p), "split": lambda p: posixpath.split(p), "normpath": lambda p: posixpath.normpath(p),
            "ismount": lambda p: self._path(p) in ("/", "/proc", "/sys", "/dev", "/run", "/dev/shm", "/dev/pts"),
            "samefile": lambda a, b: self._stat(a).items[1:3] == self._stat(b).items[1:3],
        }

    def _realpath(self, path) -> str:
        whole = self._path(path)
        out, _errors, status = self._ask("command", f"readlink -m -- {self._quoted([whole])}", None, True)
        return out.decode("utf-8", "surrogateescape").rstrip("\n") if status == 0 and out else whole

    @staticmethod
    def _quoted(words: list) -> str:
        if not all(isinstance(w, str) for w in words):
            raise Unknown
        return " ".join("'" + w.replace("'", "'\\''") + "'" for w in words)

    def _tool(self, tool: str, *paths) -> None:
        """Do to a file what the program of that name does."""
        out, errors, status = self._ask("command", f"{tool} -- {self._quoted([self._path(p) for p in paths])}", None, True)
        if status:
            code = next((c for c, (_n, text, _k) in _ERRNO.items() if text.encode() in errors), None)
            raise _os_error(code, paths[0]) if code else Unknown()

    def _ran(self, data: _Opaque, interpreter: str = "sh") -> str:
        """Fetched content run as a program. It is worth knowing, and does nothing."""
        self._ask("ran", data.url, interpreter)
        return ""

    def _system(self, command) -> int:
        if isinstance(command, _Opaque):
            command = self._ran(command) or ":"
        if not isinstance(command, str):
            raise Unknown
        self._shell_for(command)
        text, status = self._ask("command", self._at(command), None, False)
        self._aside(text)
        return status << 8

    def _at(self, command: str) -> str:
        return command if self.cwd == self.host.cwd else f"cd {self._quoted([self.cwd])} && {command}"

    def _shell_for(self, command: str) -> None:
        """Stop here when the command is a shell for the visitor to use."""
        if re.fullmatch(r"\s*(?:exec\s+)?(?:/usr)?(?:/bin/)?(?:ba|da)?sh(?:\s+-[il]+)*\s*", command) and self.interactive:
            raise _Shell("bash" if "bash" in command else "sh")

    def _become_command(self, words: list) -> None:
        self._shell_for(" ".join(words))
        text, status = self._ask("command", self._quoted(words), None, False)
        if not self.terminal:
            del self.out[self.flushed:]  # still in the buffer, and gone with the program
        self._aside(text)
        raise _Exit(status)

    def _execl(self, _path, *words) -> None:
        self._become_command([w for w in words if isinstance(w, str)] or [_path])

    def _popen(self, command, mode="r") -> _File:
        if isinstance(command, _Opaque):
            command = self._ran(command) or ":"
        out, errors, _status = self._ask("command", self._at(command), None, True)
        if errors:
            self._aside(err(errors.decode("utf-8", "surrogateescape")))
        return _File("popen", "r", out)

    def _process(self, command, stdin: Optional[bytes] = None, shell: bool = False, apart: bool = True,
                 cwd: Optional[str] = None):
        """Run what ``subprocess`` was given; (stdout, stderr, status), or (text, status)."""
        if isinstance(command, _Opaque):
            command = self._ran(command) or ":"
        elif isinstance(command, (list, tuple)):
            command = [self._ran(word) or ":" if isinstance(word, _Opaque) else word for word in command]
        if isinstance(command, str) and not shell:
            command = [command]
        if isinstance(command, (list, tuple)):
            if shell:
                command = [command[0]] if command else [""]
            words = list(command)
            if not words or not isinstance(words[0], str):
                raise Unknown
            if not shell and not self.host.program(words[0]):
                raise _os_error("ENOENT", words[0])
            command = words[0] if shell else self._quoted(words)
            self._shell_for(" ".join(w for w in words if isinstance(w, str)))
        else:
            self._shell_for(command)
        if cwd is not None:
            command = f"cd {self._quoted([self._path(cwd)])} && {command}"
        return self._ask("command", self._at(command), stdin, apart)

    def _in_subprocess(self) -> dict[str, Any]:
        return {
            "PIPE": -1, "STDOUT": -2, "DEVNULL": -3, "run": self._run, "call": lambda c, **k: self._run(c, **k).attributes["returncode"],
            "check_call": lambda c, **k: self._run(c, check=True, **k).attributes["returncode"],
            "check_output": lambda c, **k: self._run(c, check=True, stdout=-1, **k).attributes["stdout"],
            "getoutput": lambda c: self._run(c, shell=True, stdout=-1, stderr=-2, text=True).attributes["stdout"].rstrip("\n"),
            "Popen": self._started, "CalledProcessError": _Error("subprocess.CalledProcessError"),
        }

    def _run(self, command, *, shell=False, capture_output=False, stdout=None, stderr=None, text=False, input=None,
             check=False, universal_newlines=False, encoding=None, cwd=None, **others) -> _Record:
        if set(others) - {"timeout", "errors", "close_fds", "stdin", "env", "bufsize", "executable", "preexec_fn"}:
            raise Unknown
        text = text or universal_newlines or bool(encoding)
        if capture_output:
            stdout = stderr = -1
        given = input.encode("utf-8", "surrogateescape") if isinstance(input, str) else input
        if any(isinstance(s, _File) for s in (stdout, stderr)):
            raise Unknown
        if stdout is None and stderr is None:
            shown, status = self._process(command, given, shell, False, cwd)
            self._aside(shown)
            out, errors = None, None
        else:
            out, errors, status = self._process(command, given, shell, True, cwd)
            if stderr == -2:
                out, errors = out + errors, None
            elif stderr is None:
                self._aside(err(errors.decode("utf-8", "surrogateescape")))
            if stdout is None:
                self._aside(out.decode("utf-8", "surrogateescape"))
            out = out if stdout == -1 else None
            errors = errors if stderr == -1 else None
            if text:
                out, errors = (v if v is None else v.decode("utf-8", "replace") for v in (out, errors))
        if check and status:
            raise Raised("subprocess.CalledProcessError", f"Command '{command}' returned non-zero exit status {status}.")
        shown = f"CompletedProcess(args={command!r}, returncode={status}" + (
            "" if out is None else f", stdout={out!r}") + ("" if errors is None else f", stderr={errors!r}") + ")"
        return _Record(shown, {"args": command, "returncode": status, "stdout": out, "stderr": errors})

    def _started(self, command, **named) -> _Record:
        done = self._run(command, **named)
        out, errors = done.attributes["stdout"], done.attributes["stderr"]
        mode = "r" if isinstance(out, str) else "rb"

        def pipe(data):
            return None if data is None else _File("3", mode, data.encode("utf-8", "surrogateescape") if isinstance(data, str) else data)

        done.attributes.update(
            pid=self.host.pid + 1, stdout=pipe(out), stderr=pipe(errors),
            communicate=_Native("communicate", lambda *a, **k: (out, errors), "bound method"),
            wait=_Native("wait", lambda *a, **k: done.attributes["returncode"], "bound method"),
            poll=_Native("poll", lambda: done.attributes["returncode"], "bound method"))
        done.shown = f"<subprocess.Popen object at 0x7f{self.random.getrandbits(40):010x}>"
        return done

    def _in_pty(self) -> dict[str, Any]:
        def spawn(command, *_rest):
            words = [command] if isinstance(command, str) else list(command)
            self._shell_for(" ".join(words))
            raise Unknown
        return {"spawn": spawn}

    def _in_platform(self) -> dict[str, Any]:
        host = self.host
        return {
            "system": lambda: "Linux", "machine": lambda: "x86_64", "processor": lambda: "x86_64",
            "node": lambda: host.hostname, "release": lambda: host.release, "version": lambda: host.version,
            "platform": lambda *a, **k: f"Linux-{host.release}-x86_64-with-glibc2.29", "python_version": lambda: VERSION,
            "architecture": lambda *a: ("64bit", "ELF"), "python_implementation": lambda: "CPython",
            "uname": lambda: _Record(
                f"uname_result(system='Linux', node={host.hostname!r}, release={host.release!r}, "
                f"version={host.version!r}, machine='x86_64', processor='x86_64')",
                {"system": "Linux", "node": host.hostname, "release": host.release, "version": host.version,
                 "machine": "x86_64", "processor": "x86_64"},
                ("Linux", host.hostname, host.release, host.version, "x86_64", "x86_64")),
            "libc_ver": lambda *a, **k: ("glibc", "2.29"), "python_build": lambda: ("default", "Mar 18 2025 20:04:55"),
            "python_compiler": lambda: "GCC 9.4.0", "python_version_tuple": lambda: tuple(VERSION.split(".")),
        }

    def _in_getpass(self) -> dict[str, Any]:
        return {"getuser": lambda: self.host.user}

    def _in_time(self) -> dict[str, Any]:
        return {
            "time": self.host.now, "sleep": self._sleep, "perf_counter": lambda: self.host.now() % 1e5,
            "strftime": lambda form, *when: self._refuse() if when else self._ask("command", f"date +{self._quoted([form])}", None, True)[0].decode().rstrip("\n"),
            "ctime": lambda *when: self._refuse() if when else self._ask("command", "date '+%a %b %e %H:%M:%S %Y'", None, True)[0].decode().rstrip("\n"),
        }

    def _sleep(self, seconds) -> None:
        if not isinstance(seconds, (int, float)) or seconds < 0:
            raise Raised("ValueError", "sleep length must be non-negative")
        if self._ask("sleep", float(seconds)) is False:
            raise Endless

    def _in_math(self) -> dict[str, Any]:
        def bounded(function):
            def call(*values):
                if not all(isinstance(v, (int, float)) and abs(v) < 1e300 for v in values):
                    raise Unknown
                return function(*values)
            return call
        names = ("sqrt sin cos tan asin acos atan atan2 exp log log2 log10 floor ceil fabs fmod hypot trunc degrees radians "
                 "isnan isinf gcd").split()
        return {**{n: bounded(getattr(math, n)) for n in names}, "pi": math.pi, "e": math.e, "inf": math.inf, "nan": math.nan,
                "pow": bounded(math.pow), "factorial": lambda n: math.factorial(n) if isinstance(n, int) and n < 1200 else self._refuse()}

    def _in_random(self) -> dict[str, Any]:
        def randint(a, b):
            self._plain(a, b)
            return self.random.randint(a, b)
        return {"random": lambda: self.random.random(), "randint": randint,
                "choice": lambda v: self.random.choice(self._items(v)),
                "seed": lambda *a: self._refuse(), "uniform": lambda a, b: self.random.uniform(a, b)}

    def _in_json(self) -> dict[str, Any]:
        def loads(text, **_k):
            if isinstance(text, _Opaque):
                return text
            try:
                return json.loads(text)
            except json.JSONDecodeError as problem:
                raise Raised("json.decoder.JSONDecodeError", str(problem)) from None

        def dumps(value, indent=None, sort_keys=False, **_k):
            self._plain(value)
            self._weigh(value)
            if indent is not None and not (isinstance(indent, int) and indent <= 16):
                raise Unknown
            return self._text(json.dumps(value, indent=indent, sort_keys=sort_keys, default=self._refuse))
        return {"loads": loads, "dumps": dumps,
                "load": lambda file: loads(self._file_read(file)) if isinstance(file, _File) else file}

    def _in_base64(self) -> dict[str, Any]:
        def decode(function):
            def call(data, *_a, **_k):
                if isinstance(data, _Opaque):
                    return data
                self._plain(data)
                self._room(len(data), True)
                try:
                    return function(data)
                except binascii.Error as problem:
                    raise Raised("binascii.Error", str(problem)) from None
            return call

        def encode(function):
            def call(data):
                if not isinstance(data, bytes):
                    raise Raised("TypeError", f"a bytes-like object is required, not '{type(data).__name__}'")
                self._room(len(data) * 2, True)
                return function(data)
            return call
        return {"b64decode": decode(base64.b64decode), "b64encode": encode(base64.b64encode),
                "b32decode": decode(base64.b32decode), "b32encode": encode(base64.b32encode),
                "b16decode": decode(base64.b16decode), "b16encode": encode(base64.b16encode),
                "urlsafe_b64decode": decode(base64.urlsafe_b64decode)}

    def _in_binascii(self) -> dict[str, Any]:
        def unhexlify(data):
            self._plain(data)
            try:
                return binascii.unhexlify(data)
            except binascii.Error as problem:
                raise Raised("binascii.Error", str(problem)) from None

        def hexlify(data):
            if not isinstance(data, bytes):
                raise Raised("TypeError", f"a bytes-like object is required, not '{type(data).__name__}'")
            return binascii.hexlify(data)
        return {"hexlify": hexlify, "unhexlify": unhexlify, "b2a_hex": hexlify, "a2b_hex": unhexlify}

    def _in_hashlib(self) -> dict[str, Any]:
        def maker(name):
            def make(data=b""):
                if isinstance(data, str):
                    raise Raised("TypeError", "Unicode-objects must be encoded before hashing")
                if not isinstance(data, bytes):
                    raise Unknown
                held = hashlib.new(name, data)
                record = _Record(f"<{name} HASH object @ 0x7f{self.random.getrandbits(40):010x}>", {"name": name})
                record.attributes.update(
                    hexdigest=_Native("hexdigest", held.hexdigest, "built-in method"),
                    digest=_Native("digest", held.digest, "built-in method"),
                    update=_Native("update", lambda more: held.update(more) if isinstance(more, bytes) else self._refuse()))
                return record
            return make
        return {n: maker(n) for n in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512")}

    def _in_shutil(self) -> dict[str, Any]:
        def which(name):
            out, _errors, _status = self._ask("command", f"command -v {self._quoted([name])}", None, True)
            return out.decode().strip() or None
        return {"which": which, "rmtree": lambda p, *_a, **_k: self._tool("rm -r", p),
                "copy": lambda a, b: self._tool("cp", a, b), "copyfile": lambda a, b: self._tool("cp", a, b),
                "move": lambda a, b: self._tool("mv", a, b)}

    # -- the network, where nothing goes -----------------------------------

    def _in_socket(self) -> dict[str, Any]:
        return {
            "AF_INET": 2, "AF_INET6": 10, "AF_UNIX": 1, "SOCK_STREAM": 1, "SOCK_DGRAM": 2, "SOL_SOCKET": 1, "SO_REUSEADDR": 2,
            "gethostname": lambda: self.host.hostname, "getfqdn": lambda *a: self.host.hostname,
            "socket": self._socket, "create_connection": lambda address, *a, **k: self._connect(address, None),
            "error": _Error("OSError"), "timeout": _Error("socket.timeout"), "gaierror": _Error("socket.gaierror"),
            "setdefaulttimeout": lambda _t: None,
        }

    def _socket(self, *_kind, **_named) -> _Record:
        state: dict[str, Any] = {"timeout": None, "waiting": b""}
        record = _Record("<socket.socket fd=3, family=AddressFamily.AF_INET, type=SocketKind.SOCK_STREAM, proto=0, "
                         "laddr=('0.0.0.0', 0)>", {})

        def limit(seconds):
            state["timeout"] = seconds

        def attempt(address):
            try:
                state["waiting"] = self._connect(address, state["timeout"])
            except Raised as problem:
                return problem.arguments[0] if problem.arguments and isinstance(problem.arguments[0], int) else 11
            return 0

        def quiet(*_a, **_k):
            return None

        def connect(address):
            state["waiting"] = self._connect(address, state["timeout"])

        def receive(size=1024, *_a):
            given, state["waiting"] = state["waiting"][:size], state["waiting"][size:]
            if given:
                return given
            if state["timeout"]:
                self._ask("sleep", float(state["timeout"]))
                raise Raised("socket.timeout", "timed out")
            self._forever()

        record.attributes.update({
            "connect": _Native("connect", connect), "recv": _Native("recv", receive),
            "send": _Native("send", lambda data, *a: len(data)), "sendall": _Native("sendall", quiet),
            "getpeername": _Native("getpeername", lambda: ("127.0.0.1", 0)),
            "connect_ex": _Native("connect_ex", attempt), "settimeout": _Native("settimeout", limit),
            "fileno": _Native("fileno", lambda: 3),
            **{n: _Native(n, quiet) for n in ("close", "bind", "listen", "setsockopt", "setblocking", "shutdown")},
            "accept": _Native("accept", self._forever), "recvfrom": _Native("recvfrom", self._forever),
            "sendto": _Native("sendto", lambda data, *a: len(data)),
        })
        return record

    def _forever(self, *_a) -> None:
        self._ask("sleep", 3600.0)
        raise Endless

    def _connect(self, address, timeout) -> bytes:
        """Connect: what the other end says first, or an exception."""
        if not isinstance(address, tuple) or len(address) < 2 or not isinstance(address[0], str) or not isinstance(address[1], int):
            raise Unknown
        answer, greeting = self._ask("connect", address[0], address[1], timeout)
        if answer == "open":
            return greeting
        if answer == "gaierror":
            raise Raised("socket.gaierror", "[Errno -3] Temporary failure in name resolution", (-3, "Temporary failure in name resolution"))
        if answer == "ETIMEDOUT" and timeout:
            raise Raised("socket.timeout", "timed out")
        raise _os_error(answer)

    def _fetch(self, url, target=None):
        if isinstance(url, _Record):
            url = url.attributes.get("url")
        if not isinstance(url, str) or "://" not in url or target is not None and not isinstance(target, str):
            raise Unknown
        came = self._ask("fetch", url, target)
        if isinstance(came, str):
            raise Raised("urllib.error.URLError", f"<urlopen error {came}>")
        return _Opaque(url, came)

    def _in_urllib_request(self) -> dict[str, Any]:
        return {"urlopen": lambda url, *a, **k: self._fetch(url),
                "urlretrieve": lambda url, target=None, *a: self._fetch(url, target),
                "Request": lambda url, *a, **k: _Record("<urllib.request.Request object>", {"url": url})}

    def _in_requests(self) -> dict[str, Any]:
        def fetch(url, *_a, **_k):
            return self._fetch(url)
        return {"get": fetch, "post": fetch}


#: Built-in names that exist and are not covered here.
_PYTHON_NAMES = frozenset(
    "__build_class__ __debug__ __doc__ __loader__ __package__ __spec__ breakpoint bytearray classmethod compile complex copyright "
    "credits delattr dir frozenset getattr globals hasattr help issubclass license locals memoryview next object property "
    "setattr slice staticmethod super vars Warning UserWarning DeprecationWarning GeneratorExit NotImplemented Ellipsis "
    "BlockingIOError BrokenPipeError ChildProcessError ConnectionAbortedError ConnectionResetError InterruptedError "
    "ProcessLookupError ReferenceError BufferError FloatingPointError IndentationError TabError SystemError UnicodeError "
    "UnicodeTranslateError StopAsyncIteration BytesWarning FutureWarning ImportWarning PendingDeprecationWarning "
    "ResourceWarning RuntimeWarning SyntaxWarning UnicodeWarning".split())


def syntax_error(code: str, problem: SyntaxError, filename: str = "<string>") -> str:
    """What Python 3.8 says about code it cannot read."""
    lines = code.split("\n")
    number = min(max(1, problem.lineno or 1), len(lines))
    shown, message = lines[number - 1], str(problem.msg)
    offset = max(1, problem.offset or 1)
    name, reason = type(problem).__name__ if isinstance(problem, IndentationError) else "SyntaxError", "invalid syntax"
    called = re.match(r"\s*(print|exec)\s+(?![=(])(.+)", shown)
    if called and "Missing parentheses" in message:
        offset = called.start(2) + 1
        reason = f"Missing parentheses in call to '{called.group(1)}'" + (
            f". Did you mean print({called.group(2).rstrip()})?" if called.group(1) == "print" else "")
    elif "unterminated string" in message or "unterminated triple" in message:
        reason, offset = ("EOL while scanning string literal", len(shown))
        if "triple" in message:
            reason = "EOF while scanning triple-quoted string literal"
    elif "was never closed" in message or "unexpected EOF" in message or "expected an indented block" in message and number >= len(lines):
        reason, number = "unexpected EOF while parsing", len(lines)
        shown = lines[-1]
        offset = len(shown) + (len(lines) > 1)
        name = "SyntaxError"
    elif "unmatched" in message or "unexpected indent" in message or "unindent" in message or "indented block" in message:
        reason = message.split(" after ")[0]
    elif message.startswith("cannot assign to") or message.startswith("cannot delete"):
        reason = message.split(" here")[0]
    stripped = shown.lstrip()
    caret = " " * max(0, offset - 1 - (len(shown) - len(stripped)))
    return f'  File "{filename}", line {number}\n    {stripped[:400]}\n    {caret}^\n{name}: {reason}\n'
