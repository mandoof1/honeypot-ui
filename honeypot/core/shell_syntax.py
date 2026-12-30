"""The parts of shell behaviour both evaluators must agree on.

Two pieces of code read every command line an attacker types. The capture
interpreter (``capture/shell_writes.py``) works out what the line *writes*,
and the emulator (``core/modes.py``) works out what it *prints*. They used to
decide independently what ``cd`` does, and disagreed: capture assumed every
``cd`` succeeds, so ``cd /data/local/tmp || cd /tmp; echo … > .s`` put the
first chunk of a payload under a directory the emulator had just refused,
and the next line's ``>> .s`` under ``/tmp``. One payload, two files.

Everything where a disagreement would split a payload or contradict the
transcript lives here instead, and both sides call it:

* ``change_directory`` — the one answer to "where does this ``cd`` leave us";
* variable, command and arithmetic expansion over the markers the lexer
  leaves in a word, so ``F=.s; echo x > $F`` writes the file the emulator
  will later list.

Reading the line (``core/shell_parser.py``) and deciding which of its
statements run (``core/shell_walk.py``) are shared for the same reason.

Nothing here executes anything. Expansion has a size budget, and arithmetic
is a small parser over integers rather than ``eval``.
"""

from __future__ import annotations

import posixpath
import re
from typing import Callable, Optional, Protocol

#: Private-use characters the lexer wraps around an expansion it found
#: outside single quotes: ``OPEN + kind + body + CLOSE``. The kind is ``v``
#: for a variable, ``c`` for ``$(…)`` or backticks, ``a`` for ``$((…))``;
#: ``r`` for a substitution already run, by its number; upper case when it
#: stood inside double quotes, where the result is not split into words. ``GLOB`` prefixes a word holding an unquoted ``*``,
#: ``?`` or ``[``. Input is scrubbed of all three before lexing, so an
#: attacker cannot type a marker.
OPEN = ""
CLOSE = ""
GLOB = ""

_MARKER = re.compile(f"{OPEN}([vVcCaArRpP])([^{OPEN}{CLOSE}]*){CLOSE}")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_ANY_ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]{1,32}\])?(\+?)=(.*)$", re.DOTALL)
#: Builtins whose arguments are assignments too, and expand like them.
_DECLARATIONS = {"export", "declare", "local", "readonly", "typeset"}
#: Ends each element of an array inside the one string a variable holds.
ARRAY_SEPARATOR = "\ue006"
#: Between the key and the value of each element of an associative array,
#: which begins with an element that is only this.
ARRAY_KEY = "\ue008"
EMPTY_MAP = ARRAY_KEY + ARRAY_SEPARATOR

#: Most text all expansions on one command line may produce. Without it,
#: ``X=<64 KiB>`` followed by a few thousand ``$X`` words is gigabytes.
EXPANSION_BUDGET = 4 * 1024 * 1024
#: Words one command line may expand to.
MAX_WORDS = 131_072
#: Longest value a shell variable may hold.
MAX_VARIABLE_CHARS = 1024 * 1024


def scrub(text: str) -> str:
    """Remove marker characters from raw input."""
    if OPEN in text or CLOSE in text or GLOB in text:
        return text.replace(OPEN, "�").replace(CLOSE, "�").replace(GLOB, "�")
    return text


def strip_markers(word: str) -> str:
    """A marked word as the literal text the attacker typed, near enough.

    Used where nothing can expand it: the word is shown rather than
    evaluated, so ``$(…)`` comes back as ``$(…)``.
    """
    def literal(match: re.Match) -> str:
        kind, body = match.group(1).lower(), match.group(2)
        if kind == "v" and body.startswith("~"):
            return body
        if kind == "p":
            return "<(" + body + ")"
        if kind == "v":
            return "${" + body + "}" if not _NAME.fullmatch(body) and len(body) > 1 else "$" + body
        if kind == "c":
            return "$(" + body + ")"
        return "$((" + body + "))"

    return _MARKER.sub(literal, word.replace(GLOB, ""))


# --------------------------------------------------------------------------
# Arithmetic
# --------------------------------------------------------------------------

_ARITH_TOKEN = re.compile(
    r"\s*(0[xX][0-9a-fA-F]*|\d+#\w+|\d+|[A-Za-z_][A-Za-z0-9_]*|\+\+|--|\*\*|<<=|>>=|<<|>>"
    r"|[-+*/%&|^]=|[<>=!]=|&&|\|\||[-+*/%()<>!~&|^?:=,])"
)
_ARITH_LIMIT = (1 << 63) - 1
_ARITH_LEVELS: tuple[tuple[str, ...], ...] = (
    ("||",), ("&&",), ("|",), ("^",), ("&",), ("==", "!="),
    ("<", ">", "<=", ">="), ("<<", ">>"), ("+", "-"), ("*", "/", "%"),
)


def _wrap(value: int) -> int:
    value &= (1 << 64) - 1
    return value - (1 << 64) if value > _ARITH_LIMIT else value


def _apply(op: str, left: int, right: int) -> int:
    if op in ("/", "%"):
        if right == 0:
            raise ValueError("division by zero")
        quotient = abs(left) // abs(right)
        if (left < 0) != (right < 0):
            quotient = -quotient
        return quotient if op == "/" else left - quotient * right
    return _wrap({
        "||": lambda: int(bool(left or right)), "&&": lambda: int(bool(left and right)),
        "|": lambda: left | right, "^": lambda: left ^ right, "&": lambda: left & right,
        "==": lambda: int(left == right), "!=": lambda: int(left != right),
        "<": lambda: int(left < right), ">": lambda: int(left > right),
        "<=": lambda: int(left <= right), ">=": lambda: int(left >= right),
        "<<": lambda: left << (right & 63), ">>": lambda: left >> (right & 63),
        "+": lambda: left + right, "-": lambda: left - right, "*": lambda: left * right,
    }[op]())


class ExpansionProblem(ValueError):
    """An expansion that fails, in bash's words: ``x: unbound variable``."""

    status = 127
    #: What dash says of it, when that is something else.
    plain = ""


class ArithmeticProblem(ExpansionProblem):
    """An expression bash refuses, in its words: ``7/0: division by 0 (…)``."""

    status = 1


class _Arithmetic:
    """``$((…))`` over integers, with assignment when ``assign`` is given.

    A parser rather than ``eval``: the expression is attacker text. Values
    wrap at 64 bits as the shell's do, and ``**`` is refused, so nothing
    here can be made to compute a large number.
    """

    def __init__(self, text: str, lookup: Callable[[str], Optional[str]],
                 assign: Optional[Callable[[str, str], None]] = None, dash: bool = False) -> None:
        self.text = text[:256]
        self.dash = dash
        found = list(_ARITH_TOKEN.finditer(self.text))
        #: Where the first character that is no part of an expression stands.
        between = zip([0] + [m.end() for m in found], [m.start(1) for m in found] + [len(self.text)])
        self.strange = next((a + len(gap) - len(gap.lstrip()) for a, b in between if (gap := self.text[a:b]).strip()), -1)
        self.tokens = [m.group(1) for m in found]
        self.starts = [m.start(1) for m in found]
        self.pos = 0
        self.depth = 0
        self.lookup = lookup
        self.assign = assign

    def problem(self, message: str, index: int) -> ArithmeticProblem:
        """The complaint, with the rest of the text from token ``index``."""
        at = self.starts[index] if 0 <= index < len(self.starts) else len(self.text)
        if 0 <= self.strange < at and "division" not in message:
            token = self.text[self.strange:]
            if "operand" not in message:
                message = "syntax error: invalid arithmetic operator"
        else:
            index = min(index, len(self.tokens) - 1)
            token = self.text[self.starts[index]:] if index >= 0 else ""
        problem = ArithmeticProblem(f'{self.text.lstrip()}: {message} (error token is "{token}")')
        problem.plain = self.plainly("division by zero" if message.startswith("division") else
                                     "expecting primary" if "operand" in message else "expecting EOF")
        return problem

    def plainly(self, message: str) -> str:
        """The same in the words of ``sh``."""
        return f'arithmetic expression: {message}: "{self.text.strip()}"'

    def _peek(self, offset: int = 0) -> str:
        index = self.pos + offset
        return self.tokens[index] if index < len(self.tokens) else ""

    def _take(self) -> str:
        token = self._peek()
        self.pos += 1
        return token

    def parse(self) -> int:
        value = self._assignment()
        while self._peek() == ",":
            self._take()
            value = self._assignment()
        if self.pos < len(self.tokens) or self.strange >= 0:
            raise self.problem("syntax error in expression", self.pos)
        return value

    def _value(self, name: str) -> int:
        raw = (self.lookup(name) or "0").strip()
        try:
            return _wrap(int(raw[:19], 0) if raw[:2].lower() == "0x" else int(raw[:19]))
        except ValueError:
            if self.dash:
                problem = ArithmeticProblem(f"{raw}: syntax error")
                problem.plain = f"Illegal number: {raw[:200]}"
                raise problem from None
            return self._nested(raw)

    def _nested(self, raw: str) -> int:
        """A variable that holds an expression, or the name of another."""
        if self.depth >= 8 or not _ARITH_TOKEN.match(raw):
            return 0
        inner = _Arithmetic(raw, self.lookup, self.assign)
        inner.depth = self.depth + 1
        return inner.parse()

    def _store(self, name: str, value: int) -> int:
        if self.assign is not None:
            self.assign(name, str(value))
        return value

    def _assignment(self) -> int:
        name, op = self._peek(), self._peek(1)
        if _NAME.fullmatch(name) and op.endswith("=") and op not in ("==", "!=", "<=", ">="):
            self.pos += 2
            right = self._assignment()
            return self._store(name, right if op == "=" else _apply(op[:-1], self._value(name), right))
        value = self._binary(0)
        if self._peek() == "?":
            self._take()
            chosen = self._assignment()
            if self._take() != ":":
                raise ValueError("expected :")
            other = self._assignment()
            return chosen if value else other
        return value

    def _binary(self, level: int) -> int:
        if level == len(_ARITH_LEVELS):
            return self._power()
        left = self._binary(level + 1)
        while self._peek() in _ARITH_LEVELS[level]:
            op = self._take()
            at = self.pos
            right = self._binary(level + 1)
            if op in ("/", "%") and right == 0:
                raise self.problem("division by 0", at)
            left = _apply(op, left, right)
        return left

    def _power(self) -> int:
        base = self._unary()
        if self._peek() != "**":
            return base
        if self.dash:
            raise self.problem("operand expected", self.pos)
        self._take()
        at = self.pos
        exponent = self._power()
        if exponent < 0:
            raise self.problem("exponent less than 0", at)
        # Modulo the word size, so no exponent makes a large number.
        return _wrap(pow(base, exponent, 1 << 64))

    def _number(self, token: str) -> int:
        try:
            if token[:2].lower() == "0x":
                return _wrap(int(token[2:18] or "0", 16))
            if "#" in token:
                base, _hash, digits = token.partition("#")
                return _wrap(int(digits[:64], int(base[:3])))
            return _wrap(int(token[:24], 8) if token[0] == "0" and len(token) > 1 else int(token[:19]))
        except ValueError:
            raise self.problem("value too great for base", self.pos - 1) from None

    def _unary(self) -> int:
        token = self._take()
        if token == "-":
            return _wrap(-self._unary())
        if token == "+":
            return self._unary()
        if token == "!":
            return int(not self._unary())
        if token == "~":
            return ~self._unary()
        if token in ("++", "--"):
            if self.dash:
                return self._unary()
            name = self._take()
            if not _NAME.fullmatch(name):
                raise ValueError("expected a name")
            return self._store(name, _wrap(self._value(name) + (1 if token == "++" else -1)))
        if token == "(":
            value = self._assignment()
            if self._take() != ")":
                raise ValueError("unbalanced")
            return value
        if token[:1].isdecimal():
            return self._number(token)
        if _NAME.fullmatch(token or ""):
            value = self._value(token)
            if self._peek() in ("++", "--"):
                if self.dash:
                    raise self.problem("operand expected", self.pos)
                self._store(token, _wrap(value + (1 if self._take() == "++" else -1)))
            return value
        raise self.problem("syntax error: operand expected", self.pos - 1)


def evaluate_arithmetic(text: str, lookup: Callable[[str], Optional[str]],
                        assign: Optional[Callable[[str, str], None]] = None,
                        complain: bool = False, dash: bool = False) -> Optional[int]:
    """The value, or None for an expression that has none.

    With ``complain``, one bash would refuse aloud raises
    :class:`ArithmeticProblem` instead.
    """
    text = re.sub(r"\$\{(\w+)\}|\$", r"\1", text)
    if not text.strip():
        return 0
    try:
        return _Arithmetic(text, lookup, assign, dash).parse()
    except ArithmeticProblem:
        if complain:
            raise
        return None
    except (ValueError, IndexError, RecursionError):
        return None


# --------------------------------------------------------------------------
# Expansion
# --------------------------------------------------------------------------


_PARAMETER = re.compile(r"([A-Za-z_][A-Za-z0-9_]*|[?$#!@*0-9-])(?:\[([^\]]{1,32})\])?(.*)", re.DOTALL)
_DEFAULT = re.compile(r"(:?)([-=+?])(.*)", re.DOTALL)
#: Longest value a wildcard is stripped from or replaced in by trying every
#: position; longer values are left alone.
_MAX_TRIM = 1024


def elements(value: str) -> list[str]:
    """The elements of a variable: one, unless it holds an array."""
    if ARRAY_SEPARATOR not in value:
        return [value] if value else []
    held = value.split(ARRAY_SEPARATOR)[:-1]
    return [e.partition(ARRAY_KEY)[2] for e in held[1:]] if value.startswith(EMPTY_MAP) else held


def keys(value: str) -> list[str]:
    """What the elements of an array are found by."""
    if value.startswith(EMPTY_MAP):
        return [e.partition(ARRAY_KEY)[0] for e in value.split(ARRAY_SEPARATOR)[1:-1]]
    return [str(index) for index in range(len(elements(value)))]


def _with_element(before: str, key: str, value: str, append: bool,
                  lookup: Callable[[str], Optional[str]]) -> str:
    """An array after ``X[key]=value``."""
    if before.startswith(EMPTY_MAP):
        held = dict(zip(keys(before), elements(before)))
        key = key.strip("'\"")
        if len(held) < 1024 or key in held:
            held[key] = held.get(key, "") + value if append else value
        return EMPTY_MAP + "".join(f"{k}{ARRAY_KEY}{v}{ARRAY_SEPARATOR}" for k, v in held.items())
    items = elements(before)
    index = evaluate_arithmetic(key, lookup)
    if index is None or not -len(items) <= index <= 1024:
        return before
    items.extend([""] * (index + 1 - len(items)))
    items[index] = items[index] + value if append else value
    return "".join(e + ARRAY_SEPARATOR for e in items)


def split_fields(value: str, separators: Optional[str], limit: int = 0) -> list[str]:
    """``value`` split as ``$IFS`` says, the way ``read`` does it.

    With ``limit`` the last field takes whatever is left, separators and all.
    """
    separators = " \t\n" if separators is None else separators
    blanks = "".join(c for c in separators if c in " \t\n")
    others = "".join(c for c in separators if c not in blanks)
    value = value.strip(blanks) if blanks else value
    if not separators or not value:
        return [value] if value else []
    around = f"[{re.escape(blanks)}]*" if blanks else ""
    pattern = "|".join(
        ([f"{around}[{re.escape(others)}]{around}"] if others else []) + ([f"[{re.escape(blanks)}]+"] if blanks else []))
    pieces = re.split(pattern, value, maxsplit=max(0, limit - 1)) if limit != 1 else [value]
    return pieces


def split_assignment(word: str, lookup: Callable[[str], Optional[str]]) -> Optional[tuple[str, str]]:
    """``X=1``, ``X+=1`` or ``X[2]=1`` as (name, the value it ends up with)."""
    match = _ANY_ASSIGNMENT.match(word)
    if match is None:
        return None
    name, subscript, append, value = match.groups()
    if not subscript and ARRAY_SEPARATOR in value and (value[0] == "[" or (lookup(name) or "").startswith(EMPTY_MAP)):
        # m=([a]=1 [b]=2), or a second set of elements for a map.
        held = (lookup(name) or "") if append else ""
        if (lookup(name) or "").startswith(EMPTY_MAP) and not held:
            held = EMPTY_MAP
        for number, element in enumerate(elements(value)):
            keyed = re.match(r"\[([^\]]{1,64})\]=", element)
            key = keyed.group(1) if keyed else str(number)
            held = _with_element(held, key, element[keyed.end():] if keyed else element, False, lookup)
        return name, held
    if not subscript and not append:
        return name, value
    before = lookup(name) or ""
    if subscript:
        return name, _with_element(before, subscript[1:-1], value, bool(append), lookup)
    if ARRAY_SEPARATOR in value and before and ARRAY_SEPARATOR not in before:
        before += ARRAY_SEPARATOR
    return name, before + value


#: What may stand between ``${`` and ``}``: a name, and what is done to it.
_BASH_VARIABLE = re.compile(r"[#!]?(?:[A-Za-z_]\w*|\d+|[-@*#?$!])(?:\[.*?\])?(?:$|[-:=?+%#/^,@*])|~", re.DOTALL)
_SH_VARIABLE = re.compile(r"#?(?:[A-Za-z_]\w*|\d+|[-@*#?$!])(?:$|:?[-=?+]|[%#])|~", re.DOTALL)


class Expander:
    """Expand the markers in lexed words, within a per-line size budget.

    ``lookup`` returns a variable's value or None when it is unset.
    ``substitute`` runs a command substitution and returns its output; when
    it is None the substitution is left as the text that was typed, which is
    what capture did before it knew about either.
    """

    def __init__(
        self,
        lookup: Callable[[str], Optional[str]],
        substitute: Optional[Callable[[str], str]] = None,
        glob: Optional[Callable[[str], list[str]]] = None,
        budget: int = EXPANSION_BUDGET,
        assign: Optional[Callable[[str, str], None]] = None,
    ) -> None:
        self.lookup = lookup
        self.substitute = substitute
        self.glob = glob
        self.budget = budget
        self.assign = assign
        #: Raise :class:`ArithmeticProblem` rather than expand to nothing.
        self.complain = False
        #: The words are ``sh``'s.
        self.dash = False
        #: ``set -u``: an unset variable is an error.
        self.strict = False
        #: Output of substitutions run beforehand, for ``r`` markers.
        self.results: list[str] = []
        self._nesting = 0

    def _spend(self, text: str) -> str:
        if len(text) > self.budget:
            text = text[: max(0, self.budget)]
        self.budget -= len(text)
        return text

    def _inner(self, text: str) -> str:
        """The word inside ``${X:-word}``, which may expand itself."""
        if not any(ch in text for ch in "$`\\'\""):
            return text
        if self._nesting >= 4:
            return ""
        from honeypot.core.shell_parser import mark_text

        self._nesting += 1
        try:
            return self.text(mark_text(text))
        finally:
            self._nesting -= 1

    def _variable(self, body: str) -> str:
        """``${body}``: the value, with whatever is done to it."""
        if self.complain and not (_SH_VARIABLE if self.dash else _BASH_VARIABLE).match(body):
            problem = ExpansionProblem(f"${{{body[:200]}}}: bad substitution")
            problem.plain, problem.status = "Bad substitution", 1
            raise problem
        if body[:1] == "~":
            return self.lookup(body) or body
        if len(body) > 1 and body[0] == "#":
            if body.endswith(("[@]", "[*]")) or body in ("#@", "#*"):
                return str(len(elements(self.lookup(re.split(r"\[", body[1:], maxsplit=1)[0]) or "")))
            return str(len(self._variable(body[1:])))
        listed = re.fullmatch(r"!([A-Za-z_]\w*)\[[@*]\]", body)
        if listed:
            return ARRAY_SEPARATOR.join(keys(self.lookup(listed.group(1)) or ""))
        indirect = len(body) > 1 and body[0] == "!"
        match = _PARAMETER.fullmatch(body[1:] if indirect else body)
        if match is None:
            return ""
        name, subscript, rest = match.groups()
        value = self.lookup(name)
        if indirect:
            value = self.lookup(value) if value else None
        if value is not None and ARRAY_SEPARATOR in value:
            held = elements(value)
            if subscript in ("@", "*") or name in ("@", "*"):
                if rest and not _DEFAULT.match(rest):
                    held = self._each(name, held, rest)
                    rest = ""
                value = ARRAY_SEPARATOR.join(held)
            elif value.startswith(EMPTY_MAP):
                value = dict(zip(keys(value), held)).get(self._inner(subscript or "0"))
            else:
                index = evaluate_arithmetic(self._inner(subscript or "0"), self.lookup) or 0
                value = held[index] if -len(held) <= index < len(held) else None
        elif subscript not in (None, "0", "@", "*"):
            value = None
        if value is None and self.strict and not re.match(r":?[-+=?]", rest) and name not in ("@", "*"):
            raise ExpansionProblem(f"{'$' if name.isdecimal() else ''}{name}: unbound variable")
        return self._modified(name, value, rest) if rest else (value or "")

    def _slice(self, rest: str, length: int) -> Optional[slice]:
        """``:start:length`` of something this long; both are arithmetic."""
        start, _colon, count = self._inner(rest[1:]).partition(":")
        first = evaluate_arithmetic(start, self.lookup)
        if first is None:
            return None
        first = max(0, length + first) if first < 0 else first
        if not _colon:
            return slice(first, None)
        many = evaluate_arithmetic(count, self.lookup) or 0
        return slice(first, max(first, length + many) if many < 0 else first + many)

    def _each(self, name: str, held: list[str], rest: str) -> list[str]:
        """``${@:2}`` and ``${a[@]/x/y}``: on the elements, not the text."""
        if rest[0] != ":":
            return [self._modified(name, element, rest) for element in held]
        if name in ("@", "*"):
            held = [self.lookup("0") or "", *held]
        part = self._slice(rest, len(held))
        return held if part is None else held[part]

    def _modified(self, name: str, value: Optional[str], rest: str) -> str:
        default = _DEFAULT.match(rest)
        if default:
            colon, op, word = default.groups()
            missing = value is None or (value == "" and bool(colon))
            if op == "+":
                return "" if missing else self._inner(word)
            if not missing:
                return value or ""
            if op == "?":
                if not self.complain:
                    return ""
                raise ExpansionProblem(
                    f"{name}: " + (self._inner(word) or ("parameter null or not set" if colon else "parameter not set")))
            word = self._inner(word)
            if op == "=" and self.assign is not None:
                self.assign(name, word)
            return word
        value = value or ""
        if rest[0] == ":":
            part = self._slice(rest, len(value))
            return value if part is None else value[part]
        if rest[0] in "#%":
            longest = rest[:2] in ("##", "%%")
            return _trim(value, self._inner(rest[2 if longest else 1:]), rest[0] == "#", longest)
        if rest[0] == "/":
            every = rest[1:2] == "/"
            pattern, _slash, replacement = rest[2 if every else 1:].partition("/")
            return self._spend(_replace(value, self._inner(pattern), self._inner(replacement), every))
        if rest in ("^^", ",,", "^", ","):
            change = str.upper if rest[0] == "^" else str.lower
            return change(value) if len(rest) == 2 else change(value[:1]) + value[1:]
        return value

    def _one(self, kind: str, body: str) -> str:
        lowered = kind.lower()
        if lowered == "v":
            return self._spend(self._variable(body))
        if lowered == "a":
            value = evaluate_arithmetic(body, self.lookup, self.assign, self.complain, self.dash)
            return "" if value is None else str(value)
        if lowered == "p":
            return "/dev/fd/63"
        if lowered == "r":
            return self._spend(self.results[int(body)])
        if self.substitute is None:
            return "$(" + body + ")"
        return self._spend(self.substitute(body).rstrip("\n"))

    def text(self, word: str) -> str:
        """Expand a word to one string: no splitting, no globbing."""
        word = word.replace(GLOB, "")
        if OPEN not in word:
            return word
        return _MARKER.sub(
            lambda m: self._one(m.group(1), m.group(2)).replace(ARRAY_SEPARATOR, " "), word
        )

    def _fields(self, word: str) -> list[str]:
        """Expand a word and split what came from unquoted expansions.

        ``wget${IFS}http://…`` is two words, which is the whole point of
        writing it that way.
        """
        fields: list[str] = []
        current: Optional[str] = None
        position = 0
        for match in _MARKER.finditer(word):
            literal = word[position:match.start()]
            position = match.end()
            if literal:
                current = (current or "") + literal
            kind = match.group(1)
            value = self._one(kind, match.group(2))
            if kind.isupper():
                if ARRAY_SEPARATOR in value and match.group(2).endswith(("*", "[*]")):
                    separators = self.lookup("IFS")
                    value = (" " if separators is None else separators[:1]).join(value.split(ARRAY_SEPARATOR))
                if ARRAY_SEPARATOR in value:
                    # "${a[@]}" and "$@": each element a word of its own.
                    first, *middle = value.split(ARRAY_SEPARATOR)
                    fields.append((current or "") + first)
                    fields.extend(middle[:-1])
                    current = middle[-1]
                elif value or match.group(2) not in ("@",):
                    current = (current or "") + value
                continue
            blanks, pieces = self._split(value)
            if value and value[0] in blanks and current is not None:
                fields.append(current)
                current = None
            if not pieces:
                continue
            pieces[0] = (current or "") + pieces[0]
            fields.extend(pieces[:-1])
            current = pieces[-1]
            if value[-1] in blanks:
                fields.append(current)
                current = None
        if word[position:]:
            current = (current or "") + word[position:]
        if current is not None:
            fields.append(current)
        return fields

    def _split(self, value: str) -> tuple[str, list[str]]:
        """What separates words, and the words of ``value``, as ``$IFS`` says."""
        separators = self.lookup("IFS")
        separators = " \t\n" if separators is None else separators
        if ARRAY_SEPARATOR in value:
            separators += ARRAY_SEPARATOR
        if not separators:
            return "", [value] if value else []
        blanks = "".join(c for c in separators if c in " \t\n" + ARRAY_SEPARATOR)
        others = "".join(c for c in separators if c not in blanks)
        if not others:
            return blanks, [p for p in re.split(f"[{re.escape(blanks)}]+", value) if p]
        # Blanks run together; anything else ends one field each time.
        around = f"[{re.escape(blanks)}]*" if blanks else ""
        value = value.strip(blanks) if blanks else value
        pieces = re.split(f"{around}[{re.escape(others)}]{around}" + (f"|[{re.escape(blanks)}]+" if blanks else ""), value)
        return blanks, pieces[:-1] if pieces and not pieces[-1] else pieces

    def word(self, word: str) -> list[str]:
        """Expand one word to the words it becomes.

        An unquoted expansion is split on whitespace and disappears when
        empty, as in the shell. A word with an unquoted wildcard becomes the
        paths it matches, or stays as typed when it matches nothing.
        """
        globbing = word.startswith(GLOB)
        if globbing:
            word = word[len(GLOB):]
        parts = [word] if OPEN not in word else self._fields(word)
        if globbing and self.glob is not None:
            expanded: list[str] = []
            for part in parts:
                expanded.extend(self.glob(part) or [part])
            return expanded
        return parts

    def words(self, words: list[str], limit: int = MAX_WORDS) -> list[str]:
        out: list[str] = []
        # `X=$Y` is one assignment whatever $Y holds, in front of a command
        # and as an argument of `export`; anywhere else it is just a word.
        assigning, declaring = True, False
        for word in words:
            match = _ANY_ASSIGNMENT.match(word) if assigning or declaring else None
            if match and ARRAY_SEPARATOR in word:
                # a=(…): each element becomes the words it would anywhere.
                parts = [found for part in match.group(4).split(ARRAY_SEPARATOR)[:-1] for found in self.word(part)]
                out.append(word[:match.start(4)] + "".join(p + ARRAY_SEPARATOR for p in parts))
            elif OPEN in word and match:
                out.append(self.text(word))
            else:
                if assigning and not match:
                    assigning, declaring = False, word in _DECLARATIONS
                out.extend(self.word(word))
            if len(out) >= limit:
                break
        return out[:limit]


def _trim(value: str, pattern: str, front: bool, longest: bool) -> str:
    """``${X#pattern}`` and its three relatives."""
    if not any(ch in pattern for ch in "*?["):
        if front:
            return value[len(pattern):] if value.startswith(pattern) else value
        return value[: len(value) - len(pattern)] if pattern and value.endswith(pattern) else value
    literal = pattern.strip("*")
    if front and pattern == "*" + literal and not any(ch in literal for ch in "?["):
        index = value.rfind(literal) if longest else value.find(literal)
        return value[index + len(literal):] if index != -1 else value
    if not front and pattern == literal + "*" and not any(ch in literal for ch in "?["):
        index = value.find(literal) if longest else value.rfind(literal)
        return value[:index] if index != -1 else value
    if len(value) > _MAX_TRIM:
        return value
    if front:
        cuts = range(len(value), -1, -1) if longest else range(len(value) + 1)
        return next((value[cut:] for cut in cuts if glob_match(pattern, value[:cut])), value)
    cuts = range(len(value) + 1) if longest else range(len(value), -1, -1)
    return next((value[:cut] for cut in cuts if glob_match(pattern, value[cut:])), value)


def _replace(value: str, pattern: str, replacement: str, every: bool) -> str:
    """``${X/pattern/replacement}``."""
    if not pattern:
        return value
    if any(ch in pattern for ch in "*?["):
        if len(value) > _MAX_TRIM or pattern.count("*") > 2 or len(pattern) > 64:
            return value
        shape = "".join(
            piece if piece.startswith("[") and len(piece) > 2 else {"*": ".*", "?": "."}.get(piece) or re.escape(piece)
            for piece in re.findall(r"\[[^]]+\]|.", pattern, re.S)
        ).replace("[!", "[^")
        try:
            return re.sub(shape, lambda _m: replacement, value, count=0 if every else 1, flags=re.S)[:MAX_VARIABLE_CHARS]
        except re.error:
            return value
    if every and len(replacement) > len(pattern) and value.count(pattern) * len(replacement) > MAX_VARIABLE_CHARS:
        return value
    if pattern[0] == "#" and len(pattern) > 1:
        return replacement + value[len(pattern) - 1:] if value.startswith(pattern[1:]) else value
    return value.replace(pattern, replacement, -1 if every else 1)


def _bracket(pattern: str, start: int, ch: str) -> tuple[Optional[bool], int]:
    """Whether ``ch`` is in the ``[…]`` at ``start``, and where that ends.

    None when there is no closing bracket and the ``[`` stands for itself.
    """
    pos = start + 1
    negated = pattern[pos:pos + 1] in ("!", "^")
    if negated:
        pos += 1
    end = pattern.find("]", pos + 1)
    if end == -1 or end - start > 64:
        return None, start
    found = False
    while pos < end:
        if pos + 2 < end and pattern[pos + 1] == "-":
            found = found or pattern[pos] <= ch <= pattern[pos + 2]
            pos += 3
        else:
            found = found or pattern[pos] == ch
            pos += 1
    return found != negated, end


def glob_match(pattern: str, name: str) -> bool:
    """``*``, ``?`` and ``[a-z]`` matching without recursion or backtracking
    beyond the last star, so the cost is at most the product of the lengths.

    ``fnmatch`` compiles the pattern to a regular expression; this pattern
    is attacker text, so it is matched by hand instead.
    """
    p = n = 0
    star = -1
    mark = 0
    while n < len(name):
        step = 0
        if p < len(pattern):
            if pattern[p] == "[":
                held, end = _bracket(pattern, p, name[n])
                if held or (held is None and name[n] == "["):
                    step = end - p + 1
            elif pattern[p] == "?" or (pattern[p] == name[n] and pattern[p] != "*"):
                step = 1
        if step:
            p += step
            n += 1
        elif p < len(pattern) and pattern[p] == "*":
            star = p
            mark = n
            p += 1
        elif star != -1:
            p = star + 1
            mark += 1
            n = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


# --------------------------------------------------------------------------
# Working directory
# --------------------------------------------------------------------------


class Directories(Protocol):
    """What ``cd`` needs to know about the filesystem."""

    def exists(self, path: str) -> bool: ...
    def is_dir(self, path: str) -> bool: ...
    def can_enter(self, path: str) -> bool: ...


class AnyDirectory:
    """Every path is an enterable directory.

    The capture interpreter's stand-in when it is run with no filesystem to
    ask — in unit tests, and for a line pasted in passive mode.
    """

    def exists(self, path: str) -> bool:
        return True

    def is_dir(self, path: str) -> bool:
        return True

    def can_enter(self, path: str) -> bool:
        return True


#: What is under ``/dev`` and is a device; see ``core/vfs.py``.
_DEVICES = frozenset((
    "null", "zero", "full", "random", "urandom", "tty", "console", "ptmx", "kmsg", "mem", "vda", "vda1",
    "stdin", "stdout", "stderr"))


def names_device(path: str) -> bool:
    """Whether what is written to ``path`` goes to the kernel, not into a file."""
    if path.startswith("/dev/"):
        name = path[5:]
        return name in _DEVICES or name.startswith(("pts/", "fd/", "tcp/", "udp/"))
    return path.startswith(("/proc/", "/sys/"))


def resolve_path(cwd: str, arg: str, home: str = "/home/user") -> str:
    """Resolve a shell path argument the way a shell would.

    Handles ``~``, relative segments and ``..``. ``posixpath.normpath``
    collapses ``..`` textually, which is what a shell does for a path that has
    no symlinks in it.
    """
    arg = (arg or "").strip().strip("'\"")
    if not arg or arg == "~":
        return home
    if arg.startswith("~/"):
        arg = posixpath.join(home, arg[2:])
    if not arg.startswith("/"):
        arg = posixpath.join(cwd, arg)
    resolved = posixpath.normpath(arg)
    return resolved if resolved.startswith("/") else "/"


def change_directory(
    args: list[str], cwd: str, home: str, previous: Optional[str], dirs: Directories
) -> tuple[Optional[str], str]:
    """Where ``cd args`` leaves the shell: (new cwd, error text).

    The new cwd is None when the ``cd`` fails, and the text is then what
    bash prints, without the shell's name in front. This is the only implementation of ``cd``; the emulator
    prints the error and the capture interpreter just reads the result, so
    the two cannot place a file in different directories.
    """
    operands = [a for a in args if a == "-" or not a.startswith("-")]
    if len(operands) > 1:
        return None, "cd: too many arguments"
    shown = operands[0] if operands else "~"
    if shown == "-":
        target = previous or cwd
    else:
        target = resolve_path(cwd, shown, home)
    if not dirs.exists(target):
        return None, f"cd: {shown}: No such file or directory"
    if not dirs.is_dir(target):
        return None, f"cd: {shown}: Not a directory"
    if not dirs.can_enter(target):
        return None, f"cd: {shown}: Permission denied"
    return target, ""
