"""``bc``: arbitrary precision arithmetic, as GNU bc 1.07.1 does it.

Numbers are integers with a count of decimal places, because that is what
decides what is printed: ``1.10*3`` is ``3.30`` and ``10/3`` is ``3``. The
size of numbers, the depth of the text and the steps taken are all bounded.
"""

from __future__ import annotations

import decimal
import math
import re
from typing import NamedTuple, Optional

BANNER = ("bc 1.07.1\nCopyright 1991-1994, 1997, 1998, 2000, 2004, 2006, 2008, 2012-2017 Free Software Foundation, Inc.\n"
          "This is free software with ABSOLUTELY NO WARRANTY.\nFor details type `warranty'. \n")
MAX_DIGITS = 4000
MAX_STEPS = 100_000
MAX_DEPTH = 60
MAX_SCALE = 1000
MAX_CALLS = 60

_TOKEN = re.compile(r"\s*(?:(\d+\.?\d*|\.\d+|[0-9A-F]+(?:\.[0-9A-F]*)?|\.[0-9A-F]+)|([a-z][a-z0-9_]*)|(\"[^\"]*\")"
                    r"|(\+\+|--|[-+*/%^<>=!]=|&&|\|\||[-+*/%^<>=!(){};,\[\]\n]))")
_SPACE = re.compile(r"(?:[ \t\r]|\\\n|/\*.*?\*/|#[^\n]*)+", re.S)


class Num(NamedTuple):
    digits: int
    scale: int


class Problem(Exception):
    """A run-time error, which ends the statement and not the program."""


class BadSyntax(Exception):
    pass


class Stop(Exception):
    """``quit``, or the end of what one calculation may use."""


class _Leave(Exception):
    """``break``, ``continue`` and ``return``."""


def _rescale(number: Num, scale: int) -> Num:
    """Cut, not rounded, to ``scale`` places."""
    if scale >= number.scale:
        return Num(number.digits * 10 ** (scale - number.scale), scale)
    whole = abs(number.digits) // 10 ** (number.scale - scale)
    return Num(-whole if number.digits < 0 else whole, scale)


def _checked(number: Num) -> Num:
    if abs(number.digits).bit_length() > MAX_DIGITS * 3.3:
        raise Stop
    return number


class Calculator:
    def __init__(self, library: bool = False) -> None:
        self.names: dict[str, Num] = {}
        self.functions: dict[str, tuple] = {}
        #: The functions being worked out, innermost last, and how far into
        #: the compiled form of the text it has come, which bc's messages say.
        self.inside: list[str] = []
        self.at = 0
        self.arrays: dict[tuple[str, int], Num] = {}
        self.scale, self.obase, self.ibase = 20 if library else 0, 10, 10
        self.library, self.last = library, Num(0, 0)
        self.steps, self.lines = 0, 0
        self.out: list[str] = []
        self.errors: list[str] = []

    # -- reading -----------------------------------------------------------

    def run(self, text: str, name: str = "(standard_in)") -> None:
        """Work through the text a statement line at a time."""
        waiting = ""
        for line in text.split("\n"):
            self.lines += 1
            waiting += line + "\n"
            if self.unfinished(waiting):
                continue
            self._line(waiting, name)
            waiting = ""
        if waiting.strip():
            self._line(waiting, name)

    @staticmethod
    def unfinished(text: str) -> bool:
        plain = re.sub(r'"[^"]*"|/\*.*?\*/', "", text, flags=re.S)
        return plain.count("{") > plain.count("}") or plain.count('"') % 2 == 1 or "/*" in plain or plain.endswith("\\\n")

    def _line(self, text: str, name: str) -> None:
        parser = _Parser(text)
        self.errors += [f"{name} {self.lines}: illegal character: {char}\n" for char in parser.illegal[:64]]
        try:
            tree = parser.program()
        except (BadSyntax, RecursionError):
            # Read to the end of the line and still missing something: the
            # line that comes after it is the one named.
            over = parser.at >= len(parser.tokens) or parser.tokens[parser.at] == ("sign", "\n")
            self.errors.append(f"{name} {self.lines + over}: syntax error\n")
            return
        self.at = 0
        for statement in tree:
            try:
                self._do(statement)
            except _Leave:
                pass
            except RecursionError:
                raise Stop from None
            except Problem as problem:
                self.errors.append(f"Runtime error (func={self._where()}, adr={self.at}): {problem}\n")
                self.inside.clear()
                return

    def _where(self) -> str:
        return self.inside[-1] if self.inside else "(main)"

    # -- doing -------------------------------------------------------------

    def _step(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS or len(self.out) > 20_000:
            raise Stop

    def _do(self, node) -> None:
        self._step()
        kind = node[0]
        if kind == "show":
            value = self._value(node[1])
            self.at += 1
            if node[1][0] != "set":
                self.last = value
                self.out.append(self.written(value) + "\n")
        elif kind == "text":
            self.out.append(node[1])
        elif kind == "print":
            for part in node[1]:
                self.out.append(re.sub(r"\\([nrtabfq\\])", lambda m: {"n": "\n", "r": "\r", "t": "\t", "a": "\a", "b": "\b", "f": "\f",
                                                                      "q": '"', "\\": "\\"}[m.group(1)], part[1])
                                if part[0] == "text" else self.written(self._value(part)))
        elif kind == "block":
            for inner in node[1]:
                self._do(inner)
        elif kind == "if":
            branch = node[2] if self._value(node[1]).digits else node[3]
            if branch:
                self._do(branch)
        elif kind == "for":
            _kind, first, test, after, body = node
            if first:
                self._value(first)
            while test is None or self._value(test).digits:
                self._step()
                try:
                    self._do(body)
                except _Leave as leaving:
                    if leaving.args[0] == "return":
                        raise
                    if leaving.args[0] == "break":
                        break
                if after:
                    self._value(after)
        elif kind == "leave":
            raise _Leave(node[1], self._value(node[2]) if node[2] else Num(0, 0))
        elif kind == "define":
            if len(self.functions) < 500:
                self.functions[node[1]] = node[2:]
        elif kind == "quit":
            raise Stop

    def _get(self, target) -> Num:
        if target[0] == "name":
            name = target[1]
            if name in ("scale", "obase", "ibase"):
                return Num(getattr(self, name), 0)
            return self.last if name == "last" else self.names.get(name, Num(0, 0))
        return self.arrays.get((target[1], self._whole(self._value(target[2]))), Num(0, 0))

    def _set(self, target, value: Num) -> Num:
        if target[0] == "name":
            name, whole = target[1], self._whole(value)
            if name == "scale":
                self.scale = max(0, min(whole, MAX_SCALE))
            elif name == "obase":
                self.obase = max(2, min(whole, 1000))
            elif name == "ibase":
                self.ibase = max(2, min(whole, 16))
            elif len(self.names) < 5000:
                self.names[name] = value
        elif len(self.arrays) < 20_000:
            self.arrays[target[1], self._whole(self._value(target[2]))] = value
        return value

    @staticmethod
    def _whole(value: Num) -> int:
        return _rescale(value, 0).digits

    def _value(self, node) -> Num:
        self._step()
        kind = node[0]
        if kind == "number":
            self.at += 1 if node[1] in ("0", "1") else 2 + len(node[1])
            return self._number(node[1])
        if kind in ("name", "item"):
            self.at += 2
            return self._get(node)
        if kind == "set":
            _kind, operator, target, given = node
            value = self._value(given)
            self.at += 2 if operator == "=" else 5
            return self._set(target, value if operator == "=" else self._reckon(operator[0], self._get(target), value))
        if kind == "change":
            _kind, by, target, before = node
            old = self._get(target)
            new = self._set(target, self._reckon("+", old, Num(by, 0)))
            return old if before else new
        if kind == "minus":
            value = self._value(node[1])
            self.at += 1
            return Num(-value.digits, value.scale)
        if kind == "not":
            return Num(int(not self._value(node[1]).digits), 0)
        if kind == "call":
            return self._call(node[1], node[2])
        _kind, operator, left, right = node
        first = self._value(left)
        if operator in ("&&", "||"):
            if bool(first.digits) == (operator == "||"):
                return Num(int(operator == "||"), 0)
            return Num(int(bool(self._value(right).digits)), 0)
        second = self._value(right)
        self.at += 1
        return self._reckon(operator, first, second)

    def _number(self, text: str) -> Num:
        whole, _point, part = text.partition(".")
        if self.ibase == 10 and (whole + part).isdecimal() or len(whole + part) > MAX_DIGITS:
            return Num(int((whole + part)[:MAX_DIGITS] or "0"), len(part[:MAX_DIGITS]))
        value = 0
        single = len(whole + part) == 1
        for digit in whole:
            value = value * self.ibase + (int(digit, 16) if single else min(int(digit, 16), self.ibase - 1))
        if not part:
            return Num(value, 0)
        rest = 0
        for digit in part:
            rest = rest * self.ibase + min(int(digit, 16), self.ibase - 1)
        scale = len(part)
        return Num(value * 10 ** scale + rest * 10 ** scale // self.ibase ** scale, scale)

    def _reckon(self, operator: str, a: Num, b: Num) -> Num:
        if operator in ("+", "-", "==", "!=", "<", ">", "<=", ">="):
            scale = max(a.scale, b.scale)
            x, y = _rescale(a, scale).digits, _rescale(b, scale).digits
            if operator in "+-":
                return _checked(Num(x + y if operator == "+" else x - y, scale))
            return Num(int({"==": x == y, "!=": x != y, "<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[operator]), 0)
        if operator == "*":
            return _checked(_rescale(Num(a.digits * b.digits, a.scale + b.scale),
                                     min(a.scale + b.scale, max(self.scale, a.scale, b.scale))))
        if operator == "/":
            return self._divide(a, b, self.scale)
        if operator == "%":
            if not b.digits:
                raise Problem("Modulo by zero")
            quotient = self._divide(a, b, self.scale)
            scale = max(self.scale + b.scale, a.scale)
            product = Num(quotient.digits * b.digits, quotient.scale + b.scale)
            wide = max(scale, product.scale, a.scale)
            return _rescale(Num(_rescale(a, wide).digits - _rescale(product, wide).digits, wide), scale)
        if b.scale:
            self.errors.append(f"Runtime warning (func={self._where()}, adr={self.at}): non-zero scale in exponent\n")
        power = self._whole(b)
        if abs(a.digits).bit_length() * abs(power) > MAX_DIGITS * 3.3 and abs(a.digits) > 1:
            raise Stop
        if abs(a.digits) <= 1 and abs(power) * max(1, a.scale) > MAX_DIGITS:
            power = power % 2 + 2 if not a.scale else 0
        raised = Num(a.digits ** abs(power), a.scale * abs(power))
        if power < 0:
            return self._divide(Num(1, 0), raised, self.scale)
        return _rescale(raised, min(raised.scale, max(self.scale, a.scale)))

    @staticmethod
    def _divide(a: Num, b: Num, scale: int) -> Num:
        if not b.digits:
            raise Problem("Divide by zero")
        top = abs(a.digits) * 10 ** (scale + b.scale)
        whole = top // (abs(b.digits) * 10 ** a.scale)
        return Num(-whole if (a.digits < 0) != (b.digits < 0) else whole, scale)

    def _call(self, name: str, arguments: list) -> Num:
        if name == "read":
            return Num(0, 0)
        if name not in ("sqrt", "length", "scale"):
            given = [self._value(argument) for argument in arguments]
            self.at += 2
            if name in self.functions:
                return self._defined(name, given)
            if not self.library or name not in "scale":
                raise Problem(f"Function {name} not defined.")
            if len(given) != 1:
                raise Problem("Parameter number mismatch")
            return self._library(name, given[0])
        value = self._value(arguments[0])
        self.at += 2
        if name == "sqrt":
            if value.digits < 0:
                raise Problem("Square root of a negative number")
            scale = max(self.scale, value.scale)
            return Num(math.isqrt(value.digits * 10 ** (2 * scale - value.scale) if 2 * scale >= value.scale else 0), scale)
        if name == "length":
            return Num(max(len(str(abs(value.digits))), value.scale) if value.digits else 1, 0)
        return Num(value.scale, 0)

    def _defined(self, name: str, given: list[Num]) -> Num:
        """A function of the visitor's: its names are its own while it runs."""
        parameters, own, body = self.functions[name]
        if len(given) != len(parameters):
            raise Problem("Parameter number mismatch")
        if len(self.inside) >= MAX_CALLS:
            raise Stop
        before, at = {one: self.names.get(one) for one in [*parameters, *own]}, self.at
        self.names.update({one: Num(0, 0) for one in own} | dict(zip(parameters, given)))
        self.inside.append(name)
        self.at = 0
        result = Num(0, 0)
        try:
            for statement in body:
                self._do(statement)
        except _Leave as leaving:
            if leaving.args[0] == "return":
                result = leaving.args[1]
        self.inside.pop()
        self.at = at
        for one, value in before.items():
            if value is None:
                self.names.pop(one, None)
            else:
                self.names[one] = value
        return result

    def _library(self, name: str, value: Num) -> Num:
        """``s c a l e``, to a few more places than are shown."""
        scale = min(self.scale, 200)
        with decimal.localcontext() as context:
            context.prec = scale + 30 + max(0, len(str(abs(value.digits))) - value.scale)
            context.Emax, context.Emin = 10 ** 6, -10 ** 6
            x = decimal.Decimal(value.digits).scaleb(-value.scale)
            if name == "e":
                if abs(x) > 2000:
                    raise Stop
                found = x.exp()
            elif name == "l":
                if x <= 0:
                    return Num(-(10 ** scale - 1) * 10 ** scale, scale)
                found = x.ln()
            elif name == "a":
                found = self._arctangent(x)
            else:
                pi = 4 * self._arctangent(decimal.Decimal(1))
                turn = x % (2 * pi) + (pi / 2 if name == "c" else 0)
                found = term = turn
                for n in range(1, 400):
                    self._step()
                    term = -term * turn * turn / ((2 * n) * (2 * n + 1))
                    found += term
                    if abs(term) < decimal.Decimal(10) ** (-scale - 20):
                        break
            return _checked(Num(int(found.scaleb(scale).to_integral_value(decimal.ROUND_DOWN)), scale))

    def _arctangent(self, x: decimal.Decimal) -> decimal.Decimal:
        halvings = 0
        while abs(x) > decimal.Decimal("0.05"):
            x, halvings = x / (1 + (1 + x * x).sqrt()), halvings + 1
        found, power, n = x, x, 1
        while abs(power) > decimal.Decimal(10) ** (-decimal.getcontext().prec) and n < 2000:
            self._step()
            power, n = -power * x * x, n + 2
            found += power / n
        return found * 2 ** halvings

    # -- writing -----------------------------------------------------------

    def written(self, value: Num) -> str:
        if not value.digits:
            return "0"
        sign, digits = "-" if value.digits < 0 else "", abs(value.digits)
        if self.obase == 10:
            text = str(digits).rjust(value.scale, "0")
            text = text[: len(text) - value.scale] + ("." + text[len(text) - value.scale:] if value.scale else "")
        else:
            whole, rest = divmod(digits, 10 ** value.scale)
            places = []
            while whole:
                whole, one = divmod(whole, self.obase)
                places.append(self._digit(one))
            text = "".join(reversed(places))
            if value.scale:
                text, unit = text + ".", 1
                while unit < 10 ** value.scale and len(text) < MAX_DIGITS:
                    one, rest = divmod(rest * self.obase, 10 ** value.scale)
                    text, unit = text + self._digit(one), unit * self.obase
        text = sign + text
        if len(text) > 69:
            text = "\\\n".join(text[i:i + 68] for i in range(0, len(text), 68))
        return text

    def _digit(self, one: int) -> str:
        return "0123456789ABCDEF"[one] if self.obase <= 16 else f" {one:0{len(str(self.obase - 1))}d}"


class _Parser:
    """The language's statements, as nested tuples."""

    def __init__(self, text: str) -> None:
        self.tokens: list[tuple[str, str]] = []
        self.at = self.depth = 0
        self.illegal: list[str] = []
        position = 0
        while position < len(text):
            blank = _SPACE.match(text, position)
            position = blank.end() if blank else position
            if position >= len(text):
                break
            match = _TOKEN.match(text, position)
            if match is None:
                self.illegal.append(text[position])
                position += 1
                continue
            for kind, found in zip(("number", "name", "text", "sign"), match.groups()):
                if found is not None:
                    self.tokens.append((kind, found))
            if text[position] == "\n" and match.group(4) != "\n":
                self.tokens.insert(-1, ("sign", "\n"))
            position = match.end()

    def _peek(self, *signs: str) -> bool:
        return self.at < len(self.tokens) and self.tokens[self.at][0] == "sign" and self.tokens[self.at][1] in signs

    def _take(self, *signs: str) -> Optional[str]:
        if self._peek(*signs):
            self.at += 1
            return self.tokens[self.at - 1][1]
        return None

    def _need(self, sign: str) -> None:
        if self._take(sign) is None:
            raise BadSyntax

    def program(self) -> list:
        found = []
        while self.at < len(self.tokens):
            if self._take("\n", ";"):
                continue
            found.append(self._statement())
            if found[-1][0] == "define":
                continue
            if self.at < len(self.tokens) and not self._peek("\n", ";"):
                raise BadSyntax
        return found

    def _statement(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise BadSyntax
        try:
            return self._one()
        finally:
            self.depth -= 1

    def _one(self):
        if self._take("{"):
            inner = []
            while not self._take("}"):
                if self.at >= len(self.tokens):
                    raise BadSyntax
                if not self._take("\n", ";"):
                    inner.append(self._statement())
            return "block", inner
        if self.at >= len(self.tokens):
            raise BadSyntax
        kind, word = self.tokens[self.at]
        if kind == "text":
            self.at += 1
            return "text", word[1:-1]
        if kind == "name" and word in ("quit", "halt", "break", "continue", "return", "print", "if", "while", "for", "define", "auto",
                                       "limits", "warranty"):
            self.at += 1
            if word in ("quit", "halt"):
                return ("quit",)
            if word in ("break", "continue", "return"):
                more = word == "return" and self.at < len(self.tokens) and not self._peek("\n", ";", "}")
                return "leave", word, self._expression() if more else None
            if word == "define":
                return self._definition()
            if word == "print":
                parts = []
                while True:
                    if self.at < len(self.tokens) and self.tokens[self.at][0] == "text":
                        parts.append(("text", self.tokens[self.at][1][1:-1]))
                        self.at += 1
                    else:
                        parts.append(self._expression())
                    if not self._take(","):
                        return "print", parts
            if word == "if":
                test = self._bracketed()
                self._blank()
                yes, no = self._statement(), None
                mark = self.at
                self._blank()
                if self.at < len(self.tokens) and self.tokens[self.at] == ("name", "else"):
                    self.at += 1
                    self._blank()
                    no = self._statement()
                else:
                    self.at = mark
                return "if", test, yes, no
            if word == "while":
                test = self._bracketed()
                self._blank()
                return "for", None, test, None, self._statement()
            if word == "for":
                self._need("(")
                first = None if self._peek(";") else self._expression()
                self._need(";")
                test = None if self._peek(";") else self._expression()
                self._need(";")
                after = None if self._peek(")") else self._expression()
                self._need(")")
                self._blank()
                return "for", first, test, after, self._statement()
            raise BadSyntax
        return "show", self._expression()

    def _definition(self):
        """``define f(x) { auto y; … }``"""
        if self.at < len(self.tokens) and self.tokens[self.at] == ("name", "void"):
            self.at += 1
        name, parameters, own = self._word(), [], []
        self._need("(")
        while not self._take(")"):
            parameters.append(self._word())
            self._take(",")
        self._blank()
        self._need("{")
        self._blank()
        if self.at < len(self.tokens) and self.tokens[self.at] == ("name", "auto"):
            self.at += 1
            while not self._take(";", "\n"):
                own.append(self._word())
                self._take(",")
        self.at -= 1
        self.tokens[self.at] = ("sign", "{")
        _block, body = self._one()
        return "define", name, parameters, own, body

    def _word(self) -> str:
        if self.at >= len(self.tokens) or self.tokens[self.at][0] != "name":
            raise BadSyntax
        self.at += 1
        return self.tokens[self.at - 1][1]

    def _blank(self) -> None:
        while self._take("\n"):
            pass

    def _bracketed(self):
        self._need("(")
        test = self._expression()
        self._need(")")
        return test

    def _expression(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise BadSyntax
        try:
            return self._binary(0)
        finally:
            self.depth -= 1

    _LEVELS = (("||",), ("&&",), ("==", "!=", "<", ">", "<=", ">="), ("+", "-"), ("*", "/", "%"))

    def _binary(self, level: int):
        if level == 2 and self._take("!"):
            return "not", self._binary(2)
        if level == len(self._LEVELS):
            return self._power()
        left = self._binary(level + 1)
        while True:
            operator = self._take(*self._LEVELS[level])
            if operator is None:
                return left
            left = "binary", operator, left, self._binary(level + 1)

    def _power(self):
        left = self._unary()
        return ("binary", "^", left, self._power()) if self._take("^") else left

    def _unary(self):
        if self._take("-"):
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise BadSyntax
            inner = "minus", self._unary()
            self.depth -= 1
            return inner
        change = self._take("++", "--")
        if change:
            return "change", 1 if change == "++" else -1, self._target(), False
        if self._take("("):
            inner = self._expression()
            self._need(")")
            return inner if inner[0] not in ("set", "change") else ("binary", "+", inner, ("number", "0"))
        if self.at >= len(self.tokens) or self.tokens[self.at][0] not in ("number", "name"):
            raise BadSyntax
        kind, word = self.tokens[self.at]
        if kind == "number":
            self.at += 1
            return "number", word
        if self.at + 1 < len(self.tokens) and self.tokens[self.at + 1] == ("sign", "("):
            self.at += 2
            arguments = []
            while not self._take(")"):
                arguments.append(self._expression())
                self._take(",")
            if len(arguments) != 1 and word in ("sqrt", "length", "scale"):
                raise BadSyntax
            return "call", word, arguments
        target = self._target()
        operator = self._take("=", "+=", "-=", "*=", "/=", "%=", "^=")
        if operator:
            return "set", operator, target, self._expression()
        change = self._take("++", "--")
        return ("change", 1 if change == "++" else -1, target, True) if change else target

    def _target(self):
        if self.at >= len(self.tokens) or self.tokens[self.at][0] != "name":
            raise BadSyntax
        word = self.tokens[self.at][1]
        if word in ("else", "if", "while", "for", "define", "print"):
            raise BadSyntax
        self.at += 1
        if self._take("["):
            index = self._expression()
            self._need("]")
            return "item", word, index
        return "name", word


def calculate(text: str, library: bool = False) -> tuple[str, str]:
    """Run a whole text: (standard output, standard error)."""
    worker = Calculator(library)
    try:
        worker.run(text)
    except Stop:
        pass
    return "".join(worker.out), "".join(worker.errors)
