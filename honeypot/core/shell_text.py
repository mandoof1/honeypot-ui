"""Commands written back out the way bash prints them.

``declare -f``, ``type`` and ``jobs`` show code that was read some time ago,
in bash's own layout and not in the author's. The parser leaves the place each
command stood at; simple commands are copied from there, so that their quoting
survives, and the structure around them comes from the tree.
"""

from __future__ import annotations

import re

from honeypot.core.shell_parser import (
    ArithmeticFor, Block, Case, For, Function, If, Redirect, Stage, Statements, While,
)
from honeypot.core.shell_syntax import strip_markers

#: The most text printed for one function.
MAX_TEXT = 65_536
_PIECE = re.compile(r"""'[^']*'|"(?:\\.|[^"\\])*"|\\.|\$\((?:[^()]|\([^()]*\))*\)|`[^`]*`|(?P<redirect>&?(?:>>|>\||<<<|<>|[<>])(?![&(<>]))[ \t]*|(?P<space>\s+)|.""", re.S)


def _tidy(text: str) -> str:
    """A simple command with single spaces and one after each redirection."""
    def piece(match: re.Match) -> str:
        return match.group("redirect") + " " if match.group("redirect") else " " if match.group("space") else match.group()

    return _PIECE.sub(piece, text[:MAX_TEXT]).strip()


def _source(stage: Stage) -> str:
    text, start, end = stage.span
    return text[start:end]


def _redirects(redirects: list[Redirect]) -> str:
    out = ""
    for redirect in redirects:
        number = "" if redirect.fd == (0 if redirect.op.startswith("<") else 1) else str(redirect.fd)
        target = strip_markers(redirect.target)
        out += f" {number or 1}>&{target}" if redirect.op == ">&" else f" {number}{redirect.op} {target}"
    return out


class _Printer:
    def __init__(self, in_function: bool) -> None:
        self.in_function = in_function

    def list(self, statements: Statements, indent: int) -> str:
        out, behind = "", False
        for position, (connector, stages) in enumerate(statements):
            if position:
                if connector in ("&&", "||"):
                    out += f" {connector} "
                elif behind:
                    out += " "
                else:
                    out += ";\n" + " " * indent if self.in_function else "; "
            out += self.pipeline(stages, indent)
            behind = stages[0].background
            out += " &" if behind else ""
            if len(out) > MAX_TEXT:
                break
        return out

    def pipeline(self, stages: list[Stage], indent: int) -> str:
        return {"t": "time ", "p": "time -p "}.get(stages[0].timed, "") + ("! " if stages[0].negate else "") + " | ".join(self.stage(stage, indent) for stage in stages)

    def _body(self, statements: Statements, indent: int) -> str:
        text = self.list(statements, indent + 4)
        return " " * (indent + 4) + text + ("" if text.endswith("&") else ";") + "\n"

    def _head(self, stage: Stage, first: Statements) -> str:
        """The source from the keyword to where the body begins."""
        text, start, _end = stage.span
        begins = first[0][1][0].span[1] if first else start
        return re.sub(r"[\s;]*(?:\bdo|\bin|\{)?\s*$", "", text[start:begins])

    def stage(self, stage: Stage, indent: int) -> str:
        body, margin = stage.body, " " * indent
        if body is None:
            return _tidy(_source(stage))
        if isinstance(body, Function):
            return f"{body.name} () \n{margin}" + self.function_body(body.body, indent)
        if isinstance(body, Block):
            if body.subshell:
                text = f"( {self.list(body.statements, indent)} )"
            elif self.in_function:
                text = f"{{ \n{' ' * (indent + 4)}{self.list(body.statements, indent + 4)}\n{margin}}}"
            else:
                text = f"{{ {self.list(body.statements, indent)}; }}"
        elif isinstance(body, While):
            text = (f"{'until' if body.until else 'while'} {self.list(body.condition, indent)}; do\n"
                    f"{self._body(body.body, indent)}{margin}done")
        elif isinstance(body, For):
            head = _tidy(self._head(stage, body.body))
            text = f"{head};\n{margin}do\n{self._body(body.body, indent)}{margin}done"
        elif isinstance(body, ArithmeticFor):
            text = (f"for (({body.start}; {body.condition}; {body.step}))\n{margin}do\n"
                    f"{self._body(body.body, indent)}{margin}done")
        elif isinstance(body, If):
            text = self._if(body, indent)
        else:
            text = self._case(stage, body, indent)
        return text + _redirects(stage.redirects)

    def _if(self, body: If, indent: int) -> str:
        margin = " " * indent
        condition, then = body.branches[0]
        text = f"if {self.list(condition, indent)}; then\n{self._body(then, indent)}"
        if len(body.branches) > 1:
            # An elif is an if inside the else.
            rest = self._if(If(body.branches[1:], body.otherwise), indent + 4)
            text += f"{margin}else\n{margin}    {rest};\n"
        elif body.otherwise:
            text += f"{margin}else\n{self._body(body.otherwise, indent)}"
        return text + f"{margin}fi"

    def _case(self, stage: Stage, body: Case, indent: int) -> str:
        margin = " " * indent
        word = re.match(r"case\s+(.*?)\s+in(?=\s|$)", _source(stage)[:4096], re.S)
        text = f"case {word.group(1) if word else strip_markers(body.word)} in \n"
        for patterns, statements in body.branches:
            text += f"{margin}    {' | '.join(strip_markers(p) for p in patterns)})\n"
            text += f"{margin}        {self.list(statements, indent + 8)}\n" if statements else ""
            text += f"{margin}    ;;\n"
        return text + f"{margin}esac"

    def function_body(self, body: Stage, indent: int) -> str:
        """A function's body always stands in braces."""
        margin = " " * indent
        if isinstance(body.body, Block) and not body.body.subshell:
            return self.stage(body, indent)
        return f"{{ \n{margin}    {self.stage(body, indent + 4)}\n{margin}}}"


def function_text(name: str, body: Stage) -> str:
    """What ``declare -f name`` prints."""
    return f"{name} () \n{_Printer(True).function_body(body, 0)}\n"[:MAX_TEXT]


def command_text(stages: list[Stage]) -> str:
    """One pipeline as ``jobs`` shows it."""
    return _Printer(False).pipeline(stages, 0)[:MAX_TEXT]
