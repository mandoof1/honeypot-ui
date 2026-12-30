"""Control flow, shared by the two readers of a command line.

``capture/shell_writes.py`` works out what a line writes and ``core/modes.py``
what it prints. Which statements run, how often, and with what in ``$i`` has
to come out the same in both, or a payload written in a loop ends up in a
different file from the one ``ls`` shows. So neither decides: this does, and
asks them only to run one pipeline at a time.

:meth:`Walker.run` is a generator. It yields a :class:`Run` and is sent the
exit status back, or an :class:`Expand` and is sent the words. Being a
generator is what lets one of its callers be a coroutine and the other not.

Loops are bounded. A real ``while true`` never returns; the body is run
enough to record what it does and then the loop is left, which is the
nearest thing to it that still ends.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Generator, Optional, Protocol

from honeypot.core.shell_parser import (
    ArithmeticFor,
    Block,
    Case,
    For,
    Function,
    If,
    Stage,
    Statements,
    While,
)
from honeypot.core.shell_syntax import CLOSE, OPEN, glob_match, strip_markers

#: Pipelines one command line may run, loops unrolled. The parser caps how
#: many it will *read*; a loop is how a short line asks for more.
#: The time a line may use is bounded too, by whoever takes the walk, and an
#: endless loop usually ends on that.
MAX_STEPS = 100_000
#: Rounds of one loop, which need not hold a single pipeline.
MAX_ROUNDS = 100_000
#: Functions calling functions.
MAX_CALLS = 12
MAX_FUNCTIONS = 64


class ShellExit(Exception):
    """``exit``: thrown into the walk, it leaves the enclosing shell."""

    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


class Abandoned(ShellExit):
    """The rest of a line typed at a prompt is dropped; the shell stays."""


class ShellReturn(ShellExit):
    """``return``: it leaves the enclosing function."""


class _Jump(Exception):
    """``break`` and ``continue``."""

    def __init__(self, leaves: bool, count: int) -> None:
        super().__init__()
        self.leaves = leaves
        self.count = count


@dataclass
class Run:
    """Run this pipeline. ``skipped`` when the shell would not have.

    Only a walker built with ``read_skipped`` yields those: the right of an
    ``||`` after a success still holds the payload the loader falls back to.
    """

    stages: list[Stage]
    skipped: bool = False


@dataclass
class Expand:
    """Expand these words. ``whole`` keeps each one a single word."""

    words: list[str]
    whole: bool = False


_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class Host(Protocol):
    """What the walk needs from the shell it is walking in."""

    functions: dict[str, Stage]

    def assign(self, name: str, value: str) -> None: ...
    def arithmetic(self, expression: str) -> Optional[int]: ...
    def refuse_name(self, name: str) -> int: ...
    def push(self) -> Any: ...
    def pop(self, saved: Any) -> None: ...
    def call(self, arguments: Optional[list[str]]) -> Any: ...
    def end_call(self, saved: Any) -> None: ...


Walk = Generator[Any, Any, int]


@dataclass
class Budget:
    """Pipelines run so far, shared by a line and the shells it starts."""

    steps: int = 0
    #: It has slept for as long as one line may. What follows still runs, but
    #: a loop that sleeps is not gone round again: ``while true; do …; sleep
    #: 60; done`` would otherwise do a week's work in a second.
    waited_out: bool = False
    #: One was left like that, so in the background it is still running.
    endless: bool = False

    def tired(self) -> bool:
        """Whether a loop stops here because the line has waited enough."""
        self.endless = self.endless or self.waited_out
        return self.waited_out


class Walker:
    def __init__(self, host: Host, read_skipped: bool = False, budget: Optional[Budget] = None) -> None:
        self.host = host
        self.read_skipped = read_skipped
        self.budget = budget or Budget()
        self.calls = 0
        self.status = 0
        #: Loops being walked, and conditions, where ``set -e`` lets a
        #: command fail.
        self.loops = 0
        self.conditions = 0

    @property
    def spent(self) -> bool:
        return self.budget.steps >= MAX_STEPS

    # -- lists ------------------------------------------------------------

    def run(self, statements: Statements, skipped: bool = False) -> Walk:
        """Walk a list; the status of its last pipeline is returned."""
        try:
            return (yield from self._list(statements, skipped))
        except _Jump:
            # `break` outside a loop does nothing.
            return self.status

    def _list(self, statements: Statements, skipped: bool) -> Walk:
        status = self.status
        for index, (connector, stages) in enumerate(statements):
            if self.spent:
                return status
            skip = skipped or (connector == "&&" and status != 0) or (connector == "||" and status == 0)
            if skip and not self.read_skipped:
                continue
            result = yield from self._pipeline(stages, skip)
            if not skip:
                self.status = status = result
                followed = index + 1 < len(statements) and statements[index + 1][0] in ("&&", "||")
                if result and not followed and not self.conditions and not stages[0].negate and (
                    getattr(self.host, "stops_on_error", False)
                ):
                    raise ShellExit(result)
        return status

    def _condition(self, statements: Statements) -> Walk:
        """The list after ``if``, ``while`` or ``until``: its status decides."""
        self.conditions += 1
        try:
            return (yield from self._list(statements, False))
        finally:
            self.conditions -= 1

    def _pipeline(self, stages: list[Stage], skip: bool) -> Walk:
        first = stages[0]
        # In the background it is the host's to run: nobody waits for it.
        apart = first.background and not skip
        if len(stages) == 1 and first.body is not None and not first.redirects and first.heredoc is None and not first.timed and not apart:
            result = yield from self._body(first.body, skip)
        elif len(stages) == 1 and self._is_jump(first) and (self.loops or skip):
            if skip:
                return 0
            word = strip_markers(first.words[0])
            count = strip_markers(first.words[1]) if len(first.words) > 1 else "1"
            levels = int(count[:3]) if count.isdecimal() else 1
            raise _Jump(word == "break", min(levels, self.loops))  # no further out than there are loops
        elif len(stages) == 1 and self.is_call(first) and not first.redirects and not first.timed and not apart:
            if skip:
                return 0
            words = yield Expand(first.words)
            result = yield from self.call(words)
        else:
            self.budget.steps += 1
            result = yield Run(stages, skip)
        if first.negate:
            result = int(result == 0)
        return result

    @staticmethod
    def _is_jump(stage: Stage) -> bool:
        return bool(stage.words) and stage.words[0] in ("break", "continue")

    # -- functions --------------------------------------------------------

    def is_call(self, stage: Stage) -> bool:
        return bool(stage.words) and stage.words[0] in self.host.functions

    def call(self, words: list[str]) -> Walk:
        """Run the function ``words[0]`` with the rest as its arguments."""
        body = self.host.functions.get(words[0]) if words else None
        if body is None or self.calls >= MAX_CALLS:
            return 0
        self.calls += 1
        saved = self.host.call(words[1:])
        try:
            return (yield from self._pipeline([body], False))
        except ShellReturn as returned:
            return returned.status
        finally:
            self.host.end_call(saved)
            self.calls -= 1

    def nested(self, stage: Stage) -> Walk:
        """A compound command or call that is part of a pipeline.

        Its caller has already dealt with the redirections.
        """
        try:
            if stage.body is not None:
                return (yield from self._body(stage.body, False))
            words = yield Expand(stage.words)
            return (yield from self.call(words))
        except _Jump:
            return 0

    # -- compound commands ------------------------------------------------

    def _body(self, body: Any, skip: bool) -> Walk:
        if isinstance(body, Block):
            return (yield from self._block(body, skip))
        if isinstance(body, If):
            return (yield from self._if(body, skip))
        if isinstance(body, For):
            return (yield from self._for(body, skip))
        if isinstance(body, ArithmeticFor):
            return (yield from self._arithmetic_for(body, skip))
        if isinstance(body, While):
            return (yield from self._while(body, skip))
        if isinstance(body, Case):
            return (yield from self._case(body, skip))
        if isinstance(body, Function):
            if any(ch in body.name for ch in "$'\"\\"):
                return self.host.refuse_name(body.name)
            functions = self.host.functions
            if body.name in functions or len(functions) < MAX_FUNCTIONS:
                functions[body.name] = body.body
        return 0

    def _block(self, body: Block, skip: bool) -> Walk:
        if not body.subshell or skip:
            return (yield from self._list(body.statements, skip))
        saved = self.host.push()
        try:
            try:
                result = yield from self.run(body.statements)
            except ShellExit as left:
                result = left.status
            leaving = getattr(self.host, "leaving", None)
            for statements in [leaving()] if leaving is not None else []:
                yield from self.run(statements)
            return result
        finally:
            self.host.pop(saved)

    def _if(self, body: If, skip: bool) -> Walk:
        result = 0
        taken = skip
        for condition, branch in body.branches:
            if taken:
                if self.read_skipped:
                    yield from self._list(condition, True)
                    yield from self._list(branch, True)
                continue
            held = (yield from self._condition(condition)) == 0
            if held:
                taken = True
                self.status = 0
                result = yield from self._list(branch, False)
            elif self.read_skipped:
                yield from self._list(branch, True)
        if body.otherwise is not None:
            if not taken:
                self.status = 0
                result = yield from self._list(body.otherwise, False)
            elif self.read_skipped:
                yield from self._list(body.otherwise, True)
        return result

    def _case(self, body: Case, skip: bool) -> Walk:
        value = (yield Expand([body.word], whole=True))[0]
        result = 0
        taken = skip
        for index, (patterns, branch) in enumerate(body.branches):
            if not taken:
                shapes = yield Expand(patterns, whole=True)
                if any(glob_match(shape, value) for shape in shapes):
                    taken = index not in body.open_ended
                    result = yield from self._list(branch, False)
                    continue
            if self.read_skipped:
                yield from self._list(branch, True)
        return result

    # -- loops ------------------------------------------------------------

    def _round(self, statements: Statements) -> Generator[Any, Any, tuple[int, bool]]:
        """One pass through a loop body: (status, whether the loop is left)."""
        self.loops += 1
        try:
            return (yield from self._list(statements, False)), False
        except _Jump as jump:
            if jump.count > 1:
                raise _Jump(jump.leaves, jump.count - 1) from None
            return 0, jump.leaves
        finally:
            self.loops -= 1

    def _for(self, body: For, skip: bool) -> Walk:
        words = body.words if body.words is not None else [OPEN + "V@" + CLOSE]
        if skip:
            return (yield from self._list(body.body, True))
        if not _NAME.fullmatch(body.name):
            return self.host.refuse_name(body.name)
        result = 0
        values = yield Expand(words)
        menu = getattr(self.host, "menu", None) if body.select else None
        while menu is not None and not self.spent:
            chosen = menu(values)
            if chosen is None:
                return 1
            self.host.assign(body.name, chosen)
            result, left = yield from self._round(body.body)
            if left:
                return result
        for value in values[:MAX_ROUNDS]:
            if self.spent or self.budget.tired():
                break
            trace = getattr(self.host, "trace_loop", None)
            if trace is not None:
                trace(body)
            self.host.assign(body.name, value)
            result, left = yield from self._round(body.body)
            if left:
                break
        return result

    def _arithmetic_for(self, body: ArithmeticFor, skip: bool) -> Walk:
        if skip:
            return (yield from self._list(body.body, True))
        self.host.arithmetic(body.start)
        result = 0
        for _ in range(MAX_ROUNDS):
            if self.spent or self.budget.tired() or (body.condition and not self.host.arithmetic(body.condition)):
                break
            result, left = yield from self._round(body.body)
            if left:
                break
            self.host.arithmetic(body.step)
        return result

    def _while(self, body: While, skip: bool) -> Walk:
        if skip:
            yield from self._list(body.condition, True)
            return (yield from self._list(body.body, True))
        result = 0
        for _ in range(MAX_ROUNDS):
            if self.spent or self.budget.tired():
                break
            held = (yield from self._condition(body.condition)) == 0
            if held == body.until:
                break
            result, left = yield from self._round(body.body)
            if left:
                break
        return result


def drive(walk: Walk, run: Callable[[Run], int], expand: Callable[[Expand], list[str]]) -> int:
    """Take a walk to its end with plain functions."""
    answer: Any = None
    while True:
        try:
            step = walk.send(answer)
        except StopIteration as finished:
            return finished.value or 0
        answer = run(step) if isinstance(step, Run) else expand(step)
