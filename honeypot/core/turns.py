"""Taking turns with the processor.

One event loop answers every visitor, sends the heartbeat and serves the
health check. A limit on what one line may use does not help against forty
shells running ``while :; do :; done`` side by side: each stays within its
own share, and together they keep everybody else waiting.

So the time spent on emulation is counted against the address it was spent
for, over all its shells. An address that has used some waits before it goes
on: as long as it has just worked, times the number of addresses doing the
same, and up to four times that when it has been at it for a while. All the
shells together therefore leave about half the processor to the rest of the
engine, and one address cannot take another's part of it. Somebody typing
ordinary commands never waits.
"""

from __future__ import annotations

import asyncio
import itertools
import math
import time
import types
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Coroutine

#: Seconds an address may use before it pauses: below this, giving way for
#: one turn of the loop is enough.
GRAIN = 0.02
#: Longest single sleep. A visitor that disconnects is noticed in between.
LONGEST = 1.0
#: Use is forgotten over about this many seconds, and this much of it doubles
#: the pauses.
MEMORY = 30.0
PATIENCE = 4.0
MAX_ACCOUNTS = 4096


@dataclass
class _Account:
    #: Seconds used and not yet waited for.
    owed: float = 0.0
    #: When the address may go on.
    free_at: float = 0.0
    #: Seconds used lately, as of ``counted``.
    lately: float = 0.0
    counted: float = 0.0


class Turns:
    def __init__(self) -> None:
        self._accounts: OrderedDict[str, _Account] = OrderedDict()

    def _account(self, who: str) -> _Account:
        account = self._accounts.get(who)
        if account is None:
            while len(self._accounts) >= MAX_ACCOUNTS:
                self._accounts.popitem(last=False)
            account = self._accounts[who] = _Account(counted=time.monotonic())
        else:
            self._accounts.move_to_end(who)
        return account

    def charge(self, who: str, seconds: float) -> None:
        """Count processor time against an address."""
        now, account = time.monotonic(), self._account(who)
        account.lately = account.lately * math.exp((account.counted - now) / MEMORY) + seconds
        account.counted = now
        account.owed += seconds

    def _others(self, now: float, mine: _Account) -> int:
        """How many other addresses are at work, of those seen last."""
        recent = itertools.islice(reversed(self._accounts.values()), 64)
        return sum(account.free_at > now and account is not mine for account in recent)

    async def rest(self, who: str) -> None:
        """Let the others go first, for as long as this address owes them."""
        account = self._account(who)
        await asyncio.sleep(0)
        while True:
            now = time.monotonic()
            if account.owed > GRAIN:
                # With n addresses at work each gets one part in 2n: together
                # they use half.
                pause = account.owed * (2 * self._others(now, account) + 1) * (1.0 + min(3.0, account.lately / PATIENCE))
                account.free_at, account.owed = max(now, account.free_at) + pause, 0.0
            if account.free_at <= now:
                return
            # Several shells of one address wake at the same moment. The
            # first to go on owes again, and the rest go round once more.
            await asyncio.sleep(min(LONGEST, account.free_at - now))

    def reset(self) -> None:
        """Forget everybody (tests)."""
        self._accounts.clear()


turns = Turns()


@types.coroutine
def metered(work: Coroutine, who: str) -> Any:
    """Await ``work``, counting the time it keeps the loop for ``who``."""
    step, given = work.send, None
    while True:
        began = time.perf_counter()
        try:
            wanted = step(given)
        except StopIteration as finished:
            return finished.value
        finally:
            turns.charge(who, time.perf_counter() - began)
        try:
            given = yield wanted
            step = work.send
        except GeneratorExit:
            work.close()
            raise
        except BaseException as problem:  # handed on to where it is awaited
            step, given = work.throw, problem
