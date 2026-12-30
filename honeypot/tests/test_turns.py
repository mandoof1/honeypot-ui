"""One address cannot keep the others waiting (honeypot/core/turns.py)."""

import asyncio
import time

import pytest

from honeypot.core.turns import GRAIN, Turns, metered, turns


@pytest.fixture(autouse=True)
def _nobody():
    turns.reset()
    yield
    turns.reset()


def _work(seconds):
    until = time.perf_counter() + seconds
    while time.perf_counter() < until:
        pass


async def _busy(taking: Turns, who: str, done: dict, step: float = 0.01) -> None:
    while True:
        await taking.rest(who)
        _work(step)
        taking.charge(who, step)
        done[who] = done.get(who, 0) + 1


async def test_somebody_typing_never_waits():
    taking = Turns()
    started = time.perf_counter()
    for _ in range(50):
        await taking.rest("a")
        taking.charge("a", GRAIN / 100)
    assert time.perf_counter() - started < 0.5


async def test_many_shells_of_one_address_leave_time_for_the_rest():
    taking, done, waits = Turns(), {}, []
    shells = [asyncio.create_task(_busy(taking, "a", done)) for _ in range(30)]
    until = time.perf_counter() + 1.5
    while time.perf_counter() < until:
        before = time.perf_counter()
        await asyncio.sleep(0.005)
        waits.append(time.perf_counter() - before)
    for shell in shells:
        shell.cancel()
    # Thirty of them taking a step each in between would be 0.3 s every time.
    assert sorted(waits)[len(waits) // 2] < 0.02 and max(waits) < 0.25
    assert 10 < done["a"] < 100


async def test_an_address_with_more_shells_gets_no_more_of_it():
    taking, done = Turns(), {}
    shells = [asyncio.create_task(_busy(taking, "many", done)) for _ in range(20)]
    shells.append(asyncio.create_task(_busy(taking, "one", done)))
    await asyncio.sleep(2)
    for shell in shells:
        shell.cancel()
    assert done["one"] > done["many"] / 3


async def test_what_a_coroutine_uses_is_counted_and_its_result_comes_back():
    async def job():
        _work(0.03)
        await asyncio.sleep(0.05)
        _work(0.03)
        return "done"

    assert await metered(job(), "a") == "done"
    assert 0.05 < turns._account("a").owed < 0.1


async def test_a_metered_coroutine_can_fail_and_be_cancelled():
    async def fails():
        await asyncio.sleep(0)
        raise KeyError("x")

    with pytest.raises(KeyError):
        await metered(fails(), "a")

    cleaned = []

    async def waits():
        try:
            await asyncio.sleep(60)
        finally:
            cleaned.append(True)

    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(metered(waits(), "a"), 0.05)
    assert cleaned
