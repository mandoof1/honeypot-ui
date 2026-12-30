"""A deadline for work that does not give way by itself.

Every session shares one event loop. A line that makes one function slow, by
an input nobody thought of, therefore stops every other session, the
heartbeat and the health check for as long as it takes. The limits inside
the emulator are there to keep that from happening; this is for the day one
of them is missing. It interrupts the function where it stands.

    try:
        with deadline(0.5):
            answer = work()
    except Overrun:
        answer = ...

:class:`Overrun` is not an :class:`Exception`, so that a handler inside the
work which expects trouble of its own does not swallow it. What the work was
changing may be left half changed: only state belonging to one session
should be touched under a deadline.

Memory is watched the same way: a program of one line can make a gigabyte out
of strings that are each within bounds, well inside any deadline, and the
container the engine runs in ends with every session in it.

Time is processor time of this process. On a thread other than the main one,
or a system without interval timers, there is no deadline and the block just
runs.
"""

from __future__ import annotations

import ctypes
import gc
import resource
import signal
import threading

#: How much bigger the process may get while a block runs, and how often that
#: is looked at.
MAX_GROWTH = 96 * 1024 * 1024
TICK = 0.01
#: How much a block may leave behind before it is cleared away at once.
LEFT_BEHIND = 16 * 1024 * 1024


class Overrun(BaseException):
    """The work ran past its deadline, or took too much memory."""


def resident() -> int:
    """Bytes of memory the process holds now."""
    try:
        with open("/proc/self/statm", "rb") as file:
            return int(file.read().split()[1]) * resource.getpagesize()
    except (OSError, ValueError, IndexError):
        return 0


def _used() -> float:
    spent = resource.getrusage(resource.RUSAGE_SELF)
    return spent.ru_utime + spent.ru_stime


_AVAILABLE = hasattr(signal, "setitimer") and hasattr(signal, "SIGPROF")
_active = False
#: When the block that is running has had its time, and its limit of memory.
_until, _most = 0.0, 0
#: Whether a block has grown the process since :func:`settle` was last called.
_grown = False


def _expired(_signum, frame) -> None:
    # Not while the deadline itself is being set or lifted: raised there, it
    # would leave the timer running for whatever comes next.
    if _active and not (frame is not None and frame.f_code in _OWN) and (_used() >= _until or resident() > _most):
        raise Overrun


class deadline:  # noqa: N801 - used like open()
    """Raise :class:`Overrun` in the block once it has used ``seconds``.

    Inside another one it does nothing: the outer deadline stands.
    """

    def __init__(self, seconds: float) -> None:
        self.seconds = max(seconds, 0.001)
        self._mine = False

    def __enter__(self) -> "deadline":
        global _active, _until, _most
        if _AVAILABLE and not _active and threading.current_thread() is threading.main_thread():
            if signal.getsignal(signal.SIGPROF) is not _expired:
                signal.signal(signal.SIGPROF, _expired)
            _until, _most = _used() + self.seconds, resident() + MAX_GROWTH
            self._mine = _active = True
            # Again and again, also once the time is up: an exception raised
            # inside a destructor is printed and forgotten.
            signal.setitimer(signal.ITIMER_PROF, min(self.seconds, TICK), TICK)
        return self

    def __exit__(self, *_exc) -> None:
        global _active, _grown
        if self._mine:
            _active = self._mine = False
            signal.setitimer(signal.ITIMER_PROF, 0)
            _grown = _grown or resident() > _most - MAX_GROWTH + LEFT_BEHIND


def settle() -> None:
    """Give back what a program that is gone has left, if it was a lot.

    The scopes of a visitor's program refer to each other, so its strings
    stay until Python next looks for such cycles. That is rare, because it
    counts objects and not their size, and by then the next program has
    started from there.
    """
    global _grown
    if _grown and not _active:
        _grown = False
        gc.collect()
        try:
            ctypes.CDLL(None).malloc_trim(0)
        except (OSError, AttributeError):  # another C library
            pass


_OWN = (deadline.__enter__.__code__, deadline.__exit__.__code__)
