"""Somebody at the decoy's prompt: types, waits for the screen, reads it.

The next thing is typed once the screen has been still for a moment, as a
person or an ``expect`` script would, so a test reads as a script of keys.
"""

import asyncio
import re
import time

from honeypot.capture import shell_capture
from honeypot.core import shell_dispatch
from honeypot.core.session import session_manager
from honeypot.core.shell_state import shell_states
from honeypot.core.terminal import Hangup, Terminal
from honeypot.emulators.ssh import _SessionState

STILL = 0.05
ENTER, CTRL_C, CTRL_D, CTRL_Z = "\r", "\x03", "\x04", "\x1a"


class Pause(float):
    """Seconds to wait before the next key."""


class Keys(str):
    """Typed as they are, without Enter: ``Keys("dd")`` in vi."""


class Screen(str):
    """What was shown, with what the session recorded."""

    record = None
    shell = None

    def after(self, marker: str) -> str:
        return self.partition(marker)[2]

    @property
    def lines(self) -> list[str]:
        return self.split("\n")

    def events(self, kind: str) -> list[dict]:
        return [e for e in self.record.network_events if e.get("event_type") == kind]


async def typed(*entries, user: str = "root", keys: bool = False, limit: float = 25, term: str = "vt100") -> Screen:
    """Type each entry and return the screen.

    A string is a line and gets its Enter, unless it holds a control
    character or ``keys`` is set; a :class:`Pause` waits. ``term`` is a plain
    terminal unless said, so that a screen reads without a window title.
    """
    session_id = await session_manager.create_session("ssh", "203.0.113.77", 44321)
    todo, shown, last = list(entries), [], [time.monotonic()]

    async def receive() -> str:
        while time.monotonic() - last[0] < STILL:
            await asyncio.sleep(0.01)
        if not todo:
            raise Hangup
        entry = todo.pop(0)
        if isinstance(entry, Pause):
            await asyncio.sleep(entry)
            return await receive()
        return entry if keys or isinstance(entry, Keys) or re.search(r"[\x00-\x1f]", entry) else entry + ENTER

    async def send(data: bytes) -> None:
        last[0] = time.monotonic()
        shown.append(data)

    state = _SessionState()
    state.session_id, state.username, state.is_root, state.authenticated = session_id, user, user == "root", True
    state.cwd, state.is_root = shell_dispatch.start_shell(session_id, user, "203.0.113.77", 44321)
    shell_states.attach(session_id, term)
    try:
        await asyncio.wait_for(
            shell_dispatch.interactive(session_id, "203.0.113.77", state, Terminal(receive, send), 4096), limit)
    except Hangup:
        pass
    screen = Screen(b"".join(shown).decode("utf-8", "replace").replace("\r\n", "\n"))
    screen.record = await session_manager.get_session(session_id)
    screen.shell = shell_states.peek(session_id)
    await shell_capture.flush_session_files(session_id, screen.shell)
    shell_states.drop(session_id)
    return screen
