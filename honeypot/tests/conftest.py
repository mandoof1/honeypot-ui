"""Fixtures for the engine tests.

The engine had no tests. Its emulation is the part of the system an attacker
actually touches, and the part where a wrong answer costs intelligence rather
than raising an exception — a shell that replies "command not found" to wget
does not fail, it just quietly stops learning anything.
"""

import os
import sys
import tempfile

import pytest
import pytest_asyncio

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

# One host for every run, and nobody's captures. The suite used to read the
# identity stored under ./data, or draw a new one where there was none, and
# what it then found depended on the machine it ran on. Set the variable to
# run it as another host.
_CAPTURES = tempfile.TemporaryDirectory(prefix="honeypot-tests-")
os.environ.setdefault("HONEYPOT_IDENTITY_SEED", "4611686018427387905")
os.environ["HONEYPOT_CAPTURE_DIR"] = os.path.join(_CAPTURES.name, "sessions")
os.environ["HONEYPOT_FILE_CAPTURE_DIR"] = os.path.join(_CAPTURES.name, "uploads")

from honeypot.core import modes  # noqa: E402
from honeypot.core.session import session_manager  # noqa: E402
from honeypot.core.shell_state import shell_states  # noqa: E402
from honeypot.security.rate_limiter import rate_limiter  # noqa: E402


# An emulated command that fails is hidden from a visitor, not from a test.
modes.STRICT = True


@pytest.fixture(autouse=True)
def _fresh_rate_limiter():
    """Admission state is process-wide; every test connects from loopback,
    so without this a long run blocks 127.0.0.1 partway through the suite."""
    rate_limiter.reset()
    yield
    rate_limiter.reset()


@pytest.fixture(autouse=True)
def _nobody_has_been_here():
    """Every test's visitor has the same address, and what one leaves on the
    machine would be there for the next (honeypot/core/returning.py)."""
    from honeypot.core import webroot
    from honeypot.core.returning import returning
    from honeypot.core.turns import turns

    for forget in (shell_states.clear, returning.reset, turns.reset, webroot.forget):
        forget()
    yield
    for forget in (returning.reset, turns.reset, webroot.forget):
        forget()


@pytest_asyncio.fixture
async def session():
    """A live session id, with its shell state torn down afterwards."""
    session_id = await session_manager.create_session("ssh", "203.0.113.77", 44321)
    yield session_id
    shell_states.drop(session_id)


@pytest.fixture(autouse=True)
def _short_web_session_idle(monkeypatch):
    """Web sessions end HONEYPOT_HTTP_SESSION_IDLE seconds after a client's
    last request (30 by default), which is longer than any test waits for a
    session to arrive. Keep the coalescing path the deployment runs, with an
    idle window short enough to wait for; tests that need another value set
    it themselves."""
    from honeypot.core.config import config

    monkeypatch.setattr(config, "http_session_idle", 0.2)


@pytest.fixture(autouse=True)
def _no_failed_login_delay(monkeypatch):
    """A refused login waits two to three seconds, as the real daemons do
    (honeypot/core/login_delay.py). That is right for a deployment and would
    add minutes to a suite that refuses passwords all the time; the tests of
    the delay itself set the values they need."""
    from honeypot.core.config import config

    monkeypatch.setattr(config, "ssh_fail_delay", 0.0)
    monkeypatch.setattr(config, "telnet_fail_delay", 0.0)
    monkeypatch.setattr(config, "ftp_fail_delay", 0.0)
