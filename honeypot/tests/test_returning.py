"""What a visitor left is there when they come back (honeypot/core/returning.py).

Everything here goes over real SSH connections: it is the login, the end of
the session and the next login that have to agree.
"""

import asyncio

import asyncssh
import pytest

from honeypot.core.config import config
from honeypot.core.login_policy import login_policy
from honeypot.core.returning import returning
from honeypot.tests.test_ssh_terminal import PORT, _connect, _env, ingested, ssh  # noqa: F401 - fixtures


async def _do(*lines, **login):
    """One visit: each line a command of its own. Their output together."""
    said = ""
    async with _connect(**login) as conn:
        for line in lines:
            done = await conn.run(line)
            said += done.stdout + done.stderr
    await asyncio.sleep(0.1)
    return said


async def _payloads(ingested, count):  # noqa: F811
    return [await asyncio.wait_for(ingested.get(), timeout=10) for _ in range(count)]


def _returned(payload):
    return [e for e in payload["events"] if e["event_type"] == "returning_visitor"]


async def test_files_and_settings_are_still_there(ssh, ingested):  # noqa: F811
    await _do("mkdir -p /opt/.x; echo payload > /opt/.x/run; chmod 755 /opt/.x/run; rm /etc/issue.net",
              "echo '* * * * * /opt/.x/run' | crontab -", "hostnamectl set-hostname owned")
    said = await _do("cat /opt/.x/run; stat -c %a /opt/.x/run; ls /etc/issue.net; crontab -l; hostname")
    assert said.startswith("payload\n755\n* * * * * /opt/.x/run\nowned\n") and "No such file" in said


async def test_two_sessions_open_at_once_share_the_machine(ssh, ingested):  # noqa: F811
    async with _connect() as first:
        await first.run("echo one > /tmp/shared")
        assert await _do("cat /tmp/shared") == "one\n"


async def test_evidence_is_recorded_by_the_session_that_made_it_only(ssh, ingested):  # noqa: F811
    await _do("echo payload > /tmp/x")
    await _do("cat /tmp/x")
    first, second = await _payloads(ingested, 2)
    assert [u["remote_path"] for u in first["uploads"]] == ["/tmp/x"] and not _returned(first)
    assert second["uploads"] == []
    (event,) = _returned(second)
    assert event["address"] == "127.0.0.1" and not event.get("kind")


async def test_a_changed_password_is_the_only_one_that_works(ssh, ingested):  # noqa: F811
    await _do("echo 'root:Gh7-planted' | chpasswd")
    with pytest.raises(asyncssh.PermissionDenied):
        await _do("id")
    assert "uid=0(root)" in await _do("id", password="Gh7-planted")
    payloads = await _payloads(ingested, 2 if ingested.qsize() < 3 else ingested.qsize())
    events = [event for payload in payloads for event in _returned(payload)]
    assert [(e["kind"], e["account"]) for e in events if e.get("kind")] == [("password", "root")]


async def test_a_planted_key_opens_the_machine(ssh, ingested):  # noqa: F811
    key = asyncssh.generate_private_key("ssh-ed25519")
    public = key.export_public_key().decode().strip()
    options = dict(username="root", client_keys=[key], known_hosts=None, agent_path=None, password=None)
    with pytest.raises(asyncssh.PermissionDenied):
        async with asyncssh.connect("127.0.0.1", PORT, **options):
            pass
    await _do(f"mkdir -p /root/.ssh; echo '{public}' >> /root/.ssh/authorized_keys; touch /root/mine")
    async with asyncssh.connect("127.0.0.1", PORT, **options) as conn:
        assert (await conn.run("ls /root/mine")).stdout == "/root/mine\n"
    await asyncio.sleep(0.1)
    payloads = [ingested.get_nowait() for _ in range(ingested.qsize())]
    assert [e["kind"] for payload in payloads for e in _returned(payload)] == ["key"]


async def test_an_added_account_can_log_in(ssh, ingested):  # noqa: F811
    await _do("useradd -m -s /bin/bash ops2; echo ops2:Sesame-9 | chpasswd; usermod -aG sudo ops2")
    said = await _do("id -un; pwd; echo Sesame-9 | sudo -S id -un 2>/dev/null", username="ops2", password="Sesame-9")
    assert said == "ops2\n/home/ops2\nroot\n"


async def test_a_reboot_ends_the_session_and_empties_tmp(ssh, ingested):  # noqa: F811
    await _do("echo a > /tmp/gone; echo b > /root/kept")
    async with _connect() as conn:
        await conn.run("reboot")
        await asyncio.wait_for(conn.wait_closed(), 10)
    assert await _do("cat /root/kept; ls /tmp/gone 2>/dev/null; cut -d. -f1 /proc/uptime | awk '{print ($1 < 600)}'") == "b\n1\n"


async def test_another_address_finds_nothing_of_it(ssh, ingested):  # noqa: F811
    await _do("echo a > /tmp/mine; echo 'root:Gh7-planted' | chpasswd")
    assert returning.changed("127.0.0.1", "root")
    assert not returning.changed("198.51.100.4", "root") and returning.secret("198.51.100.4", "root") is None


async def test_a_machine_is_forgotten_with_the_accepted_login(ssh, ingested, monkeypatch):  # noqa: F811
    await _do("echo a > /tmp/mine")
    monkeypatch.setattr(config, "accepted_login_ttl", 0)
    login_policy.reset()
    assert await _do("ls /tmp/mine 2>/dev/null; echo end") == "end\n"


async def test_what_is_kept_is_bounded(session):
    from honeypot.core import returning as module
    from honeypot.core.shell_state import shell_states

    shell = shell_states.get(session)
    shell.client_ip = shell.place = "203.0.113.77"
    for number in range(12):
        shell.write_content(f"/tmp/{number}", b"x" * (3 * 1024 * 1024), False, "test")
    kept = returning.save(shell, ended=True)
    assert kept.weight <= module.MAX_CONTENT + module.ENTRY_COST * 40
    # The ones that did not fit keep their names.
    assert len(kept.files) == 12 > len(kept.contents)


async def _leave(count, content=b"x" * 1000):
    """That many visitors, each from an address of their own, each with a file."""
    from honeypot.core.shell_state import ShellState

    returning.reset()
    names = [f"203.0.113.{number}" for number in range(count)]
    for name in names:
        shell = ShellState()
        shell.client_ip = shell.place = name
        shell.write_content("/tmp/mine", content, False, "test")
        assert returning.save(shell, ended=True) is not None
    kept = list(returning._machines)
    returning.reset()
    return names, kept


async def test_all_machines_together_are_bounded(monkeypatch):
    from honeypot.core import returning as module

    monkeypatch.setattr(module, "MAX_EVERYWHERE", 200_000)
    names, kept = await _leave(12, b"x" * 40_000)
    # The oldest went, and nothing but the oldest.
    assert 2 <= len(kept) <= 5 and kept == names[-len(kept):]


async def test_the_number_of_machines_is_bounded(monkeypatch):
    from honeypot.core import returning as module

    monkeypatch.setattr(module, "MAX_MACHINES", 5)
    names, kept = await _leave(12)
    assert kept == names[-5:]


class TestHistory:
    async def test_history_is_written_at_logout_and_read_at_login(self, ssh, ingested):  # noqa: F811
        async def visit(*typed):
            async with _connect() as conn:
                process = await conn.create_process(term_type="vt100")
                process.stdin.write("".join(line + "\n" for line in typed) + "exit\n")
                return (await asyncio.wait_for(process.wait(), 15)).stdout

        await visit("echo first visit")
        await asyncio.sleep(0.1)
        shown = await visit("history", "echo !echo")
        assert "echo first visit" in shown.partition("history")[2]
        await asyncio.sleep(0.1)
        assert "echo first visit\nexit\nhistory\n" in await _do("cat /root/.bash_history")

    async def test_unset_histfile_leaves_none(self, ssh, ingested):  # noqa: F811
        async with _connect() as conn:
            process = await conn.create_process(term_type="vt100")
            process.stdin.write("unset HISTFILE\necho secret plan\nexit\n")
            await asyncio.wait_for(process.wait(), 15)
        await asyncio.sleep(0.1)
        assert "secret plan" not in await _do("cat /root/.bash_history")
