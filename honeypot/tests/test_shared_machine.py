"""Every connection of one address is on the same live machine.

``test_returning.py`` covers what is there at the next visit; this is what a
second window sees of the first while both are open.
"""

import asyncio
import contextlib
import re

import asyncssh
import pytest

from honeypot.core import returning as kept
from honeypot.core.returning import guessable, returning
from honeypot.core.shell_state import MAX_NAME_BYTES, shell_states
from honeypot.tests.test_returning import _do, _payloads
from honeypot.tests.test_ssh_terminal import _connect, _env, ingested, ssh  # noqa: F401 - fixtures


class _Window:
    """A terminal somebody types in."""

    def __init__(self, process):
        self.process = process

    async def type(self, line, seconds=0.5):
        self.process.stdin.write(line + "\n")
        said = ""
        try:
            while True:
                part = await asyncio.wait_for(self.process.stdout.read(65536), seconds)
                if not part:
                    return said + "<closed>"
                said += part
        except asyncio.TimeoutError:
            return re.sub(r"\x1b\][^\x07]*\x07|\x1b\[[?0-9;]*[a-zA-Z]", "", said).replace("\r\n", "\n")


async def _window(conn):
    window = _Window(await conn.create_process(term_type="vt100"))
    await window.type("", 0.7)
    return window


async def test_what_one_window_does_the_other_sees(ssh, ingested):  # noqa: F811
    async with _connect() as one, _connect() as two:
        first, second = await _window(one), await _window(two)
        async with two.start_sftp_client() as sftp, sftp.open("/tmp/tool", "w") as file:
            await file.write("echo it ran\n")
        assert "it ran\n" in await first.type("sh /tmp/tool")
        await second.type("systemctl stop cron; mkdir /opt/new; rm /etc/issue.net")
        said = await first.type("systemctl is-active cron; ls -d /opt/new /etc/issue.net")
        assert "inactive\n" in said and "/opt/new\n" in said and "'/etc/issue.net': No such file" in said


async def test_each_window_has_a_terminal_of_its_own(ssh, ingested):  # noqa: F811
    async with _connect() as one, _connect() as two:
        first, second = await _window(one), await _window(two)
        assert "/dev/pts/0\n" in await first.type("tty") and "/dev/pts/1\n" in await second.type("tty")
        assert " pts/0 " in (said := await second.type("who")) and " pts/1 " in said
        assert "2 users" in await first.type("uptime")
        await first.type("sleep 300 &")
        assert re.search(r"pts/0 .* sleep 300\n", await second.type("ps aux"))
        # Somewhere to stand, variables and jobs are each shell's own.
        await first.type("cd /var/log; X=1")
        said = await second.type("pwd; echo [$X]; jobs")
        assert "/root\n[]\n" in said and "sleep" not in said.partition("[]")[2]


async def test_a_command_without_a_terminal_has_none(ssh, ingested):  # noqa: F811
    said = await _do("ps aux | tail -5; w; who")
    assert "@notty" in said and "pts/" not in said and " 0 users" in said


async def test_one_window_can_close_the_other(ssh, ingested):  # noqa: F811
    async with _connect() as one, _connect() as two:
        first, second = await _window(one), await _window(two)
        said = await second.type("ps -t pts/0 -o pid= | tail -1; kill -9 $(ps -t pts/0 -o pid= | tail -1); echo done")
        assert "done" in said
        await asyncio.wait_for(one.wait_closed(), 5)
        assert " pts/0 " not in await second.type("who")
        del first


async def test_a_reboot_closes_every_window(ssh, ingested):  # noqa: F811
    async with _connect() as one, _connect() as two:
        first, second = await _window(one), await _window(two)
        await first.type("echo x > /tmp/gone; echo x > /root/kept")
        with contextlib.suppress(asyncssh.ConnectionLost):
            await second.type("reboot")
        await asyncio.wait_for(asyncio.gather(one.wait_closed(), two.wait_closed()), 10)
    await asyncio.sleep(0.1)
    assert await _do("ls /tmp/gone /root/kept 2>/dev/null") == "/root/kept\n"


async def test_a_password_set_in_an_open_window_counts_at_once(ssh, ingested):  # noqa: F811
    async with _connect() as one:
        await one.run("echo root:Gh7-planted | chpasswd")
        with pytest.raises(asyncssh.PermissionDenied):
            await _do("id")
        assert "uid=0(root)" in await _do("id", password="Gh7-planted")


async def test_each_session_reports_its_own_files_only(ssh, ingested):  # noqa: F811
    async with _connect() as one, _connect() as two:
        await one.run("echo first > /tmp/one")
        await two.run("cat /tmp/one; echo second > /tmp/two")
    found = [sorted(u["remote_path"] for u in payload["uploads"]) for payload in await _payloads(ingested, 2)]
    assert sorted(found) == [["/tmp/one"], ["/tmp/two"]]


async def test_a_job_outlives_the_window_it_was_started_in(ssh, ingested):  # noqa: F811
    async with _connect() as one, _connect() as two:
        first, second = await _window(one), await _window(two)
        await first.type("nohup sleep 7777 >/dev/null 2>&1 &")
        one.close()
        await asyncio.wait_for(one.wait_closed(), 5)
        assert (await second.type("ps aux | grep -c '[s]leep 7777'")).count("\n1\n") == 1


# -- who may come in from elsewhere --------------------------------------------

@pytest.mark.parametrize("password", ["123456", "password", "Password1!", "root1234", "admin@123", "qwerty123", "1q2w3e4r", "aaaaaaaaaa",
                                      "P@ssw0rd", "test1234", "huawei@123", "changeme"])
def test_what_anybody_would_try(password):
    assert guessable("root", password)


@pytest.mark.parametrize("password", ["Gh7-planted", "xK29fmQz81", "correct horse battery", "8Zq!mmo4-ww"])
def test_what_only_whoever_set_it_knows(password):
    assert not guessable("root", password)


@pytest.mark.parametrize("password, linked", [("Gh7-planted", True), ("P@ssw0rd", False)])
async def test_only_a_password_nobody_guesses_leads_to_the_machine(ssh, ingested, password, linked):  # noqa: F811
    async with _connect() as conn:
        await conn.run(f"echo 'root:{password}' | chpasswd; echo x > /root/mine")
    await asyncio.sleep(0.1)
    assert (returning.planted_by("198.51.100.4", "root", password.encode()) == "127.0.0.1") == linked


# -- what it costs to remember them ---------------------------------------------

async def test_names_count_towards_what_is_kept():
    shell = shell_states.get("long-names")
    try:
        for number in range(2000):
            shell.add_dir("/tmp/" + f"{number:04d}".ljust(250, "x") + "/y" * 1500)
        assert shell.held.names <= MAX_NAME_BYTES
        left = kept.Left(dirs=set(shell.dirs))
        assert left.cost > sum(map(len, shell.dirs))
    finally:
        shell_states.drop("long-names")
