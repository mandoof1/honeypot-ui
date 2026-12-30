"""``sh``, busybox and its shell where they differ from bash.

``tools/real_attacks/cases/busybox.txt`` and ``sh.txt`` hold several hundred
recorded answers; this is what a recording of one line cannot show.
"""

import pytest

from honeypot.capture import shell_capture
from honeypot.core.session import session_manager
from honeypot.core.shell_state import shell_states
from honeypot.tests.test_scheduled_jobs import _active, _run  # noqa: F401 - fixture
from honeypot.tests.typist import CTRL_D, typed


class TestBusybox:
    async def test_a_copy_under_the_name_of_an_applet_is_that_applet(self, session):
        said = await _run(session, "cd /tmp; cp /bin/busybox cat; ./cat /etc/host.conf | head -1; ./cat nope; cp /bin/busybox x; ./x")
        assert "order" in said and "cat: can't open 'nope': No such file or directory" in said and "x: applet not found" in said

    async def test_a_copy_that_is_written_over_is_busybox_no_longer(self, session):
        """An echoloader's own trick: a file that is already executable."""
        said = await _run(session, r"cd /tmp; cp /bin/busybox x; echo -ne '\x7fELF\x01\x01\x01' > x; echo -ne 'body' >> x; ./x; wc -c < x")
        assert "applet not found" not in said and said.endswith("11\n")
        await shell_capture.flush_session_files(session, shell_states.peek(session))
        record = await session_manager.get_session(session)
        assert [(u["remote_path"], u["size"]) for u in record.files_uploaded] == [("/tmp/x", 11)]

    async def test_runners_prefer_applets(self, session):
        assert "cat: can't open 'nope'" in await _run(session, "busybox timeout 5 cat nope; busybox nice cat nope")

    async def test_its_shell_introduces_itself_on_a_terminal(self):
        screen = await typed("busybox sh", "cd /tmp", "help | head -3", "[[ a = a ]] && echo same", "echo ${x^^}", CTRL_D, "echo back")
        assert "BusyBox v1.30.1 (Ubuntu 1:1.30.1-4ubuntu6.5) built-in shell (ash)\nEnter 'help' for a list of built-in commands.\n" in screen
        assert "/tmp # " in screen and "same\n" in screen and "back\n" in screen


class TestDash:
    @pytest.mark.parametrize("line, said", [
        ("sh -c 'echo {a,b}'", "{a,b}\n"),
        ("sh -c '[[ a = a ]] || echo no'", "sh: 1: [[: not found\nno\n"),
        ("sh -c 'x=(1 2)'", 'sh: 1: Syntax error: "(" unexpected\n'),
        ("sh -c 'echo $((x++))'", "sh: 1: arithmetic expression: expecting primary: \"x++\"\n"),
        ("sh -c 'cat <<< x'", "sh: 1: Syntax error: redirection unexpected\n"),
        ("sh -c 'source /etc/profile'", "sh: 1: source: not found\n"),
        ("sh -c 'cd /nope; echo $?'", "sh: 1: cd: can't cd to /nope\n2\n"),
        ("sh -c 'shift 3; echo not here'", "sh: 1: shift: can't shift that many\n"),
        ("sh -c 'type cd ls'", "cd is a shell builtin\nls is /usr/bin/ls\n"),
        (r"""sh -c 'echo "a\tb"'""", "a\tb\n"),
    ])
    async def test_what_it_says(self, session, line, said):
        assert await _run(session, line) == said

    async def test_an_echoloader_keeps_its_bytes(self, session):
        """dash would print ``-ne``. The bytes are worth more than the tell."""
        await _run(session, r"""sh -c 'echo -ne "\x7fELF" > /tmp/x'""")
        await shell_capture.flush_session_files(session, shell_states.peek(session))
        assert [u["size"] for u in (await session_manager.get_session(session)).files_uploaded] == [4]


class TestSharedSyntax:
    @pytest.mark.parametrize("line, said", [
        ("for i in 1 2; do for j in a b; do break 5; done; done; echo after", "after\n"),
        ("for i in 1 2; do continue 9; echo x; done; echo after", "after\n"),
        ("trap 'echo bye' EXIT; trap -p", "trap -- 'echo bye' EXIT\n"),
        ("echo {1..70000} | wc -w", "70000\n"),
        ("seq 1 1000000 | tail -1; seq 3 | paste -sd+", "1000000\n1+2+3\n"),
        ("timeout 5 sh -c 'sleep 9 & echo hi'; echo $?", "hi\n0\n"),
        ("timeout 1 sleep 5; echo $?", "124\n"),
        ("(echo a >&3) 3>/tmp/f; echo b > /tmp/f; cat /tmp/f", "b\n"),
        ("exec 3>/tmp/f; echo a >&3; echo b >&3; exec 3>&-; cat /tmp/f", "a\nb\n"),
        ("echo x > /dev/shm/a; cat /dev/shm/a; echo y > /dev/.b; cat /dev/.b; echo z > /dev/null; cat /dev/null", "x\ny\n"),
    ])
    async def test_it(self, session, line, said):
        assert await _run(session, line) == said


class TestSudo:
    """``sudo`` goes by the rules in the files, for an account that is not root."""

    async def _as(self, session, line, username="ops2"):
        from honeypot.core.modes import mode_handler

        data = {"command": line, "username": username, "is_root": False, "pty": False, "cwd": "/home/ops2", "shell": "command"}
        return await mode_handler.handle_interaction(session, "ssh", "command", data)

    async def test_only_who_is_allowed(self, session):
        await _run(session, "useradd -m ops2; echo ops2:Sesame-9 | chpasswd")
        assert "is not in the sudoers file" in await self._as(session, "echo Sesame-9 | sudo -S id")
        assert "a password is required" in await self._as(session, "sudo -n id")
        await _run(session, "usermod -aG sudo ops2; rm /etc/sudoers.d/90-ops")
        assert "uid=0(root)" in await self._as(session, "echo Sesame-9 | sudo -S id")
        assert "Sorry, try again" in await self._as(session, "sudo -k; echo wrong | sudo -S id")

    async def test_a_planted_rule_counts(self, session):
        await _run(session, "useradd -m ops2; echo 'ops2 ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/ops2; chmod 440 /etc/sudoers.d/ops2")
        assert "uid=0(root)" in await self._as(session, "sudo -n id")
        assert "(ALL) NOPASSWD: ALL" in await self._as(session, "sudo -l")

    async def test_what_was_typed_is_kept(self, session):
        await _run(session, "useradd -m ops2; echo ops2:Sesame-9 | chpasswd")
        await self._as(session, "echo Guess-1 | sudo -S id")
        record = await session_manager.get_session(session)
        assert "Guess-1" in str(record.typed_credentials) + str(record.network_events)
