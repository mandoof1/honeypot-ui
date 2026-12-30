"""The recorded parts of the host: packages, files, programs' own words."""

import pytest

from honeypot.core import hostfacts, one_liners, program_texts
from honeypot.core.commands import CommandEmulator
from honeypot.core.identity import get_identity
from honeypot.core.shell_state import ShellState
from honeypot.core.streams import plain
from honeypot.core.vfs import get_vfs


def ask(line, is_root=True):
    text, status = CommandEmulator(get_identity(), terminal=False).run(
        line.split(), ShellState(), "root" if is_root else "admin", is_root, None)
    return plain(text), status


class TestRecordings:
    def test_nothing_recorded_says_where_it_was_recorded(self):
        import getpass
        import platform

        texts = str(program_texts._texts())
        for word in (platform.node(), "cachyos", "/dev/shm/o", "22: Invalid argument", f"/home/{getpass.getuser()}"):
            assert not word or word not in texts

    def test_exact_answers_are_for_exact_words(self):
        assert program_texts.said_exactly("tar", ["xf", "/nope"])[1] == 2
        assert program_texts.said_exactly("tar", ["xf", "/other"]) is None


class TestDisk:
    def test_etc_is_as_full_as_a_real_one(self):
        entries = get_vfs().children["/etc"]
        assert len(entries) > 170
        assert {"ssh", "cron.d", "systemd", "apparmor.d", "ld.so.cache", "shells"} <= entries

    def test_files_of_this_host_win_over_recorded_ones(self):
        nodes, identity = get_vfs().nodes, get_identity()
        assert nodes["/etc/hostname"].content == (identity.hostname + "\n").encode()
        assert nodes["/etc/passwd"].content == hostfacts.passwd(identity).encode()
        assert b"\nPermitRootLogin yes\n" in nodes["/etc/ssh/sshd_config"].content

    def test_every_parent_is_a_directory(self):
        nodes = get_vfs().nodes
        assert all(nodes[path.rsplit("/", 1)[0] or "/"].kind == "dir" for path in nodes if path != "/")


class TestPackages:
    def test_list_has_the_system_and_the_services(self):
        shown, status = ask("dpkg -l")
        assert status == 0
        assert shown.startswith("Desired=Unknown/Install/Remove/Purge/Hold\n")
        names = [row.split()[1].split(':')[0] for row in shown.splitlines()[5:]]
        assert len(names) > 550 and names == sorted(names)
        assert {"bash", "openssh-server", "mysql-server-core-8.0"} <= set(names)

    def test_status_file_and_tool_agree(self):
        listed = ask("dpkg-query -W")[0].splitlines()
        assert get_vfs().nodes["/var/lib/dpkg/status"].content.count(b"Package: ") == len(listed)

    def test_install_meets_the_lock_of_a_process_that_exists(self):
        shown, status = ask("apt-get install -y gcc")
        assert status == 100 and "unattended-upgr" in shown
        held = int(shown.split("held by process ")[1].split()[0])
        assert held in {p.pid for p in hostfacts.processes(get_identity())}

    def test_user_is_refused_before_anything_else(self):
        assert "Permission denied" in ask("apt-get install gcc", is_root=False)[0]
        assert "superuser privilege" in ask("dpkg -i /nope.deb", is_root=False)[0]


class TestOneLiners:
    @pytest.mark.parametrize("language, code, wanted", [
        ("python3", "print(1+1)", []),
        ("python3", "import pty; pty.spawn('/bin/bash')", [("shell", "/bin/bash")]),
        ("python3", "import os\nos.system('id')", [("command", "id")]),
        ("python3", "import subprocess; subprocess.call(['sh', '-c', \"echo it's\"])", [("command", "'sh' '-c' 'echo it'\\''s'")]),
        ("python3", "exec(__import__('base64').b64decode('aW1wb3J0IG9zO29zLnN5c3RlbSgnaWQnKQ=='))", [("command", "id")]),
        ("perl", 'system("id"); exec "/bin/sh"', [("command", "id"), ("shell", "/bin/sh")]),
        ("python3", "x = open('/etc/passwd').read()", []),
    ])
    def test_actions(self, language, code, wanted):
        assert [(a.kind, a.text) for a in one_liners.read(code, language)] == wanted

    @pytest.mark.parametrize("code", ["9**9**9", "print(9**9**9)", "print('a'*10**12)", "print(" * 5000, "print('" + "\\" * 9000])
    def test_nothing_is_computed_that_could_not_be_afforded(self, code):
        assert sum(len(a.text) for a in one_liners.read(code, "python3")) < 1 << 20
