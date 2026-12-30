"""What one command does to the host, as another command then sees it.

Accounts, mounts, services, processes, the kernel's settings and the network:
the answers have to agree with each other within a session, whichever program
is asked. ``test_golden.py`` holds the answers that are the same everywhere.
"""

import re

import pytest

from honeypot.core import hostfacts, hostnet, options, unix_crypt
from honeypot.core.complete import complete
from honeypot.core.config import config
from honeypot.core.identity import get_identity
from honeypot.core.shell_state import ShellState
from tools.real_attacks.golden import decoy_answer


async def said(line: str) -> str:
    """Both streams of a line run over SSH without a terminal."""
    _status, out, error = await decoy_answer(line)
    return out + error


# -- accounts ----------------------------------------------------------------------

@pytest.mark.parametrize("password, salt, kind, wanted", [
    # From `openssl passwd`; the empty one from Python's crypt.
    ("Hello world!", "saltstring", "6", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"),
    ("Hello world!", "saltstring", "5", "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5"),
    ("Hello world!", "saltstri", "1", "$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1"),
    ("Hello world!", "saltstri", "apr1", "$apr1$saltstri$aGfuB7Lcvs2TUeFTqUVfN0"),
    ("", "abc", "6", "$6$abc$mJP3a6FyA8uCnzRtlnNypPwjnvpi5TP9qOrInzrfDmwxUQG38PkpCPdqfTb8JQfAngapMxeim4AZ..hSdRRzD."),
    ("x" * 70 + "é", "abc", "6", "$6$abc$BV5PH/PTZOOAljw0sdSdfS3KUfCqp8LzmEK9ID3QUD.neoJyLCIgIvkRLeJ/EhNrbSCPkyzLLPcG13MmkCSn80"),
])
def test_hashes_are_the_ones_crypt_makes(password, salt, kind, wanted):
    assert unix_crypt.crypt(password, salt, kind) == wanted
    if kind != "apr1":
        assert unix_crypt.matches(password, wanted)
        assert not unix_crypt.matches(password + "x", wanted)


async def test_an_account_exists_for_every_program_once_added():
    shown = await said("useradd -m -s /bin/bash -G sudo eve; echo 'eve:pw' | chpasswd; id eve; getent passwd eve; groups eve; "
                       "ls -A /home/eve; su - eve -c 'whoami; pwd'; userdel -r eve; id eve; ls /home/eve")
    assert re.search(r"uid=(\d+)\(eve\) gid=\1\(eve\) groups=\1\(eve\),27\(sudo\)\n", shown)
    assert re.search(r"\neve:x:\d+:\d+::/home/eve:/bin/bash\neve : eve sudo\n", shown)
    assert ".bash_logout\n.bashrc\n.profile\neve\n/home/eve\n" in shown
    assert shown.endswith("id: ‘eve’: no such user\nls: cannot access '/home/eve': No such file or directory\n")


async def test_a_password_set_with_chpasswd_is_hashed_in_shadow():
    shown = await said("echo 'root:Pwned123' | chpasswd; grep ^root: /etc/shadow; echo $?")
    hashed = shown.split(":")[1]
    assert unix_crypt.matches("Pwned123", hashed)


async def test_only_root_may_change_accounts():
    from honeypot.core.commands import CommandEmulator

    emulator = CommandEmulator(get_identity(), terminal=False)
    for line in (["useradd", "eve"], ["chpasswd"], ["userdel", "admin"], ["passwd", "root"]):
        text, status = emulator.run(line, ShellState(), "admin", False, b"root:x\n")
        assert status != 0, line


async def test_groups_grant_what_their_files_allow():
    from honeypot.core.identity import get_identity
    from honeypot.core.vfs import FsView

    view, outsider = (FsView(ShellState(), name, False) for name in (get_identity().users[0][0], "nobody"))
    for path in ("/var/log/syslog", "/var/log/kern.log"):
        assert view.can_read(view.lookup(path))
        assert not outsider.can_read(outsider.lookup(path))
    assert not view.can_read(view.lookup("/etc/shadow"))


# -- answers that have to agree, and arguments nobody expects ------------------------

async def test_every_way_to_ask_for_the_public_address_agrees(monkeypatch):
    ask = "dig +short myip.opendns.com @resolver1.opendns.com; dig TXT +short o-o.myaddr.l.google.com @ns1.google.com"
    assert (await said(ask)).count("no servers could be reached") == 2
    monkeypatch.setattr(config, "ftp_pasv_address", "198.51.100.7")
    assert await said(ask) == '198.51.100.7\n"198.51.100.7"\n'
    assert await said("curl -s ifconfig.me") == "198.51.100.7"


async def test_disk_figures_agree():
    shown = await said("df -k / | tail -1; du -sk / 2>/dev/null; df -i / | tail -1; stat -f -c '%b %f %S %c %d' /")
    df, du, inodes, whole = (row.split() for row in shown.splitlines())
    blocks, free, size, total, unused = map(int, whole)
    assert int(df[1]) == blocks * size // 1024 and abs(int(df[2]) - (blocks - free) * size // 1024) <= 4
    assert int(du[0]) < int(df[2]) < int(du[0]) * 1.2 + 400_000
    assert [int(inodes[1]), int(inodes[3])] == [total, unused]


async def test_ss_names_the_kind_only_when_it_shows_two():
    assert (await said("ss -tln")).startswith("State ") and (await said("ss -uln")).startswith("State ")
    assert (await said("ss -tuln")).startswith("Netid ") and (await said("ss")).startswith("Netid ")


async def test_archives_are_tested_and_directories_packed():
    shown = await said("cd /tmp; mkdir -p d/e; echo hi > d/a; echo ho > d/e/b; gzip -r d; find d -type f | sort; gunzip d/a.gz; cat d/a; "
                       "zip -q z.zip d/a; rm d/a; unzip -t z.zip; ls d/a")
    assert shown == ("d/a.gz\nd/e/b.gz\nhi\nArchive:  z.zip\n    testing: d/a                      OK\n"
                     "No errors detected in compressed data of z.zip.\nls: cannot access 'd/a': No such file or directory\n")


async def test_no_terminal_no_name_for_it():
    assert await said("tty; tty </dev/null") == "not a tty\nnot a tty\n"


@pytest.mark.parametrize("line", [
    "umask ²", "cal ²", "head -n ² /etc/passwd", "kill -9 ٣", "ssh -p ² 192.0.2.1", "openssl enc -aes-128-cbc -iter ² -k x </dev/null", "seq ²", "sleep ²",
    "curl $'http://a\\xffb/'", "wget $'\\xff'", "curl %z $'\\xff'", "mount -- -f x", "printf %99999999d", "printf '%²d' 1", "chmod ² /tmp", "nc ² ²",
    "ping -c ² 192.0.2.1", "dig $'\\xff'", "python3 -c 'print(int(\"²\"))'", "date -d ²", "tail -c ² /etc/passwd", "cut -c² /etc/passwd", "su ²", "id ²"])
async def test_odd_arguments_get_an_answer(line, caplog):
    await said(line)
    assert not [r.getMessage() for r in caplog.records if r.exc_info]


# -- processes and services ----------------------------------------------------------

async def test_a_stopped_service_is_gone_from_every_listing():
    shown = await said("systemctl stop cron; systemctl is-active cron; pgrep -c cron; ps aux | grep -c '[c]ron -f'; "
                       "systemctl start cron; systemctl is-active cron; pgrep -c cron")
    assert shown == "inactive\n0\n0\nactive\n1\n"


async def test_a_killed_daemon_stops_listening():
    shown = await said("ss -ltn | grep -c :3306; pkill mysqld; ss -ltn | grep -c :3306; netstat -ltn | grep -c :3306")
    before, *after = shown.split()
    assert int(before) >= 1 and after == ["0", "0"]


async def test_a_process_left_running_is_there_until_killed():
    shown = await said("nohup sleep 300 >/dev/null 2>&1 & P=$!; ps -p $P -o comm=; cat /proc/$P/comm; kill $P; ps -p $P -o comm=; ls /proc/$P")
    assert shown.startswith("sleep\nsleep\n") and shown.count("sleep") == 2
    assert "No such file or directory" in shown


async def test_a_mount_over_proc_hides_a_process_from_ps_only():
    shown = await said("sleep 300 & P=$!; mkdir /tmp/e; mount --bind /tmp/e /proc/$P; ps -e | grep -c sleep; grep -c /proc/ /proc/mounts; "
                       "umount /proc/$P; ps -e | grep -c sleep")
    assert shown == "0\n1\n1\n"


async def test_mounts_come_and_go():
    shown = await said("mkdir /mnt/x; mount -t tmpfs -o size=64m none /mnt/x; mount | grep /mnt/x; df /mnt/x | tail -1; umount /mnt/x; "
                       "mount | grep -c /mnt/x; umount /mnt/x")
    assert "none on /mnt/x type tmpfs (rw,relatime,size=65536k)\n" in shown
    assert "65536" in shown.splitlines()[1]
    assert shown.endswith("0\numount: /mnt/x: not mounted.\n")


# -- the kernel --------------------------------------------------------------------

async def test_huge_pages_show_everywhere():
    shown = await said("sysctl -w vm.nr_hugepages=128; cat /proc/sys/vm/nr_hugepages; grep -E 'HugePages_(Total|Free)|Hugetlb' /proc/meminfo")
    assert shown == ("vm.nr_hugepages = 128\n128\nHugePages_Total:     128\nHugePages_Free:      128\nHugetlb:          262144 kB\n")


async def test_meminfo_and_free_agree():
    shown = await said("free -k; cat /proc/meminfo")
    held = dict(re.findall(r"(?m)^(\S+):\s+(\d+)", shown))
    total, used, free = shown.splitlines()[1].split()[1:4]
    assert (held["MemTotal"], held["MemFree"]) == (total, free)
    assert int(total) == int(used) + int(free) + int(held["Buffers"]) + int(held["Cached"])
    assert len(held) >= 50
    assert int(held["Active"]) == int(held["Active(anon)"]) + int(held["Active(file)"])


async def test_sysctl_refuses_what_does_not_exist():
    assert await said("sysctl kernel.nope; sysctl -n kernel.ostype") == \
        "Linux\nsysctl: cannot stat /proc/sys/kernel/nope: No such file or directory\n"


async def test_the_installed_crontab_has_crons_header_and_the_listing_has_not():
    shown = await said("echo '* * * * * /tmp/x' | crontab -; crontab -l; head -1 /var/spool/cron/crontabs/root; crontab -r; crontab -l")
    assert shown == ("* * * * * /tmp/x\n# DO NOT EDIT THIS FILE - edit the master and reinstall.\nno crontab for root\n")


# -- the network -------------------------------------------------------------------

def test_reaching_this_host_depends_on_what_listens():
    identity = get_identity()
    ports = {l.port for l in hostfacts.listeners(identity) if l.proto == "tcp"}
    assert hostnet.reach(identity, "127.0.0.1", 22).outcome == hostnet.OPEN
    closed = next(port for port in range(9000, 9100) if port not in ports)
    assert hostnet.reach(identity, "localhost", closed).outcome == "ECONNREFUSED"
    assert hostnet.reach(identity, "no.such.name.invalid").outcome == hostnet.NO_NAME
    assert hostnet.address_of(identity, "c2.example", "198.51.100.7 c2.example\n") == "198.51.100.7"


async def test_the_hosts_file_decides_for_every_program():
    shown = await said("echo '127.0.0.1 pool.example' >> /etc/hosts; getent hosts pool.example; ping -c1 pool.example | head -1")
    assert shown.startswith("127.0.0.1       pool.example\nPING pool.example (127.0.0.1) 56(84) bytes of data.\n")


# -- options -----------------------------------------------------------------------

def test_options_a_program_lacks_are_refused_in_its_own_words():
    text, status = options.refused("ls", ["--nope"], "ls")
    assert status == 2 and "ls: unrecognized option '--nope'\nTry 'ls --help' for more information.\n" in text
    for fine in (["-la"], ["--all"], ["--col=auto"], ["--", "-~"], ["x", "-l"], ["-I", "-Z~"]):
        assert options.refused("ls", fine, "ls") is None, fine
    assert options.refused("nosuchprogram", ["--nope"], "nosuchprogram") is None


# -- completion --------------------------------------------------------------------

def test_completion_knows_commands_files_and_variables():
    shell = ShellState()
    shell.cwd = shell.home = "/root"

    def offered(line):
        return complete(shell, "root", True, line)[1]

    assert {"passwd", "passwd-"} <= set(offered("cat /etc/passw")) | {"passwd-"} and "passwd" in " ".join(offered("cat /etc/passw"))
    assert any(name.startswith("useradd") for name in offered("usera"))
    assert offered("cat /nope/x") == []


@pytest.mark.parametrize("line, wanted", [
    ("-x", "bash: -c: option requires an argument\n"),
    ("--version", "bash: --: invalid option\n"),
    ("+x; id", "bash: +;: invalid option\n"),
])
async def test_a_command_that_begins_with_a_dash_is_an_option_to_bash(line, wanted):
    """sshd runs ``bash -c LINE``, whatever the line looks like."""
    status, out, error = await decoy_answer(line)
    assert (status, out) == (2, "") and error.startswith(wanted)
