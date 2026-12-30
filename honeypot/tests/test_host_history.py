"""What a host shows of the time before the visitor: its accounts, the
processes that run on it and the logs that have been rotated away."""

import gzip
import re
import time

import pytest

from honeypot.core import hostfacts, identity, old_logs
from honeypot.core.identity import GUESSED, PLANTED_UID, get_identity
from honeypot.core.honeytokens import get_honeytokens
from honeypot.tests.test_ssh_terminal import _connect, ingested, ssh  # noqa: F401 - fixtures
from tools.real_attacks.golden import decoy_answer

_DAY = 86400


async def said(line: str) -> str:
    _status, out, error = await decoy_answer(line)
    return out + error


# -- accounts ----------------------------------------------------------------------

def test_a_host_does_not_list_the_names_bots_guess():
    hosts = [[row[0] for row in identity._accounts(seed)] for seed in range(60)]
    assert all(1 <= len(names) <= 4 and len(set(names) & set(GUESSED)) <= 1 for names in hosts)
    assert len({name for names in hosts for name in names}) > 8, "every host has the same people on it"


async def test_a_guessed_account_exists_for_whoever_guessed_it(ssh, ingested):
    async with _connect("oracle", "oracle") as conn:
        mine = (await conn.run("id; getent passwd oracle; ls -ld ~; ls /home; stat -c %h /home; pwd")).stdout
    uid = get_identity().uid_for("oracle")
    assert mine.startswith(f"uid={uid}(oracle) gid={uid}(oracle)")
    assert f"\noracle:x:{uid}:{uid}:" in mine and " oracle oracle " in mine and mine.endswith("/home/oracle\n")
    homes = re.search(r"/home/oracle\n(.*?)\n(\d+)\n/home/oracle\n", mine, re.S)
    assert "oracle" in homes[1].split() and int(homes[2]) == 2 + len(homes[1].split())
    assert "oracle" not in hostfacts.passwd(get_identity())


async def test_the_planted_account_has_one_number_everywhere():
    name = get_honeytokens().username
    assert await said(f"id -u {name}; getent passwd {name} | cut -d: -f3; stat -c %u /home/{name}; su - {name} -c 'echo $UID; id -u'") == f"{PLANTED_UID}\n" * 5


async def test_what_adduser_copies_is_as_old_as_the_account():
    name = get_identity().users[0][0]
    dates = (await said(f"stat -c %Y /home/{name}/.bashrc /home/{name}/.profile /home/{name}/.bash_logout; date -r /root/.bashrc +%F")).split()
    assert len(set(dates[:3])) == 1 and dates[3] == "2019-12-05"
    assert time.time() - 2000 * _DAY < float(dates[0]) < get_identity().boot_time


# -- processes -----------------------------------------------------------------------

async def test_every_process_has_a_full_directory():
    shown = await said("cd /proc; for p in 1 $(pgrep cron) self; do ls $p | wc -l; cat $p/comm; readlink $p/exe; done; ls /proc/1/task")
    rows = shown.split("\n")
    assert int(rows[0]) > 40 and rows[1:3] == ["systemd", "/usr/lib/systemd/systemd"]
    assert int(rows[3]) > 40 and rows[4:6] == ["cron", "/usr/sbin/cron"]
    assert int(rows[6]) > 40 and rows[-2] == "1"


async def test_proc_belongs_to_whoever_runs_the_process():
    user = get_identity().users[0][0]
    shown = await said(f"su - {user} -c 'ls -l /proc/1/exe; cat /proc/1/environ; ls /proc/1/fd; head -1 /proc/1/status'")
    assert shown.count("Permission denied") == 3 and "Name:\tsystemd\n" in shown and "/usr/lib/systemd" not in shown
    assert "/usr/lib/systemd/systemd" in await said("ls -l /proc/1/exe")
    own = await said("cd /tmp; ls -l /proc/self/cwd /proc/self/exe; cat /proc/self/exe | head -c 4 | xxd -p")
    assert "/proc/self/cwd -> /tmp\n" in own and "/proc/self/exe -> /usr/bin/ls\n" in own and own.endswith("7f454c46\n")


# -- logs ------------------------------------------------------------------------------

def test_logs_are_rotated_as_logrotate_does():
    host, now = get_identity(), time.time()
    logs = old_logs.old(host, now=now)
    assert logs == old_logs.old(host, now=now)
    for path, log in logs.items():
        text = (gzip.decompress(log.content) if path.endswith(".gz") else log.content).decode()
        assert path.endswith((".1", ".gz")) and host.boot_time < log.mtime <= now
        assert text or "access" in path, path
        # Nothing in it is from after it was put away.
        last = text.strip().rpartition("\n")[2][:15]
        if text and "access" not in path:
            local = hostfacts.local_time(host, log.mtime)
            ended = time.strptime(f"{local.year} {last}", "%Y %b %d %H:%M:%S")
            assert (ended.tm_mon, ended.tm_mday) in {(d.month, d.day) for d in (local, hostfacts.local_time(host, log.mtime - _DAY))}, path
    days = [log.mtime for path, log in sorted(logs.items()) if "/syslog." in path]
    assert all(abs(a - b - _DAY) < 7200 for a, b in zip(days, days[1:]))


async def test_the_tools_read_the_old_logs():
    paths = [path for path in old_logs.old(get_identity()) if "/syslog" in path]
    if not paths:
        pytest.skip("this host started today")
    shown = await said("cd /var/log; ls syslog*; cat syslog.1 | wc -l; [ ! -e syslog.2.gz ] || zcat syslog.2.gz | wc -l; rm syslog.1; ls syslog*")
    rows = shown.split()
    assert "syslog.1" in rows and all(int(n) > 20 for n in rows if n.isdigit())
    assert rows.count("syslog.1") == 1


async def test_strangers_knock_on_a_host_that_faces_the_internet(ssh, ingested):
    async with _connect() as conn:
        shown = (await conn.run("cat /var/log/auth.log.1 /var/log/auth.log | grep -c 'Failed password'; grep Accepted /var/log/auth.log | tail -1")).stdout
    count, _, accepted = shown.partition("\n")
    assert int(count) > 10 and "Accepted password for root from " in accepted
