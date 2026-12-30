"""Programs a visitor uses in passing, and what has to agree between them.

Expected texts marked "recorded" are what Ubuntu 20.04's own program printed.
"""

import io
import re
import time
import zipfile

import pytest

from honeypot.core import bootlog, hostfacts, known_sites
from honeypot.core.identity import get_identity
from honeypot.core.shell_state import shell_states
from honeypot.tests.test_returning import _do
from honeypot.tests.test_ssh_terminal import _env, ingested, ssh  # noqa: F401 - fixtures
from honeypot.tests.typist import typed

pytestmark = pytest.mark.usefixtures("ssh")

_SALT = "-S 0102030405060708"


class TestOpenssl:
    @pytest.mark.parametrize("command, wanted", [
        # Recorded.
        (f"openssl enc -aes-256-cbc -k x {_SALT} -a 2>/dev/null", "U2FsdGVkX18BAgMEBQYHCDhZE/hCtvZgfXOPxlBGM8g="),
        (f"openssl enc -aes-256-cbc -pbkdf2 -k x {_SALT} -a", "U2FsdGVkX18BAgMEBQYHCP6jxw7Se1WoODkWx3+M/+w="),
        (f"openssl enc -aes-128-cbc -k x {_SALT} -a -md md5 2>/dev/null", "U2FsdGVkX18BAgMEBQYHCLEjItEJ4Cx0jLYNOnHmdk0="),
        (f"openssl aes-256-cbc -k x {_SALT} -a 2>/dev/null", "U2FsdGVkX18BAgMEBQYHCDhZE/hCtvZgfXOPxlBGM8g="),
        ("openssl enc -aes-256-cbc -K 00 -iv 00 -a 2>/dev/null", "zk7b9JDpwsLKWzgk6oOwPA=="),
        ("openssl enc -aes-128-ctr -K 01 -iv 02 -a 2>/dev/null", "GJSd"),
        (f"openssl enc -des3 -k x {_SALT} -a 2>/dev/null", "U2FsdGVkX18BAgMEBQYHCEy+SIxWCOM1"),
    ])
    async def test_it_encrypts_as_openssl_does(self, command, wanted):
        assert await _do(f"echo hi | {command}") == wanted + "\n"

    async def test_a_packed_loader_unpacks_and_runs(self):
        shown = await _do("cd /tmp; echo 'echo loaded; id -u' > l; openssl enc -aes-256-cbc -pbkdf2 -k k -in l -out l.enc; "
                          "openssl enc -d -aes-256-cbc -pbkdf2 -k k -in l.enc | sh; openssl enc -d -aes-256-cbc -pbkdf2 -k wrong -in l.enc >/dev/null; echo $?")
        assert shown.startswith("loaded\n0\n1\n") and "bad decrypt" in shown

    async def test_many_rounds_do_not_hold_the_engine(self):
        began = time.monotonic()
        await _do("echo hi | openssl enc -aes-256-cbc -iter 999999999 -k x")
        assert time.monotonic() - began < 3


class TestArchives:
    async def test_zip_leaves_an_archive_that_opens(self):
        shown = await _do("cd /tmp; mkdir d; seq 100 > d/n; echo a > a; zip -r t.zip d a nope; echo $?; unzip -l t.zip | tail -1; base64 -w0 t.zip")
        assert "  adding: d/ (stored 0%)\n  adding: d/n (deflated " in shown and "zip warning: name not matched: nope" in shown
        import base64

        packed = next(line for line in shown.split("\n") if line.startswith("UEs"))
        with zipfile.ZipFile(io.BytesIO(base64.b64decode(packed))) as archive:
            assert archive.namelist() == ["d/", "d/n", "a"] and archive.read("a") == b"a\n"

    async def test_zip_with_nothing_to_do(self):
        shown = await _do("cd /tmp; zip x.zip nope; echo $?")
        assert "zip error: Nothing to do! (try: zip -r x.zip . -i nope)" in shown and shown.startswith("12\n")

    async def test_gzip_lists(self):
        shown = await _do("cd /tmp; seq 1000 | gzip > s.gz; gzip -l s.gz; gzip -l /etc/passwd")
        assert re.search(r"^ {9}compressed {8}uncompressed  ratio uncompressed_name\n +\d+ +3893  \d\d\.\d% s\n", shown)
        assert "gzip: /etc/passwd: not in gzip format" in shown


class TestTheTerminal:
    async def test_stty_shows_and_changes_it(self):
        screen = await typed("stty -a", "stty -echo; stty | tail -1; stty sane", "stty rows 40 cols 132; stty size", "stty nope")
        # Recorded, for a login over SSH.
        assert "speed 38400 baud; rows 24; columns 80; line = 0;\nintr = ^C; quit = ^\\; erase = ^?; kill = ^U; eof = ^D; eol = <undef>;\n" in screen
        assert "isig icanon iexten echo echoe echok -echonl -noflsh -xcase -tostop -echoprt\nechoctl echoke -flusho -extproc\n" in screen
        assert "\n-echo\n" in screen and "\n40 132\n" in screen and "stty: invalid argument 'nope'" in screen

    async def test_without_a_terminal_it_says_so(self):
        assert await _do("stty -a") == "stty: 'standard input': Inappropriate ioctl for device\n"


class TestWhatTheHostSays:
    async def test_the_boot_log_tells_of_this_machine(self):
        identity = get_identity()
        shown = await _do("dmesg; dmesg | wc -l")
        assert int(shown.split("\n")[-2]) > 150
        assert f"Linux version {identity.kernel} " in shown and identity.cpu_model in shown
        assert f"{identity.mem_kb - 90000}K/" in shown and f"<{identity.hostname}>" in shown
        stamps = [float(at) for at in re.findall(r"^\[ *([\d.]+)\]", shown, re.M)]
        assert stamps == sorted(stamps) and stamps[-1] < identity.uptime_seconds

    async def test_it_can_be_cleared_by_root(self):
        assert await _do("dmesg -C; dmesg | wc -l") == "0\n"

    async def test_programs_have_used_time_since_the_start(self):
        shown = await _do("ps -eo comm,time")
        used = dict(line.split() for line in shown.splitlines()[1:] if len(line.split()) == 2)
        assert used["mysqld"] > used["systemd"] > "00:00:30"

    def test_the_time_used_grows_with_age(self):
        assert bootlog.cpu_seconds("mysqld", 700, 86400 * 100) > 50 * bootlog.cpu_seconds("mysqld", 700, 86400) > 0

    async def test_the_ftp_server_s_package_is_the_one_that_greets(self):
        shown = await _do("dpkg-query -W vsftpd proftpd-basic 2>/dev/null")
        assert "3.0.3-12" in shown or "1.3.6c" in shown

    async def test_snap_is_there_and_empty(self):
        assert await _do("snap list") == "No snaps are installed yet. Try 'snap install hello-world'.\n"

    async def test_top_and_ps_agree(self):
        shown = await _do("ps -o time= -p 1; top -bn1 | awk '$1 == 1 {print $11}'")
        slow, fast = shown.split()
        hours, minutes, seconds = map(int, slow.split(":"))
        assert abs(hours * 60 + minutes - int(fast.split(":")[0])) <= 1

    async def test_the_top_of_the_tree_has_inode_2(self):
        assert (await _do("ls -di /; stat -c %i /; ls -di /lost+found")).split() == ["2", "/", "2", "11", "/lost+found"]


class TestTime:
    async def test_time_is_told_on_standard_error(self):
        shown = await _do("time sleep 0.3 2>/dev/null", "{ time true; } 2>&1 | grep -c real", "time -p false; echo $?")
        real = re.search(r"real\t0m(0\.\d{3})s\nuser\t0m0\.\d{3}s\nsys\t0m0\.\d{3}s\n", shown)
        assert real and 0.3 <= float(real[1]) < 0.6
        assert "\n1\n" in shown and re.search(r"^real 0\.\d\d\nuser 0\.\d\d\nsys 0\.\d\d$", shown, re.M)

    async def test_seconds_count(self):
        assert (await _do("SECONDS=100; sleep 1; echo $SECONDS")) in ("101\n", "102\n")

    async def test_ps_picks_a_terminal(self):
        screen = await typed("ps -t pts/0 | wc -l", "ps -t pts/77; echo $?")
        assert "\n1\n" in screen


class TestSearching:
    async def test_the_whole_tree_is_searched(self):
        shown = await _do("find / -xdev -name sshd_config 2>/dev/null; find / 2>/dev/null | wc -l", "grep -rl PermitRootLogin /etc 2>/dev/null")
        lines = shown.split()
        assert lines.count("/etc/ssh/sshd_config") == 2 and max(int(word) for word in lines if word.isdigit()) > 5000

    async def test_a_user_is_kept_out_and_told_so(self):
        shown = await _do("su nobody -s /bin/sh -c 'find /root; echo $?; grep -r x /root; echo $?'")
        assert "find: ‘/root’: Permission denied\n" in shown and "grep: /root: Permission denied\n" in shown

    async def test_files_are_picked_by_name(self):
        shown = await _do("mkdir -p /tmp/g/skip; echo key > /tmp/g/a.conf; echo key > /tmp/g/b.txt; echo key > /tmp/g/skip/c.conf; cd /tmp",
                          "grep -r --include='*.conf' key /tmp/g | sort", "grep -rl --exclude-dir=skip --exclude='*.txt' key /tmp/g")
        assert shown == "/tmp/g/a.conf:key\n/tmp/g/skip/c.conf:key\n/tmp/g/a.conf\n"


class TestOutside:
    async def test_a_known_site_answers_as_it_does(self):
        shown = await _do("curl -s http://google.com", "curl -sI http://github.com | head -1", "curl -s example.com | wc -c", "host google.com")
        # Google's own 219 bytes and example.com's 1256.
        assert "<TITLE>301 Moved</TITLE>" in shown and "HTTP/1.1 301 Moved Permanently" in shown and "\n1256\n" in shown
        assert f"google.com has address {known_sites.address('google.com')}" in shown

    async def test_wget_goes_where_it_is_sent(self):
        shown = await _do("cd /tmp; wget http://google.com; ls index.html; grep -c '<title>Google</title>' index.html")
        assert "301 Moved Permanently\nLocation: http://www.google.com/ [following]\n" in shown and "Resolving www.google.com" in shown

    async def test_curl_goes_there_only_with_l(self):
        shown = await _do("curl -s -o /dev/null -w '%{http_code} ' google.com; curl -sL -o /dev/null -w '%{http_code}' google.com")
        assert shown == "301 200"

    async def test_strangers_differ_from_each_other(self):
        shown = await _do("for h in alpha beta gamma delta epsilon zeta; do curl -s http://$h-shop.net/ | md5sum; done | sort -u | wc -l")
        assert int(shown) >= 4

    async def test_a_known_name_cannot_be_moved_by_the_hosts_file(self):
        shown = await _do("echo '127.0.0.1 google.com' >> /etc/hosts; curl -s google.com | head -1")
        assert "301" not in shown


def test_disk_and_boot_log_agree():
    identity = get_identity()
    assert f"[vda] {identity.disk_total_kb * 2} 512-byte logical blocks" in bootlog.dmesg(identity)


@pytest.fixture(autouse=True)
def _nobody_left():
    yield
    shell_states.clear()
