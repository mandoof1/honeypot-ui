"""What a visitor can find out about programs: those they start themselves,
those of the kernel, and what the host is made of."""

import re

import pytest

from honeypot.core import bootlog, hostfacts, kernel_modules, old_logs
from honeypot.core.identity import _derive, get_identity
from honeypot.core.shell_state import shell_states
from honeypot.core.streams import plain
from honeypot.tests.test_shell_hardening import _deployment, run  # noqa: F401 - fixture


@pytest.fixture(autouse=True)
def _nobody_left():
    yield
    shell_states.drop("started")


async def said(line):
    text, _ended = await run("started", line)
    return plain(text)


class TestProcesses:
    @pytest.mark.parametrize("line, shown", [
        ("sleep 100 & readlink /proc/$!/exe", "/usr/bin/sleep"),
        ("cp /bin/sleep /tmp/zz; /tmp/zz 100 & readlink /proc/$!/exe", "/tmp/zz"),
        ("cp /bin/sleep /tmp/zz; cd /tmp; ./zz 5 & readlink /proc/$!/exe /proc/$!/cwd", "/tmp/zz\n/tmp"),
        ("cp /bin/sleep /tmp/zz; /tmp/zz 100 & rm /tmp/zz; readlink /proc/$!/exe", "/tmp/zz (deleted)"),
        ("printf '#!/bin/sh\\nsleep 9\\n' > /tmp/s; chmod +x /tmp/s; /tmp/s & readlink /proc/$!/exe", "/usr/bin/dash"),
        ("nohup perl -e 'sleep 50' >/dev/null 2>&1 & readlink /proc/$!/exe", "/usr/bin/perl"),
    ])
    async def test_a_program_runs_from_its_own_file(self, line, shown):
        assert re.sub(r"^\[1\] \d+\n", "", await said(line)).strip() == shown

    async def test_every_shell_has_its_own_number(self):
        shown = await said("echo $$; sh -c 'echo $PPID $$'; bash -c 'echo $PPID $$; bash -c \"echo \\$PPID \\$\\$\"'")
        login, *pairs = shown.split("\n")[:4]
        (one, first), (two, second), (three, third) = (pair.split() for pair in pairs)
        assert one == two == login and three == second
        assert int(login) < int(first) < int(second) < int(third)

    async def test_interpreters_know_the_shell_that_started_them(self):
        shown = await said("echo $$; python3 -c 'import os; print(os.getppid(), os.getpid())'; perl -e 'print getppid(), \"\\n\"'")
        login, python, perl = shown.split("\n")[:3]
        assert python.split()[0] == perl == login != python.split()[1]


class TestKernelModules:
    async def test_the_files_are_there_and_described(self):
        release = get_identity().kernel
        shown = await said("ls -1 /lib/modules/$(uname -r); modinfo virtio_net; file /lib/modules/$(uname -r)/kernel/drivers/net/virtio_net.ko")
        assert "modules.dep\n" in shown and "kernel\n" in shown
        assert f"filename:       /lib/modules/{release}/kernel/drivers/net/virtio_net.ko\n" in shown
        assert f"vermagic:       {release} SMP mod_unload modversions" in shown and "ELF 64-bit LSB relocatable" in shown
        assert "(builtin)" in await said("modinfo ext4")

    async def test_modules_come_with_what_they_need_and_go(self):
        shown = await said("modprobe wireguard; lsmod | head -4; modprobe -r wireguard; lsmod | grep -c wireguard; modprobe -r floppy; grep -c floppy /proc/modules")
        assert re.search(r"wireguard .*\nip6_udp_tunnel .*\nudp_tunnel .*\n0\n0\n", shown), shown

    async def test_one_brought_along_is_refused(self):
        shown = await said("cp /bin/ls /tmp/rk.ko; insmod /tmp/rk.ko; insmod /tmp/none.ko; modprobe rk; lsmod | grep -c rk")
        assert "insmod: ERROR: could not insert module /tmp/rk.ko: Invalid module format\n" in shown
        assert "insmod: ERROR: could not load module /tmp/none.ko: No such file or directory\n" in shown
        assert f"modprobe: FATAL: Module rk not found in directory /lib/modules/{get_identity().kernel}\n" in shown

    def test_all_that_is_loaded_is_known(self):
        accounts = kernel_modules._accounts()
        assert accounts and not [name for name, *_rest in kernel_modules.loaded(None) if name not in accounts]


class TestTracing:
    async def test_nothing_can_be_traced_and_the_setting_says_so(self):
        shown = await said("strace true; ltrace ls; strace -p 1; sysctl kernel.yama.ptrace_scope; cat /etc/sysctl.d/60-hardening.conf")
        assert "strace: ptrace(PTRACE_TRACEME, ...): Operation not permitted\n" in shown
        assert "couldn't open program '/usr/bin/ls'" in shown and "ptrace(PTRACE_ATTACH, 1): Operation not permitted" in shown
        assert shown.count("kernel.yama.ptrace_scope = 3") == 2

    async def test_what_is_not_there_is_said_first(self):
        shown = await said("strace nope; strace -p 99999999")
        assert "strace: Can't stat 'nope': No such file or directory\n" in shown and "No such process" in shown


class TestChattr:
    async def test_a_file_that_may_only_grow(self):
        shown = await said("cd /tmp; echo a > f; chattr +a f; echo b >> f; echo c > f; rm f; lsattr f; lsattr /tmp | grep /f; cat f; chattr -a f; rm f; ls f")
        assert shown.count("Operation not permitted") == 2 and shown.count("-----a--------e----- ") == 2
        assert "a\nb\n" in shown and "cannot access 'f'" in shown

    async def test_both_marks_at_once(self):
        assert "----ia--------e----- f\n" in await said("cd /tmp; echo a > f; chattr +ai f; lsattr f; chattr -ia f; rm f")


class TestFileFactsInPython:
    async def test_stat_and_the_tests_around_it(self):
        shown = await said("python3 -c 'import os, stat; s = os.stat(\"/etc/passwd\"); print(s.st_size == s[6] == len(open(\"/etc/passwd\").read()), "
                           "stat.filemode(s.st_mode), len(s), os.access(\"/nope\", os.F_OK), os.access(\"/etc/passwd\", os.R_OK), "
                           "os.path.islink(\"/bin\"), os.readlink(\"/bin\"), os.path.realpath(\"/bin/sh\"), os.path.samefile(\"/bin\", \"/usr/bin\"))'")
        assert shown == "True -rw-r--r-- 10 False True True usr/bin /usr/bin/dash True\n"

    async def test_a_missing_file_is_an_error(self):
        assert "FileNotFoundError: [Errno 2] No such file or directory: '/nope'" in await said("python3 -c 'import os; os.stat(\"/nope\")'")

    async def test_the_platform(self):
        assert await said("python3 -c 'import platform; print(platform.platform())'") == f"Linux-{get_identity().kernel}-x86_64-with-glibc2.29\n"

    async def test_half_a_character(self):
        assert "UnicodeEncodeError: 'utf-8' codec can't encode character '\\ud800' in position 0" in await said("python3 -c 'print(\"\\ud800\")'")

    async def test_perl_says_what_went_wrong(self):
        shown = await said("perl -e 'chmod(0755, \"/nope\") or print \"c $!\\n\"; mkdir(\"/tmp\") or print \"m $!\\n\"; unlink(\"/nope\") or print \"u $!\\n\"'")
        assert shown == "c No such file or directory\nm File exists\nu No such file or directory\n"


class TestTheOutside:
    async def test_tools_agree_on_well_known_places(self):
        shown = await said("curl -sI http://1.1.1.1 | head -1; nc -zv -w 1 1.1.1.1 80; nc -zv -w 1 8.8.8.8 53; nc -zv -w 1 198.51.100.9 80")
        assert "HTTP/1.1 200 OK" in shown and shown.count("succeeded!") == 2 and "198.51.100.9 port 80 (tcp) timed out" in shown

    @pytest.mark.parametrize("url", ["http://ip-api.com/json", "https://ipapi.co/json", "http://ipinfo.io/json"])
    async def test_a_question_about_the_address_is_not_answered_with_a_program(self, url):
        shown = await said(f"curl -s -i {url}")
        assert "429 Too Many Requests" in shown and "ELF" not in shown

    async def test_a_name_that_is_no_text(self):
        assert await said("cd /tmp; wget -q $'http://198.51.100.7/a\\xffb'; echo $?; ls | grep '^a'") == "0\na%FFb\n"


class TestTheHostIsOneKind:
    def test_every_host_is_a_guest_of_kvm(self):
        for seed in range(200):
            identity = _derive(seed)
            log = bootlog.dmesg(identity)
            assert identity.mac.startswith("52:54:00:") and hostfacts.platform_facts(identity)[2] == "KVM"
            assert "kvm-clock: Using msrs" in log and "virtio_blk" in log and "amazon" not in log.lower()

    def test_process_numbers_in_the_log_only_grow(self):
        identity = get_identity()
        moments = [identity.boot_time + n * 977 for n in range(1, 400)]
        numbers = [old_logs.pid_at(identity, moment) for moment in moments]
        assert numbers == sorted(numbers)

    async def test_nor_does_the_log_go_back(self):
        shown = await said("cat /var/log/auth.log.1 /var/log/auth.log")
        numbers = [int(n) for n in re.findall(r"^\w{3} +\d+ [\d:]+ \S+ (?:sshd|CRON)\[(\d+)\]:", shown, re.M)]
        back = [(a, b) for a, b in zip(numbers, numbers[1:]) if b < a and a - b < 16000]
        assert len(numbers) > 50 and len(back) <= len(numbers) // 50, back[:5]
