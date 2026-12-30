"""Sessions typed at the prompt: what only a terminal shows.

Job control, editors, passwords, Tab and Ctrl-R, nested shells, colour. The
recorded cases (``test_golden.py``) cannot reach any of it, because they run
without a terminal. What is expected here was read off a stock Ubuntu 20.04.
"""

import re

from honeypot.core.identity import get_identity
from honeypot.tests.typist import CTRL_C, CTRL_D, CTRL_Z, Keys, Pause, typed

ROOT = r"root@[\w-]+:~# "


def between(screen, command: str) -> str:
    """What ``command`` printed, up to the next prompt."""
    shown = screen.after(command + "\n")
    return re.split(r"(?m)^(?:\x1b\]0;[^\x07]*\x07)?(?:\S+@\S+:\S*[#$]|[#$]) ", shown)[0]


# -- jobs ------------------------------------------------------------------------

async def test_a_job_is_announced_listed_and_reported_when_done():
    screen = await typed("sleep 0.4 &", "jobs", Pause(0.6), "", "jobs", "echo end")
    assert re.search(r"\n\[1\] \d+\n", screen)
    assert between(screen, "jobs") == "[1]+  Running                 sleep 0.4 &\n"
    assert "\n[1]+  Done                    sleep 0.4\n" in screen
    assert screen.count("Running") == 1


async def test_ctrl_z_stops_and_bg_and_fg_carry_on():
    screen = await typed("sleep 30", Pause(0.1), CTRL_Z, "jobs", "bg", "fg", Pause(0.1), CTRL_C, "echo $?")
    assert "^Z\n[1]+  Stopped                 sleep 30\n" in screen
    assert between(screen, "bg") == "[1]+ sleep 30 &\n"
    assert between(screen, "fg") == "sleep 30\n^C\n"
    assert between(screen, "echo $?") == "130\n"


async def test_kill_ends_a_job():
    screen = await typed("sleep 30 &", "kill %1", "", "kill %1", "jobs")
    assert "\n[1]+  Terminated              sleep 30\n" in screen
    assert "-bash: kill: %1: no such job\n" in screen
    assert between(screen, "jobs") == ""


async def test_leaving_with_a_stopped_job_warns_once():
    screen = await typed("sleep 30", Pause(0.1), CTRL_Z, "exit", "exit", "echo still here")
    assert "logout\nThere are stopped jobs.\n" in screen
    assert "still here" not in screen


# -- programs that keep the terminal -----------------------------------------------

async def test_tail_follows_until_ctrl_c():
    screen = await typed("echo one > /tmp/log", "(sleep 0.3; echo two >> /tmp/log) &", "tail -f /tmp/log", Pause(1.6), CTRL_C, "echo $?")
    assert "tail -f /tmp/log\none\ntwo\n^C\n" in screen
    assert between(screen, "echo $?") == "130\n"


async def test_cat_waits_on_a_pipe_nobody_writes_to():
    screen = await typed("mkfifo /tmp/p; cat /tmp/p", Pause(0.2), CTRL_C, "ls -l /tmp/p")
    assert "cat /tmp/p\n^C\n" in screen
    assert between(screen, "ls -l /tmp/p").startswith("prw-r--r-- 1 root root 0 ")


async def test_cat_keeps_what_is_typed_as_evidence():
    screen = await typed("cat > /tmp/x.sh", "#!/bin/sh", "id", CTRL_D, "sh /tmp/x.sh")
    assert between(screen, "sh /tmp/x.sh") == "uid=0(root) gid=0(root) groups=0(root)\n"
    assert "/tmp/x.sh" in repr(screen.record.files_uploaded)


async def test_bc_answers_line_by_line():
    screen = await typed("bc -q", "2^10", "1/0", "scale=3; 10/3", "quit", "echo back")
    assert "2^10\n1024\n1/0\nRuntime error (func=(main), adr=3): Divide by zero\nscale=3; 10/3\n3.333\nquit\n" in screen
    assert between(screen, "echo back") == "back\n"


# -- interpreters ------------------------------------------------------------------

async def test_python_shows_its_prompt_values_and_errors():
    screen = await typed("python3", "1+1", "for i in range(2):", "    print(i)", "", "x", "exit()", "echo back")
    assert "Python 3.8.10 (default, " in screen
    assert ">>> 1+1\n2\n>>> for i in range(2):\n...     print(i)\n... \n0\n1\n>>> x\n" in screen
    assert "NameError: name 'x' is not defined\n>>> exit()\n" in screen
    assert between(screen, "echo back") == "back\n"


async def test_perl_reads_a_program_until_ctrl_d():
    screen = await typed("perl", "print 6*7;", 'print "\\n";', CTRL_D, "echo back")
    assert 'print "\\n";\n42\n' in screen


async def test_a_shell_from_python_is_a_shell_on_this_terminal():
    screen = await typed("""python3 -c 'import pty; pty.spawn("/bin/bash")'""", "echo $SHLVL", "exit", "echo $SHLVL")
    assert re.search(r"echo \$SHLVL\n2\n", screen)
    assert re.search(r"exit\nexit\n.*echo \$SHLVL\n1\n", screen, re.S)


# -- accounts and passwords --------------------------------------------------------

async def test_a_new_password_is_recorded_but_not_in_the_event():
    screen = await typed("passwd", "S3cret-word", "S3cret-word")
    assert screen.endswith("New password: \nRetype new password: \npasswd: password updated successfully\n") or \
        "New password: \nRetype new password: \npasswd: password updated successfully\n" in screen
    assert "S3cret-word" not in screen
    events = screen.events("credential_entered")
    assert events and events[0]["program"] == "passwd"
    assert "S3cret-word" not in repr(events)


async def test_passwords_that_differ_change_nothing():
    screen = await typed("passwd", "one-password", "another-one")
    assert "Sorry, passwords do not match.\npasswd: Authentication token manipulation error\npasswd: password unchanged\n" in screen


async def test_adduser_asks_what_the_real_one_asks_and_the_account_works():
    screen = await typed("adduser bob", "hunter22", "hunter22", "Bob B", "", "", "", "", "Y",
                         "su - bob", "id -un; pwd", "exit", "grep ^bob /etc/passwd")
    assert "Adding user `bob' ...\n" in screen
    assert "Changing the user information for bob\nEnter the new value, or press ENTER for the default\n\tFull Name []: Bob B\n" in screen
    assert "Is the information correct? [Y/n] Y\n" in screen
    assert between(screen, "id -un; pwd") == "bob\n/home/bob\n"
    assert re.search(r":x:\d+:\d+:Bob B,,,:/home/\S*bob\S*:/bin/bash\n", screen)


async def test_su_refuses_the_wrong_password():
    screen = await typed("su", "guess", Pause(2.5), "id -u", user="admin")
    assert "Password: \nsu: Authentication failure\n" in screen
    assert between(screen, "id -u") == f"{get_identity().with_guests(('admin',)).uid_for('admin')}\n"


async def test_chsh_asks_and_the_next_login_uses_the_answer():
    screen = await typed("useradd -m -s /bin/bash bob", "chsh bob", "/bin/sh", "su - bob", "echo $0", "exit")
    assert "Changing the login shell for bob\nEnter the new value, or press ENTER for the default\n\tLogin Shell [/bin/bash]: /bin/sh\n" in screen
    assert "\n$ echo $0\n-sh\n$ exit\n" in screen


# -- shells inside shells ----------------------------------------------------------

async def test_sh_has_its_own_prompt_and_leaves_without_a_word():
    screen = await typed("sh", "echo $0", "foo", "exit", "echo $0")
    assert "# echo $0\nsh\n# foo\nsh: 2: foo: not found\n# exit\nroot@" in screen
    assert between(screen, "exit\nroot@" + screen.after("# exit\nroot@").split("# ")[0] + "# echo $0") == "-bash\n"


async def test_ps1_is_the_visitors_to_change():
    screen = await typed(r"PS1='[\u@\h \W]\$ '", "cd /etc", "PS1='$(id -u)> '", "unset PS1", "id -u")
    assert re.search(r"\[root@[\w-]+ ~\]# cd /etc\n\[root@[\w-]+ etc\]# PS1", screen)
    assert "\n0> unset PS1\nid -u\n0\n" in screen


async def test_leaving_a_nested_bash_says_exit():
    screen = await typed("bash", "echo $SHLVL", "exit", "echo $SHLVL")
    assert "echo $SHLVL\n2\n" in screen
    assert re.search(r"# exit\nexit\nroot@\S+# echo \$SHLVL\n1\n", screen)


# -- colour ------------------------------------------------------------------------

async def test_colour_depends_on_the_terminal():
    line = "cd /tmp; mkdir w; cd w; mkdir d; touch f; ls"
    assert between(await typed(line, term="dumb"), line) == "d  f\n"
    for term in ("xterm-256color", "vt100", "linux"):
        assert between(await typed(line, term=term), line) == "\x1b[0m\x1b[01;34md\x1b[0m  f\n"


async def test_a_pipe_gets_no_colour_and_no_quotes():
    line = "cd /tmp; mkdir w; cd w; touch 'a b' c; ls | cat; ls"
    assert between(await typed(line), line) == "a b\nc\n'a b'   c\n"


async def test_grep_marks_what_it_found():
    line = "grep -n root /etc/group"
    assert between(await typed(line), line) == \
        "\x1b[32m\x1b[K1\x1b[m\x1b[K\x1b[36m\x1b[K:\x1b[m\x1b[K\x1b[01;31m\x1b[Kroot\x1b[m\x1b[K:x:0:\n"


async def test_the_prompt_is_the_stock_one_for_the_terminal():
    screen = await typed("true", user="admin", term="xterm-256color")
    host = re.search(r"admin@([\w-]+)", screen).group(1)
    assert f"\x1b]0;admin@{host}: ~\x07\x1b[01;32madmin@{host}\x1b[00m:\x1b[01;34m~\x1b[00m$ true\n" in screen
    screen = await typed("true", term="xterm-256color")
    assert f"\x1b]0;root@{host}: ~\x07root@{host}:~# true\n" in screen
    assert "\x1b" not in await typed("true", term="vt100")


async def test_an_alias_of_an_alias_is_followed():
    screen = await typed("cd /tmp; mkdir w; cd w; mkdir d", "l", "alias p='printf %s'", "p x; p y; echo")
    assert between(screen, "# l") == "\x1b[0m\x1b[01;34md\x1b[0m/\n"
    assert "echo\nxy\n" in screen


async def test_an_alias_can_be_dropped():
    screen = await typed("cd /tmp; mkdir w; cd w; mkdir d", "\\ls", "unalias ls", "ls", "type ls")
    assert between(screen, "# \\ls") == between(screen, "# ls") == "d\n"
    assert between(screen, "type ls") == "ls is hashed (/usr/bin/ls)\n"


# -- the line being typed ----------------------------------------------------------

async def test_tab_completes_and_lists():
    screen = await typed("cd /tmp; mkdir w; cd w; touch alpha1 alpha2 beta", "cat be\t\r", "cat al\t\t\t\r")
    assert "cat beta " in screen
    assert "alpha1  alpha2  \n" in screen or "alpha1  alpha2\n" in screen


async def test_ctrl_r_finds_an_earlier_command():
    screen = await typed("echo first", "echo second", "\x12fir\r")
    assert "(reverse-i-search)`fir': echo first" in screen
    assert screen.count("\nfirst\n") == 2


async def test_arrows_home_and_ctrl_w_edit_the_line():
    screen = await typed("echo one two\x17three\r", "\x1b[A\x1b[H\x1b[3~\x1b[3~\x1b[3~\x1b[3~printf\r")
    assert "\none three\n" in screen
    assert screen.record.commands[-1]["command"] == "printf one three"


# -- editors -----------------------------------------------------------------------

async def test_a_file_written_in_vi_is_on_disk_and_captured():
    screen = await typed("vi /tmp/x.sh", Keys("i"), "#!/bin/sh", "echo planted", "\x1b", ":wq", "sh /tmp/x.sh")
    assert "\x1b[?1049h" in screen and "\x1b[?1049l" in screen
    assert between(screen, "sh /tmp/x.sh") == "planted\n"
    assert "/tmp/x.sh" in repr(screen.record.files_uploaded)


async def test_a_file_written_in_nano():
    screen = await typed("nano /tmp/y", "hello", "\x18", Keys("y"), "", "cat /tmp/y")
    assert between(screen, "cat /tmp/y") == "hello\n"


async def test_crontab_asks_for_an_editor_once_and_installs_the_table():
    screen = await typed("crontab -e", "2", Keys("Go"), Keys("* * * * * /tmp/.x/run"), "\x1b", ":wq", "crontab -l | tail -1", "crontab -e", ":q", "cat ~/.selected_editor")
    assert screen.count("Select an editor.  To change later, run 'select-editor'.\n  1. /bin/nano        <---- easiest\n") == 1
    assert "Choose 1-4 [1]: 2\n" in screen
    assert "crontab: installing new crontab\n" in screen
    assert between(screen, "crontab -l | tail -1") == "* * * * * /tmp/.x/run\n"
    assert 'SELECTED_EDITOR="/usr/bin/vim.basic"\n' in screen


async def test_less_pages_and_quits():
    screen = await typed("seq 1 100 > /tmp/n; less /tmp/n", Pause(0.1), Keys("q"), "echo back")
    assert "\x1b[?1049h" in screen
    assert "100" not in screen.partition("less /tmp/n")[2].split("echo back")[0]
