"""History expansion, against what bash 5.0 printed for the same lines."""

import pytest

from honeypot.core import recall
from honeypot.tests.typist import CTRL_D, Keys, typed

BEFORE = ["echo a b c", "ls /tmp/x/y.tar", 'sudo echo "one two" >f']


@pytest.mark.parametrize("line, becomes", [
    ("!!", 'sudo echo "one two" >f'),
    ("sudo !!", 'sudo sudo echo "one two" >f'),
    ("!1", "echo a b c"),
    ("!-2", "ls /tmp/x/y.tar"),
    ("!ec", "echo a b c"),
    ("!?y.t?", "ls /tmp/x/y.tar"),
    ("echo !$ !^", "echo f echo"),
    ("x !*", 'x echo "one two" > f'),
    ("x !1:2 !1:1-2 !1:2* !1:$ !1:0", "x b a b b c c echo"),
    ("x !ls:1:h !ls:1:t !ls:1:r !ls:1:e", "x /tmp/x y.tar /tmp/x/y .tar"),
    ("!ls:s/y/z/", "ls /tmp/x/z.tar"),
    ("!1:gs/ /-/", "echo-a-b-c"),
    ("^one^1^", 'sudo echo "1 two" >f'),
    ('echo "!!"', 'echo "sudo echo "one two" >f"'),
    ("echo !#", "echo echo "),
])
def test_what_a_line_becomes(line, becomes):
    assert recall.answer(line, BEFORE) == (becomes, becomes + "\n")


@pytest.mark.parametrize("line", [
    "echo '!!'", r"echo \!\!", 'echo "hi!"', "echo a ! b", "[ 1 != 2 ]", "echo $!", "echo ${!x}", "ls [!a]*", "echo hi", "x=1!",
])
def test_what_is_left_alone(line):
    assert recall.answer(line, BEFORE) == (line, "")


@pytest.mark.parametrize("line, complaint", [
    ("!nope", "!nope: event not found"), ("!99", "!99: event not found"), ("^zz^y", ":s^zz^y: substitution failed"),
    ("echo !1:9", ":9: bad word specifier"), ("!ls:s/a b/c/", ":s/a b/c/: substitution failed"),
])
def test_what_cannot_be_found(line, complaint):
    assert recall.answer(line, BEFORE) == (None, f"-bash: {complaint}\n")


def test_printing_only():
    assert recall.answer("!ls:p", BEFORE) == (None, "ls /tmp/x/y.tar\n")


def test_nothing_grows_without_end():
    history = ["echo " + "a" * 5000]
    assert recall.answer("!! !! !!", history) == (None, "-bash: history expansion failed\n")


async def test_at_the_prompt():
    screen = await typed("echo one two", "echo !$", "!nope", "!e:p", "set +H", "echo !!", "set -H", "sh", "echo !!", CTRL_D, "history 3")
    assert "echo !$\necho two\ntwo\n" in screen
    assert "-bash: !nope: event not found\n" in screen
    assert "echo !!\n!!\n" in screen
    # sh has none of it, and what was expanded is what history keeps.
    assert "# echo !!\n!!\n" in screen
    assert "echo two" in [c["command"] for c in screen.record.commands]


async def test_enable_lists_the_builtins():
    screen = await typed("enable | wc -l", "enable -s | head -2 | tail -1", "enable nope")
    assert "61\n" in screen and "enable :\n" in screen
    assert "-bash: enable: nope: not a shell builtin\n" in screen


async def test_htop_draws_and_leaves():
    screen = await typed("nohup /usr/bin/yes >/dev/null 2>&1 &", "htop", Keys("\x1b[B"), Keys("q"), "echo left $?")
    drawn = screen.after("\x1b[?1049h")
    assert "PID USER      PRI  NI  VIRT   RES   SHR S" in drawn and ("/lib/systemd/systemd" in drawn or "/sbin/init" in drawn)
    assert "Load average: " in drawn and "F10" in drawn
    assert "[kthreadd]" not in drawn
    assert "left 0\n" in drawn.partition("\x1b[?1049l")[2]


async def test_htop_without_a_terminal(session):
    from honeypot.tests.test_command_realism import run

    assert "Error opening terminal: unknown." in str(await run(session, "htop | head -1"))
