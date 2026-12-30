"""``sudo``: who may use it, and what it says to everybody else.

Any account used to become root for the asking. The rules are now the ones in
the decoy's own ``/etc/sudoers`` and ``/etc/sudoers.d``, with the groups from
``/etc/group``, so an intruder who adds a line there has what the line says.
The accounts an administrator would use may, without a password, as cloud
images are set up; ``test`` and ``oracle`` may not.
"""

from __future__ import annotations

import posixpath
import re
from typing import TYPE_CHECKING, NamedTuple, Optional

from honeypot.core.streams import err

if TYPE_CHECKING:
    from honeypot.core.modes import _Line
    from honeypot.core.vfs import FsView

MAX_RULES = 200
TRIES = 3
NO_TERMINAL = ("sudo: a terminal is required to read the password; either use the -S option to read from "
               "standard input or configure an askpass helper\n")
_VALUED = ("-u", "-g", "-h", "-p", "-C", "-U", "-r", "-t", "-T")
_RULE = re.compile(r"^(\S+)\s+[^=\s]+\s*=\s*(?:\(([^)]*)\))?\s*(.*)$")
_TAG = re.compile(r"^(NO)?(PASSWD|EXEC|SETENV|LOG_INPUT|LOG_OUTPUT|MAIL|FOLLOW)\s*:\s*")


class Rule(NamedTuple):
    """One thing an account may do."""

    runs_as: str
    asks: bool
    command: str

    def shown(self) -> str:
        return f"    ({self.runs_as}) {'' if self.asks else 'NOPASSWD: '}{self.command}\n"


class Asked(NamedTuple):
    """A command line, taken apart."""

    options: set[str]
    prompt: str
    words: list[str]


def rules_for(fs: "FsView", username: str) -> list[Rule]:
    """What the files allow an account, in the order they say it."""
    names = {"ALL", username} | {"%" + group for group in _groups(fs, username)}
    found: list[Rule] = []
    for line in _lines(fs)[:MAX_RULES * 4]:
        match = _RULE.match(line)
        if match is None or line.startswith("Defaults") or not names & set(match[1].split(",")):
            continue
        asks = True
        for part in match[3].split(","):
            part = part.strip()
            while (tag := _TAG.match(part)) is not None:
                asks = tag[1] is None if tag[2] == "PASSWD" else asks
                part = part[tag.end():]
            if part and len(found) < MAX_RULES:
                found.append(Rule(" : ".join(p.strip() for p in (match[2] or "root").split(":")), asks, part))
    return found


def _lines(fs: "FsView") -> list[str]:
    paths = ["/etc/sudoers"]
    if fs.is_dir("/etc/sudoers.d"):
        # Names with a dot, or a backup's tilde, are left out.
        paths += [f"/etc/sudoers.d/{name}" for name, _entry in fs.listdir("/etc/sudoers.d")
                  if "." not in name and not name.endswith("~")]
    lines: list[str] = []
    for path in paths[:32]:
        text = (fs.read(path) or b"").decode("utf-8", "replace").replace("\\\n", " ")
        lines += [line.split("#")[0].strip() for line in text.splitlines()]
    return [line for line in lines if line]


def _groups(fs: "FsView", username: str) -> set[str]:
    rows = [row.split(":") for row in (fs.read("/etc/group") or b"").decode("utf-8", "replace").splitlines()]
    return {row[0] for row in rows if len(row) == 4 and (row[0] == username or username in row[3].split(","))}


def permits(rules: list[Rule], command: str, target: str) -> Optional[Rule]:
    """The last rule that covers a command, which is the one that counts."""
    for rule in reversed(rules):
        users = [u.strip() for u in rule.runs_as.split(":")[0].split(",")]
        path = rule.command.split()[0]
        if (target in users or "ALL" in users) and (path in ("ALL", command) or path.endswith("/") and posixpath.dirname(command) + "/" == path):
            return rule
    return None


def taken_apart(args: list[str]) -> Asked:
    options, prompt, words = set(), "", list(args)
    while words and words[0].startswith("-") and words[0] != "--":
        word = words.pop(0)
        if word.startswith("--"):
            name, _equals, value = word[2:].partition("=")
            options.add({"stdin": "S", "non-interactive": "n", "list": "l", "login": "i", "shell": "s",
                         "reset-timestamp": "k", "remove-timestamp": "K", "validate": "v"}.get(name, name))
            prompt = value if name == "prompt" else prompt
            continue
        for position, letter in enumerate(word[1:], start=2):
            options.add(letter)
            if "-" + letter in _VALUED:
                value = word[position:] or (words.pop(0) if words else "")
                prompt = value if letter == "p" else prompt
                break
    return Asked(options, prompt, words[1:] if words[:1] == ["--"] else words)


async def decide(line: "_Line", asked: Asked, command: Optional[str], target: str, username: str,
                 stdin: Optional[bytes]) -> tuple[Optional[tuple[str, int]], str, Optional[bytes]]:
    """Whether ``username`` gets to run ``command``, or to see the list for None.

    Returns the refusal, or None; what is printed in front of the command's
    own output; and what is left of the input after ``-S`` read a password.
    """
    from honeypot.core import foreground
    from honeypot.core.identity import get_identity
    from honeypot.core.vfs import FsView

    host = line.shell.machine.view(get_identity()).hostname
    fs = FsView(line.shell, "root", True)
    rules = rules_for(fs, username)
    if command is None:
        rule = next((r for r in rules if not r.asks), rules[0] if rules else None)
    else:
        rule = permits(rules, command, target)
    said = ""
    if (rule is None or rule.asks) and "sudo" not in line.shell.proven:
        prompt = (asked.prompt or "[sudo] password for %p: ").replace("%p", username).replace("%u", username).replace(
            "%h", host).replace("%U", target)
        if "n" in asked.options:
            return (err("sudo: a password is required\n"), 1), "", stdin
        for wrong in range(1, TRIES + 1):
            if "S" in asked.options:
                said += err(prompt)
                given, newline, rest = (stdin or b"").partition(b"\n")
                stdin = rest
                if not given and not newline:
                    ending = "sudo: no password was provided\n" if wrong == 1 else _wrong(wrong - 1)
                    return (said + err("\n" + ending), 1), "", stdin
                password = given.decode("utf-8", "replace")
            elif line.tty is not None:
                typed = await line.tty.line(prompt, echo=False)
                if typed is None:
                    return (err("sudo: no password was provided\n" if wrong == 1 else _wrong(wrong - 1)), 1), "", stdin
                password = typed
            else:
                return (err(NO_TERMINAL), 1), "", stdin
            await foreground.typed_password(line, "sudo", username, password)
            if await foreground._is_password(line, username, password):
                # Remembered only for somebody who may do something.
                if rule is not None:
                    line.shell.proven.add("sudo")
                break
            if line.tty is not None:
                await line.tty.pause(1.9)
            if wrong == TRIES:
                return (said + err(_wrong(TRIES)), 1), "", stdin
            if line.tty is not None and "S" not in asked.options:
                await line.tty.write("Sorry, try again.\n")
            else:
                said += err("Sorry, try again.\n")
    if command is None:
        text, status = listing(rules, username, host)
        return (said + text, status), "", stdin
    if rule is not None:
        return None, said, stdin
    if rules:
        shown = " ".join([command, *asked.words[1:]])
        return (said + err(f"Sorry, user {username} is not allowed to execute '{shown}' as {target} on {host}.\n"), 1), "", stdin
    return (said + err(f"{username} is not in the sudoers file.  This incident will be reported.\n"), 1), "", stdin


def _wrong(times: int) -> str:
    return f"sudo: {times} incorrect password attempt{'s' if times != 1 else ''}\n"


def listing(rules: list[Rule], username: str, host: str) -> tuple[str, int]:
    """``sudo -l``."""
    if not rules:
        return f"Sorry, user {username} may not run sudo on {host}.\n", 1
    return (
        f"Matching Defaults entries for {username} on {host}:\n"
        "    env_reset, mail_badpass,\n"
        "    secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin\n\n"
        f"User {username} may run the following commands on {host}:\n" + "".join(rule.shown() for rule in rules)), 0
