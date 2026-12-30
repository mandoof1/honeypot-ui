"""Commands that take time, talk to the visitor, or reach for the network.

The rest of the emulator answers a command in one step. These cannot: ``ping``
goes on until it is stopped, ``passwd`` asks for something twice, ``python3``
holds a conversation, and a connection that will never be answered takes a
while to fail. Each is a coroutine the shell waits for.

``line`` is the shell's own state for the line being run (see
``modes._Line``); ``line.tty`` is the visitor's terminal, or None without one.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import posixpath
import random
import re
import time
from typing import TYPE_CHECKING, Any, Callable, Optional

from honeypot.core import dropper, hostnet, mini_mysql, mini_perl, mini_php, mini_python, mysql_client, streams
from honeypot.core.commands import base_environment
from honeypot.core.identity import get_identity
from honeypot.core.program_texts import recorded, said_exactly
from honeypot.core.session import session_manager
from honeypot.core.shell_state import OWN_OUTPUT, DroppedFile
from honeypot.core.shell_syntax import resolve_path
from honeypot.core.streams import STDERR, STDOUT, err
from honeypot.core.terminal import Interrupted
from honeypot.core.watchdog import Overrun, deadline, settle

if TYPE_CHECKING:
    from honeypot.core.modes import ModeHandler, _Line

Answer = tuple[str, int]
#: Python programs may be this long.
MAX_PROGRAM = 256 * 1024
MAX_HISTORY = 500


def _to_bytes(text: str) -> bytes:
    try:
        return text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:  # half a character, which has no bytes
        return text.encode("utf-8", "surrogatepass")


#: Programs that read standard input when no file is named: how many operands
#: come before the files, and which options take a value.
_READS_INPUT: dict[str, tuple[int, str]] = {
    **{name: (0, "") for name in (
        "cat tac rev wc sum cksum md5sum sha1sum sha224sum sha256sum sha384sum sha512sum b2sum expand unexpand strings").split()},
    "base64": (0, "w"), "base32": (0, "w"), "sort": (0, "koStT"), "uniq": (0, "fsw"), "head": (0, "nc"), "tail": (0, "ncs"),
    "nl": (0, "bdfhilnsvw"), "fold": (0, "w"), "fmt": (0, "wg"), "od": (0, "AjNStw"), "xxd": (0, "cglos"), "hexdump": (0, "efns"),
    "cut": (0, "bcdf"), "paste": (0, "d"), "column": (0, "cs"), "grep": (1, "efmABCdD"), "egrep": (1, "efmABCdD"),
    "fgrep": (1, "efmABCdD"), "sed": (1, "efl"), "awk": (1, "vFf"), "gawk": (1, "vFf"), "mawk": (1, "vFf"),
}
#: The same, whatever they are given.
_ALWAYS_READS = frozenset("tee tr xargs chpasswd".split())
#: The most that is kept of what is typed into one program.
MAX_TYPED = 1024 * 1024


def _wants_input(line: "_Line", base: str, args: list[str]) -> bool:
    if any(a in ("--help", "--version") for a in args):
        return False
    if base in _ALWAYS_READS:
        if base == "xargs" and any(a.startswith(("-a", "--arg-file")) for a in args):
            return False
        return base != "tr" or len(args) > 0
    if base == "dd":
        return not any(a.startswith("if=") for a in args)
    if base == "perl" and all(re.fullmatch(r"-[acglnpstTuUwWX0-9]*", a) for a in args):
        return True
    if base in ("crontab", "python3", "python", "perl", "sh", "bash", "dash") or base == "at":
        return "-" in args or base == "at" and bool(args) and not args[0].startswith("-")
    if base not in _READS_INPUT:
        return False
    before, valued = _READS_INPUT[base]
    flags, values, operands = line.emulator._split_flags(args, valued)
    if before and (set(values) | set(flags)) & {"e", "f"}:
        before = 0
    if base.endswith("grep") and set(flags) & {"r", "R"} or before and len(operands) < before:
        return False
    return operands[before:] in ([], ["-"])


async def typed_input(line: "_Line", base: str, args: list[str]) -> Optional[bytes]:
    """What the visitor types into a program that reads its input.

    Everything up to Ctrl-D, as for ``cat > x.sh``. None when the command
    does not read the terminal.
    """
    tty = line.tty
    if tty is None or line.behind:
        return None
    if base == "read":
        return await _read_line(line, args)
    if not _wants_input(line, base, args):
        return None
    shows = line.direct and (base == "cat" and all(a in ("-", "-u") for a in args) or base == "tee")
    given: list[bytes] = []
    size = 0
    while True:
        text = await tty.line()
        if text is None:
            break
        one = _to_bytes(text) + b"\n"
        size += len(one)
        if size <= MAX_TYPED:
            given.append(one)
        if shows:
            await tty.write(text + "\n")
    line.data["given"] = True
    return b"".join(given)


async def _read_line(line: "_Line", args: list[str]) -> bytes:
    """The line ``read`` takes from the terminal, after its own prompt."""
    prompt, silent, most, limit = "", False, 0, None
    for position, arg in enumerate(args):
        value = args[position + 1] if position + 1 < len(args) else ""
        if re.fullmatch(r"-[a-zA-Z]+", arg):
            silent = silent or "s" in arg
            if arg[-1] == "p":
                prompt = value
            elif arg[-1] in "nN" and value.isdecimal():
                most = int(value[:4])
            elif arg[-1] == "t" and re.fullmatch(r"\d{1,6}(\.\d+)?", value):
                limit = float(value)
        elif arg.startswith("-p"):
            prompt = arg[2:]
    tty = line.tty
    if limit is not None and not tty.typed_ahead:
        await tty.write(prompt)
        first = await tty.key_within(min(limit, 60.0))
        if not first:
            return b""
        tty.put_back(first)
        prompt = ""
    if most:
        await tty.write(prompt)
        keys = ""
        while len(keys) < most:
            key = await tty.key()
            if key in ("\r", "\n"):
                return _to_bytes(keys) + b"\n"
            keys += key
            if not silent:
                await tty.write(key)
        return _to_bytes(keys)
    text = await tty.line(prompt, echo=not silent)
    return b"" if text is None else _to_bytes(text) + b"\n"


#: Commands answered here that busybox has as well.
APPLETS = frozenset("nc ping telnet passwd vi less more top watch".split())
_EDITOR_NAMES = ("vi", "vim", "nano", "pico", "editor", "view", "vim.basic")


async def run(handler: "ModeHandler", line: "_Line", base: str, args: list[str], stdin: Optional[bytes],
              username: str, is_root: bool, to_terminal: bool = False) -> Optional[Answer]:
    """Answer one of the commands here, or None for any other."""
    if base in ("nc", "netcat", "ssh", "ping"):
        asked = "nc" if base == "netcat" else base
        known = recorded(asked, " ".join(args)) if len(args) < 2 else said_exactly(asked, args)
        if known is not None:
            return known
    if base in ("nc", "netcat"):
        return await _nc(handler, line, args, stdin)
    if base == "ssh":
        return await _ssh(handler, line, args, username)
    if base == "telnet":
        return await _telnet(handler, line, args)
    if base == "ping":
        return await _ping(handler, line, args)
    if base in ("scp", "sftp", "rsync", "ssh-copy-id"):
        return await _over_ssh(handler, line, base, args, username, is_root)
    if base in mysql_client.PROGRAMS and line.fs.exists(f"/usr/bin/{base}"):
        return await mysql_client.run(handler, line, base, args, stdin, username, is_root, to_terminal)
    if base == "ftp" and (line.tty is None or line.behind or stdin is not None):
        return await _ftp_script(handler, line, args, stdin or b"")
    if stdin is None and line.direct and _follows(line, base, args):
        return await _follow(handler, line, base, args, username, is_root)
    if line.tty is None and not line.pty and base in _EDITOR_NAMES and not any(a.startswith("--") for a in args):
        from honeypot.core.editors import without_terminal

        return without_terminal(line, base, args)
    if line.tty is None or line.behind:
        return None
    if base in ("less", "more") and stdin is not None and to_terminal:
        from honeypot.core.editors import page

        return await page(handler, line, base, args, username, is_root, stdin)
    if stdin is not None or not line.direct:
        return None
    if base == "passwd":
        return await _passwd(line, args, username, is_root)
    if base == "adduser":
        return await _adduser(line, args, is_root)
    if base == "chsh":
        return await _chsh(handler, line, args, username, is_root)
    if base == "su" and not is_root:
        return await _su(line, args, username)
    if base == "bc" and not [a for a in args if not a.startswith("-")]:
        return await _bc(line, "-l" in args or "--mathlib" in args, "-q" in args)
    if base == "ftp":
        return await _ftp(handler, line, args)
    if base == "crontab" and "-e" in args:
        return await _crontab(handler, line, username, is_root)
    if base == "visudo" and is_root and not args:
        from honeypot.core.editors import edit

        return await edit(handler, line, "nano", ["/etc/sudoers"])
    if base in _EDITOR_NAMES:
        from honeypot.core.editors import edit

        return await edit(handler, line, base, args)
    if base in ("less", "more", "man", "top", "watch", "htop"):
        from honeypot.core.editors import page

        return await page(handler, line, base, args, username, is_root)
    return None


# -- passwords -------------------------------------------------------------------

async def typed_password(line: "_Line", program: str, account: str, password: str, target: str = "") -> None:
    """Record a password typed at a prompt: it is on no command line."""
    if password:
        await session_manager.record_typed_credential(line.session_id, program, account, password, target)


async def _passwd(line: "_Line", args: list[str], username: str, is_root: bool) -> Answer:
    emulator = line.emulator
    emulator.shell, emulator.fs = line.shell, line.fs
    name, answer = emulator.passwd_target(args, username, is_root)
    if name is None:
        return answer
    failed = "passwd: Authentication token manipulation error\npasswd: password unchanged\n"
    if not is_root:
        await line.tty.write(f"Changing password for {name}.\n")
        given = await line.tty.line("Current password: ", echo=False)
        await typed_password(line, "passwd", name, given or "")
        if not await _is_password(line, name, given or ""):
            await line.tty.pause(1.8)
            return err(failed), 10
    for _attempt in range(3):
        new = await line.tty.line("New password: ", echo=False)
        if new is None:
            return err("Password change aborted.\n" + failed), 10
        if not new:
            await line.tty.write("No password supplied\n")
            continue
        again = await line.tty.line("Retype new password: ", echo=False)
        await typed_password(line, "passwd", name, new)
        if again != new:
            return err("Sorry, passwords do not match.\n" + failed), 10
        emulator._set_password(name, new)
        return err("passwd: password updated successfully\n"), 0
    return err(failed), 10


async def _is_password(line: "_Line", name: str, password: str) -> bool:
    """Whether it is the one they logged in with, or one they have set."""
    if not password:
        return False
    emulator = line.emulator
    emulator.shell, emulator.fs = line.shell, line.fs
    if emulator.password_is(name, password):
        return True
    record = await session_manager.get_session(line.session_id)
    return record is not None and "/etc/shadow" not in line.shell.contents and any(
        c.get("success") and c.get("username") == name and c.get("password") == password
        for c in record.authentication_attempts)


async def _adduser(line: "_Line", args: list[str], is_root: bool) -> Answer:
    emulator = line.emulator
    emulator.shell, emulator.fs = line.shell, line.fs
    said, status = emulator.adduser_first(args, is_root)
    if status != -1:
        return said, status
    await line.tty.write(streams.plain(said))
    name = next(a for a in args if not a.startswith("-"))
    if "--disabled-password" not in args and "--disabled-login" not in args:
        while True:
            text, status = await _passwd(line, [name], "root", True)
            await line.tty.write(streams.plain(text))
            if status == 0:
                break
            answer = await line.tty.line("Try again? [y/N] ")
            if (answer or "").lower() not in ("y", "yes"):
                break
    if not any(a.startswith("--gecos") for a in args):
        while True:
            await line.tty.write(f"Changing the user information for {name}\nEnter the new value, or press ENTER for the default\n")
            fields = []
            for label in ("Full Name", "Room Number", "Work Phone", "Home Phone", "Other"):
                fields.append((await line.tty.line(f"\t{label} []: ") or "").replace(",", " "))
            if not fields[-1]:
                fields.pop()
            correct = await line.tty.line("Is the information correct? [Y/n] ")
            if (correct or "y").lower().startswith("y"):
                break
        emulator.set_comment(name, ",".join(fields))
    return "", 0


async def _chsh(handler: "ModeHandler", line: "_Line", args: list[str], username: str, is_root: bool) -> Answer:
    """Asks for the password first, of anyone but root, then for the shell."""
    emulator = line.emulator
    emulator.shell, emulator.fs = line.shell, line.fs
    if not is_root:
        given = await line.tty.line("Password: ", echo=False) or ""
        await typed_password(line, "chsh", username, given)
        if not await _is_password(line, username, given):
            await line.tty.pause(2.2)
            return err("chsh: PAM: Authentication failure\n"), 1
        line.shell.proven.add("chsh")
    try:
        name = next((a for a in args if not a.startswith("-")), username)
        answer = None
        if not any(a.startswith(("-s", "--shell")) for a in args) and emulator.has_account(name):
            answer = _to_bytes((await line.tty.line(emulator.chsh_question(name)) or "") + "\n")
        text, status = handler._emulate(line, ["chsh", *args], line.shell, username, is_root, answer)
        # The question is on the screen already.
        return (text if answer is None else streams.only(text, streams.STDERR) and err(streams.only(text, streams.STDERR))), status
    finally:
        line.shell.proven.discard("chsh")


# -- programs that keep printing ---------------------------------------------------

_FOLLOWING = {
    "tail": re.compile(r"-[a-zA-Z0-9]*[fF]\w*|--follow(=.*)?"), "journalctl": re.compile(r"-[a-zA-Z]*f\w*|--follow"),
    "dmesg": re.compile(r"-[a-zA-Z]*w\w*|--follow"),
}


def _follows(line: "_Line", base: str, args: list[str]) -> bool:
    if base == "cat":
        # Opening a pipe nobody writes to waits for somebody who does.
        held = [line.shell.files.get(resolve_path(line.shell.cwd, a)) for a in args if not a.startswith("-")]
        return any(file is not None and file.fifo and not line.shell.contents.get(resolve_path(line.shell.cwd, a))
                   for file, a in zip(held, (a for a in args if not a.startswith("-"))))
    pattern = _FOLLOWING.get(base)
    return pattern is not None and any(pattern.fullmatch(a) for a in args if not a.startswith("-n"))


async def _follow(handler: "ModeHandler", line: "_Line", base: str, args: list[str], username: str, is_root: bool) -> Answer:
    """``tail -f``: what is there now, then what is added, until Ctrl-C."""
    def ask() -> Answer:
        text, status = handler._emulate(line, [base, *args], line.shell, username, is_root, None)
        return text or "", status

    text, status = ask()
    if status and not streams.only(text, STDOUT):
        return text, status
    names = [resolve_path(line.shell.cwd, a) for a in args if not a.startswith("-")] if base == "tail" else []

    def held() -> dict[str, bytes]:
        return {name: line.fs.read(name) or b"" for name in names}

    before, out = held(), []
    if line.tty is not None and not line.behind:
        await line.tty.write(streams.plain(text))
    else:
        out.append(text)
    while not line.allowance.steps.tired() and not line.behind:
        await handler._wait(line, 1.0)
        after = held()
        for name, data in after.items():
            if len(data) > len(before[name]) and data.startswith(before[name]):
                added = data[len(before[name]):].decode("utf-8", "surrogateescape")
                if line.tty is not None:
                    await line.tty.write(added)
                else:
                    out.append(added)
        before = after
    return "".join(out), 0


async def _su(line: "_Line", args: list[str], username: str) -> Answer:
    names = [a for a in args if not a.startswith("-")]
    name = names[0] if names and "-c" not in args else "root"
    account = next((e for e in (line.fs.read("/etc/passwd") or b"").decode("utf-8", "replace").splitlines()
                    if e.startswith(name + ":")), None)
    if account is None:
        return err(f"su: user {name} does not exist\n"), 1
    given = await line.tty.line("Password: ", echo=False)
    await typed_password(line, "su", name, given or "")
    if not await _is_password(line, name, given or ""):
        await line.tty.pause(2.2)
        return err("su: Authentication failure\n"), 1
    become(line, name, "-" in args or "-l" in args or "--login" in args)
    return "", 0


def become(line: "_Line", name: str, login: bool) -> None:
    """Start a shell as another account inside this one."""
    account = next((e.split(":") for e in (line.fs.read("/etc/passwd") or b"").decode("utf-8", "replace").splitlines()
                    if e.startswith(name + ":") and e.count(":") == 6), None)
    program = posixpath.basename(account[6]) if account else "bash"
    line.shell.enter(("-" if login else "") + (program if program in ("sh", "bash", "dash") else "bash"), name,
                     (account[5] if account else "/") if login else "")


async def _bc(line: "_Line", library: bool, quiet: bool) -> Answer:
    from honeypot.core import calc

    tty, worker = line.tty, calc.Calculator(library)
    if not quiet:
        await tty.write(calc.BANNER)
    waiting = ""
    while True:
        try:
            text = await tty.line()
        except Interrupted:
            await tty.write("\n(interrupt) use quit to exit.\n")
            waiting = ""
            continue
        if text is None:
            return "", 0
        waiting += text + "\n"
        if worker.unfinished(waiting) and len(waiting) < 65536:
            continue
        worker.steps = 0
        started = time.perf_counter()
        try:
            with deadline(0.5):
                worker.run(waiting.rstrip("\n"))
        except calc.Stop:
            if "quit" in waiting or "halt" in waiting:
                await tty.write("".join(worker.out))
                return "", 0
        except Overrun:
            pass
        line.allowance.charge(time.perf_counter() - started)
        await tty.write("".join(worker.out) + "".join(worker.errors))
        worker.out.clear()
        worker.errors.clear()
        waiting = ""
        if line.allowance.work_left <= 0:
            return "", 0


async def _ftp(handler: "ModeHandler", line: "_Line", args: list[str]) -> Answer:
    tty = line.tty
    waiting = [a for a in args if not a.startswith("-")][:2]
    while True:
        if waiting:
            port = int(waiting[1][:5]) if waiting[1:] and waiting[1].isdecimal() else 21
            reached = await connect(handler, line, waiting[0][:253], port, "ftp")
            await tty.write(f"ftp: {waiting[0][:253]}: Name or service not known\n" if reached.outcome == hostnet.NO_NAME else
                            f"ftp: connect: {hostnet.MESSAGES.get(reached.outcome, 'Connection refused')}\n")
        typed = await tty.line("ftp> ")
        words = (typed or "").split()
        if typed is None or words[:1] in (["quit"], ["bye"], ["exit"]):
            return "", 0
        waiting = words[1:3] if words[:1] in (["open"], ["o"]) else []
        if words and not waiting:
            await tty.write("Not connected.\n" if words[0] in (
                "ls", "dir", "get", "put", "mget", "mput", "cd", "pwd", "user", "delete", "mkdir", "close", "binary") else "?Invalid command\n")


async def _crontab(handler: "ModeHandler", line: "_Line", username: str, is_root: bool) -> Answer:
    """``crontab -e``: the table in an editor, then installed."""
    from honeypot.core.editors import edit

    listed, status = handler._emulate(line, ["crontab", "-l"], line.shell, username, is_root, None)
    before = _CRONTAB_HEADER if status else streams.only(listed or "", STDOUT)
    if status:
        await line.tty.write(f"no crontab for {username} - using an empty one\n")
    editor = await _chosen_editor(line)
    folder = "/tmp/crontab." + "".join(random.choices("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", k=6))
    path = f"{folder}/crontab"
    line.shell.add_dir(folder)
    line.shell.write_content(path, _to_bytes(before), False, OWN_OUTPUT)
    await edit(handler, line, editor, [path])
    after = line.fs.read(path) or b""
    handler._emulate(line, ["rm", "-rf", folder], line.shell, username, True, None)
    if after == _to_bytes(before):
        return err("No modification made\n"), 0
    await line.tty.write("crontab: installing new crontab\n")
    line.data.update(given=True, by="crontab")
    return handler._emulate(line, ["crontab", "-"], line.shell, username, is_root, after)


_EDITORS = ("/bin/nano", "/usr/bin/vim.basic", "/usr/bin/vim.tiny", "/bin/ed")


async def _chosen_editor(line: "_Line") -> str:
    """What ``sensible-editor`` runs; it asks the first time."""
    shell = line.shell
    path = shell.home + "/.selected_editor"
    wanted = shell.env.get("VISUAL") or shell.env.get("EDITOR") or ""
    if not wanted:
        kept = re.search(rb'SELECTED_EDITOR="?([^"\n]+)', line.fs.read(path) or b"")
        wanted = kept.group(1).decode("utf-8", "replace") if kept else ""
    if not wanted:
        rows = "".join(f"  {number}. {editor:<17}{'<---- easiest' if number == 1 else ''}".rstrip() + "\n"
                       for number, editor in enumerate(_EDITORS, 1))
        await line.tty.write(f"\nSelect an editor.  To change later, run 'select-editor'.\n{rows}\n")
        while True:
            answer = await line.tty.line("Choose 1-4 [1]: ")
            if answer in (None, "", "1", "2", "3", "4"):
                break
        wanted = _EDITORS[int(answer or 1) - 1]
        shell.write_content(path, f'# Generated by /usr/bin/select-editor\nSELECTED_EDITOR="{wanted}"\n'.encode("utf-8", "surrogateescape"), False, OWN_OUTPUT)
    return "vi" if "vi" in posixpath.basename(wanted) else "nano"


_CRONTAB_HEADER = """# Edit this file to introduce tasks to be run by cron.
# 
# Each task to run has to be defined through a single line
# indicating with different fields when the task will be run
# and what command to run for the task
# 
# To define the time you can provide concrete values for
# minute (m), hour (h), day of month (dom), month (mon),
# and day of week (dow) or use '*' in these fields (for 'any').
# 
# Notice that tasks will be started based on the cron's system
# daemon's notion of time and timezones.
# 
# Output of the crontab jobs (including errors) is sent through
# email to the user the crontab file belongs to (unless redirected).
# 
# For example, you can run a backup of all your user accounts
# at 5 a.m every week with:
# 0 5 * * 1 tar -zcf /var/backups/home.tgz /home/
# 
# For more information see the manual pages of crontab(5) and cron(8)
# 
# m h  dom mon dow   command
"""


# -- the network -----------------------------------------------------------------

def _hosts(line: "_Line") -> str:
    return (line.fs.read("/etc/hosts") or b"").decode("utf-8", "replace")


async def connect(handler: "ModeHandler", line: "_Line", host: str, port: Optional[int], via: str,
                  timeout: Optional[float] = None, protocol: str = "tcp") -> hostnet.Reached:
    """What becomes of a connection, after the time it would take."""
    identity = get_identity()
    reached = hostnet.reach(identity, host, port, protocol == "udp", _hosts(line), line.shell.machine.listeners(identity))
    if not reached.itself:
        await session_manager.record_network_event(line.session_id, "outbound_connection_attempt", {
            "host": host[:253], "port": port, "protocol": protocol, "via": via, "connected": False})
    wait = hostnet.WAITS.get(reached.outcome, 0.0)
    await handler._wait(line, wait if timeout is None else min(wait, timeout))
    return reached


def banner(program: str) -> bytes:
    """What a service on this host says first."""
    from honeypot.adaptive.ssh_profile import get_profile
    from honeypot.core.config import config

    if program == "sshd":
        return get_profile(config.ssh_profile).banner.encode() + b"\r\n"
    if program == "mysqld":
        return b"[\x00\x00\x00\n" + mini_mysql.VERSION.encode() + b"\x00\x0b\x00\x00\x00"
    return b""


_NC_USAGE = ("usage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-M ttl]\n"
             "\t  [-m minttl] [-O length] [-P proxy_username] [-p source_port]\n"
             "\t  [-q seconds] [-s source] [-T keyword] [-V rtable] [-W recvlimit] [-w timeout]\n"
             "\t  [-X proxy_protocol] [-x proxy_address[:port]] \t  [destination] [port]\n")
_PORT_NAMES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3", 143: "imap2",
               443: "https", 3306: "mysql", 5432: "postgresql", 6379: "*", 8080: "http-alt"}


async def _nc(handler: "ModeHandler", line: "_Line", args: list[str], stdin: Optional[bytes]) -> Answer:
    flags, values, operands = line.emulator._split_flags(args, "IiMmOPpqsTVWwXx")
    wrong = next((f for f in flags if f not in "46CDdFhklNnrStUuvZz"), None)
    if wrong:
        return err(f"nc: invalid option -- '{wrong}'\n{_NC_USAGE}"), 1
    if "l" in flags:
        await handler._wait(line, 3600.0)
        return "", 0
    if len(operands) < 2:
        return err(_NC_USAGE), 1
    host, protocol = operands[0], "udp" if "u" in flags else "tcp"
    ports: list[int] = []
    for part in operands[1:9]:
        for piece in part.split(","):
            low, dash, high = piece.partition("-")
            if not low.isdecimal() or dash and not high.isdecimal():
                return err(f"nc: port number invalid: {piece[:32]}\n"), 1
            bounds = sorted((int(low[:6]), int((high or low)[:6])))
            if bounds[0] < 1 or bounds[1] > 65535:
                return err(f"nc: port number {'too small' if bounds[0] < 1 else 'too large'}: {piece[:32]}\n"), 1
            ports.extend(range(bounds[0], min(bounds[1], bounds[0] + 1023) + 1))
    timeout = float(values["w"][:6]) if values.get("w", "").isdecimal() else None
    out, status = [], 1
    for port in ports[:1024]:
        reached = await connect(handler, line, host, port, "nc", timeout, protocol)
        if reached.outcome == hostnet.NO_NAME:
            return "".join(out) + err(f'nc: getaddrinfo for host "{host}" port {port}: Name or service not known\n'), 1
        if reached.outcome != hostnet.OPEN and not (protocol == "udp" and reached.outcome == hostnet.SILENT):
            if "v" in flags:
                waited = reached.outcome == hostnet.SILENT and timeout is not None and timeout < 120
                out.append(err(f"nc: connect to {host} port {port} ({protocol}) " + (
                    "timed out: Operation now in progress\n" if waited else f"failed: {hostnet.MESSAGES[reached.outcome]}\n")))
            if line.allowance.steps.tired():
                break
            continue
        status = 0
        if "v" in flags:
            name = "*" if "n" in flags else _PORT_NAMES.get(port, "*")
            out.append(err(f"Connection to {host} {port} port [{protocol}/{name}] succeeded!\n"))
        if "z" in flags:
            continue
        text = banner(reached.program).decode("latin-1")
        if stdin is None and line.tty is not None and line.direct:
            await line.tty.write(streams.plain("".join(out)) + text)
            out, text = [], ""
            while await line.tty.line() is None:
                pass
        if reached.program == "sshd":
            text += "Invalid SSH identification string.\r\n"
        out.append(text)
        break
    return "".join(out), status


async def _telnet(handler: "ModeHandler", line: "_Line", args: list[str]) -> Answer:
    operands = [a for a in args if not a.startswith("-")]
    if not operands:
        if line.tty is None or not line.direct:
            return "", 0
        while True:
            typed = await line.tty.line("telnet> ")
            if typed is None or typed.split()[:1] in (["quit"], ["q"], ["exit"]):
                return "", 0
            if typed.split()[:1] in (["open"], ["o"]) and len(typed.split()) > 1:
                operands = typed.split()[1:]
                break
            if typed.strip():
                await line.tty.write("?Invalid command\n")
    host, port = operands[0][:253], operands[1] if len(operands) > 1 else "23"
    number = int(port[:5]) if port.isdecimal() else {v: k for k, v in _PORT_NAMES.items()}.get(port, 0)
    address = hostnet.address_of(get_identity(), host, _hosts(line))
    if address is None:
        return err(f"telnet: could not resolve {host}/{port if port != '23' else 'telnet'}: Name or service not known\n"), 1
    said = f"Trying {address}...\n"
    if line.tty is not None and line.direct:
        await line.tty.write(said)
        said = ""
    reached = await connect(handler, line, host, number, "telnet")
    if reached.outcome != hostnet.OPEN:
        return said + err(f"telnet: Unable to connect to remote host: {hostnet.MESSAGES[reached.outcome]}\n"), 1
    said += f"Connected to {host if host == address or host != 'localhost' else 'localhost'}.\nEscape character is '^]'.\n"
    said += banner(reached.program).decode("latin-1").replace("\r", "")
    if line.tty is not None and line.direct:
        await line.tty.write(said)
        said = ""
        await line.tty.line()
        if reached.program == "sshd":
            await line.tty.write("Invalid SSH identification string.\n")
    return said + err("Connection closed by foreign host.\n"), 1


_SSH_USAGE = ("usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface]\n"
              "           [-b bind_address] [-c cipher_spec] [-D [bind_address:]port]\n"
              "           [-E log_file] [-e escape_char] [-F configfile] [-I pkcs11]\n"
              "           [-i identity_file] [-J [user@]host[:port]] [-L address]\n"
              "           [-l login_name] [-m mac_spec] [-O ctl_cmd] [-o option] [-p port]\n"
              "           [-Q query_option] [-R address] [-S ctl_path] [-W host:port]\n"
              "           [-w local_tun[:remote_tun]] destination [command]\n")


async def _ssh(handler: "ModeHandler", line: "_Line", args: list[str], username: str) -> Answer:
    valued, options, values, position = "BbcDEeFIiJLlmOopQRSWw", {}, {}, 0
    while position < len(args) and args[position].startswith("-") and args[position] != "-":
        cluster = args[position][1:]
        for index, flag in enumerate(cluster):
            if flag in valued:
                value = cluster[index + 1:]
                if not value and position + 1 < len(args):
                    position += 1
                    value = args[position]
                if flag == "o":
                    key, _equals, setting = re.sub(r"\s*=\s*|\s+", "=", value.strip(), count=1).partition("=")
                    options[key.lower()] = setting
                values[flag] = value
                break
            if flag == "V":
                from honeypot.adaptive.ssh_profile import get_profile
                from honeypot.core.config import config

                name = get_profile(config.ssh_profile).banner.removeprefix("SSH-2.0-").replace(" ", " ", 1)
                return err(f"{name}, OpenSSL 1.1.1f  31 Mar 2020\n"), 0
            if flag not in "46AaCfGgKkMNnqsTtvXxYy":
                return err(f"unknown option -- {flag}\r\n{_SSH_USAGE}"), 255
        position += 1
    if position >= len(args):
        return err(_SSH_USAGE), 255
    target, command = args[position].removeprefix("ssh://"), args[position + 1:]
    user, at, host = target.rpartition("@")
    user = user if at else values.get("l") or options.get("user") or username
    port = next((int(p[:5]) for p in (values.get("p", ""), options.get("port", "")) if p.isdecimal()), 22)
    limit = float(options["connecttimeout"]) if options.get("connecttimeout", "").isdecimal() else None
    reached = await connect(handler, line, host[:253], port, "ssh", limit)
    if reached.outcome == hostnet.NO_NAME:
        return err(f"ssh: Could not resolve hostname {host}: Name or service not known\r\n"), 255
    if reached.outcome != hostnet.OPEN:
        return err(f"ssh: connect to host {host} port {port}: {hostnet.MESSAGES[reached.outcome]}\r\n"), 255
    if reached.program != "sshd":
        return err("kex_exchange_identification: Connection closed by remote host\r\n"), 255
    tty = line.tty if options.get("batchmode", "no").lower() != "yes" else None
    said, known = await _known_host(line, host, reached.address, port, options, tty)
    if not known:
        return err(said + "Host key verification failed.\r\n"), 255
    refused = f"{user}@{host}: Permission denied (publickey,password).\r\n"
    if tty is None:
        return err(said + refused), 255
    await tty.write(said)
    for attempt in range(3):
        given = await tty.line(f"{user}@{host}'s password: ", echo=False)
        if given is None:
            break
        await typed_password(line, "ssh", user, given, host)
        if await _is_password(line, user, given):
            if command:
                from honeypot.core.shell_voice import COMMAND, Voice

                return await handler._run_script(line, _to_bytes(" ".join(command)), Voice("bash", COMMAND), [],
                                                 user, user == "root")
            await tty.write(handler._welcome({"source_ip": reached.address, "username": user}))
            become(line, user, True)
            line.shell.farewells[-1] += f"Connection to {host} closed.\n"
            return "", 0
        await tty.pause(random.uniform(1.6, 2.6))
        if attempt < 2:
            await tty.write("Permission denied, please try again.\n")
    return err(refused), 255


_LOST = {
    "scp": ("lost connection\n", 1), "sftp": ("Connection closed.  \nConnection closed\n", 255),
    "rsync": ("rsync: connection unexpectedly closed (0 bytes received so far) [{}]\n"
              "rsync error: unexplained error (code 255) at io.c(235) [{}=3.1.3]\n", 255),
}


async def _over_ssh(handler: "ModeHandler", line: "_Line", base: str, args: list[str], username: str, is_root: bool) -> Answer:
    """The programs that copy over an ssh connection: it decides how they fare."""
    valued = {"scp": "cFiJloPS", "sftp": "BbcDFiJloPRSs", "rsync": "efBTM", "ssh-copy-id": "ipoF"}[base]
    known = {"scp": "12346BCpqrTvd", "sftp": "1246aCfNpqrv"}.get(base)
    operands, through, position = [], [], 0
    while position < len(args):
        arg = args[position]
        position += 1
        wrong = next((letter for letter in arg[1:] if letter not in known), "") if known and arg[:1] == "-" and arg[1:2] not in valued else ""
        if wrong and wrong not in valued or known and len(arg) == 2 and arg[0] == "-" and arg[1] in valued and position == len(args):
            why = f"unknown option -- {wrong}" if wrong else f"option requires an argument -- {arg[1]}"
            usage, status = await _said(line, base)
            return err(f"{why}\r\n{streams.plain(usage)}"), status
        if not arg.startswith("-") or arg == "-":
            operands.append(arg)
        elif not arg.startswith("--") and arg[1] in valued:
            value = arg[2:]
            if not value and position < len(args):
                value = args[position]
                position += 1
            if arg[1] in "Pp":
                through += ["-p", value]
            elif arg[1] == "o":
                through += ["-o", value]
            elif arg[1] == "e":
                through += value.split()[1:]
    copies = base in ("scp", "rsync")
    if len(operands) < (2 if copies else 1):
        return await _said(line, base)

    def is_far(name: str) -> bool:
        return name.startswith("rsync://") or ":" in name and "/" not in name.split(":", 1)[0]

    far = next((name for name in operands if is_far(name)), None) if copies else operands[-1]
    where = ""
    if far is not None:
        target, _colon, where = (far, "", "") if base == "ssh-copy-id" else far.partition(":")
        if far.startswith("rsync://"):
            host = far[8:].split("/", 1)[0].rsplit("@", 1)[-1].split(":", 1)[0]
            reached = await connect(handler, line, host[:253], 873, base)
            why = hostnet.MESSAGES.get(reached.outcome, "Connection refused")
            return err(f"rsync: failed to connect to {host} ({reached.address or host}): {why} ({ {'Connection refused': 111, 'No route to host': 113}.get(why, 110)})\n"
                       "rsync error: error in socket IO (code 10) at clientserver.c(127) [Receiver=3.1.3]\n"), 10
        text, status = await _ssh(handler, line, [*through, target, "true"], username)
        if status == 255:
            if base == "ssh-copy-id":
                return err(f"/usr/bin/ssh-copy-id: INFO: attempting to log in with the new key(s), to filter out any that are already installed\n\n"
                           "/usr/bin/ssh-copy-id: ERROR: ") + text, 1
            ending, code = _LOST[base]
            return text + err(ending.format(*["sender" if far == operands[-1] else "Receiver"] * 2)), code
        if base == "ssh-copy-id":
            return "\nNumber of key(s) added: 1\n\n", 0
        if base == "sftp":
            return f"Connected to {target.rsplit('@', 1)[-1]}.\n", 0
        home = handler._emulate(line, ["echo", "-n", line.shell.home], line.shell, username, is_root, None)[0] or "/root"
        near = [posixpath.join(home, name.split(":", 1)[1] or ".") if is_far(name) else name for name in operands]
    else:
        near = operands
    if base == "scp" and len(near) > 2 and not line.fs.is_dir(resolve_path(line.shell.cwd, near[-1], line.shell.home)):
        return err(f"{near[-1]}: No such file or directory\n"), 1
    text, status = handler._emulate(line, ["cp", "-r", *near] if base == "rsync" or "-r" in args else ["cp", *near],
                                    line.shell, username, is_root, None)
    return text or "", status


async def _said(line: "_Line", base: str) -> Answer:
    return recorded(base, "") or ("", 1)


async def _ftp_script(handler: "ModeHandler", line: "_Line", args: list[str], script: bytes) -> Answer:
    """``ftp -n host <<EOF``: a client nobody is typing at."""
    operands, out, connected = [a for a in args if not a.startswith("-")], [], False

    async def dial(host: str, port: str) -> str:
        nonlocal connected
        reached = await connect(handler, line, host[:253], int(port) if port.isdecimal() and int(port) < 65536 else 21, "ftp")
        if reached.outcome == hostnet.NO_NAME:
            return err(f"ftp: {host}: Name or service not known\n")
        connected = reached.outcome == hostnet.OPEN and "ftpd" in reached.program
        return "" if connected else err(f"ftp: connect: {hostnet.MESSAGES.get(reached.outcome, 'Connection timed out')}\n")

    if operands:
        out.append(await dial(operands[0], operands[1] if len(operands) > 1 else "21"))
    for typed in script.decode("utf-8", "replace").splitlines()[:64]:
        words = typed.split()
        if not words:
            continue
        if words[0] in ("quit", "bye", "exit"):
            break
        if words[0] == "open" and len(words) > 1 and not connected:
            out.append(await dial(words[1], words[2] if len(words) > 2 else "21"))
        elif words[0] == "user" and len(words) > 2 and operands:
            await typed_password(line, "ftp", words[1], words[2], operands[0])
            out.append("Login failed.\n" if connected else "Not connected.\n")
        elif words[0] in ("prompt", "verbose", "passive", "hash", "bell", "lcd"):
            continue
        else:
            out.append("Not connected.\n" if not connected else "")
    return "".join(out), 0


async def _known_host(line: "_Line", host: str, address: str, port: int, options: dict[str, str], tty) -> tuple[str, bool]:
    """Whether the client trusts the key it is shown, and what is said."""
    strict = options.get("stricthostkeychecking", "ask").lower()
    where = options.get("userknownhostsfile", "").split(" ")[0] or f"{line.shell.home}/.ssh/known_hosts"
    path = resolve_path(line.shell.cwd, where, line.shell.home)
    public = (line.fs.read("/etc/ssh/ssh_host_ecdsa_key.pub") or b"").decode("utf-8", "replace").split()
    if len(public) < 2:
        return "", True
    shown = host if port == 22 else f"[{host}]:{port}"
    for entry in (line.fs.read(path) or b"").decode("utf-8", "replace").splitlines():
        fields = entry.split()
        if len(fields) < 3 or fields[2] != public[1]:
            continue
        if fields[0].startswith("|1|") and fields[0].count("|") == 3:
            _empty, _one, salt, mark = fields[0].split("|")
            try:
                made = hmac.new(base64.b64decode(salt), shown.encode("utf-8", "surrogateescape"), hashlib.sha1).digest()
            except ValueError:
                continue
            if base64.b64encode(made).decode() == mark:
                return "", True
        elif shown in fields[0].split(","):
            return "", True
    if strict in ("ask", "yes"):
        if strict == "yes":
            return f"No ECDSA host key is known for {shown} and you have requested strict checking.\r\n", False
        if tty is None:
            return "", False
        fingerprint = line.emulator._fingerprint(public[1]).split(" ", 1)[1]
        question = (f"The authenticity of host '{shown} ({address})' can't be established.\n"
                    f"ECDSA key fingerprint is {fingerprint}.\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ")
        while True:
            answer = (await tty.line(question) or "no").strip()
            if answer.lower() == "yes" or answer == fingerprint:
                break
            if answer.lower() == "no":
                return "", False
            question = "Please type 'yes', 'no' or the fingerprint: "
    if path != "/dev/null":
        salt = os.urandom(20)
        mark = base64.b64encode(hmac.new(salt, shown.encode("utf-8", "surrogateescape"), hashlib.sha1).digest()).decode()
        folder = posixpath.dirname(path)
        if not line.fs.exists(folder):
            line.shell.add_dir(folder)
        if line.fs.can_write(path):
            before = line.fs.read(path) or b""
            entry = f"|1|{base64.b64encode(salt).decode()}|{mark} {public[0]} {public[1]}\n".encode()
            line.shell.write_content(path, before + entry, False, OWN_OUTPUT)
    return f"Warning: Permanently added '{shown}' (ECDSA) to the list of known hosts.\r\n", True


async def _ping(handler: "ModeHandler", line: "_Line", args: list[str]) -> Answer:
    from honeypot.core.modes import TimedOut

    flags, values, operands = line.emulator._split_flags(args, "cisWwtIqMmpQS")
    if not operands:
        return err("ping: usage error: Destination address required\n"), 1
    identity, host = get_identity(), operands[0][:253]
    count = values.get("c")
    if count is not None and (not count.isdecimal() or int(count[:9]) < 1):
        return err(f"ping: invalid argument: '{count[:32]}'\n"), 1
    for flag in "iwW":
        if flag in values and not re.fullmatch(r"\d{1,5}(\.\d+)?", values[flag]):
            return err(f"ping: invalid argument: '{values[flag][:32]}'\n"), 1
    reached = hostnet.reach(identity, host, hosts=_hosts(line))
    if reached.outcome == hostnet.NO_NAME:
        return err(f"ping: {host}: Name or service not known\n"), 2
    if reached.outcome == "ENETUNREACH":
        return err("ping: connect: Network is unreachable\n"), 2
    address, size = reached.address, int(values["s"][:5]) if values.get("s", "").isdecimal() else 56
    rng = random.Random(f"{identity.seed}:ping:{address}".encode("utf-8", "surrogateescape"))
    near = reached.itself or address == identity.gateway
    base = rng.uniform(0.02, 0.05) if reached.itself else rng.uniform(0.2, 0.5) if near else rng.uniform(0.9, 48.0)
    ttl = 64 if near else rng.choice([52, 54, 56, 57, 115, 117, 118])
    interval = float(values.get("i", "1"))
    until = float(values["w"]) if "w" in values else None
    live = line.tty is not None and line.direct
    out: list[str] = []

    async def say(text: str) -> None:
        if live:
            await line.tty.write(text)
        else:
            out.append(text)

    await say(f"PING {host} ({address}) {size}({size + 28}) bytes of data.\n")
    times: list[float] = []
    clock = line.allowance.now
    sent, errors, started = 0, 0, clock()
    most = int(count[:9]) if count else 1 << 30
    try:
        while sent < most:
            sent += 1
            if reached.outcome == hostnet.OPEN:
                elapsed = max(0.015, base + random.gauss(0, base * 0.03))
                times.append(elapsed)
                shown = f"{elapsed:.3f}" if elapsed < 1 else f"{elapsed:.2f}" if elapsed < 10 else f"{elapsed:.1f}"
                if "q" not in flags:
                    await say(f"{size + 8} bytes from {address}: icmp_seq={sent} ttl={ttl} time={shown} ms\n")
            elif reached.outcome == hostnet.NO_HOST:
                errors += 1
                if "q" not in flags:
                    await say(f"From {identity.ip} icmp_seq={sent} Destination Host Unreachable\n")
            last = sent >= most
            if until is not None and clock() - started + interval > until:
                await handler._wait(line, max(0.0, until - (clock() - started)))
                break
            if last and reached.outcome == hostnet.OPEN:
                break
            await handler._wait(line, float(values.get("W", "10")) if last else interval)
            if line.allowance.steps.tired():
                break
    except Interrupted:
        pass
    except TimedOut as late:
        # Killed: nothing is summed up.
        late.text = "".join(out)
        raise
    lost = 100 - len(times) * 100 / sent
    elapsed_ms = int((clock() - started) * 1000) if sent > 1 else 0
    await say(f"\n--- {host} ping statistics ---\n{sent} packets transmitted, {len(times)} received, "
              + (f"+{errors} errors, " if errors else "") + f"{lost:.6g}% packet loss, time {elapsed_ms}ms\n")
    if times:
        mean = sum(times) / len(times)
        deviation = (sum((t - mean) ** 2 for t in times) / len(times)) ** 0.5
        await say(f"rtt min/avg/max/mdev = {min(times):.3f}/{mean:.3f}/{max(times):.3f}/{deviation:.3f} ms\n")
    elif errors:
        await say("\n")
    return "".join(out), 0 if times else 1


# -- python ----------------------------------------------------------------------

def _host_of(handler: "ModeHandler", line: "_Line", base: str) -> mini_python.Host:
    identity, shell, fs = get_identity(), line.shell, line.fs
    def read(path: str):
        entry = fs.lookup(path)
        if entry is None:
            return "ENOENT"
        if entry.kind == "dir":
            return "EISDIR"
        data = fs.read(path)
        return "EACCES" if data is None else data

    def kind(path: str) -> str:
        entry = fs.lookup(path)
        return "" if entry is None else "dir" if entry.kind == "dir" else "file"

    def write(path: str, data: bytes, append: bool) -> str:
        reason = handler._cannot_write(line, path)
        if reason:
            return {"Is a directory": "EISDIR", "Permission denied": "EACCES", "Not a directory": "ENOTDIR",
                    "Operation not permitted": "EPERM", "File name too long": "ENAMETOOLONG"}.get(reason, "ENOENT")
        if line.fs.is_device(path):
            return ""
        line.data.update(given=True, by=base)
        handler._store(line, path, data, append)
        return ""

    environment = {**base_environment(shell, identity, line.username, line.is_root), **shell.env}
    return mini_python.Host(
        user=line.username, uid=0 if line.is_root else identity.uid_for(line.username), home=shell.home, cwd=shell.cwd,
        pid=shell.fork(), ppid=shell.asking_pid, environment=environment, hostname=identity.hostname, release=identity.kernel,
        version=identity.kernel_build, cores=identity.cpu_cores, read=read, kind=kind,
        listdir=lambda path: [name for name, _entry in fs.listdir(path)][:5000], write=write,
        program=lambda name: handler._exists(line, name))


#: What Python says where ``curl`` ends with these statuses.
_REFUSED = {6: "[Errno -2] Name or service not known", 7: "[Errno 111] Connection refused", 23: "[Errno 13] Permission denied"}


def _size_of(url: str) -> int:
    found = dropper.parse_argv(["curl", url])
    return dropper.size_for(found[0], get_identity().seed) if found else 0


async def _answer(handler: "ModeHandler", line: "_Line", need: mini_python.Needs, base: str = "python3"):
    """Do what a Python or Perl program is waiting for."""
    from honeypot.core.shell_voice import COMMAND, Voice

    if need.kind == "command":
        command, stdin, apart = need.what
        before, line.direct = line.direct, line.direct and not apart
        try:
            text, status = await handler._run_script(
                line, _to_bytes(command), Voice("sh", COMMAND, dash=True), [], line.username, line.is_root, stdin=stdin)
        finally:
            line.direct = before
        if apart:
            return _to_bytes(streams.only(text, STDOUT)), _to_bytes(streams.only(text, STDERR)), status
        return text, status
    if need.kind == "sleep":
        await handler._wait(line, need.what[0])
        return not line.allowance.steps.tired()
    if need.kind == "connect":
        host, port, limit = need.what
        reached = await connect(handler, line, host, port, base, limit)
        return reached.outcome, banner(reached.program)
    if need.kind == "fetch":
        url, target = need.what
        _text, status = await handler._emulate_download(
            line, ["curl", "-s", *(["-o", target] if target else []), url], False, False)
        return _size_of(url) if status == 0 else _REFUSED.get(status, "[Errno 110] Connection timed out")
    if need.kind == "contents":
        before, line.fetch = line.fetch, None
        text, status = await handler._emulate_download(line, ["curl", "-s", need.what[0]], False, False)
        elsewhere, line.fetch = line.fetch is not None, before
        if status:
            return _REFUSED.get(status, "Connection timed out").rpartition("] ")[2], False
        return _to_bytes(streams.only(text, STDOUT)), elsewhere
    if need.kind == "ran":
        url, interpreter = need.what
        await handler._record_execution(line, "(exec)", url, _size_of(url), interpreter)
        return None
    if need.kind == "saved":
        url, path = need.what
        if not handler._cannot_write(line, path) and not line.fs.is_device(path):
            line.shell.add_file(path, DroppedFile(name=posixpath.basename(path), size=_size_of(url), source_url=url))
            line.shell.forget_content(path)
        return None
    raise AssertionError(need.kind)


async def _followed(handler: "ModeHandler", line: "_Line", base: str, start: Callable[[list], Any],
                    run: Callable[[Any], mini_python.Outcome]) -> tuple[Any, Optional[mini_python.Outcome]]:
    """Run a program through its evaluator, again from the start whenever it
    needs something, and return it with its outcome; None when it cannot be
    followed to the end."""
    journal: list = []
    behind = line.behind
    while True:
        program, outcome, need = start(journal), None, None
        started = time.perf_counter()
        try:
            with deadline(min(1.0, max(0.05, line.allowance.work_left))):
                outcome = run(program)
        except mini_python.Needs as asked:
            need = mini_python.Needs(asked.kind, *asked.what)
        except (mini_python.Unknown, Overrun):
            pass
        finally:
            line.allowance.charge(time.perf_counter() - started)
        if need is None:
            line.allowance.steps.endless |= program.endless and line.behind
            return program, outcome
        # The shell does not wait for a child that was left to itself.
        line.behind = behind or getattr(program, "detached", False)
        # What the program held goes before anything else is started: that
        # may be a program of the same kind, and so on.
        del program
        settle()
        try:
            journal.append(await _answer(handler, line, need, base))
        finally:
            line.behind = behind


def _ending(line: "_Line", program: Any, outcome: Optional[mini_python.Outcome]) -> Optional[Answer]:
    if outcome is None:
        return ("".join(program.out), 0) if program.changed and any(program.out) else None
    if outcome.shell:
        line.shell.enter(outcome.shell)
    if outcome.text:
        line.data["given"] = True
    return outcome.text, outcome.status


async def python(handler: "ModeHandler", line: "_Line", code: str, filename: str, arguments: list[str],
                 stdin: Optional[bytes]) -> Optional[Answer]:
    """Run a program through the evaluator; None when it cannot be followed."""
    host = _host_of(handler, line, "python3")

    def start(journal: list) -> mini_python.Python:
        program = mini_python.Python(host, journal, arguments=arguments, stdin=stdin, filename=filename, seed=line.shell.pid)
        program.interactive |= stdin is None and line.tty is not None
        program.terminal = line.voice.mode == "interactive" and line.terminal
        return program

    return _ending(line, *await _followed(handler, line, "python3", start, lambda program: program.run(code[:MAX_PROGRAM])))


async def perl(handler: "ModeHandler", line: "_Line", code: str, filename: str, arguments: list[str],
               stdin: Optional[bytes], switches: dict) -> Optional[Answer]:
    """The same for Perl, which often goes on in the background by itself."""
    host = _host_of(handler, line, "perl")

    def start(journal: list) -> mini_perl.Perl:
        return mini_perl.Perl(host, journal, name=filename, arguments=arguments, stdin=stdin, seed=line.shell.pid,
                              terminal=line.voice.mode == "interactive" and line.terminal)

    program, outcome = await _followed(handler, line, "perl", start, lambda program: program.run(code[:MAX_PROGRAM], switches))
    if outcome is not None and program.detached and program.endless:
        shell = line.shell
        title = program.title if program.title != filename else " ".join(["perl", filename, *arguments])
        pid = shell.spawn()
        shell.machine.programs[pid] = "/usr/bin/perl", shell.cwd
        shell.machine.launch(pid, title, shell.acting(line.username, line.is_root)[0])
    return _ending(line, program, outcome)


async def php(handler: "ModeHandler", line: "_Line", code: str, filename: str, arguments: list[str]) -> Optional[Answer]:
    """``php -r`` code, or a script when there is a ``filename``."""
    host = _host_of(handler, line, "php")

    def start(journal: list) -> mini_php.Php:
        program = mini_php.Php(host, journal, arguments, filename or "Command line code")
        program.interactive = line.tty is not None and line.direct
        return program

    return _ending(line, *await _followed(handler, line, "php", start, lambda program: (
        program.run_file if filename else program.run)(code[:MAX_PROGRAM])))


async def python_session(handler: "ModeHandler", line: "_Line") -> Answer:
    """``python3`` on its own: statement after statement until ``exit()``.

    The whole conversation is run again for each one, with the journal, and
    only what the last one prints is shown. That keeps no state but text.
    """
    tty = line.tty
    await tty.write(mini_python.BANNER)
    done: list[str] = []
    journal: list = []
    history: list[str] = []
    host = _host_of(handler, line, "python3")
    while True:
        lines: list[str] = []
        try:
            while True:
                text = await tty.line("... " if lines else ">>> ", history=history)
                if text is None:
                    await tty.write("\n")
                    return "", 0
                if text.strip():
                    history.append(text)
                    del history[:-MAX_HISTORY]
                    await session_manager.record_command(line.session_id, text[:4096], output="(typed into python3)")
                lines.append(text)
                if _complete("\n".join(lines), bool(text.strip())):
                    break
        except Interrupted:
            await tty.write("\nKeyboardInterrupt\n")
            continue
        statement = "\n".join(lines).rstrip()
        if not statement.strip():
            continue
        if statement.strip() in ("exit", "quit"):
            await tty.write(f"Use {statement.strip()}() or Ctrl-D (i.e. EOF) to exit\n")
            continue
        followed, over = True, False
        while True:
            program = mini_python.Python(host, journal, filename="<stdin>", seed=line.shell.pid)
            program.echo = True
            outcome, need = None, None
            started = time.perf_counter()
            try:
                with deadline(min(1.0, max(0.05, line.allowance.work_left))):
                    outcome = _continue(program, done, statement)
            except mini_python.Needs as asked:
                need = mini_python.Needs(asked.kind, *asked.what)
            except (mini_python.Unknown, Overrun) as gone:
                outcome = mini_python.Outcome("".join(program.out), 0)
                followed, over = False, isinstance(gone, Overrun)
            finally:
                line.allowance.charge(time.perf_counter() - started)
            # Nothing of it stays while something else runs or is typed.
            del program
            if need is None:
                break
            try:
                journal.append(await _answer(handler, line, need))
            except Interrupted:
                outcome = mini_python.Outcome("\nTraceback (most recent call last):\n  File \"<stdin>\", line 1, in "
                                              "<module>\nKeyboardInterrupt\n", 1)
                break
        if not followed:
            await _seen(handler, line, statement)
        await tty.write(streams.plain(outcome.text))
        if outcome.shell:
            line.shell.enter(outcome.shell)
            return "", 0
        if outcome.left:
            return "", outcome.status
        if len(done) < MAX_HISTORY and not over:
            done.append(statement)


def _complete(text: str, more: bool) -> bool:
    """Whether what was typed can be run, as the interactive loop decides."""
    import codeop

    if "\n" in text and more:
        first = text.split("\n", 1)[0].rstrip()
        if first.endswith(":") or first.startswith("@"):
            return False
    try:
        return codeop.compile_command(text, symbol="single") is not None
    except (SyntaxError, ValueError, OverflowError, RecursionError, MemoryError):
        return True


def _continue(program: mini_python.Python, done: list[str], statement: str) -> mini_python.Outcome:
    """The outcome of ``statement`` after everything typed before it."""
    for earlier in done:
        try:
            program.perform(program.parse(earlier))
        except (SyntaxError, mini_python.Unknown):
            pass
    program.out.clear()
    program.size = program.flushed = 0
    try:
        tree = program.parse(statement)
    except SyntaxError as problem:
        return mini_python.Outcome(mini_python.syntax_error(statement, problem, "<stdin>"), 1)
    status, shell, left = program.perform(tree)
    return mini_python.Outcome("".join(program.out), status, shell, left)


async def _seen(handler: "ModeHandler", line: "_Line", code: str) -> None:
    """Act on what a statement that cannot be followed carries."""
    text, _status = await handler._one_liner(line, "python3", code, True, shown=False)
    await line.tty.write(streams.plain(text))
