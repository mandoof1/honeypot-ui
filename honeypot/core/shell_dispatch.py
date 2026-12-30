"""What SSH and Telnet do with a command line and a terminal, in one place.

Both transports ran the same steps in their own copy of the code — profile,
capture, emulate, record — and both had the same fault: the command was
recorded *after* the emulation, so any exception in the emulation lost the
command altogether and closed the attacker's shell with it. One malformed
``tr`` was enough. Here the command is recorded first and everything that
interprets attacker text runs inside a guard; whatever happens, the record
has the line and the shell carries on.

The interactive shell is here too: prompts, continuation lines, history and
completion, over whatever terminal the transport provides.
"""

from __future__ import annotations

import asyncio
import logging
import posixpath
from dataclasses import dataclass, field
from typing import NamedTuple, Optional

from honeypot.adaptive.response import adaptive_engine
from honeypot.capture.shell_capture import capture_command, settle
from honeypot.capture.shell_writes import HeredocBuffer, needs_continuation
from honeypot.core import jobs, recall, streams
from honeypot.core.identity import GUESSED, get_identity
from honeypot.core.machine import Machine
from honeypot.core.complete import complete
from honeypot.core.modes import mode_handler
from honeypot.core.returning import returning
from honeypot.core.returning import settle as returning_settle
from honeypot.core.session import session_manager
from honeypot.core.shell_parser import Stage, parse
from honeypot.core.shell_state import MAX_HISTORY_LINE_CHARS, MAX_HISTORY_LINES, OWN_OUTPUT, shell_states
from honeypot.core.shell_syntax import strip_markers
from honeypot.core.streams import STDOUT
from honeypot.core.terminal import ASK_BEFORE_LISTING, Hangup, LineEditor, Terminal, completed
from honeypot.core.turns import metered, turns
from honeypot.core.vfs import FsView

logger = logging.getLogger(__name__)


def home_for(username: Optional[str], is_root: bool) -> str:
    if is_root or username == "root":
        return "/root"
    return get_identity().home_for(username or "user")


def start_shell(session_id: str, username: str, source_ip: str, source_port: int) -> tuple[str, bool]:
    """Set a session's shell up for the account that just logged in.

    Returns the home directory, which is where the shell starts: each user in
    their own, not everyone but root in ``/home/user``; and whether they are
    root. What this address left on the machine before is there again.
    """
    shell = shell_states.get(session_id)
    returning.restore(shell, source_ip)
    account = returning.account(source_ip, username)
    if account is None and username in GUESSED and username not in shell.machine.guests:
        shell.machine.guests.append(username)
    is_root, _home = account or (username == "root", "")
    home = home_for(username, is_root)
    shell.home = shell.cwd = home
    shell.username = username
    shell.client_ip, shell.client_port = source_ip, source_port
    return home, is_root


async def note_return(session_id: str, source_ip: str, username: str, by_key: bool = False) -> None:
    """Record that a visitor came back to what they, or another address, left.

    ``kind`` says so when they came in with something planted earlier: a key,
    or a password that was set here.
    """
    shell = shell_states.get(session_id)
    if shell.restored is None:
        return
    before, address = shell.restored.seen
    details: dict = {"since": before, "address": address, "bytes": shell.stored}
    if by_key or returning.changed(source_ip, username):
        details |= {"kind": "key" if by_key else "password", "account": username}
    await session_manager.record_network_event(session_id, "returning_visitor", details)


def end_shell(session_id: str, shell) -> None:
    """The visitor has gone: what they changed is kept for their next visit."""
    try:
        if shell is not None and shell.client_ip:
            returning.save(shell, ended=True)
    except Exception:
        logger.exception("Could not keep what session %s left behind", session_id)


def _recall(shell) -> None:
    """Read the shell's history from the file it keeps, as bash does."""
    held = _history_file(shell)
    if held is None:
        return
    fs, path = held
    text = (fs.read(path, MAX_HISTORY_BYTES) or b"").decode("utf-8", "replace")
    shell.history[:] = [line[:MAX_HISTORY_LINE_CHARS] for line in text.splitlines()[-MAX_HISTORY_LINES // 2:]]
    shell.recalled = len(shell.history)


def _keep_history(shell) -> None:
    """Add this session's lines to that file, which happens as bash ends."""
    lines = shell.history[shell.recalled:]
    held = _history_file(shell) if lines else None
    if held is None:
        return
    fs, path = held
    entry = fs.lookup(path)
    if entry is not None and entry.kind != "file":
        # ``ln -sf /dev/null ~/.bash_history``: they thought of it first.
        return
    known = fs.read(path, MAX_HISTORY_BYTES) or b""
    shell.write_content(path, known + "".join(line + "\n" for line in lines).encode("utf-8", "replace"), False, OWN_OUTPUT)
    shell.attributes_of(path).mode = 0o600
    shell.recalled = len(shell.history)


def _history_file(shell):
    """The view of the disk and the path, None when there is to be no history."""
    if "HISTFILE" in shell.unset or shell.variables.get("HISTSIZE") == "0" or shell.variables.get("HISTFILESIZE") == "0":
        return None
    path = shell.variables.get("HISTFILE", shell.home + "/.bash_history")
    if not path.startswith("/"):
        return None
    fs = FsView(shell, shell.username, shell.username == "root" or shell.home == "/root")
    return fs, fs.through_links(path)


def printable(text: str) -> str:
    """Output as it can be stored: raw bytes carried in the text made safe."""
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def encode(text: str, crlf: bool) -> bytes:
    """Output as it goes on the wire.

    A terminal needs CRLF: the client put its side in raw mode when it asked
    for a PTY, so a bare line feed moves down without returning to the left
    margin and every line of output staircases across the screen. Without a
    PTY the bytes are a program's output and are sent as they are.
    """
    if crlf:
        text = text.replace("\r\n", "\n").replace("\n", "\r\n")
    return text.encode("utf-8", "surrogateescape")


class Reply(NamedTuple):
    """What came of one command line."""

    #: Both streams together, in order, as a terminal shows them.
    text: str
    status: int
    #: The same output in pieces, each with the descriptor it was written to.
    streams: list[tuple[int, str]]
    #: Whether the line ended the shell: ``cd /tmp; ./x; exit``.
    left: bool = False


async def run(session_id: str, source_ip: str, *args, **how) -> Reply:
    """Run one command line, in this address's turn; see :func:`_run`."""
    await turns.rest(source_ip)
    return await metered(_run(session_id, source_ip, *args, **how), source_ip)


async def _run(
    session_id: str, source_ip: str, state, command: str, pty: bool = True,
    shell: Optional[str] = None, line: int = 0, stdin: Optional[bytes] = None,
    terminal: Optional[Terminal] = None,
) -> Reply:
    """Run one command line.

    ``state`` is the transport's per-connection state (``username``,
    ``is_root``, ``cwd``); its ``cwd`` is kept in step with the shell's.
    ``shell`` says how the shell was started when the terminal does not
    (``command`` for ``ssh host cmd``, ``input`` for a script on standard
    input, whose lines ``line`` counts), and ``stdin`` is what the client
    sent for the command itself to read. With a ``terminal``, output is shown
    there as it is made and only what is left over comes back.
    """
    # Recorded before anything interprets it, so no failure below can lose it.
    entry = await session_manager.record_command(session_id, command)
    response, status = "", 0
    payload: dict = {}
    username, is_root = shell_states.get(session_id).acting(state.username, state.is_root)
    try:
        await adaptive_engine.profile_actor(session_id, source_ip, {"command": command})
        # Capture runs on the raw command, before anything lowercases it, and
        # in passive mode too: recording what an attacker wrote is observation.
        await capture_command(
            session_id, command, home_for(username, is_root), username, is_root, stdin=stdin,
        )
        payload = {
            "command": command,
            "username": username,
            "cwd": state.cwd,
            "is_root": is_root,
            "pty": pty,
            "source_ip": source_ip,
            "line": line,
        }
        if shell is not None:
            payload["shell"] = shell
        if terminal is not None:
            terminal.take()
            payload["terminal"] = terminal
        if stdin is not None:
            payload["stdin"] = stdin[:MAX_EMULATED_STDIN]
        response = await mode_handler.handle_interaction(session_id, "ssh", "command", payload) or ""
        status = int(payload.get("exit_status", 0))
        # The emulator reports a directory change through the payload dict so
        # the prompt and later commands agree with it.
        if payload.get("cwd_after"):
            state.cwd = payload["cwd_after"]
    except (asyncio.CancelledError, Hangup):
        raise
    except Exception:
        # An emulation bug must cost one command's output, not the session.
        logger.exception("Emulating a command failed; the session continues")
        response, status, payload = "", 1, {}
    finally:
        # What emulating the line did not take: all of it, in passive mode.
        await settle(session_id)
        returning_settle(shell_states.get(session_id))
        shown = (terminal.take() if terminal is not None else "") + response
        await session_manager.set_command_result(session_id, entry, printable(shown), status)
    pieces = payload.get("streams") or ([(STDOUT, response)] if response else [])
    return Reply(response, status, pieces, "left" in payload)


async def run_command(session_id: str, source_ip: str, state, command: str, pty: bool = True) -> tuple[str, int]:
    """:func:`run`, for callers that only show the text."""
    reply = await run(session_id, source_ip, state, command, pty)
    return reply.text, reply.status


#: Of what a client streams to a command, the most the emulated command
#: reads. The capture layer keeps all of it.
MAX_EMULATED_STDIN = 1024 * 1024

_COPIES_INPUT = {"cat", "tee", "dd", "base64", "gunzip", "zcat", "gzip", "xxd", "tar", "cpio", "openssl"}
_RUNS_INPUT = {"python3", "perl"}
_SHELLS = {"sh", "bash", "dash", "ash"}
_WRAPPERS = {"sudo", "nohup", "exec", "command", "time", "nice", "setsid", "busybox"}


class StdinWanted(NamedTuple):
    """How much of the client's input a command line would read."""

    #: Bytes, or None for everything up to the end.
    limit: Optional[int]


def stdin_wanted(command: str, depth: int = 0) -> Optional[StdinWanted]:
    """Whether a command line reads its shell's standard input, and how far.

    A loader with a shell but no way out to fetch sends the binary down the
    same connection: ``ssh host 'cat > /tmp/x' < payload``, or ``head -c
    3716336 > /tmp/x`` with the size known in advance. The bytes have to be
    taken as that command's input, not read as more commands.
    """
    for _connector, stages in parse(command).statements[:32]:
        wanted = _stage_wants(stages[0], depth)
        if wanted is not None:
            return wanted
    return None


def _first_run(body) -> list:
    """The statements inside a compound command, in the order they are met."""
    found = list(getattr(body, "condition", None) or [])
    inner = getattr(body, "statements", None) or getattr(body, "body", None) or []
    # A function's body is one stage, and nothing in it runs until the call.
    found += inner if isinstance(inner, list) else []
    for branch in getattr(body, "branches", None) or []:
        found += [s for part in branch if isinstance(part, list) for s in part if isinstance(s, tuple)]
    return found


def _stage_wants(stage: Stage, depth: int = 0) -> Optional[StdinWanted]:
    if stage.heredoc is not None or any(r.fd == 0 for r in stage.redirects):
        return None
    if stage.body is not None:
        for _connector, stages in _first_run(stage.body)[:16]:
            wanted = _stage_wants(stages[0], depth)
            if wanted is not None:
                return wanted
        return None
    words = [strip_markers(w) for w in stage.words[:64]]
    while words and posixpath.basename(words[0]) in _WRAPPERS:
        words.pop(0)
        while words and words[0].startswith("-"):
            words.pop(0)
    if not words:
        return None
    name, args = posixpath.basename(words[0]), words[1:]
    operands = [a for a in args if not a.startswith("-") or a == "-"]
    if name == "head":
        for index, arg in enumerate(args):
            if arg.startswith("-c"):
                size = arg[2:] or (args[index + 1] if index + 1 < len(args) else "")
                reads_file = [o for o in operands if o not in (size, "-")]
                return StdinWanted(int(size)) if size.isdecimal() and len(size) < 12 and not reads_file else None
        return None
    if name == "dd":
        return None if any(a.startswith("if=") for a in args) else StdinWanted(None)
    if name == "tar":
        listed = args[0] if args else ""
        extracts = "x" in listed and not listed.startswith("--")
        named = operands[1:2] if not listed.startswith("-") else operands[:1]
        return StdinWanted(None) if extracts and ("f" not in listed or named == ["-"]) else None
    if name == "tee":
        return StdinWanted(None)
    if name in _COPIES_INPUT:
        return StdinWanted(None) if not [o for o in operands if o != "-"] or "-d" in args and name == "openssl" else None
    if name in _SHELLS and "-c" in args[:4]:
        script = args[args.index("-c") + 1:][:1]
        return stdin_wanted(script[0], depth + 1) if script and depth < 4 else None
    if name in ("read", "mapfile", "readarray"):
        return StdinWanted(None)
    if name in _RUNS_INPUT:
        return StdinWanted(None) if operands in ([], ["-"]) and not args[len(operands):] else None
    return None


def parse_exit(command: str, last_status: int) -> Optional[int]:
    """The status ``exit [n]`` / ``logout`` asks for, or None if it is neither."""
    words = command.split()
    if not words or words[0] not in ("exit", "logout") or len(words) > 2:
        return None
    if len(words) == 2:
        try:
            return int(words[1][:6]) & 0xFF
        except ValueError:
            return 2
    return last_status


# -- the interactive shell --------------------------------------------------------

#: Lines a command reading the terminal is given before Ctrl-D, and how much
#: they may come to.
MAX_TYPED_LINES = 200_000
MAX_TYPED_CHARS = 4 * 1024 * 1024
#: Of a line that was never finished, what is noted when the client goes.
MAX_UNFINISHED_CHARS = 2000
#: Of a history file, what is read and kept.
MAX_HISTORY_BYTES = 256 * 1024


async def prompt(session_id: str, state) -> str:
    username, is_root = shell_states.get(session_id).acting(state.username, state.is_root)
    return await mode_handler.handle_interaction(
        session_id, "ssh", "prompt", {"username": username, "cwd": state.cwd, "is_root": is_root})


def leaves_shell(session_id: str, state, command: str) -> bool:
    """Whether ``command`` is an ``exit`` that ends the session.

    Sets the exit status it asks for. An ``exit`` typed inside a nested
    ``bash`` only leaves that.
    """
    status = parse_exit(command, state.exit_status)
    if status is None or shell_states.get(session_id).leave() is not None:
        return False
    state.exit_status = status
    return True


async def _complete(session_id: str, state, terminal: Terminal, editor: LineEditor, again: bool) -> bool:
    """Tab. Returns whether a second one should list what there is."""
    username, is_root = shell_states.get(session_id).acting(state.username, state.is_root)
    choices, names = complete(shell_states.get(session_id), username, is_root, editor.buffer[: editor.cursor])
    shown = completed(editor, choices)
    if shown is not None:
        await terminal.echo(shown)
        return False
    if not again:
        await terminal.echo(b"\a")
        return True
    from honeypot.core.colour import choices as columns

    if len(names) >= ASK_BEFORE_LISTING:
        await terminal.write(f"\nDisplay all {len(names)} possibilities? (y or n)")
        if (await terminal.char()).lower() not in ("y", " "):
            names = []
    await terminal.write("\n" + (columns(names, terminal.size()[0]) if names else ""))
    await terminal.write(await prompt(session_id, state) + editor.buffer)
    await terminal.echo(b"\x08" * (len(editor.buffer) - editor.cursor))
    return False


@dataclass
class _Typing:
    """What has been typed and is not a finished command yet."""

    editor: LineEditor
    #: Lines of a heredoc, quote or loop still waiting to be closed.
    pending: Optional[HeredocBuffer] = None
    #: A command reading the terminal, and what it has been given.
    taking: str = ""
    taken: list[str] = field(default_factory=list)
    length: int = 0

    def take(self, line: str) -> None:
        if len(self.taken) < MAX_TYPED_LINES and self.length + len(line) <= MAX_TYPED_CHARS:
            self.taken.append(line)
            self.length += len(line) + 1

    def given(self, rest: str = "") -> bytes:
        return ("".join(entry + "\n" for entry in self.taken) + rest).encode("utf-8", "surrogateescape")


async def interactive(session_id: str, source_ip: str, state, terminal: Terminal, max_length: int,
                      greet: bool = True) -> None:
    """A login shell on a terminal, until the visitor leaves it.

    Raises :class:`Hangup` when the client goes away or falls silent.
    """
    typing = _Typing(LineEditor(max_length, shell_states.get(session_id).history, lambda: terminal.prompt))
    try:
        await _converse(session_id, source_ip, state, terminal, max_length, greet, typing)
    except (Hangup, OSError, asyncio.CancelledError):
        # Cancelled is the end of the time a session may last.
        await _left_behind(session_id, source_ip, state, typing)
        raise
    finally:
        _keep_history(shell_states.get(session_id))


async def _left_behind(session_id: str, source_ip: str, state, typing: _Typing) -> None:
    """The client went away in the middle of something: keep what there is.

    ``cat > x`` has written every line it was given by then. A heredoc that
    was never closed has not run, and is still what they brought.
    """
    rest = typing.editor.buffer
    if typing.taking:
        await run(session_id, source_ip, state, typing.taking, True, stdin=typing.given(rest))
    elif typing.pending is not None:
        if rest:
            typing.pending.feed(rest)
        await run(session_id, source_ip, state, typing.pending.text(), True)
    elif rest.strip():
        await session_manager.record_network_event(
            session_id, "unfinished_line", {"detail": rest[:MAX_UNFINISHED_CHARS]})


async def _converse(session_id: str, source_ip: str, state, terminal: Terminal, max_length: int, greet: bool,
                    typing: _Typing) -> None:
    shell = shell_states.get(session_id)
    shell.size = terminal.size()
    if not shell.nested:
        shell.begin("bash", state.is_root)
        _recall(shell)
    welcome = await mode_handler.handle_interaction(
        session_id, "ssh", "auth_success", {"source_ip": source_ip, "username": state.username}) if greet else ""
    await terminal.write((welcome or "") + await prompt(session_id, state))

    editor = typing.editor
    tabbed = False
    echo = bytearray()
    while True:
        if not terminal.typed_ahead:
            await terminal.echo(bytes(echo))
            echo.clear()
        char = await terminal.char()
        if editor.plain and char.isprintable() and char != "\x7f":
            # What was pasted or sent by a program comes in one piece.
            echo += editor.insert(char + terminal.run())
            tabbed = False
            continue
        echoed, event = editor.feed(char)
        echo += echoed
        if event is None:
            tabbed = False
            continue
        await terminal.echo(bytes(echo))
        echo.clear()
        kind, line = event
        if kind == "complete":
            if not typing.taking:
                tabbed = await _complete(session_id, state, terminal, editor, tabbed)
            continue
        tabbed = False

        if typing.taking and kind in ("eof", "interrupt"):
            # The end of what a command was reading: run it with that.
            command, typing.taking = typing.taking, ""
            given, typing.taken, typing.length = typing.given(), [], 0
            reply = await run(session_id, source_ip, state, command, True, stdin=given)
            state.exit_status = reply.status
            await terminal.write(("" if kind == "interrupt" else reply.text) + await prompt(session_id, state))
            continue
        if typing.taking and kind == "line":
            typing.take(line)
            continue
        if kind == "eof":
            leaving = shell.farewells[-1] if shell.farewells else "logout\n"
            if shell.holds_back():
                await terminal.write(f"{leaving}There are stopped jobs.\n" + await prompt(session_id, state))
                continue
            await terminal.write(leaving)
            if shell.leave() is None:
                return
            await terminal.write(await prompt(session_id, state))
            continue
        if kind == "interrupt":
            # Ctrl-C abandons the line, and a heredoc being typed.
            typing.pending = None
            state.exit_status = shell.last_status = 130
            await terminal.write(await prompt(session_id, state))
            continue
        if kind == "redraw":
            await terminal.write(await prompt(session_id, state) + editor.buffer)
            await terminal.echo(b"\x08" * (len(editor.buffer) - editor.cursor))
            continue

        if typing.pending is not None:
            # Inside a heredoc: the line is content, whitespace and all,
            # until the delimiter closes it. Each line is checked against
            # the delimiter owed, not re-lexed with everything before it.
            typing.pending.feed(line)
            if typing.pending.open:
                await terminal.write("> ")
                continue
            command, typing.pending = typing.pending.text(), None
        else:
            command = line.strip()
            if command and recall.wanted(shell):
                recalled, shown = recall.answer(command, shell.history, shell.nested[-1] if shell.nested else "-bash")
                await terminal.write(shown)
                if recalled is None:
                    if not shown.startswith(("-bash: ", "bash: ")):
                        shell.remember(shown.strip())
                    await terminal.write(await prompt(session_id, state))
                    continue
                command = recalled.strip()
            if command and needs_continuation(command):
                # bash keeps reading until the heredoc closes.
                typing.pending = HeredocBuffer(command, max_length)
                await terminal.write("> ")
                continue
        shell.size = terminal.size()
        if not command:
            await terminal.write(streams.plain(jobs.news(shell)) + await prompt(session_id, state))
            continue

        if parse_exit(command, 0) is not None:
            shell.remember(command)
            farewell = shell.farewells[-1] if shell.farewells else ""
            if shell.holds_back():
                await terminal.write((farewell or "logout\n") + "There are stopped jobs.\n" + await prompt(session_id, state))
                continue
            if leaves_shell(session_id, state, command):
                await terminal.write("logout\n")
                return
            await terminal.write(farewell + await prompt(session_id, state))
            continue

        shell.warned = False
        if stdin_wanted(command) is not None and command.split()[0] not in ("read", *_RUNS_INPUT):
            # `cat > x` at a prompt: lines are its input until ^D.
            typing.taking = command
            continue

        reply = await run(session_id, source_ip, state, command, True, terminal=terminal)
        state.exit_status = reply.status
        await terminal.write(reply.text)
        if shell.rebooting:
            return
        if reply.left:
            await terminal.write("logout\n")
            return
        await terminal.write(await prompt(session_id, state))
