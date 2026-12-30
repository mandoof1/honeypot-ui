"""Glue between the shell-write interpreter and a live SSH session.

``shell_writes`` is pure: text in, writes out. This applies those writes to the
session's in-memory shell state, so a file assembled over forty ``echo``
commands exists as one file, and hands content piped straight into an
interpreter to the session manager at once, since it has no path to be
collected from later.

The writes are read off the whole line before any of it runs, but they are
not made then: ``cat f; > f`` has to show the file first. They wait in
``ShellState.pending`` and the emulator makes each as it reaches it, with the
bytes captured here. One it never reaches is evidence without a file. When
nothing emulates the line, ``settle`` makes them all.
"""

from __future__ import annotations

import posixpath

from honeypot.capture.shell_writes import Interpretation, interpret
from honeypot.core.session import session_manager
from honeypot.core.shell_state import ShellState, looks_runnable, shell_states

#: Writes refused on one line whose bytes are recorded all the same.
MAX_REFUSED_KEPT = 64


async def capture_command(
    session_id: str, command: str, home: str,
    username: str | None = None, is_root: bool | None = None,
    stdin: bytes | None = None,
) -> Interpretation:
    """Record what one command line writes. Never raises into the shell.

    Given who the shell belongs to, the line is read with the session's
    variables and against the session's directories, the same way the
    emulator is about to run it, so a write lands on the path the emulator
    will later list. Without that it is read literally.
    """
    shell = shell_states.get(session_id)
    shell.pending = []
    context: dict = {}
    if username is not None or is_root is not None:
        try:
            # Imported here: core.modes imports this package's lexer.
            from honeypot.core.modes import capture_context

            context = capture_context(session_id, username or "", bool(is_root))
        except Exception:  # pragma: no cover - defensive, as below
            context = {}
    try:
        result = interpret(
            command, cwd=shell.cwd, home=home, read_file=shell.read_content, stdin=stdin, **context
        )
    except Exception:  # pragma: no cover - defensive: capture must not break the session
        return Interpretation(stdout=None)

    shell.pending = list(result.writes)
    for execution in result.executions:
        await session_manager.record_file_upload(
            session_id,
            f"stdin.{execution.interpreter}",
            execution.content,
            remote_path=f"(piped to {execution.interpreter})",
            source="ssh_stdin" if execution.method == "stdin" else "ssh_piped",
            methods=[execution.method],
        )
    return result


async def report_refused(session_id: str, refused: list[tuple[str, bytes, str]]) -> None:
    """Record the writes the session's bounds left no room for.

    The visitor was told the disk is full. The bytes are evidence all the
    same and go straight to the recorder, which has bounds of its own and
    keeps the digest of what it turns away.
    """
    if not refused:
        return
    await session_manager.record_network_event(
        session_id,
        "shell_write_refused",
        {"paths": [path[:200] for path, _data, _method in refused[:8]], "count": len(refused), "reason": "capture bounds"},
    )
    for path, data, method in sorted(refused, key=lambda r: not looks_runnable(r[1]))[:MAX_REFUSED_KEPT]:
        await session_manager.record_file_upload(
            session_id, posixpath.basename(path) or path, data, remote_path=path, source="ssh_shell",
            methods=[method, "no room"],
        )


async def hand_over(session_id: str) -> None:
    """Record what this line overwrote, deleted or never got to run.

    It used to wait in memory for the session to end, where a crash lost it
    and its number was bounded by what memory could hold.
    """
    shell = shell_states.peek(session_id)
    if shell is None:
        return
    for path, content, methods in shell.hand_over():
        await _record(session_id, path, content, methods)
    lost, shell.lost = shell.lost, 0
    if lost:
        await session_manager.record_network_event(
            session_id, "shell_versions_dropped", {"count": lost, "reason": "capture bounds"})


async def _record(session_id: str, path: str, content: bytes, methods: list[str]) -> None:
    await session_manager.record_file_upload(
        session_id, posixpath.basename(path) or path, content, remote_path=path, source="ssh_shell", methods=methods)


async def settle(session_id: str) -> None:
    """Make the writes of a line that nothing emulated, as in passive mode."""
    shell = shell_states.get(session_id)
    waiting, shell.pending = shell.pending, []
    await report_refused(session_id, make_writes(shell, waiting))
    await hand_over(session_id)


def make_writes(shell: ShellState, writes: list) -> list[tuple[str, bytes, str]]:
    """Make writes the emulator did not get to; those there was no room for."""
    refused = []
    for write in writes:
        if write.skipped:
            shell.set_aside(write)
        elif not shell.write_content(write.path, write.content, write.append, write.method):
            refused.append((write.path, write.content, write.method))
    return refused


async def flush_session_files(session_id: str, shell: ShellState | None) -> None:
    """Hand every file the session wrote through the shell to the recorder.

    Called once, as the connection closes, with the final content of each
    path — an echoloader's forty appends become one file, not forty.
    """
    if shell is None:
        return
    # Programs first: the recorder's bounds should turn away the rest.
    for path, content, methods in sorted(shell.captured(), key=lambda f: not looks_runnable(f[1])):
        await _record(session_id, path, content, methods)
