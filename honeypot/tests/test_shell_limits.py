"""What one line, one session and one visitor may use up, and what is kept.

A limit is right when an ordinary script never meets it, a hostile one cannot
get past it, and what it cuts off is on record. Each of these was wrong once:
loops stopped after 64 rounds, one line could take a gigabyte of memory, and
a payload written after 64 files of nothing was not captured at all.
"""

import asyncio
import hashlib
import time
import tracemalloc

import pytest

from honeypot.capture.shell_capture import flush_session_files
from honeypot.capture.shell_writes import MAX_HELD_BYTES, interpret
from honeypot.core import shell_state
from honeypot.core.session import session_manager
from honeypot.core.shell_parser import parse
from honeypot.core.shell_state import shell_states
from honeypot.core.watchdog import Overrun, deadline
from honeypot.tests.test_shell_hardening import _deployment, events, run, session  # noqa: F401

ELF = b"\x7fELF\x02\x01\x01\x00" + bytes(range(256)) * 8


async def printed(sid, line):
    return (await run(sid, line))[0]


async def uploads(sid):
    return {(u["remote_path"], u["sha256"]) for u in (await session_manager.get_session(sid)).files_uploaded}


def digest(content):
    return hashlib.sha256(content).hexdigest()


# -- an ordinary script never meets a limit ------------------------------------

@pytest.mark.parametrize("line, expected", [
    ("n=0; while true; do n=$((n+1)); [ $n -ge 10 ] && break; done; echo $n", "10\n"),
    ("for i in $(seq 1 100); do echo $i; done | wc -l", "100\n"),
    ("s=0; for i in $(seq 1 100); do s=$((s+i)); done; echo $s", "5050\n"),
    ("s=0; for ((i=1;i<=1000;i++)); do s=$((s+i)); done; echo $s", "500500\n"),
    ("i=0; until [ $i -eq 200 ]; do i=$((i+1)); done; echo $i", "200\n"),
    ("for i in $(seq 1 20000); do :; done; echo $i", "20000\n"),
    ("seq 1 20000 | wc -l", "20000\n"),
    ("printf '%s\\n' {1..30000} | wc -l", "30000\n"),
    ("echo {1..300} | wc -w", "300\n"),
    ("head -c 1000000 /dev/zero | wc -c", "1000000\n"),
    ("awk 'BEGIN{for(i=0;i<100000;i++)s+=i; print s}'", "4999950000\n"),
    ("seq 1 20000 | awk '{s+=$1} END{print s}'", "200010000\n"),
])
async def test_counts_come_out_right(session, line, expected):  # noqa: F811
    assert await printed(session, line) == expected


async def test_a_file_is_the_same_size_however_it_is_measured(session):  # noqa: F811
    listed = (await printed(session, "stat -c %s /bin/bash")).strip()
    assert (await printed(session, "cat /bin/bash | wc -c")).strip() == listed
    assert (await printed(session, "wc -c < /bin/bash")).strip() == listed


# -- a hostile one does not get past it ----------------------------------------

async def test_a_line_that_copies_files_over_and_over_stays_small(session):  # noqa: F811
    line = (
        "echo x>/tmp/a;for i in {1..11};do cat /tmp/a /tmp/a>/tmp/b;cat /tmp/b /tmp/b>/tmp/a;done;"
        "for i in {1..64};do cat /tmp/a /tmp/a>/tmp/b;cat /tmp/a /tmp/a>/tmp/b;cat /tmp/a /tmp/a>/tmp/b;done"
    )
    tracemalloc.start()
    try:
        await run(session, line)
        _now, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 200 * 1024 * 1024
    assert sum(len(w.content) for w in interpret(line).writes) <= MAX_HELD_BYTES


@pytest.mark.parametrize("line", [
    "{" * 20_000, "{a," * 20_000, "{a,b}" * 3000, "echo " + "{1..9}" * 40, "$(" * 5000, "((" * 5000,
])
def test_no_line_keeps_the_parser_for_long(line):
    started = time.process_time()
    parse(line)
    assert time.process_time() - started < 2.0


async def test_an_endless_loop_ends_and_leaves_the_loop_to_others(session):  # noqa: F811
    stalls = []

    async def other_session():
        while True:
            before = time.perf_counter()
            await asyncio.sleep(0.005)
            stalls.append(time.perf_counter() - before)

    task = asyncio.create_task(other_session())
    await asyncio.sleep(0.02)
    await run(session, "while true; do :; done")
    task.cancel()
    assert max(stalls) < 1.0
    assert await printed(session, "echo still here") == "still here\n"
    assert await events(session, "shell_line_cut")


def test_a_deadline_interrupts_and_then_lets_go():
    with pytest.raises(Overrun):
        with deadline(0.05):
            while True:
                pass
    started = time.process_time()
    while time.process_time() - started < 0.15:
        pass  # Nothing is left running that could interrupt this.


async def test_a_path_has_the_length_the_kernel_allows(session):  # noqa: F811
    started = time.process_time()
    deep = "/tmp" + "/a" * 4000
    assert (await printed(session, f"mkdir -p {deep}")).endswith("File name too long\n")
    assert time.process_time() - started < 2.0
    name = "b" * 300
    for line in (f"mkdir /tmp/{name}", f"touch /tmp/{name}", f"cat /tmp/{name}", f"echo x > /tmp/{name}"):
        assert (await printed(session, line)).endswith("File name too long\n"), line
    assert await printed(session, f"mkdir -p /tmp{'/a' * 1000} && echo made") == "made\n"


# -- and what it leaves is on record -------------------------------------------

async def test_a_payload_after_many_files_of_nothing_is_kept(session):  # noqa: F811
    for i in range(80):
        await run(session, f"echo junk{i} > /tmp/junk{i}")
    await run(session, "cat > /tmp/p", stdin=ELF)
    await flush_session_files(session, shell_states.get(session))
    record = await session_manager.get_session(session)
    kept = {u["sha256"] for u in record.files_uploaded}
    assert digest(ELF) in kept


async def test_a_deleted_payload_is_kept_after_many_overwrites(session):  # noqa: F811
    for i in range(80):
        await run(session, f"echo {i} > /tmp/n")
    await run(session, "cat > /tmp/p; rm /tmp/p", stdin=ELF)
    # Recorded with the line, not when the session ends.
    assert ("/tmp/p", digest(ELF)) in await uploads(session)


async def test_a_payload_written_a_byte_at_a_time_is_whole(session):  # noqa: F811
    line = ";".join([r"printf '\x41' >> /tmp/p"] * 600)
    await run(session, line)
    assert bytes(shell_states.get(session).contents["/tmp/p"]) == b"A" * 600


async def test_a_payload_read_line_by_line_is_whole(session):  # noqa: F811
    text = "".join(f"line {i}\n" for i in range(500))
    await run(session, "while read l; do echo $l >> /tmp/p; done", stdin=text.encode())
    assert bytes(shell_states.get(session).contents["/tmp/p"]).decode() == text


async def test_what_there_is_no_room_for_is_refused_aloud_and_recorded(session, monkeypatch):  # noqa: F811
    monkeypatch.setattr(shell_state, "MAX_CONTENT_PER_SESSION", 4096)
    monkeypatch.setattr(shell_state, "RESERVED_PER_SESSION", 1024)
    payload = ELF * 3
    out, _ = await run(session, "cat > /tmp/p", stdin=payload)
    assert "No space left on device" in out
    assert await events(session, "shell_write_refused")
    assert digest(payload) in {sha for _path, sha in await uploads(session)}


async def test_one_visitor_filling_the_disk_leaves_room_for_the_next(session, monkeypatch):  # noqa: F811
    monkeypatch.setattr(shell_state, "MAX_CONTENT_EVERYWHERE", 200_000)
    await run(session, "cat > /tmp/big", stdin=b"x" * 199_000)
    other = await session_manager.create_session("ssh", "203.0.113.9", 51001)
    try:
        await run(other, "cat > /tmp/p", stdin=ELF)
        assert bytes(shell_states.get(other).contents["/tmp/p"]) == ELF
    finally:
        shell_states.drop(other)


async def test_the_count_of_stored_bytes_stays_true(session):  # noqa: F811
    for line in (
        "echo one > /tmp/a", "echo two >> /tmp/a", "cp /tmp/a /tmp/b", "mv /tmp/b /tmp/c", "echo x > /tmp/a",
        "mkdir /tmp/d; echo 12345 > /tmp/d/e; rm -r /tmp/d", ": > /tmp/a", "rm -f /tmp/c", "seq 1 500 > /tmp/s",
        "sed -i 's/1/22/' /tmp/s", "truncate -s 10 /tmp/s", "ln -s /tmp/s /tmp/l; echo more >> /tmp/l",
        "tar czf /tmp/t.tgz /tmp/s; rm /tmp/s", "mv /tmp/t.tgz /tmp/u.tgz",
    ):
        await run(session, line)
        shell = shell_states.get(session)
        assert shell.stored == sum(len(c) for c in shell.contents.values()), line
