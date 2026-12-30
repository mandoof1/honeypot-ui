"""SFTP and scp: what arrives, what is said, and what one client may cost.

Wording is OpenSSH 8.2's, from recordings of ``sftp-server`` and ``scp``.
"""

import asyncio
import base64

import asyncssh
import pytest

from honeypot.adaptive import ssh_transport
from honeypot.core.session import session_manager
from honeypot.tests.test_ssh_terminal import _connect, _env, ingested, ssh  # noqa: F401 - fixtures

ELF = b"\x7fELF\x02\x01\x01\x00" + bytes(range(256)) * 20


async def _payload(ingested):  # noqa: F811
    return await asyncio.wait_for(ingested.get(), timeout=10)


def _contents(payload):
    return {u["remote_path"]: base64.b64decode(u["content_b64"]) for u in payload["uploads"] if u.get("content_b64")}


class TestSftp:
    async def test_a_file_keeps_its_mode_and_times(self, ssh, ingested, tmp_path):  # noqa: F811
        (tmp_path / "x").write_bytes(ELF)
        (tmp_path / "x").chmod(0o755)
        async with _connect() as conn, conn.start_sftp_client() as sftp:
            await sftp.put(str(tmp_path / "x"), "/tmp/x", preserve=True)
            await sftp.chmod("/etc/hosts", 0o600)
            attrs = await sftp.stat("/tmp/x")
            shown = (await conn.run("stat -c '%a %s' /tmp/x; stat -c %a /etc/hosts")).stdout
        assert attrs.permissions & 0o7777 == 0o755
        assert shown == f"755 {len(ELF)}\n600\n"

    async def test_appending_and_writing_in_the_middle(self, ssh, ingested):  # noqa: F811
        async with _connect() as conn:
            await conn.run("echo 0123456789 > /tmp/log")
            async with conn.start_sftp_client() as sftp:
                async with sftp.open("/tmp/log", "a") as file:
                    await file.write("more\n")
                async with sftp.open("/tmp/log", "r+") as file:
                    await file.seek(2)
                    await file.write("xx")
            assert (await conn.run("cat /tmp/log")).stdout == "01xx456789\nmore\n"
        # What stood there before each change is evidence too.
        kept = [base64.b64decode(u["content_b64"]) for u in (await _payload(ingested))["uploads"]]
        assert b"01xx456789\nmore\n" in kept and b"0123456789\n" in kept

    async def test_an_ordinary_user_is_held_to_permissions(self, ssh, ingested):  # noqa: F811
        async with _connect() as conn:
            await conn.run("useradd -m ops2; echo ops2:Sesame-9 | chpasswd")
        async with _connect(username="ops2", password="Sesame-9") as conn, conn.start_sftp_client() as sftp:
            for refused in (sftp.open("/etc/shadow", "rb"), sftp.open("/etc/new", "wb"), sftp.mkdir("/opt/x"),
                            sftp.remove("/etc/passwd")):
                with pytest.raises(asyncssh.SFTPPermissionDenied):
                    await refused

    async def test_too_much_from_one_session_is_refused(self, ssh, ingested, monkeypatch):  # noqa: F811
        monkeypatch.setattr(session_manager, "MAX_UPLOADED_PER_SESSION", 300_000)
        async with _connect() as conn, conn.start_sftp_client() as sftp:
            for number in range(6):
                async with sftp.open(f"/tmp/{number}", "wb") as file:
                    await file.write(bytes([number]) * 100_000)
        payload = await _payload(ingested)
        assert 0 < sum(map(len, _contents(payload).values())) <= 300_000


class TestScp:
    async def _talk(self, line, sent):
        async with _connect() as conn:
            done = await conn.run(line, input=sent, encoding=None)
        return done.exit_status, bytes(done.stdout), bytes(done.stderr)

    async def test_the_stock_protocol_succeeds(self, ssh, ingested):  # noqa: F811
        status, out, _err = await self._talk("scp -p -t /tmp/x", b"T1700000000 0 1700000000 0\nC0755 5 x\nhello\0")
        assert (status, out) == (0, b"\0" * 4)
        payload = await _payload(ingested)
        assert _contents(payload) == {"/tmp/x": b"hello"}

    async def test_a_directory_arrives_as_one(self, ssh, ingested):  # noqa: F811
        status, _out, _err = await self._talk("scp -r -t /tmp", b"D0755 0 kit\nC0644 2 a\nhi\0D0700 0 in\nC0755 2 b\nho\0E\nE\n")
        assert status == 0
        assert _contents(await _payload(ingested)) == {"/tmp/kit/a": b"hi", "/tmp/kit/in/b": b"ho"}

    async def test_a_file_is_sent_back(self, ssh, ingested):  # noqa: F811
        status, out, _err = await self._talk("scp -f /etc/hostname", b"\0\0\0")
        name = out.split(b"\n")[1]
        assert status == 0 and out.startswith(b"C0644 %d hostname\n" % (len(name) + 1)) and out.endswith(b"\0")

    @pytest.mark.parametrize("line, sent, expected", [
        ("scp -t /nope/x", b"C0644 2 x\nhi\0", b"\x01scp: /nope/x: No such file or directory\n"),
        ("scp -f /nope", b"\0", b"\x01scp: /nope: No such file or directory\n"),
        ("scp -f /etc", b"\0", b"\x01scp: /etc: not a regular file\n"),
        ("scp -t -d /etc/hostname", b"", b"\x01scp: /etc/hostname: Not a directory\n"),
    ])
    async def test_what_cannot_be_done_is_said_in_the_protocol(self, ssh, ingested, line, sent, expected):  # noqa: F811
        status, out, _err = await self._talk(line, sent)
        assert status == 1 and expected in out

    async def test_a_name_with_a_slash_cannot_leave_the_directory(self, ssh, ingested):  # noqa: F811
        status, _out, _err = await self._talk("scp -t /tmp", b"C0644 2 ../etc/x\nhi\0")
        assert status == 1 and _contents(await _payload(ingested)) == {}


class TestWhatOneClientMayCost:
    async def test_sessions_on_one_connection_are_counted(self, ssh, ingested):  # noqa: F811
        async with _connect() as conn:
            held = [await conn.create_process("cat") for _ in range(ssh_transport.MAX_SESSIONS)]
            with pytest.raises(asyncssh.ChannelOpenError):
                await conn.create_process("id")
            held[0].stdin.write_eof()
            await asyncio.wait_for(held[0].wait(), 5)
            assert "uid=0" in (await conn.run("id")).stdout

    async def test_an_impossible_packet_length_ends_the_connection(self, ssh, ingested):  # noqa: F811
        """It used to be waited for, and everything sent until then kept."""
        async with _connect(encryption_algs=["aes128-ctr"], mac_algs=["hmac-sha2-256-etm@openssh.com"]) as conn:
            conn._transport.write(b"\x7f\xff\xff\xf0" + bytes(4096))
            await asyncio.wait_for(conn.wait_closed(), 5)

    def test_a_small_packet_may_not_unpack_into_a_large_one(self):
        import zlib

        from asyncssh.compression import get_decompressor

        assert ssh_transport.apply_transport_behaviour()
        packer = zlib.compressobj()
        bomb = packer.compress(bytes(64 * 1024 * 1024)) + packer.flush(zlib.Z_SYNC_FLUSH)
        unpacked = get_decompressor(b"zlib").decompress(bomb)
        assert not unpacked or len(unpacked) <= ssh_transport.MAX_UNPACKED_LENGTH
        fine = zlib.compressobj()
        assert get_decompressor(b"zlib").decompress(fine.compress(b"hello") + fine.flush(zlib.Z_SYNC_FLUSH)) == b"hello"
