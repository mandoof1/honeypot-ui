"""SSH emulator, speaking the real protocol.

This used to write a plaintext ``login as: `` prompt straight onto the socket
after exchanging version strings. That is a telnet conversation wearing an SSH
banner: a real client sends its identification string and then immediately
begins the binary key exchange, so the previous implementation read
``SSH_MSG_KEXINIT`` bytes as a username and hung. Nothing but ``nc`` could
drive it, which meant FR-1's "realistic SSH interactive access patterns" was
unmet for the one protocol the project leads with.

asyncssh terminates the transport properly — key exchange, encryption, the
binary packet protocol, and the userauth service — so ordinary ``ssh``, ``scp``
and automated scanners all connect. What they then talk to is still an
emulation: no command is executed, no shell is spawned, and every response
comes from the canned-response layer in ``core/modes.py``.

The dependency is worth its weight here. The engine's requirements are
otherwise deliberately tiny, but there is no way to speak SSH without
implementing the transport, and a hand-rolled one on the internet-facing
component would be a far worse trade than a maintained library.
"""

from __future__ import annotations

import asyncio
import codecs
import hashlib
import logging
import os
import struct
from typing import Callable, Optional

import asyncssh

from honeypot.capture import scp
from honeypot.capture.flow import FlowMeter
from honeypot.capture.sftp import DecoySFTPServer, wait_for_transfers
from honeypot.capture.shell_capture import flush_session_files
from honeypot.capture.shell_writes import HeredocBuffer, needs_continuation
from honeypot.core import shell_dispatch
from honeypot.core.config import config
from honeypot.core.login_delay import login_delay
from honeypot.core.login_policy import FAKE_USERS, SOFT_ACCEPT_AFTER, login_policy  # noqa: F401 - re-exported
from honeypot.core.returning import returning
from honeypot.core.session import session_manager
from honeypot.core.terminal import Hangup, Terminal
from honeypot.core.shell_state import shell_states
from honeypot.core.streams import STDERR
from honeypot.adaptive.ssh_profile import (
    apply_extra_kex_algs,
    apply_host_key_algs,
    get_profile,
    server_sig_algs,
)
from honeypot.adaptive.ssh_transport import apply_transport_behaviour
from honeypot.core.modes import mode_handler
from honeypot.emulators.base import BaseEmulator
from honeypot.adaptive.fingerprint import fingerprint_engine
from honeypot.adaptive.response import adaptive_engine
from honeypot.security.rate_limiter import rate_limiter

logger = logging.getLogger(__name__)

#: Longest command line accepted. This was 4096, which cut base64 one-liners
#: off mid-payload: the part of the line that mattered most was the part
#: thrown away. An exec request has to fit in one SSH packet anyway, so this
#: mainly bounds what an interactive session can accumulate.
MAX_COMMAND_LENGTH = 256 * 1024
#: Most of a payload streamed to a command that is kept, and how long a
#: silent client is waited for in the middle of one.
MAX_STREAMED_BYTES = 16 * 1024 * 1024
STREAM_IDLE_TIMEOUT = 20.0
#: Seconds a command cut off by the client is given to finish.
FINISH_TIMEOUT = 5
MAX_AUTH_ATTEMPTS = 6

#: Failed attempts per source address; the login policy owns it. Kept under
#: this name because the Telnet decoy and the tests reach it here.
_failures_by_ip = login_policy.failures
_MAX_TRACKED_IPS = 4096

#: Session-closing tasks spawned from connection_lost. asyncio keeps only a
#: weak reference to a task, so an unreferenced one can be collected before
#: it runs — and these are the tasks that flush captured files and deliver
#: the session.
_close_tasks: set[asyncio.Task] = set()

#: Default idle timeout for an interactive shell when HONEYPOT_CONN_TIMEOUT
#: is unset.
DEFAULT_IDLE_TIMEOUT = 300

#: Port-forward requests recorded per connection. A client using the decoy
#: as a proxy sends thousands; the first few dozen destinations say what it
#: is for.
MAX_FORWARD_EVENTS = 64


def kexinit_name_lists(payload: bytes) -> Optional[list[str]]:
    """The ten name-lists of an SSH_MSG_KEXINIT payload, or None if malformed."""
    if len(payload) < 17 or payload[0] != 20:
        return None
    offset = 17  # message type and the 16-byte cookie
    lists: list[str] = []
    for _ in range(10):
        if offset + 4 > len(payload):
            return None
        (length,) = struct.unpack(">I", payload[offset:offset + 4])
        offset += 4
        if length > 65536 or offset + length > len(payload):
            return None
        lists.append(payload[offset:offset + length].decode("ascii", "replace"))
        offset += length
    return lists


def hassh(payload: bytes, server: bool = False) -> Optional[tuple[str, str]]:
    """(digest, algorithm string) for a KEXINIT: HASSH, or hasshServer.

    HASSH is the MD5 of ``kex;encryption;mac;compression`` — the
    client-to-server lists for a client's KEXINIT, the server-to-client lists
    for a server's. It identifies the SSH *implementation* behind a
    connection, and so survives a change of address or credentials.
    """
    lists = kexinit_name_lists(payload)
    if lists is None:
        return None
    # Name-list order in KEXINIT: kex, host key, enc c2s, enc s2c, mac c2s,
    # mac s2c, compression c2s, compression s2c, languages c2s, languages s2c.
    chosen = (lists[0], lists[3], lists[5], lists[7]) if server else (lists[0], lists[2], lists[4], lists[6])
    algorithms = ";".join(chosen)
    return hashlib.md5(algorithms.encode("ascii", "replace")).hexdigest(), algorithms


class _SessionState:
    def __init__(self) -> None:
        self.session_id: Optional[str] = None
        self.username: Optional[str] = None
        self.authenticated = False
        self.is_root = False
        self.cwd = "/home/user"
        self.auth_attempts = 0
        #: Exit status of the last command, which is the channel's.
        self.exit_status = 0
        #: Channels still being served.
        self.handlers: set[asyncio.Task] = set()


async def _close_session(session_id: str, handlers: set[asyncio.Task] = frozenset()) -> None:
    """Record what the session wrote, then end it — whatever goes wrong.

    Each step used to follow the last with nothing guarding it, so an OSError
    while flushing a file skipped ``end_session`` and the session was never
    delivered at all.

    A command that was still taking its input when the connection went gets
    ``FINISH_TIMEOUT`` to end; what it wrote is part of the session.
    """
    # Held from here on, so nothing else can drop it: the content of every
    # file the session wrote is in it.
    shell = shell_states.peek(session_id)
    try:
        if handlers:
            await asyncio.wait(set(handlers), timeout=FINISH_TIMEOUT)
        await wait_for_transfers(session_id)
        shell = shell_states.pop(session_id) or shell
        shell_dispatch.end_shell(session_id, shell)
        await flush_session_files(session_id, shell)
    except Exception as exc:
        logger.warning("Could not flush files for session %s: %s", session_id, exc)
    finally:
        await session_manager.end_session(session_id)


class _Channel(asyncssh.SSHServerChannel):
    """A channel that takes a command as it was sent.

    A real sshd hands the bytes to the shell. The library refuses a command
    that is not UTF-8, before anything here has seen it.
    """

    def _process_exec_request(self, packet) -> bool:
        command = packet.get_string()
        packet.check_end()
        return self._start_session(command=command.decode("utf-8", "surrogateescape"))

    @classmethod
    def for_connection(cls, conn: asyncssh.SSHServerConnection) -> Callable[..., "_Channel"]:
        """What the connection is to make its channels with."""
        make = conn.create_server_channel

        def created(*args, **kwargs) -> "_Channel":
            channel = make(*args, **kwargs)
            channel.__class__ = cls
            return channel

        return created


class _HoneypotSSHServer(asyncssh.SSHServer):
    """Per-connection handler: capture the peer, then the auth attempts."""

    def __init__(self, emulator: "SSHHoneypot") -> None:
        self._emulator = emulator
        self.state = _SessionState()
        self.source_ip = "0.0.0.0"
        self.source_port = 0
        self.flow: Optional[FlowMeter] = None
        self.admitted = False
        self.connected_at = 0.0
        self._conn: Optional[asyncssh.SSHServerConnection] = None
        self._expiry: Optional[asyncio.TimerHandle] = None
        self._forward_events = 0
        self._tasks: set[asyncio.Task] = set()

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        peer = conn.get_extra_info("peername")
        if peer:
            self.source_ip, self.source_port = peer[0], peer[1]
        self._conn = conn
        loop = asyncio.get_running_loop()
        self.connected_at = loop.time()
        conn.set_extra_info(honeypot_server=self)
        conn.create_server_channel = _Channel.for_connection(conn)
        # Admission before the key exchange: a blocked or over-quota address
        # used to be refused only in begin_auth, after it had cost a full KEX
        # on the event loop.
        self.admitted = rate_limiter.admit(self.source_ip, protocol="ssh")
        if not self.admitted:
            logger.warning("SSH connection from %s refused at accept", self.source_ip)
            conn.abort()
            return
        self._emulator.track(conn)
        # The session cap belongs to the connection, not to a channel. It was
        # enforced only around a shell or exec, so a client that authenticated
        # and then sat idle, or opened nothing but SFTP, held its slot — and
        # its undelivered session — for as long as it liked.
        self._expiry = loop.call_later(config.max_session_seconds, self._expire)
        # Before asyncssh sends its version string, so the key exchange is
        # counted too.
        self.flow = FlowMeter.for_ssh(conn)

    def _expire(self) -> None:
        if self._conn is not None:
            logger.info(
                "SSH connection from %s closed: over the %ss session limit",
                self.source_ip, config.max_session_seconds,
            )
            self._conn.close()

    def connection_lost(self, exc: Optional[Exception]) -> None:
        if self._expiry is not None:
            self._expiry.cancel()
            self._expiry = None
        was_admitted = self.admitted
        if self.admitted:
            rate_limiter.release(self.source_ip)
            self.admitted = False
        if self._conn is not None:
            self._emulator.untrack(self._conn)
        if self.state.session_id is None and was_admitted:
            # Connected, perhaps exchanged keys, and left without trying to
            # log in: a banner grab or a scanner's probe. The session used to
            # be opened only when authentication began, so these left nothing
            # at all, while the same visit to the Telnet or FTP decoy was
            # recorded. Found by the controlled-traffic check, where six
            # banner grabs produced no record.
            task = asyncio.create_task(self._record_unauthenticated())
            _close_tasks.add(task)
            task.add_done_callback(_close_tasks.discard)
        if self.state.session_id:
            # connection_lost is synchronous; hand the close off to the loop.
            # The session must not be finalised until what it wrote is in it.
            task = asyncio.create_task(_close_session(self.state.session_id, self.state.handlers))
            _close_tasks.add(task)
            task.add_done_callback(_close_tasks.discard)

    async def _record_unauthenticated(self) -> None:
        """A session for a connection that ended before it tried to log in."""
        try:
            if not await self._emulator.rate_limit_ok(self.source_ip):
                return
            session_id = await session_manager.create_session(
                "ssh", self.source_ip, self.source_port,
                {"protocol_version": "SSH-2.0", "closed_before_auth": True},
                flow=self.flow,
            )
            self.state.session_id = session_id
            banner = self._client_version()
            if banner != "unknown":
                await session_manager.record_network_event(
                    session_id, "ssh_client_banner", {"banner": banner},
                )
            await self._record_fingerprints()
            await _close_session(session_id)
        except Exception:
            # Never let bookkeeping for a connection that is already gone
            # disturb the ones that are not.
            logger.warning("Could not record an unauthenticated SSH connection", exc_info=True)

    def seconds_left(self) -> float:
        """Time remaining before the connection hits the session cap."""
        elapsed = asyncio.get_running_loop().time() - self.connected_at
        return max(0.0, config.max_session_seconds - elapsed)

    async def begin_auth(self, username: str) -> bool:
        """Open the session here — the first point with a username and a loop.

        Returning True always requires authentication; a decoy that accepted
        an empty auth would never see the credentials that are the most
        valuable thing an SSH honeypot collects.
        """
        if self.state.session_id is None:
            if not self.admitted or not await self._emulator.rate_limit_ok(self.source_ip):
                logger.warning("SSH rate limit exceeded for %s", self.source_ip)
                raise asyncssh.DisconnectError(
                    asyncssh.DISC_TOO_MANY_CONNECTIONS, "Too many connections"
                )
            self.state.session_id = await session_manager.create_session(
                "ssh", self.source_ip, self.source_port, {"protocol_version": "SSH-2.0"},
                flow=self.flow,
            )
            await session_manager.record_network_event(
                self.state.session_id,
                "ssh_client_banner",
                {"banner": self._client_version()},
            )
            await self._record_fingerprints()
        return True

    def _client_version(self) -> str:
        """The client's identification string, as it sent it."""
        version = self._conn.get_extra_info("client_version") if self._conn else None
        if not version:
            return "unknown"
        version = str(version)
        return (version if version.startswith("SSH-") else "SSH-2.0-" + version)[:255]

    async def _record_fingerprints(self) -> None:
        """Note what identifies the client's software, from the key exchange.

        The key exchange is over by the time authentication starts, so both
        KEXINIT packets are there to read. They are asyncssh's private
        attributes; if a later release renames them the fingerprint is simply
        absent, and the session is otherwise unaffected.
        """
        session = await session_manager.get_session(self.state.session_id)
        if session is None or self._conn is None:
            return
        version = self._client_version()
        if version != "unknown":
            session.fingerprints["ssh_client_version"] = version
        try:
            client = hassh(bytes(getattr(self._conn, "_client_kexinit", b"") or b""))
            server = hassh(bytes(getattr(self._conn, "_server_kexinit", b"") or b""), server=True)
        except Exception as exc:  # pragma: no cover - defensive against asyncssh internals
            logger.debug("Could not read KEXINIT for %s: %s", self.source_ip, exc)
            return
        if client is not None:
            session.fingerprints["hassh"], session.fingerprints["hassh_algorithms"] = client[0], client[1][:2048]
        if server is not None:
            session.fingerprints["hassh_server"] = server[0]

    def password_auth_supported(self) -> bool:
        return True

    def public_key_auth_supported(self) -> bool:
        # Advertised so key-based attempts are captured too. A key is refused
        # unless a visitor planted it here, but it is recorded first:
        # automated campaigns reuse keys, which makes them a durable IoC.
        return True

    def kbdint_auth_supported(self) -> bool:
        return False

    async def validate_password(self, username: str, password: str) -> bool:
        """Decide whether this attempt "succeeds".

        The decision is the login policy's (``core/login_policy.py``): the
        weak credential the decoy advertises for that user, persistence, a
        credential this source was let in with before, or the planted one.

        Letting every password through on the first attempt (the original
        behaviour) is its own tell: real systems do not accept ``root`` with
        one random guess, and a brute-forcer that succeeds instantly learns it
        is talking to a decoy. Making it work only after a few failures keeps
        the credential list being recorded, and still gets the attacker to the
        far more valuable part — what they type once they are in.
        """
        state = self.state
        state.auth_attempts += 1
        state.username = username

        accepted = login_policy.check(self.source_ip, username, password)
        await session_manager.record_auth_attempt(
            state.session_id, username, password, accepted
        )

        if accepted:
            self._enter(username)
            await shell_dispatch.note_return(state.session_id, self.source_ip, username)
            await adaptive_engine.profile_actor(
                state.session_id,
                self.source_ip,
                {
                    "auth_attempts": state.auth_attempts,
                    "username_used": username,
                    "password_used": password,
                },
            )
            return True

        # sshd takes about two seconds to refuse a password (measured: 2.175
        # s, the ssh.auth.failed_password_delay row of the fingerprint
        # baseline); answering in a millisecond is a tell that needs one
        # guess. The attempt is already recorded, so a client that hangs up
        # during the pause has still been captured. Only refusals wait: the
        # reference's delay comes from the failed authentication.
        await login_delay.pause(config.ssh_fail_delay)

        if state.auth_attempts >= MAX_AUTH_ATTEMPTS:
            raise asyncssh.DisconnectError(
                asyncssh.DISC_NO_MORE_AUTH_METHODS_AVAILABLE, "Too many failures"
            )
        return False

    def _enter(self, username: str) -> None:
        """The account is theirs: set its shell up."""
        state = self.state
        state.authenticated, state.username = True, username
        # Each account starts in its own home, and the emulator's view of
        # the shell is set to match, or `pwd` and the prompt disagree from
        # the first command.
        state.cwd, state.is_root = shell_dispatch.start_shell(
            state.session_id, username, self.source_ip, self.source_port)
        shell = shell_states.get(state.session_id)
        # No terminal until one is asked for.
        shell.hang_up, shell.seated = self._conn.abort, False

    def auth_completed(self) -> None:
        """Logged in. A key is only known to be theirs by now."""
        if self.state.authenticated or self.state.session_id is None:
            return
        self._enter(self.state.username)
        self._later(shell_dispatch.note_return(self.state.session_id, self.source_ip, self.state.username, True))

    async def validate_public_key(self, username: str, key) -> bool:
        """Whether a key opens the account: only one that a visitor planted."""
        self.state.username = username
        try:
            fingerprint = key.get_fingerprint()
        except Exception:
            fingerprint = "unparseable"
        await session_manager.record_network_event(
            self.state.session_id,
            "ssh_pubkey_offered",
            {"username": username, "fingerprint": fingerprint},
        )
        blob = getattr(key, "public_data", b"")
        return bool(blob) and (
            returning.key_opens(self.source_ip, username, blob)
            or returning.planted_by(self.source_ip, username, blob) is not None)

    # -- forwarding ----------------------------------------------------------

    def _note(self, event_type: str, details: dict) -> None:
        """Record an event from a synchronous asyncssh callback."""
        if not self.state.session_id or self._forward_events >= MAX_FORWARD_EVENTS:
            return
        self._forward_events += 1
        self._later(session_manager.record_network_event(self.state.session_id, event_type, details))

    def _later(self, work) -> None:
        task = asyncio.ensure_future(work)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def connection_requested(self, dest_host: str, dest_port: int, orig_host: str, orig_port: int):
        """A ``direct-tcpip`` channel: the client wants the decoy to dial out.

        This is how compromised SSH hosts are used as proxies, and it was
        invisible: asyncssh's default refused the channel and nothing was
        written down. The destination is what matters — it is where the
        client's real traffic was headed — so it is recorded, and the channel
        is then refused the way sshd refuses it when forwarding is switched
        off. Nothing is ever dialled.
        """
        self._note("direct_tcpip", {
            "dest_host": str(dest_host)[:255],
            "dest_port": int(dest_port),
            "orig_host": str(orig_host)[:255],
            "orig_port": int(orig_port),
        })
        raise asyncssh.ChannelOpenError(
            asyncssh.OPEN_ADMINISTRATIVELY_PROHIBITED, "open failed"
        )

    def server_requested(self, listen_host: str, listen_port: int):
        """A ``tcpip-forward`` request: listen here and send it back. Refused."""
        self._note("ssh_tcpip_forward", {
            "listen_host": str(listen_host)[:255], "listen_port": int(listen_port),
        })
        return False


class SSHHoneypot(BaseEmulator):
    """Real SSH transport in front of the existing emulation layer."""

    def __init__(self) -> None:
        super().__init__("ssh", config.ssh_port)
        self._hostname = fingerprint_engine.get_fake_hostname()
        self._acceptor: Optional[asyncssh.SSHAcceptor] = None
        self._connections: set[asyncssh.SSHServerConnection] = set()

    def track(self, conn: asyncssh.SSHServerConnection) -> None:
        self._connections.add(conn)

    def untrack(self, conn: asyncssh.SSHServerConnection) -> None:
        self._connections.discard(conn)

    @property
    def active_connections(self) -> int:
        return len(self._connections)

    def get_banner(self) -> str:
        return fingerprint_engine.get_ssh_banner()

    async def handle_client(self, reader, writer):  # pragma: no cover
        """Unused: asyncssh owns the connection lifecycle for this emulator."""
        raise NotImplementedError

    async def rate_limit_ok(self, source_ip: str) -> bool:
        return await self._check_rate_limit(source_ip)

    #: Key types a stock Ubuntu or Debian sshd has, because the package
    #: postinst generates all three. A server offering only ed25519 has been
    #: deliberately configured, which is not what an ordinary host looks like.
    HOST_KEY_TYPES = (
        ("ssh-ed25519", "ssh_host_ed25519_key"),
        ("ssh-rsa", "ssh_host_rsa_key"),
        ("ecdsa-sha2-nistp256", "ssh_host_ecdsa_key"),
    )

    def _host_keys(self) -> list[asyncssh.SSHKey]:
        """Load, or generate once and persist, the server host keys.

        Persisting matters: a host key that changes on every restart makes
        every returning client print a MITM warning, which is a louder
        giveaway than any banner.
        """
        key_dir = config.session_capture_dir
        os.makedirs(key_dir, exist_ok=True)

        keys = []
        for alg, filename in self.HOST_KEY_TYPES:
            keys.append(self._load_or_create_key(os.path.join(key_dir, filename), alg))
        return keys

    def _load_or_create_key(self, key_path: str, alg: str) -> asyncssh.SSHKey:
        if os.path.exists(key_path):
            try:
                return asyncssh.read_private_key(key_path)
            except Exception:
                logger.warning("Host key at %s unreadable; regenerating", key_path)

        # RSA at 3072 bits, matching what ssh-keygen -A produces since
        # OpenSSH 8.0. A 2048-bit key would be another small inconsistency.
        key = (
            asyncssh.generate_private_key(alg, key_size=3072)
            if alg == "ssh-rsa"
            else asyncssh.generate_private_key(alg)
        )
        try:
            with open(key_path, "wb") as handle:
                handle.write(key.export_private_key())
            os.chmod(key_path, 0o600)
        except OSError as exc:
            # A read-only container is expected; the key just won't persist.
            logger.warning("Could not persist SSH host key: %s", exc)
        return key

    async def start(self) -> None:
        # Banner and transport proposal come from one profile, not from two
        # independent choices. Vetterl and Clayton (USENIX WOOT '18)
        # fingerprint medium-interaction honeypots in a single packet by
        # comparing the KEXINIT an off-the-shelf library sends against the one
        # the claimed software actually sends; asyncssh's defaults offer 46 key
        # exchange algorithms, including GSSAPI and ML-KEM, where OpenSSH 8.2
        # offers nine. Pinning the proposal is what makes the banner true.
        profile = get_profile(config.ssh_profile)
        apply_extra_kex_algs(profile)
        apply_host_key_algs(profile)
        # What the transport does with padding, bad identifications and bad
        # packets before any key exchange; see adaptive/ssh_transport.py.
        apply_transport_behaviour()

        self._acceptor = await asyncssh.listen(
            config.bind_address,
            self.port,
            server_factory=lambda: _HoneypotSSHServer(self),
            server_host_keys=self._host_keys(),
            process_factory=self._handle_process,
            # sftp uploads land in an in-memory filesystem and are captured;
            # see capture/sftp.py. Refusing the subsystem, as this used to, is
            # not what a stock sshd does. scp is a program run like any other
            # (``_copy``): asyncssh's own answers as no scp does.
            sftp_factory=DecoySFTPServer,
            allow_scp=False,
            server_version=profile.version_string,
            kex_algs=profile.kex_algs,
            encryption_algs=profile.encryption_algs,
            mac_algs=profile.mac_algs,
            compression_algs=profile.compression_algs,
            # On a server this option is the server-sig-algs list sent in
            # EXT_INFO and nothing else; empty leaves asyncssh's default.
            signature_algs=server_sig_algs(profile),
            encoding=None,
        )
        self._running = True
        logger.info(
            "SSH honeypot listening on %s:%s as %s (profile %s)",
            config.bind_address,
            self.port,
            profile.version_string,
            profile.name,
        )

    async def stop(self) -> None:
        self._running = False
        if self._acceptor:
            self._acceptor.close()
            await self._acceptor.wait_closed()
        # The acceptor only stops listening; open connections used to live
        # on until the process was killed, which skipped their session close
        # and lost whatever they had captured.
        for conn in list(self._connections):
            try:
                conn.close()
            except Exception:
                pass
        pending = list(_close_tasks)
        if pending:
            await asyncio.wait(pending, timeout=5)
        logger.info("SSH honeypot stopped")

    # -- channels ------------------------------------------------------------

    async def _write(self, process, text: str, pty: bool) -> None:
        """Send output and wait for the client to take it.

        Writing without draining let a client that had stopped reading make
        the engine buffer everything it produced; the drain is what turns
        that into the client's problem instead of the engine's memory.
        """
        if not text:
            return
        process.stdout.write(shell_dispatch.encode(text, pty))
        await process.stdout.drain()

    async def _write_reply(self, process, reply: shell_dispatch.Reply, pty: bool) -> None:
        """Send a command's output, each stream down its own channel.

        A terminal has one screen and gets both together. Without one, ``ssh
        host cmd 2>/dev/null`` on the client's side has to silence errors
        and nothing else.
        """
        if pty:
            await self._write(process, reply.text, True)
            return
        for fd, piece in reply.streams:
            stream = process.stderr if fd == STDERR else process.stdout
            stream.write(shell_dispatch.encode(piece, False))
            await stream.drain()

    async def _handle_process(self, process: asyncssh.SSHServerProcess) -> None:
        conn = process.get_extra_info("connection")
        server: _HoneypotSSHServer = conn.get_extra_info("honeypot_server")
        state = server.state

        current = asyncio.current_task()
        if current is not None:
            state.handlers.add(current)
            current.add_done_callback(state.handlers.discard)
        try:
            # The whole channel, exec or shell, lives within the session cap.
            await asyncio.wait_for(
                self._serve_process(process, server, state), timeout=server.seconds_left()
            )
        except asyncio.TimeoutError:
            try:
                process.stdout.write(b"\r\nConnection closed by remote host.\r\n")
            except Exception:
                pass
        except (asyncssh.BreakReceived, asyncssh.TerminalSizeChanged):
            pass
        except (BrokenPipeError, ConnectionResetError, asyncio.CancelledError):
            pass
        except Exception as exc:
            logger.error("SSH session error: %s", exc, exc_info=True)
        finally:
            shell = shell_states.peek(state.session_id)
            if shell is not None and shell.rebooting:
                # The machine went down: nothing says goodbye.
                conn.abort()
            elif not process.is_closing():
                process.exit(state.exit_status & 0xFF)

    async def _serve_process(self, process, server, state) -> None:
        try:
            term, shell = process.get_terminal_type(), shell_states.get(state.session_id)
            if term is not None or not shell.term:
                # A command run beside an open shell does not take its terminal.
                shell_states.attach(state.session_id, (term or "")[:64], term is not None)
                shell.asked = (process.command or "")[:MAX_COMMAND_LENGTH]
            if process.command:
                copy = scp.requested(process.command[:MAX_COMMAND_LENGTH])
                if copy is not None:
                    await self._copy(process, state, process.command[:MAX_COMMAND_LENGTH], copy)
                    return
                # `ssh host 'command'` — how most automated campaigns arrive.
                # One shot: run it through the emulation layer and exit.
                await self._run_command(process, server, state, process.command)
            elif process.subsystem:
                await session_manager.record_network_event(
                    state.session_id,
                    "ssh_subsystem_request",
                    {"subsystem": process.subsystem},
                )
                process.stderr.write(b"subsystem request failed on channel 0\r\n")
                state.exit_status = 1
                return
            elif process.get_terminal_type() is None:
                await self._script_shell(process, server, state)
            else:
                await self._interactive_shell(process, server, state)
        except (asyncssh.BreakReceived, asyncssh.TerminalSizeChanged):
            pass

    async def _copy(self, process, state, command: str, request: scp.Request) -> None:
        """The program a client's ``scp`` runs at this end."""
        entry = await session_manager.record_command(state.session_id, command)
        files = DecoySFTPServer(process.channel)

        async def write(data: bytes) -> None:
            process.stdout.write(data)
            await process.stdout.drain()

        state.exit_status = 1
        try:
            state.exit_status = await scp.ScpEnd(files, process.stdin.read, write, request).run()
        finally:
            await files.exit()
            await session_manager.set_command_result(state.session_id, entry, "", state.exit_status)

    async def _dispatch(self, server, state, command: str, pty: bool, **how) -> shell_dispatch.Reply:
        reply = await shell_dispatch.run(state.session_id, server.source_ip, state, command, pty, **how)
        state.exit_status = reply.status
        return reply

    async def _run_command(self, process, server, state, command: str) -> None:
        command = command[:MAX_COMMAND_LENGTH]
        pty = process.get_terminal_type() is not None
        stdin = None
        wanted = None if pty else shell_dispatch.stdin_wanted(command)
        if wanted is not None:
            stdin, _rest = await self._take_input(process, b"", wanted.limit)
        reply = await self._dispatch(server, state, command, pty, shell="command", stdin=stdin)
        await self._write_reply(process, reply, pty)
        shell = shell_states.peek(state.session_id)
        if shell is not None and shell.nested and not reply.left:
            # `ssh host sh`: the shell it started reads what the client sends.
            if pty:
                await self._interactive_shell(process, server, state, greet=False)
            else:
                await self._script_shell(process, server, state)

    async def _take_input(self, process, buffered: bytes, limit: Optional[int]) -> tuple[bytes, bytes]:
        """Input a command reads for itself: (its bytes, what is left over).

        Up to ``limit`` bytes, or to the end of the stream. A client that
        goes quiet without closing it is given up on, and what it did send
        is kept: half a payload is evidence too. What is arriving counts
        against the same limits as what is stored, or a client could hold
        sixteen megabytes on each of any number of channels.
        """
        data = bytearray(buffered)
        most = MAX_STREAMED_BYTES if limit is None else min(limit, MAX_STREAMED_BYTES)
        shell = shell_states.get(process.get_extra_info("connection").get_extra_info("honeypot_server").state.session_id)
        counted = 0
        try:
            while len(data) < most and shell.room_for(len(data) - counted):
                shell.arriving += len(data) - counted
                counted = len(data)
                if not await self._more_input(process, data):
                    break
        finally:
            shell.arriving -= counted
        return bytes(data[:most]), bytes(data[most:])

    @staticmethod
    async def _more_input(process, data: bytearray) -> bool:
        """Add what the client sends next; False when there is no more."""
        while True:
            try:
                chunk = await asyncio.wait_for(process.stdin.read(65536), timeout=STREAM_IDLE_TIMEOUT)
            except asyncio.TimeoutError:
                return False
            except asyncssh.TerminalSizeChanged:
                continue
            except (asyncssh.Error, OSError):
                # Cut off midway. The command still runs on what arrived, as
                # it would on a real host, and the file is recorded.
                return False
            data += chunk
            return bool(chunk)

    async def _script_shell(self, process, server, state) -> None:
        """A shell with no terminal: ``ssh host < script`` or ``ssh -T``.

        sshd runs the login shell non-interactively here, so there is no
        banner, no prompt and no echo — only what the commands print. Sending
        a MOTD and a prompt into a pipe, as this used to, is something a
        client reading that pipe notices at once.
        """
        buffer = b""
        pending: Optional[HeredocBuffer] = None
        started = 0
        number = 0
        idle_timeout = config.connection_timeout or DEFAULT_IDLE_TIMEOUT
        at_eof = False

        async def run(command: str, line: int, stdin: Optional[bytes] = None) -> bool:
            """Run one command; whether the shell goes on afterwards."""
            reply = await self._dispatch(
                server, state, command, False, shell="input", line=line, stdin=stdin
            )
            await self._write_reply(process, reply, False)
            return not reply.left

        try:
            while not at_eof:
                try:
                    data = await asyncio.wait_for(process.stdin.read(4096), timeout=idle_timeout)
                except asyncio.TimeoutError:
                    return
                except asyncssh.TerminalSizeChanged:
                    continue
                if data:
                    session = await session_manager.get_session(state.session_id)
                    if session is not None:
                        session.keystroke_total += len(data)
                    buffer += data
                else:
                    at_eof = True
                    if buffer and not buffer.endswith(b"\n"):
                        buffer += b"\n"
                if len(buffer) > 4 * MAX_COMMAND_LENGTH and b"\n" not in buffer:
                    buffer = buffer[-4 * MAX_COMMAND_LENGTH:]

                while b"\n" in buffer:
                    raw, buffer = buffer.split(b"\n", 1)
                    line = raw.decode("utf-8", errors="replace").rstrip("\r")[:MAX_COMMAND_LENGTH]
                    number += 1
                    if pending is not None:
                        # Inside a here-document, a quote or a loop: the line
                        # is content until something closes it.
                        pending.feed(line)
                        if pending.open:
                            continue
                        command, pending = pending.text(), None
                    else:
                        command, started = line.strip(), number - 1
                        if command and needs_continuation(command):
                            # bash keeps reading until it is complete.
                            pending = HeredocBuffer(command, MAX_COMMAND_LENGTH)
                            continue
                    if not command:
                        continue
                    if shell_dispatch.leaves_shell(state.session_id, state, command):
                        return
                    stdin = None
                    wanted = shell_dispatch.stdin_wanted(command)
                    if wanted is not None:
                        # The command shares its input with the shell: what
                        # follows is its data, not more commands.
                        stdin, buffer = await self._take_input(process, buffer, wanted.limit)
                        at_eof = at_eof or wanted.limit is None or len(stdin) < wanted.limit
                    if not await run(command, started, stdin):
                        return
        finally:
            if pending is not None:
                # The input ended, or the client went away, in the middle of
                # something: run what there is of it, so it is recorded.
                unfinished, pending = pending.text(), None
                await run(unfinished, started)

    async def _interactive_shell(self, process, server, state, greet: bool = True) -> None:
        idle_timeout = config.connection_timeout or DEFAULT_IDLE_TIMEOUT
        decode = codecs.getincrementaldecoder("utf-8")("replace").decode

        async def receive() -> str:
            while True:
                try:
                    data = await asyncio.wait_for(process.stdin.read(1024), timeout=idle_timeout)
                except (asyncssh.TerminalSizeChanged, asyncssh.BreakReceived):
                    continue
                except asyncssh.SignalReceived as sent:
                    # A client may send a signal instead of the key for it.
                    if sent.signal != "INT":
                        return ""
                    data = b"\x03"
                except (asyncssh.Error, OSError):
                    # The connection went, not just the input.
                    return ""
                if not data:
                    return ""
                text = decode(data)
                await session_manager.record_keystrokes(state.session_id, text)
                if text:
                    return text

        async def send(data: bytes) -> None:
            process.stdout.write(data)
            await process.stdout.drain()

        def size() -> tuple[int, int]:
            width, height = process.get_terminal_size()[:2]
            return width or 80, height or 24

        terminal = Terminal(receive, send, size)
        try:
            await shell_dispatch.interactive(
                state.session_id, server.source_ip, state, terminal, MAX_COMMAND_LENGTH, greet)
        except Hangup as gone:
            if gone.idle:
                process.stdout.write(b"\r\nConnection timed out.\r\n")
