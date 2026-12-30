"""Make asyncssh's SFTP server speak as OpenSSH's ``sftp-server`` does.

asyncssh introduces itself in the first packet of every SFTP session: an
extension called ``vendor-id`` carries its author's name, its own name and its
version. Nothing a visitor does afterwards matters if they have read that. It
also offers extensions OpenSSH 8.2 does not have, explains its refusals in
sentences where OpenSSH has one fixed phrase for each code, and answers a
request it does not know, which OpenSSH leaves without a reply.

Measured against the ``sftp-server`` of Ubuntu 20.04 (OpenSSH 8.2p1), by
sending both the same ninety requests.
"""

from __future__ import annotations

import logging
import struct
import sys

logger = logging.getLogger(__name__)

#: What OpenSSH 8.2 lists in its version packet, in its order.
EXTENSIONS = [
    (b"posix-rename@openssh.com", b"1"),
    (b"statvfs@openssh.com", b"2"),
    (b"fstatvfs@openssh.com", b"2"),
    (b"hardlink@openssh.com", b"1"),
    (b"fsync@openssh.com", b"1"),
    (b"lsetstat@openssh.com", b"1"),
]

#: Requests of versions after 3, and extensions that came later.
UNKNOWN = (21, 22, 23, b"limits@openssh.com", b"copy-data", b"ranges@asyncssh.com")

#: All that ``sftp-server`` ever says about how a request went.
PHRASES = (
    "Success", "End of file", "No such file", "Permission denied", "Failure", "Bad message", "No connection",
    "Connection lost", "Operation unsupported",
)
FAILURE, NO_SUCH_FILE = 4, 2
FXP_CLOSE, FXP_REALPATH, FXP_READLINK, FXP_STATUS, FXP_EXTENDED = 4, 16, 19, 101, 200
FSYNC = b"fsync@openssh.com"


def _string(text: str) -> bytes:
    data = text.encode("utf-8")
    return struct.pack(">I", len(data)) + data


def plain_status(code: int) -> bytes:
    """A status as OpenSSH sends it: the code, its phrase, no language."""
    code = code if 0 <= code < len(PHRASES) else FAILURE
    return struct.pack(">I", code) + _string(PHRASES[code]) + _string("")


def _speak_plainly(handler) -> None:
    send = handler.send_packet
    process = handler._process_packet

    def send_packet(self, pkttype, pktid, *args):
        if pkttype == FXP_STATUS and args and len(args[-1]) >= 4:
            args = (*args[:-1], plain_status(struct.unpack(">I", args[-1][:4])[0]))
        return send(self, pkttype, pktid, *args)

    async def _process_packet(self, pkttype, pktid, packet):
        if pkttype != FXP_EXTENDED and pkttype not in self._packet_handlers:
            # "Unknown message", says its log, and nothing goes back.
            return
        await process(self, pkttype, pktid, packet)

    def closed_already(answer):
        """EBADF, which it reports as it does ENOENT."""

        async def answered(self, packet):
            import asyncssh

            try:
                return await answer(self, packet)
            except asyncssh.SFTPInvalidHandle as exc:
                raise asyncssh.SFTPNoSuchFile("No such file") from exc

        return answered

    def named_twice(answer):
        """A path is given as the name and again as the line for a listing."""

        async def answered(self, packet):
            names, at_end = await answer(self, packet)
            for name in names:
                name.longname = name.filename
            return names, at_end

        return answered

    handler.send_packet = send_packet
    handler._process_packet = _process_packet
    answers = {kind: answer for kind, answer in handler._packet_handlers.items() if kind not in UNKNOWN}
    for kinds, wrap in (((FXP_CLOSE, FSYNC), closed_already), ((FXP_REALPATH, FXP_READLINK), named_twice)):
        for kind in kinds:
            if kind in answers:
                answers[kind] = wrap(answers[kind])
    handler._packet_handlers = answers


def apply_sftp_dialect() -> bool:
    """Apply it, once. False when this asyncssh is not built as expected."""
    import asyncssh.sftp  # noqa: F401

    handler = getattr(sys.modules.get("asyncssh.sftp"), "SFTPServerHandler", None)
    needed = ("send_packet", "_process_packet", "_packet_handlers", "_extensions")
    if handler is None or not all(hasattr(handler, name) for name in needed):
        return False
    if getattr(handler, "_honeypot_dialect", False):
        return True
    handler._extensions = list(EXTENSIONS)
    # OpenSSH takes the two names of a symbolic link in the order its own
    # client sends them, whoever is asking.
    handler._nonstandard_symlink_impls = [""]
    _speak_plainly(handler)
    handler._honeypot_dialect = True
    return True
