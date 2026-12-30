"""Look inside archives, within strict bounds.

Attackers deliver multi-file payloads as archives — a JAR, an APK, a tarball
of a miner plus its config plus a persistence unit. Listing the members and
recursing one level into them recovers far more than treating the container as
one opaque blob.

Archives are also the classic decompression-bomb vector, so there are limits on
total uncompressed size, member count and compression ratio. What a limit
leaves out is refused rather than half read, and counted, so that a report
never looks more complete than it is. Nothing is written to disk; members are
read into bounded memory buffers and handed back for one more pass of the
analyser.
"""

from __future__ import annotations

import bz2
import io
import lzma
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Callable

#: How many members a report lists, and how many are looked at in all.
MAX_MEMBERS = 500
MAX_SCANNED = 5000
MAX_TOTAL_UNCOMPRESSED = 128 * 1024 * 1024
MAX_MEMBER_SIZE = 32 * 1024 * 1024
#: Uncompressed-to-compressed ratio past which a container is treated as a bomb.
MAX_RATIO = 300

#: Damaged or hostile input makes the readers raise all of these.
_UNREADABLE = (zipfile.BadZipFile, tarfile.TarError, lzma.LZMAError, zlib.error, struct.error, EOFError, OSError,
               ValueError, RuntimeError, NotImplementedError)


def analyse(data: bytes, container: str) -> dict:
    try:
        if container == "zip":
            return _zip(data)
        if container in ("gzip", "bzip2", "xz"):
            return _single_stream(data, container)
        if container == "tar":
            return _tar(tarfile.open(fileobj=io.BytesIO(data)))
    except _UNREADABLE as exc:
        return {"container": container, "error": f"Could not read archive: {exc}"[:200], "members": []}
    return {"container": container, "members": [], "note": "container not recursed"}


def _report(container: str, found: list[tuple[str, int, dict, Callable[[], bytes]]], unseen: int) -> dict:
    """List what an archive holds, and take out what fits.

    The smallest files come out first. A loader is a few kilobytes, and
    whoever packs it beside a hundred megabytes of padding should not be able
    to spend the budget before its turn. A file that is refused costs nothing.
    """
    contents: dict[int, bytes] = {}
    total = 0
    for number, (_name, size, entry, read) in sorted(enumerate(found), key=lambda item: item[1][1]):
        if "note" in entry or entry.get("encrypted"):
            continue
        if size > MAX_MEMBER_SIZE or total + size > MAX_TOTAL_UNCOMPRESSED:
            entry["note"] = "over size budget; not extracted"
            continue
        try:
            contents[number] = read()
        except _UNREADABLE:
            entry["note"] = "could not extract"
            continue
        total += len(contents[number])
    result = {
        "container": container, "member_count": len(found) + unseen,
        "members": [{"name": name[:255], "size": size, **entry} for name, size, entry, _read in found[:MAX_MEMBERS]],
        "_extracted": [(found[number][0], contents[number]) for number in sorted(contents)],
    }
    missed = unseen + len(found) - len(contents)
    if missed:
        result["not_extracted"] = missed
    return result


def _zip(data: bytes) -> dict:
    found = []
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        infos = [info for info in archive.infolist() if not info.is_dir()]
        for info in infos[:MAX_SCANNED]:
            entry: dict = {"encrypted": bool(info.flag_bits & 0x1)}
            if info.compress_size and info.file_size / max(info.compress_size, 1) > MAX_RATIO:
                entry["note"] = "compression ratio exceeds bomb threshold; not extracted"

            def read(info=info) -> bytes:
                with archive.open(info) as handle:
                    return handle.read(MAX_MEMBER_SIZE)

            found.append((info.filename, info.file_size, entry, read))
        return _report("zip", found, max(0, len(infos) - MAX_SCANNED))


def _tar(archive: tarfile.TarFile) -> dict:
    found, unseen = [], 0
    with archive:
        try:
            for member in archive:
                if not member.isfile():
                    continue
                if len(found) >= MAX_SCANNED:
                    # Counted no further: every header read is kept in memory.
                    unseen = 1
                    break

                def read(member=member) -> bytes:
                    handle = archive.extractfile(member)
                    return handle.read(MAX_MEMBER_SIZE) if handle is not None else b""

                found.append((member.name, member.size, {}, read))
        except _UNREADABLE:
            # An upload that was cut off: what came before is whole.
            if not found:
                raise
        return _report("tar", found, unseen)


#: How much is asked of a decompressor at a time, and how much it is given.
_CHUNK = 1024 * 1024
_PIECE = 64 * 1024
MAX_STREAMS = 1000


_DECOMPRESSORS: dict[str, Callable] = {
    "gzip": lambda: zlib.decompressobj(wbits=31), "bzip2": bz2.BZ2Decompressor, "xz": lzma.LZMADecompressor}
#: How much of a stream that is too large is still looked at.
HEAD_OF_TOO_LARGE = 1024 * 1024


def _inflate(data: bytes, container: str) -> tuple[bytes, str]:
    """What a stream holds, up to the limit, and why there is not more of it.

    The decompressor produces one chunk at a time, so a few kilobytes that
    expand to gigabytes cost a megabyte beyond the limit, not the gigabytes.
    A stream that breaks off, as a cut upload does, gives what came before.
    """
    chunks: list[bytes] = []
    total, streams, position, waiting = 0, 1, 0, b""
    stream = _DECOMPRESSORS[container]()
    while True:
        if not waiting and (container == "gzip" or stream.needs_input):
            waiting = data[position:position + _PIECE]
            position += len(waiting)
            if not waiting:
                return b"".join(chunks), "the stream is cut off"
        try:
            chunk = stream.decompress(waiting, _CHUNK)
        except (OSError, EOFError, ValueError, lzma.LZMAError, zlib.error) as exc:
            return b"".join(chunks), str(exc)
        waiting = stream.unconsumed_tail if container == "gzip" else b""
        chunks.append(chunk)
        total += len(chunk)
        if total > MAX_TOTAL_UNCOMPRESSED:
            return b"".join(chunks)[:HEAD_OF_TOO_LARGE], "decompressed size exceeds budget"
        if stream.eof:
            # The standard tools read on into a second stream, if one follows.
            waiting = stream.unused_data.lstrip(b"\0")
            while not waiting and position < len(data):
                waiting = data[position:position + _PIECE].lstrip(b"\0")
                position += _PIECE
            if not waiting:
                return b"".join(chunks), ""
            streams += 1
            if streams > MAX_STREAMS:
                return b"".join(chunks), "too many streams in one file"
            stream = _DECOMPRESSORS[container]()


def _single_stream(data: bytes, container: str) -> dict:
    raw, trouble = _inflate(data, container)
    if not raw:
        return {"container": container, "error": f"Could not decompress: {trouble or 'it is empty'}"[:200], "members": []}
    # A .tar.gz decompresses to a tar; recurse so its members are listed.
    if raw[257:262] == b"ustar":
        result = _tar(tarfile.open(fileobj=io.BytesIO(raw)))
        result["container"] = f"{container}+tar"
    else:
        result = {
            "container": container, "member_count": 1,
            "members": [{"name": "(stream)", "size": len(raw)}],
            "_extracted": [("(decompressed)", raw)],
        }
    if trouble:
        result["error"] = f"Only partly read: {trouble}"[:200]
    return result


def summary(info: dict) -> str:
    if "error" in info and not info["members"]:
        return f"{info['container']} archive (unreadable)"
    return f"{info['container']} archive, {info.get('member_count', 0)} file(s)" + (", partly read" if "error" in info else "")
