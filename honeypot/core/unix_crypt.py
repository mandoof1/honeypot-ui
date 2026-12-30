"""crypt(3)'s ``$1$``, ``$5$`` and ``$6$``, for the hashes a visitor can check.

``openssl passwd -6`` and the ``/etc/shadow`` line that ``chpasswd`` leaves
are both verifiable by anyone who knows the password, so they have to be
right. Python's own ``crypt`` module is gone from 3.13.
"""

from __future__ import annotations

import hashlib

ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
#: Bytes of a password that count; the time taken grows with it.
MAX_KEY = 256
ROUNDS = 5000

_ORDER_512 = [(0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4), (47, 5, 26), (6, 27, 48), (28, 49, 7),
              (50, 8, 29), (9, 30, 51), (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13), (56, 14, 35),
              (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19), (62, 20, 41)]
_ORDER_256 = [(0, 10, 20), (21, 1, 11), (12, 22, 2), (3, 13, 23), (24, 4, 14), (15, 25, 5), (6, 16, 26), (27, 7, 17),
              (18, 28, 8), (9, 19, 29)]
_ORDER_MD5 = [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)]


def _letters(value: int, count: int) -> str:
    return "".join(ALPHABET[value >> 6 * i & 63] for i in range(count))


def _triples(digest: bytes, order: list[tuple[int, int, int]]) -> str:
    return "".join(_letters(digest[a] << 16 | digest[b] << 8 | digest[c], 4) for a, b, c in order)


def _sha(password: str, salt: str, kind: str) -> str:
    make = hashlib.sha512 if kind == "6" else hashlib.sha256
    key, seasoning = password.encode("utf-8", "surrogateescape")[:MAX_KEY], salt.encode("utf-8", "replace")[:16]

    def stretch(block: bytes, length: int) -> bytes:
        return (block * (length // len(block) + 1))[:length]

    other = make(key + seasoning + key).digest()
    first = make(key + seasoning + stretch(other, len(key)))
    count = len(key)
    while count:
        first.update(other if count & 1 else key)
        count >>= 1
    digest = first.digest()
    p = stretch(make(key * len(key)).digest(), len(key))
    s = stretch(make(seasoning * (16 + digest[0])).digest(), len(seasoning))
    for i in range(ROUNDS):
        digest = make((p if i & 1 else digest) + (s if i % 3 else b"") + (p if i % 7 else b"")
                      + (digest if i & 1 else p)).digest()
    if kind == "6":
        text = _triples(digest, _ORDER_512) + _letters(digest[63], 2)
    else:
        text = _triples(digest, _ORDER_256) + _letters(digest[31] << 8 | digest[30], 3)
    return f"${kind}${seasoning.decode('utf-8', 'replace')}${text}"


def _md5(password: str, salt: str, tag: str) -> str:
    key, seasoning = password.encode("utf-8", "surrogateescape")[:MAX_KEY], salt.encode("utf-8", "replace")[:8]
    other = hashlib.md5(key + seasoning + key).digest()
    first = hashlib.md5(key + f"${tag}$".encode() + seasoning + (other * (len(key) // 16 + 1))[:len(key)])
    count = len(key)
    while count:
        first.update(b"\0" if count & 1 else key[:1])
        count >>= 1
    digest = first.digest()
    for i in range(1000):
        digest = hashlib.md5((key if i & 1 else digest) + (seasoning if i % 3 else b"") + (key if i % 7 else b"")
                             + (digest if i & 1 else key)).digest()
    return f"${tag}${seasoning.decode('utf-8', 'replace')}${_triples(digest, _ORDER_MD5)}{_letters(digest[11], 2)}"


def crypt(password: str, salt: str, kind: str = "6") -> str:
    """The hash of ``password``; ``kind`` is 1, 5, 6 or apr1."""
    return _md5(password, salt, kind) if kind in ("1", "apr1") else _sha(password, salt, kind)


def matches(password: str, hashed: str) -> bool:
    """Whether a shadow entry is that password's."""
    parts = hashed.split("$")
    return len(parts) == 4 and parts[1] in ("1", "5", "6") and crypt(password, parts[2], parts[1]) == hashed
