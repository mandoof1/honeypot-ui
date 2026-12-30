"""Masking the secrets in captured text for whoever may not read them."""

from __future__ import annotations

import re

_REDACTED = "[REDACTED]"

#: A value: quoted, or a run of anything that does not end a shell word or a
#: form field.
_VALUE = r"""("[^"\n]*"|'[^'\n]*'|[^\s&;,"'|<>]+)"""

#: Words that make a name's value a secret, wherever they sit in the name:
#: AWS_SECRET_ACCESS_KEY, db_password and X-Auth-Token are all caught.
#: "pass" and "auth" must end there, so "passive" and "author" are not.
_SECRET_WORD = re.compile(
    r"(?i)passw(?:or)?d|passwd|passphrase|pwd|pass(?![a-z])|secret|token|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|credential|auth(?:orization)?(?![a-z])"
)

#: The left-hand side of name=value or name: value, as found in a shell
#: assignment, a query string, a form body or JSON ("password": "x"). The
#: name is taken whole and then tested, rather than searched for a secret
#: word by the pattern itself: that keeps the scan linear on a long unbroken
#: run such as a base64 blob.
_ASSIGNMENT_NAME = re.compile(
    r"""(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,64})["']?\s*[:=]\s*"""
)
_ASSIGNED_VALUE = re.compile(_VALUE)


def _redact_assignments(text: str) -> str:
    """Mask the value of every assignment whose name says it is a secret.

    Only the name is consumed while scanning, never the value: in
    ``http://host/?token=abc`` the first "assignment" is ``http:`` and its
    value runs to the end of the URL, and consuming that would step over the
    token inside it.
    """
    pieces = []
    position = 0
    for match in _ASSIGNMENT_NAME.finditer(text):
        if match.start() < position or not _SECRET_WORD.search(match.group(1)):
            continue
        value = _ASSIGNED_VALUE.match(text, match.end())
        if value is None:
            continue
        pieces.append(text[position:match.end()])
        pieces.append(_REDACTED)
        position = value.end()
    pieces.append(text[position:])
    return "".join(pieces)


_REDACTIONS = [
    # A private key, whole: header to footer.
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
            re.DOTALL,
        ),
        "[REDACTED PRIVATE KEY]",
    ),
    # Header lines that carry a credential, to the end of the line.
    (
        re.compile(
            r"(?i)\b(Proxy-Authorization|Authorization|Set-Cookie|Cookie|X-Api-Key|X-Auth-Token)\s*:[^\n]*"
        ),
        r"\1: " + _REDACTED,
    ),
    # A bearer or basic credential quoted outside a header line.
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 " + _REDACTED),
    # scheme://user:password@host
    (
        re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s/:@]+):[^\s/@]+@"),
        r"\1:" + _REDACTED + "@",
    ),
    # Long options: --password x, --token=x
    (
        re.compile(
            r"(?i)(--?(?:password|passwd|pass|pwd|token|secret|api-?key)(?:\s+|=))" + _VALUE
        ),
        r"\1" + _REDACTED,
    ),
    # sshpass -p secret
    (re.compile(r"(?i)\b(sshpass\s+-p\s*)" + _VALUE), r"\1" + _REDACTED),
    # mysql -uroot -psecret (the password is glued to the flag)
    (
        re.compile(r"(?i)\b((?:mysql|mysqldump|mysqladmin|mariadb)\b[^\n|;&]*?\s-p)([^\s|;&]+)"),
        r"\1" + _REDACTED,
    ),
    # curl -u user:password
    (re.compile(r"(?i)(\s(?:-u|--user)\s+[^\s:]+:)([^\s|;&]+)"), r"\1" + _REDACTED),
    # echo user:password | chpasswd
    (
        re.compile(
            r"""(?i)(\becho\s+["']?[A-Za-z0-9_.-]+:)([^"'\s|]+)(["']?\s*\|\s*(?:sudo\s+)?chpasswd)"""
        ),
        r"\1" + _REDACTED + r"\3",
    ),
    # chpasswd <<< user:password, and the same out of a heredoc's first line
    (re.compile(r"""(?i)(\bchpasswd\b[^\n|;&]{0,40}<<<\s*["']?[A-Za-z0-9_.-]+:)([^"'\s|;&]+)"""), r"\1" + _REDACTED),
    # echo -e "password\npassword" | passwd user
    (
        re.compile(r"""(?i)(\b(?:echo|printf)\s+(?:-\w+\s+)?)("[^"]{1,200}"|'[^']{1,200}'|[^\s|;&]{1,200})(\s*\|\s*(?:sudo\s+(?:-S\s+)?)?passwd\b)"""),
        r"\1" + _REDACTED + r"\3",
    ),
    # echo password | sudo -S command
    (
        re.compile(r"""(?i)(\becho\s+)("[^"\n]{1,200}"|'[^'\n]{1,200}'|[^\s|;&]{1,200})(\s*\|\s*sudo\s+(?:-\w+\s+)*-S\b)"""),
        r"\1" + _REDACTED + r"\3",
    ),
]


def redact(value):
    """Mask the secrets in captured text before a non-administrator sees it.

    Captured activity is full of credentials: the ones attackers try, and the
    ones they bring with them. The first version masked ``password=...`` and
    an Authorization header and nothing else, so a quoted JSON password, a
    ``pass=`` form field, ``mysql -psecret``, a URL with a password in it or
    a pasted private key went into an analyst's report as typed.

    This is pattern matching and will not catch everything; the original is
    in the administrator's export and the audited credentials view.
    """
    text = str(value)
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return _redact_assignments(text)
