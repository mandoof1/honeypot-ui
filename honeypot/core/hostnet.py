"""Where a connection from this host would get to.

Nothing is ever connected. But a visitor can ask the same question in many
ways — ``nc -z``, ``/dev/tcp``, ``ssh``, ``ping``, Python's ``socket`` — and
the answers have to agree with each other and with what ``ss`` lists.
"""

from __future__ import annotations

import ipaddress
from typing import NamedTuple, Optional

from honeypot.core import dropper, hostfacts, known_sites
from honeypot.core.identity import HostIdentity

OPEN, REFUSED, SILENT, NO_HOST, NO_NAME = "open", "ECONNREFUSED", "ETIMEDOUT", "EHOSTUNREACH", "gaierror"

MESSAGES = {REFUSED: "Connection refused", SILENT: "Connection timed out", NO_HOST: "No route to host",
            NO_NAME: "Name or service not known"}
#: Seconds each answer takes to arrive, as far as a visitor is made to wait.
WAITS = {OPEN: 0.0, REFUSED: 0.0, SILENT: 20.0, NO_HOST: 3.0, NO_NAME: 0.1}


class Reached(NamedTuple):
    outcome: str
    address: str = ""
    #: What listens there, when it is this host.
    program: str = ""
    itself: bool = False


def address_of(identity: HostIdentity, host: str, hosts: str = "") -> Optional[str]:
    """The IPv4 or IPv6 address a name or address stands for.

    ``hosts`` is ``/etc/hosts`` as the visitor has left it.
    """
    host = host.strip("[]").rstrip(".")
    for entry in hosts.splitlines()[:2000]:
        fields = entry.split("#", 1)[0].split()
        if host and host in fields[1:]:
            try:
                return str(ipaddress.ip_address(fields[0]))
            except ValueError:
                continue
    if host in ("localhost", "ip4-localhost") or host == "":
        return "127.0.0.1"
    if host in ("ip6-localhost", "ip6-loopback"):
        return "::1"
    if host.lower() in (identity.hostname.lower(), identity.hostname.split(".")[0].lower()):
        return "127.0.1.1"
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if host.replace(".", "").isdecimal() and host:
        # inet_aton's short forms: 127.1 and 2130706433.
        parts = [int(p) for p in host.split(".") if p]
        if len(parts) <= 4 and all(p < 256 for p in parts[:-1]) and parts and parts[-1] < 256 ** (5 - len(parts)):
            value = sum(p << 8 * (3 - i) for i, p in enumerate(parts[:-1])) + parts[-1]
            return str(ipaddress.ip_address(value))
        return None
    return dropper.resolved_address(host, identity.seed) if dropper.may_resolve(host) else None


def is_itself(identity: HostIdentity, address: str) -> bool:
    found = ipaddress.ip_address(address)
    return found.is_loopback or found.is_unspecified or address == identity.ip


def reach(identity: HostIdentity, host: str, port: Optional[int] = None, udp: bool = False, hosts: str = "",
          listeners: Optional[list[hostfacts.Listener]] = None) -> Reached:
    """What happens to a connection to ``host``; without a port, to a ping."""
    address = address_of(identity, host, hosts)
    if address is None:
        return Reached(NO_NAME)
    found = ipaddress.ip_address(address)
    if is_itself(identity, address):
        if port is None:
            return Reached(OPEN, address, itself=True)
        for listener in hostfacts.listeners(identity) if listeners is None else listeners:
            bound = listener.address
            if listener.port == port and (listener.proto == "udp") == udp and (
                    bound in ("0.0.0.0", "::", "*") or bound == address or found.is_unspecified and bound.startswith("127.")):
                return Reached(OPEN, address, listener.program, True)
        return Reached(REFUSED, address, itself=True)
    if address == identity.gateway:
        return Reached(OPEN if port is None else REFUSED, address)
    if found.version == 6:
        return Reached("ENETUNREACH", address)
    if found in ipaddress.ip_network(f"{identity.ip}/24", strict=False):
        return Reached(NO_HOST, address)
    if port is None and found.is_global and not found.is_multicast:
        return Reached(OPEN, address)
    if port is not None and known_sites.accepts(address, port, udp):
        return Reached(OPEN, address)
    return Reached(SILENT, address)


MESSAGES["ENETUNREACH"] = "Network is unreachable"
WAITS["ENETUNREACH"] = 0.0
