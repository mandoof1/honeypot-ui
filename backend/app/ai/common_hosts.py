"""Sites that a session may name without their being anybody's infrastructure.

Loaders fetch ``google.com`` to see whether there is a way out, and ask
``ifconfig.me`` for their own address. Stored as a control server, such a name
reaches a blocklist. A file on GitHub or Pastebin is an indicator; GitHub is
not.
"""

from __future__ import annotations

import ipaddress

#: Nothing on these is the attacker's.
_SERVICES = frozenset("""
google.com google.co.uk google.de google.fr google.ae gstatic.com googleapis.com youtube.com bing.com yahoo.com baidu.com yandex.ru
duckduckgo.com qq.com wikipedia.org microsoft.com windowsupdate.com msftconnecttest.com apple.com cloudflare.com amazon.com
facebook.com twitter.com x.com iana.org httpbin.org speedtest.net
ubuntu.com debian.org canonical.com centos.org fedoraproject.org redhat.com alpinelinux.org archlinux.org kernel.org gnu.org
python.org pypi.org pythonhosted.org npmjs.org npmjs.com nodejs.org golang.org go.dev rust-lang.org php.net nginx.org apache.org
docker.com docker.io mysql.com postgresql.org letsencrypt.org ntp.org launchpad.net
ifconfig.me ifconfig.co ifconfig.io ipinfo.io ipify.org icanhazip.com ip-api.com ipapi.co checkip.amazonaws.com checkip.dyndns.org
myip.com ident.me ipecho.net api.myip.la wtfismyip.com whatismyip.com
""".split())

#: Anybody may put a file on these: the address of the file counts, the
#: name of the site does not.
_HOSTING = frozenset("""
github.com githubusercontent.com github.io gitlab.com gitlab.io bitbucket.org sourceforge.net codeberg.org gitee.com
pastebin.com paste.ee hastebin.com ghostbin.com termbin.com transfer.sh file.io 0x0.st catbox.moe anonfiles.com gofile.io
dropbox.com dropboxusercontent.com drive.google.com docs.google.com sites.google.com storage.googleapis.com firebasestorage.googleapis.com
onedrive.live.com discordapp.com discord.com telegram.org t.me amazonaws.com cloudfront.net azureedge.net blob.core.windows.net
netlify.app vercel.app herokuapp.com workers.dev pages.dev ngrok.io ngrok-free.app trycloudflare.com raw.github.com
""".split())

#: These names alone, and not what somebody put below them.
_PLACEHOLDERS = frozenset(f"{www}example.{top}" for www in ("", "www.") for top in ("com", "org", "net"))

_RESOLVERS = frozenset(("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "208.67.222.222", "208.67.220.220", "114.114.114.114",
                        "2606:4700:4700::1111", "2001:4860:4860::8888"))


def _under(host: str, names: frozenset[str]) -> bool:
    parts = host.split(".")
    return any(".".join(parts[start:]) in names for start in range(len(parts)))


def is_hosting(host: object) -> bool:
    """Whether anybody can put a file there."""
    return _under(str(host or "").strip("[]. ").lower(), _HOSTING)


def is_service(host: object) -> bool:
    """Whether a name or address belongs to somebody everybody talks to."""
    name = str(host or "").strip("[]. ").lower()
    try:
        return str(ipaddress.ip_address(name)) in _RESOLVERS
    except ValueError:
        return name in _PLACEHOLDERS or not _under(name, _HOSTING) and _under(name, _SERVICES)
