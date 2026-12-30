"""The handful of outside sites a visitor tries to see whether there is a network.

Nothing is fetched and nothing looked up. ``ping google.com``, ``curl
example.com`` and ``wget http://google.com`` are asked because everybody
knows what comes back, so these answers are written down: an address the name
really had, where the site sends a plain request on to, and the page where it
is short and well known. The rest of a page anybody would have to read to
tell apart is left out: the big sites answer with their opening lines.

Any other address answers as a small server nobody has set up, or as a small
site of that name. It is one of a few, and always the same one.
"""

from __future__ import annotations

import html
import random
import re
from datetime import datetime, timezone
from typing import Optional

_ADDRESSES = {
    "google.com": "142.250.185.78", "www.google.com": "142.250.185.68", "github.com": "140.82.121.4", "api.github.com": "140.82.121.6",
    "raw.githubusercontent.com": "185.199.108.133", "gist.githubusercontent.com": "185.199.108.133", "objects.githubusercontent.com": "185.199.108.133",
    "codeload.github.com": "140.82.121.9", "example.com": "93.184.216.34", "www.example.com": "93.184.216.34", "example.org": "93.184.216.34",
    "cloudflare.com": "104.16.132.229", "www.cloudflare.com": "104.16.124.96", "one.one.one.one": "1.1.1.1", "dns.google": "8.8.8.8",
    "facebook.com": "157.240.20.35", "www.facebook.com": "157.240.20.35", "baidu.com": "39.156.66.10", "www.baidu.com": "103.235.46.40",
    "bing.com": "204.79.197.200", "www.bing.com": "204.79.197.200", "yahoo.com": "98.137.11.163", "amazon.com": "205.251.242.103",
    "microsoft.com": "20.112.250.133", "pastebin.com": "172.67.19.24", "archive.ubuntu.com": "185.125.190.36", "security.ubuntu.com": "185.125.190.39",
    "ubuntu.com": "185.125.190.29", "pypi.org": "151.101.0.223", "files.pythonhosted.org": "151.101.0.223", "registry.npmjs.org": "104.16.24.34",
    "kernel.org": "139.178.84.217", "ntp.ubuntu.com": "185.125.190.56", "pool.supportxmr.com": "104.243.33.118", "transfer.sh": "144.76.136.153",
}
#: Where a plain request for the front page is sent.
_MOVED = {
    "google.com": "http://www.google.com/", "github.com": "https://github.com/", "cloudflare.com": "https://www.cloudflare.com/",
    "www.cloudflare.com": "https://www.cloudflare.com/", "facebook.com": "https://facebook.com/", "www.facebook.com": "https://www.facebook.com/",
    "bing.com": "https://www.bing.com/", "www.bing.com": "https://www.bing.com/", "yahoo.com": "https://yahoo.com/", "amazon.com": "https://amazon.com/",
    "microsoft.com": "https://www.microsoft.com/", "pastebin.com": "https://pastebin.com/", "ubuntu.com": "https://ubuntu.com/", "pypi.org": "https://pypi.org/",
    "kernel.org": "https://www.kernel.org/"}
_SERVERS = {"google": "gws", "github": "GitHub.com", "cloudflare": "cloudflare", "pastebin": "cloudflare", "facebook": "proxygen-bolt", "amazon": "Server",
            "ubuntu": "nginx", "kernel": "nginx", "pypi": "nginx"}
_EXAMPLE = """<!doctype html>
<html>
<head>
    <title>Example Domain</title>

    <meta charset="utf-8" />
    <meta http-equiv="Content-type" content="text/html; charset=utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <style type="text/css">
    body {
        background-color: #f0f0f2;
        margin: 0;
        padding: 0;
        font-family: -apple-system, system-ui, BlinkMacSystemFont, "Segoe UI", "Open Sans", "Helvetica Neue", Helvetica, Arial, sans-serif;
        
    }
    div {
        width: 600px;
        margin: 5em auto;
        padding: 2em;
        background-color: #fdfdff;
        border-radius: 0.5em;
        box-shadow: 2px 3px 7px 2px rgba(0,0,0,0.02);
    }
    a:link, a:visited {
        color: #38488f;
        text-decoration: none;
    }
    @media (max-width: 700px) {
        div {
            margin: 0 auto;
            width: auto;
        }
    }
    </style>    
</head>

<body>
<div>
    <h1>Example Domain</h1>
    <p>This domain is for use in illustrative examples in documents. You may use this
    domain in literature without prior coordination or asking for permission.</p>
    <p><a href="https://www.iana.org/domains/example">More information...</a></p>
</div>
</body>
</html>
"""
_GOOGLE = ('<!doctype html><html itemscope="" itemtype="http://schema.org/WebPage" lang="en"><head><meta content="Search the world\'s information, '
           "including webpages, images, videos and more. Google has many special features to help you find exactly what you're looking for.\" "
           'name="description"><meta content="noodp, " name="robots"><meta content="text/html; charset=UTF-8" http-equiv="Content-Type">'
           '<meta content="/images/branding/googleg/1x/googleg_standard_color_128dp.png" itemprop="image"><title>Google</title></head>'
           '<body bgcolor="#fff"></body></html>')
_APACHE = "<html><body><h1>It works!</h1></body></html>\n"


def address(host: str) -> Optional[str]:
    return _ADDRESSES.get(host.rstrip(".").lower())


def accepts(address: str, port: int, udp: bool = False) -> bool:
    """Whether a well-known address takes a connection to ``port``."""
    resolvers = ("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9")
    if address in resolvers:
        return port == 53 or not udp and port in ((443, 853) if address.startswith("8.") else (80, 443, 853))
    return not udp and port in (80, 443) and address in _ADDRESSES.values()


def answer(scheme: str, host: str, path: str) -> Optional[tuple[str, list[str], bytes]]:
    """Status, headers and body of a well-known site's front page, or None."""
    host = host.rstrip(".").lower()
    if host not in _ADDRESSES or path not in ("", "/"):
        return None
    name = next((part for part in _SERVERS if part in host), "")
    server = f"Server: {_SERVERS.get(name, 'nginx')}"
    now = f"Date: {datetime.now(timezone.utc):%a, %d %b %Y %H:%M:%S} GMT"
    target = _MOVED.get(host)
    if target and not (scheme == "https" and target == f"https://{host}/"):
        body = b""
        if name == "google":
            target = target if scheme == "http" else target.replace("http:", "https:")
            body = ('<HTML><HEAD><meta http-equiv="content-type" content="text/html;charset=utf-8">\n<TITLE>301 Moved</TITLE></HEAD><BODY>\n'
                    f'<H1>301 Moved</H1>\nThe document has moved\n<A HREF="{target}">here</A>.\r\n</BODY></HTML>\r\n').encode()
            return "301 Moved Permanently", [
                f"Location: {target}", "Content-Type: text/html; charset=UTF-8", now, "Cache-Control: public, max-age=2592000", server,
                f"Content-Length: {len(body)}", "X-XSS-Protection: 0", "X-Frame-Options: SAMEORIGIN"], body
        return "301 Moved Permanently", [now, "Content-Length: 0", f"Location: {target}", "Connection: keep-alive", server], body
    if host in ("example.com", "www.example.com", "example.org"):
        body = _EXAMPLE.encode()
        return "200 OK", ["Accept-Ranges: bytes", "Age: 304812", "Cache-Control: max-age=604800", "Content-Type: text/html; charset=UTF-8", now,
                          'Etag: "3147526947"', "Last-Modified: Thu, 17 Oct 2019 07:18:26 GMT", "Server: ECAcc (dcb/7F3B)", "Vary: Accept-Encoding",
                          "X-Cache: HIT", f"Content-Length: {len(body)}"], body
    if name == "google":
        body = _GOOGLE.encode()
        return "200 OK", [now, "Expires: -1", "Cache-Control: private, max-age=0", "Content-Type: text/html; charset=ISO-8859-1", server,
                          "X-XSS-Protection: 0", "X-Frame-Options: SAMEORIGIN", "Accept-Ranges: none", "Vary: Accept-Encoding"], body
    title = html.escape(host.removeprefix("www.").split(".")[0].capitalize())
    body = f'<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<title>{title}</title>\n</head>\n<body></body>\n</html>\n'.encode("utf-8", "surrogateescape")
    return "200 OK", [now, "Content-Type: text/html; charset=utf-8", "Connection: keep-alive", server, f"Content-Length: {len(body)}"], body


def is_nginx(seed: int, host: str) -> bool:
    """Which of the two servers a made-up site runs."""
    return random.Random(f"{seed}:server:{host}".encode("utf-8", "surrogateescape")).random() < .5


def page(seed: int, host: str, path: str, welcome: str) -> bytes:
    """The page of an address nobody here knows."""
    rng = random.Random(f"{seed}:page:{host}".encode("utf-8", "surrogateescape"))
    numeric = re.fullmatch(r"[\d.]+|\[?[0-9a-fA-F:]+\]?", host) is not None
    if numeric or rng.random() < .25:
        if path in ("", "/") or path.endswith(("index.html", "index.htm")):
            return (welcome if is_nginx(seed, host) else _APACHE).encode("utf-8", "surrogateescape")
    name = html.escape((host.removeprefix("www.").split(".")[0] if not numeric else "index").replace("-", " ").title()[:60])
    kind, year = rng.choice(("Home", "Welcome", "Official site", "Start")), rng.randint(2018, 2025)
    stylesheet = rng.choice(("/css/style.css", "/assets/main.css", "/static/site.css"))
    intro = rng.choice(("We are updating our website. Please check back soon.", "Thank you for visiting. For enquiries please contact us by e-mail.",
                        "This site is currently being rebuilt.", "News and information will be published here."))
    return (f'<!DOCTYPE html>\n<html lang="en">\n<head>\n  <meta charset="utf-8">\n  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f"  <title>{name} - {kind}</title>\n  <link rel=\"stylesheet\" href=\"{stylesheet}\">\n</head>\n<body>\n  <header><h1>{name}</h1></header>\n"
            f"  <main>\n    <p>{intro}</p>\n  </main>\n  <footer>&copy; {year} {name}</footer>\n</body>\n</html>\n").encode("utf-8", "surrogateescape")
