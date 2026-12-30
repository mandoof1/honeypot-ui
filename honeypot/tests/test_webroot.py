"""The web root, ``curl localhost`` and the site from outside are one thing
(honeypot/core/webroot.py), and files are sent the way the claimed server
sends them."""

import asyncio
import gzip

import pytest

from honeypot.core import webroot
from honeypot.core.identity import get_identity
from honeypot.core.returning import returning
from honeypot.core.shell_state import shell_states
from honeypot.core.webroot import ROOT
from honeypot.tests.test_http_fingerprint import APACHE, NGINX, _one_response, decoy  # noqa: F401 - fixture
from honeypot.tests.test_shell_hardening import _deployment, run  # noqa: F401 - fixture

HOST = b"Host: www\r\n"


@pytest.fixture
def shell():
    """A shell of 127.0.0.1, whose requests from outside come from there too."""
    session = "webroot"
    state = shell_states.get(session)
    state.username, state.client_ip, state.place = "root", "127.0.0.1", "127.0.0.1"
    yield session
    shell_states.drop(session)
    returning.reset()
    webroot.forget()


async def _said(session, line):
    text, _data = await run(session, line)
    return text


async def _get(port, path, *headers, method="GET"):
    lines = "".join(h + "\r\n" for h in headers).encode()
    status, _names, values, body = await _one_response(port, f"{method} {path} HTTP/1.1\r\n".encode() + HOST + lines + b"\r\n")
    return int(status.split()[1]), values, body


@pytest.fixture(params=[APACHE, NGINX], ids=["apache", "nginx"])
async def site(request, decoy):  # noqa: F811
    return await decoy(request.param)


async def test_every_file_of_the_site_is_in_the_web_root(site, shell):
    listed = (await _said(shell, f"ls -A {ROOT}")).split()
    assert {"robots.txt", "config.php", "wp-config.php", ".env", "sitemap.xml"} < set(listed)
    for name in listed:
        inside = await _said(shell, f"cat {ROOT}/{name}")
        status, values, body = await _get(site, "/" + name)
        assert status == 200 and body.decode() == inside, name
        assert (await _said(shell, f"stat -c %s {ROOT}/{name}")).strip() == values["content-length"]


async def test_the_configuration_says_where_the_other_pages_come_from(site, shell):
    text = await _said(shell, "cat /etc/nginx/sites-enabled/default /etc/apache2/sites-enabled/000-default.conf 2>/dev/null")
    assert webroot.application(get_identity()) in text
    assert not webroot.application(get_identity()).startswith(get_identity().ip + ":")


async def test_what_is_written_there_is_served(site, shell):
    await _said(shell, f"echo owned > {ROOT}/index.html; mkdir {ROOT}/x; echo '<?php system($_GET[0]); ?>' > {ROOT}/x/s.php")
    for path, there in (("/", "owned\n"), ("/index.html", "owned\n"), ("/x/s.php?0=id", "<?php system($_GET[0]); ?>\n")):
        status, _values, body = await _get(site, path)
        assert (status, body.decode()) == (200, there)
        assert await _said(shell, f"curl -s 'localhost{path}'") == there


async def test_what_is_removed_or_unreadable_is_not(site, shell):
    await _said(shell, f"rm {ROOT}/robots.txt; echo x > {ROOT}/private; chmod 600 {ROOT}/private; ln -s /etc/shadow {ROOT}/s")
    assert [(await _get(site, path))[0] for path in ("/robots.txt", "/private", "/s", "/wp-login.php")] == [404, 403, 403, 200]


async def test_a_directory(site, shell):
    await _said(shell, f"mkdir {ROOT}/up; echo abc > {ROOT}/up/a.txt; echo x > {ROOT}/up/.hidden")
    status, values, _body = await _get(site, "/up")
    assert (status, values["location"]) == (301, "http://www/up/")
    status, _values, body = await _get(site, "/up/")
    if get_identity().http_family == "nginx":
        assert status == 403
    else:
        assert status == 200 and b"<title>Index of /up</title>" in body and b'<a href="a.txt">a.txt</a>' in body and b"hidden" not in body


async def test_nobody_else_sees_it(site, shell):
    await _said(shell, f"echo owned > {ROOT}/index.html")
    assert webroot.changed("198.51.100.9", "/") is None and webroot.changed("127.0.0.1", "/").content == b"owned\n"


@pytest.mark.parametrize("path", ["/../../../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd", "/..%2f..%2fetc%2fpasswd", "/\x00", "/" + "a/" * 2000])
async def test_no_path_leads_out_of_the_web_root(shell, path):
    await _said(shell, f"echo x > {ROOT}/x")
    found = webroot.changed("127.0.0.1", path)
    assert found is None or found.kind != "file"


async def test_requests_are_in_the_log(site, shell):
    await _get(site, '/wp-login.php?a="b"', "User-Agent: probe/1.0", "Referer: http://x/")
    await _said(shell, "curl -s localhost/nothing")
    name = "nginx" if get_identity().http_family == "nginx" else "apache2"
    lines = (await _said(shell, f"tail -2 /var/log/{name}/access.log")).splitlines()
    quoted = "\\x22b\\x22" if name == "nginx" else '\\"b\\"'
    assert f'"GET /wp-login.php?a={quoted} HTTP/1.1" 200 ' in lines[0] and lines[0].endswith('"http://x/" "probe/1.0"')
    assert '"GET /nothing HTTP/1.1" 404 ' in lines[1] and lines[1].endswith('"-" "curl/7.68.0"')
    size = await _said(shell, f"stat -c %s /var/log/{name}/access.log; wc -c < /var/log/{name}/access.log")
    assert len(set(size.split())) == 1


async def test_a_flood_of_requests_does_not_grow_the_log():
    for number in range(webroot.MAX_ADDRESSES + 50):
        webroot.note(f"10.0.{number // 256}.{number % 256}", "x")
    for _ in range(webroot.MAX_LINES + 50):
        webroot.note("10.0.4.1", "y" * 9000)
    try:
        assert len(webroot._asked) == webroot.MAX_ADDRESSES and len(webroot._asked["10.0.4.1"]) == webroot.MAX_LINES
        assert max(len(line) for _when, line in webroot._asked["10.0.4.1"]) == webroot.MAX_LINE
    finally:
        webroot.forget()


# -- parts, and compression ----------------------------------------------------

async def test_a_part_of_a_file(site):
    _status, _values, whole = await _get(site, "/")
    size = len(whole)
    for asked, expected in (("0-9", whole[:10]), (f"{size - 5}-", whole[-5:]), ("-7", whole[-7:]), (f"10-{size * 9}", whole[10:])):
        status, values, body = await _get(site, "/", f"Range: bytes={asked}")
        begin = whole.index(expected) if len(expected) > 20 else size - len(expected) if asked != "0-9" else 0
        assert (status, body) == (206, expected) and values["content-range"] == f"bytes {begin}-{begin + len(expected) - 1}/{size}"
    status, values, _body = await _get(site, "/", f"Range: bytes={size}-")
    assert (status, values["content-range"]) == (416, f"bytes */{size}")
    status, values, body = await _get(site, "/", "Range: bytes=0-1,4-5")
    assert status == 206 and values["content-type"].startswith("multipart/byteranges; boundary=") and body.count(b"Content-Range: bytes ") == 2
    assert (await _get(site, "/", "Range: bytes=0-1", 'If-Range: "other"'))[0] == 200


async def _raw(port, request):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(request)
    try:
        return await asyncio.wait_for(reader.read(), 5)
    finally:
        writer.close()


async def test_a_page_is_compressed_for_who_accepts_it(site):
    plain = (await _get(site, "/"))[2]
    raw = await _raw(site, b"GET / HTTP/1.1\r\n" + HOST + b"Accept-Encoding: gzip, deflate\r\nConnection: close\r\n\r\n")
    head, _blank, body = raw.partition(b"\r\n\r\n")
    assert b"\r\nContent-Encoding: gzip" in head
    if get_identity().http_family == "nginx":
        assert b"Transfer-Encoding: chunked" in head and b'ETag: W/"' in head and b"Accept-Ranges" not in head and b"Vary" not in head
        size, _newline, rest = body.partition(b"\r\n")
        body = rest[:int(size, 16)]
    else:
        assert b'-gzip"' in head and b"Vary: Accept-Encoding" in head and f"Content-Length: {len(body)}".encode() in head
    assert gzip.decompress(body) == plain


async def test_and_not_for_who_does_not(site):
    for headers in ([], ["Accept-Encoding: identity"], ["Accept-Encoding: gzip;q=0"]):
        assert "content-encoding" not in (await _get(site, "/", *headers))[1]
    raw = await _raw(site, b"HEAD / HTTP/1.1\r\n" + HOST + b"Accept-Encoding: gzip\r\nConnection: close\r\n\r\n")
    assert raw.endswith(b"\r\n\r\n") and b"Content-Encoding" not in raw
