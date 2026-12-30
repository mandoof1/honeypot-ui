"""Two engines that show one host: the shells in one, the website in the other."""

import json
import os
import time

import pytest

from honeypot.core import hostfacts, twin, webroot
from honeypot.core.config import EmulationProtocol, config
from honeypot.core.identity import get_identity
from honeypot.core.returning import returning
from honeypot.tests.test_returning import _do
from honeypot.tests.test_ssh_terminal import _env, ingested, ssh  # noqa: F401 - fixtures

SHELLS = [EmulationProtocol.SSH, EmulationProtocol.FTP, EmulationProtocol.TELNET]
WEB = [EmulationProtocol.HTTP, EmulationProtocol.HTTPS]
ADDRESS = "127.0.0.1"


@pytest.fixture
def engine(monkeypatch, tmp_path):
    """Be one engine or the other; neither has what the other holds in memory."""
    monkeypatch.setattr(config, "shared_dir", str(tmp_path))
    monkeypatch.setattr(config, "host_protocols", [*SHELLS, *WEB])
    held = {}

    def become(protocols):
        for store, name in ((returning, "_machines"), (webroot, "_asked"), (twin, "_told"), (twin, "_read")):
            mine = held.setdefault((tuple(protocols), name), type(getattr(store, name))())
            monkeypatch.setattr(store, name, mine)
        monkeypatch.setattr(config, "enabled_protocols", protocols)

    become(WEB)
    twin.begin()
    become(SHELLS)
    twin.begin()
    yield become
    returning.reset()
    webroot.forget()


async def _typed(engine, *lines):
    engine(SHELLS)
    said = await _do(*lines)
    engine(WEB)
    return said


async def test_a_page_written_in_the_shell_is_on_the_website(ssh, engine):  # noqa: F811
    await _typed(engine, "echo mine > /var/www/html/x.txt")
    theirs = webroot.changed(ADDRESS, "/x.txt")
    assert theirs is not None and theirs.kind == "file" and theirs.content == b"mine\n"
    assert webroot.changed("203.0.113.78", "/x.txt") is None
    await _typed(engine, "chmod 600 /var/www/html/x.txt")
    assert webroot.changed(ADDRESS, "/x.txt").kind == "forbidden"
    await _typed(engine, "rm /var/www/html/x.txt")
    assert webroot.changed(ADDRESS, "/x.txt") is None


async def test_a_request_is_in_the_log_the_shell_shows(ssh, engine):  # noqa: F811
    engine(WEB)
    webroot.note(ADDRESS, webroot.log_line(ADDRESS, hostfacts.time.time(), "GET /probe HTTP/1.1", 404, 1))
    said = await _typed(engine, f"grep -c /probe /var/log/{'nginx' if get_identity().http_family == 'nginx' else 'apache2'}/access.log")
    assert said.strip() == "1"


def test_the_shell_shows_what_the_other_engine_serves(engine, monkeypatch):
    engine(SHELLS)
    ports = {listener.port for listener in hostfacts.listeners(get_identity())}
    assert {22, 21, 23, 80, 443} <= ports
    monkeypatch.setattr(config, "host_protocols", [])
    assert 80 not in {listener.port for listener in hostfacts.listeners(get_identity())}


@pytest.mark.parametrize("text", [
    b"", b"[]", b"{", b"[" * 100_000, b'{"files": {"/var/www/x": {"name": 5, "size": "a"}}}',
    b'{"files": 1, "attributes": {}, "dirs": [], "removed": [], "dir_times": {}, "contents": {}}',
    b'{"files": {}, "attributes": {}, "dirs": [], "removed": [], "dir_times": {}, "contents": {"/var/www/a": "%%%"}}',
])
def test_what_the_other_engine_writes_is_not_trusted(engine, text):
    engine(WEB)
    with open(twin._path("site", ADDRESS), "wb") as file:
        file.write(text)
    assert twin.machine(ADDRESS) is None and webroot.changed(ADDRESS, "/x") is None


@pytest.mark.parametrize("change", [
    {"dir_times": {"/var/www/html": float("nan")}}, {"dir_times": {"/var/www/html": 1e999}}, {"dir_times": {"/var/www/html": -1}},
    {"files": {"/var/www/html/x": {"name": "x", "size": -1}}}, {"files": {"/var/www/html/x": {"name": "x", "size": 10 ** 400}}},
    {"files": {"/var/www/html/x": {"name": "x", "size": 1, "created_at": float("inf")}}},
    {"attributes": {"/var/www/html/x": {"mtime": float("nan")}}}, {"attributes": {"/var/www/html/x": {"mode": -5}}},
])
def test_numbers_nothing_can_be_made_of_are_refused(engine, change):
    engine(WEB)
    with open(twin._path("site", ADDRESS), "w") as file:
        json.dump({"files": {}, "attributes": {}, "dirs": [], "removed": [], "dir_times": {}, "contents": {}, **change}, file)
    assert twin.machine(ADDRESS) is None


def test_a_link_or_a_pipe_in_place_of_a_file_is_not_opened(engine, tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("[1.0, \"not for the other side\"]\n")
    engine(SHELLS)
    path = twin._path("asked", ADDRESS)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    os.symlink(secret, path)
    assert twin.requests(ADDRESS) == []
    os.unlink(path)
    os.mkfifo(path)
    began = time.monotonic()
    assert twin.requests(ADDRESS) == []
    engine(WEB)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not os.path.lexists(path):
        os.mkfifo(path)
    twin.asked(ADDRESS, "line\n", 1.0)
    os.unlink(path)
    os.symlink(secret, path)
    twin.asked(ADDRESS, "line\n", 1.0)
    assert time.monotonic() - began < 1 and secret.read_text().count("\n") == 1


def test_each_side_only_writes_to_its_own(engine):
    """The deployment lets it read the other's and no more."""
    engine(SHELLS)
    engine(WEB)
    site, asked = (os.path.join(config.shared_dir, kind) for kind in ("site", "asked"))
    os.chmod(site, 0o555)
    try:
        webroot.note(ADDRESS, "line\n")
        assert os.listdir(asked) and twin.machine(ADDRESS) is None
    finally:
        os.chmod(site, 0o755)


def test_only_the_web_root_is_taken_from_it(engine):
    engine(WEB)
    row = {"name": "x", "size": 1}
    with open(twin._path("site", ADDRESS), "w") as file:
        json.dump({"files": {"/etc/passwd": row, "/var/www/html/x": row}, "attributes": {}, "dirs": ["/root", "/var/www/../../etc"], "removed": ["/etc/shadow"],
                   "dir_times": {}, "contents": {"/etc/passwd": "eA==", "/var/www/html/x": "eA=="}}, file)
    state = twin.machine(ADDRESS)
    assert set(state.files) == {"/var/www/html/x"} == set(state.contents) and not state.dirs and not state.removed


def test_the_directory_does_not_fill_up(engine, monkeypatch):
    monkeypatch.setattr(twin, "MAX_FILES", 40)
    monkeypatch.setattr(twin, "_LOG_SIZE", 20_000)
    engine(WEB)
    for number in range(100):
        twin.asked(f"198.51.100.{number}", "line\n", 1.0)
    for number in range(400):
        twin.asked(ADDRESS, "x" * 5000, float(number))
    assert len(os.listdir(os.path.join(config.shared_dir, "asked"))) <= 40
    assert os.path.getsize(twin._path("asked", ADDRESS)) < 20_000 + twin.MAX_LINES * 1100
    engine(SHELLS)
    assert twin.requests(ADDRESS)[-1][0] == 399.0


def test_one_engine_with_both_leaves_the_directory_alone(engine):
    engine([*SHELLS, *WEB])
    assert not twin.shells() and not twin.website()
    webroot.note(ADDRESS, "line\n")
    assert not os.listdir(os.path.join(config.shared_dir, "asked"))
