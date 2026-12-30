"""Passwords typed at a prompt inside the decoy's shell.

``ssh root@10.0.0.7`` asks for one, and what is typed is a live password for
somebody else's machine. It is stored as the logins are, encrypted, and it is
not a login: it must not make a session look like password guessing.
"""

import json
from types import SimpleNamespace

from app.ai.session_view import rebuild_session_data
from app.ai.verdict import brute_force_key
from app.api.sessions import _credential
from app.schemas import NetworkEvent
from app.schemas.ingest import SessionIngest

TYPED = {"username": "root", "password": "hunter2-live", "program": "ssh", "target": "10.0.0.7", "timestamp": 5.0}


def test_the_ingest_accepts_them_and_an_older_engine_that_sends_none():
    assert SessionIngest(typed_credentials=[TYPED]).typed_credentials[0].target == "10.0.0.7"
    assert SessionIngest().typed_credentials == []


def test_their_size_is_bounded():
    payload = SessionIngest(typed_credentials=[{**TYPED, "password": "x" * 100_000, "target": "y" * 100_000}])
    assert len(payload.typed_credentials[0].password) < 5000 and len(payload.typed_credentials[0].target) <= 253


def stored_session(monkeypatch, credentials):
    monkeypatch.setattr("app.ai.session_view.decrypt_json", lambda value: json.loads(value) if value else [])
    return SimpleNamespace(
        credentials_encrypted=json.dumps(credentials), transcript_encrypted=None, raw_commands_encrypted=None, network_packets_summary=None,
        attacker_ip="198.51.100.7", protocol="ssh", uploaded_files=[], network_events=[], duration_seconds=1, keystroke_count=0,
        command_count=0, raw_payloads_encrypted=None, started_at=None, signals=None)


def test_a_stored_session_is_read_back_with_the_two_kinds_apart(monkeypatch):
    login = {"username": "root", "password": "root", "success": True}
    data = rebuild_session_data(stored_session(monkeypatch, [login, {**TYPED, "success": False, "entered_into": "ssh"}]))
    assert data["credentials"] == [login]
    assert data["failed_logins"] == 0
    assert [c["password"] for c in data["typed_credentials"]] == ["hunter2-live"]


def test_three_tries_at_another_host_are_not_guessing_at_this_one(monkeypatch):
    tries = [{**TYPED, "password": f"p{n}", "success": False, "entered_into": "ssh"} for n in range(12)]
    data = rebuild_session_data(stored_session(monkeypatch, [*tries, {"username": "root", "password": "x", "success": True}]))
    assert brute_force_key(data) is None


def test_the_administrator_sees_where_it_was_typed():
    shown = _credential({**TYPED, "entered_into": "ssh"})
    assert (shown.entered_into, shown.target, shown.success) == ("ssh", "10.0.0.7", False)
    assert _credential({"username": "a", "password": "b", "success": True}).entered_into is None


def test_the_event_shows_everything_but_the_password():
    assert not {"password", "secret"} & set(NetworkEvent.model_fields)
    event = NetworkEvent(event_type="credential_entered", program="ssh", account="root", target="10.0.0.7")
    assert (event.program, event.account, event.target) == ("ssh", "root", "10.0.0.7")
