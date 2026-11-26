import hashlib
import hmac
import json
import time
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

from jit_access.app import create_app
from jit_access.okta import OktaError
from jit_access.slack import verify_signature

from .fakes import make_service

SECRET = "secret"


def signed(body: str, secret: str = SECRET, timestamp: int | None = None) -> dict:
    ts = str(timestamp or int(time.time()))
    digest = hmac.new(secret.encode(), f"v0:{ts}:{body}".encode(), hashlib.sha256).hexdigest()
    return {
        "X-Slack-Request-Timestamp": ts,
        "X-Slack-Signature": f"v0={digest}",
        "Content-Type": "application/x-www-form-urlencoded",
    }


@pytest.fixture
def env(tmp_path):
    service, okta, slack, clock = make_service(tmp_path)
    client = TestClient(create_app(service, SECRET, expiry_interval=None))
    return client, service, okta, slack


def command(client, text, user="U_DANA", secret=SECRET):
    body = urlencode({"user_id": user, "text": text, "command": "/jit-access"})
    return client.post("/slack/commands", content=body, headers=signed(body, secret))


def click(client, action, request_id, user="U_BOSS"):
    payload = {
        "type": "block_actions",
        "user": {"id": user},
        "channel": {"id": "C_ACCESS"},
        "actions": [{"action_id": action, "value": str(request_id)}],
    }
    body = urlencode({"payload": json.dumps(payload)})
    return client.post("/slack/actions", content=body, headers=signed(body))


def test_signature_check():
    body = b"text=hello"
    now = 1_800_000_000
    good = signed(body.decode(), timestamp=now)
    assert verify_signature(SECRET, good["X-Slack-Request-Timestamp"], good["X-Slack-Signature"], body, now)
    assert not verify_signature(SECRET, str(now), good["X-Slack-Signature"], b"text=tampered", now)
    assert not verify_signature(SECRET, str(now), good["X-Slack-Signature"], body, now + 301)  # replay
    assert not verify_signature(SECRET, None, None, body, now)


def test_unsigned_requests_are_rejected(env):
    client, *_ = env
    assert command(client, "prod-db-read 1 reason long enough", secret="wrong").status_code == 401
    assert client.post("/slack/actions", content="payload={}").status_code == 401


def test_help_lists_the_groups(env):
    client, *_ = env
    text = command(client, "help").json()["text"]
    assert "prod-db-read" in text and "aws-admin" in text


def test_full_flow_request_then_approve(env):
    client, service, okta, slack = env
    reply = command(client, "prod-db-read 2 Investigating INC-1234 data issue").json()
    assert reply["response_type"] == "ephemeral"
    assert "Request #1 sent to boss@example.com" in reply["text"]

    assert click(client, "approve", 1).status_code == 200
    assert service.store.get(1).status == "APPROVED"
    assert okta.groups["00gDB"] == {"00u1"}


def test_wrong_person_clicking_gets_a_private_message(env):
    client, service, okta, slack = env
    command(client, "prod-db-read 2 Investigating INC-1234 data issue")
    assert click(client, "approve", 1, user="U_DANA").status_code == 200
    assert service.store.get(1).status == "PENDING"
    assert slack.ephemerals == [("C_ACCESS", "U_DANA", ":x: You cannot approve your own request")]


def test_rule_errors_are_shown_to_the_requester(env):
    client, *_ = env
    assert "1 to 4 hours" in command(client, "prod-db-read 9 Investigating INC-1234").json()["text"]
    assert "couldn't read" in command(client, "prod-db-read two hours").json()["text"]


def test_malformed_button_payload_is_rejected(env):
    client, *_ = env
    assert click(client, "delete-everything", 1).status_code == 400


def test_health(env):
    client, *_ = env
    assert client.get("/health").json() == {"status": "ok"}


def test_hostile_headers_get_401_not_a_crash(env):
    client, *_ = env
    body = "text=x"
    for ts, sig in [(str(int(time.time())), "v0=\u00e9"), ("9" * 5000, "v0=abc"), ("\u00b2", "v0=abc")]:
        headers = {"X-Slack-Request-Timestamp": ts.encode(), "X-Slack-Signature": sig.encode()}  # raw bytes
        headers["Content-Type"] = b"application/x-www-form-urlencoded"
        response = client.post("/slack/commands", content=body, headers=headers)
        assert response.status_code == 401
    assert not verify_signature(SECRET, "\u00b2", "v0=abc", b"x")


def test_non_ascii_digits_in_hours_are_rejected(env):
    client, *_ = env
    assert "couldn't read" in command(client, "prod-db-read \u00b2 Investigating INC-1234").json()["text"]


def test_okta_errors_become_a_friendly_message(env):
    client, service, okta, slack = env

    def broken(_login):
        raise OktaError("Okta could not look up user: ConnectTimeout")

    okta.get_user = broken
    reply = command(client, "prod-db-read 2 Investigating INC-1234 data issue")
    assert reply.status_code == 200
    assert "did not answer" in reply.json()["text"]


def test_failed_private_message_does_not_crash_the_click(env):
    client, service, okta, slack = env
    command(client, "prod-db-read 2 Investigating INC-1234 data issue")
    slack.fail_ephemeral = True
    assert click(client, "approve", 1, user="U_DANA").status_code == 200
