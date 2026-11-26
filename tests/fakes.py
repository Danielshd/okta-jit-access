"""Small fakes for Okta and Slack plus a settable clock, shared by the tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from jit_access.config import GroupPolicy, Settings
from jit_access.okta import OktaError, OktaUser
from jit_access.service import AccessService
from jit_access.slack import SlackError
from jit_access.store import Store

START = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)


class Clock:
    def __init__(self):
        self.now = START

    def __call__(self):
        return self.now

    def advance(self, **delta):
        self.now += timedelta(**delta)


class FakeOkta:
    def __init__(self):
        self.users = {
            "dana@example.com": OktaUser("00u1", "dana@example.com", "ACTIVE", "boss@example.com"),
            "boss@example.com": OktaUser("00u2", "boss@example.com", "ACTIVE", None),
            "sec@example.com": OktaUser("00u3", "sec@example.com", "ACTIVE", "boss@example.com"),
            "nomanager@example.com": OktaUser("00u4", "nomanager@example.com", "ACTIVE", None),
            "left@example.com": OktaUser("00u5", "left@example.com", "SUSPENDED", "boss@example.com"),
        }
        self.groups: dict[str, set[str]] = {}
        self.fail_add = False
        self.fail_remove = False
        self.calls: list[str] = []

    def get_user(self, login):
        return self.users.get(login)

    def is_member(self, group_id, user_id):
        return user_id in self.groups.get(group_id, set())

    def add_to_group(self, group_id, user_id):
        self.calls.append("add")
        if self.fail_add:
            raise OktaError("Okta could not add user to group: HTTP 403")
        self.groups.setdefault(group_id, set()).add(user_id)

    def remove_from_group(self, group_id, user_id):
        self.calls.append("remove")
        if self.fail_remove:
            raise OktaError("Okta could not remove user from group: HTTP 500")
        self.groups.get(group_id, set()).discard(user_id)


class FakeSlack:
    def __init__(self):
        self.fail_post = False
        self.fail_ephemeral = False
        self.posted: list[tuple] = []
        self.updates: list[tuple] = []
        self.ephemerals: list[tuple] = []
        self.emails = {"U_DANA": "dana@example.com", "U_BOSS": "boss@example.com", "U_SEC": "sec@example.com"}

    def post_approval(self, channel, text, request_id):
        if self.fail_post:
            raise SlackError("Slack chat.postMessage failed: not_in_channel")
        self.posted.append((channel, text, request_id))
        return f"ts-{request_id}"

    def update(self, channel, ts, text):
        self.updates.append((channel, ts, text))

    def ephemeral(self, channel, user_id, text):
        if self.fail_ephemeral:
            raise SlackError("Slack chat.postEphemeral failed: user_not_in_channel")
        self.ephemerals.append((channel, user_id, text))

    def user_email(self, user_id):
        return self.emails[user_id]


GROUPS = {
    "prod-db-read": GroupPolicy("prod-db-read", "00gDB", "Read-only production DB", 4, ("manager",)),
    "aws-admin": GroupPolicy("aws-admin", "00gAWS", "AWS admin", 2, ("sec@example.com",)),
}


def make_service(tmp_path) -> tuple[AccessService, FakeOkta, FakeSlack, Clock]:
    settings = Settings(
        okta_org_url="https://acme.okta.com",
        okta_api_token="t",
        slack_bot_token="xoxb",
        slack_signing_secret="secret",
        slack_channel="C_ACCESS",
        database_path=str(tmp_path / "jit.db"),
        manager_attribute="managerEmail",
        groups=GROUPS,
    )
    okta, slack, clock = FakeOkta(), FakeSlack(), Clock()
    service = AccessService(settings, Store(settings.database_path), okta, slack, clock)
    return service, okta, slack, clock
