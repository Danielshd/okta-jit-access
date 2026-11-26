import pytest

from jit_access.okta import OktaUser
from jit_access.service import AccessError
from jit_access.slack import SlackError
from jit_access.store import DuplicateRequest

from .fakes import START, make_service

REASON = "Investigating INC-1234 data issue"


@pytest.fixture
def env(tmp_path):
    return make_service(tmp_path)


def test_request_goes_to_the_manager(env):
    service, _, slack, _ = env
    request = service.request_access("Dana@Example.com", "prod-db-read", 2, REASON)
    assert request.status == "PENDING"
    assert request.requester == "dana@example.com"
    assert request.approvers == ["boss@example.com"]
    assert request.slack_ts == f"ts-{request.id}"
    channel, text, _ = slack.posted[0]
    assert channel == "C_ACCESS" and "prod-db-read" in text and "INC-1234" in text


@pytest.mark.parametrize(
    ("email", "group", "hours", "reason", "message"),
    [
        ("dana@example.com", "root", 1, REASON, "Unknown group"),
        ("dana@example.com", "prod-db-read", 5, REASON, "1 to 4 hours"),
        ("dana@example.com", "prod-db-read", 0, REASON, "1 to 4 hours"),
        ("dana@example.com", "prod-db-read", 1, "pls", "business reason"),
        ("left@example.com", "prod-db-read", 1, REASON, "not active"),
        ("ghost@example.com", "prod-db-read", 1, REASON, "not found"),
        ("nomanager@example.com", "prod-db-read", 1, REASON, "manager is not set"),
        ("sec@example.com", "aws-admin", 1, REASON, "other than yourself"),
    ],
)
def test_request_rules(env, email, group, hours, reason, message):
    service, _, slack, _ = env
    with pytest.raises(AccessError, match=message):
        service.request_access(email, group, hours, reason)
    assert slack.posted == []


def test_one_open_request_per_group(env):
    service, *_ = env
    service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    with pytest.raises(AccessError, match="already have an open request"):
        service.request_access("dana@example.com", "prod-db-read", 1, REASON)


def test_manager_approval_adds_to_group_with_expiry(env):
    service, okta, slack, _ = env
    request = service.request_access("dana@example.com", "prod-db-read", 3, REASON)
    approved = service.decide(request.id, "boss@example.com", approve=True)
    assert approved.status == "APPROVED"
    assert approved.decided_by == "boss@example.com"
    assert approved.expires_at == "2026-06-01T12:00:00Z"  # 09:00 + 3h
    assert okta.groups["00gDB"] == {"00u1"}
    assert approved.added_by_us == 1
    assert "Approved by boss@example.com" in slack.updates[-1][2]


@pytest.mark.parametrize(
    ("approver", "message"),
    [("dana@example.com", "your own request"), ("sec@example.com", "Only boss@example.com")],
)
def test_only_listed_approvers_can_decide(env, approver, message):
    service, okta, *_ = env
    request = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    with pytest.raises(AccessError, match=message):
        service.decide(request.id, approver, approve=True)
    assert okta.groups == {}


def test_a_request_can_only_be_decided_once(env):
    service, *_ = env
    request = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    service.decide(request.id, "boss@example.com", approve=False)
    with pytest.raises(AccessError, match="already denied"):
        service.decide(request.id, "boss@example.com", approve=True)


def test_store_decision_is_atomic(env):
    service, *_ = env
    request = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    assert service.store.decide(request.id, "APPROVED", "boss@example.com", START) is True
    assert service.store.decide(request.id, "DENIED", "boss@example.com", START) is False


def test_deny_does_not_touch_okta(env):
    service, okta, slack, _ = env
    request = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    assert service.decide(request.id, "boss@example.com", approve=False).status == "DENIED"
    assert okta.groups == {}
    assert "Denied by boss@example.com" in slack.updates[-1][2]


def test_okta_failure_is_recorded_not_hidden(env):
    service, okta, slack, _ = env
    okta.fail_add = True
    request = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    result = service.decide(request.id, "boss@example.com", approve=True)
    assert result.status == "FAILED"
    assert "HTTP 403" in result.error
    assert okta.calls == ["add", "remove"]  # makes sure a half-done add is undone
    assert "FAILED" in slack.updates[-1][2]


def test_unconfirmed_add_stays_approved_so_expiry_removes_it(env):
    service, okta, _, clock = env
    okta.fail_add = okta.fail_remove = True  # e.g. Okta timing out
    request = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    result = service.decide(request.id, "boss@example.com", approve=True)
    assert result.status == "APPROVED" and "HTTP 403" in result.error
    okta.fail_remove = False
    clock.advance(hours=1)
    assert [r.id for r in service.expire_due()] == [request.id]
    assert okta.calls[-1] == "remove"


def test_access_is_removed_when_it_expires(env):
    service, okta, slack, clock = env
    request = service.request_access("dana@example.com", "prod-db-read", 2, REASON)
    service.decide(request.id, "boss@example.com", approve=True)

    clock.advance(hours=1, minutes=59)
    assert service.expire_due() == []
    assert okta.groups["00gDB"] == {"00u1"}

    clock.advance(minutes=1)
    [expired] = service.expire_due()
    assert expired.status == "EXPIRED"
    assert okta.groups["00gDB"] == set()
    assert "Expired" in slack.updates[-1][2]
    # The person can ask again once the old grant is gone.
    assert service.request_access("dana@example.com", "prod-db-read", 1, REASON).status == "PENDING"


def test_failed_removal_is_retried_on_the_next_run(env):
    service, okta, _, clock = env
    request = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    service.decide(request.id, "boss@example.com", approve=True)
    clock.advance(hours=2)
    okta.fail_remove = True
    assert service.expire_due() == []
    assert service.store.get(request.id).status == "APPROVED"  # never claim access is gone if it isn't
    okta.fail_remove = False
    assert [r.id for r in service.expire_due()] == [request.id]


def test_people_already_in_the_group_cannot_request_it(env):
    service, okta, *_ = env
    okta.groups["00gDB"] = {"00u1"}  # permanent member
    with pytest.raises(AccessError, match="already a member"):
        service.request_access("dana@example.com", "prod-db-read", 1, REASON)


def test_expiry_never_removes_membership_this_service_did_not_add(env):
    service, okta, _, clock = env
    request = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    okta.groups["00gDB"] = {"00u1"}  # someone gave Dana permanent access meanwhile
    approved = service.decide(request.id, "boss@example.com", approve=True)
    assert approved.added_by_us == 0
    clock.advance(hours=2)
    assert [r.status for r in service.expire_due()] == ["EXPIRED"]
    assert okta.groups["00gDB"] == {"00u1"}  # permanent access untouched
    assert "remove" not in okta.calls


def test_an_unexpired_grant_still_blocks_a_new_request_until_it_is_removed(env):
    service, okta, _, clock = env
    request = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    service.decide(request.id, "boss@example.com", approve=True)
    clock.advance(hours=1, minutes=1)  # past expiry, but the expiry job has not run yet
    with pytest.raises(AccessError, match="already have an open request"):
        service.request_access("dana@example.com", "prod-db-read", 1, REASON)


def test_slack_failure_closes_the_request_so_the_person_can_retry(env):
    service, _, slack, _ = env
    slack.fail_post = True
    with pytest.raises(SlackError):
        service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    assert service.store.get(1).status == "FAILED"
    slack.fail_post = False
    assert service.request_access("dana@example.com", "prod-db-read", 1, REASON).status == "PENDING"


def test_undecided_requests_time_out_after_24_hours(env):
    service, _, slack, clock = env
    request = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    clock.advance(hours=24)
    service.expire_due()
    assert service.store.get(request.id).status == "TIMED_OUT"
    assert "not decided within 24 hours" in slack.updates[-1][2]
    with pytest.raises(AccessError, match="already timed out"):
        service.decide(request.id, "boss@example.com", approve=True)


def test_requester_suspended_before_approval_closes_the_request(env):
    service, okta, *_ = env
    request = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    okta.users["dana@example.com"] = OktaUser("00u1", "dana@example.com", "SUSPENDED", "boss@example.com")
    with pytest.raises(AccessError, match="no longer active"):
        service.decide(request.id, "boss@example.com", approve=True)
    assert service.store.get(request.id).status == "FAILED"
    assert okta.groups == {}


def test_a_former_manager_can_no_longer_approve(env):
    service, okta, *_ = env
    request = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    okta.users["dana@example.com"] = OktaUser("00u1", "dana@example.com", "ACTIVE", "newboss@example.com")
    with pytest.raises(AccessError, match="no longer an approver"):
        service.decide(request.id, "boss@example.com", approve=True)


def test_inactive_approver_cannot_approve(env):
    service, okta, *_ = env
    request = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    okta.users["boss@example.com"] = OktaUser("00u2", "boss@example.com", "DEPROVISIONED", None)
    with pytest.raises(AccessError, match="not active"):
        service.decide(request.id, "boss@example.com", approve=True)


def test_database_allows_only_one_open_request(env):
    service, *_ = env
    args = {
        "requester": "dana@example.com",
        "okta_user_id": "00u1",
        "group_key": "prod-db-read",
        "okta_group_id": "00gDB",
        "hours": 1,
        "reason": REASON,
        "approvers": ["boss@example.com"],
        "now": START,
    }
    service.store.create(**args)
    with pytest.raises(DuplicateRequest):  # e.g. two requests sent in the same instant
        service.store.create(**args)


def test_purge_deletes_only_old_closed_requests(env):
    service, _, _, clock = env
    old = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    service.decide(old.id, "boss@example.com", approve=False)
    clock.advance(days=400)
    still_open = service.request_access("dana@example.com", "prod-db-read", 1, REASON)
    assert service.purge(older_than_days=365) == 1
    assert service.store.get(old.id) is None
    assert service.store.get(still_open.id).status == "PENDING"
