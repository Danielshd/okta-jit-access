import httpx
import pytest
import respx

from jit_access.config import ConfigError, load_policy, load_settings
from jit_access.okta import OktaClient, OktaError
from jit_access.slack import SLACK_API, SlackClient, SlackError

OKTA = "https://acme.okta.com"


@respx.mock
def test_okta_user_reads_the_manager_attribute():
    respx.get(f"{OKTA}/api/v1/users/dana@example.com").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "00u1",
                "status": "ACTIVE",
                "profile": {"email": "Dana@example.com", "mgr": "Boss@example.com"},
            },
        )
    )
    user = OktaClient(OKTA, "t", manager_attribute="mgr").get_user("dana@example.com")
    assert (user.id, user.email, user.manager_email) == ("00u1", "dana@example.com", "boss@example.com")


@respx.mock
def test_okta_group_membership_calls():
    add = respx.put(f"{OKTA}/api/v1/groups/00g1/users/00u1").mock(return_value=httpx.Response(204))
    remove = respx.delete(f"{OKTA}/api/v1/groups/00g1/users/00u1").mock(return_value=httpx.Response(404))
    okta = OktaClient(OKTA, "t", "managerEmail")
    okta.add_to_group("00g1", "00u1")
    okta.remove_from_group("00g1", "00u1")  # 404 = already removed, not an error
    assert add.called and remove.called
    assert add.calls[0].request.headers["Authorization"] == "SSWS t"


@respx.mock
def test_okta_errors_do_not_include_the_token():
    respx.put(f"{OKTA}/api/v1/groups/00g1/users/00u1").mock(return_value=httpx.Response(403))
    with pytest.raises(OktaError) as err:
        OktaClient(OKTA, "secret-token", "m").add_to_group("00g1", "00u1")
    assert "403" in str(err.value) and "secret-token" not in str(err.value)


@respx.mock
def test_slack_approval_message_has_buttons():
    route = respx.post(f"{SLACK_API}/chat.postMessage").mock(
        return_value=httpx.Response(200, json={"ok": True, "ts": "1700.01"})
    )
    assert SlackClient("xoxb").post_approval("C1", "text", 7) == "1700.01"
    sent = route.calls[0].request
    assert sent.headers["Authorization"] == "Bearer xoxb"
    buttons = httpx.Response(200, content=sent.content).json()["blocks"][1]["elements"]
    assert [(b["action_id"], b["value"]) for b in buttons] == [("approve", "7"), ("deny", "7")]


@respx.mock
def test_slack_ok_false_is_an_error():
    respx.post(f"{SLACK_API}/chat.update").mock(
        return_value=httpx.Response(200, json={"ok": False, "error": "channel_not_found"})
    )
    with pytest.raises(SlackError, match="channel_not_found"):
        SlackClient("xoxb").update("C1", "1.0", "text")


@respx.mock
def test_slack_user_email_needs_the_scope():
    respx.get(f"{SLACK_API}/users.info").mock(
        side_effect=[
            httpx.Response(200, json={"ok": True, "user": {"profile": {"email": "Dana@example.com"}}}),
            httpx.Response(200, json={"ok": True, "user": {"profile": {}}}),
        ]
    )
    client = SlackClient("xoxb")
    assert client.user_email("U1") == "dana@example.com"
    with pytest.raises(SlackError, match="users:read.email"):
        client.user_email("U2")


def test_policy_file_is_validated(tmp_path):
    path = tmp_path / "policy.toml"
    path.write_text(
        'manager_attribute = "mgr"\n'
        '[groups.prod-db-read]\nokta_group_id = "00g1"\nmax_hours = 4\n'
        'approvers = ["manager", "Sec@example.com"]\n'
    )
    attribute, groups = load_policy(path)
    assert attribute == "mgr"
    assert groups["prod-db-read"].approvers == ("manager", "sec@example.com")

    path.write_text('[groups.bad]\nokta_group_id = "00g1"\nmax_hours = 100\napprovers = ["manager"]\n')
    with pytest.raises(ConfigError, match="between 1 and 72"):
        load_policy(path)
    path.write_text('[groups.bad]\nokta_group_id = "00g1"\nmax_hours = 1\napprovers = []\n')
    with pytest.raises(ConfigError, match="at least one approver"):
        load_policy(path)


def test_settings_need_https_and_all_secrets(tmp_path):
    with pytest.raises(ConfigError, match="Missing"):
        load_settings({"OKTA_ORG_URL": OKTA})
    env = {
        "OKTA_ORG_URL": "http://acme.okta.com",
        "OKTA_API_TOKEN": "t",
        "SLACK_BOT_TOKEN": "b",
        "SLACK_SIGNING_SECRET": "s",
        "SLACK_CHANNEL": "C1",
    }
    with pytest.raises(ConfigError, match="https"):
        load_settings(env)


@respx.mock
def test_okta_network_errors_become_okta_errors():
    respx.put(f"{OKTA}/api/v1/groups/00g1/users/00u1").mock(side_effect=httpx.ConnectTimeout(""))
    with pytest.raises(OktaError, match="ConnectTimeout"):
        OktaClient(OKTA, "t", "m").add_to_group("00g1", "00u1")


@respx.mock
def test_okta_is_member_follows_pages():
    page2 = f"{OKTA}/api/v1/users/00u1/groups?after=x"
    respx.get(page2).mock(return_value=httpx.Response(200, json=[{"id": "00gTARGET"}]))
    respx.get(f"{OKTA}/api/v1/users/00u1/groups", params={"limit": "200"}).mock(
        return_value=httpx.Response(
            200, json=[{"id": "00gOTHER"}], headers={"Link": f'<{page2}>; rel="next"'}
        )
    )
    okta = OktaClient(OKTA, "t", "m")
    assert okta.is_member("00gTARGET", "00u1") is True


@respx.mock
def test_slack_timeouts_become_slack_errors():
    respx.post(f"{SLACK_API}/chat.update").mock(side_effect=httpx.ReadTimeout(""))
    with pytest.raises(SlackError, match="ReadTimeout"):
        SlackClient("xoxb").update("C1", "1.0", "text")
