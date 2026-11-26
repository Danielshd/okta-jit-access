"""Slack: verify that requests really come from Slack, post approval messages, update them."""

from __future__ import annotations

import hashlib
import hmac
import time

import httpx

SLACK_API = "https://slack.com/api"
MAX_REQUEST_AGE = 300  # seconds; older requests are treated as replays


class SlackError(RuntimeError):
    pass


def verify_signature(
    secret: str, timestamp: str | None, signature: str | None, body: bytes, now=None
) -> bool:
    """Slack signs every request with HMAC-SHA256 over 'v0:<timestamp>:<raw body>'.

    Without this check anyone who finds the URL could approve their own access.
    """
    if not timestamp or not signature:
        return False
    # Plain ASCII digits only, and a sane length: never crash on hostile headers.
    if not (timestamp.isascii() and timestamp.isdigit() and len(timestamp) <= 12):
        return False
    if abs((now or time.time()) - int(timestamp)) > MAX_REQUEST_AGE:
        return False
    base = b"v0:" + timestamp.encode() + b":" + body
    expected = b"v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest().encode()
    # Compare bytes in constant time (no timing side channel; works for any header content).
    return hmac.compare_digest(expected, signature.encode("utf-8", "replace"))


class SlackClient:
    def __init__(self, bot_token: str, http: httpx.Client | None = None):
        self._http = http or httpx.Client(
            base_url=SLACK_API,
            headers={"Authorization": f"Bearer {bot_token}"},
            timeout=httpx.Timeout(10.0, connect=5.0),
        )

    def _send(self, method: str, http_method: str, **kwargs) -> dict:
        """Slack returns HTTP 200 even on failure, with {"ok": false, "error": "..."}.
        Network errors and non-JSON answers become SlackError too."""
        try:
            response = self._http.request(http_method, f"/{method}", **kwargs)
            data = response.json() if response.content and not response.is_error else {}
        except (httpx.HTTPError, ValueError) as exc:
            raise SlackError(f"Slack {method} failed: {type(exc).__name__}") from exc
        if response.is_error or not data.get("ok"):
            raise SlackError(f"Slack {method} failed: {data.get('error', response.status_code)}")
        return data

    def _call(self, method: str, **payload) -> dict:
        return self._send(method, "POST", json=payload)

    def user_email(self, user_id: str) -> str:
        data = self._send("users.info", "GET", params={"user": user_id})
        email = data["user"].get("profile", {}).get("email")
        if not email:
            raise SlackError("Slack did not return an email (the app needs the users:read.email scope)")
        return email.lower()

    def post_approval(self, channel: str, text: str, request_id: int) -> str:
        blocks = [
            {"type": "section", "text": {"type": "mrkdwn", "text": text}},
            {
                "type": "actions",
                "block_id": f"request-{request_id}",
                "elements": [
                    button("Approve", "approve", request_id, "primary"),
                    button("Deny", "deny", request_id, "danger"),
                ],
            },
        ]
        return self._call("chat.postMessage", channel=channel, text=text, blocks=blocks)["ts"]

    def update(self, channel: str, ts: str, text: str) -> None:
        """Replace the message (and its buttons) with the final status."""
        blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": text}}]
        self._call("chat.update", channel=channel, ts=ts, text=text, blocks=blocks)

    def ephemeral(self, channel: str, user_id: str, text: str) -> None:
        """A message only one person sees (used to tell someone they can't approve)."""
        self._call("chat.postEphemeral", channel=channel, user=user_id, text=text)


def button(label: str, action_id: str, request_id: int, style: str) -> dict:
    return {
        "type": "button",
        "text": {"type": "plain_text", "text": label},
        "style": style,
        "action_id": action_id,
        "value": str(request_id),
    }
