"""Web endpoints Slack calls: the /jit-access slash command and the Approve/Deny buttons."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
from contextlib import asynccontextmanager
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from .okta import OktaError
from .service import AccessError, AccessService
from .slack import SlackError, verify_signature

log = logging.getLogger(__name__)

HELP = (
    "Usage: `/jit-access <group> <hours> <reason>`\n"
    "Example: `/jit-access prod-db-read 2 Investigating ticket INC-1234`\n"
    "Groups:\n{groups}"
)


def create_app(service: AccessService, signing_secret: str, expiry_interval: int | None = 60) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        task = asyncio.create_task(expiry_loop(service, expiry_interval)) if expiry_interval else None
        yield
        if task:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="okta-jit-access", lifespan=lifespan, docs_url=None, redoc_url=None)

    async def verified_form(request: Request) -> dict[str, str] | None:
        body = await request.body()
        ok = verify_signature(
            signing_secret,
            request.headers.get("X-Slack-Request-Timestamp"),
            request.headers.get("X-Slack-Signature"),
            body,
        )
        if not ok:
            return None
        return {key: values[0] for key, values in parse_qs(body.decode()).items()}

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.post("/slack/commands")
    async def slash_command(request: Request):
        form = await verified_form(request)
        if form is None:
            return Response(status_code=401)
        text = form.get("text", "").strip()
        if text in ("", "help"):
            return ephemeral(help_text(service))

        parts = text.split(maxsplit=2)
        if len(parts) < 3 or not re.fullmatch(r"[0-9]{1,3}", parts[1]):
            return ephemeral("I couldn't read that.\n" + help_text(service))
        group, hours, reason = parts[0], int(parts[1]), parts[2]
        try:
            email = await asyncio.to_thread(service.slack.user_email, form["user_id"])
            created = await asyncio.to_thread(service.request_access, email, group, hours, reason)
        except AccessError as exc:
            return ephemeral(f":x: {exc}")
        except (SlackError, OktaError) as exc:
            log.error("Could not create request: %s", exc)
            return ephemeral(":warning: Okta or Slack did not answer. Please try again, or contact IT.")
        return ephemeral(
            f":hourglass: Request #{created.id} sent to {', '.join(created.approvers)} "
            f"for *{group}* ({hours}h). You'll see the decision in <#{service.settings.slack_channel}>."
        )

    @app.post("/slack/actions")
    async def button_click(request: Request):
        form = await verified_form(request)
        if form is None:
            return Response(status_code=401)
        payload = json.loads(form.get("payload", "{}"))
        action = (payload.get("actions") or [{}])[0]
        if action.get("action_id") not in ("approve", "deny") or not str(action.get("value", "")).isdigit():
            return Response(status_code=400)

        user_id = payload["user"]["id"]
        channel = (payload.get("channel") or {}).get("id")
        try:
            approver = await asyncio.to_thread(service.slack.user_email, user_id)
            await asyncio.to_thread(
                service.decide, int(action["value"]), approver, action["action_id"] == "approve"
            )
        except AccessError as exc:
            await tell(channel, user_id, f":x: {exc}")
        except (SlackError, OktaError) as exc:
            log.error("Error while handling a button click: %s", exc)
            await tell(channel, user_id, ":warning: Okta or Slack did not answer. Please click again.")
        return Response(status_code=200)

    async def tell(channel: str | None, user_id: str, text: str) -> None:
        """A private message to the person who clicked. Best effort: never turns into a 500."""
        if not channel:
            return
        try:
            await asyncio.to_thread(service.slack.ephemeral, channel, user_id, text)
        except SlackError as exc:
            log.error("Could not send a private message: %s", exc)

    return app


async def expiry_loop(service: AccessService, interval: int) -> None:
    while True:
        try:
            expired = await asyncio.to_thread(service.expire_due)
            for request in expired:  # ids only: the audit trail with names is in the database
                log.info("Expired request #%s (%s)", request.id, request.group_key)
        except Exception:  # keep the loop alive; the next run retries
            log.exception("Expiry run failed")
        await asyncio.sleep(interval)


def help_text(service: AccessService) -> str:
    groups = "\n".join(
        f"• `{g.key}` (max {g.max_hours}h): {g.description}" for g in service.settings.groups.values()
    )
    return HELP.format(groups=groups)


def ephemeral(text: str) -> JSONResponse:
    return JSONResponse({"response_type": "ephemeral", "text": text})
