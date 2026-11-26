"""The access rules: who may request what, who may approve, and when access ends."""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from .config import MANAGER, Settings
from .okta import OktaClient, OktaError
from .slack import SlackClient, SlackError
from .store import AccessRequest, DuplicateRequest, Store

log = logging.getLogger(__name__)
MIN_REASON_LENGTH = 10
PENDING_TIMEOUT = timedelta(hours=24)  # an undecided request closes itself


class AccessError(ValueError):
    """A rule was broken. The message is shown to the user in Slack."""


def utc_now() -> datetime:
    return datetime.now(UTC)


class AccessService:
    def __init__(
        self,
        settings: Settings,
        store: Store,
        okta: OktaClient,
        slack: SlackClient,
        clock: Callable[[], datetime] = utc_now,
    ):
        self.settings = settings
        self.store = store
        self.okta = okta
        self.slack = slack
        self.clock = clock

    # --- 1. request ------------------------------------------------------------------------

    def request_access(self, requester: str, group_key: str, hours: int, reason: str) -> AccessRequest:
        requester = requester.lower()
        policy = self.settings.groups.get(group_key)
        if policy is None:
            raise AccessError(
                f"Unknown group '{group_key}'. Available: {', '.join(sorted(self.settings.groups))}"
            )
        if not 1 <= hours <= policy.max_hours:
            raise AccessError(f"'{group_key}' can be requested for 1 to {policy.max_hours} hours")
        if len(reason.strip()) < MIN_REASON_LENGTH:
            raise AccessError("Please give a business reason (at least 10 characters), e.g. a ticket number")

        user = self.okta.get_user(requester)
        if user is None or user.status != "ACTIVE":
            raise AccessError("Your Okta account was not found or is not active")
        if self.store.open_request(requester, group_key):
            raise AccessError(f"You already have an open request or active access for '{group_key}'")
        if self.okta.is_member(policy.okta_group_id, user.id):
            raise AccessError(f"You are already a member of '{group_key}'")

        approvers = self._approvers(policy.approvers, user.manager_email, requester)
        try:
            request = self.store.create(
                requester=requester,
                okta_user_id=user.id,
                group_key=group_key,
                okta_group_id=policy.okta_group_id,
                hours=hours,
                reason=reason.strip(),
                approvers=approvers,
                now=self.clock(),
            )
        except DuplicateRequest:  # a second request sent at the same moment
            raise AccessError(
                f"You already have an open request or active access for '{group_key}'"
            ) from None

        text = (
            f"*Access request #{request.id}*\n"
            f"*{requester}* asks for *{group_key}* for *{hours}h*\n"
            f"Reason: {request.reason}\n"
            f"Can approve: {', '.join(approvers)}"
        )
        try:
            ts = self.slack.post_approval(self.settings.slack_channel, text, request.id)
        except SlackError:
            # Without a message nobody can approve, so close the request; the person can retry.
            self.store.close_if_pending(request.id, "FAILED", "could not post the approval message")
            raise
        self.store.set_slack_message(request.id, self.settings.slack_channel, ts)
        return self.store.get(request.id)

    @staticmethod
    def _approvers(rules: tuple[str, ...], manager: str | None, requester: str) -> list[str]:
        approvers = []
        for rule in rules:
            if rule == MANAGER:
                if not manager:
                    raise AccessError("Your manager is not set in Okta, so nobody can approve. Ask IT.")
                approvers.append(manager)
            else:
                approvers.append(rule)
        # Nobody approves their own access.
        approvers = sorted({a for a in approvers if a != requester})
        if not approvers:
            raise AccessError("There is no approver for you other than yourself. Ask IT.")
        return approvers

    # --- 2. decide -------------------------------------------------------------------------

    def decide(self, request_id: int, approver: str, approve: bool) -> AccessRequest:
        approver = approver.lower()
        request = self.store.get(request_id)
        if request is None:
            raise AccessError(f"Request #{request_id} does not exist")
        if request.status != "PENDING":
            raise AccessError(f"Request #{request_id} is already {request.status.lower().replace('_', ' ')}")
        if approver == request.requester:
            raise AccessError("You cannot approve your own request")
        if approver not in request.approvers:
            raise AccessError(f"Only {', '.join(request.approvers)} can decide on this request")

        now = self.clock()
        if not approve:
            if not self.store.decide(request_id, "DENIED", approver, now):
                raise AccessError(f"Request #{request_id} was already decided")
            self._update_message(request, f"Denied by {approver}")
            return self.store.get(request_id)

        self._recheck(request, approver)
        expires = now + timedelta(hours=request.hours)
        if not self.store.decide(request_id, "APPROVED", approver, now, expires):
            raise AccessError(f"Request #{request_id} was already decided")
        outcome = self._grant(request)
        self._update_message(request, f"Approved by {approver}. {outcome}")
        return self.store.get(request_id)

    def _recheck(self, request: AccessRequest, approver: str) -> None:
        """Facts can change while a request waits: check them again at the moment of approval."""
        policy = self.settings.groups.get(request.group_key)
        if policy is None:
            raise AccessError(f"'{request.group_key}' can no longer be requested")
        user = self.okta.get_user(request.requester)
        if user is None or user.status != "ACTIVE":
            self.store.close_if_pending(request.id, "FAILED", "requester no longer active in Okta")
            self._update_message(request, "Closed: the requester is no longer active in Okta")
            raise AccessError("The requester is no longer active in Okta; the request was closed")
        if approver not in self._approvers(policy.approvers, user.manager_email, request.requester):
            raise AccessError("You are no longer an approver for this person (their manager changed)")
        approver_user = self.okta.get_user(approver)
        if approver_user is None or approver_user.status != "ACTIVE":
            raise AccessError("Your Okta account is not active, so you cannot approve")

    def _grant(self, request: AccessRequest) -> str:
        """Add the membership. Returns a short outcome for the Slack message."""
        expires = self.store.get(request.id).expires_at
        try:
            if self.okta.is_member(request.okta_group_id, request.okta_user_id):
                # Already a member (e.g. given permanent access meanwhile): add nothing, remove nothing.
                return "Already a member; nothing was added and nothing will be removed."
            self.okta.add_to_group(request.okta_group_id, request.okta_user_id)
        except OktaError as exc:
            # A timeout may hide a successful add, so make sure the user is NOT in the group.
            try:
                self.okta.remove_from_group(request.okta_group_id, request.okta_user_id)
            except OktaError:
                # Couldn't confirm either way: stay APPROVED so the expiry job keeps removing it.
                self.store.set_error(request.id, str(exc))
                self.store.mark_added_by_us(request.id)
                return f"Adding the access FAILED ({exc}); it will be removed at {expires} UTC at the latest."
            self.store.set_status(request.id, "FAILED", str(exc))
            return f"Adding the access FAILED: {exc}"
        self.store.mark_added_by_us(request.id)
        return f"Active until {expires.replace('T', ' ').rstrip('Z')} UTC."

    # --- 3. expire -------------------------------------------------------------------------

    def expire_due(self) -> list[AccessRequest]:
        """Close old pending requests and remove every grant whose time is up.

        Safe to run as often as you like; one failing request never blocks the others.
        """
        now = self.clock()
        for request in self.store.pending_created_before(now - PENDING_TIMEOUT):
            if self.store.close_if_pending(request.id, "TIMED_OUT"):
                self._update_message(
                    request, "Closed: not decided within 24 hours. Ask again if still needed."
                )

        expired = []
        for request in self.store.due_for_expiry(now):
            try:
                if request.added_by_us:
                    self.okta.remove_from_group(request.okta_group_id, request.okta_user_id)
            except OktaError as exc:
                # Stay APPROVED so the next run tries again; never mark access as gone if it isn't.
                log.error("Could not remove access for request #%s: %s", request.id, exc)
                continue
            self.store.set_status(request.id, "EXPIRED")
            self._update_message(request, "Expired: access was removed automatically")
            expired.append(self.store.get(request.id))
        return expired

    def purge(self, older_than_days: int) -> int:
        """Delete closed requests older than the retention period."""
        return self.store.purge(self.clock() - timedelta(days=older_than_days))

    def _update_message(self, request: AccessRequest, outcome: str) -> None:
        if not (request.slack_channel and request.slack_ts):
            return
        header = f"*Access request #{request.id}*: {request.requester} → *{request.group_key}*"
        text = f"{header} ({request.hours}h)\n{outcome}"
        try:
            self.slack.update(request.slack_channel, request.slack_ts, text)
        except SlackError as exc:  # the decision is already saved; Slack is only the display
            log.warning("Could not update Slack message for request #%s: %s", request.id, exc)
