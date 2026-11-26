"""The Okta calls this service needs: look up a user, check, add and remove group membership."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import quote

import httpx


class OktaError(RuntimeError):
    """Okta refused or could not be reached. Never contains the API token."""


@dataclass(frozen=True)
class OktaUser:
    id: str
    email: str
    status: str
    manager_email: str | None


class OktaClient:
    def __init__(
        self, org_url: str, api_token: str, manager_attribute: str, http: httpx.Client | None = None
    ):
        self.base_url = org_url.rstrip("/")
        self.manager_attribute = manager_attribute
        self._http = http or httpx.Client(
            base_url=self.base_url,
            headers={"Authorization": f"SSWS {api_token}", "Accept": "application/json"},
            timeout=httpx.Timeout(10.0, connect=5.0),
        )

    def _request(self, method: str, url: str, action: str, ok_404: bool = False) -> httpx.Response:
        """One place that turns every failure (HTTP error, timeout, bad JSON) into OktaError."""
        try:
            response = self._http.request(method, url)
        except httpx.HTTPError as exc:
            raise OktaError(f"Okta could not {action}: {type(exc).__name__}") from exc
        if response.status_code == 404 and ok_404:
            return response
        if response.is_error:
            raise OktaError(f"Okta could not {action}: HTTP {response.status_code}")
        return response

    def get_user(self, login: str) -> OktaUser | None:
        response = self._request(
            "GET", f"/api/v1/users/{quote(login, safe='@.')}", "look up user", ok_404=True
        )
        if response.status_code == 404:
            return None
        try:
            user = response.json()
            profile = user.get("profile", {})
            manager = profile.get(self.manager_attribute)
            return OktaUser(
                id=user["id"],
                email=(profile.get("email") or login).lower(),
                status=user["status"],
                manager_email=manager.lower() if manager else None,
            )
        except (ValueError, KeyError, AttributeError) as exc:
            raise OktaError("Okta returned an unexpected user record") from exc

    def is_member(self, group_id: str, user_id: str) -> bool:
        """Is the user already in the group (for example permanently)?"""
        url: str | None = f"/api/v1/users/{user_id}/groups?limit=200"
        while url:
            response = self._request("GET", url, "read the user's groups")
            if any(group.get("id") == group_id for group in response.json()):
                return True
            url = response.links.get("next", {}).get("url")
            if url and not url.startswith(self.base_url + "/"):
                raise OktaError("Refusing to follow a pagination link to a different host")
        return False

    def add_to_group(self, group_id: str, user_id: str) -> None:
        self._request("PUT", f"/api/v1/groups/{group_id}/users/{user_id}", "add user to group")

    def remove_from_group(self, group_id: str, user_id: str) -> None:
        # 404 = already removed (by hand or by someone else): that's fine
        self._request(
            "DELETE", f"/api/v1/groups/{group_id}/users/{user_id}", "remove user from group", ok_404=True
        )
