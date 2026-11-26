"""Settings (secrets from environment variables) and the access policy (a TOML file in git)."""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

MANAGER = "manager"  # special approver value: the requester's manager from Okta


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class GroupPolicy:
    key: str
    okta_group_id: str
    description: str
    max_hours: int
    approvers: tuple[str, ...]  # emails and/or "manager"


@dataclass(frozen=True)
class Settings:
    okta_org_url: str
    okta_api_token: str
    slack_bot_token: str
    slack_signing_secret: str
    slack_channel: str
    database_path: str
    manager_attribute: str
    groups: dict[str, GroupPolicy] = field(default_factory=dict)


def load_policy(path: Path) -> tuple[str, dict[str, GroupPolicy]]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    manager_attribute = data.get("manager_attribute", "managerEmail")
    groups = {}
    for key, raw in (data.get("groups") or {}).items():
        try:
            policy = GroupPolicy(
                key=key,
                okta_group_id=str(raw["okta_group_id"]),
                description=str(raw.get("description", "")),
                max_hours=int(raw["max_hours"]),
                approvers=tuple(str(a).lower() for a in raw["approvers"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigError(f"Group '{key}' in {path} is missing or has an invalid field: {exc}") from exc
        if not 1 <= policy.max_hours <= 72:
            raise ConfigError(f"Group '{key}': max_hours must be between 1 and 72")
        if not policy.approvers:
            raise ConfigError(f"Group '{key}': needs at least one approver")
        groups[key] = policy
    if not groups:
        raise ConfigError(f"No groups defined in {path}")
    return manager_attribute, groups


def load_settings(env: Mapping[str, str] = os.environ) -> Settings:
    required = ["OKTA_ORG_URL", "OKTA_API_TOKEN", "SLACK_BOT_TOKEN", "SLACK_SIGNING_SECRET", "SLACK_CHANNEL"]
    missing = [name for name in required if not env.get(name)]
    if missing:
        raise ConfigError(f"Missing environment variables: {', '.join(missing)}")
    if not env["OKTA_ORG_URL"].startswith("https://"):
        raise ConfigError("OKTA_ORG_URL must start with https://")
    manager_attribute, groups = load_policy(Path(env.get("POLICY_FILE", "policy.toml")))
    return Settings(
        okta_org_url=env["OKTA_ORG_URL"],
        okta_api_token=env["OKTA_API_TOKEN"],
        slack_bot_token=env["SLACK_BOT_TOKEN"],
        slack_signing_secret=env["SLACK_SIGNING_SECRET"],
        slack_channel=env["SLACK_CHANNEL"],
        database_path=env.get("DATABASE_PATH", "jit-access.db"),
        manager_attribute=manager_attribute,
        groups=groups,
    )
