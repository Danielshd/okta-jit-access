# okta-jit-access

[![CI](https://github.com/Danielshd/okta-jit-access/actions/workflows/ci.yml/badge.svg)](https://github.com/Danielshd/okta-jit-access/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**Just-in-time access for Okta.** People ask for temporary membership in a sensitive Okta group from Slack, an approver clicks **Approve**, and the access is **removed automatically** when the time is up.

```text
/jit-access prod-db-read 2 Investigating INC-1234 data issue
```

## Why I built it

In IT, a big share of access requests are really temporary: "I need the production database for an incident", "give me admin on this tool for the migration", "the contractor needs access until Friday". The usual process is a ticket, an approval, someone adds the person to a group... and then **nobody removes it**. Temporary access quietly becomes standing access, which is exactly what attackers and auditors look for.

Doing this by hand for many requests taught me what a good process needs:

- a **business reason** for every request,
- an approval from the **right person** (the manager, or the owner of the system),
- **never** self-approval,
- an automatic **end date**,
- and a record of who asked, who approved and when it ended.

This service puts those rules in code, in the place people already work (Slack), on top of the identity provider that already controls app access (Okta groups).

## How it works

```mermaid
sequenceDiagram
    actor R as Requester
    actor A as Approver (manager)
    participant S as Slack
    participant J as okta-jit-access
    participant O as Okta

    R->>S: /jit-access prod-db-read 2 INC-1234
    S->>J: POST /slack/commands (signed)
    J->>O: Is the requester active? Who is their manager?
    J->>S: Post request with Approve / Deny buttons
    A->>S: Clicks Approve
    S->>J: POST /slack/actions (signed)
    J->>J: Approver allowed? Not the requester? Still pending?
    J->>O: Add requester to the Okta group
    J->>S: Update message: "Approved, active until 11:00 UTC"
    Note over J: Every minute: find expired grants
    J->>O: Remove requester from the group
    J->>S: Update message: "Expired: access removed"
```

Because the access is an **Okta group**, it works for anything Okta controls: an app assignment, an AWS role through SSO, a database proxy, a VPN profile. The service never touches those systems directly.

## The rules

All rules live in `service.py` and are covered by tests.

| Rule | Example message the user sees |
| --- | --- |
| The group must be in the policy file | `Unknown group 'root'. Available: aws-admin, prod-db-read` |
| Duration between 1 hour and the group's maximum | `'prod-db-read' can be requested for 1 to 4 hours` |
| A real business reason (10+ characters) | `Please give a business reason (at least 10 characters), e.g. a ticket number` |
| Requester must be an active Okta user | `Your Okta account was not found or is not active` |
| One open request or active grant per group (also enforced by a unique database index) | `You already have an open request or active access for 'prod-db-read'` |
| No request for a group you are already in | `You are already a member of 'prod-db-read'` |
| Approver = the manager in Okta and/or named people | `Only boss@example.com can decide on this request` |
| Nobody approves their own request | `You cannot approve your own request` |
| A request is decided once | `Request #12 is already approved` |
| Facts are re-checked at approval time | Requester still active, approver still their manager and still active |
| Undecided requests close after 24 hours | `Closed: not decided within 24 hours` |
| Access ends automatically | Removed by the expiry job; retried until Okta confirms |

## The policy file

Which groups can be requested, for how long and by whose approval is a TOML file kept in git, so every change to the policy is reviewed in a pull request:

```toml
manager_attribute = "managerEmail"   # Okta profile attribute with the manager's email

[groups.prod-db-read]
okta_group_id = "00g1abcd2EFGH3ijk4x7"
description = "Read-only access to production databases"
max_hours = 4
approvers = ["manager"]

[groups.aws-admin]
okta_group_id = "00g9zyxw8VUTS7rqp6x7"
description = "AWS administrator role (via Okta SSO)"
max_hours = 2
approvers = ["security-lead@example.com", "cto@example.com"]
```

`"manager"` means the requester's manager from Okta; emails are named approvers. See [`policy.example.toml`](policy.example.toml).

## Security design

| Threat | Protection |
| --- | --- |
| Someone calls the endpoints directly to approve themselves | Every request must carry a valid **Slack signature** (HMAC-SHA256 with the signing secret), compared in constant time. Unsigned or tampered requests get `401`. |
| Replay of an old, captured request | Requests older than **5 minutes** are rejected. |
| Two approvers click at the same time | The decision is saved with `UPDATE ... WHERE status = 'PENDING'`: exactly one click wins. |
| The service itself is compromised | The Okta token should belong to a **custom admin role that can only manage membership of the JIT groups**, so it cannot touch anything else. |
| Access silently stays | If removal fails, the grant stays `APPROVED` and is retried every minute. The service never marks access as removed unless Okta confirmed it. If an add times out, it is immediately undone; if even that can't be confirmed, the grant stays on the expiry list. |
| Expiry removes someone's permanent access | Expiry only removes membership **this service added**. People already in the group can't request it, and if they were added permanently while a request waited, nothing is removed at the end. |
| Okta or Slack is down | Every network error is handled: the user gets a clear message, one failing grant never stops the expiry run, and a request whose Slack message could not be posted is closed so it can be retried. |
| Hostile requests crash the service | Signature headers are parsed defensively (ASCII digits only, bounded length, byte comparison), so bad input gets `401`, never a crash. |
| No evidence for audits | Every request, decision, approver, timestamp and expiry is a row in SQLite. |
| Secrets in code | Tokens come from environment variables. The policy file contains no secrets. |

## Data and privacy

| Data | Where | Why |
| --- | --- | --- |
| Requester and approver work emails, Okta user ID, group, reason, timestamps | SQLite `requests` table | The audit trail: who had which access, why, approved by whom, until when |
| Request ID and group name | Application logs | Operations. Logs never contain emails (HTTP client URL logging is turned off). |

No passwords, Slack message history or other profile data are stored. Keep the history as long as your access-review policy requires, then delete it:

```bash
jit-access purge --older-than-days 365   # deletes closed requests; open ones are always kept
```

## Tech stack and why

| Technology | Why I chose it |
| --- | --- |
| **FastAPI** | Small, fast web framework. Gives easy access to the **raw request body**, which the Slack signature check needs, and has a built-in test client. |
| **SQLite** (standard library) | One file, nothing to run or patch. Enough for one company's access requests, and the conditional `UPDATE` makes decisions atomic. |
| **httpx** | HTTP client for the Okta and Slack APIs, with timeouts. |
| **Slack Block Kit** | Interactive Approve / Deny buttons inside the message, and private (ephemeral) replies. |
| **TOML + `tomllib`** (standard library) | A readable policy file that can be reviewed in pull requests, parsed without extra dependencies. |
| **asyncio background task** | Runs the expiry job every minute inside the service. `jit-access expire` does the same once, for cron. |
| **pytest + respx + FastAPI TestClient** | Tests the rules with fakes and a controllable clock (no waiting for hours), the Slack endpoints with real signatures, and the API clients with faked HTTP. |
| **Docker** (non-root) + **GitHub Actions** + **Trivy** | Reproducible image, CI on Python 3.11 to 3.13, image vulnerability gate. |

## Setup

### 1. Okta

1. Create the groups people can request (for example `JIT-prod-db-read`) and assign them to the apps or roles they unlock.
2. Create a service user and a **custom admin role** with *Manage group membership* and *View users*, limited to a **resource set that contains only the JIT groups**. Create an API token as that user.
3. Make sure users have a manager email in their Okta profile (often synced from the HR system) and set `manager_attribute` to that attribute's name.

### 2. Slack

Create an app from [`slack-app-manifest.yml`](slack-app-manifest.yml) (replace the URLs with your service's URL), install it, invite the bot to the approvals channel and copy the **bot token** and **signing secret**.

### 3. Run

```bash
cp .env.example .env                      # fill in the values
cp policy.example.toml policy.toml        # your groups
docker build -t okta-jit-access .
docker run --env-file .env -p 8000:8000 \
  -v "$PWD/policy.toml:/app/policy.toml:ro" -v jit-data:/data okta-jit-access
```

Or without Docker: `pip install . && jit-access serve`.

Request states: `PENDING` → `APPROVED` → `EXPIRED`, or `DENIED`, `TIMED_OUT` (not decided in 24h) or `FAILED` (Okta refused, the requester left, or Slack could not be reached).

The service must be reachable by Slack over HTTPS (for example behind your load balancer or reverse proxy).

## Run the tests

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest -q
```

## Project structure

```
jit_access/
├── app.py       # FastAPI endpoints for Slack, signature check, expiry loop
├── service.py   # the rules: request, decide, expire
├── store.py     # SQLite storage and the atomic decision update
├── okta.py      # get user, add to group, remove from group
├── slack.py     # signature verification, messages with buttons
├── config.py    # environment settings + policy file validation
└── __main__.py  # `jit-access serve`, `expire` and `purge`
tests/           # rules, endpoints with signed requests, API clients, config
```

## Limitations and next steps

- **One instance.** SQLite and the in-process expiry loop assume a single container. For high availability, use PostgreSQL and run `jit-access expire` from a scheduler.
- **Slack's 3-second limit.** Requests are handled inline, which is fine for normal API latency; a queue would make it bulletproof.
- **Early revoke.** A "Revoke now" button for the requester or approver.
- **Break-glass:** an emergency group that is granted immediately and alerts security, for incidents at night.
- Send every decision to a SIEM as well as SQLite.

## License

[MIT](LICENSE)
