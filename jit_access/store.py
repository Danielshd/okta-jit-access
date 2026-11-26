"""Request storage in SQLite. Every request, decision and expiry is kept as the audit trail."""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    requester     TEXT NOT NULL,
    okta_user_id  TEXT NOT NULL,
    group_key     TEXT NOT NULL,
    okta_group_id TEXT NOT NULL,
    hours         INTEGER NOT NULL,
    reason        TEXT NOT NULL,
    approvers     TEXT NOT NULL,               -- JSON list of emails
    status        TEXT NOT NULL,               -- PENDING, APPROVED, DENIED, EXPIRED, TIMED_OUT, FAILED
    added_by_us   INTEGER NOT NULL DEFAULT 0,  -- 1 only if this service added the membership
    decided_by    TEXT,
    created_at    TEXT NOT NULL,
    decided_at    TEXT,
    expires_at    TEXT,
    slack_channel TEXT,
    slack_ts      TEXT,
    error         TEXT
);
CREATE INDEX IF NOT EXISTS idx_requests_status ON requests (status, expires_at);
-- At most one open request per person and group, enforced by the database itself,
-- so two requests sent at the same moment cannot both get through.
CREATE UNIQUE INDEX IF NOT EXISTS one_open_request ON requests (requester, group_key)
    WHERE status IN ('PENDING', 'APPROVED');
"""


class DuplicateRequest(Exception):
    """The person already has an open request or active access for this group."""


@dataclass
class AccessRequest:
    id: int
    requester: str
    okta_user_id: str
    group_key: str
    okta_group_id: str
    hours: int
    reason: str
    approvers: list[str]
    status: str
    added_by_us: int
    decided_by: str | None
    created_at: str
    decided_at: str | None
    expires_at: str | None
    slack_channel: str | None
    slack_ts: str | None
    error: str | None


class Store:
    def __init__(self, path: str):
        # One connection shared by the web server threads, protected by a lock.
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock, self._db:
            self._db.executescript(SCHEMA)

    def create(self, *, requester, okta_user_id, group_key, okta_group_id, hours, reason, approvers, now):
        try:
            with self._lock, self._db:
                cursor = self._db.execute(
                    "INSERT INTO requests (requester, okta_user_id, group_key, okta_group_id, hours, reason,"
                    " approvers, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)",
                    (
                        requester,
                        okta_user_id,
                        group_key,
                        okta_group_id,
                        hours,
                        reason,
                        json.dumps(approvers),
                        iso(now),
                    ),
                )
        except sqlite3.IntegrityError as exc:  # the one_open_request index
            raise DuplicateRequest from exc
        return self.get(cursor.lastrowid)

    def get(self, request_id: int) -> AccessRequest | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM requests WHERE id = ?", (request_id,)).fetchone()
        return to_request(row) if row else None

    def open_request(self, requester: str, group_key: str) -> AccessRequest | None:
        """A pending request, or an approved one whose access has not been removed yet."""
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM requests WHERE requester = ? AND group_key = ?"
                " AND status IN ('PENDING', 'APPROVED') ORDER BY id DESC LIMIT 1",
                (requester, group_key),
            ).fetchone()
        return to_request(row) if row else None

    def set_slack_message(self, request_id: int, channel: str, ts: str) -> None:
        with self._lock, self._db:
            self._db.execute(
                "UPDATE requests SET slack_channel = ?, slack_ts = ? WHERE id = ?", (channel, ts, request_id)
            )

    def decide(self, request_id: int, status: str, decided_by: str, now: datetime, expires_at=None) -> bool:
        """Record a decision only if the request is still PENDING.

        The WHERE clause makes this atomic: if two approvers click at the same moment,
        exactly one update succeeds and the other gets False.
        """
        with self._lock, self._db:
            cursor = self._db.execute(
                "UPDATE requests SET status = ?, decided_by = ?, decided_at = ?, expires_at = ?"
                " WHERE id = ? AND status = 'PENDING'",
                (status, decided_by, iso(now), iso(expires_at) if expires_at else None, request_id),
            )
        return cursor.rowcount == 1

    def set_status(self, request_id: int, status: str, error: str | None = None) -> None:
        with self._lock, self._db:
            self._db.execute(
                "UPDATE requests SET status = ?, error = ? WHERE id = ?", (status, error, request_id)
            )

    def set_error(self, request_id: int, error: str) -> None:
        with self._lock, self._db:
            self._db.execute("UPDATE requests SET error = ? WHERE id = ?", (error, request_id))

    def mark_added_by_us(self, request_id: int) -> None:
        with self._lock, self._db:
            self._db.execute("UPDATE requests SET added_by_us = 1 WHERE id = ?", (request_id,))

    def close_if_pending(self, request_id: int, status: str, error: str | None = None) -> bool:
        with self._lock, self._db:
            cursor = self._db.execute(
                "UPDATE requests SET status = ?, error = ? WHERE id = ? AND status = 'PENDING'",
                (status, error, request_id),
            )
        return cursor.rowcount == 1

    def due_for_expiry(self, now: datetime) -> list[AccessRequest]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM requests WHERE status = 'APPROVED' AND expires_at <= ? ORDER BY expires_at",
                (iso(now),),
            ).fetchall()
        return [to_request(r) for r in rows]

    def pending_created_before(self, cutoff: datetime) -> list[AccessRequest]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM requests WHERE status = 'PENDING' AND created_at <= ? ORDER BY id",
                (iso(cutoff),),
            ).fetchall()
        return [to_request(r) for r in rows]

    def purge(self, before: datetime) -> int:
        """Delete closed requests created before a date (data retention). Open ones are kept."""
        with self._lock, self._db:
            cursor = self._db.execute(
                "DELETE FROM requests WHERE created_at < ? AND status NOT IN ('PENDING', 'APPROVED')",
                (iso(before),),
            )
        return cursor.rowcount


def to_request(row: sqlite3.Row) -> AccessRequest:
    data = dict(row)
    data["approvers"] = json.loads(data["approvers"])
    return AccessRequest(**data)


def iso(moment: datetime) -> str:
    """UTC timestamps in one fixed format, so SQL string comparison equals time comparison."""
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
