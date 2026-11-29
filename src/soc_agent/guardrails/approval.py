"""Expiring, one-use human approvals for externally shared indicators."""
from __future__ import annotations

import hashlib
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def _now() -> datetime:
    return datetime.now(timezone.utc)


class ApprovalStore:
    ALLOWED_ACTIONS = {"external_indicator_lookup", "disable_account", "isolate_endpoint", "revoke_session", "block_indicator"}

    def __init__(self, db_path: str | Path, *, ttl_seconds: int = 600):
        if not 30 <= ttl_seconds <= 3600:
            raise ValueError("approval lifetime must be between 30 seconds and one hour")
        self.db_path = Path(db_path)
        self.ttl_seconds = ttl_seconds
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS approvals (id TEXT PRIMARY KEY, action TEXT NOT NULL, resource_hash TEXT NOT NULL, status TEXT NOT NULL, requested_by TEXT NOT NULL, approved_by TEXT, reason TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT)")

    def _connect(self):
        db = sqlite3.connect(self.db_path, timeout=5)
        db.row_factory = sqlite3.Row
        return db

    def request(self, action: str, resource: str, *, requested_by: str) -> dict[str, Any]:
        if action not in self.ALLOWED_ACTIONS:
            raise ValueError("unsupported approval action")
        if not resource.strip() or len(resource) > 512:
            raise ValueError("approval resource must be 1-512 characters")
        if not requested_by.strip() or len(requested_by) > 100:
            raise ValueError("requester is required")
        now = _now()
        approval_id = str(uuid.uuid4())
        resource_hash = hashlib.sha256(resource.strip().casefold().encode()).hexdigest()
        with self._connect() as db:
            db.execute("INSERT INTO approvals VALUES (?,?,?,?,?,?,?,?,?,NULL)", (approval_id, action, resource_hash, "pending", requested_by, None, "", now.isoformat(), (now + timedelta(seconds=self.ttl_seconds)).isoformat()))
        return {"approval_id": approval_id, "action": action, "resource_hash": resource_hash, "status": "pending", "expires_at": (now + timedelta(seconds=self.ttl_seconds)).isoformat()}

    def decide(self, approval_id: str, *, approved: bool, actor: str, reason: str) -> dict[str, Any]:
        if not actor.strip() or not reason.strip():
            raise ValueError("approver and decision reason are required")
        expired = False
        result: dict[str, Any] | None = None
        with self._connect() as db:
            row = db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if row is None:
                raise KeyError("unknown approval request")
            if row["status"] != "pending":
                raise ValueError("approval request is no longer pending")
            if _now() >= datetime.fromisoformat(row["expires_at"]):
                db.execute("UPDATE approvals SET status='expired' WHERE id=?", (approval_id,))
                expired = True
            else:
                status = "approved" if approved else "rejected"
                db.execute("UPDATE approvals SET status=?,approved_by=?,reason=? WHERE id=?", (status, actor[:100], reason[:500], approval_id))
                result = {"approval_id": approval_id, "status": status, "approved_by": actor[:100], "reason": reason[:500]}
        if expired:
            raise ValueError("approval request expired")
        assert result is not None
        return result

    def consume(self, approval_id: str, action: str, resource: str) -> bool:
        digest = hashlib.sha256(resource.strip().casefold().encode()).hexdigest()
        now = _now()
        with self._connect() as db:
            cursor = db.execute("UPDATE approvals SET used_at=? WHERE id=? AND status='approved' AND action=? AND resource_hash=? AND used_at IS NULL AND expires_at>?", (now.isoformat(), approval_id, action, digest, now.isoformat()))
            return cursor.rowcount == 1
