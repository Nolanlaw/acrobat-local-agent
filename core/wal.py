"""Durable operation receipts, idempotency and cooperative cancellation."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path


class OperationConflict(RuntimeError):
    """An operation key already names a different request or state."""


@dataclass(frozen=True)
class Operation:
    operation_key: str
    request_sha256: str
    state: str
    cancel_requested: bool
    evidence: dict | None


_TRANSITIONS = {
    "accepted": {"applying"},
    "applying": {"staged", "needs_reconcile", "failed"},
    "staged": {"verified", "needs_reconcile", "failed"},
    "verified": {"published", "needs_reconcile", "failed"},
    "needs_reconcile": {"staged", "verified", "published", "cancelled", "failed"},
}


def _json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


class OperationLedger:
    """SQLite WAL stores one binding and latest receipt per operation key.

    Use ``verified -> needs_reconcile`` to record a publish intent before an
    external filesystem or host commit. If interrupted, inspect the stored
    evidence before resolving the operation or retrying any write.
    """

    def __init__(self, path: Path, *, read_only: bool = False):
        self.path = Path(path)
        self.read_only = read_only
        if read_only:
            return
        with closing(self._connect()) as db, db:
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS operations (
                operation_key TEXT PRIMARY KEY, request_sha256 TEXT NOT NULL,
                state TEXT NOT NULL, cancel_requested INTEGER NOT NULL DEFAULT 0,
                evidence TEXT
            )""")

    def _connect(self) -> sqlite3.Connection:
        if self.read_only:
            return sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
        return sqlite3.connect(self.path, timeout=10)

    @staticmethod
    def _read(db: sqlite3.Connection, key: str) -> Operation:
        row = db.execute("SELECT * FROM operations WHERE operation_key = ?", (key,)).fetchone()
        if row is None:
            raise KeyError(key)
        return Operation(row[0], row[1], row[2], bool(row[3]), json.loads(row[4]) if row[4] is not None else None)

    def get(self, operation_key: str) -> Operation:
        with closing(self._connect()) as db:
            return self._read(db, operation_key)

    def accept(self, operation_key: str, normalized_request: dict) -> Operation:
        if not operation_key:
            raise ValueError("operation_key is required")
        digest = hashlib.sha256(_json(normalized_request).encode("utf-8")).hexdigest()
        with closing(self._connect()) as db, db:
            db.execute("INSERT INTO operations (operation_key, request_sha256, state) VALUES (?, ?, 'accepted') "
                       "ON CONFLICT(operation_key) DO NOTHING", (operation_key, digest))
            existing = self._read(db, operation_key)
            if existing.request_sha256 != digest:
                raise OperationConflict(f"operation_key already names a different request: {operation_key}")
            return existing

    def transition(self, operation_key: str, expected: str, state: str, *, evidence: dict | None = None) -> Operation:
        if state not in _TRANSITIONS.get(expected, ()):
            raise ValueError(f"Invalid transition: {expected} -> {state}")
        payload = _json(evidence) if evidence is not None else None
        resolves_side_effect = state == "needs_reconcile" or (
            expected == "needs_reconcile" and state in {"published", "cancelled"}
        )
        with closing(self._connect()) as db, db:
            # Reconciliation remains possible when a cancellation races an in-flight write.
            update = db.execute("""UPDATE operations SET state = ?, evidence = COALESCE(?, evidence),
                cancel_requested = CASE WHEN ? = 'cancelled' THEN 0 ELSE cancel_requested END
                WHERE operation_key = ? AND state = ?
                AND (cancel_requested = 0 OR ?)""",
                                (state, payload, state, operation_key, expected, resolves_side_effect))
            if update.rowcount != 1:
                current = self._read(db, operation_key)
                raise OperationConflict(f"Expected {expected}: current state is {current.state}, "
                                        f"cancellation requested={current.cancel_requested}")
            return self._read(db, operation_key)

    def cancel(self, operation_key: str) -> str:
        """Return cancelled, cancel_requested, needs_reconcile, or too_late."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            current = self._read(db, operation_key)
            if current.state in ("published", "failed"):
                return "too_late"
            if current.state == "needs_reconcile":
                return "needs_reconcile"
            if current.state == "applying":
                db.execute("UPDATE operations SET cancel_requested = 1 WHERE operation_key = ?", (operation_key,))
                return "cancel_requested"
            db.execute("UPDATE operations SET state = 'cancelled' WHERE operation_key = ?", (operation_key,))
            return "cancelled"

    def finish_cancel(self, operation_key: str) -> Operation:
        """Acknowledge the cancel only after the applying worker has stopped safely."""
        with closing(self._connect()) as db, db:
            updated = db.execute("UPDATE operations SET state = 'cancelled', cancel_requested = 0 "
                                 "WHERE operation_key = ? AND state = 'applying' AND cancel_requested = 1", (operation_key,))
            if updated.rowcount != 1:
                raise OperationConflict("No in-flight cancellation to acknowledge")
            return self._read(db, operation_key)
