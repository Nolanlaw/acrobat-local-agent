"""Single-use authorizations owned by the external Acrobat controller."""

from __future__ import annotations

import hashlib
import math
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from .session import file_identity


class AuthorizationError(PermissionError):
    """The grant is absent, expired, spent, or mismatched."""


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _binding(job_id: str, input_sha256: str, staged_target: Path, allowed_op: str) -> tuple[str, str, Path, str]:
    if not job_id or not allowed_op or not re.fullmatch(r"[0-9a-fA-F]{64}", input_sha256):
        raise AuthorizationError("A job, an operation and its source SHA-256 are required")
    staged_target = Path(staged_target)
    if not staged_target.is_absolute():
        raise AuthorizationError("The staged target must be an absolute path")
    try:
        target = staged_target.resolve(strict=True)
    except OSError as error:
        raise AuthorizationError("The staged target is unavailable") from error
    if not target.is_file():
        raise AuthorizationError("The staged target must be a file")
    return job_id, input_sha256.lower(), target, allowed_op


class ControllerAuthorization:
    """Keep the database and staged directory under controller write ownership.

    A successful consume returns the path stored at issuance. Always send that
    path to the Acrobat adapter. The caller's proposed destination is a claim.
    """

    def __init__(self, database: Path):
        self.database = Path(database)
        with closing(self._connect()) as db, db:
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS authorizations (
                token_sha256 TEXT PRIMARY KEY, job_id TEXT NOT NULL, input_sha256 TEXT NOT NULL,
                target TEXT NOT NULL, target_key TEXT NOT NULL, target_sha256 TEXT NOT NULL,
                allowed_op TEXT NOT NULL, issued_at REAL NOT NULL, expires_at REAL NOT NULL,
                consumed_at REAL
            )""")

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.database, timeout=10)

    def issue(self, *, job_id: str, input_sha256: str, staged_target: Path, allowed_op: str, ttl_seconds: float = 60) -> str:
        job, digest, target, operation = _binding(job_id, input_sha256, staged_target, allowed_op)
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be finite and positive")
        staged_digest = file_identity(target).sha256
        token = secrets.token_urlsafe(32)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = time.time()
            db.execute("INSERT INTO authorizations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)",
                       (_token_digest(token), job, digest, str(target), os.path.normcase(str(target)),
                        staged_digest, operation, now, now + ttl_seconds))
        return token

    def consume(self, token: str, *, job_id: str, input_sha256: str, staged_target: Path, allowed_op: str) -> Path:
        job, digest, target, operation = _binding(job_id, input_sha256, staged_target, allowed_op)
        staged_digest = file_identity(target).sha256
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = time.time()
            row = db.execute("""UPDATE authorizations SET consumed_at = ?
                WHERE token_sha256 = ? AND job_id = ? AND input_sha256 = ? AND target_key = ?
                AND target_sha256 = ? AND allowed_op = ? AND consumed_at IS NULL
                AND issued_at <= ? AND expires_at > ? RETURNING target""",
                             (now, _token_digest(token), job, digest, os.path.normcase(str(target)),
                              staged_digest, operation, now, now)).fetchone()
            if row is None:
                raise AuthorizationError("Authorization expired, already consumed, or does not match the job binding")
            return Path(row[0])
