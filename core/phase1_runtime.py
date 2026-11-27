"""Bind MCP write operations to verified private copies and durable job receipts."""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .handoff import write_handoff
from .session import DocumentSession, file_identity
from .wal import OperationConflict, OperationLedger


class Phase1Error(ValueError):
    pass


@dataclass
class _Active:
    document: DocumentSession
    digest: str
    lock: object = field(default_factory=threading.RLock)
    open: bool = True

    def check(self):
        if not self.open or file_identity(self.document.staged_path).sha256 != self.digest:
            raise Phase1Error("SESSION_COPY_CHANGED_OR_CLOSED")


def _receipt(operation):
    return {"job_id": operation.operation_key, "state": operation.state,
            "cancel_requested": operation.cancel_requested, "evidence": operation.evidence}


class Phase1Runtime:
    def __init__(self, ledger: OperationLedger):
        self.ledger = ledger
        self.sessions = {}
        self.lock = threading.RLock()

    def begin(self, source: Path, output: Path) -> dict:
        document = DocumentSession(source, output)
        document.__enter__()
        session_id = uuid.uuid4().hex
        with self.lock:
            self.sessions[session_id] = _Active(document, document.version.disk.sha256)
        return self.status(session_id)

    def _session(self, session_id):
        with self.lock:
            active = self.sessions.get(session_id)
        if active is None:
            raise Phase1Error("SESSION_NOT_FOUND")
        return active

    def status(self, session_id: str) -> dict:
        active = self._session(session_id)
        with active.lock:
            active.check()
            document = active.document
            return {"session_id": session_id, "state": "open", "input_sha256": document.version.disk.sha256,
                    "staged_sha256": active.digest, "staged_target": str(document.staged_path),
                    "output_path": str(document.output)}

    def _close(self, active, session_id):
        active.open = False
        with self.lock:
            self.sessions.pop(session_id, None)
        active.document.abort()

    def finish(self, session_id: str, *, commit: bool, handoff_path: Path | None = None) -> dict:
        active = self._session(session_id)
        with active.lock:
            if not active.open:
                raise Phase1Error("SESSION_NOT_FOUND")
            if not commit:
                self._close(active, session_id)
                return {"session_id": session_id, "state": "aborted"}
            active.check()
            document = active.document
            if handoff_path is not None and (handoff_path.exists() or handoff_path.is_symlink()
                                             or handoff_path.parent.resolve() != document.output.parent):
                raise Phase1Error("HANDOFF_REQUIRES_A_NEW_FILE_NEXT_TO_THE_PDF")
            output = document.commit(lambda path: file_identity(path).sha256 == active.digest)
            self._close(active, session_id)
            result = {"session_id": session_id, "state": "committed",
                      "file_path": str(output), "sha256": active.digest}
            if handoff_path is not None:
                try:
                    result["handoff"] = write_handoff(handoff_path, operation="pdf_session",
                                                      artifacts={"pdf": output})
                except (ValueError, OSError):
                    result["handoff_error"] = "HANDOFF_WRITE_FAILED"
            return result

    def close(self):
        with self.lock:
            items = list(self.sessions.items())
        for session_id, active in items:
            with active.lock:
                if active.open:
                    self._close(active, session_id)

    @staticmethod
    def job_id(value: str | None = None) -> str:
        if value is None:
            return uuid.uuid4().hex
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", value):
            raise Phase1Error("INVALID_JOB_ID")
        return value

    def job_status(self, job_id: str) -> dict:
        try:
            return _receipt(self.ledger.get(self.job_id(job_id)))
        except KeyError:
            raise Phase1Error("JOB_NOT_FOUND") from None

    def cancel(self, job_id: str) -> dict:
        try:
            status = self.ledger.cancel(self.job_id(job_id))
            return {**self.job_status(job_id), "cancellation": status}
        except KeyError:
            raise Phase1Error("JOB_NOT_FOUND") from None

    def _claim(self, job_id, request, destination):
        operation = self.ledger.accept(job_id, request)
        if operation.state in ("published", "needs_reconcile") and operation.evidence is not None:
            evidence = operation.evidence
            if destination.is_file() and file_identity(destination).sha256 == evidence.get("output_sha256"):
                if operation.state == "needs_reconcile":
                    operation = self.ledger.transition(job_id, "needs_reconcile", "published")
                return _receipt(operation)
        if operation.state != "accepted":
            raise Phase1Error("JOB_" + operation.state.upper())
        self.ledger.transition(job_id, "accepted", "applying")
        return None

    def _prepare_publication(self, job_id, digest, result):
        evidence = {"output_sha256": digest, "result": result}
        self.ledger.transition(job_id, "applying", "staged")
        self.ledger.transition(job_id, "staged", "verified")
        self.ledger.transition(job_id, "verified", "needs_reconcile", evidence=evidence)

    def _fail(self, job_id, *, failure, publication_attempted):
        operation = self.ledger.get(job_id)
        if operation.state == "applying" and operation.cancel_requested:
            self.ledger.finish_cancel(job_id)
        elif operation.state in ("applying", "staged", "verified", "needs_reconcile") and not publication_attempted:
            try:
                self.ledger.transition(job_id, operation.state, "failed", evidence={"error": failure})
            except OperationConflict:
                # A concurrent cancellation won the transition.
                operation = self.ledger.get(job_id)
                if operation.state == "applying" and operation.cancel_requested:
                    self.ledger.finish_cancel(job_id)
                elif operation.state != "cancelled":
                    raise

    def apply(self, *, job_id, request, mutate, source=None, output=None, session_id=None, private_receipt=False):
        """Run an engine on an isolated candidate, then record intent before publication."""
        job_id = self.job_id(job_id)
        if session_id is not None:
            if source is not None or output is not None:
                raise Phase1Error("CHOOSE_SESSION_OR_SOURCE_AND_OUTPUT")
            active = self._session(session_id)
            with active.lock:
                active.check()
                document = active.document
                return self._apply(job_id, {**request, "session_id": session_id}, mutate, document,
                                   active=active, private_receipt=private_receipt)
        if source is None or output is None:
            raise Phase1Error("SOURCE_AND_OUTPUT_REQUIRED")
        document = DocumentSession(source, output)
        identity = file_identity(document.source)
        request = {**request, "source": str(document.source), "output": str(document.output), "input_sha256": identity.sha256}
        replay = self._claim(job_id, request, document.output)
        if replay is not None:
            return replay
        try:
            with document:
                if identity != document.version.disk:
                    raise Phase1Error("SOURCE_CHANGED_BEFORE_WRITE")
                return self._apply(job_id, request, mutate, document, private_receipt=private_receipt)
        except Exception:
            if self.ledger.get(job_id).state == "applying":
                self._fail(job_id, failure="PDF_WRITE_FAILED", publication_attempted=False)
            raise

    def _apply(self, job_id, request, mutate, document, *, active=None, private_receipt=False):
        staged = document.staged_path
        if active is not None:
            replay = self._claim(job_id, request, staged)
            if replay is not None:
                return replay
        attempted = False
        try:
            with tempfile.TemporaryDirectory(prefix=".candidate-", dir=staged.parent) as folder:
                candidate = Path(folder) / "result.pdf"
                result = mutate(staged, candidate)
                digest = file_identity(candidate).sha256
                if not private_receipt and "file_path" in result:
                    result["file_path"] = str(staged if active is not None else document.output)
                self._prepare_publication(job_id, digest, result)
                if active is not None:
                    active.check()
                os.replace(candidate, staged)
                if active is not None:
                    active.digest = digest
                    attempted = True
                else:
                    def verify(path):
                        return file_identity(path).sha256 == digest

                    attempted = True
                    document.commit(verify)
            return _receipt(self.ledger.transition(job_id, "needs_reconcile", "published"))
        except Exception as error:
            self._fail(job_id, failure=getattr(error, "code", "PDF_WRITE_FAILED"), publication_attempted=attempted)
            if self.ledger.get(job_id).state == "cancelled":
                raise Phase1Error("JOB_CANCELLED") from None
            raise

    def authorized_fix(self, *, session_id, job_id, request, fix, verify):
        """Use the controller's exact staged path and restore it if the fix cannot be accepted."""
        job_id = self.job_id(job_id)
        active = self._session(session_id)
        with active.lock:
            active.check()
            document = active.document
            staged = document.staged_path
            replay = self._claim(job_id, {**request, "session_id": session_id}, staged)
            if replay is not None:
                return replay
            try:
                with tempfile.TemporaryDirectory(prefix=".preflight-", dir=staged.parent) as folder:
                    backup = Path(folder) / "before.pdf"
                    shutil.copyfile(staged, backup)
                    try:
                        result = fix(document.source, staged)
                        digest = file_identity(staged).sha256
                        verify(staged)
                        if file_identity(staged).sha256 != digest:
                            raise Phase1Error("SESSION_COPY_CHANGED_DURING_VERIFICATION")
                        self._prepare_publication(job_id, digest, result)
                    except Exception:
                        os.replace(backup, staged)
                        raise
            except Exception:
                self._fail(job_id, failure="PREFLIGHT_FIX_FAILED", publication_attempted=False)
                if self.ledger.get(job_id).state == "cancelled":
                    raise Phase1Error("JOB_CANCELLED") from None
                raise
            active.digest = digest
            return _receipt(self.ledger.transition(job_id, "needs_reconcile", "published"))
