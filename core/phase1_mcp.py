"""Phase 1 MCP schemas and adapters; engines own PDF verification."""

from __future__ import annotations

import atexit
import hashlib
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Annotated, Literal
from datetime import datetime

from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from .controller_auth import AuthorizationError, ControllerAuthorization
from .phase1_runtime import Phase1Error, Phase1Runtime
from .wal import OperationConflict, OperationLedger


class SafeRedactionToolError(ToolError):
    """An engine error that is safe to return for a sensitive request."""


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class _Read(_Input):
    file_path: str


class _Write(_Input):
    file_path: str | None = None
    output_path: str | None = None
    session_id: str | None = None
    job_id: str | None = None


class InspectInput(_Read):
    start_page: int = Field(default=1, ge=1)
    page_limit: int = Field(default=25, ge=1, le=100)
    password: SecretStr | None = None


class _Begin(_Read):
    action: Literal["begin"]
    output_path: str


class _SessionRef(_Input):
    action: Literal["status", "abort"]
    session_id: str


class _Commit(_Input):
    action: Literal["commit"]
    session_id: str
    handoff_path: str | None = None


SessionInput = Annotated[_Begin | _SessionRef | _Commit, Field(discriminator="action")]


class _Region(_Input):
    page: int = Field(ge=1)
    rect: tuple[float, float, float, float] = Field(description="Unrotated PDF coordinates: left, bottom, right, top")


class RedactInput(_Write):
    keywords: list[str] = Field(default_factory=list, description="Case-insensitive literal phrases")
    patterns: list[str] = Field(default_factory=list, description="Python regular expressions")
    regions: list[_Region] = Field(default_factory=list)
    source_password: SecretStr | None = None
    strip_signatures_to_new_copy: bool = False
    encrypted_attachment_policy: Literal["block", "drop"] = "block"
    keep_unaffected_forms: bool = False


class CheckInput(_Read):
    standard: str
    profile_name: str | None = None


class FixInput(_Input):
    session_id: str
    standard: str
    profile_name: str
    job_id: str
    authorization_token: SecretStr


TrustKind = Literal["explicit", "test"]


class VerifyInput(_Read):
    trust_roots: list[str] = Field(default_factory=list)
    trust_kind: TrustKind = "explicit"
    validation_time: datetime | None = None
    tsa_trust_roots: list[str] = Field(default_factory=list)


class SignInput(_Write):
    field_name: str = "Signature"
    pfx: str | None = None
    certificate: str | None = None
    private_key: str | None = None
    passphrase: SecretStr | None = None
    chain: list[str] = Field(default_factory=list)
    trust_roots: list[str] = Field(default_factory=list)
    trust_kind: TrustKind = "explicit"
    docmdp: Literal["NO_CHANGES", "FILL_FORMS", "ANNOTATIONS"] | None = None
    page: int = Field(default=1, ge=1)
    stamp_box: tuple[int, int, int, int] | None = None
    tsa_url: str | None = None
    tsa_trust_roots: list[str] = Field(default_factory=list)


class EncryptionInput(_Write):
    user_password: SecretStr
    owner_password: SecretStr
    permissions: dict[str, bool] | None = None
    linearize: bool = True
    source_password: SecretStr | None = None


class _AttachmentList(_Read):
    action: Literal["list"]
    password: SecretStr | None = None


class _AttachmentEmbed(_Write):
    action: Literal["embed"]
    attachment_path: str
    relationship: Literal["Source", "Data", "Alternative", "Supplement", "Unspecified"]
    attachment_name: str | None = None
    mime_type: str | None = None
    validate_pdfa: bool = False


AttachmentInput = Annotated[_AttachmentList | _AttachmentEmbed, Field(discriminator="action")]


class CompareInput(_Input):
    left_path: str
    right_path: str
    start_page: int = Field(default=1, ge=1)
    page_limit: int = Field(default=25, ge=1, le=100)
    dpi: int = Field(default=144, ge=36, le=300)
    pixel_tolerance: int = Field(default=0, ge=0, le=255)
    max_text_diff_chars: int = Field(default=12000, ge=0)


class _LayerList(_Read):
    action: Literal["list"]
    password: SecretStr | None = None


class _LayerSet(_Write):
    action: Literal["set"]
    layer: int = Field(ge=1)
    visible: bool
    verify_render: bool = False


LayerInput = Annotated[_LayerList | _LayerSet, Field(discriminator="action")]


class JobInput(_Input):
    job_id: str


_runtime_lock = threading.Lock()
_instance: Phase1Runtime | None = None


def _runtime(*, write=False):
    global _instance
    with _runtime_lock:
        if _instance is not None:
            return _instance
        configured = os.environ.get("ACROBAT_OPERATION_LEDGER")
        if not write:
            if configured and Path(configured).is_absolute() and Path(configured).is_file():
                return Phase1Runtime(OperationLedger(Path(configured), read_only=True))
            raise Phase1Error("JOB_OR_SESSION_NOT_FOUND")
        if configured:
            database = Path(configured)
            if not database.is_absolute():
                raise Phase1Error("OPERATION_LEDGER_REQUIRES_ABSOLUTE_PATH")
            _instance = Phase1Runtime(OperationLedger(database))
        else:
            folder = tempfile.TemporaryDirectory(prefix="acrobat-jobs-")
            _instance = Phase1Runtime(OperationLedger(Path(folder.name) / "operations.sqlite"))
            atexit.register(folder.cleanup)
        atexit.register(_instance.close)
        return _instance


def _path(value: str, *, suffix=None, read=True) -> Path:
    path = Path(value)
    if not path.is_absolute() or (suffix is not None and path.suffix.lower() != suffix):
        raise Phase1Error("ABSOLUTE_LOCAL_PATH_REQUIRED")
    if read and not path.is_file():
        raise Phase1Error("INPUT_FILE_NOT_FOUND")
    return path.resolve(strict=True) if read else path


def _pdf(value: str | None, *, read=True):
    return _path(value, suffix=".pdf", read=read) if value is not None else None


def _secret(value):
    return value.get_secret_value() if value is not None else None


def _paths(values):
    return [_path(value) for value in values]


def _fingerprint(params, exclude):
    def serialize(value):
        if isinstance(value, SecretStr):
            return value.get_secret_value()
        raise TypeError("Unexpected Phase 1 request value")

    payload = json.dumps(params.model_dump(exclude=exclude), sort_keys=True, default=serialize, allow_nan=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _submit(params, operation, mutate, *, private=False):
    source = _pdf(params.file_path)
    output = _pdf(params.output_path, read=False)
    if output is not None and output.is_symlink():
        raise Phase1Error("OUTPUT_MUST_NOT_BE_A_SYMLINK")
    result = _runtime(write=True).apply(
        job_id=params.job_id, request={"operation": operation, "payload_sha256": _fingerprint(
            params, {"job_id", "session_id", "file_path", "output_path"}
        )}, mutate=mutate, source=source, output=output, session_id=params.session_id, private_receipt=private,
    )
    # Redaction inputs and paths never enter a public redaction receipt.
    return result["evidence"]["result"] if private else result


def _preflight_router():
    from engines.preflight_router import PreflightRouter

    verapdf = os.environ.get("ACROBAT_VERAPDF")
    return PreflightRouter(verapdf=Path(verapdf) if verapdf else None)


def pdf_inspect(params: InspectInput) -> dict:
    """Inspect paginated geometry, labels, navigation, forms, signatures, attachments and layers."""
    from engines.page_model import inspect_pdf

    try:
        return inspect_pdf(_pdf(params.file_path), start_page=params.start_page, page_limit=params.page_limit,
                           password=_secret(params.password))
    except (ValueError, OSError) as error:
        raise ToolError(str(error)) from None


def pdf_session(params: SessionInput) -> dict:
    """Begin, inspect, publish or abort a private work copy. Begin returns the controller's staged target."""
    try:
        runtime = _runtime(write=params.action == "begin")
        if isinstance(params, _Begin):
            return runtime.begin(_pdf(params.file_path), _pdf(params.output_path, read=False))
        if params.action == "status":
            return runtime.status(params.session_id)
        manifest = _path(params.handoff_path, suffix=".json", read=False) if (
            isinstance(params, _Commit) and params.handoff_path is not None
        ) else None
        return runtime.finish(params.session_id, commit=params.action == "commit", handoff_path=manifest)
    except (Phase1Error, OSError) as error:
        raise ToolError(str(error)) from None


def pdf_redact_and_sanitize(params: RedactInput) -> dict:
    """Publish verified redactions. Provide a job ID to track or cancel the operation."""
    from engines.redaction_forensics import RedactionError, redact_and_sanitize

    def mutate(source, output):
        return redact_and_sanitize(
            source, output, keywords=params.keywords, patterns=params.patterns,
            regions=[region.model_dump() for region in params.regions], source_password=_secret(params.source_password),
            strip_signatures_to_new_copy=params.strip_signatures_to_new_copy,
            encrypted_attachment_policy=params.encrypted_attachment_policy, keep_unaffected_forms=params.keep_unaffected_forms,
        )

    try:
        return _submit(params, "redact", mutate, private=True)
    except RedactionError as error:
        raise SafeRedactionToolError(str(error)) from None
    except Phase1Error as error:
        raise SafeRedactionToolError(str(error)) from None
    except Exception:
        raise SafeRedactionToolError("REDACTION_REQUEST_FAILED") from None


def pdf_preflight_check(params: CheckInput) -> dict:
    """Check only. Acrobat receives bOmitFixups=True; PDF/A, PDF/UA and WTPDF use veraPDF."""
    from engines.preflight_router import PreflightError

    try:
        return _preflight_router().check_only(_pdf(params.file_path), params.standard, profile_name=params.profile_name)
    except (PreflightError, Phase1Error) as error:
        raise ToolError(str(error)) from None


def pdf_preflight_fix(params: FixInput) -> dict:
    """Fix the session copy using one single-use grant from the trusted controller."""
    import pikepdf
    from engines.page_model import DocumentProtectionError, guard_rewrite
    from engines.preflight_router import PreflightError

    database = os.environ.get("ACROBAT_CONTROLLER_AUTH_DB")
    if not database or not Path(database).is_absolute() or not Path(database).is_file():
        raise ToolError("PREFLIGHT_CONTROLLER_NOT_CONFIGURED")

    def fix(source, staged):
        guard_rewrite(staged)
        return _preflight_router().fix_on_copy(
            source, params.standard, profile_name=params.profile_name, staged_target=staged,
            job_id=params.job_id, token=_secret(params.authorization_token),
            authorization=ControllerAuthorization(Path(database)),
        )

    def verify(staged):
        with pikepdf.Pdf.open(staged, attempt_recovery=False) as pdf:
            if not len(pdf.pages):
                raise Phase1Error("PREFLIGHT_OUTPUT_HAS_NO_PAGES")

    try:
        return _runtime(write=True).authorized_fix(
            session_id=params.session_id, job_id=params.job_id,
            request={"operation": "preflight_fix", "payload_sha256": _fingerprint(params, {"job_id", "session_id"})},
            fix=fix, verify=verify,
        )
    except (AuthorizationError, DocumentProtectionError, PreflightError, Phase1Error) as error:
        raise ToolError(str(error)) from None


def pdf_verify_signature(params: VerifyInput) -> dict:
    """Verify every signature with caller-chosen roots and a stated validation time."""
    from engines.signing_pyhanko import verify_signatures

    return verify_signatures(_pdf(params.file_path), trust_roots=_paths(params.trust_roots), trust_kind=params.trust_kind,
                             validation_time=params.validation_time, tsa_trust_roots=_paths(params.tsa_trust_roots))


def pdf_sign(params: SignInput) -> dict:
    """Sign incrementally with a local PKCS#12 or PEM identity and optional TSA and visual appearance."""
    from engines.signing_pyhanko import sign_pdf

    def mutate(source, output):
        passphrase = _secret(params.passphrase)
        return sign_pdf(
            source, output, field_name=params.field_name, pfx=_path(params.pfx) if params.pfx else None,
            certificate=_path(params.certificate) if params.certificate else None,
            private_key=_path(params.private_key) if params.private_key else None,
            passphrase=passphrase.encode("utf-8") if passphrase is not None else None, chain=_paths(params.chain),
            trust_roots=_paths(params.trust_roots), trust_kind=params.trust_kind, docmdp=params.docmdp,
            page=params.page, stamp_box=params.stamp_box, tsa_url=params.tsa_url, tsa_trust_roots=_paths(params.tsa_trust_roots),
        )

    return _write_tool(params, "sign", mutate)


def pdf_encrypt_and_linearize(params: EncryptionInput) -> dict:
    """Write and read back AES-256 revision 6 with permission bits and optional Fast Web View."""
    from engines.archival_security import encrypt_and_linearize

    return _write_tool(params, "encrypt", lambda source, output: encrypt_and_linearize(
        source, output, user_password=_secret(params.user_password), owner_password=_secret(params.owner_password),
        source_password=_secret(params.source_password), permissions=params.permissions, linearize=params.linearize,
    ))


def pdf_manage_attachments(params: AttachmentInput) -> dict:
    """List associated files read-only or embed one original file into a verified copy."""
    from engines.archival_security import embed_attachment, list_attachments

    if isinstance(params, _AttachmentList):
        return {"attachments": list_attachments(_pdf(params.file_path), password=_secret(params.password))}
    return _write_tool(params, "embed_attachment", lambda source, output: embed_attachment(
        source, output, _path(params.attachment_path), relationship=params.relationship,
        name=params.attachment_name, mime_type=params.mime_type, validate_pdfa=params.validate_pdfa,
    ))


def pdf_compare(params: CompareInput) -> dict:
    """Compare corresponding physical pages by text, PDF structure and raster heat regions."""
    from engines.pdf_compare import compare_pdfs

    return compare_pdfs(_pdf(params.left_path), _pdf(params.right_path),
                        **params.model_dump(exclude={"left_path", "right_path"}))


def pdf_ocg_layers(params: LayerInput) -> dict:
    """List optional content groups read-only or set a group's default visibility on a copy."""
    from engines.archival_security import list_ocg_layers, set_ocg_visibility

    if isinstance(params, _LayerList):
        return {"layers": list_ocg_layers(_pdf(params.file_path), password=_secret(params.password))}
    return _write_tool(params, "set_layer_visibility", lambda source, output: set_ocg_visibility(
        source, output, layer=params.layer, visible=params.visible, verify_render=params.verify_render,
    ))


def _write_tool(params, operation, mutate):
    try:
        return _submit(params, operation, mutate)
    except (ValueError, OSError, OperationConflict) as error:
        raise ToolError(str(error)) from None


def pdf_job_status(params: JobInput) -> dict:
    """Read a job's latest state, cancellation flag and available verification evidence."""
    try:
        return _runtime().job_status(params.job_id)
    except Phase1Error as error:
        raise ToolError(str(error)) from None


def pdf_job_cancel(params: JobInput) -> dict:
    """Request cooperative cancellation before the verified publication intent is recorded."""
    try:
        return _runtime(write=True).cancel(params.job_id)
    except Phase1Error as error:
        raise ToolError(str(error)) from None


def register_phase1(server, read, write):
    for tool in (pdf_inspect, pdf_preflight_check, pdf_verify_signature, pdf_compare, pdf_job_status):
        server.add_tool(tool, annotations=read)
    # MCP annotations are static. Mixed-action tools describe the strongest
    # effect; their list/status branches never invoke a writing engine.
    for tool in (pdf_session, pdf_redact_and_sanitize, pdf_preflight_fix, pdf_encrypt_and_linearize,
                 pdf_manage_attachments, pdf_ocg_layers, pdf_job_cancel):
        server.add_tool(tool, annotations=write)
    server.add_tool(pdf_sign, annotations={**write, "openWorldHint": True})
