"""Additive MCP entry points for the offline engines and native status."""

from __future__ import annotations

from pathlib import Path
import re
import tempfile
from typing import Literal

import pikepdf as pk
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from bridge.native_api_pipe import NativeConnector, PipeError
from engines.accessibility import AccessibilityFix, audit_accessibility, matterhorn_checklist
from engines.annotations_and_stamps import (AnnotationEdit, export_annotation_xfdf, inspect_annotations,
                                            read_annotation_xfdf)
from engines.conversion_optimize import CATALOG, Format, Optimize, convert_pdf, optimize_pdf
from engines.forms_full import FormEdit, export_form_xfdf, inspect_forms, read_form_xfdf
from engines.pdf_pipeline import (Accessibility, Annotations, Forms, PdfOpPlan, execute_plan)
from engines.sequ_allowlist import compile_sequ, execute_sequ
from .phase1_mcp import _preflight_router, _runtime, _secret
from .session import VersionConflict, file_identity, publish_new_file

PHASE23_READ = {"pdf_accessibility_audit", "pdf_native_plugin_status"}
PHASE23_WRITE = {"pdf_apply_plan", "pdf_forms_edit", "pdf_annotations_edit", "pdf_convert",
                 "pdf_accessibility_fix", "pdf_action_sequ_compile"}
PHASE23_NAMES = PHASE23_READ | PHASE23_WRITE


class Phase23ToolError(ToolError):
    """An operation code safe to return without echoing private tool arguments."""


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True, allow_inf_nan=False)


class _Read(_Input):
    file_path: str
    password: SecretStr | None = None


class _Write(_Read):
    output_path: str
    job_id: str | None = None


class PlanInput(_Write):
    plan: PdfOpPlan
    handoff: bool = False


class _Edit(_Read):
    action: Literal["edit", "inspect", "export_xfdf"] = "edit"
    output_path: str | None = None
    job_id: str | None = None


class FormsInput(_Edit):
    edit: FormEdit | None = None


class AnnotationsInput(_Edit):
    edit: AnnotationEdit | None = None


class ConvertInput(_Input):
    action: Literal["convert", "optimize", "catalog"] = "convert"
    file_path: str | None = None
    output_path: str | None = None
    format: Format | None = None
    password: SecretStr | None = None
    page: int | None = Field(default=None, ge=1)
    dpi: int = Field(default=144, ge=36, le=600)
    optimize: Optimize | None = None
    engine: Literal["local", "prefer_native", "require_native"] = "local"
    native_request_id: str | None = None


class AuditInput(_Read):
    standard: Literal["PDF/UA-1", "PDF/UA-2"] = "PDF/UA-1"


class AccessibilityInput(_Write):
    fix: AccessibilityFix


class SequenceInput(_Input):
    action_path: str
    overrides: dict[int, dict] = Field(default_factory=dict)
    execute: bool = False
    file_path: str | None = None
    output_path: str | None = None
    password: SecretStr | None = None
    job_id: str | None = None
    handoff: bool = False


class NativeStatusInput(_Input):
    request_id: str | None = None
    command: Literal["run_fixed_preflight_profile", "run_clearscan_ocr", "convert_via_native_conv_id"] | None = None


def _file(value, *, suffix=None, output=False):
    if value is None:
        raise ValueError("FILE_PATH_REQUIRED")
    path = Path(value)
    if not path.is_absolute() or path.drive.startswith("\\") or (suffix and path.suffix.lower() != suffix):
        raise ValueError("ABSOLUTE_LOCAL_PATH_REQUIRED")
    if output and path.is_symlink():
        raise ValueError("OUTPUT_MUST_NOT_BE_A_SYMLINK")
    if not output and not path.is_file():
        raise ValueError("INPUT_FILE_NOT_FOUND")
    return path


def _raise_safe(error):
    if isinstance(error, FileExistsError):
        code = "OUTPUT_ALREADY_EXISTS"
    elif isinstance(error, VersionConflict):
        code = "SOURCE_OR_OUTPUT_CHANGED"
    elif isinstance(error, pk.PasswordError):
        code = "PDF_PASSWORD_REQUIRED"
    else:
        code = getattr(error, "code", None)
        if not isinstance(code, str) or not re.fullmatch(r"[A-Z][A-Z_0-9]{2,100}", code):
            match = re.match(r"^([A-Z][A-Z_0-9]{2,100})(?:\s|$)", str(error))
            code = match[1] if match else "PHASE23_OPERATION_FAILED"
    request_id = getattr(error, "request_id", None)
    if request_id is not None:
        code += f" request_id={request_id}"
    raise Phase23ToolError(code) from None


def _run_plan(params, plan, operation, *, handoff=False):
    source = _file(params.file_path, suffix=".pdf")
    output = _file(params.output_path, suffix=".pdf", output=True)
    return execute_plan(source, output, plan, runtime=_runtime(write=True), job_id=params.job_id,
                        password=_secret(params.password), router=_preflight_router(), handoff=handoff,
                        operation=operation)


def pdf_apply_plan(params: PlanInput) -> dict:
    """Commit a verified PdfOpPlan v1 to a new PDF. A job ID supports WAL replay."""
    try:
        return _run_plan(params, params.plan, "pdf_apply_plan", handoff=params.handoff)
    except (ValueError, RuntimeError, OSError, pk.PdfError) as error:
        _raise_safe(error)


def _xfdf_export(source, output, password, exporter, parser):
    if output.exists():
        raise FileExistsError(output)
    before = file_identity(source)
    with pk.Pdf.open(source, password=password or "", attempt_recovery=False) as pdf:
        if pdf.is_encrypted and not (pdf.owner_password_matched or pdf.allow.extract):
            raise ValueError("PDF_EXTRACTION_NOT_PERMITTED")
        raw = exporter(pdf)
    expected = parser(raw)
    with tempfile.TemporaryDirectory(prefix=".acrobat-xfdf-", dir=output.parent) as folder:
        candidate = Path(folder) / output.name
        candidate.write_bytes(raw)
        if parser(candidate) != expected or file_identity(source) != before:
            raise ValueError("XFDF_EXPORT_READBACK_FAILED")
        digest = file_identity(candidate).sha256
        publish_new_file(candidate, output)
    return {"file_path": str(output), "count": len(expected), "format": "xfdf", "sha256": digest}


def _edit(params, operation, step, inspector, exporter, parser):
    source = _file(params.file_path, suffix=".pdf")
    password = _secret(params.password)
    if params.action == "inspect":
        if params.output_path is not None or params.edit is not None:
            raise ValueError("INSPECT_ACCEPTS_ONLY_SOURCE")
        with pk.Pdf.open(source, password=password or "", attempt_recovery=False) as pdf:
            if pdf.is_encrypted and not (pdf.owner_password_matched or pdf.allow.extract):
                raise ValueError("PDF_EXTRACTION_NOT_PERMITTED")
            return inspector(pdf)
    if params.action == "export_xfdf":
        if params.edit is not None:
            raise ValueError("CHOOSE_EDIT_OR_EXPORT")
        return _xfdf_export(source, _file(params.output_path, suffix=".xfdf", output=True), password, exporter, parser)
    if params.edit is None:
        raise ValueError("EDIT_PARAMETERS_REQUIRED")
    if params.edit.xfdf_input:
        _file(params.edit.xfdf_input, suffix=".xfdf")
    return _run_plan(params, PdfOpPlan(steps=[step(edit=params.edit)]), operation)


def pdf_forms_edit(params: FormsInput) -> dict:
    """Inspect, create, fill or flatten AcroForms, or export XFDF to a new file."""
    try:
        return _edit(params, "pdf_forms_edit", Forms, inspect_forms, export_form_xfdf, read_form_xfdf)
    except (ValueError, RuntimeError, OSError, pk.PdfError) as error:
        _raise_safe(error)


def pdf_annotations_edit(params: AnnotationsInput) -> dict:
    """Inspect, create, update and delete review annotations, or exchange them as XFDF."""
    try:
        return _edit(params, "pdf_annotations_edit", Annotations, inspect_annotations,
                     export_annotation_xfdf, read_annotation_xfdf)
    except (ValueError, RuntimeError, OSError, pk.PdfError) as error:
        _raise_safe(error)


def pdf_convert(params: ConvertInput) -> dict:
    """Convert a local file, return the format catalog, or losslessly optimize a PDF copy."""
    try:
        if params.action == "catalog":
            return {"formats": [{"format": format, "grade": grade, "readback_parser": parser}
                                for format, (grade, parser) in CATALOG.items()]}
        source, output = _file(params.file_path), _file(params.output_path, output=True)
        password = _secret(params.password)
        if params.action == "optimize":
            if source.suffix.lower() != ".pdf" or output.suffix.lower() != ".pdf":
                raise ValueError("OPTIMIZATION_REQUIRES_PDF_PATHS")
            return optimize_pdf(source, output, params.optimize, password=password)
        if params.format is None or params.optimize is not None:
            raise ValueError("CONVERSION_FORMAT_REQUIRED")
        return convert_pdf(source, output, target=params.format, page=params.page, dpi=params.dpi,
                           password=password, engine=params.engine, native_request_id=params.native_request_id)
    except (ValueError, RuntimeError, OSError, pk.PdfError) as error:
        _raise_safe(error)


def pdf_accessibility_audit(params: AuditInput) -> dict:
    """Audit PDF/UA structure and report independent machine and manual checks."""
    try:
        return audit_accessibility(_file(params.file_path, suffix=".pdf"), standard=params.standard,
                                   password=_secret(params.password), router=_preflight_router())
    except (ValueError, RuntimeError, OSError, pk.PdfError) as error:
        _raise_safe(error)


def pdf_accessibility_fix(params: AccessibilityInput) -> dict:
    """Repair author-selected metadata and existing tag attributes on a new copy."""
    try:
        receipt = _run_plan(params, PdfOpPlan(steps=[Accessibility(fix=params.fix)]), "pdf_accessibility_fix")
        return {**receipt, "matterhorn": matterhorn_checklist()}
    except (ValueError, RuntimeError, OSError, pk.PdfError) as error:
        _raise_safe(error)


def pdf_action_sequ_compile(params: SequenceInput) -> dict:
    """Preflight the entire .sequ. Execute a fully compiled plan only when requested."""
    try:
        compiled = compile_sequ(_file(params.action_path, suffix=".sequ"), overrides=params.overrides)
        if not params.execute or compiled.plan is None:
            return compiled.report()
        source = _file(params.file_path, suffix=".pdf")
        output = _file(params.output_path, suffix=".pdf", output=True)
        return execute_sequ(compiled, source, output, runtime=_runtime(write=True), job_id=params.job_id,
                            password=_secret(params.password), router=_preflight_router(), handoff=params.handoff)
    except (ValueError, RuntimeError, OSError, ToolError, pk.PdfError) as error:
        _raise_safe(error)


def pdf_native_plugin_status(params: NativeStatusInput) -> dict:
    """Probe the local plugin or reconcile a previously submitted request without resubmission."""
    try:
        connector = NativeConnector()
        if params.request_id is None and params.command is None:
            return connector.status()
        if params.request_id is None or params.command is None:
            raise ValueError("RECONCILIATION_REQUIRES_REQUEST_ID_AND_COMMAND")
        return connector.reconcile(params.command, params.request_id)
    except (ValueError, RuntimeError, PipeError) as error:
        _raise_safe(error)


def register_phase23(server, read, write):
    for tool in (pdf_apply_plan, pdf_forms_edit, pdf_annotations_edit, pdf_convert, pdf_accessibility_audit,
                 pdf_accessibility_fix, pdf_action_sequ_compile, pdf_native_plugin_status):
        server.tool(annotations=read if tool.__name__ in PHASE23_READ else write)(tool)
