"""Compile and apply PdfOpPlan v1 with one private DocumentSession and a WAL receipt."""

from __future__ import annotations

import hashlib
import json
import re
from contextlib import closing
from pathlib import Path
from typing import Annotated, Literal

import pikepdf as pk
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from pypdf import PdfReader

from core.handoff import validate_handoff, write_handoff
from core.session import file_identity
from .accessibility import AccessibilityFix, fix_accessibility, structure_audit
from .annotations_and_stamps import (AnnotationEdit, Bates, Decoration, add_header_footer, add_watermark,
                                     decorate, edit_annotations, inspect_annotations, read_annotation_xfdf)
from .archival_security import _ocg_rows, aes256_settings, apply_ocg_visibility, verify_aes256
from .conversion_optimize import Optimize, optimization_evidence, optimization_options
from .forms_full import FormEdit, PageNumber, Rect, edit_forms, inspect_forms, read_form_xfdf
from .page_model import guard_rewrite, inspect_page_model
from .page_operations import order_pages
from .pdf_geometry import open_pdfium
from .pdf_graphics import frame_for, inside, page_for, rectangle
from .preflight_router import PreflightRouter
from .redaction_sanitize import HIDDEN_INFO_OPTIONS, sanitize_selected

PLAN_SCHEMA = "pdf-op-plan/v1"
HANDOFF_FILENAME = "handoff.manifest.v1.json"
_META_KEYS = {"title": ("Title", "dc:title"), "author": ("Author", "dc:creator"),
              "subject": ("Subject", "dc:description"), "keywords": ("Keywords", "pdf:Keywords")}


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class PageSelection(_Model):
    op: Literal["extract", "reorder"]
    pages: list[PageNumber] = Field(min_length=1)


class Rotate(_Model):
    op: Literal["rotate"] = "rotate"
    pages: list[PageNumber] | None = None
    degrees: Literal[-270, -180, -90, 90, 180, 270]


class Crop(_Model):
    op: Literal["crop"] = "crop"
    pages: list[PageNumber] | None = None
    rect: Rect


class Watermark(_Model):
    op: Literal["watermark"] = "watermark"
    decoration: Decoration


class HeaderFooter(_Model):
    op: Literal["header_footer"] = "header_footer"
    header: Decoration | None = None
    footer: Decoration | None = None
    bates: Bates | None = None


class BatesStep(_Model):
    op: Literal["bates"] = "bates"
    numbering: Bates = Field(default_factory=Bates)


class Navigation(_Model):
    op: Literal["validate_navigation"] = "validate_navigation"
    expected_named_destinations: dict[str, PageNumber] = Field(default_factory=dict)
    expected_bookmarks: dict[str, PageNumber] = Field(default_factory=dict)
    expected_bates: list[str] | None = None


class Forms(_Model):
    op: Literal["forms"] = "forms"
    edit: FormEdit


class Annotations(_Model):
    op: Literal["annotations"] = "annotations"
    edit: AnnotationEdit


class Layers(_Model):
    op: Literal["ocg"] = "ocg"
    layer: int = Field(ge=1)
    visible: bool


class Encrypt(_Model):
    op: Literal["encrypt"] = "encrypt"
    user_password: SecretStr = SecretStr("")
    owner_password: SecretStr
    permissions: dict[str, bool] = Field(default_factory=dict)


class OptimizeStep(_Model):
    op: Literal["optimize"] = "optimize"
    options: Optimize = Field(default_factory=Optimize)


class Metadata(_Model):
    op: Literal["metadata"] = "metadata"
    values: dict[Literal["title", "author", "subject", "keywords"], str]


class OpenInfo(_Model):
    op: Literal["open_info"] = "open_info"
    viewer_preferences: dict[Literal["CenterWindow", "DisplayDocTitle", "FitWindow", "HideMenubar",
                                     "HideToolbar", "HideWindowUI"], bool] = Field(default_factory=dict)
    page_mode: Literal["UseNone", "UseOutlines", "UseThumbs", "FullScreen", "UseOC", "UseAttachments"] | None = None
    page_layout: Literal["SinglePage", "OneColumn", "TwoColumnLeft", "TwoColumnRight", "TwoPageLeft", "TwoPageRight"] | None = None
    magnification: float | Literal["Fit", "FitH", "FitV"] | None = None
    page: PageNumber | None = None


class Sanitize(_Model):
    op: Literal["sanitize"] = "sanitize"
    selectors: dict[str, bool]


class Preflight(_Model):
    op: Literal["preflight"] = "preflight"
    profile_name: str = Field(min_length=1)
    fingerprint: str | None = None
    dictionary_key: str | None = None
    standard: str | None = None


class Accessibility(_Model):
    op: Literal["accessibility_fix"] = "accessibility_fix"
    fix: AccessibilityFix


Step = Annotated[PageSelection | Rotate | Crop | Watermark | HeaderFooter | BatesStep | Navigation |
                 Forms | Annotations | Layers | Encrypt | OptimizeStep | Metadata | OpenInfo |
                 Sanitize | Preflight | Accessibility, Field(discriminator="op")]


class PdfOpPlan(_Model):
    model_config = ConfigDict(populate_by_name=True)
    schema_id: Literal["pdf-op-plan/v1"] = Field(default=PLAN_SCHEMA, alias="schema")
    steps: list[Step] = Field(min_length=1, max_length=128)


def validate_plan(plan):
    save_ops = set()
    for step in plan.steps:
        if isinstance(step, (Encrypt, OptimizeStep)):
            if step.op in save_ops:
                raise ValueError("DUPLICATE_FINAL_SAVE_OPTION")
            save_ops.add(step.op)
        elif save_ops and not isinstance(step, Navigation):
            raise ValueError("ENCRYPTION_AND_OPTIMIZATION_MUST_BE_FINAL_SAVE_OPTIONS")
        if isinstance(step, Sanitize) and set(step.selectors) != HIDDEN_INFO_OPTIONS:
            raise ValueError("REMOVE_HIDDEN_INFO_REQUIRES_EXPLICIT_SELECTORS")
        if isinstance(step, HeaderFooter) and step.header is None and step.footer is None:
            raise ValueError("HEADER_OR_FOOTER_REQUIRED")
    return plan


def _write_metadata(pdf, values):
    if "/Metadata" in pdf.Root:
        with pdf.open_metadata(update_docinfo=False, set_pikepdf_as_editor=False) as xmp:
            for key, value in values.items():
                tag = _META_KEYS[key][1]
                xmp[tag] = [value] if key == "author" else value
    for key, value in values.items():
        pdf.docinfo["/" + _META_KEYS[key][0]] = pk.String(value)


def _write_open_info(pdf, step):
    if step.viewer_preferences:
        preferences = pdf.Root.get("/ViewerPreferences", pk.Dictionary())
        for key, value in step.viewer_preferences.items():
            preferences["/" + key] = value
        pdf.Root["/ViewerPreferences"] = preferences
    if step.page_mode is not None:
        pdf.Root["/PageMode"] = pk.Name("/" + step.page_mode)
    if step.page_layout is not None:
        pdf.Root["/PageLayout"] = pk.Name("/" + step.page_layout)
    if step.page is not None or step.magnification is not None:
        existing = pdf.Root.get("/OpenAction")
        if isinstance(existing, pk.Dictionary) and str(existing.get("/S")) == "/GoTo":
            existing = existing.get("/D")
        if existing is not None and not (isinstance(existing, pk.Array) and len(existing) >= 2):
            raise ValueError("OPEN_INFO_EXISTING_OPEN_ACTION_REQUIRES_NATIVE")
        page = page_for(pdf, step.page).obj if step.page is not None else (existing[0] if existing is not None else pdf.pages[0].obj)
        if isinstance(step.magnification, str):
            view = [pk.Name("/" + step.magnification)]
            if step.magnification != "Fit":
                view.append(None)
        elif step.magnification is not None:
            if not 0 < step.magnification <= 64:
                raise ValueError("INVALID_OPEN_MAGNIFICATION")
            view = [pk.Name.XYZ, None, None, step.magnification]
        else:
            view = list(existing)[1:] if existing is not None else [pk.Name.XYZ, None, None, None]
        pdf.Root["/OpenAction"] = pk.Array([page, *view])


def _pages(pdf, requested):
    numbers = requested if requested is not None else list(range(1, len(pdf.pages) + 1))
    if not numbers or len(set(numbers)) != len(numbers):
        raise ValueError("INVALID_PAGE_SELECTION")
    return [page_for(pdf, number) for number in numbers]


def _navigation_check(path, password, checks):
    if not checks:
        return None
    model = None
    for check in checks:
        model = inspect_page_model(path, password=password, expected_bates=check.expected_bates)
        if model["issues"]:
            raise ValueError(f"PDF_NAVIGATION_READBACK_FAILED {model['issues'][0]['code']}")
        pending = list(model["bookmarks"])
        by_title = {}
        while pending:
            bookmark = pending.pop()
            by_title.setdefault(bookmark["title"], []).append(bookmark["page"])
            pending.extend(bookmark["children"])
        if any(model["named_destinations"].get(name) != page for name, page in check.expected_named_destinations.items()):
            raise ValueError("NAMED_DESTINATION_TARGET_CHANGED")
        if any(by_title.get(name) != [page] for name, page in check.expected_bookmarks.items()):
            raise ValueError("BOOKMARK_TARGET_CHANGED_OR_AMBIGUOUS")
    return {"bookmarks": model["bookmarks"], "named_destinations": model["named_destinations"],
            "pages": model["pages"]}


def _render_readback(path, password, page_texts, flatten_count):
    checked = []
    with open_pdfium(path, password=password) as document:
        for number, expected in page_texts.items():
            with (closing(document[number - 1]) as page, closing(page.get_textpage()) as text,
                  closing(page.render(scale=.4)) as bitmap):
                observed = re.sub(r"\s+", "", text.get_text_bounded())
                if not bitmap.width or not bitmap.height or any(re.sub(r"\s+", "", value) not in observed
                                                                 for value in expected):
                    raise ValueError(f"PDF_DECORATION_READBACK_FAILED page={number}")
                checked.append(number)
    if flatten_count:
        with Path(path).open("rb") as handle:
            reader = PdfReader(handle)
            if reader.is_encrypted:
                reader.decrypt(password or "")
            if reader.get_fields() or any(
                annot.get_object().get("/Subtype") == "/Widget" for page in reader.pages
                for annot in page.get("/Annots", [])
            ):
                raise ValueError("PDF_FLATTEN_INTERACTIVE_WIDGET_REMAINS")
    return checked


def apply_plan_to_copy(source, candidate, plan: PdfOpPlan, *, password=None, router=None, imported=None):
    """Mutate the transaction's private copy and write one independently reopened candidate."""
    validate_plan(plan)
    source, candidate = Path(source), Path(candidate)
    guard_rewrite(source, password=password)
    checks, receipts, painted = [], [], {}
    bates_labels, encryption, optimize = None, None, None
    forms_touched = annotations_touched = layers_touched = accessibility_touched = False
    flattened, repaired = False, None
    probe = candidate.with_name("plan-probe.pdf")
    with pk.Pdf.open(source, password=password or "", attempt_recovery=False) as pdf:
        if not len(pdf.pages):
            raise ValueError("PDF_HAS_NO_PAGES")
        if pdf.is_encrypted and not pdf.owner_password_matched:
            raise ValueError("PDF_OWNER_PASSWORD_REQUIRED")

        def remember(texts):
            for number, text in texts.items():
                painted.setdefault(pdf.pages[number - 1].objgen, []).append(text)

        for index, step in enumerate(plan.steps):
            result = {}
            if isinstance(step, PageSelection):
                result = order_pages(pdf, step.pages, extract=step.op == "extract")
                if bates_labels is not None:
                    bates_labels = [bates_labels[number - 1] for number in step.pages]
                checks.append(Navigation())
            elif isinstance(step, Rotate):
                for page in _pages(pdf, step.pages):
                    page.obj["/Rotate"] = (frame_for(page).rotation + step.degrees) % 360
            elif isinstance(step, Crop):
                box = rectangle(step.rect)
                for page in _pages(pdf, step.pages):
                    if not inside(rectangle(page.mediabox), box):
                        raise ValueError("CROP_OUTSIDE_MEDIA_BOX")
                    page.obj["/CropBox"] = pk.Array(box)
                    if page.objgen in painted:
                        painted[page.objgen] = []
            elif isinstance(step, Watermark):
                remember(add_watermark(pdf, step.decoration))
            elif isinstance(step, HeaderFooter):
                labels = step.bates.labels(len(pdf.pages)) if step.bates is not None else bates_labels
                for texts in add_header_footer(pdf, header=step.header, footer=step.footer, bates=labels):
                    remember(texts)
            elif isinstance(step, BatesStep):
                bates = step.numbering
                bates_labels = bates.labels(len(pdf.pages))
                if any(not label.strip() or any(ord(char) < 32 for char in label) for label in bates_labels):
                    raise ValueError("INVALID_BATES_LABEL")
                for number, label in enumerate(bates_labels, 1):
                    template = label.replace("{", "{{").replace("}", "}}")
                    remember(decorate(pdf, Decoration(text=template, pages=[number], placement=bates.placement,
                                                      alignment=bates.alignment, margin=bates.margin, size=bates.size)))
                result["labels"] = bates_labels
            elif isinstance(step, Navigation):
                checks.append(step)
            elif isinstance(step, Forms):
                result = edit_forms(pdf, step.edit, imported=(imported or {}).get(index))
                forms_touched = True
                flattened = step.edit.flatten
            elif isinstance(step, Annotations):
                result = edit_annotations(pdf, step.edit, imported=(imported or {}).get(index))
                annotations_touched = True
            elif isinstance(step, Layers):
                result["layers"] = apply_ocg_visibility(pdf, step.layer, step.visible)
                layers_touched = True
            elif isinstance(step, Metadata):
                _write_metadata(pdf, step.values)
                result["keys"] = sorted(step.values)
            elif isinstance(step, OpenInfo):
                _write_open_info(pdf, step)
            elif isinstance(step, Sanitize):
                result = sanitize_selected(pdf, step.selectors, probe=probe)
            elif isinstance(step, Preflight):
                pdf.save(probe, fix_metadata_version=False)
                validator = router if router is not None else PreflightRouter()
                result = (validator.check_only(probe, step.standard) if step.standard is not None else
                          validator.workflow_check(probe, step.profile_name, fingerprint=step.fingerprint,
                                                   dictionary_key=step.dictionary_key))
            elif isinstance(step, Accessibility):
                repaired = fix_accessibility(pdf, step.fix)
                accessibility_touched = True
            elif isinstance(step, Encrypt):
                encryption = step
            elif isinstance(step, OptimizeStep):
                optimize = step.options
            if isinstance(step, Forms):
                result = {"widget_count": result["widget_count"], "flattened": result["flattened"]}
            if isinstance(step, Annotations):
                result = {key: result[key] for key in ("created", "updated", "deleted")}
            receipts.append({"step": index + 1, "op": step.op, **result})

        count = len(pdf.pages)
        geometry = [frame_for(page) for page in pdf.pages]
        text_readback = {index: painted[page.objgen] for index, page in enumerate(pdf.pages, 1)
                         if page.objgen in painted}
        forms_expected = inspect_forms(pdf) if forms_touched else None
        annotations_expected = inspect_annotations(pdf) if annotations_touched else None
        layers_expected = _ocg_rows(pdf) if layers_touched else None
        a11y_expected = structure_audit(pdf) if accessibility_touched else None
        settings = optimization_options(pdf, optimize) if optimize is not None else {}
        read_password = password
        if encryption is not None:
            user, owner = encryption.user_password.get_secret_value(), encryption.owner_password.get_secret_value()
            cipher, permissions = aes256_settings(pdf, user_password=user, owner_password=owner,
                                                  permissions=encryption.permissions)
            settings.update(encryption=cipher, min_version="1.7")
            read_password = owner
        elif pdf.is_encrypted:
            settings.update(encryption=True)
        pdf.save(candidate, fix_metadata_version=False, **settings)

    evidence = {"file_path": str(candidate), "page_count": count, "steps": receipts}
    with pk.Pdf.open(candidate, password=read_password or "", attempt_recovery=False) as reopened:
        if [frame_for(page) for page in reopened.pages] != geometry:
            raise ValueError("PDF_PAGE_GEOMETRY_READBACK_FAILED")
        for key, expected, reader in (
                ("forms", forms_expected, inspect_forms), ("annotations", annotations_expected, inspect_annotations),
                ("layers", layers_expected, _ocg_rows), ("accessibility", a11y_expected, structure_audit)):
            if expected is not None:
                current = reader(reopened)
                if current != expected:
                    raise ValueError(f"PDF_{key.upper()}_READBACK_FAILED")
                evidence[key] = current
        if optimize is not None:
            evidence["optimization"] = optimization_evidence(source, candidate, reopened, optimize)
    if encryption is not None:
        evidence["encryption"] = verify_aes256(candidate, user_password=user, owner_password=owner,
                                               expected=permissions, count=count, linearize=settings.get("linearize", False))
    if repaired is not None:
        evidence["accessibility_repairs"] = repaired["repairs"]
        evidence["before_accessibility_issues"] = repaired["before_issues"]
    navigation = _navigation_check(candidate, read_password, checks)
    if navigation is not None:
        evidence["navigation"] = navigation
    if text_readback or flattened:
        evidence["pdfium_rendered_pages"] = _render_readback(candidate, read_password, text_readback, flattened)
    return evidence


def _request_digest(plan, password, xfdf):
    def secret(value):
        if isinstance(value, SecretStr):
            return value.get_secret_value()
        raise TypeError("Unhandled PDF plan value")

    payload = json.dumps({"plan": plan.model_dump(by_alias=True), "password": password,
                          "xfdf_sha256": xfdf}, sort_keys=True, default=secret, allow_nan=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def execute_plan(source: Path, output: Path, plan: PdfOpPlan, *, runtime, job_id=None, password=None,
                 handoff=False, router=None, operation="pdf_apply_plan"):
    """Accept an immutable request, execute it once, and repair an interrupted sidecar publication."""
    source, output = Path(source), Path(output)
    if not source.is_absolute() or not output.is_absolute() or source.suffix.lower() != ".pdf" or output.suffix.lower() != ".pdf":
        raise ValueError("ABSOLUTE_PDF_PATHS_REQUIRED")
    if output.is_symlink():
        raise ValueError("OUTPUT_MUST_NOT_BE_A_SYMLINK")
    validate_plan(plan)
    imported, digests = {}, {}
    for index, step in enumerate(plan.steps):
        if isinstance(step, (Forms, Annotations)) and step.edit.xfdf_input:
            path = Path(step.edit.xfdf_input)
            if not path.is_absolute() or path.suffix.lower() != ".xfdf":
                raise ValueError("ABSOLUTE_XFDF_PATH_REQUIRED")
            identity = file_identity(path)
            parser = read_form_xfdf if isinstance(step, Forms) else read_annotation_xfdf
            imported[index] = parser(path)
            if file_identity(path) != identity:
                raise ValueError("XFDF_INPUT_CHANGED")
            digests[index] = identity.sha256
    manifest = output.parent / HANDOFF_FILENAME if handoff else None
    if manifest is not None and (manifest.exists() or manifest.is_symlink()):
        if manifest.is_symlink():
            raise ValueError("HANDOFF_DESTINATION_IN_USE")
        previous = validate_handoff(manifest)
        if previous["operation"] != operation or [row["path"] for row in previous["artifacts"]] != [output.name]:
            raise ValueError("HANDOFF_DESTINATION_IN_USE")
    receipt = runtime.apply(job_id=job_id, request={
        "operation": operation, "payload_sha256": _request_digest(plan, password, digests),
        "handoff": handoff,
    }, source=source, output=output,
        mutate=lambda staged, candidate: apply_plan_to_copy(staged, candidate, plan, password=password,
                                                           router=router, imported=imported))
    if manifest is not None:
        published = Path(receipt["evidence"]["result"]["file_path"])
        if not manifest.exists():
            try:
                write_handoff(manifest, operation=operation, artifacts={"pdf": published})
            except FileExistsError:
                pass
        result = validate_handoff(manifest)
        if result["operation"] != operation or len(result["artifacts"]) != 1 or (
                result["artifacts"][0]["sha256"] != receipt["evidence"]["output_sha256"]
                or result["artifacts"][0]["path"] != output.name):
            raise ValueError("HANDOFF_PUBLICATION_CONFLICT")
        receipt.update(handoff_path=str(manifest), handoff=result)
    return receipt
