"""Local Acrobat IAC tools. Each call owns and releases only its PDF handles."""

from __future__ import annotations

import gc
import hashlib
import shutil
import tempfile
import threading
import winreg
import xml.etree.ElementTree as ET
from collections.abc import Callable
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any, Literal

import pythoncom
import pypdfium2 as pdfium
import win32com.client
from desktop_pdf import (
    add_bates_numbers,
    extract_page_text_fast,
    form_candidates,
    searchable_pdf,
    unsigned_pdf_reader,
)
from engines.pdf_geometry import open_pdfium
from engines.page_operations import assemble_with_page_labels
from guided_actions import new_directory, prepare_native, read_action
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict, Field
from core.phase1_mcp import SafeRedactionToolError, register_phase1
from core.phase23_mcp import PHASE23_NAMES, Phase23ToolError, register_phase23


class AcrobatMCPServer(MCPServer):
    async def call_tool(self, name, arguments, context=None):
        if name in PHASE23_NAMES:
            try:
                return await super().call_tool(name, arguments, context)
            except ToolError as error:
                if isinstance(error.__cause__, Phase23ToolError):
                    raise ToolError(str(error.__cause__)) from None
                raise ToolError("INVALID_OR_FAILED_PHASE23_REQUEST") from None
        if name != "pdf_redact_and_sanitize":
            return await super().call_tool(name, arguments, context)
        try:
            return await super().call_tool(name, arguments, context)
        except ToolError as error:
            # The generic MCP validation error includes rejected input values.
            # Redaction arguments may contain the exact text being removed.
            if isinstance(error.__cause__, SafeRedactionToolError):
                raise ToolError(str(error.__cause__)) from None
            raise ToolError("INVALID_OR_FAILED_REDACTION_REQUEST") from None

LOCK = threading.RLock()
PD_SAVE_FULL = 0x0001
PD_SAVE_COPY = 0x0002
READ = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
WRITE = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False}
mcp = AcrobatMCPServer(
    "acrobat-local",
    instructions=(
        "Use the installed Windows Acrobat through official IAC/COM, locally. "
        "Pages are 1-based. Output tools create a new PDF and reject existing destinations. "
        "They preserve source files and do not close any user's open Acrobat windows. "
        "Use acrobat_assemble_pdf for merging, extracting or reordering pages. "
        "Request preserve_bookmarks for whole-document or selected-page merges. Inspect the result with acrobat_list_bookmarks. "
        "Use acrobat_list_form_fields before filling existing plain text fields. "
        "When creating and filling a new text widget in one PDF output, set its initial_value in acrobat_create_form_fields. "
        "Find field candidates before creating form widgets. Use acrobat_ocr_pdf for scans via local RapidOCR. "
        "Inspect .sequ files with acrobat_inspect_action; prepare the inputs for Acrobat's Action Wizard "
        "or run the supported no-prompt metadata subset locally. Read page text with pagination."
    ),
)


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PdfInput(Input):
    file_path: str = Field(description="Absolute local PDF path", min_length=1)


class ReadTextInput(PdfInput):
    page: int = Field(default=1, ge=1, description="One-based page")
    start_word: int = Field(default=0, ge=0)
    max_words: int = Field(default=500, ge=1, le=5000)
    start_char: int | None = Field(default=None, ge=0, description="Unicode character offset. Use with max_chars instead of word pagination.")
    max_chars: int | None = Field(default=None, ge=1, le=50_000)
    include_word_boxes: bool = Field(default=False, description="Return word rectangles in PDF points from the rotated crop's top-left")
    engine: Literal["pdfium", "acrobat"] = Field(default="pdfium", description="Use Acrobat for legacy word tokenization")


class Source(Input):
    file_path: str = Field(min_length=1)
    pages: list[int] | None = Field(default=None, description="Ordered one-based pages; null means all", min_length=1)


class AssembleInput(Input):
    sources: list[Source] = Field(min_length=1, max_length=100)
    output_path: str = Field(min_length=1, description="New absolute PDF path; never overwrite")
    preserve_bookmarks: bool = Field(
        default=False, description="Keep local outline targets for the requested page selection"
    )


class FillFormInput(PdfInput):
    output_path: str = Field(min_length=1, description="New absolute PDF path distinct from file_path")
    values: dict[str, str] = Field(min_length=1, description="Exact field names mapped to plain text values")


class OCRInput(PdfInput):
    output_path: str
    pages: list[int] | None = Field(default=None, min_length=1, description="One-based pages; default all")
    dpi: int = Field(default=230, ge=96, le=360)
    skip_text: bool = Field(default=True, description="Skip pages that already contain selectable text")


class FieldCandidateInput(PdfInput):
    pages: list[int] = Field(default_factory=lambda: [1], min_length=1, max_length=30)
    scan_labels: bool = True


class NewField(Input):
    name: str = Field(min_length=1)
    page: int = Field(ge=1, description="One-based page")
    type: Literal["text", "checkbox"] = "text"
    rect: tuple[float, float, float, float] = Field(description="Visual page rect [left, top, right, bottom] in PDF points from the crop's top-left")
    tooltip: str | None = None
    multiline: bool = False
    initial_value: str | None = Field(default=None, description="Exact initial text for a new text field, saved with the widget")


class CheckboxInput(PdfInput):
    output_path: str
    values: dict[str, bool] = Field(min_length=1, max_length=200)


class CreateFormInput(PdfInput):
    output_path: str
    fields: list[NewField] = Field(min_length=1, max_length=200)


class RotateInput(PdfInput):
    output_path: str = Field(min_length=1)
    pages: list[int] = Field(min_length=1)
    rotation: Literal[0, 90, 180, 270] = Field(description="Absolute clockwise page rotation")


class NoteInput(PdfInput):
    output_path: str = Field(min_length=1)
    page: int = Field(default=1, ge=1)
    text: str = Field(min_length=1)
    x: float = Field(default=36, ge=0)
    y: float = Field(default=36, ge=0)


class ActionInput(Input):
    file_path: str = Field(description="Absolute path to Acrobat's .sequ package")


class ActionBatchInput(ActionInput):
    inputs: list[str] = Field(min_length=1, max_length=100, description="Ordered local PDF paths")
    output_dir: str = Field(description="New local directory for this job")


class ActionResultInput(PdfInput):
    expected_metadata: dict[Literal["Title", "Author", "Subject", "Keywords"], str] = Field(default_factory=dict)


class BatesInput(Input):
    inputs: list[str] = Field(min_length=1, max_length=100)
    output_dir: str
    start: int = Field(default=1, ge=0)
    digits: int = Field(default=6, ge=3, le=15)
    prefix: str = Field(default="", max_length=30, pattern=r"^[ -~]*$")
    suffix: str = Field(default="", max_length=30, pattern=r"^[ -~]*$")
    placement: Literal["left", "center", "right"] = "right"
    margin_pt: float = Field(default=20, ge=5, le=100)
    font_size_pt: float = Field(default=9, ge=5, le=36)


def pdf_path(value: str, *, exists: bool) -> Path:
    path = Path(value)
    if not path.is_absolute() or path.suffix.lower() != ".pdf":
        raise ToolError("Use an absolute local .pdf path")
    path = path.resolve()
    if exists and not path.is_file():
        raise ToolError("PDF not found: " + str(path))
    if not exists:
        if path.exists():
            raise ToolError("Output exists; choose a new PDF destination: " + str(path))
        if not path.parent.is_dir():
            raise ToolError("Output parent directory does not exist: " + str(path.parent))
    return path


@contextmanager
def com_scope():
    with LOCK:
        pythoncom.CoInitialize()
        try:
            yield
        except pythoncom.com_error as error:
            raise ToolError(f"Acrobat IAC failed (HRESULT {error.hresult}): {error}") from error
        finally:
            gc.collect()
            pythoncom.CoUninitialize()


@contextmanager
def open_pdf(path: Path):
    # An existing Acrobat window can share a PDDoc by pathname. Give this call
    # its own copy so neither mutations nor Close can affect that user window.
    with tempfile.TemporaryDirectory(prefix="acrobat-agent-") as directory:
        copy = Path(directory) / path.name
        shutil.copy2(path, copy)
        document = win32com.client.Dispatch("AcroExch.PDDoc")
        opened = False
        try:
            if not document.Open(str(copy)):
                raise ToolError("Acrobat could not open PDF: " + str(path))
            opened = True
            yield document
        finally:
            if opened:
                document.Close()
            document = None


def page_index(document, page: int) -> int:
    count = int(document.GetNumPages())
    if isinstance(page, bool) or not 1 <= page <= count:
        raise ToolError(f"Page must be between 1 and {count}: {page}")
    return page - 1


def publish(document, output: Path, verify: Callable[[Any, Path], None] | None = None) -> dict:
    """Save and reopen a candidate before publishing it under the new name."""
    with tempfile.TemporaryDirectory(prefix=".acrobat-save-", dir=output.parent) as directory:
        candidate = Path(directory) / output.name
        if not document.Save(PD_SAVE_FULL | PD_SAVE_COPY, str(candidate)):
            raise ToolError("Acrobat Save returned false: " + str(output))
        if not candidate.is_file() or candidate.stat().st_size < 5:
            raise ToolError("Acrobat did not produce a PDF")
        with candidate.open("rb") as handle:
            if handle.read(5) != b"%PDF-":
                raise ToolError("Output has no PDF header")
        with open_pdf(candidate) as saved:
            count = int(saved.GetNumPages())
            if count != int(document.GetNumPages()):
                raise ToolError("Saved PDF page count differs")
            if verify is not None:
                verify(saved, candidate)
        size = candidate.stat().st_size
        try:
            candidate.rename(output)  # Windows refuses to replace an existing file.
        except FileExistsError as error:
            raise ToolError("Output exists: " + str(output)) from error
        return {"file_path": str(output), "page_count": count, "bytes": size, "engine": "Adobe Acrobat IAC"}


@mcp.tool(annotations=READ)
def acrobat_status() -> dict:
    """Check local Acrobat IAC registration without launching Acrobat."""
    registrations = {}
    for progid in ("AcroExch.App", "AcroExch.PDDoc", "AFormAut.App"):
        try:
            with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, progid):
                registrations[progid] = True
        except FileNotFoundError:
            registrations[progid] = False
    return {"engine": "Adobe Acrobat IAC", "registered": registrations, "local_only": True}


@mcp.tool(annotations=READ)
def acrobat_inspect_action(params: ActionInput) -> dict:
    """List the ordered commands, prompts and local execution eligibility of a .sequ."""
    return read_action(params.file_path).inspect()


@mcp.tool(annotations=WRITE)
def acrobat_prepare_action(params: ActionBatchInput) -> dict:
    """Stage the unchanged .sequ plus PDF copies and an output directory for native Acrobat playback."""
    return prepare_native(read_action(params.file_path), [pdf_path(item, exists=True) for item in params.inputs],
                          new_directory(params.output_dir))


@mcp.tool(annotations=WRITE)
def acrobat_run_action(params: ActionBatchInput) -> dict:
    """Execute no-prompt GeneralInfo and Save steps through Acrobat IAC, to a fresh directory of PDFs."""
    workflow = read_action(params.file_path)
    changes = workflow.local_metadata()
    sources = [pdf_path(item, exists=True) for item in params.inputs]
    output = new_directory(params.output_dir)
    completed = []
    with tempfile.TemporaryDirectory(prefix=".action-batch-", dir=output.parent) as temp:
        stage = Path(temp) / "output"
        stage.mkdir()

        def verify(saved, _candidate):
            for key, value in changes.items():
                if str(saved.GetInfo(key) or "") != value:
                    raise ToolError("Saved metadata does not match: " + key)

        for index, source in enumerate(sources, 1):
            name = f"{index:03d}.pdf"
            unsigned_pdf_reader(source)
            with com_scope(), open_pdf(source) as doc:
                for key, value in changes.items():
                    if not doc.SetInfo(key, value):
                        raise ToolError("Acrobat could not set metadata: " + key)
                receipt = publish(doc, stage / name, verify)
            completed.append({**receipt, "file_path": str(output / name), "source": str(source)})
        stage.rename(output)
    return {"title": workflow.title, "output_dir": str(output), "metadata": changes, "files": completed,
            "engine": "Adobe Acrobat IAC per-step execution"}


@mcp.tool(annotations=READ)
def acrobat_verify_action_output(params: ActionResultInput) -> dict:
    """Open a PDF produced by the native wizard and verify its expected metadata."""
    file = pdf_path(params.file_path, exists=True)
    with com_scope(), open_pdf(file) as doc:
        fields = ("Title", "Author", "Subject", "Keywords")
        metadata = {key: str(doc.GetInfo(key) or "") for key in fields}
        page_count = int(doc.GetNumPages())
    mismatches = {key: {"expected": expected, "actual": metadata[key]}
                  for key, expected in params.expected_metadata.items() if metadata[key] != expected}
    with file.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    return {"file_path": str(file), "page_count": page_count, "metadata": metadata, "sha256": digest,
            "matches_expectations": not mismatches, "mismatches": mismatches}


@mcp.tool(annotations=WRITE)
def acrobat_add_bates_numbers(params: BatesInput) -> dict:
    """Add consecutive selectable Bates footer numbers across ordered PDF copies."""
    return add_bates_numbers([pdf_path(p, exists=True) for p in params.inputs], new_directory(params.output_dir),
                             params.start, params.digits, params.prefix, params.suffix, params.placement,
                             params.margin_pt, params.font_size_pt)


@mcp.tool(annotations=READ)
def acrobat_inspect_pdf(params: PdfInput) -> dict:
    """Read PDF metadata, page count and per-page rotation using local Acrobat."""
    source = pdf_path(params.file_path, exists=True)
    with com_scope(), open_pdf(source) as document:
        count = int(document.GetNumPages())
        rotations = []
        for index in range(count):
            page = document.AcquirePage(index)
            rotations.append(int(page.GetRotate()))
            page = None
        return {"file_path": str(source), "page_count": count, "rotations": rotations, "metadata": {key: str(document.GetInfo(key)) for key in ("Title", "Author", "Subject", "Creator", "Producer")}, "engine": "Adobe Acrobat IAC"}


@mcp.tool(annotations=READ)
def acrobat_read_page_text(params: ReadTextInput) -> dict:
    """Read one page locally. Continue with next_word, or use next_char in character mode."""
    source = pdf_path(params.file_path, exists=True)
    character_mode = params.start_char is not None or params.max_chars is not None
    if params.engine == "pdfium":
        if character_mode:
            if {"start_word", "max_words"} & params.model_fields_set:
                raise ToolError("Choose word pagination or character pagination")
            return extract_page_text_fast(source, params.page - 1, params.start_char or 0, params.max_chars or 4000,
                                          include_word_boxes=params.include_word_boxes)
        return extract_page_text_fast(source, params.page - 1, start_word=params.start_word, max_words=params.max_words,
                                      include_word_boxes=params.include_word_boxes)
    if character_mode or params.include_word_boxes:
        raise ToolError("Use the PDFium engine for character offsets or word rectangles")
    with com_scope(), open_pdf(source) as document:
        index = page_index(document, params.page)
        javascript = document.GetJSObject()
        javascript._FlagAsMethod("getPageNumWords", "getPageNthWord")
        count = int(javascript.getPageNumWords(index))
        if params.start_word > count:
            raise ToolError(f"start_word must not exceed {count}")
        stop = min(count, params.start_word + params.max_words)
        text = "".join(str(javascript.getPageNthWord(index, word, False)) for word in range(params.start_word, stop))
        javascript = None
        return {"file_path": str(source), "page": params.page, "page_count": int(document.GetNumPages()),
                "word_count": count, "start_word": params.start_word, "text": text,
                "next_word": stop if stop < count else None, "needs_ocr": count == 0,
                "engine": "Adobe Acrobat JavaScript via IAC"}


def read_bookmarks(path: Path) -> list[dict]:
    # Read destinations without executing bookmark actions in Acrobat.
    try:
        with open_pdfium(path) as pdf:
            bookmarks = []
            for bookmark in pdf.get_toc(max_depth=64):
                dest = bookmark.get_dest()
                index = dest.get_index() if dest is not None else None
                bookmarks.append({"level": bookmark.level + 1, "title": bookmark.get_title(),
                                  "page": index + 1 if index is not None else None})
            return bookmarks
    except pdfium.PdfiumError as error:
        raise ToolError(f"Could not read PDF bookmarks in {path.name}: {error}") from error


@mcp.tool(annotations=READ)
def acrobat_list_bookmarks(params: PdfInput) -> dict:
    """List bookmarks in outline order, with nesting and one-based local page targets."""
    source = pdf_path(params.file_path, exists=True)
    return {"file_path": str(source), "bookmarks": read_bookmarks(source), "engine": "PDFium (local)"}


def page_runs(wanted: list[int] | None, count: int) -> list[tuple[int, int]]:
    if wanted is None:
        return [(0, count)] if count else []
    runs = []
    for page in wanted:
        if not 1 <= page <= count:
            raise ToolError(f"Page must be between 1 and {count}: {page}")
        start = page - 1
        if runs and start == sum(runs[-1]):
            first, length = runs[-1]
            runs[-1] = (first, length + 1)
        else:
            runs.append((start, 1))
    return runs


def field_pages(document) -> dict[str, tuple[int, ...]]:
    javascript = form_javascript(document)
    fields = {}
    for index in range(int(javascript.numFields)):
        name = str(javascript.getNthFieldName(index))
        pages = javascript.getField(name).page
        fields[name] = tuple(int(page) for page in pages) if isinstance(pages, (list, tuple)) else (int(pages),)
    return fields


def keep_source_outline(target, previous_roots: int, titles: list[str], appended_to_document: bool) -> None:
    """Lift the source outline out of the wrapper inserted by Acrobat."""
    root = target.GetJSObject().bookmarkRoot
    appended = (getattr(root, "children", None) or ())[previous_roots:]
    # Inserting onto an empty PDDoc copies the source tree directly.
    # Inserting after existing pages can wrap it in a source-file node.
    if appended_to_document and len(appended) == 1:
        wrapper = appended[0]
        children = getattr(wrapper, "children", None) or ()
        if [str(child.name) for child in children] == titles:
            root._FlagAsMethod("insertChild")
            wrapper._FlagAsMethod("remove")
            for index, child in enumerate(children, previous_roots):
                root.insertChild(child, index)
            wrapper.remove()
            return
    if [str(item.name) for item in appended] != titles:
        raise ToolError("Acrobat changed the source bookmarks during insertion")


@mcp.tool(annotations=WRITE)
def acrobat_assemble_pdf(params: AssembleInput) -> dict:
    """Merge/extract/reorder PDFs. Preserve bookmark targets for full or selected sources."""
    sources = [(pdf_path(item.file_path, exists=True), item.pages) for item in params.sources]
    output = pdf_path(params.output_path, exists=False)
    with com_scope(), ExitStack() as stack:
        selections = []
        inserted_fields = set()
        for path, wanted in sources:
            document = stack.enter_context(open_pdf(path))
            count = int(document.GetNumPages())
            runs = page_runs(wanted, count)
            if params.preserve_bookmarks and runs != [(0, count)]:
                return assemble_with_page_labels(sources, output)
            fields = field_pages(document)
            for start, length in runs:
                names = {name for name, pages in fields.items() if any(start <= page < start + length for page in pages)}
                duplicates = inserted_fields & names
                if duplicates:
                    raise ToolError("Selected pages contain matching form field names that Acrobat would merge: "
                                    + ", ".join(sorted(duplicates)))
                inserted_fields.update(names)
            outline = read_bookmarks(path) if params.preserve_bookmarks else []
            selections.append((document, runs, outline))
        if not any(runs for _, runs, _ in selections):
            raise ToolError("Select at least one PDF page")
        target = win32com.client.Dispatch("AcroExch.PDDoc")
        try:
            if not target.Create():
                raise ToolError("Acrobat could not create an output document")
            inserted = roots = 0
            expected = []
            for document, runs, outline in selections:
                offset = inserted
                for start, count in runs:
                    if not target.InsertPages(inserted - 1, document, start, count, bool(outline)):
                        raise ToolError("Acrobat InsertPages returned false")
                    inserted += count
                if outline:
                    titles = [bookmark["title"] for bookmark in outline if bookmark["level"] == 1]
                    keep_source_outline(target, roots, titles, appended_to_document=offset > 0)
                    roots += len(titles)
                    expected.extend({**bookmark, "page": bookmark["page"] + offset if bookmark["page"] is not None else None}
                                    for bookmark in outline)

            def verify_outline(_saved, candidate):
                if read_bookmarks(candidate) != expected:
                    raise ToolError("Saved bookmark hierarchy or page targets differ from the source outlines")

            result = publish(target, output, verify_outline if params.preserve_bookmarks else None)
            if params.preserve_bookmarks:
                result["bookmarks_preserved"] = len(expected)
            return result
        finally:
            target.Close()
            target = None


def form_javascript(document):
    javascript = document.GetJSObject()
    javascript._FlagAsMethod("getNthFieldName", "getField", "importAnXFDF")
    return javascript


def is_plain_text(field, kind: str) -> bool:
    return kind == "text" and not field.richText and not field.password


def import_form_text(javascript, values: dict[str, str]) -> None:
    names = {str(javascript.getNthFieldName(index)) for index in range(int(javascript.numFields))}
    form = ET.Element("xfdf", xmlns="http://ns.adobe.com/xfdf/")
    fields = ET.SubElement(form, "fields")
    for name, value in values.items():
        if name not in names:
            raise ToolError("Unknown PDF field: " + name)
        field = javascript.getField(name)
        if not is_plain_text(field, str(field.type)) or field.readonly:
            raise ToolError("Use an editable plain-text field: " + name)
        entry = ET.SubElement(fields, "field", name=name)
        ET.SubElement(entry, "value").text = value
    field = None
    with tempfile.TemporaryDirectory(prefix="acrobat-form-") as directory:
        data = Path(directory) / "values.xfdf"
        ET.ElementTree(form).write(data, encoding="utf-8", xml_declaration=True)
        # Direct assignment through COM can coerce strings such as "0009" to a number.
        javascript.importAnXFDF(str(data))


def verify_form_text(javascript, values: dict[str, str]) -> None:
    for name, value in values.items():
        field = javascript.getField(name)
        if field is None or not is_plain_text(field, str(field.type)) or field.readonly:
            raise ToolError("Saved field is no longer editable plain text: " + name)
        if str(field.valueAsString) != value:
            raise ToolError("Acrobat did not save the requested exact text for field: " + name)


@mcp.tool(annotations=READ)
def acrobat_list_form_fields(params: PdfInput) -> dict:
    """List existing interactive PDF field names, types and ordinary text values."""
    source = pdf_path(params.file_path, exists=True)
    with com_scope(), open_pdf(source) as document:
        javascript = form_javascript(document)
        fields = []
        for index in range(int(javascript.numFields)):
            name = str(javascript.getNthFieldName(index))
            field = javascript.getField(name)
            kind = str(field.type)
            plain = is_plain_text(field, kind)
            fields.append({"name": name, "type": kind, "read_only": bool(field.readonly),
                           "fillable_text": plain and not field.readonly,
                           "value": str(field.valueAsString) if plain else None})
        field = javascript = None
    return {"file_path": str(source), "fields": fields}


@mcp.tool(annotations=WRITE)
def acrobat_fill_text_fields(params: FillFormInput) -> dict:
    """Fill existing text fields in a new PDF and reopen to verify. For new widgets, set initial_value when creating them."""
    source = pdf_path(params.file_path, exists=True)
    output = pdf_path(params.output_path, exists=False)
    with com_scope(), open_pdf(source) as document:
        javascript = form_javascript(document)
        import_form_text(javascript, params.values)
        javascript = None

        def verify_fields(saved, _candidate):
            verify_form_text(form_javascript(saved), params.values)

        result = publish(document, output, verify_fields)
        result["filled_fields"] = list(params.values)
        return result


@mcp.tool(annotations=WRITE)
def acrobat_ocr_pdf(params: OCRInput) -> dict:
    """Add a searchable text layer to scanned PDF pages with offline Chinese/Latin OCR."""
    source = pdf_path(params.file_path, exists=True)
    output = pdf_path(params.output_path, exists=False)
    return searchable_pdf(source, output, params.pages, params.dpi, params.skip_text)


@mcp.tool(annotations=READ)
def acrobat_detect_form_fields(params: FieldCandidateInput) -> dict:
    """Find likely text blanks, boxes and checkboxes in a flat PDF for review.

    Uses native vector geometry and optional local OCR for scanned label/geometry.
    Returned candidates have visual top-left coordinates for acrobat_create_form_fields.
    """
    source = pdf_path(params.file_path, exists=True)
    return {"file_path": str(source), "candidates": form_candidates(source, params.pages, params.scan_labels)}


@mcp.tool(annotations=WRITE)
def acrobat_set_checkboxes(params: CheckboxInput) -> dict:
    """Set unambiguous single-widget checkboxes by name and verify their saved states."""
    source = pdf_path(params.file_path, exists=True)
    output = pdf_path(params.output_path, exists=False)
    with com_scope(), open_pdf(source) as document:
        js = form_javascript(document)
        names = {str(js.getNthFieldName(i)) for i in range(int(js.numFields))}
        for name in params.values:
            if name not in names:
                raise ToolError("Unknown PDF field: " + name)
            field = js.getField(name)
            if str(field.type) != "checkbox" or field.readonly or len(field.exportValues) != 1:
                raise ToolError("Use an editable checkbox with one widget: " + name)
        for name, selected in params.values.items():
            field = js.getField(name)
            field._FlagAsMethod("checkThisBox")
            field.checkThisBox(0, selected)
        field = js = None

        def verify_states(saved, _candidate):
            reopened = form_javascript(saved)
            for name, selected in params.values.items():
                field = reopened.getField(name)
                field._FlagAsMethod("isBoxChecked")
                if bool(field.isBoxChecked(0)) != selected:
                    raise ToolError("Checkbox state did not survive saving: " + name)

        result = publish(document, output, verify_states)
    return {**result, "checkboxes": params.values}


@mcp.tool(annotations=WRITE)
def acrobat_create_form_fields(params: CreateFormInput) -> dict:
    """Create editable text and checkbox fields in a new PDF. Use initial_value to fill new text fields in the same save."""
    source = pdf_path(params.file_path, exists=True)
    output = pdf_path(params.output_path, exists=False)
    requested = [field.name for field in params.fields]
    if len(set(requested)) != len(requested):
        raise ToolError("Field names must be unique in this request")
    initial_values = {}
    for field in params.fields:
        if field.initial_value is not None:
            if field.type != "text":
                raise ToolError("initial_value is only supported on text fields: " + field.name)
            initial_values[field.name] = field.initial_value
    with com_scope(), open_pdf(source) as document:
        js = form_javascript(document)
        js._FlagAsMethod("getPageBox", "addField")
        names = {str(js.getNthFieldName(i)) for i in range(int(js.numFields))}
        coordinates = []
        for field in params.fields:
            if field.name in names or any(field.name.startswith(name + ".") or name.startswith(field.name + ".") for name in names):
                raise ToolError("Field name already exists or conflicts with a field group: " + field.name)
            names.add(field.name)
            index = page_index(document, field.page)
            left, top, right, bottom = field.rect
            xl, yt, xr, yb = js.getPageBox("Crop", index)
            if not (0 <= left < right <= xr - xl and 0 <= top < bottom <= yt - yb):
                raise ToolError("Field rectangle must fit the visual page crop: " + field.name)
            coordinates.append((index, [xl + left, yt - top, xl + right, yt - bottom]))
        widget = None
        for field, (index, coords) in zip(params.fields, coordinates):
            rectangle = win32com.client.VARIANT(pythoncom.VT_ARRAY | pythoncom.VT_VARIANT, coords)
            widget = js.addField(field.name, field.type, index, rectangle)
            if not widget:
                raise ToolError("Acrobat did not create field: " + field.name)
            if field.tooltip:
                widget.userName = field.tooltip
            if field.type == "text" and field.multiline:
                widget.multiline = True
            widget = None
        if initial_values:
            import_form_text(js, initial_values)
        js = None

        def verify_fields(saved, _candidate):
            reopened = form_javascript(saved)
            for field, (index, coords) in zip(params.fields, coordinates):
                actual = reopened.getField(field.name)
                if actual is None or str(actual.type) != field.type or int(actual.page) != index:
                    raise ToolError("Saved field did not survive reopening: " + field.name)
                if any(abs(float(a)-b) > 0.1 for a, b in zip(actual.rect, coords)):
                    raise ToolError("Saved field rectangle differs: " + field.name)
            if initial_values:
                verify_form_text(reopened, initial_values)

        result = publish(document, output, verify_fields)
    if initial_values:
        result["filled_fields"] = list(initial_values)
    return {**result, "fields_created": requested}


@mcp.tool(annotations=WRITE)
def acrobat_rotate_pdf(params: RotateInput) -> dict:
    """Set selected pages' rotation and save a new PDF, preserving the source."""
    source = pdf_path(params.file_path, exists=True)
    output = pdf_path(params.output_path, exists=False)
    with com_scope(), open_pdf(source) as document:
        indices = [page_index(document, number) for number in params.pages]
        for index in indices:
            page = document.AcquirePage(index)
            if not page.SetRotate(params.rotation):
                raise ToolError("Acrobat SetRotate returned false")
            page = None
        return publish(document, output)


@mcp.tool(annotations=WRITE)
def acrobat_add_note(params: NoteInput) -> dict:
    """Add a native PDF text comment and save a new PDF."""
    source = pdf_path(params.file_path, exists=True)
    output = pdf_path(params.output_path, exists=False)
    with com_scope(), open_pdf(source) as document:
        page = document.AcquirePage(page_index(document, params.page))
        rectangle = win32com.client.Dispatch("AcroExch.Rect")
        rectangle.Left, rectangle.Top = params.x, params.y + 24
        rectangle.Right, rectangle.Bottom = params.x + 24, params.y
        note = page.AddNewAnnot(-1, "Text", rectangle)
        if note is None or not note.SetContents(params.text):
            raise ToolError("Acrobat could not create the text annotation")
        note = rectangle = page = None
        return publish(document, output)


register_phase1(mcp, READ, WRITE)
register_phase23(mcp, READ, WRITE)


if __name__ == "__main__":
    mcp.run(transport="stdio")
