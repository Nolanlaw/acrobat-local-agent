"""Local conversion routes with parser readback, and lossless PDF optimization."""

from __future__ import annotations

import html
import io
import os
import re
import shutil
import uuid
from contextlib import closing
from html.parser import HTMLParser
from pathlib import Path
from time import monotonic, sleep
from typing import Literal

import pikepdf as pk
from PIL import Image, ImageOps
from pydantic import BaseModel, ConfigDict, Field
from pypdf import PdfReader

from bridge.native_api_pipe import CONVERSION_ID, NativeConnector
from core.session import DocumentSession, file_identity
from .archival_security import _pdfa_claim
from .page_model import guard_rewrite
from .pdf_geometry import open_pdfium
from .pdf_graphics import add_page_graphics, font_for, paint_text
from .pdf_overlay import text_width

Format = Literal["pdf", "docx", "xlsx", "pptx", "html", "txt", "png", "tiff", "jpeg"]
IMAGE_FORMATS = {"png": "PNG", "jpeg": "JPEG", "tiff": "TIFF"}
IMAGE_INPUTS = {"png", "jpeg", "tiff", "gif", "bmp", "webp"}
ALIASES = {"jpg": "jpeg", "tif": "tiff", "htm": "html"}
CATALOG = {
    "docx": ("editable_text_reflow", "python-docx"),
    "xlsx": ("editable_text_grid", "openpyxl"),
    "pptx": ("editable_slide_text", "python-pptx"),
    "html": ("page_text_markup", "HTMLParser"),
    "txt": ("page_text", "UTF-8"),
    **{name: ("page_raster", "Pillow") for name in IMAGE_FORMATS},
    "pdf": ("local_pdf", "pypdfium2"),
}


class Optimize(BaseModel):
    model_config = ConfigDict(extra="forbid")
    remove_unused_resources: bool = True
    object_streams: bool = True
    compress_streams: bool = True
    linearize: bool = True


def optimization_options(pdf, options: Optimize):
    if options.object_streams:
        claim = _pdfa_claim(pdf)
        if claim is not None and claim["part"] == "1":
            raise ValueError("PDF_A_1_OBJECT_STREAMS_PROHIBITED")
    if options.remove_unused_resources:
        pdf.remove_unreferenced_resources()
    return {
        "object_stream_mode": pk.ObjectStreamMode.generate if options.object_streams else pk.ObjectStreamMode.preserve,
        "compress_streams": options.compress_streams,
        "recompress_flate": options.compress_streams,
        "linearize": options.linearize,
    }


def optimization_evidence(source, result, reopened, options: Optimize):
    linearized = reopened.is_linearized
    if options.linearize and (not linearized or not reopened.check_linearization(stream=io.StringIO())):
        raise ValueError("OPTIMIZED_PDF_LINEARIZATION_READBACK_FAILED")
    before, after = Path(source).stat().st_size, Path(result).stat().st_size
    return {"bytes_before": before, "bytes_after": after, "bytes_saved": before - after,
            "linearized": linearized, "page_count": len(reopened.pages),
            "settings": options.model_dump()}


def optimize_pdf(source: Path, output: Path, options: Optimize | None = None, *, password=None):
    options = options if options is not None else Optimize()
    with DocumentSession(source, output) as session:
        staged = session.staged_path
        guard_rewrite(staged, password=password)
        with pk.Pdf.open(staged, password=password or "", allow_overwriting_input=True, attempt_recovery=False) as pdf:
            if pdf.is_encrypted and not pdf.owner_password_matched:
                raise ValueError("PDF_OWNER_PASSWORD_REQUIRED")
            count = len(pdf.pages)
            pdf.save(staged, encryption=True if pdf.is_encrypted else None, fix_metadata_version=False,
                     **optimization_options(pdf, options))
        evidence = {}

        def verify(path):
            with pk.Pdf.open(path, password=password or "", attempt_recovery=False) as reopened:
                if len(reopened.pages) != count:
                    raise ValueError("OPTIMIZED_PDF_PAGE_COUNT_CHANGED")
                evidence.update(optimization_evidence(session.source, path, reopened, options))

        output = session.commit(verify)
    return {"file_path": str(output), **evidence}


def _suffix(path):
    ext = Path(path).suffix.lower().removeprefix(".")
    return ALIASES.get(ext, ext)


def _pdf_permission(path, password):
    with pk.Pdf.open(path, password=password or "", attempt_recovery=False) as pdf:
        if pdf.is_encrypted and not (pdf.owner_password_matched or pdf.allow.extract):
            raise ValueError("PDF_EXTRACTION_NOT_PERMITTED")
        return len(pdf.pages)


def _page_numbers(count, target, page):
    if count < 1 or (page is not None and not 1 <= page <= count):
        raise ValueError("PAGE_OUT_OF_RANGE")
    if page is None and count > 1 and target in ("png", "jpeg"):
        raise ValueError("MULTIPAGE_IMAGE_EXPORT_REQUIRES_PAGE_OR_TIFF")
    return [page] if page is not None else list(range(1, count + 1))


def _extract(source, pages, password, *, layout=False):
    with Path(source).open("rb") as stream:
        reader = PdfReader(stream)
        if reader.is_encrypted and not reader.decrypt(password or ""):
            raise ValueError("PDF_PASSWORD_REQUIRED")
        return [reader.pages[number - 1].extract_text(**({"extraction_mode": "layout"} if layout else {}))
                .replace("\r\n", "\n").replace("\r", "\n") for number in pages]


def _office_text(text):
    # XML 1.0 does not admit the control bytes occasionally found in PDF text.
    return "".join(c if c in "\t\n" or 32 <= ord(c) <= 0xD7FF or 0xE000 <= ord(c) <= 0x10FFFF
                   and ord(c) not in (0xFFFE, 0xFFFF) else "\ufffd" for c in text)


def _docx(path, texts):
    from docx import Document
    doc = Document()
    expected = []
    for index, text in enumerate(texts):
        if index:
            doc.add_page_break()
            expected.append(None)
        for line in _office_text(text).split("\n"):
            doc.add_paragraph(line)
            expected.append(line)
    doc.save(path)
    actual = [None if paragraph._p.xpath("./w:r/w:br[@w:type='page']") else paragraph.text
              for paragraph in Document(path).paragraphs]
    if actual != expected:
        raise ValueError("DOCX_CONTENT_READBACK_FAILED")


def _xlsx(path, texts, numbers):
    from openpyxl import Workbook, load_workbook
    from openpyxl.cell import WriteOnlyCell

    book = Workbook(write_only=True)
    expected = {}
    for number, text in zip(numbers, texts):
        title = f"Page {number}"
        sheet = book.create_sheet(title)
        rows = []
        for line in _office_text(text).split("\n"):
            fields = re.split(r" {2,}|\t+", line.strip()) if line.strip() else [""]
            values = [part[offset:offset + 32767] for part in fields
                      for offset in range(0, max(len(part), 1), 32767)]
            if len(values) > 16384 or len(rows) >= 1048576:
                raise ValueError("XLSX_GRID_EXCEEDS_WORKSHEET_LIMIT")
            cells = [WriteOnlyCell(sheet, value=value) for value in values]
            for cell in cells:
                cell.data_type = "s"
            sheet.append(cells)
            rows.append(tuple(value or None for value in values))
        expected[title] = rows
    book.save(path)
    with closing(load_workbook(path, read_only=True)) as reopened:
        if reopened.sheetnames != list(expected) or any(
                list(reopened[title].values) != rows for title, rows in expected.items()):
            raise ValueError("XLSX_CELL_READBACK_FAILED")


def _pptx(path, texts):
    from pptx import Presentation
    from pptx.enum.text import MSO_AUTO_SIZE
    from pptx.util import Inches, Pt

    deck = Presentation()
    expected = []
    for text in texts:
        slide = deck.slides.add_slide(deck.slide_layouts[6])
        shape = slide.shapes.add_textbox(Inches(.4), Inches(.35), deck.slide_width - Inches(.8),
                                         deck.slide_height - Inches(.7))
        shape.text_frame.word_wrap = True
        shape.text_frame.auto_size = MSO_AUTO_SIZE.TEXT_TO_FIT_SHAPE
        text = _office_text(text)
        shape.text_frame.text = text
        for paragraph in shape.text_frame.paragraphs:
            paragraph.font.size = Pt(16)
        expected.append(text)
    deck.save(path)
    if [slide.shapes[0].text for slide in Presentation(path).slides] != expected:
        raise ValueError("PPTX_SLIDE_READBACK_FAILED")


class _HTMLText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.pages = []
        self.in_page_text = False

    def handle_starttag(self, tag, attrs):
        if tag == "pre":
            self.pages.append("")
            self.in_page_text = True

    def handle_endtag(self, tag):
        if tag == "pre":
            self.in_page_text = False

    def handle_data(self, data):
        if self.in_page_text:
            self.pages[-1] += data


def _html(path, texts, numbers):
    fragments = ["<!doctype html><html><head><meta charset=\"utf-8\"><title>PDF text</title></head><body>"]
    for number, text in zip(numbers, texts):
        fragments.append(f'<section aria-label="Page {number}"><pre>{html.escape(text)}</pre></section>')
    path.write_text("\n".join([*fragments, "</body></html>"]), encoding="utf-8", newline="\n")
    parser = _HTMLText()
    parser.feed(path.read_text(encoding="utf-8"))
    parser.close()
    if parser.pages != texts or parser.in_page_text:
        raise ValueError("HTML_PAGE_READBACK_FAILED")


def _raster(source, path, target, numbers, dpi, password):
    images = []
    try:
        with open_pdfium(source, password=password) as pdf:
            for number in numbers:
                with closing(pdf[number - 1]) as page:
                    w, h = page.get_size()
                    if w * h * (dpi / 72) ** 2 > 64_000_000:
                        raise ValueError("RASTER_PAGE_EXCEEDS_PIXEL_LIMIT")
                    with closing(page.render(scale=dpi / 72, draw_annots=True)) as bitmap:
                        images.append(bitmap.to_pil().convert("RGB"))
        options = {"dpi": (dpi, dpi)}
        if target == "tiff":
            options.update(save_all=True, append_images=images[1:], compression="tiff_deflate")
        if target == "jpeg":
            options.update(quality=92, subsampling=0)
        images[0].save(path, format=IMAGE_FORMATS[target], **options)
        with Image.open(path) as reopened:
            if reopened.format != IMAGE_FORMATS[target] or getattr(reopened, "n_frames", 1) != len(images):
                raise ValueError("RASTER_FORMAT_OR_FRAME_READBACK_FAILED")
            for index, image in enumerate(images):
                reopened.seek(index)
                reopened.load()
                if reopened.size != image.size or (target != "jpeg" and reopened.tobytes() != image.tobytes()):
                    raise ValueError("RASTER_PIXEL_READBACK_FAILED")
        return {"dimensions": [list(image.size) for image in images], "dpi": dpi}
    finally:
        for image in images:
            image.close()


def _image_pdf(source, path):
    pages = []
    try:
        with Image.open(source) as image:
            for index in range(getattr(image, "n_frames", 1)):
                image.seek(index)
                with ImageOps.exif_transpose(image) as frame, frame.convert("RGBA") as rgba:
                    page = Image.new("RGB", rgba.size, "white")
                    with rgba.getchannel("A") as alpha:
                        page.paste(rgba, (0, 0), alpha)
                    pages.append(page)
        pages[0].save(path, format="PDF", save_all=True, append_images=pages[1:], resolution=96.0)
        return [tuple(dimension * .75 for dimension in page.size) for page in pages]
    finally:
        for image in pages:
            image.close()


def _wrap_text(text, width, size):
    result = []
    for line in text.expandtabs().splitlines() or [""]:
        run, used = [], 0.0
        for character in line:
            advance = text_width(character, size)
            if run and used + advance > width:
                result.append("".join(run))
                run, used = [], 0.0
            run.append(character)
            used += advance
        result.append("".join(run))
    return result


def _text_pdf(source, path):
    text = source.read_text(encoding="utf-8-sig")
    if any(ord(char) < 32 and char not in "\n\t\r" for char in text):
        raise ValueError("PLAIN_TEXT_CONTAINS_CONTROL_CHARACTERS")
    lines = _wrap_text(text, 510, 11)
    with pk.Pdf.new() as pdf:
        font, encoding = font_for(pdf, lines)
        for start in range(0, len(lines), 46):
            page = pdf.add_blank_page(page_size=(612, 792))
            commands = [paint_text(line, 11, (1, 0, 0, 1, 50, 741 - 15 * index), encoding)
                        for index, line in enumerate(lines[start:start + 46])]
            add_page_graphics(pdf, page, commands, fonts={"/Text": font})
        pdf.save(path)
    with path.open("rb") as stream:
        observed = "\n".join(page.extract_text() for page in PdfReader(stream).pages)
    if re.sub(r"\s+", "", observed) != re.sub(r"\s+", "", text):
        raise ValueError("TEXT_PDF_CONTENT_READBACK_FAILED")
    return [(612, 792)] * ((len(lines) + 45) // 46)


def _verify_pdf(path, dimensions):
    with open_pdfium(path) as pdf:
        if len(pdf) != len(dimensions):
            raise ValueError("CONVERTED_PDF_PAGE_COUNT_READBACK_FAILED")
        for index, expected in enumerate(dimensions):
            with closing(pdf[index]) as page, closing(page.render(scale=.25)) as bitmap:
                if any(abs(got - wanted) > .05 for got, wanted in zip(page.get_size(), expected)):
                    raise ValueError("CONVERTED_PDF_DIMENSION_READBACK_FAILED")
                if bitmap.width < 1 or bitmap.height < 1:
                    raise ValueError("CONVERTED_PDF_RENDER_FAILED")


class NativeConversionError(ValueError):
    def __init__(self, code, request_id=None):
        self.code, self.request_id = code, request_id
        super().__init__(code)


def _native_text(source, target, *, connector, request_id, spool):
    command = "convert_via_native_conv_id"
    if request_id is None:
        status = connector.status()
        if command not in status.get("capabilities", []):
            return None, status["code"] if status["state"] != "ok" else "NATIVE_CONVERSION_HANDLER_UNAVAILABLE"
    job_id = uuid.UUID(str(request_id)) if request_id is not None else uuid.uuid4()
    if not job_id.int:
        raise ValueError("NATIVE_REQUEST_ID_REQUIRED")
    if spool is None:
        appdata = os.environ.get("LOCALAPPDATA")
        if not appdata or not Path(appdata).is_absolute():
            raise ValueError("NATIVE_LOCAL_SPOOL_UNAVAILABLE")
        spool = Path(appdata) / "AcrobatLocalAgent" / "native-v1"
    spool = Path(spool)
    folder = spool / job_id.hex
    incoming, outgoing = folder / "input.pdf", folder / "output.txt"
    if request_id is None:
        spool.mkdir(parents=True, exist_ok=True)
        folder.mkdir()
        shutil.copyfile(source, incoming)
    for path in (spool, folder, incoming):
        stat = path.lstat()
        if path.is_symlink() or getattr(stat, "st_file_attributes", 0) & 0x400:
            raise ValueError("NATIVE_SPOOL_REPARSE_POINT")
    if file_identity(incoming).sha256 != file_identity(source).sha256:
        raise ValueError("NATIVE_REQUEST_INPUT_CHANGED")
    outcome = (connector.reconcile(command, job_id) if request_id is not None else
               connector.call(command, request_id=job_id))
    deadline = monotonic() + 8
    while outcome["state"] == "pending" and monotonic() < deadline:
        sleep(.1)
        outcome = connector.reconcile(command, job_id)
    if outcome["state"] in ("pending", "needs_reconcile", "unknown_request"):
        raise NativeConversionError("NATIVE_CONVERSION_NEEDS_RECONCILIATION", str(job_id))
    try:
        if outcome["state"] != "ok":
            if outcome["fallback_safe"] or outcome["state"] in ("unsupported", "busy", "policy_denied", "native_failed"):
                return None, outcome["code"]
            raise NativeConversionError(outcome["code"], str(job_id))
        if not outgoing.is_file() or outgoing.is_symlink() or outgoing.stat().st_size > 64 * 1024 * 1024:
            raise NativeConversionError("NATIVE_CONVERSION_ARTIFACT_MISSING_OR_INVALID", str(job_id))
        raw = outgoing.read_bytes()
        encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        try:
            content = raw.decode(encoding)
        except UnicodeDecodeError:
            raise NativeConversionError("NATIVE_CONVERSION_TEXT_ENCODING_UNSUPPORTED", str(job_id)) from None
        if "\x00" in content:
            raise NativeConversionError("NATIVE_CONVERSION_TEXT_READBACK_FAILED", str(job_id))
        target.write_text(content.replace("\r\n", "\n").replace("\r", "\n"), encoding="utf-8", newline="\n")
        if target.read_text(encoding="utf-8") != content.replace("\r\n", "\n").replace("\r", "\n"):
            raise NativeConversionError("NATIVE_CONVERSION_TEXT_READBACK_FAILED", str(job_id))
        return {"conversion_id": CONVERSION_ID, "native_request_id": str(job_id)}, None
    finally:
        for name in ("input.pdf", "candidate.txt", "output.txt"):
            (folder / name).unlink(missing_ok=True)
        try:
            folder.rmdir()
        except OSError:
            pass


def convert_pdf(source: Path, output: Path, *, target: Format, page=None, dpi=144, password=None,
                engine="local", connector=None, native_request_id=None, native_spool=None):
    source, output = Path(source), Path(output)
    if target not in CATALOG or _suffix(output) != target or type(dpi) is not int or not 36 <= dpi <= 600:
        raise ValueError("INVALID_CONVERSION_FORMAT_OR_OPTIONS")
    source_type = _suffix(source)
    if (source_type == "pdf") == (target == "pdf") or (target == "pdf" and source_type not in IMAGE_INPUTS | {"txt"}):
        raise ValueError("UNSUPPORTED_FILE_CONVERSION")
    if target == "pdf" and page is not None:
        raise ValueError("PAGE_SELECTION_REQUIRES_PDF_INPUT")
    if engine not in ("local", "prefer_native", "require_native") or native_request_id is not None and engine == "local":
        raise ValueError("INVALID_CONVERSION_ENGINE")
    grade, parser = CATALOG[target]
    selected_engine = "local"
    with DocumentSession(source, output) as session:
        original = session.staged_path
        result = original.parent / ("converted." + target)
        details = {}
        try:
            native = None
            if engine != "local":
                eligible = source_type == "pdf" and target == "txt" and page is None
                if eligible:
                    _pdf_permission(original, password)
                    with pk.Pdf.open(original, password=password or "", attempt_recovery=False) as pdf:
                        eligible = not pdf.is_encrypted
                native, reason = (None, "NATIVE_ROUTE_REQUIRES_UNENCRYPTED_PDF_TO_FULL_TEXT")
                if eligible:
                    native, reason = _native_text(original, result, connector=connector or NativeConnector(),
                                                  request_id=native_request_id, spool=native_spool)
                if native is not None:
                    selected_engine, grade = "acrobat_native", "accessible_text_export"
                    details.update(native)
                elif engine == "require_native" or native_request_id is not None:
                    raise NativeConversionError(reason)
                else:
                    details["native_fallback_reason"] = reason
            if native is not None:
                details["source_page_count"] = _pdf_permission(original, password)
            elif target == "pdf":
                dimensions = _text_pdf(original, result) if source_type == "txt" else _image_pdf(original, result)
                _verify_pdf(result, dimensions)
                details["page_count"] = len(dimensions)
            else:
                count = _pdf_permission(original, password)
                numbers = _page_numbers(count, target, page)
                details.update(source_page_count=count, pages=numbers)
                if target in IMAGE_FORMATS:
                    details.update(_raster(original, result, target, numbers, dpi, password))
                else:
                    texts = _extract(original, numbers, password, layout=target == "xlsx")
                    details["pages_without_extractable_text"] = [number for number, text in zip(numbers, texts)
                                                                 if not text.strip()]
                    if target == "docx":
                        _docx(result, texts)
                    elif target == "xlsx":
                        _xlsx(result, texts, numbers)
                    elif target == "pptx":
                        _pptx(result, texts)
                    elif target == "html":
                        _html(result, texts, numbers)
                    else:
                        expected = "\f".join(texts)
                        result.write_text(expected, encoding="utf-8", newline="\n")
                        if result.read_text(encoding="utf-8") != expected:
                            raise ValueError("TXT_CONTENT_READBACK_FAILED")
        except ImportError as error:
            raise ValueError(f"CONVERSION_DEPENDENCY_NOT_INSTALLED {parser}") from error
        digest = file_identity(result).sha256
        result.replace(original)
        path = session.commit(lambda candidate: file_identity(candidate).sha256 == digest)
    return {"file_path": str(path), "format": target, "engine": selected_engine, "grade": grade,
            "readback_parser": parser, "sha256": digest, **details}
