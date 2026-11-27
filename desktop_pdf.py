"""File-level PDF operations used by the local Acrobat tools."""

from __future__ import annotations

import math
import re
import tempfile
import threading
import unicodedata
from bisect import bisect_left, bisect_right
from contextlib import closing
from pathlib import Path

import pypdfium2 as pdfium
from mcp.server.mcpserver.exceptions import ToolError
from pypdf import PdfReader, PdfWriter
from pypdf.errors import PdfReadError

from core.session import publish_new_file
from engines.page_model import form_features
from engines.pdf_geometry import PageFrame, open_pdfium
from engines.pdf_overlay import TextLine, add_text_overlay, text_width


def assemble_with_bookmarks(sources: list[tuple[Path, list[int] | None]], output: Path) -> dict:
    """Use pypdf's native outline import for an explicitly selected page order."""
    writer = PdfWriter()
    form_names: set[str] = set()
    total = 0
    try:
        for path, selection in sources:
            reader = PdfReader(path)
            if reader.is_encrypted:
                raise ToolError("Unlock the source PDF before assembling: " + path.name)
            size = len(reader.pages)
            pages = list(range(size)) if selection is None else [i - 1 for i in selection]
            if not pages or any(not 0 <= i < size for i in pages):
                raise ToolError(f"{path.name}: choose one or more pages in 1..{size}")
            fields = reader.get_fields() or {}
            if fields:
                # Duplicate pages from one interactive document can orphan widgets in
                # PDF assemblers. Whole sources still use the Acrobat-native route.
                if len(set(pages)) != len(pages):
                    raise ToolError(f"Duplicate selected pages have interactive fields: {path.name}")
                selected_field_names = set()
                for name, field in fields.items():
                    try:
                        field_pages = reader.get_pages_showing_field(field)
                    except (KeyError, TypeError, AttributeError) as error:
                        raise ToolError(f"Could not resolve the pages for field {name} in {path.name}") from error
                    if any(reader.get_page_number(page) in pages for page in field_pages):
                        selected_field_names.add(name)
                conflict = form_names & selected_field_names
                if conflict:
                    raise ToolError("Selected pages contain matching form field names: " + ", ".join(sorted(conflict)))
                form_names.update(selected_field_names)
            writer.append(reader, pages=pages, import_outline=True)
            total += len(pages)
        with tempfile.TemporaryDirectory(prefix=".pdf-assembly-", dir=output.parent) as staging:
            candidate = Path(staging) / output.name
            writer.write(candidate)
            reader = PdfReader(candidate)
            if len(reader.pages) != total:
                raise ToolError("Saved PDF page count differs from the requested selection")
            outline = reader.outline
            candidate.rename(output)
    except FileExistsError as error:
        raise ToolError("Output exists: " + str(output)) from error
    except (OSError, PdfReadError, ValueError) as error:
        raise ToolError(f"Could not assemble the PDF: {error}") from error

    def count(entries):
        return sum(count(item) if isinstance(item, list) else 1 for item in entries)

    return {"file_path": str(output), "page_count": total, "bookmarks_preserved": count(outline),
            "engine": "pypdf (local)", "duplicate_page_target": "last selected occurrence in each source"}


_OCR = None
_OCR_LOCK = threading.Lock()


def png_ocr(image: bytes) -> list:
    from rapidocr_onnxruntime import RapidOCR

    global _OCR
    with _OCR_LOCK:
        if _OCR is None:
            _OCR = RapidOCR(intra_op_num_threads=2, inter_op_num_threads=1)
        rows, _ = _OCR(image, use_cls=True)
        return rows or []


def _word_boxes(textpage, frame: PageFrame, words, first: int, last: int) -> list[dict]:
    boxes = []
    for index in range(first, last):
        word = words[index]
        glyphs = []
        for offset in range(word.start(), word.end()):
            char_index = pdfium.raw.FPDFText_GetCharIndexFromTextIndex(textpage, offset)
            if char_index >= 0:
                glyphs.append(textpage.get_charbox(char_index))
        if glyphs:
            bounds = (min(box[0] for box in glyphs), min(box[1] for box in glyphs),
                      max(box[2] for box in glyphs), max(box[3] for box in glyphs))
            boxes.append({"word": index, "text": word.group(), "start_char": word.start(), "end_char": word.end(),
                          "rect": [round(value, 2) for value in frame.visual_rect(bounds)]})
    return boxes


def extract_page_text_fast(path: Path, page_index: int, start: int = 0, max_chars: int | None = None, *,
                           start_word: int | None = None, max_words: int | None = None,
                           include_word_boxes: bool = False) -> dict:
    """Read a zero-based page. Character offsets are Unicode code points.

    Word mode uses PDFium text's whitespace-delimited spans. Coordinates are
    in the rotated crop's space, with origin at the top left.
    """
    if start < 0 or (max_chars is not None and max_chars < 1):
        raise ToolError("Use a nonnegative character offset and a positive character limit")
    if (start_word is None) != (max_words is None) or (start_word is not None and (start or max_chars is not None)):
        raise ToolError("Choose either character pagination or a word offset and limit")
    try:
        with open_pdfium(path) as document:
            count = len(document)
            if not 0 <= page_index < count:
                raise ToolError(f"Page must be between 1 and {count}: {page_index + 1}")
            if not pdfium.raw.FPDF_GetDocPermissions(document) & 16:
                raise ToolError("PDF permissions prevent text extraction")
            with closing(document[page_index]) as page, closing(page.get_textpage()) as textpage:
                # This range uses the same layout breaks and indexes as the
                # native character boxes, including on quarter-turn pages.
                text = textpage.get_text_range()
                words = list(re.finditer(r"\S+", text))
                if start_word is not None:
                    if not 0 <= start_word <= len(words) or max_words < 1:
                        raise ToolError(f"start_word must be 0..{len(words)} and max_words must be positive")
                    first = start_word
                    last = min(first + max_words, len(words))
                    start = words[first].start() if first < len(words) else len(text)
                    stop = words[last].start() if last < len(words) else len(text)
                    next_word = last if last < len(words) else None
                else:
                    if start > len(text):
                        raise ToolError(f"start_char must not exceed {len(text)}")
                    stop = min(start + max_chars, len(text)) if max_chars is not None else len(text)
                    first = bisect_right([word.end() for word in words], start)
                    last = bisect_left([word.start() for word in words], stop)
                    next_word = None
                result = {"file_path": str(path), "page": page_index + 1, "page_count": count,
                          "word_count": len(words), "start_word": first, "next_word": next_word,
                          "char_count": len(text), "start_char": start, "next_char": stop if stop < len(text) else None,
                          "text": text[start:stop], "needs_ocr": not words, "engine": "PDFium (local)"}
                if include_word_boxes:
                    result["word_boxes"] = _word_boxes(textpage, PageFrame.from_page(page), words, first, last)
                return result
    except (pdfium.PdfiumError, OSError) as error:
        raise ToolError(f"Could not read PDF page text: {error}") from error


def unsigned_pdf_reader(source: Path) -> PdfReader:
    try:
        reader = PdfReader(source)
        if reader.is_encrypted:
            raise ToolError("Use an unlocked PDF: " + source.name)
        features = form_features(reader)
        if features["sig_flags"] > 0 or features["signature_fields"]:
            raise ToolError("Use a PDF without signature fields: " + source.name)
        return reader
    except (OSError, PdfReadError, ValueError) as error:
        raise ToolError(f"Could not inspect PDF: {error}") from error


def _ocr_lines(frame: PageFrame, rows, pixels_per_point: tuple[float, float]) -> list[TextLine]:
    sx, sy = pixels_per_point
    lines = []
    for points, text, score in rows:
        text = text.strip()
        if not text or score < 0.5:
            continue
        tl, tr, br, bl = [(x/sx, y/sy) for x, y in points]
        dx, dy = br[0]-bl[0], br[1]-bl[1]
        ux, uy = tl[0]-bl[0], tl[1]-bl[1]
        height = math.hypot(ux, uy)
        size = max((height + math.dist(tr, br)) * 0.42, 1)
        advance = text_width(text, size)
        if height <= 0 or advance <= 0 or math.hypot(dx, dy) <= 0:
            continue
        matrix = frame.text_matrix(bl[0]+ux*0.17, bl[1]+uy*0.17,
                                   right=(dx/advance, dy/advance), up=(ux/height, uy/height))
        lines.append(TextLine(text, size, matrix))
    return lines


def _png(image) -> bytes:
    import cv2

    ok, encoded = cv2.imencode(".png", image)
    if not ok:
        raise ToolError("Could not encode the rendered page for OCR")
    return encoded.tobytes()


def _verify_ocr(candidate: Path, count: int, expected: dict[int, list[str]]) -> None:
    saved = PdfReader(candidate)

    def compact(text):
        return "".join(unicodedata.normalize("NFC", text).split())

    with open_pdfium(candidate) as reopened:
        if len(saved.pages) != count or len(reopened) != count:
            raise ToolError("Saved OCR PDF page count changed")
        for number, lines in expected.items():
            with closing(reopened[number-1]) as page, closing(page.get_textpage()) as textpage:
                surfaces = (saved.pages[number-1].extract_text(), textpage.get_text_bounded())
                for engine, text in zip(("pypdf", "PDFium"), surfaces):
                    content = compact(text)
                    if any(compact(line) not in content for line in lines):
                        raise ToolError(f"Saved OCR text did not survive {engine} reopening on page {number}")


def searchable_pdf(source: Path, output: Path, pages: list[int] | None, dpi: int, skip_text: bool) -> dict:
    processed, skipped, empty = [], [], []
    expected = {}
    try:
        reader = unsigned_pdf_reader(source)
        writer = PdfWriter(clone_from=reader)
        with open_pdfium(source) as document:
            count = len(document)
            selected = list(dict.fromkeys(pages)) if pages is not None else list(range(1, count+1))
            for number in selected:
                if not 1 <= number <= count:
                    raise ToolError(f"Page must be between 1 and {count}: {number}")
            for number in selected:
                with closing(document[number-1]) as page, closing(page.get_textpage()) as textpage:
                    if skip_text and textpage.get_text_bounded().strip():
                        skipped.append(number)
                        continue
                    frame = PageFrame.from_page(page)
                    width, height = frame.size
                    if width <= 0 or height <= 0:
                        raise ToolError(f"Invalid crop box on page {number}")
                    scale = min(dpi / 72, math.sqrt(36_000_000 / (width * height)))
                    with closing(page.render(scale=scale, draw_annots=False, may_draw_forms=False)) as bitmap:
                        rows = png_ocr(_png(bitmap.to_numpy()))
                        lines = _ocr_lines(frame, rows, (bitmap.width/width, bitmap.height/height))
                if not lines:
                    empty.append(number)
                    continue
                add_text_overlay(writer, writer.pages[number-1], frame, lines, invisible=True)
                expected[number] = [line.text for line in lines]
                processed.append({"page": number, "lines": len(lines), "dpi": round(scale * 72)})
        with tempfile.TemporaryDirectory(prefix=".pdf-ocr-", dir=output.parent) as staging:
            candidate = Path(staging) / output.name
            writer.write(candidate)
            _verify_ocr(candidate, count, expected)
            publish_new_file(candidate, output)
    except FileExistsError as error:
        raise ToolError("Output exists: " + str(output)) from error
    except (OSError, RuntimeError, ValueError, PdfReadError, pdfium.PdfiumError) as error:
        raise ToolError(f"Could not produce searchable PDF: {error}") from error
    return {"file_path": str(output), "page_count": count, "processed": processed,
            "skipped_text": skipped, "no_text_detected": empty,
            "engine": "RapidOCR PP-OCRv4 (local; Chinese/Latin) + PDFium + pypdf"}


def add_bates_numbers(sources, output, start, digits, prefix, suffix, placement, margin, size):
    """Number every page across the inputs in the specified order."""
    if not all(" " <= char <= "~" for char in prefix + suffix):
        raise ToolError("Bates prefixes and suffixes must use printable ASCII")
    current = start
    files = []
    try:
        with tempfile.TemporaryDirectory(prefix=".pdf-bates-", dir=output.parent) as work:
            stage = Path(work) / "output"
            stage.mkdir()
            for index, source in enumerate(sources, 1):
                candidate = stage / f"{index:03d}.pdf"
                writer = PdfWriter(clone_from=unsigned_pdf_reader(source))
                count = len(writer.pages)
                if not count or current + count - 1 >= 10 ** digits:
                    raise ToolError("Choose a digit count that covers the entire page sequence")
                labels = []
                with open_pdfium(source) as document:
                    for number, page in enumerate(writer.pages):
                        with closing(document[number]) as rendered:
                            frame = PageFrame.from_page(rendered)
                        label = f"{prefix}{current:0{digits}d}{suffix}"
                        units = float(page.user_unit)
                        width = text_width(label, size / units)
                        page_width, page_height = frame.size
                        pad, font_size = margin / units, size / units
                        if width + 2 * pad > page_width or 1.16 * font_size + 2 * pad > page_height:
                            raise ToolError(f"Bates number would fall outside {source.name}, page {number+1}")
                        x = {"left": pad, "center": (page_width - width) / 2, "right": page_width - pad - width}[placement]
                        baseline = page_height - pad - 0.225 * font_size
                        add_text_overlay(writer, page, frame, [TextLine(label, font_size, frame.text_matrix(x, baseline))],
                                         invisible=False)
                        labels.append(label)
                        current += 1
                writer.write(candidate)
                result = PdfReader(candidate)
                if len(result.pages) != count or any(not any(line == label for line in page.extract_text().splitlines())
                                                    for page, label in zip(result.pages, labels)):
                    raise ToolError("Saved Bates numbers did not survive PDF reopening")
                files.append({"source": str(source), "file_path": str(output / candidate.name),
                              "pages": count, "first": labels[0], "last": labels[-1]})
            if output.exists() or output.is_symlink():
                raise FileExistsError(output)
            stage.rename(output)
    except FileExistsError as error:
        raise ToolError("Output exists: " + str(output)) from error
    except (OSError, ValueError, PdfReadError, pdfium.PdfiumError) as error:
        raise ToolError(f"Could not add Bates numbers: {error}") from error
    return {"output_dir": str(output), "first": start, "last": current - 1, "files": files}


def _field_geometry(page, frame: PageFrame, scan: bool):
    import cv2

    width, height = frame.size
    if width <= 0 or height <= 0:
        raise ToolError("Invalid page crop box")
    scale = min(2, math.sqrt(24_000_000 / (width * height)))
    with closing(page.render(scale=scale, grayscale=True, draw_annots=False, may_draw_forms=False)) as bitmap:
        sx, sy = bitmap.width/width, bitmap.height/height
        image = bitmap.to_numpy()
        mask = cv2.threshold(image, 160, 255, cv2.THRESH_BINARY_INV)[1]
        rects = []
        for contour in cv2.findContours(mask, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)[0]:
            x, y, w, h = cv2.boundingRect(contour)
            if not 6 <= h/sy <= 60 or not 6 <= w/sx < width*0.95:
                continue
            polygon = cv2.approxPolyDP(contour, 0.03 * cv2.arcLength(contour, True), True)
            if len(polygon) == 4 and cv2.contourArea(contour) >= w*h*0.78:
                rects.append((x/sx, y/sy, (x+w)/sx, (y+h)/sy))
        kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (max(1, round(30*sx)), 1))
        horizontal = cv2.morphologyEx(mask, cv2.MORPH_OPEN, kernel)
        lines = []
        for contour in cv2.findContours(horizontal, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)[0]:
            x, y, w, h = cv2.boundingRect(contour)
            left, right, row = x/sx, (x+w)/sx, (y+h/2)/sy
            if w/sx >= 36 and h/sy <= 3 and not any(
                abs(left-x0) <= 2 and abs(right-x1) <= 2 and min(abs(row-y0), abs(row-y1)) <= 2
                for x0, y0, x1, y1 in rects
            ):
                lines.append((left, max(0, row-17), right, row))
        labels = []
        with closing(page.get_textpage()) as textpage:
            for index in range(textpage.count_rects()):
                bounds = textpage.get_rect(index)
                text = textpage.get_text_bounded(*bounds).strip()
                if text:
                    labels.append((frame.visual_rect(bounds), text))
        if not labels and scan:
            for points, text, score in png_ocr(_png(image)):
                if score >= 0.5:
                    xs, ys = zip(*points)
                    labels.append(((min(xs)/sx, min(ys)/sy, max(xs)/sx, max(ys)/sy), text))
    return rects, lines, labels


def _nearest_label(rect, labels, checkbox: bool) -> str:
    scored = []
    x0, y0, x1, y1 = rect
    middle = (y0 + y1) / 2
    for (a, b, c, d), text in labels:
        dy = abs((b+d)/2 - middle)
        left_gap = x0 - c
        if dy <= max(12, (y1-y0)*0.65) and -3 <= left_gap <= 100:
            scored.append((abs(left_gap) + dy * 2, text))
        if checkbox and dy <= 10:
            right_gap = a - x1
            half_width = (x1 - x0) / 2
            # RapidOCR can include the leading square in a label's line bounds.
            spans_square = x0 - half_width <= a < x1 and c >= x1 + half_width
            if -2 <= right_gap <= 80 or spans_square:
                scored.append((abs(right_gap) + dy * 2, text))
        if 0 <= y0-d <= 12 and abs(x0-a) <= 20:
            scored.append((24 + y0-d, text))
    return min(scored)[1].strip(" :：_\t") if scored else ""


def _overlap(rect, other) -> float:
    a, b, c, d = rect
    x0, y0, x1, y1 = other
    smaller = min((c-a)*(d-b), (x1-x0)*(y1-y0))
    if smaller <= 0:
        return 0
    return max(0, min(c, x1)-max(a, x0)) * max(0, min(d, y1)-max(b, y0)) / smaller


def form_candidates(source: Path, pages: list[int], scan: bool) -> list[dict]:
    results = []
    try:
        reader = PdfReader(source)
        if reader.is_encrypted:
            raise ToolError("Unlock the PDF before inspecting form fields")
        with open_pdfium(source) as document:
            for number in dict.fromkeys(pages):
                if not 1 <= number <= len(document):
                    raise ToolError(f"Page must be between 1 and {len(document)}: {number}")
                with closing(document[number-1]) as page:
                    frame = PageFrame.from_page(page)
                    width, height = frame.size
                    if scan and width*height > 6_000_000:
                        raise ToolError(f"Page {number} is too large for scanned form detection")
                    rects, lines, labels = _field_geometry(page, frame, scan)
                occupied = []
                for reference in reader.pages[number-1].get("/Annots", []):
                    widget = reference.get_object()
                    if widget.get("/Subtype") == "/Widget" and "/Rect" in widget:
                        occupied.append(frame.visual_rect(tuple(map(float, widget["/Rect"]))))
                provisional = []
                for rect in rects:
                    w, h = rect[2]-rect[0], rect[3]-rect[1]
                    if 6 <= min(w, h) <= 21 and 0.75 <= w/h <= 1.25:
                        provisional.append((rect, "checkbox", "square"))
                    elif w >= 36 and 8 <= h <= 60:
                        provisional.append((rect, "text", "box"))
                provisional.extend((rect, "text", "line") for rect in lines)
                provisional.sort(key=lambda item: (round(item[0][1]/4), item[0][0], item[2] == "line"))
                for rect, kind, evidence in provisional:
                    x0, y0, x1, y1 = rect
                    if not (0 <= x0 < x1 <= width and 0 <= y0 < y1 <= height):
                        continue
                    if any(_overlap(rect, other) > 0.65 for other in occupied):
                        continue
                    label = _nearest_label(rect, labels, kind == "checkbox")
                    if label:
                        occupied.append(rect)
                        results.append({"name": f"page{number}_field{len(results)+1}", "page": number, "type": kind,
                                        "label": label, "rect": [round(value, 2) for value in rect], "evidence": evidence})
    except (OSError, ValueError, PdfReadError, pdfium.PdfiumError) as error:
        raise ToolError(f"Could not inspect form field candidates: {error}") from error
    return results
