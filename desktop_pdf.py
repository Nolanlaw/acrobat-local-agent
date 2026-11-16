"""File-level PDF operations used by the local Acrobat tools."""

from __future__ import annotations

import math
import tempfile
import threading
from pathlib import Path

from mcp.server.mcpserver.exceptions import ToolError


def assemble_with_bookmarks(sources: list[tuple[Path, list[int] | None]], output: Path) -> dict:
    """Use pypdf's native outline import for an explicitly selected page order."""
    from pypdf import PdfReader, PdfWriter
    from pypdf.errors import PdfReadError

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


def _add_ocr_text(page, results, dpi: float) -> int:
    import pymupdf as fitz

    # The pixmap is in rotated visual space. PDF insertion uses unrotated page
    # coordinates. Fit each recognized line across its OCR polygon's width.
    units = 72 / dpi
    font = fitz.Font("china-ss")
    inserted = 0
    for points, text, score in results:
        text = text.strip()
        if not text or score < 0.5:
            continue
        tl, tr, br, bl = [fitz.Point(x * units, y * units) for x, y in points]
        height = (math.hypot(bl.x-tl.x, bl.y-tl.y) + math.hypot(br.x-tr.x, br.y-tr.y)) / 2
        width = math.hypot(tr.x-tl.x, tr.y-tl.y)
        size = max(height * 0.84, 1)
        advance = font.text_length(text, fontsize=size)
        if width <= 0 or advance <= 0:
            continue
        baseline = fitz.Point(bl.x + (tl.x-bl.x)*0.17, bl.y + (tl.y-bl.y)*0.17) * page.derotation_matrix
        # Scale along the writing direction after page rotation.
        stretch = width / advance
        matrix = fitz.Matrix(stretch, 1) if page.rotation % 180 == 0 else fitz.Matrix(1, stretch)
        if page.insert_text(baseline, text, fontsize=size, fontname="china-ss", render_mode=3,
                            rotate=page.rotation, morph=(baseline, matrix)) > 0:
            inserted += 1
    return inserted


def searchable_pdf(source: Path, output: Path, pages: list[int] | None, dpi: int, skip_text: bool) -> dict:
    import pymupdf as fitz

    processed, skipped, empty = [], [], []
    try:
        with fitz.open(source) as doc:
            if doc.needs_pass:
                raise ToolError("Unlock the PDF before adding an OCR text layer")
            if doc.get_sigflags() & 1 and doc.get_sigflags() > 0:
                raise ToolError("OCR would invalidate a digital signature; use an unsigned copy")
            page_count = len(doc)
            selected = list(dict.fromkeys(pages)) if pages is not None else list(range(1, len(doc) + 1))
            for number in selected:
                if not 1 <= number <= len(doc):
                    raise ToolError(f"Page must be between 1 and {len(doc)}: {number}")
            for number in selected:
                page = doc[number - 1]
                if skip_text and page.get_text().strip():
                    skipped.append(number)
                    continue
                # Keep an upper bound for a single rendered page, including large plans.
                scale = min(dpi / 72, math.sqrt(36_000_000 / max(page.rect.get_area(), 1)))
                pix = page.get_pixmap(matrix=fitz.Matrix(scale, scale), colorspace=fitz.csRGB, annots=False)
                rows = png_ocr(pix.tobytes("png"))
                count = _add_ocr_text(page, rows, scale * 72)
                if count:
                    processed.append({"page": number, "lines": count, "dpi": round(scale * 72)})
                else:
                    empty.append(number)
            with tempfile.TemporaryDirectory(prefix=".pdf-ocr-", dir=output.parent) as staging:
                candidate = Path(staging) / output.name
                doc.save(candidate, deflate=True)
                with fitz.open(candidate) as reopened:
                    if len(reopened) != len(doc) or any(not reopened[p["page"]-1].get_text().strip() for p in processed):
                        raise ToolError("Saved OCR text layer did not survive reopening the PDF")
                candidate.rename(output)
    except FileExistsError as error:
        raise ToolError("Output exists: " + str(output)) from error
    except (OSError, RuntimeError, ValueError) as error:
        raise ToolError(f"Could not produce searchable PDF: {error}") from error
    return {"file_path": str(output), "page_count": page_count,
            "processed": processed, "skipped_text": skipped, "no_text_detected": empty,
            "engine": "RapidOCR PP-OCRv4 (local; Chinese/Latin) + PyMuPDF"}


def add_bates_numbers(sources, output, start, digits, prefix, suffix, placement, margin, size):
    """Number every page across the inputs in the specified order."""
    import pymupdf as fitz

    current = start
    files = []
    with tempfile.TemporaryDirectory(prefix=".pdf-bates-", dir=output.parent) as work:
        stage = Path(work) / "output"
        stage.mkdir()
        for index, source in enumerate(sources, 1):
            candidate = stage / f"{index:03d}.pdf"
            with fitz.open(source) as doc:
                if doc.needs_pass or doc.get_sigflags() > 0:
                    raise ToolError("Use an unlocked PDF without signature fields")
                if not doc.page_count or current + doc.page_count - 1 >= 10 ** digits:
                    raise ToolError("Choose a digit count that covers the entire page sequence")
                labels = []
                for page in doc:
                    label = f"{prefix}{current:0{digits}d}{suffix}"
                    width = fitz.get_text_length(label, fontsize=size, fontname="helv")
                    rect = page.rect
                    if width + 2 * margin > rect.width or size + 2 * margin > rect.height:
                        raise ToolError(f"Bates number would fall outside {source.name}, page {page.number + 1}")
                    x = {"left": margin, "center": (rect.width - width) / 2,
                         "right": rect.width - margin - width}[placement]
                    baseline = fitz.Point(x, rect.height - margin) * page.derotation_matrix
                    if page.insert_text(baseline, label, fontname="helv", fontsize=size, rotate=page.rotation) != 1:
                        raise ToolError(f"Bates number could not be placed on page {page.number + 1}")
                    labels.append(label)
                    current += 1
                doc.save(candidate, deflate=True)
            with fitz.open(candidate) as result:
                if len(result) != len(labels) or any(label not in page.get_text() for page, label in zip(result, labels)):
                    raise ToolError("Saved Bates numbers did not survive PDF reopening")
            files.append({"source": str(source), "file_path": str(output / candidate.name),
                          "pages": len(labels), "first": labels[0], "last": labels[-1]})
        stage.rename(output)
    return {"output_dir": str(output), "first": start, "last": current - 1, "files": files}


def _field_geometry(page, scan: bool):
    import pymupdf as fitz

    scale = 2
    rects, lines, labels = [], [], []
    for drawing in page.get_drawings():
        if drawing["type"] == "f" and drawing.get("fill") == (1.0, 1.0, 1.0):
            continue
        for kind, *parts in drawing["items"]:
            if kind == "re":
                rects.append(parts[0] * page.rotation_matrix)
            elif kind == "l":
                a, b = sorted((point * page.rotation_matrix for point in parts), key=lambda point: point.x)
                lines.append((a.x, a.y, b.x, b.y))
    for block in page.get_text("dict", flags=fitz.TEXTFLAGS_DICT & ~fitz.TEXT_PRESERVE_IMAGES)["blocks"]:
        for line in block.get("lines", []):
            text = "".join(span["text"] for span in line["spans"]).strip()
            if text:
                labels.append((fitz.Rect(line["bbox"]) * page.rotation_matrix, text))
    if not labels and scan:
        import cv2
        import numpy as np

        pix = page.get_pixmap(matrix=fitz.Matrix(scale, scale), colorspace=fitz.csRGB, annots=False)
        image = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.h, pix.w, pix.n)
        gray = cv2.cvtColor(image, cv2.COLOR_RGB2GRAY)
        bw = cv2.threshold(gray, 160, 255, cv2.THRESH_BINARY_INV)[1]
        horizontal = cv2.morphologyEx(bw, cv2.MORPH_OPEN, cv2.getStructuringElement(cv2.MORPH_RECT, (55, 1)))
        for contour in cv2.findContours(horizontal, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)[0]:
            x, y, w, h = cv2.boundingRect(contour)
            if h <= 6:
                lines.append((x/scale, y/scale, (x+w)/scale, y/scale))
        for contour in cv2.findContours(bw, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)[0]:
            x, y, w, h = cv2.boundingRect(contour)
            if not 12 <= h <= 120 or not 12 <= w < pix.w * 0.95:
                continue
            polygon = cv2.approxPolyDP(contour, 0.03 * cv2.arcLength(contour, True), True)
            if len(polygon) == 4 and cv2.contourArea(contour) >= w*h*0.8:
                rects.append(fitz.Rect(x/scale, y/scale, (x+w)/scale, (y+h)/scale))
        for points, text, score in png_ocr(pix.tobytes("png")):
            if score >= 0.5:
                xs, ys = zip(*points)
                labels.append((fitz.Rect(min(xs)/scale, min(ys)/scale, max(xs)/scale, max(ys)/scale), text))
    return rects, lines, labels


def _nearest_label(rect, labels, checkbox: bool) -> str:
    scored = []
    middle = (rect.y0 + rect.y1) / 2
    for bounds, text in labels:
        dy = abs((bounds.y0 + bounds.y1) / 2 - middle)
        gap = rect.x0 - bounds.x1
        if dy <= max(12, rect.height * 0.65) and -3 <= gap <= 100:
            scored.append((abs(gap) + dy * 2, text))
        if checkbox:
            gap = bounds.x0 - rect.x1
            if dy <= 10 and -2 <= gap <= 80:
                scored.append((abs(gap) + dy * 2, text))
        if 0 <= rect.y0 - bounds.y1 <= 12 and abs(rect.x0 - bounds.x0) <= 20:
            scored.append((24 + rect.y0 - bounds.y1, text))
    return min(scored)[1].strip(" :：_\t") if scored else ""


def form_candidates(source: Path, pages: list[int], scan: bool) -> list[dict]:
    import pymupdf as fitz

    results = []
    with fitz.open(source) as doc:
        if doc.needs_pass:
            raise ToolError("Unlock the PDF before inspecting form fields")
        for number in dict.fromkeys(pages):
            if not 1 <= number <= len(doc):
                raise ToolError(f"Page must be between 1 and {len(doc)}: {number}")
            page = doc[number - 1]
            if scan and page.rect.get_area() > 6_000_000:
                raise ToolError(f"Page {number} is too large for scanned form detection")
            rects, lines, labels = _field_geometry(page, scan)
            occupied = [widget.rect * page.rotation_matrix for widget in page.widgets()]
            provisional = []
            for rect in rects:
                if 6 <= min(rect.width, rect.height) <= 21 and 0.75 <= rect.width / rect.height <= 1.25:
                    provisional.append((rect, "checkbox", "square"))
                elif 36 <= rect.width and 8 <= rect.height <= 60:
                    provisional.append((rect, "text", "box"))
            for x0, y0, x1, y1 in lines:
                if x1 - x0 >= 36 and abs(y0-y1) <= 1:
                    provisional.append((fitz.Rect(x0, max(0, y0-17), x1, y0), "text", "line"))
            for rect, kind, evidence in sorted(provisional, key=lambda item: (round(item[0].y0/4), item[0].x0, item[2] == "line")):
                area = rect.get_area()
                if area <= 0 or not page.rect.contains(rect):
                    continue
                if any((rect & other).get_area() / min(area, other.get_area()) > 0.65
                       for other in occupied if other.get_area() > 0):
                    continue
                label = _nearest_label(rect, labels, kind == "checkbox")
                if not label:
                    continue
                occupied.append(rect)
                results.append({"name": f"page{number}_field{len(results)+1}", "page": number, "type": kind,
                                "label": label, "rect": [round(value, 2) for value in rect],
                                "evidence": evidence})
    return results
