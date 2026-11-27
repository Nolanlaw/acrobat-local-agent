"""Page-aligned text, structure and pixel evidence for two local PDFs."""

from __future__ import annotations

import difflib
import math
from contextlib import closing
from pathlib import Path

import cv2
import numpy as np
from PIL import Image
from pypdf import PdfReader

from core.session import file_identity
from .page_model import inspect_pdf
from .pdf_geometry import open_pdfium


def render_page(path: Path, index: int, scale: float, *, annotations: bool = False) -> Image.Image:
    with open_pdfium(path) as document, closing(document[index]) as page:
        with closing(page.render(scale=scale, draw_annots=annotations, may_draw_forms=False)) as bitmap:
            return bitmap.to_pil().convert("RGB")


def _pixel_difference(left: Image.Image | None, right: Image.Image | None, tolerance: int) -> dict:
    images = [image for image in (left, right) if image is not None]
    width = max(image.width for image in images)
    height = max(image.height for image in images)

    def canvas(image):
        result = Image.new("RGB", (width, height), "white")
        present = np.zeros((height, width), dtype=bool)
        if image is not None:
            result.paste(image, (0, 0))
            present[:image.height, :image.width] = True
        return np.asarray(result, dtype=np.int16), present

    a, a_present = canvas(left)
    b, b_present = canvas(right)
    mask = (np.max(np.abs(a - b), axis=2) > tolerance) | (a_present != b_present)
    changed = int(np.count_nonzero(mask))
    regions = []
    if changed:
        # Group adjacent changed pixels into heat regions. Counts exclude the
        # dilation so the reported changed fraction refers to the actual mask.
        grouped = cv2.dilate(mask.astype(np.uint8), np.ones((5, 5), dtype=np.uint8))
        count, labels, stats, _ = cv2.connectedComponentsWithStats(grouped)
        ys, xs = np.nonzero(mask)
        populations = np.bincount(labels[ys, xs], minlength=count)
        largest = np.argsort(-populations[1:], kind="stable")[:50] + 1
        for label in largest:
            x, y, w, h, _ = stats[label]
            regions.append({"rect_px": [int(x), int(y), int(x + w), int(y + h)],
                            "changed_pixels": int(populations[label])})
    return {"canvas_px": [width, height], "changed_pixels": changed, "changed_fraction": changed / (width * height),
            "heat_regions": regions}


def compare_pdfs(left: Path, right: Path, *, start_page: int = 1, page_limit: int = 25,
                 dpi: int = 144, pixel_tolerance: int = 0, max_text_diff_chars: int = 12_000) -> dict:
    """Compare corresponding physical pages. Pixel rectangles use a top-left origin."""
    if not (start_page >= 1 and 1 <= page_limit <= 100 and 36 <= dpi <= 300
            and 0 <= pixel_tolerance <= 255 and max_text_diff_chars >= 0):
        raise ValueError("Invalid comparison range or pixel options")
    identities = [file_identity(path) for path in (left, right)]
    a = PdfReader(left)
    b = PdfReader(right)
    left_model = inspect_pdf(left, start_page=start_page, page_limit=page_limit)
    right_model = inspect_pdf(right, start_page=start_page, page_limit=page_limit)
    keys = ("page_count", "metadata", "xmp_sha256", "signature_fields", "docmdp", "xfa", "ocg_layers")
    structure = {key: {"left": left_model[key], "right": right_model[key]}
                 for key in keys if left_model[key] != right_model[key]}
    pages = []
    remaining_text = max_text_diff_chars
    total = max(len(a.pages), len(b.pages))
    for number in range(start_page, min(total + 1, start_page + page_limit)):
        index = number - 1
        left_info = left_model["pages"][number - start_page] if number <= len(a.pages) else None
        right_info = right_model["pages"][number - start_page] if number <= len(b.pages) else None
        size = max(math.prod(entry["boxes"]["media"][2 + axis] - entry["boxes"]["media"][axis] for axis in range(2))
                   for entry in (left_info, right_info) if entry is not None)
        scale = min(dpi / 72, math.sqrt(12_000_000 / size)) if size > 0 else dpi / 72
        left_text = a.pages[index].extract_text() if left_info is not None else ""
        right_text = b.pages[index].extract_text() if right_info is not None else ""
        diff = ""
        truncated = False
        if left_text != right_text:
            lines = difflib.unified_diff(left_text.splitlines(keepends=True), right_text.splitlines(keepends=True),
                                         fromfile="left", tofile="right")
            for line in lines:
                if len(line) > remaining_text:
                    diff += line[:remaining_text]
                    remaining_text = 0
                    truncated = True
                    break
                diff += line
                remaining_text -= len(line)
        left_image = render_page(left, index, scale, annotations=True) if left_info is not None else None
        right_image = render_page(right, index, scale, annotations=True) if right_info is not None else None
        pages.append({"page": number, "text_equal": left_text == right_text, "text_diff": diff,
                      "text_diff_truncated": truncated,
                      "structure": None if left_info == right_info else {"left": left_info, "right": right_info},
                      "pixels": {"dpi": scale * 72, **_pixel_difference(left_image, right_image, pixel_tolerance)}})
    if [file_identity(path) for path in (left, right)] != identities:
        raise ValueError("SOURCE_CHANGED_DURING_COMPARE")
    next_page = start_page + len(pages)
    return {"left_sha256": identities[0].sha256, "right_sha256": identities[1].sha256, "structure": structure,
            "pages": pages, "next_page": next_page if next_page <= total else None}
