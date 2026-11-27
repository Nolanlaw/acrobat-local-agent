"""PDFium lifetime management and crop-relative page coordinates."""

from __future__ import annotations

import threading
from contextlib import contextmanager
from dataclasses import dataclass

import pypdfium2 as pdfium


_PDFIUM_LOCK = threading.RLock()


@contextmanager
def open_pdfium(path, *, password=None):
    # PDFium calls must be serialized even when they use different documents.
    with _PDFIUM_LOCK, pdfium.PdfDocument(path, password=password) as document:
        yield document


@dataclass(frozen=True)
class PageFrame:
    """Effective crop box in PDF coordinates, with clockwise page rotation."""

    box: tuple[float, float, float, float]
    rotation: int

    @classmethod
    def from_page(cls, page) -> PageFrame:
        return cls(page.get_bbox(), page.get_rotation())

    @property
    def size(self) -> tuple[float, float]:
        x0, y0, x1, y1 = self.box
        width, height = x1 - x0, y1 - y0
        return (height, width) if self.rotation % 180 else (width, height)

    def to_pdf(self, x: float, y: float) -> tuple[float, float]:
        x0, y0, x1, y1 = self.box
        if self.rotation == 90:
            return x0 + y, y0 + x
        if self.rotation == 180:
            return x1 - x, y0 + y
        if self.rotation == 270:
            return x1 - y, y1 - x
        return x0 + x, y1 - y

    def to_visual(self, x: float, y: float) -> tuple[float, float]:
        x0, y0, x1, y1 = self.box
        if self.rotation == 90:
            return y - y0, x - x0
        if self.rotation == 180:
            return x1 - x, y - y0
        if self.rotation == 270:
            return y1 - y, x1 - x
        return x - x0, y1 - y

    def visual_rect(self, rect) -> tuple[float, float, float, float]:
        a, b, c, d = rect
        x0, y0 = self.to_visual(a, b)
        x1, y1 = self.to_visual(c, d)
        return min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1)

    def text_matrix(self, x, y, *, right=(1, 0), up=(0, -1)) -> tuple[float, ...]:
        ox, oy = self.to_pdf(x, y)
        rx, ry = self.to_pdf(x + right[0], y + right[1])
        ux, uy = self.to_pdf(x + up[0], y + up[1])
        return rx - ox, ry - oy, ux - ox, uy - oy, ox, oy
