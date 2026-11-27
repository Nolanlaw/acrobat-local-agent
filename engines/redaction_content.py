"""Map parsed PDF operators to PDFium geometry, then rewrite the operators."""

from __future__ import annotations

import ctypes
import math
import uuid
from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

import pikepdf as pk
from PIL import ImageDraw
from pypdf._codecs.core_font_metrics import CORE_FONT_METRICS
from pypdfium2 import raw

from .pdf_geometry import open_pdfium


Box = tuple[float, float, float, float]
_IDENTITY = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
_TEXT = {"Tj", "TJ", "'", '"'}
_PAINT = {"S", "s", "f", "F", "f*", "B", "B*", "b", "b*", "sh"}


class ContentRedactionError(ValueError):
    pass


def instruction(operator, *operands):
    return pk.ContentStreamInstruction(operands, pk.Operator(operator))


def intersects(a: Box, b: Box) -> bool:
    return max(a[0], b[0]) < min(a[2], b[2]) and max(a[1], b[1]) < min(a[3], b[3])


def contains(outer: Box, inner: Box) -> bool:
    return outer[0] <= inner[0] <= inner[2] <= outer[2] and outer[1] <= inner[1] <= inner[3] <= outer[3]


def _indexed_glyphs(text_page):
    for index in range(text_page.count_chars()):
        code = raw.FPDFText_GetUnicode(text_page, index)
        if not 0 < code <= 0x10ffff or 0xd800 <= code <= 0xdfff:
            continue
        obj = raw.FPDFText_GetTextObject(text_page, index)
        address = ctypes.cast(obj, ctypes.c_void_p).value if obj else None
        character = chr(code)
        generated = raw.FPDFText_IsGenerated(text_page, index) == 1
        yield index, character, None if generated or not address else text_page.get_charbox(index), address


def glyphs(text_page):
    """PDFium character indices include generated whitespace and use PDF coordinates."""
    for _, character, box, address in _indexed_glyphs(text_page):
        yield character, box, address


def _matrix(parent, local):
    a, b, c, d, e, f = parent
    g, h, i, j, k, l = local
    return a*g + c*h, b*g + d*h, a*i + c*j, b*i + d*j, a*k + c*l + e, b*k + d*l + f


def _bounds(matrix, rect):
    a, b, c, d, e, f = matrix
    left, bottom, right, top = rect
    points = [(a*x + c*y + e, b*x + d*y + f) for x in (left, right) for y in (bottom, top)]
    return (min(x for x, _ in points), min(y for _, y in points),
            max(x for x, _ in points), max(y for _, y in points))


def positioned_objects(page):
    """Yield paint objects with their enclosing Form transforms."""
    matrices = [_IDENTITY]
    for obj in page.get_objects(max_depth=33):
        del matrices[obj.level + 1:]
        parent = matrices[obj.level]
        if obj.type == raw.FPDF_PAGEOBJ_FORM:
            matrices.append(_matrix(parent, obj.get_matrix().get()))
        else:
            yield obj, _bounds(parent, obj.get_bounds()), _matrix(parent, obj.get_matrix().get())


@dataclass(frozen=True)
class _TextState:
    font: object = None
    size: float = 0
    character_space: float = 0
    word_space: float = 0


class _UnknownWidth(ValueError):
    pass


def _width(font, code, character):
    if str(font.get("/Subtype")) == "/Type0":
        descendant = font["/DescendantFonts"][0]
        entries = iter(descendant.get("/W", []))
        for first, width in zip(entries, entries):
            first = int(first)
            if isinstance(width, pk.Array):
                if first <= code < first + len(width):
                    return float(width[code - first])
            else:
                last, width = int(width), next(entries)
                if first <= code <= last:
                    return float(width)
        return float(descendant.get("/DW", 1000))
    widths = font.get("/Widths")
    if widths is not None:
        index = code - int(font.get("/FirstChar", 0))
        if 0 <= index < len(widths):
            return float(widths[index])
        descriptor = font.get("/FontDescriptor")
        if descriptor is not None and "/MissingWidth" in descriptor:
            return float(descriptor["/MissingWidth"])
        raise _UnknownWidth
    metrics = CORE_FONT_METRICS.get(str(font.get("/BaseFont")).lstrip("/"))
    if metrics is None or character not in metrics.character_widths:
        raise _UnknownWidth
    return float(metrics.character_widths[character])


def _measured_adjustment(observed, start, stop, nominal, kerning, matrix, size):
    if stop >= len(observed) or observed[start][2] is None or observed[stop][2] is None:
        return nominal
    a, b = matrix[:2]
    denominator = (a*a + b*b) * size
    if not denominator:
        return nominal
    x0, y0 = observed[start][2]
    x1, y1 = observed[stop][2]
    measured = -1000 * ((x1 - x0)*a + (y1 - y0)*b) / denominator - kerning
    # Preserve PDFium's cumulative float rounding. Font metrics remain the
    # fallback when a font or transform uses a different positioning basis.
    return measured if abs(measured - nominal) < 0.05 else nominal


def _text_replacement(item, state: _TextState, observed, rects, matrix):
    operator = str(item.operator)
    operands = item.operands
    prefix = []
    if operator == '"':
        word, character = map(float, operands[:2])
        state = _TextState(state.font, state.size, character, word)
        prefix += [instruction("Tw", operands[0]), instruction("Tc", operands[1])]
    if operator in ("'", '"'):
        prefix.append(instruction("T*"))
    parts = list(operands[0]) if operator == "TJ" else [operands[-1]]
    selected = [box is not None and any(intersects(box, rect) for rect in rects) for _, box, _ in observed]
    hit_all = all(selected)
    if not any(selected):
        return [item]
    # Each removed code becomes a positioning adjustment. This keeps a
    # following Tj or surviving suffix at its original text-matrix position.
    try:
        font = state.font
        if font is None or not state.size:
            raise _UnknownWidth
        composite = str(font.get("/Subtype")) == "/Type0"
        if composite and str(font.get("/Encoding")) != "/Identity-H":
            raise _UnknownWidth
        step = 2 if composite else 1
        parts_length = sum(len(bytes(part)) for part in parts if isinstance(part, pk.String))
        if parts_length != len(selected) * step:
            raise _UnknownWidth
        index = 0
        result = []
        for part_index, part in enumerate(parts):
            if not isinstance(part, pk.String):
                result.append(part)
                continue
            data = bytes(part)
            run = bytearray()
            adjustment = 0.0
            removed_from = None
            for offset in range(0, len(data), step):
                code_bytes = data[offset:offset + step]
                if selected[index]:
                    if run:
                        result.append(pk.String(bytes(run)))
                        run.clear()
                    if removed_from is None:
                        removed_from = index
                    code = int.from_bytes(code_bytes, "big")
                    spacing = state.character_space + (state.word_space if step == 1 and code == 32 else 0)
                    adjustment -= _width(font, code, observed[index][0]) + 1000 * spacing / state.size
                else:
                    if removed_from is not None:
                        result.append(_measured_adjustment(observed, removed_from, index, adjustment, 0,
                                                           matrix, state.size))
                        adjustment = 0.0
                        removed_from = None
                    run.extend(code_bytes)
                index += 1
            if run:
                result.append(pk.String(bytes(run)))
            if removed_from is not None:
                kerning = 0.0
                for next_part in parts[part_index + 1:]:
                    if isinstance(next_part, pk.String):
                        if len(bytes(next_part)):
                            break
                    else:
                        kerning += float(next_part)
                result.append(_measured_adjustment(observed, removed_from, index, adjustment, kerning,
                                                   matrix, state.size))
        return [*prefix, instruction("TJ", pk.Array(result))]
    except _UnknownWidth:
        if hit_all:
            # The detached readback will reject any displaced surviving glyphs.
            return prefix
        raise ContentRedactionError("REDACTION_TEXT_ENCODING_UNSUPPORTED") from None


def image_window(matrix, rect, width, height):
    """Return the native image pixels touched by a page-space rectangle."""
    a, b, c, d, e, f = matrix
    determinant = a*d - b*c
    if not determinant or (abs(a*c) > 1e-8 or abs(b*d) > 1e-8):
        raise ContentRedactionError("REDACTION_IMAGE_TRANSFORM_UNSUPPORTED")
    inverse = (d/determinant, -b/determinant, -c/determinant, a/determinant,
               (c*f - d*e)/determinant, (b*e - a*f)/determinant)
    left, bottom, right, top = _bounds(inverse, rect)

    def snap(value):
        nearest = round(value)
        return nearest if abs(value - nearest) < 1e-7 else value

    return (max(0, math.floor(snap(left * width))), max(0, math.floor(snap((1 - top) * height))),
            min(width, math.ceil(snap(right * width))), min(height, math.ceil(snap((1 - bottom) * height))))


def _image_replacement(pdf, stream, matrix, rects):
    if str(stream.get("/ColorSpace")) not in ("/DeviceRGB", "/DeviceGray") or any(
        key in stream for key in ("/SMask", "/Mask", "/ImageMask", "/Alternates")
    ):
        raise ContentRedactionError("REDACTION_IMAGE_FORMAT_UNSUPPORTED")
    mode = "RGB" if str(stream["/ColorSpace"]) == "/DeviceRGB" else "L"
    with pk.PdfImage(stream).as_pil_image() as original:
        image = original.convert(mode)
    width, height = image.size
    draw = ImageDraw.Draw(image)
    for rect in rects:
        x0, y0, x1, y1 = image_window(matrix, rect, width, height)
        if x0 < x1 and y0 < y1:
            draw.rectangle((x0, y0, x1 - 1, y1 - 1), fill=0)
    return pdf.make_stream(image.tobytes(), Type=pk.Name.XObject, Subtype=pk.Name.Image,
                           Width=width, Height=height, ColorSpace=stream["/ColorSpace"],
                           BitsPerComponent=8, Interpolate=bool(stream.get("/Interpolate", False)))


@dataclass
class _Entry:
    item: object
    state: _TextState
    resources: object
    replacement: list | None = None


class ContentEditor:
    """Rewrite affected page scopes while keeping separate uses of a Form independent."""

    def __init__(self, pdf, regions: dict[int, list[Box]]):
        self.pdf = pdf
        self.regions = regions
        self.key = "/R" + uuid.uuid4().hex
        self.entries: dict[int, _Entry] = {}
        self.scopes = []
        self.serial = 0

    def _resource(self, resources, stream):
        self.serial += 1
        key = pk.Name(self.key + str(self.serial))
        resources["/XObject"][key] = stream
        return key

    def _scan_scope(self, owner, inherited, *, active=(), initial=_TextState(), is_page=False):
        old = owner.get_resources() if is_page else owner.get("/Resources", inherited)
        resources = pk.Dictionary(old) if old is not None else pk.Dictionary()
        resources["/XObject"] = pk.Dictionary(resources.get("/XObject", pk.Dictionary()))
        (owner.obj if is_page else owner)["/Resources"] = resources
        parsed = []
        state, stack = initial, []
        for item in pk.parse_content_stream(owner):
            op, operands = str(item.operator), item.operands
            if op == "q":
                stack.append(state)
            elif op == "Q":
                if not stack:
                    raise ContentRedactionError("REDACTION_UNBALANCED_GRAPHICS_STATE")
                state = stack.pop()
            elif op == "Tf":
                state = _TextState(resources.get("/Font", {}).get(str(operands[0])), float(operands[1]),
                                   state.character_space, state.word_space)
            elif op == "Tc":
                state = _TextState(state.font, state.size, float(operands[0]), state.word_space)
            elif op == "Tw":
                state = _TextState(state.font, state.size, state.character_space, float(operands[0]))
            elif op == "Do":
                obj = resources["/XObject"][operands[0]]
                if str(obj.get("/Subtype")) == "/Form":
                    if obj.objgen in active or len(active) >= 32:
                        raise ContentRedactionError("REDACTION_FORM_RECURSION_UNSUPPORTED")
                    clone = self.pdf.make_stream(obj.read_bytes())
                    for key, value in obj.items():
                        if str(key) not in ("/Filter", "/DecodeParms", "/Length"):
                            clone[key] = value
                    self._scan_scope(clone, resources, active=(*active, obj.objgen), initial=state)
                    parsed.append(instruction("Do", self._resource(resources, clone)))
                    continue
            if op in _TEXT or op in _PAINT or op in ("Do", "INLINE IMAGE"):
                number = len(self.entries) + 1
                self.entries[number] = _Entry(item, state, resources)
                parsed.append(number)
            else:
                parsed.append(item)
            if op == '"':
                state = _TextState(state.font, state.size, float(operands[1]), float(operands[0]))
        if stack:
            raise ContentRedactionError("REDACTION_UNBALANCED_GRAPHICS_STATE")
        self.scopes.append((owner, parsed, is_page))

    def prepare(self, probe: Path) -> None:
        for number in self.regions:
            self._scan_scope(self.pdf.pages[number - 1], None, is_page=True)
        self._write_scopes(probe=True)
        self.pdf.save(probe, fix_metadata_version=False)

    def _write_scopes(self, *, probe=False):
        for owner, parsed, is_page in self.scopes:
            output = []
            for item in parsed:
                if not isinstance(item, int):
                    output.append(item)
                    continue
                entry = self.entries[item]
                if probe:
                    output += [instruction("BDC", pk.Name.Artifact, pk.Dictionary({self.key: item})),
                               entry.item, instruction("EMC")]
                else:
                    output.extend([entry.item] if entry.replacement is None else entry.replacement)
            data = pk.unparse_content_stream(output)
            if is_page:
                owner.obj["/Contents"] = self.pdf.make_stream(data)
            else:
                owner.write(data)

    def _marker(self, obj):
        for index in range(raw.FPDFPageObj_CountMarks(obj)):
            mark = raw.FPDFPageObj_GetMark(obj, index)
            number = ctypes.c_long()
            if raw.FPDFPageObjMark_GetParamIntValue(mark, self.key[1:].encode("ascii"), ctypes.byref(number)):
                return number.value
        return None

    def _edit_page(self, page, rects):
        with closing(page.get_textpage()) as text_page:
            groups = defaultdict(list)
            for index, character, box, address in _indexed_glyphs(text_page):
                if address and box is not None:
                    x, y = ctypes.c_double(), ctypes.c_double()
                    origin = (x.value, y.value) if raw.FPDFText_GetCharOrigin(text_page, index, x, y) else None
                    groups[address].append((character, box, origin))

        for obj, bounds, matrix in positioned_objects(page):
            address = ctypes.cast(obj.raw, ctypes.c_void_p).value
            observed = groups.pop(address, [])
            hit = any(intersects(bounds, rect) for rect in rects) or any(
                intersects(box, rect) for _, box, _ in observed for rect in rects
            )
            if not hit:
                continue
            number = self._marker(obj)
            if number is None or number not in self.entries:
                raise ContentRedactionError("REDACTION_TARGET_OPERATOR_UNRESOLVED")
            entry = self.entries[number]
            op = str(entry.item.operator)
            if op in _TEXT:
                if not observed:
                    if not any(contains(rect, bounds) for rect in rects):
                        raise ContentRedactionError("REDACTION_TEXT_GEOMETRY_UNRESOLVED")
                    entry.replacement = []
                else:
                    entry.replacement = _text_replacement(entry.item, entry.state, observed, rects, matrix)
            elif op in _PAINT:
                entry.replacement = [] if op == "sh" else [instruction("n")]
            elif any(contains(rect, bounds) for rect in rects):
                entry.replacement = []  # Release all bytes of the original image.
            elif op == "Do" and obj.type == raw.FPDF_PAGEOBJ_IMAGE:
                stream = entry.resources["/XObject"][entry.item.operands[0]]
                replacement = _image_replacement(self.pdf, stream, matrix, rects)
                entry.replacement = [instruction("Do", self._resource(entry.resources, replacement))]
            else:
                raise ContentRedactionError("REDACTION_TARGET_OPERATOR_UNSUPPORTED")
        if any(intersects(box, rect) for observed in groups.values() for _, box, _ in observed for rect in rects):
            raise ContentRedactionError("REDACTION_TARGET_OPERATOR_UNRESOLVED")

    def apply(self, probe: Path) -> None:
        with open_pdfium(probe) as document:
            for number, rects in self.regions.items():
                with closing(document[number - 1]) as page:
                    self._edit_page(page, rects)
        self._write_scopes()
        for number, rects in self.regions.items():
            page = self.pdf.pages[number - 1]
            page.contents_add(b"q\n", prepend=True)
            ops = [instruction("Q"), instruction("q"), instruction("g", 0)]
            for left, bottom, right, top in rects:
                ops += [instruction("re", left, bottom, right - left, top - bottom), instruction("f")]
            page.contents_add(pk.unparse_content_stream([*ops, instruction("Q")]))
