"""Publish sanitized PDF derivatives only after independent forensic readback."""

from __future__ import annotations

import hashlib
import io
import json
import math
import re
import unicodedata
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from contextlib import ExitStack, closing
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pikepdf as pk
from PIL import Image, ImageOps
from pyhanko.pdf_utils.reader import PdfFileReader
from pypdf import PdfReader
from pypdf.generic import IndirectObject
from pypdfium2 import raw as pdfium_raw

from core.session import DocumentSession, file_identity
from desktop_pdf import png_ocr
from .page_model import DocumentProtectionError, guard_rewrite
from .pdf_geometry import PageFrame, open_pdfium
from .redaction_content import (
    Box, ContentEditor, ContentRedactionError, contains, glyphs, image_window, intersects, positioned_objects,
)
from .redaction_sanitize import dictionaries, sanitize_pdf
from .redaction_structure import prune_structure, structure_consistent


_REWRITE = {"linearize": False, "object_stream_mode": pk.ObjectStreamMode.disable,
            "fix_metadata_version": False, "encryption": False}
_CHANNELS = ("page_text", "form_xobject", "structure", "raster_ocr",
             "annotations_forms", "metadata_layers_attachments", "revision_and_preservation")


class RedactionError(ValueError):
    """The message and receipt contain only controlled codes and evidence."""

    def __init__(self, code, findings=()):
        self.code = code
        self.receipt = {"code": code, "findings": list(findings)}
        super().__init__(json.dumps(self.receipt, ensure_ascii=True, separators=(",", ":")) if findings else code)


@dataclass(frozen=True)
class Region:
    """One-based physical page and unrotated bottom-left PDF user-space coordinates."""

    page: int
    rect: Box


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalized(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


@dataclass(frozen=True)
class _Needle:
    rule: str
    text: str

    @property
    def digest(self):
        return _sha(self.text)


@dataclass
class _Plan:
    locations: list[dict]
    needles: list[_Needle]
    regexes: list[tuple[str, re.Pattern]]
    regions: dict[int, list[Box]]

    def add(self, page, rect, rule, digest):
        self.locations.append({"rule_id": rule, "sha256": digest, "page": page, "rect": list(rect)})
        if rect not in self.regions[page]:
            self.regions[page].append(rect)


def _region(entry):
    if isinstance(entry, Region):
        page, coords = entry.page, entry.rect
    elif isinstance(entry, Mapping) and set(entry) == {"page", "rect"}:
        page, coords = entry["page"], entry["rect"]
    else:
        raise RedactionError("INVALID_REDACTION_REGION")
    if type(page) is not int or page < 1 or len(coords) != 4 or any(
        type(value) not in (int, float) or not math.isfinite(value) for value in coords
    ):
        raise RedactionError("INVALID_REDACTION_REGION")
    rect = tuple(map(float, coords))
    if rect[0] >= rect[2] or rect[1] >= rect[3]:
        raise RedactionError("INVALID_REDACTION_REGION")
    return Region(page, rect)


def _union(boxes, bounds):
    return (max(bounds[0], min(box[0] for box in boxes) - 0.35),
            max(bounds[1], min(box[1] for box in boxes) - 0.35),
            min(bounds[2], max(box[2] for box in boxes) + 0.35),
            min(bounds[3], max(box[3] for box in boxes) + 0.35))


def _match_boxes(selected, bounds):
    line = []
    for character, box, _ in selected:
        if character in "\r\n":
            if line:
                yield _union(line, bounds)
                line = []
        elif box is not None and not character.isspace() and intersects(box, bounds):
            line.append(box)
    if line:
        yield _union(line, bounds)


def _rectangle_text(characters, rect):
    # Start a new run when a non-target glyph separates two target phrases.
    cleaned = []
    for character, box, _ in characters:
        if box is None or intersects(box, rect):
            cleaned.append(character)
        else:
            cleaned.append("\x00")
    return [_normalized(run) for run in "".join(cleaned).split("\x00") if _normalized(run)]


def _plan(path, *, keywords, patterns, regions, password=None, locate=True, require_match=False):
    if any(not isinstance(term, str) or not term.strip() for term in (*keywords, *patterns)):
        raise RedactionError("INVALID_REDACTION_RULE")
    needles = [_Needle(f"keyword-{i}", _normalized(term)) for i, term in enumerate(keywords, 1)]
    try:
        regexes = [(f"regex-{i}", re.compile(pattern)) for i, pattern in enumerate(patterns, 1)]
        search = [(needle.rule, re.compile(r"\s+".join(re.escape(word) for word in term.split()), re.IGNORECASE))
                  for needle, term in zip(needles, keywords)] + regexes
    except re.error:
        raise RedactionError("INVALID_REDACTION_RULE") from None
    plan = _Plan([], needles, regexes, defaultdict(list))
    rectangles = defaultdict(list)
    matched = set()
    for index, entry in enumerate(regions, 1):
        region = _region(entry)
        rectangles[region.page].append((f"region-{index}", region.rect))
    with open_pdfium(path, password=password) as document:
        if any(number > len(document) for number in rectangles):
            raise RedactionError("INVALID_REDACTION_REGION")
        for number in range(1, len(document) + 1):
            if not rectangles[number] and (not locate or not search):
                continue
            with closing(document[number - 1]) as page, closing(page.get_textpage()) as text:
                bounds = page.get_bbox()
                characters = list(glyphs(text))
                for rule, rect in rectangles[number]:
                    if not contains(bounds, rect):
                        raise RedactionError("REDACTION_REGION_OUTSIDE_PAGE")
                    phrases = _rectangle_text(characters, rect)
                    digest = _sha("\n".join(phrases)) if phrases else None
                    plan.add(number, rect, rule, digest)
                    plan.needles.extend(_Needle(rule, phrase) for phrase in phrases)
                if locate:
                    content = "".join(row[0] for row in characters)
                    for rule, pattern in search:
                        for match in pattern.finditer(content):
                            if not match.group().strip():
                                continue
                            phrase = _normalized(match.group())
                            boxes = list(_match_boxes(characters[match.start():match.end()], bounds))
                            if boxes:
                                matched.add(rule)
                                plan.needles.append(_Needle(rule, phrase))
                                for rect in boxes:
                                    plan.add(number, rect, rule, _sha(phrase))
    if require_match and search and not matched and not regions:
        raise RedactionError("REDACTION_TARGET_NOT_FOUND")
    plan.needles = list(dict.fromkeys(plan.needles))
    return plan


class _Audit:
    def __init__(self, plan):
        self.plan = plan
        self.findings = []
        self._seen = set()

    def add(self, category, page=None, rect=None, rule=None, digest=None):
        key = (category, page, rect, rule, digest)
        if key not in self._seen:
            self._seen.add(key)
            self.findings.append({"category": category, "page": page, "rect": list(rect) if rect else None,
                                  "rule_id": rule, "sha256": digest})

    def text(self, category, text, *, page=None, rect=None):
        normalized = _normalized(text)
        for needle in self.plan.needles:
            if needle.text in normalized:
                self.add(category, page, rect, needle.rule, needle.digest)
        for rule, pattern in self.plan.regexes:
            match = pattern.search(text)
            if match is not None and match.group().strip():
                self.add(category, page, rect, rule, _sha(_normalized(match.group())))

    def binary(self, category, data):
        data = data.lower()
        for needle in self.plan.needles:
            # Single letters are common inside binary operators and fonts.
            if len(needle.text) < 4:
                continue
            for codec in ("utf-8", "utf-16-be", "utf-16-le"):
                if needle.text.encode(codec) in data:
                    self.add(category, rule=needle.rule, digest=needle.digest)
                    break


def _strings(obj):
    if isinstance(obj, pk.String):
        yield str(obj)
    elif isinstance(obj, pk.Array):
        for item in obj:
            if isinstance(item, pk.String):
                yield str(item)


def _ocr(image, *, confidence=0.0):
    # Preserve small raster lettering when feeding the detector.
    image = ImageOps.expand(image.convert("RGB"), border=12, fill="white")
    with io.BytesIO() as stream:
        image.save(stream, format="PNG")
        return [str(row[1]) for row in png_ocr(stream.getvalue()) if float(row[2]) >= confidence]


def _image_ocr(audit, image):
    for text in _ocr(image):
        audit.text("embedded_image_ocr", text)


def _scan_content(audit, content, *, category):
    run = []
    for item in pk.parse_content_stream(content):
        op = str(item.operator)
        if op == "INLINE IMAGE":
            with item.iimage.as_pil_image() as image:
                _image_ocr(audit, image)
        for operand in item.operands:
            if isinstance(operand, pk.Dictionary):
                for key in ("/ActualText", "/Alt"):
                    if key in operand:
                        audit.text("structure_text", str(operand[key]))
            elif op in ("Tj", "TJ", "'", '"'):
                text = "".join(_strings(operand))
                audit.text(category, text)
                if text:
                    run.append(text)
        if op in ("ET", "EMC") and run:
            audit.text(category, "".join(run))
            run.clear()


def _inspect_objects(candidate, audit, reader, *, keep_forms):
    with pk.Pdf.open(candidate, attempt_recovery=False) as pdf:
        if pdf.is_linearized or "/Prev" in pdf.trailer:
            audit.add("incremental_revision")
        if "/Info" in pdf.trailer:
            audit.add("metadata_info")
        if not keep_forms and "/AcroForm" in pdf.Root:
            audit.add("form_value_or_appearance")
        if not structure_consistent(pdf):
            audit.add("structure_tree")
        ap_streams = set()
        widgets = set()
        for number, page in enumerate(pdf.pages, 1):
            _scan_content(audit, page, category="page_content_stream")
            for annot in page.obj.get("/Annots", []):
                if not keep_forms or str(annot.get("/Subtype")) != "/Widget" or "/Rect" not in annot:
                    audit.add("annotation_or_appearance", number)
                    continue
                rect = tuple(map(float, annot["/Rect"]))
                if len(rect) != 4 or any(intersects(rect, target) for target in audit.plan.regions.get(number, [])):
                    audit.add("form_value_or_appearance", number)
                if annot.is_indirect:
                    widgets.add(annot.objgen)
        for scope in pdf.content_scopes(kinds=("appearance", "pattern", "glyph", "softmask")):
            if scope.kind == "appearance":
                ap_streams.add(scope.content.objgen)
            else:
                _scan_content(audit, scope.content, category=f"{scope.kind}_content_stream")
        for obj in dictionaries(pdf):
            typename, subtype = str(obj.get("/Type")), str(obj.get("/Subtype"))
            if any(key in obj for key in ("/AF", "/EF", "/EmbeddedFiles")) or typename == "/EmbeddedFile":
                audit.add("embedded_attachment")
            if "/Metadata" in obj or typename == "/Metadata":
                audit.add("metadata_xmp")
            if typename in ("/OCG", "/OCMD") or any(key in obj for key in ("/OCProperties", "/OC")):
                audit.add("optional_content_layer")
            if any(key in obj for key in ("/Thumb", "/OpenAction", "/AA", "/JS", "/JavaScript")):
                audit.add("thumbnail_or_document_action")
            if (typename in ("/Sig", "/DocTimeStamp") or "/ByteRange" in obj
                    or any(key in obj for key in ("/DSS", "/Perms"))):
                audit.add("signature_carrier")
            for key, value in obj.items():
                if key in ("/ActualText", "/Alt"):
                    audit.text("structure_text", str(value))
                elif key in ("/Contents", "/V", "/DV", "/RV", "/T", "/TU", "/Opt") and (
                    typename == "/Annot" or subtype == "/Widget" or "/FT" in obj
                ):
                    for text in _strings(value):
                        audit.text("form_value_or_appearance", text)
                else:
                    for text in _strings(value):
                        audit.text("document_object_string", text)
            if not isinstance(obj, pk.Stream):
                if typename == "/Annot" and (not keep_forms or obj.objgen not in widgets):
                    audit.add("annotation_or_appearance")
                continue
            if subtype == "/Form" or obj.objgen in ap_streams:
                category = "form_appearance_stream" if obj.objgen in ap_streams else "form_xobject"
                _scan_content(audit, obj, category=category)
                if obj.is_indirect and len(reader.pages):
                    # Also apply font encodings to dormant XObjects, which
                    # normal page extraction may never invoke.
                    reference = IndirectObject(*obj.objgen, reader)
                    decoded = reader.pages[0].extract_xform_text(reference.get_object())
                    audit.text(category, decoded)
            if subtype == "/Image" and (audit.plan.needles or audit.plan.regexes):
                with pk.PdfImage(obj).as_pil_image() as image:
                    _image_ocr(audit, image)
            elif subtype != "/Image" and typename != "/XRef":
                audit.binary("decoded_object_stream", obj.read_bytes())


def _render(page, scale):
    with closing(page.render(scale=scale, draw_annots=False, may_draw_forms=False)) as bitmap:
        return bitmap.to_pil().convert("RGB")


def _pixels(frame, rect, scale, width, height, *, interior):
    left, top, right, bottom = frame.visual_rect(rect)
    start, stop = (math.ceil, math.floor) if interior else (math.floor, math.ceil)
    return (max(0, start(left * scale)), max(0, start(top * scale)),
            min(width, stop(right * scale)), min(height, stop(bottom * scale)))


def _scale(frame, *, targeted):
    width, height = frame.size
    scale = min(4, math.sqrt(16_000_000 / (width * height)))
    if targeted and scale < 2:
        raise RedactionError("REDACTION_RASTER_RESOLUTION_UNAVAILABLE")
    return scale


def _anchor_set(characters, regions):
    return Counter((character, tuple(round(pos, 2) for pos in box)) for character, box, _ in characters
                   if box is not None and not character.isspace() and not any(intersects(box, rect) for rect in regions))


def _scan_underlying_images(page, number, audit, rects):
    for obj, bounds, matrix in positioned_objects(page):
        if obj.type != pdfium_raw.FPDF_PAGEOBJ_IMAGE:
            continue
        hits = [rect for rect in rects if intersects(bounds, rect)]
        if not hits:
            continue
        with closing(obj.get_bitmap(render=False)) as bitmap:
            # The caller owns this PDFium bitmap. Copy the pixels before
            # closing it so Pillow retains no view into the native buffer.
            bitmap.warn_on_close = False
            image = bitmap.to_pil().convert("RGB")
            for rect in hits:
                if contains(rect, bounds):
                    audit.add("retained_target_image", number, rect)
                    continue
                window = image_window(matrix, rect, *image.size)
                if any(channel[1] > 3 for channel in image.crop(window).getextrema()):
                    audit.add("underlying_raster_pixels", number, rect)


def _append_raster_needles(plan, source, password):
    # A coordinate-only rule on a scan has no selectable source text.
    with open_pdfium(source, password=password) as pdf:
        for number in plan.regions:
            wanted = [row for row in plan.locations if row["page"] == number and row["sha256"] is None]
            if not wanted:
                continue
            with closing(pdf[number - 1]) as page:
                frame = PageFrame.from_page(page)
                scale = _scale(frame, targeted=True)
                image = _render(page, scale)
                for row in wanted:
                    rect = _pixels(frame, row["rect"], scale, *image.size, interior=False)
                    crop = image.crop(rect).rotate(frame.rotation, expand=True)
                    recognized = [word for word in map(_normalized, _ocr(crop, confidence=0.8))
                                  if sum(character.isalnum() for character in word) >= 3]
                    if recognized:
                        row["sha256"] = _sha("\n".join(recognized))
                        plan.needles.extend(_Needle(row["rule_id"], word) for word in recognized)


def _scan_pages(candidate, audit, reader, *, source, anchor_source, source_password):
    coverage = []
    with ExitStack() as stack:
        pdf = stack.enter_context(open_pdfium(candidate))
        original = stack.enter_context(open_pdfium(source, password=source_password)) if source is not None else None
        reference = stack.enter_context(open_pdfium(anchor_source)) if anchor_source is not None else original
        if original is not None and len(pdf) != len(original):
            audit.add("page_count_changed")
        for number in range(1, len(pdf) + 1):
            rects = audit.plan.regions.get(number, [])
            audit.text("pypdf_text", reader.pages[number - 1].extract_text(), page=number)
            with closing(pdf[number - 1]) as page, closing(page.get_textpage()) as text:
                characters = list(glyphs(text))
                audit.text("pdfium_text", "".join(row[0] for row in characters), page=number)
                for rect in rects:
                    if any(box is not None and not char.isspace() and intersects(box, rect) for char, box, _ in characters):
                        audit.add("text_in_redacted_region", number, rect)
                if not (rects or original is not None):
                    continue
                if rects:
                    _scan_underlying_images(page, number, audit, rects)
                frame = PageFrame.from_page(page)
                scale = _scale(frame, targeted=bool(rects))
                image = _render(page, scale)
                pixels = np.asarray(image)
                outside = np.ones(pixels.shape[:2], dtype=bool)
                for rect in rects:
                    x0, y0, x1, y1 = _pixels(frame, rect, scale, *image.size, interior=True)
                    if not (x0 < x1 and y0 < y1):
                        audit.add("redacted_region_not_renderable", number, rect)
                        continue
                    black = float(np.mean(np.all(pixels[y0:y1, x0:x1] <= 3, axis=2)))
                    coverage.append({"page": number, "rect": list(rect), "black_fraction": round(black, 8)})
                    if black < 1:
                        audit.add("incomplete_black_coverage", number, rect)
                    for word in _ocr(image.crop((x0, y0, x1, y1))):
                        if word.strip():
                            audit.add("redacted_region_ocr", number, rect)
                            audit.text("redacted_region_ocr", word, page=number, rect=rect)
                    x0, y0, x1, y1 = _pixels(frame, rect, scale, *image.size, interior=False)
                    outside[y0:y1, x0:x1] = False
                if original is not None and number <= len(original):
                    with closing(original[number - 1]) as before:
                        if frame != PageFrame.from_page(before):
                            audit.add("page_geometry_changed", number)
                        else:
                            prior = np.asarray(_render(before, scale))
                            if prior.shape != pixels.shape or np.any(prior[outside] != pixels[outside]):
                                audit.add("outside_region_pixels_changed", number)
                    with closing(reference[number - 1]) as before, closing(before.get_textpage()) as prior_text:
                        if _anchor_set(glyphs(prior_text), rects) != _anchor_set(characters, rects):
                            audit.add("outside_region_text_changed", number)
    return coverage


def _verify(candidate, plan, *, source, anchor_source=None, source_password=None, keep_forms=False):
    audit = _Audit(plan)
    before = file_identity(candidate)
    try:
        with candidate.open("rb") as stream:
            raw = stream.read()
            audit.binary("raw_file_bytes", raw)
            if raw.count(b"%%EOF") != 1 or not raw.rstrip().endswith(b"%%EOF"):
                audit.add("incremental_revision")
            stream.seek(0)
            if PdfFileReader(stream, strict=True).total_revisions != 1:
                audit.add("incremental_revision")
        reader = PdfReader(candidate, strict=True)
        _inspect_objects(candidate, audit, reader, keep_forms=keep_forms)
        coverage = _scan_pages(candidate, audit, reader, source=source, anchor_source=anchor_source,
                               source_password=source_password)
    except RedactionError:
        raise
    except Exception:
        audit.add("forensic_readback_failed")
    if before != file_identity(candidate):
        audit.add("candidate_changed_during_verification")
    if audit.findings:
        raise RedactionError("REDACTION_RESIDUE_DETECTED", audit.findings)
    return {"code": "REDACTION_ZERO_RESIDUE", "candidate_sha256": before.sha256,
            "single_revision": True, "checked": list(_CHANNELS), "black_coverage": coverage,
            "outside_region_text_and_pixels_unchanged": True if source is not None else None,
            "findings": []}


def verify_redaction_zero_residue(candidate: Path, *, source: Path | None = None,
                                 keywords: Sequence[str] = (), patterns: Sequence[str] = (),
                                 regions: Sequence[Region | Mapping] = (),
                                 source_password: str | None = None, keep_unaffected_forms: bool = False) -> dict:
    """Read a closed PDF through independent extraction, structural, and raster paths."""
    try:
        candidate = Path(candidate)
        source = Path(source) if source is not None else None
        plan = _plan(source or candidate, keywords=keywords, patterns=patterns, regions=regions,
                     password=source_password, locate=source is not None)
        if source is not None:
            _append_raster_needles(plan, source, source_password)
        return _verify(candidate, plan, source=source, source_password=source_password, keep_forms=keep_unaffected_forms)
    except RedactionError:
        raise
    except Exception:
        raise RedactionError("REDACTION_RESIDUE_DETECTED", [{"category": "forensic_readback_failed"}]) from None


def redact_and_sanitize(source: Path, output: Path, *, keywords: Sequence[str] = (), patterns: Sequence[str] = (),
                        regions: Sequence[Region | Mapping] = (), source_password: str | None = None,
                        strip_signatures_to_new_copy: bool = False, encrypted_attachment_policy: str = "block",
                        keep_unaffected_forms: bool = False) -> dict:
    """Remove covered operators and hidden data from a private copy and verify before publishing."""
    if encrypted_attachment_policy not in ("block", "drop"):
        raise RedactionError("INVALID_ENCRYPTED_ATTACHMENT_POLICY")
    try:
        with DocumentSession(source, output) as session:
            staged = session.staged_path
            features = guard_rewrite(staged, password=source_password, strip_signatures=strip_signatures_to_new_copy)
            plan = _plan(staged, keywords=keywords, patterns=patterns, regions=regions, password=source_password,
                         require_match=True)
            _append_raster_needles(plan, staged, source_password)
            baseline = staged.parent / "redaction-baseline.tmp"
            probe = staged.parent / "redaction-probe.tmp"
            with pk.Pdf.open(staged, password=source_password or "", allow_overwriting_input=True,
                             attempt_recovery=False) as pdf:
                sanitize_pdf(pdf, plan.regions, attachment_policy=encrypted_attachment_policy,
                             keep_forms=keep_unaffected_forms)
                pdf.save(baseline, **_REWRITE)
                if plan.locations:
                    editor = ContentEditor(pdf, {number: rects for number, rects in plan.regions.items() if rects})
                    editor.prepare(probe)
                    editor.apply(probe)
                    pdf.remove_unreferenced_resources()
                prune_structure(pdf)
                pdf.save(staged, **_REWRITE)
            evidence = {}

            def verify(path):
                evidence.update(_verify(path, plan, source=session.source, anchor_source=baseline,
                                        source_password=source_password, keep_forms=keep_unaffected_forms))

            session.commit(verify)
            return {**evidence, "redactions": plan.locations, "source_sha256": session.version.disk.sha256,
                    "derivation": "unsigned_derivative_of_signed_source" if features["has_signatures"] else "sanitized_copy"}
    except (DocumentProtectionError, ContentRedactionError) as error:
        raise RedactionError(str(error)) from None
    except RedactionError:
        raise
    except Exception:
        raise RedactionError("REDACTION_WRITE_FAILED") from None
