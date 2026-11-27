"""Independent structural evidence for PDF/X checks."""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from contextlib import closing
from pathlib import Path

from pypdf import PdfReader
from pypdf.generic import ContentStream

from .pdf_geometry import open_pdfium


def _object(value):
    return value.get_object() if hasattr(value, "get_object") else value


def _pdfx_claims(reader: PdfReader) -> list[str]:
    keys = ("GTS_PDFXVersion", "GTS_PDFXConformance")
    info = reader.metadata or {}
    claims = {str(info[f"/{key}"]) for key in keys if f"/{key}" in info}
    metadata = _object(reader.root_object.get("/Metadata"))
    if hasattr(metadata, "get_data"):
        try:
            xml = ET.fromstring(metadata.get_data())
        except ET.ParseError:
            return sorted(claims)
        xmp_tags = {"{http://www.npes.org/pdfx/ns/id/}" + key for key in keys}
        for node in xml.iter():
            if node.tag in xmp_tags and node.text:
                claims.add(node.text.strip())
            claims.update(value.strip() for name, value in node.attrib.items() if name in xmp_tags)
    return sorted(claims)


def _icc_evidence(reader: PdfReader) -> list[dict]:
    intents = []
    for ref in _object(reader.root_object.get("/OutputIntents", [])):
        intent = _object(ref)
        profile = _object(intent.get("/DestOutputProfile"))
        external = _object(intent.get("/DestOutputProfileRef"))
        evidence = {"subtype": str(intent.get("/S", "")),
                    "condition_identifier": str(intent.get("/OutputConditionIdentifier", "")),
                    "icc_sha256": None, "icc_color_space": None, "icc_valid_header": False,
                    "external_profile": str(external.get("/ProfileName", "")) if isinstance(external, dict) else None}
        if hasattr(profile, "get_data"):
            data = profile.get_data()
            color_space = data[16:20]
            channels = {b"GRAY": 1, b"RGB ": 3, b"CMYK": 4}.get(color_space)
            evidence.update(icc_sha256=hashlib.sha256(data).hexdigest(),
                            icc_color_space=color_space.decode("ascii", "replace").strip(),
                            icc_valid_header=(len(data) >= 128 and data[36:40] == b"acsp"
                                              and int.from_bytes(data[:4], "big") == len(data)
                                              and (channels is None or channels == profile.get("/N"))))
        intents.append(evidence)
    return intents


_DEVICE_COLOR = {b"g": "/DeviceGray", b"G": "/DeviceGray", b"rg": "/DeviceRGB",
                 b"RG": "/DeviceRGB", b"k": "/DeviceCMYK", b"K": "/DeviceCMYK"}


def _color_type(value) -> str:
    value = _object(value)
    return str(value[0] if isinstance(value, list) and value else value)


def _page_resources(page, reader) -> tuple[list[dict], list[str]]:
    fonts = {}
    colors = set()
    visited = set()

    def walk(resources, content) -> None:
        if content is not None:
            for operands, operator in content.operations:
                if operator in _DEVICE_COLOR:
                    colors.add(_DEVICE_COLOR[operator])
                elif operator in (b"cs", b"CS") and operands:
                    name = operands[0]
                    spaces = _object(resources.get("/ColorSpace", {}))
                    colors.add(_color_type(spaces.get(name, name)))
                elif operator == b"INLINE IMAGE":
                    settings = operands.get("settings", {})
                    color = settings.get("/CS", settings.get("/ColorSpace"))
                    if color is not None:
                        colors.add(_color_type(color))
        if id(resources) in visited:
            return
        visited.add(id(resources))
        for ref in _object(resources.get("/Font", {})).values():
            font = _object(ref)
            subtype = str(font.get("/Subtype", ""))
            name = str(font.get("/BaseFont", font.get("/Name", "")))
            descendants = _object(font.get("/DescendantFonts", [])) if subtype == "/Type0" else [font]
            descriptors = [_object(_object(child).get("/FontDescriptor", {})) for child in descendants]
            embedded = bool(font.get("/CharProcs")) if subtype == "/Type3" else bool(descriptors) and all(
                any(key in fd for key in ("/FontFile", "/FontFile2", "/FontFile3")) for fd in descriptors
            )
            fonts[id(font)] = {"name": name, "subtype": subtype, "embedded": embedded}
        colors.update(_color_type(definition) for definition in _object(resources.get("/ColorSpace", {})).values())
        for ref in _object(resources.get("/XObject", {})).values():
            child = _object(ref)
            if child.get("/Subtype") == "/Image" and "/ColorSpace" in child:
                colors.add(_color_type(child["/ColorSpace"]))
            if child.get("/Subtype") == "/Form" and id(child) not in visited:
                visited.add(id(child))
                walk(_object(child.get("/Resources", resources)), ContentStream(child, reader))

    walk(_object(page.get("/Resources", {})), page.get_contents())
    return list(fonts.values()), sorted(colors)


def _variant(value: str) -> str:
    return re.split(r"[:\s]", value.strip().lower(), maxsplit=1)[0]


def inspect_pdfx_structure(path: Path, standard: str = "pdf/x") -> dict:
    """Inspect declared target, output intent, ICC, boxes, font and color resources."""
    reader = PdfReader(path)
    if reader.is_encrypted:
        return {"passed": False, "issues": ["PDF_X_ENCRYPTED"], "unresolved": [],
                "claims": [], "output_intents": [], "pages": []}
    claims = _pdfx_claims(reader)
    intents = _icc_evidence(reader)
    issues, unresolved, pages = [], [], []
    variant = _variant(standard)
    if not any(_variant(claim).startswith("pdf/x-") for claim in claims):
        issues.append("PDF_X_VERSION_MISSING")
    elif variant != "pdf/x" and not any(_variant(claim) == variant for claim in claims):
        issues.append("PDF_X_VERSION_MISMATCH")
    pdfx_intents = [intent for intent in intents if intent["subtype"] == "/GTS_PDFX"]
    if not pdfx_intents:
        issues.append("GTS_PDFX_OUTPUT_INTENT_MISSING")
    elif not any(intent["icc_valid_header"] for intent in pdfx_intents):
        if any(intent["external_profile"] for intent in pdfx_intents):
            unresolved.append("EXTERNAL_ICC_PROFILE_NOT_INSPECTED")
        else:
            issues.append("PDF_X_ICC_PROFILE_MISSING_OR_INVALID")
    with open_pdfium(path) as pdfium:
        if len(pdfium) != len(reader.pages):
            issues.append("PDF_X_PAGE_COUNT_DISAGREEMENT")
        for index, page in enumerate(reader.pages):
            number = index + 1
            boxes = {key[1:]: list(map(float, _object(page[key]))) for key in
                     ("/MediaBox", "/CropBox", "/TrimBox", "/BleedBox", "/ArtBox") if key in page}
            if not {"TrimBox", "ArtBox"} & boxes.keys():
                issues.append(f"PDF_X_TRIM_OR_ART_BOX_MISSING:{number}")
            for name, box in boxes.items():
                if len(box) != 4 or not (box[0] < box[2] and box[1] < box[3]):
                    issues.append(f"PDF_X_INVALID_PAGE_BOX:{number}:{name}")
            effective_box = None
            if index < len(pdfium):
                with closing(pdfium[index]) as pdfium_page:
                    effective_box = list(pdfium_page.get_bbox())
            fonts, colors = _page_resources(page, reader)
            pages.append({"page": number, "boxes": boxes, "pdfium_visible_box": effective_box,
                          "fonts": fonts, "color_spaces": colors})
    return {"passed": False if issues else None if unresolved else True, "issues": issues, "unresolved": unresolved,
            "claims": claims, "output_intents": intents, "pages": pages}
