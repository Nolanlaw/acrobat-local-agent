"""Review annotations, their XFDF representation, and vector page decoration."""

from __future__ import annotations

import math
import re
import string
import uuid
import xml.etree.ElementTree as ET
from typing import Literal

import pikepdf as pk
from pydantic import BaseModel, ConfigDict, Field

from .forms_full import PageNumber, Rect
from .pdf_graphics import (add_page_graphics, font_for, form_xobject, frame_for, inside,
                           label_appearance, page_for, paint_text, pdf_numbers, rectangle, resource_name)
from .pdf_overlay import text_width
from .redaction_structure import prune_structure
from .xfdf import read_xfdf, xf, xfdf_bytes

Point = tuple[float, float]
Color = tuple[float, float, float]
Kind = Literal["Highlight", "Underline", "StrikeOut", "FreeText", "Text", "Stamp",
               "Ink", "Square", "Circle", "Line"]
TAGS = {kind.lower(): kind for kind in ("Highlight", "Underline", "StrikeOut", "FreeText", "Text",
                                      "Stamp", "Ink", "Square", "Circle", "Line")}


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class AnnotationSpec(_Input):
    kind: Kind
    page: PageNumber = 1
    rect: Rect
    name: str | None = Field(default=None, min_length=1, max_length=255)
    contents: str = ""
    author: str | None = None
    subject: str | None = None
    modified: str | None = None
    color: Color | None = None
    opacity: float | None = Field(default=None, ge=0, le=1)
    quads: list[tuple[float, float, float, float, float, float, float, float]] = Field(default_factory=list)
    ink: list[list[Point]] = Field(default_factory=list)
    line: tuple[Point, Point] | None = None
    icon: str | None = None
    reply_to: str | None = None


class AnnotationUpdate(_Input):
    name: str
    contents: str | None = None
    author: str | None = None
    subject: str | None = None
    color: Color | None = None
    opacity: float | None = Field(default=None, ge=0, le=1)


class AnnotationEdit(_Input):
    create: list[AnnotationSpec] = Field(default_factory=list)
    update: list[AnnotationUpdate] = Field(default_factory=list)
    delete: list[str] = Field(default_factory=list)
    xfdf_input: str | None = None


def _unit_color(value):
    if any(not 0 <= channel <= 1 for channel in value):
        raise ValueError("PDF_COLOR_OUT_OF_RANGE")
    return value


def _color(annot):
    value = tuple(map(float, annot.get("/C", [0, 0, 0])))
    if len(value) == 1:
        return value * 3
    if len(value) == 4:
        return tuple(1 - min(1, channel + value[3]) for channel in value[:3])
    return value if len(value) == 3 else None


def _points(values):
    iterator = iter(values)
    return list(zip(iterator, iterator, strict=True))


def _annot_map(pdf):
    rows = {}
    for number, page in enumerate(pdf.pages, 1):
        for annot in page.obj.get("/Annots", []):
            if "/NM" in annot:
                name = str(annot["/NM"])
                if name in rows:
                    raise ValueError("DUPLICATE_ANNOTATION_NAME")
                rows[name] = (number, annot)
    return rows


def _as_spec(number, annot):
    kind = str(annot.get("/Subtype")).removeprefix("/")
    if kind.lower() not in TAGS:
        return None
    data = {"kind": kind, "page": number, "rect": list(map(float, annot["/Rect"])), "color": _color(annot),
            "opacity": float(annot.get("/CA", 1)), "contents": str(annot.get("/Contents", ""))}
    for name, key in (("name", "/NM"), ("author", "/T"), ("subject", "/Subj"), ("modified", "/M")):
        if key in annot:
            data[name] = str(annot[key])
    if "/Name" in annot:
        data["icon"] = str(annot["/Name"]).removeprefix("/")
    if "/IRT" in annot and "/NM" in annot["/IRT"]:
        data["reply_to"] = str(annot["/IRT"]["/NM"])
    if "/QuadPoints" in annot:
        coords = list(map(float, annot["/QuadPoints"]))
        data["quads"] = [coords[index:index + 8] for index in range(0, len(coords), 8)]
    if "/InkList" in annot:
        data["ink"] = [_points(map(float, row)) for row in annot["/InkList"]]
    if "/L" in annot:
        data["line"] = _points(map(float, annot["/L"]))
    return AnnotationSpec.model_validate(data)


def inspect_annotations(pdf):
    _annot_map(pdf)
    rows, other = [], 0
    for number, page in enumerate(pdf.pages, 1):
        for annot in page.obj.get("/Annots", []):
            spec = _as_spec(number, annot)
            if spec is None:
                other += 1
                continue
            rows.append({**spec.model_dump(mode="json"),
                         "normal_appearance": isinstance(annot.get("/AP", {}).get("/N"), pk.Stream)})
    return {"annotations": rows, "other_annotation_count": other}


def _annotation_geometry(spec):
    x0, y0, x1, y1 = rectangle(spec.rect)
    if spec.kind in ("Highlight", "Underline", "StrikeOut"):
        quads = spec.quads or [(x0, y1, x1, y1, x0, y0, x1, y0)]
    else:
        if spec.quads:
            raise ValueError("QUADS_REQUIRE_TEXT_MARKUP")
        quads = []
    if spec.kind == "Line":
        line = spec.line or ((x0, y0), (x1, y1))
        if line[0] == line[1]:
            raise ValueError("EMPTY_ANNOTATION_LINE")
    else:
        if spec.line:
            raise ValueError("LINE_COORDINATES_REQUIRE_LINE_ANNOTATION")
        line = None
    if spec.kind == "Ink" and (not spec.ink or any(len(stroke) < 2 for stroke in spec.ink)):
        raise ValueError("INK_REQUIRES_STROKES")
    if spec.kind != "Ink" and spec.ink:
        raise ValueError("STROKES_REQUIRE_INK_ANNOTATION")
    vertices = [point for quad in quads for point in _points(quad)]
    vertices.extend(line or ())
    vertices.extend(point for stroke in spec.ink for point in stroke)
    if any(not (x0 <= x <= x1 and y0 <= y <= y1) for x, y in vertices):
        raise ValueError("ANNOTATION_GEOMETRY_OUTSIDE_RECTANGLE")
    return quads, line


def _path(points):
    return " ".join(f"{pdf_numbers(point)} {'m' if index == 0 else 'l'}"
                    for index, point in enumerate(points))


def _appearance(pdf, spec, quads, line, color, alpha):
    x, y, x1, y1 = spec.rect
    w, h = x1 - x, y1 - y
    kind = spec.kind
    tint = pdf_numbers(color)
    commands = ["q", "/Opacity gs", f"{tint} rg {tint} RG {min(1.4, w/8, h/8):.6f} w"]
    state = pk.Dictionary(Type=pk.Name.ExtGState, ca=alpha, CA=alpha)
    if kind == "Highlight":
        state["/BM"] = pk.Name.Multiply
    resources = pk.Dictionary(ExtGState=pk.Dictionary(Opacity=state))
    if kind in ("FreeText", "Stamp"):
        label = spec.contents if kind == "FreeText" else (spec.icon or "Approved")
        text = label_appearance(pdf, w, h, label.expandtabs().splitlines(), multiline=True,
                                box=kind == "Stamp", centered=kind == "Stamp", tint=color)
        resources["/XObject"] = pk.Dictionary(Label=text)
        commands.append("/Label Do")
    elif kind == "Text":
        commands.extend([f"0 0 {w} {h} re f", f"0 G 0.7 w {w*.16} {h*.66} m {w*.84} {h*.66} l "
                         f"{w*.16} {h*.47} m {w*.84} {h*.47} l {w*.16} {h*.28} m {w*.60} {h*.28} l S"])
    elif kind in ("Highlight", "Underline", "StrikeOut"):
        for quad in quads:
            tl, tr, bl, br = [(a - x, b - y) for a, b in _points(quad)]
            if kind == "Highlight":
                commands.append(_path([tl, tr, br, bl]) + " h f")
                continue
            ratio = .12 if kind == "Underline" else .53
            ends = [tuple(a + ratio * (b - a) for a, b in zip(low, high))
                    for low, high in ((bl, tl), (br, tr))]
            commands.append(_path(ends) + " S")
    elif kind in ("Line", "Ink"):
        for stroke in ([line] if line is not None else spec.ink):
            commands.append(_path([(a - x, b - y) for a, b in stroke]) + " S")
    elif kind == "Square":
        commands.append(f"{w*.04} {h*.04} {w*.92} {h*.92} re S")
    else:
        a, b, k = w * .46, h * .46, .5522847498
        commands.append(f"1 0 0 1 {w/2} {h/2} cm {a} 0 m {a} {k*b} {k*a} {b} 0 {b} c "
                        f"{-k*a} {b} {-a} {k*b} {-a} 0 c {-a} {-k*b} {-k*a} {-b} 0 {-b} c "
                        f"{k*a} {-b} {a} {-k*b} {a} 0 c S")
    return form_xobject(pdf, w, h, [*commands, "Q"], resources)


def _write_spec(pdf, annot, spec):
    quads, line = _annotation_geometry(spec)
    color = _unit_color(spec.color or ((1, .83, .18) if spec.kind in ("Highlight", "Text") else (.1, .2, .65)))
    alpha = spec.opacity if spec.opacity is not None else (.48 if spec.kind == "Highlight" else 1)
    annot["/Contents"], annot["/C"], annot["/CA"] = pk.String(spec.contents), pk.Array(color), alpha
    for value, key in ((spec.author, "/T"), (spec.subject, "/Subj"), (spec.modified, "/M")):
        if value is not None:
            annot[key] = pk.String(value)
    if spec.kind in ("Stamp", "Text"):
        icon = spec.icon or ("Approved" if spec.kind == "Stamp" else "Note")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", icon):
            raise ValueError("INVALID_ANNOTATION_ICON")
        annot["/Name"] = pk.Name("/" + icon)
    elif spec.icon is not None:
        raise ValueError("ANNOTATION_ICON_REQUIRES_STAMP_OR_NOTE")
    if quads:
        annot["/QuadPoints"] = pk.Array(value for quad in quads for value in quad)
    if spec.ink:
        annot["/InkList"] = pk.Array(pk.Array(value for point in stroke for value in point) for stroke in spec.ink)
    if line:
        annot["/L"] = pk.Array(value for point in line for value in point)
    if spec.kind == "FreeText":
        annot["/DA"] = pk.String(f"/Helv 12 Tf {pdf_numbers(color)} rg")
    annot["/AP"] = pk.Dictionary(N=_appearance(pdf, spec, quads, line, color, alpha))


def _delete(pdf, names, existing):
    target_ids = set()
    for name in names:
        if name not in existing or str(existing[name][1].get("/Subtype", ""))[1:].lower() not in TAGS:
            raise ValueError("UNKNOWN_OR_UNSUPPORTED_REVIEW_ANNOTATION")
        target_ids.add(existing[name][1].objgen)
    all_annots = [row for page in pdf.pages for row in page.obj.get("/Annots", [])]
    remaining = set(target_ids)
    while remaining:
        related = {row.objgen for row in all_annots
                   if any(key in row and row[key].objgen in remaining for key in ("/IRT", "/Parent"))}
        remaining = related - target_ids
        target_ids.update(related)
    if target_ids:
        for page in pdf.pages:
            if "/Annots" in page.obj:
                page.obj["/Annots"] = pk.Array(row for row in page.obj["/Annots"] if row.objgen not in target_ids)
        if "/StructTreeRoot" in pdf.Root:
            prune_structure(pdf)
    return len(target_ids)


def edit_annotations(pdf, edit: AnnotationEdit, *, imported=None):
    names = _annot_map(pdf)
    removed = _delete(pdf, edit.delete, names)
    names = _annot_map(pdf)
    for changes in edit.update:
        if changes.name not in names:
            raise ValueError("UNKNOWN_REVIEW_ANNOTATION")
        number, annot = names[changes.name]
        original = _as_spec(number, annot)
        if original is None:
            raise ValueError("UNSUPPORTED_REVIEW_ANNOTATION")
        _write_spec(pdf, annot, original.model_copy(update=changes.model_dump(exclude_none=True, exclude={"name"})))
    additions = [*(imported if imported is not None else read_annotation_xfdf(edit.xfdf_input) if edit.xfdf_input else []),
                 *edit.create]
    replies = {}
    for spec in additions:
        page = page_for(pdf, spec.page)
        rect = rectangle(spec.rect)
        if not inside(frame_for(page).box, rect):
            raise ValueError("ANNOTATION_OUTSIDE_PAGE")
        name = spec.name or uuid.uuid4().hex
        if "\x00" in name or name in names:
            raise ValueError("DUPLICATE_OR_INVALID_ANNOTATION_NAME")
        annot = pdf.make_indirect(pk.Dictionary(Type=pk.Name.Annot, Subtype=pk.Name("/" + spec.kind),
                                                Rect=pk.Array(rect), P=page.obj, NM=name, F=4))
        _write_spec(pdf, annot, spec)
        if "/Annots" not in page.obj:
            page.obj["/Annots"] = pk.Array()
        page.obj["/Annots"].append(annot)
        names[name] = spec.page, annot
        if spec.reply_to:
            replies[name] = spec.reply_to
    for name, parent in replies.items():
        page, annot = names[name]
        if parent not in names or page != names[parent][0] or str(annot["/Subtype"]) != "/Text":
            raise ValueError("INVALID_ANNOTATION_REPLY_TARGET")
        visited = {name}
        while parent is not None:
            if parent in visited:
                raise ValueError("ANNOTATION_REPLY_CYCLE")
            visited.add(parent)
            parent = replies.get(parent)
        annot["/IRT"], annot["/RT"] = names[replies[name]][1], pk.Name.R
    return {"created": len(additions), "updated": len(edit.update), "deleted": removed, **inspect_annotations(pdf)}


def _coord_text(values):
    return ",".join(format(float(value), ".12g") for value in values)


def _coords(value):
    return [float(item) for item in re.split(r"[,;\s]+", value.strip()) if item]


def export_annotation_xfdf(pdf):
    container = ET.Element("annots")
    for row in inspect_annotations(pdf)["annotations"]:
        attrs = {"page": str(row["page"] - 1), "rect": _coord_text(row["rect"]), "opacity": str(row["opacity"])}
        for key, attr in (("name", "name"), ("author", "title"), ("subject", "subject"), ("modified", "date"),
                          ("icon", "icon"), ("reply_to", "inreplyto")):
            if row[key] is not None:
                attrs[attr] = row[key]
        if row["color"] is not None:
            attrs["color"] = "#" + "".join(f"{round(255 * channel):02X}" for channel in row["color"])
        if row["quads"]:
            attrs["coords"] = _coord_text(value for quad in row["quads"] for value in quad)
        if row["line"]:
            attrs.update(start=_coord_text(row["line"][0]), end=_coord_text(row["line"][1]))
        if row["reply_to"]:
            attrs["replyType"] = "reply"
        child = ET.SubElement(container, row["kind"].lower(), attrs)
        if row["contents"]:
            ET.SubElement(child, "contents").text = row["contents"]
        if row["ink"]:
            ink = ET.SubElement(child, "inklist")
            for stroke in row["ink"]:
                ET.SubElement(ink, "gesture").text = ";".join(_coord_text(point) for point in stroke)
    return xfdf_bytes(container)


def read_annotation_xfdf(source):
    annots = read_xfdf(source).find(xf("annots"))
    if annots is None:
        raise ValueError("XFDF_ANNOTATIONS_MISSING")
    result = []
    for item in annots:
        kind = TAGS.get(item.tag.removeprefix("{" + xf("").strip("{}") + "}"))
        if kind is None:
            raise ValueError("UNSUPPORTED_XFDF_ANNOTATION")
        data = {"kind": kind, "page": int(item.attrib["page"]) + 1, "rect": _coords(item.attrib["rect"]),
                "contents": item.findtext(xf("contents"), "")}
        for key, attr in (("name", "name"), ("author", "title"), ("subject", "subject"), ("modified", "date"),
                          ("icon", "icon"), ("reply_to", "inreplyto"), ("opacity", "opacity")):
            if attr in item.attrib:
                data[key] = item.attrib[attr]
        if "color" in item.attrib:
            value = item.attrib["color"]
            if not re.fullmatch(r"#[A-Fa-f0-9]{6}", value):
                raise ValueError("INVALID_XFDF_COLOR")
            data["color"] = [int(value[index:index + 2], 16) / 255 for index in (1, 3, 5)]
        if "coords" in item.attrib:
            values = _coords(item.attrib["coords"])
            data["quads"] = [values[index:index + 8] for index in range(0, len(values), 8)]
        if "start" in item.attrib or "end" in item.attrib:
            data["line"] = [_coords(item.attrib["start"]), _coords(item.attrib["end"])]
        data["ink"] = [_points(_coords(stroke.text or "")) for stroke in item.findall(f"{xf('inklist')}/{xf('gesture')}")]
        result.append(AnnotationSpec.model_validate(data))
    return result


class Decoration(_Input):
    text: str = Field(min_length=1, max_length=2000)
    pages: list[PageNumber] | None = None
    size: float = Field(default=14, ge=1, le=300)
    opacity: float = Field(default=1, gt=0, le=1)
    color: Color = (0, 0, 0)
    placement: Literal["top", "center", "bottom"] = "center"
    alignment: Literal["left", "center", "right"] = "center"
    margin: float = Field(default=20, ge=0, le=1000)
    angle: float = Field(default=0, ge=-360, le=360)
    background: Color | None = None
    behind: bool = False


class Bates(_Input):
    start: int = Field(default=1, ge=0)
    digits: int = Field(default=6, ge=1, le=18)
    prefix: str = ""
    suffix: str = ""
    placement: Literal["top", "bottom"] = "bottom"
    alignment: Literal["left", "center", "right"] = "right"
    margin: float = Field(default=20, ge=0, le=1000)
    size: float = Field(default=12, ge=1, le=100)

    def labels(self, count):
        if count and self.start + count - 1 >= 10 ** self.digits:
            raise ValueError("BATES_SEQUENCE_OVERFLOW")
        return [f"{self.prefix}{index:0{self.digits}d}{self.suffix}" for index in range(self.start, self.start + count)]


def _format(template, fields):
    parts = []
    for text, key, format_spec, conversion in string.Formatter().parse(template):
        parts.append(text)
        if key is not None:
            if key not in fields or format_spec or conversion or fields[key] is None:
                raise ValueError("INVALID_OR_UNBOUND_DECORATION_PLACEHOLDER")
            parts.append(str(fields[key]))
    result = "".join(parts)
    if not result.strip() or any(ord(character) < 32 for character in result):
        raise ValueError("DECORATION_TEXT_MUST_BE_ONE_VISIBLE_LINE")
    return result


def decorate(pdf, spec: Decoration, *, bates=None):
    count = len(pdf.pages)
    pages = spec.pages if spec.pages is not None else list(range(1, count + 1))
    if not pages or len(set(pages)) != len(pages):
        raise ValueError("INVALID_DECORATION_PAGES")
    texts = {number: _format(spec.text, {"page": number, "total_pages": count,
                                       "bates": bates[number - 1] if bates is not None and number <= count else None})
             for number in pages}
    font, encoding = font_for(pdf, list(texts.values()))
    color = pdf_numbers(_unit_color(spec.color))
    backdrop = pdf_numbers(_unit_color(spec.background)) if spec.background is not None else None
    angle = math.radians(spec.angle)
    right = math.cos(angle), -math.sin(angle)
    up = -math.sin(angle), -math.cos(angle)
    for number, text in texts.items():
        page = page_for(pdf, number)
        frame = frame_for(page)
        width, height = frame.size
        length = text_width(text, spec.size)
        y = {"top": spec.margin + spec.size, "center": height / 2 + spec.size / 3,
             "bottom": height - spec.margin}[spec.placement]
        x = {"left": spec.margin, "center": (width - length) / 2,
             "right": width - spec.margin - length}[spec.alignment]
        if spec.placement == "center" and spec.alignment == "center":
            x = width / 2 - length * right[0] / 2 - spec.size * up[0] / 3
            y = height / 2 - length * right[1] / 2 - spec.size * up[1] / 3
        corners = [(x + u * right[0] + v * up[0], y + u * right[1] + v * up[1])
                   for u in (0, length) for v in (-spec.size * .25, spec.size)]
        if any(not (0 <= a <= width and 0 <= b <= height) for a, b in corners):
            raise ValueError("DECORATION_DOES_NOT_FIT_PAGE")
        font_name = resource_name(page, "/Font", "AcrobatAgentText")
        state_name = resource_name(page, "/ExtGState", "AcrobatAgentAlpha")
        commands = ["/Artifact BMC", f"{state_name} gs"]
        if backdrop is not None:
            x0, y0, x1, y1 = frame.box
            commands.append(f"{backdrop} rg {pdf_numbers((x0, y0, x1-x0, y1-y0))} re f")
        commands.append(f"{color} rg")
        commands.append(paint_text(text, spec.size, frame.text_matrix(x, y, right=right, up=up), encoding, font=font_name))
        add_page_graphics(pdf, page, [*commands, "EMC"], fonts={font_name: font},
                          states={state_name: pk.Dictionary(Type=pk.Name.ExtGState, ca=spec.opacity, CA=spec.opacity)},
                          behind=spec.behind)
    return texts


def add_watermark(pdf, spec: Decoration):
    return decorate(pdf, spec)


def add_header_footer(pdf, *, header=None, footer=None, bates=None):
    if header is None and footer is None:
        raise ValueError("HEADER_OR_FOOTER_REQUIRED")
    result = []
    for placement, spec in (("top", header), ("bottom", footer)):
        if spec is not None:
            result.append(decorate(pdf, spec.model_copy(update={"placement": placement}), bates=bates))
    return result
