"""AcroForm field trees, appearance generation, XFDF and static flattening."""

from __future__ import annotations

import math
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Annotated, Literal

import pikepdf as pk
from pydantic import BaseModel, ConfigDict, Field

from .pdf_graphics import (add_page_graphics, form_xobject, frame_for, helvetica, inside,
                           label_appearance, page_for, pdf_numbers, rectangle, resource_name)
from .redaction_structure import prune_structure
from .xfdf import read_xfdf, xf, xfdf_bytes

MULTILINE, RADIO, PUSH = 1 << 12, 1 << 15, 1 << 16
COMBO, EDIT, MULTI, RICH = 1 << 17, 1 << 18, 1 << 21, 1 << 25
KINDS = Literal["text", "checkbox", "radio_group", "combobox", "listbox", "button", "signature_field"]
Value = str | bool | list[str]
Rect = tuple[float, float, float, float]
PageNumber = Annotated[int, Field(ge=1)]
ACTION_KEYS = {"K": "/K", "F": "/F", "V": "/V", "C": "/C"}
XHTML = "http://www.w3.org/1999/xhtml"


class FieldLocation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    page: PageNumber = 1
    rect: Rect


class RadioOption(FieldLocation):
    export_value: str


class FieldSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=255)
    kind: KINDS
    page: PageNumber = 1
    rect: Rect | None = None
    value: Value | None = None
    tooltip: str | None = None
    required: bool = False
    read_only: bool = False
    multiline: bool = False
    richtext: bool = False
    max_len: int | None = Field(default=None, ge=1)
    export_value: str = "Yes"
    radio_options: list[RadioOption] = Field(default_factory=list)
    options: list[str | tuple[str, str]] = Field(default_factory=list)
    editable: bool = False
    multi_select: bool = False
    caption: str | None = None
    actions: dict[Literal["K", "F", "V", "C"], str] = Field(default_factory=dict)


class FormEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    create: list[FieldSpec] = Field(default_factory=list)
    values: dict[str, Value] = Field(default_factory=dict)
    tab_order: dict[PageNumber, Literal["R", "C", "S"]] = Field(default_factory=dict)
    xfdf_input: str | None = None
    flatten: bool = False


@dataclass
class _Field:
    obj: pk.Object
    widgets: list
    effective: dict

    @property
    def flags(self):
        return int(self.effective.get("/Ff", 0))

    @property
    def kind(self):
        flags = self.flags
        match str(self.effective.get("/FT")):
            case "/Tx":
                return "text"
            case "/Sig":
                return "signature_field"
            case "/Ch":
                return "combobox" if flags & COMBO else "listbox"
            case "/Btn":
                return "button" if flags & PUSH else "radio_group" if flags & RADIO else "checkbox"
        return "unsupported"


def _form(pdf):
    form = pdf.Root.get("/AcroForm")
    if form is not None and form.get("/XFA") is not None:
        raise ValueError("XFA_DOCUMENT_PROTECTED")
    return form


def _field_tree(pdf):
    """Follow inherited properties and associate terminal fields with widget kids."""
    form = _form(pdf)
    fields, visited = {}, set()

    def visit(node, parents, inherited, depth):
        if depth > 64 or (node.is_indirect and node.objgen in visited):
            raise ValueError("INVALID_ACROFORM_FIELD_TREE")
        if node.is_indirect:
            visited.add(node.objgen)
        if "/T" in node:
            part = str(node["/T"])
            if not part or "." in part:
                raise ValueError("INVALID_ACROFORM_PARTIAL_NAME")
            parents = (*parents, part)
        values = {**inherited, **{key: node[key] for key in ("/FT", "/Ff", "/DA", "/V", "/Opt", "/MaxLen")
                                  if key in node}}
        children, widgets = [], []
        if str(node.get("/Subtype")) == "/Widget":
            widgets.append(node)
        for child in node.get("/Kids", []):
            if str(child.get("/Subtype")) == "/Widget" and "/T" not in child:
                widgets.append(child)
            else:
                children.append(child)
        if children:
            if widgets:
                raise ValueError("AMBIGUOUS_ACROFORM_FIELD_TREE")
            for child in children:
                visit(child, parents, values, depth + 1)
        elif parents and "/FT" in values:
            name = ".".join(parents)
            if name in fields:
                raise ValueError("DUPLICATE_ACROFORM_FIELD")
            fields[name] = _Field(node, widgets, values)

    if form is not None:
        for node in form.get("/Fields", []):
            visit(node, (), {}, 0)
    return fields


def _widget_pages(pdf):
    result = {}
    for number, page in enumerate(pdf.pages, 1):
        for widget in page.obj.get("/Annots", []):
            if str(widget.get("/Subtype")) == "/Widget":
                if not widget.is_indirect or widget.objgen in result:
                    raise ValueError("DUPLICATE_OR_DIRECT_WIDGET")
                result[widget.objgen] = number
    return result


def _button_options(field):
    options = []
    exports = field.effective.get("/Opt", [])
    for index, widget in enumerate(field.widgets):
        appearance = widget.get("/AP", {}).get("/N")
        if isinstance(appearance, pk.Dictionary):
            for name in sorted(key for key in appearance.keys() if key != "/Off"):
                value = str(exports[index]) if index < len(exports) else name[1:]
                options.append((widget, name, value))
    return options


def _choice_options(field):
    return [(str(value[0]), str(value[1])) if isinstance(value, pk.Array) else (str(value), str(value))
            for value in field.effective.get("/Opt", [])]


def _value(field):
    raw = field.effective.get("/V")
    if field.kind == "signature_field":
        return raw is not None
    if field.kind in ("checkbox", "radio_group"):
        state = str(raw) if raw is not None else "/Off"
        for widget, option, value in _button_options(field):
            if state == option and str(widget.get("/AS")) == state:
                return value
        return state.removeprefix("/")
    if isinstance(raw, pk.Array):
        return [str(entry) for entry in raw]
    return str(raw) if raw is not None else None


def _normal_appearance(widget, fallback=None):
    normal = widget.get("/AP", {}).get("/N")
    if isinstance(normal, pk.Dictionary):
        normal = normal.get(str(widget.get("/AS", fallback or pk.Name.Off)))
    return normal if isinstance(normal, pk.Stream) else None


def inspect_forms(pdf):
    pages = _widget_pages(pdf)
    fields = _field_tree(pdf)
    known = {widget.objgen for f in fields.values() for widget in f.widgets}
    rows = []
    for name, field in fields.items():
        widgets = [{"page": pages.get(node.objgen), "rect": list(map(float, node.get("/Rect", []))),
                    "normal_appearance": _normal_appearance(node, field.effective.get("/V")) is not None,
                    "appearance_state": str(node["/AS"]) if "/AS" in node else None} for node in field.widgets]
        row = {"name": name, "kind": field.kind, "value": _value(field), "widgets": widgets,
               "flags": field.flags, "actions": sorted(str(key)[1:] for key in field.obj.get("/AA", {}).keys())}
        if field.kind == "text":
            row.update(multiline=bool(field.flags & MULTILINE), richtext=bool(field.flags & RICH),
                       max_len=field.effective.get("/MaxLen"))
        if field.kind in ("checkbox", "radio_group"):
            row["export_values"] = list(dict.fromkeys(value for _, _, value in _button_options(field)))
        if field.kind in ("combobox", "listbox"):
            row.update(options=[list(pair) for pair in _choice_options(field)],
                       editable=bool(field.flags & EDIT), multi_select=bool(field.flags & MULTI))
        rows.append(row)
    tabs = {str(index): str(page.obj["/Tabs"]).removeprefix("/")
            for index, page in enumerate(pdf.pages, 1) if "/Tabs" in page.obj}
    return {"fields": rows, "widget_count": len(pages), "orphan_widgets": len(pages.keys() - known),
            "detached_widgets": len(known - pages.keys()), "tab_order": tabs}


def _widget(pdf, page, rect, *, field=None):
    page = page_for(pdf, page)
    rect = rectangle(rect)
    if not inside(frame_for(page).box, rect):
        raise ValueError("WIDGET_OUTSIDE_PAGE")
    widget = pdf.make_indirect(pk.Dictionary(Type=pk.Name.Annot, Subtype=pk.Name.Widget, P=page.obj,
                                             Rect=pk.Array(rect), F=4))
    if field is not None:
        widget["/Parent"] = field
    if "/Annots" not in page.obj:
        page.obj["/Annots"] = pk.Array()
    page.obj["/Annots"].append(widget)
    return widget


def _size(widget):
    x0, y0, x1, y1 = rectangle(widget["/Rect"])
    return x1 - x0, y1 - y0


def _state_name(value):
    if not value or value == "Off" or len(value) > 127 or any(ord(c) < 32 or c == "/" for c in value):
        raise ValueError("INVALID_BUTTON_EXPORT_VALUE")
    return pk.Name("/" + value)


def _mark(pdf, widget, state, *, radio):
    width, height = _size(widget)
    s = min(width, height)
    x, y = (width - s) / 2, (height - s) / 2
    if radio:
        # Four Bezier quadrants in a square widget's inscribed circle.
        def circle(radius):
            cx, cy = width / 2, height / 2
            k = radius * .5522847498
            return (f"{cx+radius} {cy} m {cx+radius} {cy+k} {cx+k} {cy+radius} {cx} {cy+radius} c "
                    f"{cx-k} {cy+radius} {cx-radius} {cy+k} {cx-radius} {cy} c "
                    f"{cx-radius} {cy-k} {cx-k} {cy-radius} {cx} {cy-radius} c "
                    f"{cx+k} {cy-radius} {cx+radius} {cy-k} {cx+radius} {cy} c h")
        empty = "1 g 0 G .8 w " + circle(s * .43) + " B"
        checked = "0 g " + circle(s * .24) + " f"
    else:
        empty = f"1 g 0 G .8 w {x+.5} {y+.5} {max(.1, s-1)} {max(.1, s-1)} re B"
        checked = (f"0 G {s*.1} w {x+s*.2} {y+s*.48} m {x+s*.43} {y+s*.24} l "
                   f"{x+s*.8} {y+s*.77} l S")
    widget["/AP"] = pk.Dictionary(N=pk.Dictionary({"/Off": form_xobject(pdf, width, height, [empty]),
                                                    str(state): form_xobject(pdf, width, height, [empty, checked])}))
    widget["/AS"] = pk.Name.Off


def _add(pdf, form, model):
    if "." in model.name or "\x00" in model.name:
        raise ValueError("INVALID_ACROFORM_PARTIAL_NAME")
    if (model.kind != "text" and (model.multiline or model.richtext or model.max_len)
            or model.kind != "combobox" and model.editable
            or model.kind != "listbox" and model.multi_select
            or model.kind not in ("combobox", "listbox") and model.options
            or model.kind != "radio_group" and model.radio_options):
        raise ValueError("INCOMPATIBLE_FORM_FIELD_OPTIONS")
    if model.kind == "radio_group":
        if model.rect is not None or len(model.radio_options) < 2:
            raise ValueError("RADIO_GROUP_REQUIRES_OPTIONS")
        states = [_state_name(option.export_value) for option in model.radio_options]
        if len({str(state) for state in states}) != len(states):
            raise ValueError("DUPLICATE_RADIO_EXPORT_VALUE")
        obj = pdf.make_indirect(pk.Dictionary())
        widgets = [_widget(pdf, option.page, option.rect, field=obj) for option in model.radio_options]
        obj["/Kids"] = pk.Array(widgets)
        for widget, state in zip(widgets, states):
            _mark(pdf, widget, state, radio=True)
    else:
        if model.rect is None:
            raise ValueError("FORM_RECTANGLE_REQUIRED")
        obj = _widget(pdf, model.page, model.rect)
        if model.kind == "checkbox":
            _mark(pdf, obj, _state_name(model.export_value), radio=False)
        elif model.kind in ("button", "signature_field"):
            caption = model.caption or (model.name if model.kind == "button" else "")
            obj["/MK"] = pk.Dictionary(CA=caption)
            obj["/AP"] = pk.Dictionary(N=label_appearance(pdf, *_size(obj), [caption], centered=True))
    flags = (1 if model.read_only else 0) | (2 if model.required else 0)
    kind = model.kind
    if kind == "text":
        ft = pk.Name.Tx
        flags |= (MULTILINE if model.multiline else 0) | (RICH if model.richtext else 0)
        if model.max_len is not None:
            obj["/MaxLen"] = model.max_len
    elif kind in ("combobox", "listbox"):
        ft = pk.Name.Ch
        flags |= (COMBO if kind == "combobox" else 0) | (EDIT if model.editable else 0)
        flags |= MULTI if model.multi_select else 0
        options = [value if isinstance(value, str) else pk.Array(value) for value in model.options]
        keys = [value if isinstance(value, str) else value[0] for value in model.options]
        if not keys or len(set(keys)) != len(keys) or any(not key for key in keys):
            raise ValueError("INVALID_CHOICE_OPTIONS")
        obj["/Opt"] = pk.Array(options)
    elif kind == "signature_field":
        ft = pk.Name.Sig
    else:
        ft = pk.Name.Btn
        flags |= RADIO if kind == "radio_group" else PUSH if kind == "button" else 0
    obj["/FT"], obj["/T"], obj["/Ff"] = ft, pk.String(model.name), flags
    if model.tooltip is not None:
        obj["/TU"] = pk.String(model.tooltip)
    if model.actions:
        if any(not script or "\x00" in script for script in model.actions.values()):
            raise ValueError("INVALID_FIELD_ACTION")
        obj["/AA"] = pk.Dictionary({ACTION_KEYS[key]: pk.Dictionary(S=pk.Name.JavaScript, JS=script)
                                    for key, script in model.actions.items()})
        if "C" in model.actions:
            if "/CO" not in form:
                form["/CO"] = pk.Array()
            form["/CO"].append(obj)
    form["/Fields"].append(obj)


def _choice_value(field, given):
    multi = field.kind == "listbox" and bool(field.flags & MULTI)
    values = given if isinstance(given, list) else [given]
    if not all(isinstance(value, str) for value in values) or not multi and len(values) != 1:
        raise ValueError("INVALID_CHOICE_VALUE")
    options = _choice_options(field)
    picked = [i for i, (key, _) in enumerate(options) if key in values]
    if len(picked) != len(set(values)) and not field.flags & EDIT:
        raise ValueError("CHOICE_VALUE_NOT_IN_OPTIONS")
    if len(values) != len(set(values)):
        raise ValueError("DUPLICATE_CHOICE_SELECTION")
    if multi:
        field.obj["/V"] = pk.Array([options[i][0] for i in picked])
    else:
        field.obj["/V"] = pk.String(values[0])
    if field.kind == "listbox":
        field.obj["/I"] = pk.Array(picked)
        field.obj["/TI"] = 0
        return [label for _, label in options], picked
    if "/I" in field.obj:
        del field.obj["/I"]
    return [options[picked[0]][1] if picked else values[0]], []


def _rich_body(text):
    body = ET.Element("body", {"xmlns": XHTML})
    for line in text.split("\n"):
        ET.SubElement(body, "p").text = line
    return ET.tostring(body, encoding="unicode")


def _fill(pdf, field, given):
    kind = field.kind
    if kind in ("checkbox", "radio_group"):
        choices = _button_options(field)
        if not choices:
            raise ValueError("BUTTON_HAS_NO_EXPORT_STATES")
        if type(given) is bool and kind == "checkbox":
            given = choices[0][2] if given else "Off"
        if not isinstance(given, str):
            raise ValueError("INVALID_BUTTON_VALUE")
        hits = [] if given == "Off" else [(widget, state) for widget, state, value in choices if value == given]
        if not hits and given != "Off":
            raise ValueError("UNKNOWN_BUTTON_EXPORT_VALUE")
        if kind == "radio_group" and len(hits) > 1:
            raise ValueError("AMBIGUOUS_RADIO_EXPORT_VALUE")
        field.obj["/V"] = pk.Name(hits[0][1]) if hits else pk.Name.Off
        hit_ids = {widget.objgen: state for widget, state in hits}
        for widget in field.widgets:
            widget["/AS"] = pk.Name(hit_ids.get(widget.objgen, "/Off"))
        return
    if kind == "text":
        if not isinstance(given, str) or any(ord(ch) < 32 and ch not in "\n\r\t" for ch in given):
            raise ValueError("INVALID_TEXT_FIELD_VALUE")
        maximum = field.effective.get("/MaxLen")
        if maximum is not None and len(given) > int(maximum):
            raise ValueError("TEXT_FIELD_MAX_LEN_EXCEEDED")
        if not field.flags & MULTILINE and ("\n" in given or "\r" in given):
            raise ValueError("FIELD_IS_SINGLE_LINE")
        field.obj["/V"] = pk.String(given)
        if field.flags & RICH:
            field.obj["/RV"] = pk.String(_rich_body(given.replace("\r\n", "\n").replace("\r", "\n")))
        lines, selected = given.expandtabs().splitlines() or [""], []
    elif kind in ("combobox", "listbox"):
        lines, selected = _choice_value(field, given)
    else:
        raise ValueError("FIELD_TYPE_HAS_NO_OFFLINE_FILL_VALUE")
    for widget in field.widgets:
        widget["/AP"] = pk.Dictionary(N=label_appearance(
            pdf, *_size(widget), lines, multiline=bool(field.flags & MULTILINE) or kind == "listbox", selected=selected))


def _flatten_matrix(widget, stream):
    x0, y0, x1, y1 = rectangle(stream["/BBox"])
    a, b, c, d, e, f = map(float, stream.get("/Matrix", [1, 0, 0, 1, 0, 0]))
    xs, ys = zip(*[(a*x+c*y+e, b*x+d*y+f) for x in (x0, x1) for y in (y0, y1)])
    u0, v0, u1, v1 = rectangle([min(xs), min(ys), max(xs), max(ys)])
    left, bottom, right, top = rectangle(widget["/Rect"])
    sx, sy = (right - left) / (u1 - u0), (top - bottom) / (v1 - v0)
    if not math.isfinite(sx + sy):
        raise ValueError("INVALID_WIDGET_APPEARANCE_MATRIX")
    return sx, 0, 0, sy, left - sx*u0, bottom - sy*v0


def flatten_forms(pdf):
    """Bake each visible normal appearance with its own BBox/Matrix and keep other annotations."""
    fields = _field_tree(pdf)
    by_widget = {node.objgen: field for field in fields.values() for node in field.widgets}
    result = {"widgets_removed": 0, "appearances_painted": 0}
    for page in pdf.pages:
        keep, graphics = [], []
        xobjects = {}
        stem = resource_name(page, "/XObject", "AcrobatAgentFlat")
        for annot in page.obj.get("/Annots", []):
            if str(annot.get("/Subtype")) != "/Widget":
                keep.append(annot)
                continue
            result["widgets_removed"] += 1
            if int(annot.get("/F", 0)) & (2 | 32):
                continue
            field = by_widget.get(annot.objgen)
            if field is None:
                raise ValueError("ORPHAN_ACROFORM_WIDGET")
            normal = _normal_appearance(annot, field.effective.get("/V"))
            if normal is None and field.kind in ("text", "combobox", "listbox"):
                value = _value(field)
                if value is not None:
                    _fill(pdf, field, value)
                    normal = _normal_appearance(annot)
            if normal is None:
                if field.kind == "signature_field" and not _value(field):
                    continue
                raise ValueError("WIDGET_NORMAL_APPEARANCE_MISSING")
            name = f"{stem}_{len(xobjects)}"
            while name in page.obj.get("/Resources", {}).get("/XObject", {}):
                name += "_"
            graphics.append(f"q {pdf_numbers(_flatten_matrix(annot, normal))} cm {name} Do Q")
            xobjects[name] = normal
            result["appearances_painted"] += 1
        if "/Annots" in page.obj:
            if keep:
                page.obj["/Annots"] = pk.Array(keep)
            else:
                del page.obj["/Annots"]
        if graphics:
            add_page_graphics(pdf, page, graphics, xobjects=xobjects)
    if "/AcroForm" in pdf.Root:
        del pdf.Root["/AcroForm"]
    if result["widgets_removed"] and "/StructTreeRoot" in pdf.Root:
        prune_structure(pdf)
    return result


def _ensure_form(pdf):
    form = _form(pdf)
    if form is None:
        form = pdf.make_indirect(pk.Dictionary(Fields=pk.Array(), NeedAppearances=False))
        pdf.Root["/AcroForm"] = form
    if "/Fields" not in form:
        form["/Fields"] = pk.Array()
    default_resources = form.get("/DR", pk.Dictionary())
    fonts = default_resources.get("/Font", pk.Dictionary())
    if "/AgentHelv" not in fonts:
        fonts["/AgentHelv"] = helvetica(pdf)
    default_resources["/Font"] = fonts
    form["/DR"] = default_resources
    if "/DA" not in form:
        form["/DA"] = pk.String("/AgentHelv 12 Tf 0 g")
    return form


def edit_forms(pdf, edit: FormEdit, *, imported=None):
    before = inspect_forms(pdf)
    if before["orphan_widgets"] or before["detached_widgets"]:
        raise ValueError("ACROFORM_WIDGET_TREE_MISMATCH")
    form = _ensure_form(pdf) if edit.create else _form(pdf)
    names = {row["name"] for row in before["fields"]}
    for spec in edit.create:
        if spec.name in names or any(name.startswith(spec.name + ".") for name in names):
            raise ValueError("DUPLICATE_ACROFORM_FIELD")
        _add(pdf, form, spec)
        names.add(spec.name)
    fields = _field_tree(pdf)
    values = {}
    for spec in edit.create:
        if spec.value is not None:
            values[spec.name] = spec.value
        elif spec.kind == "text":
            values[spec.name] = ""
        elif spec.kind in ("checkbox", "radio_group"):
            values[spec.name] = "Off"
        elif spec.kind in ("combobox", "listbox"):
            field = fields[spec.name]
            labels = [label for _, label in _choice_options(field)] if spec.kind == "listbox" else [""]
            field.obj["/AP"] = pk.Dictionary(N=label_appearance(pdf, *_size(field.obj), labels,
                                                               multiline=spec.kind == "listbox"))
    values.update(imported if imported is not None else read_form_xfdf(edit.xfdf_input) if edit.xfdf_input else {})
    values.update(edit.values)
    for name, value in values.items():
        if name not in fields:
            raise ValueError(f"UNKNOWN_FORM_FIELD {name}")
        _fill(pdf, fields[name], value)
    for number, order in edit.tab_order.items():
        page_for(pdf, number).obj["/Tabs"] = pk.Name("/" + order)
    if form is not None and all(_normal_appearance(node, field.effective.get("/V")) is not None
                                for field in fields.values() for node in field.widgets):
        form["/NeedAppearances"] = False
    flattened = flatten_forms(pdf) if edit.flatten else None
    return {"flattened": flattened, **inspect_forms(pdf)}


def read_form_xfdf(source):
    container = read_xfdf(source).find(xf("fields"))
    if container is None:
        raise ValueError("XFDF_FIELDS_MISSING")
    values = {}

    def walk(element, prefix, depth):
        name = element.get("name", "")
        if element.tag != xf("field") or not name or depth > 64:
            raise ValueError("INVALID_XFDF_FIELD")
        name = prefix + name
        entries = [row.text or "" for row in element if row.tag == xf("value")]
        rich = element.find(xf("value-richtext"))
        if not entries and rich is not None:
            body = rich.find("{" + XHTML + "}body")
            entries = ["\n".join("".join(row.itertext()) for row in body)] if body is not None else []
        if entries:
            if name in values:
                raise ValueError("DUPLICATE_XFDF_FIELD")
            values[name] = entries[0] if len(entries) == 1 else entries
        for child in element:
            if child.tag == xf("field"):
                walk(child, name + ".", depth + 1)
            elif child.tag not in (xf("value"), xf("value-richtext")):
                raise ValueError("UNSUPPORTED_XFDF_FIELD_ELEMENT")

    for element in container:
        walk(element, "", 0)
    return values


def export_form_xfdf(pdf):
    section = ET.Element("fields")
    nodes = {(): section}
    for name, field in _field_tree(pdf).items():
        value = _value(field)
        if field.kind in ("signature_field", "button", "unsupported") or value is None:
            continue
        parts = tuple(name.split("."))
        for index, part in enumerate(parts, 1):
            if parts[:index] not in nodes:
                nodes[parts[:index]] = ET.SubElement(nodes[parts[:index - 1]], "field", {"name": part})
        node = nodes[parts]
        for entry in value if isinstance(value, list) else [value]:
            ET.SubElement(node, "value").text = entry
        if field.flags & RICH and field.kind == "text":
            ET.SubElement(node, "value-richtext").append(ET.fromstring(_rich_body(value)))
    return xfdf_bytes(section)
