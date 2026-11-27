"""Small vector appearances shared by forms, comments, and page decoration."""

from __future__ import annotations

import math

import pikepdf as pk

from .pdf_geometry import PageFrame
from .pdf_overlay import _HELVETICA_WIDTHS, _unicode_cmap, text_width


def frame_for(page) -> PageFrame:
    media, crop = tuple(map(float, page.mediabox)), tuple(map(float, page.cropbox))
    box = (max(media[0], crop[0]), max(media[1], crop[1]),
           min(media[2], crop[2]), min(media[3], crop[3]))
    rotation = int(page.obj.get("/Rotate", 0)) % 360
    if rotation % 90 or box[0] >= box[2] or box[1] >= box[3]:
        raise ValueError("INVALID_PAGE_GEOMETRY")
    return PageFrame(box, rotation)


def rectangle(values) -> tuple[float, float, float, float]:
    rect = tuple(map(float, values))
    if len(rect) != 4 or not all(math.isfinite(n) and abs(n) <= 1e7 for n in rect):
        raise ValueError("INVALID_PDF_RECTANGLE")
    if rect[0] >= rect[2] or rect[1] >= rect[3]:
        raise ValueError("INVALID_PDF_RECTANGLE")
    return rect


def inside(outer, inner) -> bool:
    return outer[0] <= inner[0] < inner[2] <= outer[2] and outer[1] <= inner[1] < inner[3] <= outer[3]


def page_for(pdf, number):
    if not 1 <= number <= len(pdf.pages):
        raise ValueError("PAGE_OUT_OF_RANGE")
    return pdf.pages[number - 1]


def pdf_numbers(values) -> str:
    return " ".join(f"{float(value):.8f}" for value in values)


def helvetica(pdf):
    return pdf.make_indirect(pk.Dictionary(Type=pk.Name.Font, Subtype=pk.Name.Type1,
                                          BaseFont=pk.Name.Helvetica, Encoding=pk.Name.WinAnsiEncoding))


def font_for(pdf, texts):
    try:
        for text in texts:
            text.encode("cp1252")
    except UnicodeEncodeError:
        name = pk.Name("/STSong-Light")
        descriptor = pdf.make_indirect(pk.Dictionary(
            Type=pk.Name.FontDescriptor, FontName=name, FontBBox=pk.Array([-86, -203, 996, 900]),
            Flags=6, ItalicAngle=0, Ascent=752, Descent=-271, CapHeight=737, StemV=58))
        descendant = pdf.make_indirect(pk.Dictionary(
            Type=pk.Name.Font, Subtype=pk.Name.CIDFontType0, BaseFont=name, DW=1000,
            CIDSystemInfo=pk.Dictionary(Registry="Adobe", Ordering="GB1", Supplement=5),
            FontDescriptor=descriptor, W=pk.Array([1, pk.Array(_HELVETICA_WIDTHS)])))
        font = pdf.make_indirect(pk.Dictionary(
            Type=pk.Name.Font, Subtype=pk.Name.Type0, BaseFont=pk.Name("/STSong-Light-UniGB-UTF16-H"),
            Encoding=pk.Name("/UniGB-UTF16-H"), DescendantFonts=pk.Array([descendant]),
            ToUnicode=pdf.make_stream(_unicode_cmap(list(texts)))))
        return font, "utf-16-be"
    return helvetica(pdf), "cp1252"


def paint_text(text, size, matrix, encoding, *, font="/Text"):
    encoded = text.encode(encoding).hex()
    return f"BT {font} {size:.8f} Tf {pdf_numbers(matrix)} Tm <{encoded}> Tj ET"


def form_xobject(pdf, width, height, commands, resources=None):
    return pdf.make_stream(("\n".join(commands) + "\n").encode("ascii"),
                           Type=pk.Name.XObject, Subtype=pk.Name.Form,
                           BBox=pk.Array([0, 0, width, height]),
                           Resources=resources if resources is not None else pk.Dictionary())


def label_appearance(pdf, width, height, lines, *, multiline=False, box=True, centered=False,
                     tint=(0, 0, 0), font_size=12, selected=()):
    """Paint extractable text, using the available widget size to fit visible lines."""
    lines = list(lines) or [""]
    font, encoding = font_for(pdf, lines)
    inset = min(3.0, width / 8, height / 8)
    size = min(font_size, (height - 2 * inset) / (max(len(lines), 1) * 1.2),
               (width - 2 * inset) / max(1, *(text_width(line, 1) for line in lines)))
    commands = ["q", f"0 0 {width:.8f} {height:.8f} re W n"]
    if box:
        commands.append(f"1 g 0 0 {width:.8f} {height:.8f} re f 0.35 G 0.7 w "
                        f"0.35 0.35 {max(0, width - .7):.8f} {max(0, height - .7):.8f} re S")
    for index, line in enumerate(lines):
        y = height - inset - size * (1 + 1.2 * index) if multiline else (height - size) / 2 + size * .13
        if index in selected:
            commands.append(f"0.75 0.87 1 rg 0 {y-size*.22:.8f} {width:.8f} {size*1.18:.8f} re f")
        x = (width - text_width(line, size)) / 2 if centered else inset
        commands.append(f"{pdf_numbers(tint)} rg")
        commands.append(paint_text(line, size, (1, 0, 0, 1, x, y), encoding))
    return form_xobject(pdf, width, height, [*commands, "Q"], pk.Dictionary(Font=pk.Dictionary(Text=font)))


def add_page_graphics(pdf, page, commands, *, xobjects=None, fonts=None, states=None, behind=False):
    """Merge new resources without mutating an inherited or shared dictionary."""
    resources = pk.Dictionary(page.obj.get("/Resources", pk.Dictionary()))
    for category, additions in (("/XObject", xobjects), ("/Font", fonts), ("/ExtGState", states)):
        if additions:
            merged = pk.Dictionary(resources.get(category, pk.Dictionary()))
            for key, value in additions.items():
                if key in merged:
                    raise ValueError("PDF_RESOURCE_COLLISION")
                merged[key] = value
            resources[category] = merged
    page.obj["/Resources"] = resources
    new_graphics = ("q\n" + "\n".join(commands) + "\nQ\n").encode("ascii")
    if behind:
        page.contents_add(new_graphics, prepend=True)
    else:
        if "/Contents" in page.obj:
            page.contents_add(b"q\n", prepend=True)
            new_graphics = b"Q\n" + new_graphics
        page.contents_add(new_graphics)


def resource_name(page, category, stem):
    resources = page.obj.get("/Resources", {}).get(category, {})
    suffix = 0
    while f"/{stem}{suffix}" in resources:
        suffix += 1
    return f"/{stem}{suffix}"
