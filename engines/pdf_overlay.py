"""Helvetica footers and selectable OCR text using standard PDF fonts."""

from __future__ import annotations

from dataclasses import dataclass

from pypdf.generic import ArrayObject, DecodedStreamObject, DictionaryObject, NameObject, NumberObject
from pypdf.generic import RectangleObject, StreamObject, TextStringObject

from .pdf_geometry import PageFrame


# Standard Helvetica advance widths for printable ASCII (1000 units per em).
_HELVETICA_WIDTHS = (
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015,
    667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333,
    556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
)


def text_width(text: str, size: float) -> float:
    return size * sum(_HELVETICA_WIDTHS[ord(char) - 32] if " " <= char <= "~" else 1000 for char in text) / 1000


@dataclass(frozen=True)
class TextLine:
    text: str
    size: float
    matrix: tuple[float, ...]


def _dictionary(**kwargs):
    return DictionaryObject({NameObject("/" + key): value for key, value in kwargs.items()})


def _stream(data: bytes):
    stream = DecodedStreamObject()
    stream.set_data(data)
    return stream


def _unicode_cmap(texts: list[str]) -> bytes:
    # The predefined font encoding consumes UTF-16BE, including surrogate pairs.
    # Explicit ToUnicode decouples search/copy from the viewer's substitute font.
    characters = sorted(set("".join(texts)))
    entries = []
    for char in characters:
        code = char.encode("utf-16-be").hex()
        entries.append(f"<{code}> <{code}>")
    blocks = []
    for offset in range(0, len(entries), 100):
        chunk = entries[offset:offset + 100]
        blocks.append(f"{len(chunk)} beginbfchar\n" + "\n".join(chunk) + "\nendbfchar")
    return ("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n"
            "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
            "/CMapName /LocalOCRUnicode def\n/CMapType 2 def\n"
            "3 begincodespacerange\n<0000> <D7FF>\n<E000> <FFFF>\n<D800DC00> <DBFFDFFF>\nendcodespacerange\n"
            + "\n".join(blocks) + "\nendcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n").encode("ascii")


def _cjk_font(writer, texts: list[str]):
    name = NameObject("/STSong-Light")
    descriptor = _dictionary(
        Type=NameObject("/FontDescriptor"), FontName=name,
        FontBBox=RectangleObject((-86, -203, 996, 900)), Flags=NumberObject(6),
        ItalicAngle=NumberObject(0), Ascent=NumberObject(752), Descent=NumberObject(-271),
        CapHeight=NumberObject(737), StemV=NumberObject(58),
    )
    cid = _dictionary(
        Type=NameObject("/Font"), Subtype=NameObject("/CIDFontType0"), BaseFont=name,
        CIDSystemInfo=_dictionary(Registry=TextStringObject("Adobe"), Ordering=TextStringObject("GB1"),
                                  Supplement=NumberObject(5)),
        FontDescriptor=writer._add_object(descriptor), DW=NumberObject(1000),
        W=ArrayObject([NumberObject(1), ArrayObject(map(NumberObject, _HELVETICA_WIDTHS))]),
    )
    return _dictionary(
        Type=NameObject("/Font"), Subtype=NameObject("/Type0"),
        BaseFont=NameObject("/STSong-Light-UniGB-UTF16-H"), Encoding=NameObject("/UniGB-UTF16-H"),
        DescendantFonts=ArrayObject([writer._add_object(cid)]),
        ToUnicode=writer._add_object(_stream(_unicode_cmap(texts))),
    )


def add_text_overlay(writer, page, frame: PageFrame, lines: list[TextLine], *, invisible: bool) -> None:
    if not lines:
        return
    resources = DictionaryObject(page.get("/Resources", DictionaryObject()).get_object())
    font_resources = DictionaryObject(resources.get("/Font", DictionaryObject()).get_object())
    latin_name = NameObject("/LocalLatin")
    cjk_name = NameObject("/LocalCJK")
    while latin_name in font_resources:
        latin_name = NameObject(latin_name + "_")
    while cjk_name in font_resources:
        cjk_name = NameObject(cjk_name + "_")
    if any(line.text.isascii() for line in lines):
        font_resources[latin_name] = writer._add_object(_dictionary(
            Type=NameObject("/Font"), Subtype=NameObject("/Type1"),
            BaseFont=NameObject("/Helvetica"), Encoding=NameObject("/WinAnsiEncoding"),
        ))
    unicode_lines = [line.text for line in lines if not line.text.isascii()]
    if unicode_lines:
        font_resources[cjk_name] = writer._add_object(_cjk_font(writer, unicode_lines))
    resources[NameObject("/Font")] = font_resources
    page[NameObject("/Resources")] = resources
    x0, y0, x1, y1 = frame.box
    clip = f"{x0:.8f} {y0:.8f} {x1-x0:.8f} {y1-y0:.8f} re W n"
    commands = ["q", clip, "BT", f"{3 if invisible else 0} Tr"]
    for line in lines:
        ascii_text = line.text.isascii()
        font = latin_name if ascii_text else cjk_name
        encoded = line.text.encode("ascii" if ascii_text else "utf-16-be").hex()
        matrix = " ".join(f"{value:.8f}" for value in line.matrix)
        commands.extend((f"{font} {line.size:.8f} Tf", f"{matrix} Tm", f"<{encoded}> Tj"))
    commands.extend(("ET", "Q"))
    # Keep existing streams as references. A cloned PDF can have several pages
    # sharing the same content stream, so never replace one of those objects.
    streams = ArrayObject()
    contents = page.get("/Contents")
    if contents is not None:
        existing = contents.get_object()
        if isinstance(existing, ArrayObject):
            streams.extend(existing)
        elif isinstance(existing, StreamObject):
            streams.append(contents)
    if streams:
        streams.insert(0, writer._add_object(_stream(b"q\n")))
        commands.insert(0, "Q")
    streams.append(writer._add_object(_stream(("\n".join(commands) + "\n").encode("ascii"))))
    page[NameObject("/Contents")] = streams
