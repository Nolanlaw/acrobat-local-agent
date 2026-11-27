from pathlib import Path

from pypdf import PdfWriter
from pypdf.generic import ArrayObject, DecodedStreamObject, DictionaryObject, NameObject, NumberObject
from pypdf.generic import RectangleObject, TextStringObject


def dictionary(**entries):
    return DictionaryObject({NameObject("/" + key): value for key, value in entries.items()})


def page_contents(writer, page, data: bytes):
    stream = DecodedStreamObject()
    stream.set_data(data)
    page[NameObject("/Contents")] = writer._add_object(stream)


def blank_pdf(path: Path, count: int = 1) -> Path:
    writer = PdfWriter()
    for _ in range(count):
        writer.add_blank_page(420, 360)
    writer.write(path)
    return path


def form_page(writer, rotation: int, *, widget: bool = True):
    page = writer.add_blank_page(440, 380)
    page.cropbox = RectangleObject((20, 30, 420, 350))
    page.rotate(rotation)
    # Place the visible fixture in known crop coordinates using raw PDF operators.
    a, b, c, d, e, f = {
        0: (1, 0, 0, 1, 20, 350), 90: (0, 1, -1, 0, 20, 30),
        180: (-1, 0, 0, -1, 420, 30), 270: (0, -1, 1, 0, 420, 350),
    }[rotation]
    page[NameObject("/Resources")] = dictionary(Font=dictionary(F=writer._add_object(dictionary(
        Type=NameObject("/Font"), Subtype=NameObject("/Type1"), BaseFont=NameObject("/Helvetica"),
    ))))
    contents = f"""
      q {a} {b} {c} {d} {e} {f} cm
      BT /F 12 Tf 1 0 0 1 18 -70 Tm (Name:) Tj
      1 0 0 1 121 -120 Tm (Agree) Tj
      1 0 0 1 18 -175 Tm (Code) Tj
      1 0 0 1 18 -226 Tm (Existing) Tj ET
      1.1 w
      96 -74 120 24 re S
      96 -122 13 13 re S
      96 -179 m 216 -179 l S
      96 -230 120 24 re S
      Q
    """
    page_contents(writer, page, contents.encode("ascii"))
    if widget:
        x, y = 96, -230
        x2, y2 = 216, -206
        rect = RectangleObject(sorted((a*x+c*y+e, a*x2+c*y2+e))[:1]
                               + sorted((b*x+d*y+f, b*x2+d*y2+f))[:1]
                               + sorted((a*x+c*y+e, a*x2+c*y2+e))[1:]
                               + sorted((b*x+d*y+f, b*x2+d*y2+f))[1:])
        ref = writer._add_object(dictionary(Type=NameObject("/Annot"), Subtype=NameObject("/Widget"),
                                          FT=NameObject("/Tx"), T=TextStringObject(f"Existing {rotation}"),
                                          Rect=rect, F=NumberObject(4)))
        page[NameObject("/Annots")] = ArrayObject([ref])
    return page
