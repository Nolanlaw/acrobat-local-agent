"""Bounded XFDF parsing shared by forms and review annotations."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path


NS = "http://ns.adobe.com/xfdf/"


def xf(name):
    return "{" + NS + "}" + name


def read_xfdf(source: Path | bytes):
    maximum = 16 * 1024 * 1024
    if isinstance(source, bytes):
        raw = source
    else:
        with Path(source).open("rb") as stream:
            raw = stream.read(maximum + 1)
    if len(raw) > maximum:
        raise ValueError("XFDF_TOO_LARGE")
    try:
        encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        text = raw.decode(encoding)
        if "\x00" in text or "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
            raise ValueError("XFDF_XML_DECLARATIONS_FORBIDDEN")
        root = ET.fromstring(text)
    except (UnicodeError, ET.ParseError) as error:
        raise ValueError("INVALID_XFDF_XML") from error
    if root.tag != xf("xfdf"):
        raise ValueError("INVALID_XFDF_NAMESPACE")
    return root


def xfdf_bytes(section):
    root = ET.Element("xfdf", {"xmlns": NS, "{http://www.w3.org/XML/1998/namespace}space": "preserve"})
    root.append(section)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)
