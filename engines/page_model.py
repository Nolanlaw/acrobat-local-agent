"""Physical pages, logical labels, navigation and static form/signature evidence."""

from __future__ import annotations

from pathlib import Path
from collections.abc import Sequence

from pypdf import PdfReader
from pypdf.generic import DictionaryObject, NullObject


def form_features(reader: PdfReader) -> dict:
    """Identify XFA and signature dictionaries without evaluating their validity."""
    form = reader.root_object.get("/AcroForm")
    form = form.get_object() if form is not None else None
    form = form if isinstance(form, DictionaryObject) else {}
    sig_flags = int(form.get("/SigFlags", 0))
    xfa = form.get("/XFA")
    signatures = []

    def append(name, value):
        value = value.get_object() if value is not None else None
        value = value if isinstance(value, DictionaryObject) else {}
        byte_range = value.get("/ByteRange")
        signatures.append({"name": str(name),
                           "has_value": bool(value),
                           "byte_range": [int(n) for n in byte_range] if byte_range is not None else None})

    for name, field in (reader.get_fields() or {}).items():
        if field.get("/FT") == "/Sig":
            append(name, field.get("/V"))
    permissions = reader.root_object.get("/Perms")
    if permissions is not None:
        permissions = permissions.get_object()
        if isinstance(permissions, DictionaryObject):
            for kind in ("/DocMDP", "/UR", "/UR3"):
                if kind in permissions:
                    append(kind, permissions[kind])
    return {"xfa": xfa is not None and not isinstance(xfa.get_object(), NullObject),
            "sig_flags": sig_flags, "has_signatures": bool(sig_flags & 1 or any(s["has_value"] for s in signatures)),
            "signature_fields": signatures}


def inspect_page_model(path: Path, *, expected_bates: Sequence[str] | None = None) -> dict:
    """Report 1-based targets and check a supplied ordered Bates sequence."""
    reader = PdfReader(path)
    if reader.is_encrypted:
        raise ValueError("Unlock the PDF before inspecting its page model")
    count = len(reader.pages)
    labels = reader.page_labels
    if expected_bates is not None:
        if len(expected_bates) != count or any(not label for label in expected_bates):
            raise ValueError("Supply one nonempty Bates label per page")
        if len(set(expected_bates)) != count:
            raise ValueError("Expected Bates labels must be unique")
    issues = []
    pages = []
    for index, page in enumerate(reader.pages):
        entry = {"page": index + 1, "label": labels[index]}
        if expected_bates is not None:
            label = expected_bates[index]
            present = any(line.strip() == label for line in page.extract_text().splitlines())
            entry.update(bates=label, bates_found=present)
            if not present:
                issues.append({"code": "BATES_LABEL_MISSING", "page": index + 1, "label": label})
        pages.append(entry)

    def target_page(destination) -> int | None:
        target = reader.get_destination_page_number(destination)
        return target + 1 if target is not None and 0 <= target < count else None

    named_destinations = {}
    for name, destination in reader.named_destinations.items():
        target = target_page(destination)
        named_destinations[name] = target
        if target is None:
            issues.append({"code": "NAMED_DESTINATION_UNRESOLVED", "name": name})

    # Walk the raw outline because the reader's convenience outline can replace
    # a missing named target with a placeholder or drop external actions.
    visited = set()

    def read_bookmarks(reference):
        result = []
        while reference is not None and not isinstance(reference, NullObject):
            item = reference.get_object()
            key = id(item)
            if key in visited or not isinstance(item, DictionaryObject):
                issues.append({"code": "INVALID_OUTLINE_LINK"})
                break
            visited.add(key)
            title = str(item.get("/Title", ""))
            destination = item.get("/Dest")
            action = item.get("/A")
            if action is not None:
                action = action.get_object()
                if isinstance(action, DictionaryObject) and action.get("/S") == "/GoTo":
                    destination = action.get("/D", NullObject())
            target = None
            if destination is not None:
                destination = destination.get_object()
                if isinstance(destination, str):
                    target = named_destinations.get(destination, named_destinations.get(destination.lstrip("/")))
                elif isinstance(destination, list) and destination:
                    reference_page = destination[0]
                    # GoTo destinations in the same document are page references.
                    number = reader.get_page_number(reference_page.get_object()) if isinstance(reference_page.get_object(), DictionaryObject) else -1
                    target = number + 1 if number is not None and 0 <= number < count else None
                if target is None:
                    issues.append({"code": "BOOKMARK_TARGET_UNRESOLVED", "title": title})
            result.append({"title": title, "page": target, "children": read_bookmarks(item.get("/First"))})
            reference = item.get("/Next")
        return result

    outline = reader.root_object.get("/Outlines")
    outline = outline.get_object() if outline is not None else {}
    bookmarks = read_bookmarks(outline.get("/First")) if isinstance(outline, dict) else []
    return {"page_count": count, "has_page_labels": "/PageLabels" in reader.root_object,
            "pages": pages, "named_destinations": named_destinations, "bookmarks": bookmarks,
            "issues": issues, **form_features(reader)}
