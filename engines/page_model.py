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
        try:
            parsed_range = [int(n) for n in byte_range] if byte_range is not None else None
        except (TypeError, ValueError):
            parsed_range = None
        signatures.append({"name": str(name),
                           "has_value": bool(value),
                           "byte_range": parsed_range})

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


class DocumentProtectionError(ValueError):
    pass


def guard_rewrite(path: Path, *, password: str | None = None, strip_signatures: bool = False) -> dict:
    """Inspect both the field tree and signature objects before a full rewrite."""
    import pikepdf

    with path.open("rb") as stream:
        reader = PdfReader(stream, strict=True)
        if reader.is_encrypted and (password is None or not reader.decrypt(password)):
            raise DocumentProtectionError("PDF_PASSWORD_REQUIRED")
        features = form_features(reader)
    if features["xfa"]:
        raise DocumentProtectionError("XFA_DOCUMENT_PROTECTED")
    with pikepdf.Pdf.open(path, password=password or "", attempt_recovery=False) as pdf:
        features["has_signatures"] |= any(
            isinstance(obj, pikepdf.Dictionary)
            and (str(obj.get("/Type")) in ("/Sig", "/DocTimeStamp") or "/ByteRange" in obj)
            for obj in pdf.objects
        )
    if features["has_signatures"] and not strip_signatures:
        raise DocumentProtectionError("SIGNED_DOCUMENT_PROTECTED")
    return features


def _read_model(path: Path, password: str | None):
    reader = PdfReader(path)
    if reader.is_encrypted and (password is None or not reader.decrypt(password)):
        raise ValueError("PDF_PASSWORD_REQUIRED")
    return reader


def inspect_page_model(path: Path, *, expected_bates: Sequence[str] | None = None, password: str | None = None) -> dict:
    """Report 1-based targets and check a supplied ordered Bates sequence."""
    reader = _read_model(path, password)
    return _inspect_page_model(reader, expected_bates)


def _inspect_page_model(reader, expected_bates):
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


def inspect_pdf(path: Path, *, start_page: int = 1, page_limit: int = 25, password: str | None = None) -> dict:
    """Combine logical navigation with a bounded slice of physical page evidence."""
    from .archival_security import list_attachments, list_ocg_layers

    if start_page < 1 or page_limit < 1:
        raise ValueError("Use a positive page start and limit")
    reader = _read_model(path, password)
    model = _inspect_page_model(reader, None)
    entries = []
    for entry in model["pages"][start_page - 1:start_page + page_limit - 1]:
        page = reader.pages[entry["page"] - 1]
        resources = page.get_inherited("/Resources")
        fonts, seen = set(), set()

        def collect_font_resources(resources):
            if resources is None:
                return
            resources = resources.get_object()
            if id(resources) in seen:
                return
            seen.add(id(resources))
            for font in resources.get("/Font", DictionaryObject()).get_object().values():
                font = font.get_object()
                fonts.add((str(font.get("/BaseFont", "")), str(font.get("/Subtype", ""))))
            for xobj in resources.get("/XObject", DictionaryObject()).get_object().values():
                child = xobj.get_object()
                if child.get("/Subtype") == "/Form":
                    collect_font_resources(child.get("/Resources"))

        collect_font_resources(resources)
        annotations = []
        collection = page.get("/Annots")
        for reference in (collection.get_object() if collection is not None else []):
            annot = reference.get_object()
            rect = annot.get("/Rect")
            annotations.append({"type": str(annot.get("/Subtype", "")),
                                "rect": [float(value) for value in rect] if rect is not None else None,
                                "has_appearance": "/AP" in annot, "flags": int(annot.get("/F", 0))})
        entries.append({**entry, "rotation": page.rotation,
                        "boxes": {name: [float(n) for n in getattr(page, name + "box")]
                                  for name in ("media", "crop", "bleed", "trim", "art")},
                        "fonts": [{"name": name, "subtype": kind} for name, kind in sorted(fonts)],
                        "annotations": annotations, "annotation_types": [item["type"] for item in annotations]})
    metadata = {str(key): str(value) for key, value in (reader.metadata or {}).items()}
    xmp = reader.root_object.get("/Metadata")
    xmp_sha256 = None
    if xmp is not None:
        import hashlib
        xmp_sha256 = hashlib.sha256(xmp.get_object().get_data()).hexdigest()
    permissions = reader.root_object.get("/Perms")
    certification = permissions.get_object().get("/DocMDP") if permissions is not None else None
    docmdp = None
    if certification is not None:
        for reference in certification.get_object().get("/Reference", []):
            reference = reference.get_object()
            if reference.get("/TransformMethod") == "/DocMDP":
                docmdp = int(reference["/TransformParams"].get("/P", 2))
                break
    fields = [{"name": str(name), "type": str(field.get("/FT", "")), "has_value": "/V" in field}
              for name, field in (reader.get_fields() or {}).items()]
    next_page = start_page + len(entries)
    return {**model, "pages": entries, "next_page": next_page if next_page <= model["page_count"] else None,
            "metadata": metadata, "xmp_sha256": xmp_sha256, "docmdp": docmdp, "fields": fields,
            "attachments": list_attachments(path, password=password), "ocg_layers": list_ocg_layers(path, password=password)}
