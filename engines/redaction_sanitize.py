"""Remove hidden PDF data before editing page content."""

from __future__ import annotations

import io
import zipfile
from contextlib import closing

import pikepdf as pk
from pikepdf.sanitize import Sanitizer

from .pdf_geometry import open_pdfium
from .redaction_content import (ContentEditor, ContentRedactionError, _UnknownWidth, _width,
                                instruction, intersects, positioned_objects)


def dictionaries(pdf):
    """Visit indirect and inline dictionaries, including ones outside the page tree."""
    pending = list(pdf.objects) + [pdf.trailer]
    seen = set()
    while pending:
        obj = pending.pop()
        if not isinstance(obj, (pk.Array, pk.Dictionary, pk.Stream)):
            continue
        if obj.is_indirect:
            if obj.objgen in seen:
                continue
            seen.add(obj.objgen)
        if isinstance(obj, pk.Array):
            pending.extend(obj)
        else:
            pending.extend(obj.values())
            yield obj


def discard(obj, *keys):
    for key in keys:
        if key in obj:
            del obj[key]


def embedded_streams(objects):
    """Enumerate loose embedded streams and all file-spec variants."""
    seen = set()
    for obj in objects:
        candidates = []
        if str(obj.get("/Type")) == "/EmbeddedFile":
            candidates.append(obj)
        if "/EF" in obj:
            specification = obj["/EF"]
            if not isinstance(specification, pk.Dictionary) or not len(specification):
                raise ContentRedactionError("ATTACHMENT_POLICY_BLOCKED")
            candidates.extend(specification.values())
        for stream in candidates:
            if not isinstance(stream, pk.Stream):
                raise ContentRedactionError("ATTACHMENT_POLICY_BLOCKED")
            if stream.objgen not in seen:
                seen.add(stream.objgen)
                yield stream


def _readable_attachment(stream):
    filters = stream.get("/Filter", [])
    if "/Crypt" in ([str(value) for value in filters] if isinstance(filters, pk.Array) else [str(filters)]):
        return False
    data = stream.read_bytes()
    mime = str(stream.get("/Subtype", "")).removeprefix("/").lower()
    if b"%PDF-" in data[:1024] or mime == "application/pdf":
        with pk.Pdf.open(io.BytesIO(data), attempt_recovery=False) as pdf:
            return not pdf.is_encrypted
    if data.startswith(b"PK") or mime == "application/zip" or "openxmlformats-officedocument" in mime:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return all(not member.flag_bits & 0x41 and member.compress_type != 99 for member in archive.infolist())
    # Opaque, proprietary and unreadable payloads require an explicit drop.
    if data.startswith((b"\xd0\xcf\x11\xe0", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"age-encryption.org")):
        return False
    if not mime or mime.startswith("text/") or mime in ("application/json", "application/xml"):
        text = data.decode("utf-8-sig")
        return all(character.isprintable() or character in "\r\n\t" for character in text)
    return False


def _check_attachments(pdf, objects, policy):
    if policy == "drop":
        return
    try:
        # Check name-tree and associated-file specs as well as loose embedded
        # streams, including streams only reachable through annotations.
        named = [spec.obj for spec in pdf.attachments.values()]
        associated = [spec for obj in objects for spec in obj.get("/AF", [])]
        annotations = [obj.get("/FS") for obj in objects if str(obj.get("/Subtype")) == "/FileAttachment"]
        if any(not isinstance(spec, pk.Dictionary) or "/EF" not in spec for spec in (*named, *associated, *annotations)):
            raise ContentRedactionError("ATTACHMENT_POLICY_BLOCKED")
        if not all(_readable_attachment(stream) for stream in embedded_streams(objects)):
            raise ContentRedactionError("ATTACHMENT_POLICY_BLOCKED")
    except Exception:
        raise ContentRedactionError("ATTACHMENT_POLICY_BLOCKED") from None


def _group_state(pdf):
    properties = pdf.Root.get("/OCProperties")
    if properties is None:
        return {}
    config = properties.get("/D", {})
    states = {group.objgen: str(config.get("/BaseState", "/ON")) != "/OFF"
              for group in properties.get("/OCGs", []) if group.is_indirect}
    states.update({group.objgen: False for group in config.get("/OFF", [])})
    states.update({group.objgen: True for group in config.get("/ON", [])})
    for use in config.get("/AS", []):
        if str(use.get("/Event")) != "/View" or pk.Name.View not in use.get("/Category", []):
            continue
        for group in use.get("/OCGs", properties.get("/OCGs", [])):
            view = group.get("/Usage", {}).get("/View", {}).get("/ViewState")
            if view is not None:
                states[group.objgen] = str(view) == "/ON"
    return states


def _visible(group, states, *, depth=0):
    if depth >= 32:
        raise ContentRedactionError("REDACTION_LAYER_EXPRESSION_UNSUPPORTED")
    if isinstance(group, pk.Array):
        operator = str(group[0])
        values = [_visible(item, states, depth=depth + 1) for item in list(group)[1:]]
        if operator == "/Not" and len(values) == 1:
            return not values[0]
        if operator in ("/And", "/Or") and values:
            return all(values) if operator == "/And" else any(values)
    elif isinstance(group, pk.Dictionary):
        if str(group.get("/Type")) == "/OCG" and group.is_indirect and group.objgen in states:
            return states[group.objgen]
        if str(group.get("/Type")) == "/OCMD":
            if "/VE" in group:
                return _visible(group["/VE"], states, depth=depth + 1)
            members = group.get("/OCGs", pk.Array())
            members = members if isinstance(members, pk.Array) else [members]
            values = [_visible(item, states, depth=depth + 1) for item in members]
            policy = str(group.get("/P", "/AnyOn"))
            if policy in ("/AllOn", "/AnyOn", "/AllOff", "/AnyOff"):
                return (all if policy.startswith("/All") else any)(
                    state if policy.endswith("On") else not state for state in values
                )
    raise ContentRedactionError("REDACTION_LAYER_EXPRESSION_UNSUPPORTED")


def _clean_content_scopes(pdf, states, *, clear_semantics=True):
    """Purge hidden marked-content sequences and cold references before flattening OCGs."""
    for scope in list(pdf.content_scopes()):
        page = scope.page if scope.kind == "page" else None
        content = page if page is not None else scope.content
        resources = scope.resources if scope.resources is not None else {}
        properties = resources.get("/Properties", {})
        xobjects = resources.get("/XObject", {})
        actions = []
        stack = []
        changed = False
        for item in pk.parse_content_stream(content):
            op, operands = str(item.operator), item.operands
            hidden = stack[-1][0] if stack else False
            if op in ("BDC", "BMC"):
                optional = str(operands[0]) == "/OC"
                if optional:
                    if op != "BDC":
                        raise ContentRedactionError("REDACTION_LAYER_EXPRESSION_UNSUPPORTED")
                    group = properties.get(str(operands[1])) if isinstance(operands[1], pk.Name) else operands[1]
                    hidden = hidden or not _visible(group, states)
                else:
                    if clear_semantics and op == "BDC" and isinstance(operands[1], pk.Dictionary):
                        values = pk.Dictionary(operands[1])
                        discard(values, "/ActualText", "/Alt", "/E")
                        item = instruction("BDC", operands[0], values)
                        changed = True
                    if not hidden:
                        actions.append(item)
                stack.append((hidden, optional))
                changed |= hidden or optional
                continue
            if op == "EMC":
                if not stack:
                    raise ContentRedactionError("REDACTION_UNBALANCED_MARKED_CONTENT")
                hidden, optional = stack.pop()
                if not (hidden or optional):
                    actions.append(item)
                continue
            if op == "Do" and not hidden:
                xobject = xobjects.get(str(operands[0]))
                if xobject is not None and "/OC" in xobject:
                    hidden = not _visible(xobject["/OC"], states)
            if hidden:
                changed = True
            else:
                actions.append(item)
        if stack:
            raise ContentRedactionError("REDACTION_UNBALANCED_MARKED_CONTENT")
        if changed:
            data = pk.unparse_content_stream(actions)
            if page is None:
                content.write(data)
            else:
                page.obj["/Contents"] = pdf.make_stream(data)


def _remove_annotations(pdf, regions, keep_forms):
    form = pdf.Root.get("/AcroForm")
    keep = set()
    candidates = set()
    if keep_forms and form is not None:
        for number, page in enumerate(pdf.pages, 1):
            for item in page.obj.get("/Annots", []):
                if str(item.get("/Subtype")) == "/Widget" and item.is_indirect and "/Rect" in item:
                    box = tuple(map(float, item["/Rect"]))
                    if (len(box) == 4 and box[0] < box[2] and box[1] < box[3]
                            and not any(intersects(box, target) for target in regions.get(number, []))):
                        candidates.add(item.objgen)

        def widgets(field, active):
            if not field.is_indirect or field.objgen in active or len(active) >= 32 or str(field.get("/FT")) == "/Sig":
                return None
            children = [widgets(kid, {*active, field.objgen}) for kid in field.get("/Kids", [])]
            if any(row is None for row in children):
                return None
            found = {value for row in children for value in row}
            if str(field.get("/Subtype")) == "/Widget":
                if field.objgen not in candidates:
                    return None
                found.add(field.objgen)
            return found or None

        fields = []
        for field in form.get("/Fields", []):
            accepted = widgets(field, set())
            if accepted:
                fields.append(field)
                keep.update(accepted)
        form["/Fields"] = pk.Array(fields)
        discard(form, "/CO", "/SigFlags")
    if not keep:
        discard(pdf.Root, "/AcroForm")
    for page in pdf.pages:
        annotations = [item for item in page.obj.get("/Annots", []) if item.is_indirect and item.objgen in keep]
        if annotations:
            page.obj["/Annots"] = pk.Array(annotations)
        else:
            discard(page.obj, "/Annots")


def sanitize_pdf(pdf, regions, *, attachment_policy, keep_forms):
    objects = list(dictionaries(pdf))
    _check_attachments(pdf, objects, attachment_policy)
    (Sanitizer().remove_javascript().remove_attachments().remove_external_access()
     .remove_thumbnails().remove_multimedia().remove_private_app_data().remove_web_capture()
     .remove_collection().apply(pdf))
    _remove_annotations(pdf, regions, keep_forms)
    states = _group_state(pdf)
    _clean_content_scopes(pdf, states)
    discard(pdf.Root, "/Perms", "/DSS", "/OCProperties")
    discard(pdf.trailer, "/Info", "/ID")
    for obj in dictionaries(pdf):
        discard(obj, "/AF", "/EF", "/Metadata", "/Thumb", "/OpenAction", "/AA", "/JavaScript", "/JS",
                "/ActualText", "/Alt")
        if "/OC" in obj:
            group = obj["/OC"]
            if (str(obj.get("/Subtype", "")) not in ("/Image", "/Form")
                    and not _visible(group, states) and str(obj.get("/Type", "")) != "/Annot"):
                raise ContentRedactionError("REDACTION_LAYER_REFERENCE_UNSUPPORTED")
            discard(obj, "/OC")
        properties = obj.get("/Properties")
        if isinstance(properties, pk.Dictionary):
            for key, value in list(properties.items()):
                if isinstance(value, pk.Dictionary) and str(value.get("/Type")) in ("/OCG", "/OCMD"):
                    discard(properties, key)
    pdf.remove_unreferenced_resources()


HIDDEN_INFO_OPTIONS = frozenset({
    "RmAnnots", "RmAttachments", "RmBookmarks", "RmDeletedContent", "RmFormFields",
    "RmHiddenLayers", "RmHiddenText", "RmLinksActionsJS", "RmMetadata", "RmOverlappingObjects", "RmSearchIndex",
})


def _erase_invisible_text(pdf):
    erased = 0
    for scope in list(pdf.content_scopes()):
        page = scope.page if scope.kind == "page" else None
        content = page if page is not None else scope.content
        fonts = (scope.resources if scope.resources is not None else {}).get("/Font", {})
        state, stack, output = (0, None, 0, 0, 0), [], []
        changed = False
        for item in pk.parse_content_stream(content):
            operator, operands = str(item.operator), item.operands
            mode, font, size, character_space, word_space = state
            if operator == "q":
                stack.append(state)
            elif operator == "Q":
                if not stack:
                    raise ContentRedactionError("SANITIZE_UNBALANCED_GRAPHICS_STATE")
                state = stack.pop()
            elif operator == "Tr":
                state = (int(operands[0]), font, size, character_space, word_space)
            elif operator == "Tf":
                state = (mode, fonts.get(str(operands[0])), float(operands[1]), character_space, word_space)
            elif operator in ("Tc", "Tw"):
                state = (mode, font, size, float(operands[0]) if operator == "Tc" else character_space,
                         float(operands[0]) if operator == "Tw" else word_space)
            elif operator == "Do" and mode in (3, 7):
                raise ContentRedactionError("SANITIZE_INHERITED_INVISIBLE_TEXT_REQUIRES_NATIVE")
            if operator == '"':
                word_space, character_space = map(float, operands[:2])
                state = (mode, font, size, character_space, word_space)
            if operator not in ("Tj", "TJ", "'", '"') or mode not in (3, 7):
                output.append(item)
                continue
            if mode == 7 or font is None or size == 0:
                raise ContentRedactionError("SANITIZE_INVISIBLE_TEXT_REQUIRES_NATIVE")
            encoding = str(font.get("/Encoding", "/StandardEncoding"))
            composite = str(font.get("/Subtype")) == "/Type0"
            if (composite and encoding != "/Identity-H"
                    or not composite and encoding not in ("/WinAnsiEncoding", "/StandardEncoding", "/MacRomanEncoding")):
                raise ContentRedactionError("SANITIZE_INVISIBLE_TEXT_ENCODING_REQUIRES_NATIVE")
            adjustments = []
            parts = operands[0] if operator == "TJ" else [operands[-1]]
            for value in parts:
                if not isinstance(value, pk.String):
                    adjustments.append(value)
                    continue
                data = bytes(value)
                step = 2 if composite else 1
                if len(data) % step:
                    raise ContentRedactionError("SANITIZE_INVALID_INVISIBLE_TEXT_ENCODING")
                offset = 0.0
                for index in range(0, len(data), step):
                    code = int.from_bytes(data[index:index + step], "big")
                    spacing = character_space + (word_space if step == 1 and code == 32 else 0)
                    try:
                        character = (bytes([code]).decode("cp1252" if encoding == "/WinAnsiEncoding" else "mac_roman")
                                     if not composite and (encoding != "/StandardEncoding" or code < 128) else "")
                        offset -= _width(font, code, character) + 1000 * spacing / size
                    except (_UnknownWidth, UnicodeDecodeError):
                        raise ContentRedactionError("SANITIZE_INVISIBLE_TEXT_WIDTH_REQUIRES_NATIVE") from None
                adjustments.append(offset)
            if operator == '"':
                output.extend((instruction("Tw", operands[0]), instruction("Tc", operands[1])))
            if operator in ("'", '"'):
                output.append(instruction("T*"))
            output.append(instruction("TJ", pk.Array(adjustments)))
            erased += 1
            changed = True
        if stack:
            raise ContentRedactionError("SANITIZE_UNBALANCED_GRAPHICS_STATE")
        if changed:
            data = pk.unparse_content_stream(output)
            if page is not None:
                page.obj["/Contents"] = pdf.make_stream(data)
            else:
                content.write(data)
    return erased


def _remove_cropped_content(pdf, probe):
    from .pdf_graphics import frame_for

    regions = {}
    for number, page in enumerate(pdf.pages, 1):
        x0, y0, x1, y1 = map(float, page.mediabox)
        l, b, r, t = frame_for(page).box
        outside = [(x0, y0, l, y1), (r, y0, x1, y1), (l, y0, r, b), (l, t, r, y1)]
        nonempty = [box for box in outside if box[0] < box[2] and box[1] < box[3]]
        if nonempty:
            regions[number] = nonempty
    if regions:
        editor = ContentEditor(pdf, regions)
        editor.prepare(probe)
        editor.apply(probe)
        pdf.remove_unreferenced_resources()
    return list(regions)


def _check_overlapping_content(pdf, probe):
    # A bounding-box intersection alone cannot tell which paint operation is
    # occluded. Require native selective cleanup for documents with candidates.
    pdf.save(probe, fix_metadata_version=False)
    with open_pdfium(probe) as document:
        for number in range(len(document)):
            with closing(document[number]) as page:
                bounds = sorted(box for _, box, _ in positioned_objects(page)
                                if box[0] < box[2] and box[1] < box[3])
            active = []
            for box in bounds:
                active = [prior for prior in active if prior[2] > box[0]]
                if any(intersects(prior, box) for prior in active):
                    raise ContentRedactionError("SANITIZE_OVERLAPPING_OBJECTS_REQUIRES_NATIVE")
                active.append(box)


def sanitize_selected(pdf, options, *, probe):
    """Apply the eleven Action Wizard selectors independently on a private PDF."""
    if set(options) != HIDDEN_INFO_OPTIONS or any(type(value) is not bool for value in options.values()):
        raise ValueError("REMOVE_HIDDEN_INFO_REQUIRES_EXPLICIT_SELECTORS")
    original_annotations = (options["RmAnnots"], options["RmFormFields"], options["RmAttachments"],
                            options["RmLinksActionsJS"])
    if options["RmDeletedContent"]:
        cropped = _remove_cropped_content(pdf, probe)
    else:
        cropped = []
    if options["RmHiddenLayers"] and "/OCProperties" in pdf.Root:
        states = _group_state(pdf)
        _clean_content_scopes(pdf, states, clear_semantics=False)
        discard(pdf.Root, "/OCProperties")
        # Remove off-layer review annotations, and keep the visible layer's
        # graphics and annotations in the ordinary page content.
        for page in pdf.pages:
            if "/Annots" in page.obj:
                visible = [item for item in page.obj["/Annots"] if (
                    "/OC" not in item or str(item.get("/Subtype")) == "/Widget" or _visible(item["/OC"], states))]
                page.obj["/Annots"] = pk.Array(visible)
        for obj in dictionaries(pdf):
            discard(obj, "/OC")
            properties = obj.get("/Properties")
            if isinstance(properties, pk.Dictionary):
                for key, value in list(properties.items()):
                    if isinstance(value, pk.Dictionary) and str(value.get("/Type")) in ("/OCG", "/OCMD"):
                        discard(properties, key)
        pdf.remove_unreferenced_resources()
    erased = _erase_invisible_text(pdf) if options["RmHiddenText"] else 0
    if options["RmOverlappingObjects"]:
        _check_overlapping_content(pdf, probe)
    if options["RmBookmarks"]:
        discard(pdf.Root, "/Outlines")
    if options["RmFormFields"]:
        discard(pdf.Root, "/AcroForm")
    if options["RmMetadata"]:
        discard(pdf.trailer, "/Info")
    if options["RmAttachments"]:
        Sanitizer().remove_attachments().apply(pdf)
        discard(pdf.Root, "/Collection")
    if options["RmLinksActionsJS"]:
        Sanitizer().remove_javascript().remove_external_access().apply(pdf)
    if any(original_annotations):
        for page in pdf.pages:
            keep = []
            for item in page.obj.get("/Annots", []):
                subtype = str(item.get("/Subtype"))
                if (options["RmAnnots"] and subtype not in ("/Widget", "/Link")
                        or options["RmFormFields"] and subtype == "/Widget"
                        or options["RmAttachments"] and subtype == "/FileAttachment"
                        or options["RmLinksActionsJS"] and subtype == "/Link"):
                    continue
                keep.append(item)
            if "/Annots" in page.obj:
                page.obj["/Annots"] = pk.Array(keep)
    for obj in dictionaries(pdf):
        if options["RmMetadata"]:
            discard(obj, "/Metadata")
        if options["RmAttachments"]:
            discard(obj, "/AF", "/EF")
        if options["RmLinksActionsJS"]:
            discard(obj, "/AA", "/OpenAction", "/JavaScript", "/JS", "/CO")
            action = obj.get("/A")
            if isinstance(action, pk.Dictionary) and "/S" in action:
                discard(obj, "/A")
        if options["RmSearchIndex"]:
            discard(obj, "/SearchIndex", "/FullTextIndex")
            pieces = obj.get("/PieceInfo")
            if isinstance(pieces, pk.Dictionary):
                discard(pieces, "/Search", "/SearchIndex", "/FullTextIndex")
    if (any(original_annotations) or cropped or options["RmHiddenLayers"]) and "/StructTreeRoot" in pdf.Root:
        from .redaction_structure import prune_structure

        prune_structure(pdf)
    return {"selected": sorted(key for key, value in options.items() if value),
            "cropped_pages": cropped, "invisible_text_operations_removed": erased,
            "overlap_candidates": 0 if options["RmOverlappingObjects"] else None}
