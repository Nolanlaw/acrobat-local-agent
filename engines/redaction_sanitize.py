"""Remove hidden PDF data before editing page content."""

from __future__ import annotations

import io
import zipfile

import pikepdf as pk
from pikepdf.sanitize import Sanitizer

from .redaction_content import ContentRedactionError, instruction, intersects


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


def _clean_content_scopes(pdf, states):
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
                    if op == "BDC" and isinstance(operands[1], pk.Dictionary):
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
