"""Readback-verified encryption, associated files, and default layer visibility."""

from __future__ import annotations

import hashlib
import io
import mimetypes
import re
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import pikepdf

from core.session import DocumentSession, file_identity
from .page_model import guard_rewrite
from .pdf_geometry import open_pdfium


RELATIONSHIPS = ("Source", "Data", "Alternative", "Supplement", "Unspecified")


def _pdfa_claim(pdf) -> dict | None:
    if "/Metadata" not in pdf.Root:
        return None
    with pdf.open_metadata(set_pikepdf_as_editor=False, update_docinfo=False) as metadata:
        part = metadata.get("pdfaid:part")
        return {"part": str(part), "conformance": str(metadata.get("pdfaid:conformance", ""))} if part else None


def aes256_settings(pdf, *, user_password, owner_password, permissions):
    if (not owner_password or owner_password == user_password
            or any("\x00" in value or len(value.encode("utf-8")) > 127 for value in (user_password, owner_password))):
        raise ValueError("Use a distinct nonempty owner password and passwords within the PDF byte limit")
    settings = permissions or {}
    if set(settings) - set(pikepdf.Permissions._fields) or any(type(value) is not bool for value in settings.values()):
        raise ValueError("Invalid PDF permission settings")
    expected = pikepdf.Permissions(**settings)
    if expected.print_highres and not expected.print_lowres:
        raise ValueError("High-resolution printing requires low-resolution printing permission")
    if _pdfa_claim(pdf) is not None:
        raise ValueError("PDF_A_ENCRYPTION_PROHIBITED")
    encryption = pikepdf.Encryption(owner=owner_password, user=user_password, R=6, aes=True,
                                    metadata=True, allow=expected)
    return encryption, expected


def verify_aes256(path, *, user_password, owner_password, expected, count, linearize):
    with pikepdf.Pdf.open(path, password=user_password, attempt_recovery=False) as user:
        valid = user.check_linearization(stream=io.StringIO()) if user.is_linearized else False
        info = user.encryption
        if (not user.user_password_matched or user.owner_password_matched or len(user.pages) != count
                or info.R != 6 or info.bits != 256 or info.stream_method.name != "aesv3"
                or info.string_method.name != "aesv3" or user.allow != expected
                or user.is_linearized != linearize or (linearize and not valid)):
            raise ValueError("ENCRYPTION_READBACK_FAILED")
        evidence = {"page_count": count, "encryption": "AES-256", "revision": info.R,
                    "permissions": user.allow._asdict(), "permissions_mask": info.P,
                    "linearized": user.is_linearized, "linearization_valid": valid}
    with pikepdf.Pdf.open(path, password=owner_password, attempt_recovery=False) as owner:
        if not owner.owner_password_matched:
            raise ValueError("OWNER_PASSWORD_READBACK_FAILED")
    return evidence


def encrypt_and_linearize(source: Path, output: Path, *, user_password: str, owner_password: str,
                          permissions: dict[str, bool] | None = None, linearize: bool = True,
                          source_password: str | None = None) -> dict:
    """Save an R6 AES-256 copy and verify both credentials and permission bits."""
    with DocumentSession(source, output) as session:
        guard_rewrite(session.staged_path, password=source_password)
        with pikepdf.Pdf.open(session.staged_path, password=source_password or "",
                              allow_overwriting_input=True, attempt_recovery=False) as pdf:
            encryption, expected = aes256_settings(pdf, user_password=user_password, owner_password=owner_password,
                                                   permissions=permissions)
            count = len(pdf.pages)
            pdf.save(session.staged_path, linearize=linearize, min_version="1.7", encryption=encryption)
        evidence = {}

        def verify(path):
            evidence.update(verify_aes256(path, user_password=user_password, owner_password=owner_password,
                                         expected=expected, count=count, linearize=linearize))

        path = session.commit(verify)
    return {"file_path": str(path), **evidence}


def _attachment_rows(pdf) -> list[dict]:
    associations = {obj.objgen for obj in pdf.Root.get("/AF", []) if obj.is_indirect}
    rows = []
    for name, spec in sorted(pdf.attachments.items()):
        item = spec.obj
        data = spec.get_file().read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        embedded = item["/EF"].get("/UF", item["/EF"].get("/F"))
        declared = re.fullmatch(r"SHA-256: ([a-f0-9]{64})", str(item.get("/Desc", "")))
        rows.append({"name": name, "size": len(data), "sha256": digest,
                     "declared_sha256": declared[1] if declared else None,
                     "sha256_matches": digest == declared[1] if declared else None,
                     "relationship": str(item.get("/AFRelationship", "")).removeprefix("/") or None,
                     "mime_type": str(embedded.get("/Subtype", "")).removeprefix("/") or None,
                     "associated": item.objgen in associations})
    return rows


def list_attachments(source: Path, *, password: str | None = None) -> list[dict]:
    with pikepdf.Pdf.open(source, password=password or "", attempt_recovery=False) as pdf:
        return _attachment_rows(pdf)


def embed_attachment(source: Path, output: Path, attachment: Path, *, relationship: str,
                     name: str | None = None, mime_type: str | None = None,
                     validate_pdfa: bool = False) -> dict:
    """Associate original bytes with the catalog, then reopen and hash them."""
    if relationship not in RELATIONSHIPS:
        raise ValueError("Choose a PDF/A-3 AFRelationship value")
    name = attachment.name if name is None else name
    if not name.strip() or name in (".", "..") or any(c in name for c in "/\\:\x00"):
        raise ValueError("Use a plain attachment filename")
    mime_type = mime_type or mimetypes.guess_type(name)[0] or "application/octet-stream"
    if not re.fullmatch(r"[\w.!#$&^+-]+/[\w.!#$&^+-]+", mime_type, re.ASCII):
        raise ValueError("Invalid attachment MIME type")
    original = file_identity(attachment)
    data = attachment.read_bytes()
    if hashlib.sha256(data).hexdigest() != original.sha256 or file_identity(attachment) != original:
        raise ValueError("ATTACHMENT_SOURCE_CHANGED")
    mod_date = datetime.fromtimestamp(original.mtime_ns / 1e9, timezone.utc).strftime("D:%Y%m%d%H%M%SZ")

    with DocumentSession(source, output) as session:
        guard_rewrite(session.staged_path)
        with pikepdf.Pdf.open(session.staged_path, allow_overwriting_input=True, attempt_recovery=False) as pdf:
            claim = _pdfa_claim(pdf)
            if claim is not None and claim["part"] != "3":
                raise ValueError("Use a PDF/A-3 source for archival attachments")
            if validate_pdfa and (not claim or claim["conformance"].lower() not in ("a", "b", "u")):
                raise ValueError("A declared PDF/A-3 variant is required for validation")
            if name in pdf.attachments:
                raise ValueError("ATTACHMENT_ALREADY_EXISTS")
            spec = pikepdf.AttachedFileSpec(
                pdf, data, filename=name, mime_type=mime_type, mod_date=mod_date,
                description=f"SHA-256: {original.sha256}", relationship=pikepdf.Name("/" + relationship),
            )
            pdf.attachments[name] = spec
            pdf.save(session.staged_path, min_version="1.7", fix_metadata_version=False)
        evidence = {"pdfa_claim": claim, "pdfa_conformance": "not_validated"}

        def verify(path):
            row = next((entry for entry in list_attachments(path) if entry["name"] == name), None)
            if (row is None or not row["associated"] or not row["sha256_matches"]
                    or row["sha256"] != original.sha256 or row["mime_type"] != mime_type
                    or row["relationship"] != relationship):
                raise ValueError("ATTACHMENT_READBACK_FAILED")
            evidence["attachment"] = row
            if validate_pdfa:
                from .preflight_router import PreflightRouter
                report = PreflightRouter().check_only(path, "PDF/A-3" + claim["conformance"])
                if report["compliant"] is not True:
                    raise ValueError("PDF_A_CONFORMANCE_FAILED")
                evidence["pdfa_conformance"] = "verified"

        path = session.commit(verify)
    return {"file_path": str(path), **evidence}


def _ocg_rows(pdf) -> list[dict]:
    properties = pdf.Root.get("/OCProperties")
    if properties is None:
        return []
    default = properties.get("/D", pikepdf.Dictionary())
    base = str(default.get("/BaseState", "/ON"))
    on = {entry.objgen for entry in default.get("/ON", [])}
    off = {entry.objgen for entry in default.get("/OFF", [])}
    return [{"layer": index, "name": str(group.get("/Name", "")),
             "visible": True if group.objgen in on else False if group.objgen in off else base != "/OFF",
             "locked": any(entry.objgen == group.objgen for entry in default.get("/Locked", []))}
            for index, group in enumerate(properties.get("/OCGs", []), 1)]


def list_ocg_layers(source: Path, *, password: str | None = None) -> list[dict]:
    with pikepdf.Pdf.open(source, password=password or "", attempt_recovery=False) as pdf:
        return _ocg_rows(pdf)


def apply_ocg_visibility(pdf, layer, visible):
    before = _ocg_rows(pdf)
    if not 1 <= layer <= len(before):
        raise ValueError("Unknown optional content group index")
    previous = before[layer - 1]
    if previous["locked"] and previous["visible"] != visible:
        raise ValueError("OCG_LOCKED")
    properties = pdf.Root["/OCProperties"]
    group = properties["/OCGs"][layer - 1]
    if "/D" not in properties:
        properties["/D"] = pikepdf.Dictionary()
    default = properties["/D"]
    for key, selected in (("/ON", visible), ("/OFF", not visible)):
        entries = [item for item in default.get(key, []) if item.objgen != group.objgen]
        default[key] = pikepdf.Array(entries + ([group] if selected else []))
    usage = group.get("/Usage")
    if usage is not None and "/View" in usage:
        usage["/View"]["/ViewState"] = pikepdf.Name("/ON" if visible else "/OFF")
    before[layer - 1] = {**previous, "visible": visible}
    return before


def _render_digests(path: Path) -> list[str]:
    with open_pdfium(path) as pdf:
        result = []
        for index in range(len(pdf)):
            with closing(pdf[index]) as page, closing(page.render(scale=2, draw_annots=False)) as bitmap:
                result.append(hashlib.sha256(bitmap.to_pil().tobytes()).hexdigest())
        return result


def set_ocg_visibility(source: Path, output: Path, *, layer: int, visible: bool, verify_render: bool = False) -> dict:
    with DocumentSession(source, output) as session:
        guard_rewrite(session.staged_path)
        before_render = _render_digests(session.staged_path) if verify_render else None
        with pikepdf.Pdf.open(session.staged_path, allow_overwriting_input=True, attempt_recovery=False) as pdf:
            expected = apply_ocg_visibility(pdf, layer, visible)
            pdf.save(session.staged_path, fix_metadata_version=False)
        evidence = {"render_verified": False, "changed_pages": []}

        def verify(path):
            if list_ocg_layers(path) != expected:
                raise ValueError("OCG_READBACK_FAILED")
            if before_render is not None:
                after = _render_digests(path)
                if len(after) != len(before_render):
                    raise ValueError("OCG_PAGE_COUNT_CHANGED")
                evidence.update(render_verified=True,
                                changed_pages=[index for index, (a, b) in enumerate(zip(before_render, after), 1) if a != b])

        path = session.commit(verify)
    return {"file_path": str(path), "layer": layer, "visible": visible, **evidence}
