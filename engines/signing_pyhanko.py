"""Incremental PAdES signatures and independent per-field verification."""

from __future__ import annotations

import asyncio
import hashlib
import shutil
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from pyhanko.keys import load_certs_from_pemder
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields, signers, timestamps, validation
from pyhanko.sign.diff_analysis import DEFAULT_DIFF_POLICY, DiffResult
from pyhanko.sign.validation.dss import DocumentSecurityStore
from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature
from pyhanko.sign.validation.status import SignatureCoverageLevel
from pyhanko_certvalidator import ValidationContext
from pypdf import PdfReader

from core.session import DocumentSession, file_identity
from .page_model import form_features


_COVERED = {SignatureCoverageLevel.ENTIRE_FILE, SignatureCoverageLevel.ENTIRE_REVISION}
_DOCMDP = {"NO_CHANGES": fields.MDPPerm.NO_CHANGES, "FILL_FORMS": fields.MDPPerm.FILL_FORMS,
           "ANNOTATIONS": fields.MDPPerm.ANNOTATE}
_DOCMDP_NAMES = {permission: name for name, permission in _DOCMDP.items()}


def _visual_stamp(field) -> bool:
    for widget in [field, *(ref.get_object() for ref in field.get("/Kids", []))]:
        rectangle = widget.get("/Rect")
        appearance = widget.get("/AP")
        if rectangle and appearance and len(rectangle) == 4 and float(rectangle[2]) > float(rectangle[0]) and float(rectangle[3]) > float(rectangle[1]):
            flags = int(widget.get("/F", 0))
            if not flags & (1 | 2 | 32) and appearance.get("/N") is not None:
                return True
    return False


async def _verify(reader, file_size, context, timestamp_context, dss_state) -> list[dict]:
    reports = []
    for name, value, reference in fields.enumerate_sig_fields(reader):
        if value is None:
            reports.append({"field": name, "status": "unsigned"})
            continue
        entry = {"field": name, "status": "invalid", "intact": False,
                 "cryptographic_signature_valid": False, "covers_whole_document": False,
                 "covers_signed_revision": False, "docmdp_ok": None, "fieldmdp_ok": None,
                 "certificate_chain_valid": False, "visual_stamp_present": False}
        try:
            signature = EmbeddedPdfSignature(reader, reference.get_object(), name)
            pair = list(signature.byte_range)
            entry.update(byte_range=pair, subfilter=str(signature.sig_object.get("/SubFilter")),
                         signed_revision=signature.signed_revision, visual_stamp_present=_visual_stamp(signature.sig_field))
            if len(pair) != 4 or pair[0] != 0 or not 0 < pair[1] < pair[2] or pair[3] <= 0 or pair[2] + pair[3] > file_size:
                raise ValueError("Invalid byte range")
            if signature.sig_object_type == "/DocTimeStamp":
                status = await validation.async_validate_pdf_timestamp(signature, validation_context=timestamp_context)
            else:
                status = await validation.async_validate_pdf_signature(
                    signature, signer_validation_context=context, ts_validation_context=timestamp_context,
                    key_usage_settings=validation.KeyUsageConstraints(key_usage={"digital_signature", "non_repudiation"}),
                )
            coverage = status.coverage
            diff = status.diff_result
            field_policy = signature.fieldmdp
            field_diff = diff
            if field_policy is not None and coverage == SignatureCoverageLevel.ENTIRE_REVISION and not isinstance(diff, DiffResult):
                # A locked value can make the policy verdict suspicious.
                # Classify form changes separately to report which lock failed.
                field_diff = DEFAULT_DIFF_POLICY.review_file(reader, signature.signed_revision)
            changed_fields = sorted(field_diff.changed_form_fields) if isinstance(field_diff, DiffResult) else []
            fieldmdp_ok = None
            if field_policy is not None:
                if coverage == SignatureCoverageLevel.ENTIRE_FILE or isinstance(field_diff, DiffResult):
                    fieldmdp_ok = not any(field_policy.is_locked(field) for field in changed_fields)
            cryptographic = status.intact and status.valid and coverage in _COVERED
            timestamp = getattr(status, "timestamp_validity", None)
            acceptable = cryptographic and status.docmdp_ok is True and fieldmdp_ok is not False
            entry.update(status=("valid" if status.trusted else "untrusted") if acceptable else "invalid",
                         intact=bool(status.intact), cms_valid=bool(status.valid),
                         cryptographic_signature_valid=bool(cryptographic),
                         covers_whole_document=coverage == SignatureCoverageLevel.ENTIRE_FILE,
                         covers_signed_revision=coverage in _COVERED, coverage=coverage.name if coverage else None,
                         document_timestamp=signature.sig_object_type == "/DocTimeStamp",
                         docmdp=_DOCMDP_NAMES.get(signature.docmdp_level),
                         docmdp_ok=status.docmdp_ok, fieldmdp_ok=fieldmdp_ok,
                         fieldmdp=field_policy.action.name if field_policy is not None else None,
                         modification_level=diff.modification_level.name if isinstance(diff, DiffResult) else
                         "SUSPICIOUS" if diff is not None else "NOT_CLASSIFIED",
                         changed_form_fields=changed_fields, certificate_chain_valid=bool(status.trusted),
                         certificate_sha256=hashlib.sha256(signature.signer_cert.dump()).hexdigest(),
                         trust_problem=status.trust_problem_indic.name if status.trust_problem_indic is not None else None,
                         revocation=("revoked" if status.revocation_details is not None else
                                     "embedded_evidence_available" if dss_state["ocsps"] or dss_state["crls"] else
                                     "no_embedded_evidence"),
                         signature_timestamp={"intact": bool(timestamp.intact), "valid": bool(timestamp.valid),
                                              "trusted": bool(timestamp.trusted),
                                              "time": timestamp.timestamp.isoformat()} if timestamp is not None else None)
        except Exception:
            # Keep malformed data isolated to this signature field. Never copy
            # certificate parser output or raw signature bytes into a receipt.
            entry["error"] = "SIGNATURE_VALIDATION_FAILED"
        reports.append(entry)
    return reports


def verify_signatures(source: Path, *, trust_roots: Sequence[Path] = (), trust_kind: str = "explicit",
                      validation_time: datetime | None = None, tsa_trust_roots: Sequence[Path] = (),
                      dss_validator: Callable[[Path], str] | None = None) -> dict:
    """Verify with caller-selected roots and without fetching certificate data."""
    moment = validation_time or datetime.now(timezone.utc)
    if moment.utcoffset() is None or trust_kind not in ("explicit", "test"):
        raise ValueError("Use a timezone-aware validation time and explicit or test trust policy")
    roots = list(load_certs_from_pemder([str(path) for path in trust_roots]))
    tsa_roots = list(load_certs_from_pemder([str(path) for path in tsa_trust_roots]))
    dss_state = {"status": "absent", "certificates": 0, "ocsps": 0, "crls": 0, "vri_entries": 0}
    before = file_identity(source)
    with source.open("rb") as stream:
        reader = PdfFileReader(stream, strict=True)
        if reader.encrypted:
            raise ValueError("Unlock the PDF before signature verification")
        options = {"trust_roots": roots, "moment": moment, "allow_fetching": False}
        tsa_options = {**options, "trust_roots": tsa_roots or roots}
        context = ValidationContext(**options)
        tsa_context = ValidationContext(**tsa_options)
        if "/DSS" in reader.root:
            try:
                dss = DocumentSecurityStore.read_dss(reader)
                dss_state.update(status="present", certificates=len(dss.certs), ocsps=len(dss.ocsps),
                                 crls=len(dss.crls), vri_entries=len(dss.vri_entries))
                context = dss.as_validation_context(options)
                tsa_context = dss.as_validation_context(tsa_options)
            except Exception:
                dss_state["status"] = "unusable"
        reports = asyncio.run(_verify(reader, before.size, context, tsa_context, dss_state))
        revisions = reader.total_revisions
    external = "not_configured"
    if dss_validator is not None:
        external = dss_validator(source)
        if external not in ("passed", "failed", "indeterminate"):
            raise ValueError("Unrecognized external DSS validator status")
    if file_identity(source) != before:
        raise ValueError("SOURCE_CHANGED_DURING_SIGNATURE_VERIFICATION")
    root_digests = [hashlib.sha256(root.dump()).hexdigest() for root in roots]
    tsa_digests = [hashlib.sha256(root.dump()).hexdigest() for root in tsa_roots] or root_digests
    signed = [entry for entry in reports if entry["status"] != "unsigned"]
    return {"file_sha256": before.sha256, "revision_count": revisions, "signatures": reports,
            "signature_count": len(signed), "all_signed_fields_valid": bool(signed) and all(r["status"] == "valid" for r in signed),
            "trust": {"kind": trust_kind if roots else "no_trust_roots", "root_sha256": root_digests,
                      "tsa_root_sha256": tsa_digests, "validation_time": moment.isoformat(), "network_fetch": False},
            "ltv": {**dss_state, "historical_validation": "not_performed"},
            "external_esig_dss": external}


def _signer(pfx, certificate, private_key, passphrase, chain, external_signer):
    if sum((pfx is not None, certificate is not None or private_key is not None, external_signer is not None)) != 1:
        raise ValueError("Choose one signing identity: PKCS#12, PEM pair, or an external signer")
    if external_signer is not None:
        return external_signer
    ca_files = [str(path) for path in chain]
    if pfx is not None:
        result = signers.SimpleSigner.load_pkcs12(str(pfx), passphrase=passphrase, ca_chain_files=ca_files)
    elif certificate is not None and private_key is not None:
        result = signers.SimpleSigner.load(str(private_key), str(certificate), key_passphrase=passphrase,
                                           ca_chain_files=ca_files)
    else:
        raise ValueError("Supply both the PEM signing certificate and private key")
    if result is None:
        raise ValueError("SIGNER_IDENTITY_UNAVAILABLE")
    return result


def _has_original_prefix(source: Path, candidate: Path) -> bool:
    with source.open("rb") as original, candidate.open("rb") as signed:
        for block in iter(lambda: original.read(1024 * 1024), b""):
            if block != signed.read(len(block)):
                return False
        return bool(signed.read(1))


def sign_pdf(source: Path, output: Path, *, field_name: str = "Signature", pfx: Path | None = None,
             certificate: Path | None = None, private_key: Path | None = None, passphrase: bytes | None = None,
             chain: Sequence[Path] = (), trust_roots: Sequence[Path] = (), trust_kind: str = "explicit",
             docmdp: str | None = None, page: int = 1, stamp_box: tuple[int, int, int, int] | None = None,
             tsa_url: str | None = None, tsa_trust_roots: Sequence[Path] = (),
             external_signer: signers.Signer | None = None, timestamper=None) -> dict:
    """Sign a distinct copy and independently reopen it before publication."""
    if not field_name.strip() or page < 1 or (docmdp is not None and docmdp not in _DOCMDP):
        raise ValueError("Invalid signature field, page or DocMDP permission")
    if stamp_box is not None and (len(stamp_box) != 4 or stamp_box[0] >= stamp_box[2] or stamp_box[1] >= stamp_box[3]):
        raise ValueError("Use a nonempty signature rectangle in PDF user coordinates")
    if tsa_url is not None:
        url = urlsplit(tsa_url)
        if timestamper is not None or url.scheme not in ("https", "http") or not url.hostname or url.username or url.password:
            raise ValueError("Supply a plain HTTP(S) TSA URL or a timestamp provider")
        timestamper = timestamps.HTTPTimeStamper(tsa_url, https=url.scheme == "https", timeout=20)

    signer = _signer(pfx, certificate, private_key, passphrase, chain, external_signer)
    with DocumentSession(source, output) as session:
        staged_source = session.staged_path
        features = PdfReader(staged_source)
        if features.is_encrypted:
            raise ValueError("Unlock the PDF before signing")
        if form_features(features)["xfa"]:
            raise ValueError("XFA_DOCUMENT_PROTECTED")
        if page > len(features.pages):
            raise ValueError("Signature page is out of bounds")
        signed_path = staged_source.with_suffix(".signed.pdf")
        with staged_source.open("rb") as original, signed_path.open("xb") as candidate:
            writer = IncrementalPdfFileWriter(original, strict=True)
            before_revisions = writer.prev.total_revisions
            existing = list(fields.enumerate_sig_fields(writer.prev, with_name=field_name))
            if existing and stamp_box is not None:
                raise ValueError("Place the visual stamp when creating a new signature field")
            permission = _DOCMDP[docmdp] if docmdp else fields.MDPPerm.FILL_FORMS
            metadata = signers.PdfSignatureMetadata(field_name=field_name, md_algorithm="sha256",
                                                    subfilter=fields.SigSeedSubFilter.PADES, certify=docmdp is not None,
                                                    docmdp_permissions=permission)
            new_field = fields.SigFieldSpec(field_name, on_page=page - 1, box=stamp_box) if not existing else None
            pdf_signer = signers.PdfSigner(metadata, signer, timestamper=timestamper, new_field_spec=new_field)
            pdf_signer.sign_pdf(writer, existing_fields_only=bool(existing), output=candidate)
        if not _has_original_prefix(staged_source, signed_path):
            raise ValueError("SIGNING_INCREMENTAL_PREFIX_FAILED")
        shutil.copyfile(signed_path, staged_source)
        evidence = {}

        def verify(path):
            result = verify_signatures(path, trust_roots=trust_roots, trust_kind=trust_kind, tsa_trust_roots=tsa_trust_roots)
            current = next((entry for entry in result["signatures"] if entry["field"] == field_name), None)
            all_integral = all(entry.get("cryptographic_signature_valid") and entry.get("docmdp_ok") is True
                               and entry.get("fieldmdp_ok") is not False
                               for entry in result["signatures"] if entry["status"] != "unsigned")
            timestamp = current.get("signature_timestamp") if current else None
            if (not current or not all_integral or not current["covers_whole_document"]
                    or result["revision_count"] != before_revisions + 1
                    or (trust_roots and not current["certificate_chain_valid"])
                    or (stamp_box is not None and not current["visual_stamp_present"])
                    or (timestamper is not None and not (timestamp and timestamp["intact"] and timestamp["valid"]))):
                raise ValueError("SIGNATURE_READBACK_FAILED")
            evidence.update(verification=result, visual_stamp_present=current["visual_stamp_present"],
                            cryptographic_signature_valid=True, pades_profile="B-T" if timestamper is not None else "B-B")

        path = session.commit(verify)
    return {"file_path": str(path), "field": field_name, "incremental_prefix_equal": True, **evidence}
