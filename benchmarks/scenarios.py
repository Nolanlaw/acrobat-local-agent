"""Question fixtures, production drivers, and independent readback checks."""

import asyncio
from contextlib import contextmanager
import io
from unittest.mock import patch

from asn1crypto import keys, x509 as asn1_x509
from cryptography.hazmat.primitives import serialization
from mcp import ClientSession
from PIL import ImageChops
import pikepdf as pk
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign.fields import FieldMDPAction, FieldMDPSpec, SigFieldSpec, append_signature_field
from pyhanko.sign.timestamps import DummyTimeStamper
from pypdf import PdfReader

from bridge import native_api_pipe as pipe
from core.controller_auth import ControllerAuthorization
from core.handoff import validate_handoff
from core.phase1_runtime import Phase1Runtime
from core.session import DocumentSession, file_identity
from core.wal import OperationLedger
from engines.accessibility import audit_accessibility
from engines.archival_security import embed_attachment, encrypt_and_linearize, list_attachments, set_ocg_visibility
from engines.conversion_optimize import convert_pdf, optimize_pdf
from engines.forms_full import export_form_xfdf, read_form_xfdf
from engines.pdf_compare import compare_pdfs, render_page
from engines.pdf_pipeline import HANDOFF_FILENAME, PdfOpPlan, execute_plan
from engines.preflight_router import PreflightError, PreflightRouter, preflight_fix_operation, route_standard
from engines.redaction_forensics import RedactionError, Region, redact_and_sanitize, verify_redaction_zero_residue
from engines.redaction_sanitize import HIDDEN_INFO_OPTIONS
from engines.sequ_allowlist import compile_sequ, execute_sequ
from engines.signing_pyhanko import sign_pdf, verify_signatures
from tests.mcp_stdio import ROOT, acrobat_stdio
from tests.phase1_fixtures import certificate_files, make_layers, page_with_content, simple_pdf, update_page_contents
from tests.phase23_fixtures import (
    ACCESSIBILITY_DEFECTS, ACCESSIBILITY_FIX, CONVERSION_TEXT, SEQU_FIXTURES, defective_tagged_pdf, loopback_exchange,
    multipage_pdf, read_export,
)
from tests.test_phase1_mcp_surface import invoke
from tests.test_phase1_redaction_forensics import (
    ANCHOR, RECT, REMOVABLE, RESIDUE_CASES, SECRET, add_widget, attach, image_data, image_stream, residue_fixture, xmp,
)


class CheckFailed(AssertionError):
    """A benchmark invariant with a fixed, report-safe description."""


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


@contextmanager
def rejects(kind, code):
    try:
        yield
    except kind as error:
        require(code in str(error), "Expected rejection was replaced by a different error")
    else:
        raise CheckFailed("Expected rejection did not occur")


@contextmanager
def runtime(trial):
    manager = Phase1Runtime(OperationLedger(trial.root / "jobs.sqlite"))
    try:
        yield manager
    finally:
        manager.close()


def apply(trial, source, name, *steps, **kwargs):
    output = trial.root / name
    with runtime(trial) as manager:
        receipt = execute_plan(source, output, PdfOpPlan.model_validate({"steps": steps}), runtime=manager, **kwargs)
    require(receipt["state"] == "published", "Plan did not publish")
    return output, receipt


def redact_text(trial):
    """Remove text operators and retain the public anchor."""
    source = trial.watch(simple_pdf(trial.root / "input.pdf", ANCHOR + REMOVABLE))
    output = trial.root / "redacted.pdf"
    receipt = redact_and_sanitize(source, output, keywords=[SECRET])
    verified = verify_redaction_zero_residue(output, source=source, keywords=[SECRET])
    observed = PdfReader(output).pages[0].extract_text().strip()
    trial.observe(SECRET, receipt, verified, output.read_bytes(), observed)
    require(verified["findings"] == [] and observed == "PUBLIC ANCHOR", "Text or anchor readback differs")
    require(receipt["outside_region_text_and_pixels_unchanged"], "Pixels outside the redaction changed")
    return {"independent_findings": len(verified["findings"])}


def redact_raster(trial):
    """Remove the source raster rather than overlaying an intact scan."""
    source, output = trial.root / "input.pdf", trial.root / "redacted.pdf"
    with pk.Pdf.new() as pdf:
        page = page_with_content(pdf, ANCHOR + b"q 300 0 0 80 24 244 cm /Scan Do Q")
        with image_data() as image:
            page.Resources.XObject = pk.Dictionary(Scan=image_stream(pdf, image))
        pdf.save(source)
    trial.watch(source)
    receipt = redact_and_sanitize(source, output, regions=[Region(1, RECT)])
    trial.observe(SECRET, receipt, output.read_bytes(), PdfReader(output).pages[0].extract_text())
    with pk.Pdf.open(output) as pdf:
        require(all(str(obj.get("/Subtype")) != "/Image" for obj in pdf.objects if isinstance(obj, pk.Stream)),
                "Source scan can still be recovered")
    require(receipt["black_coverage"][0]["black_fraction"] == 1
            and receipt["outside_region_text_and_pixels_unchanged"], "Redaction or outside pixel readback failed")
    return {"black_coverage": receipt["black_coverage"][0]["black_fraction"]}


def cleanup_selectors(trial):
    """Exercise eleven hidden-information selectors and fail closed on overlap."""
    source = trial.root / "hidden.pdf"
    with pk.Pdf.new() as pdf:
        page = page_with_content(pdf, ANCHOR + b"""
            BT /F1 12 Tf 20 160 Td 3 Tr (INVISIBLE-FIXTURE) Tj ET
            /OC /Hidden BDC BT /F1 12 Tf 20 200 Td (OFF-LAYER-FIXTURE) Tj ET EMC
            BT /F1 12 Tf 372 275 Td (EDGE) Tj ET
        """)
        page.obj.CropBox = pk.Array([0, 0, 350, 360])
        page.Resources.Properties = make_layers(pdf)
        add_widget(pdf, page, name="fixture-field", value=SECRET, rect=(20, 100, 150, 124))
        page.obj.Annots.append(pdf.make_indirect(pk.Dictionary(Subtype=pk.Name.Text, Rect=pk.Array([170, 90, 185, 110]))))
        attach(pdf, "fixture.txt", SECRET.encode(), "text/plain")
        with pdf.open_outline() as outline:
            outline.root = [pk.OutlineItem("Fixture", 0)]
        pdf.docinfo.Author = SECRET
        xmp(pdf)
        pdf.Root.SearchIndex = pk.Dictionary()
        pdf.Root.OpenAction = pk.Dictionary(S=pk.Name.JavaScript, JS=pk.String(""))
        pdf.save(source, fix_metadata_version=False)
    trial.watch(source)
    require(len(HIDDEN_INFO_OPTIONS) == 11, "Selector contract changed")
    selectors = dict.fromkeys(HIDDEN_INFO_OPTIONS, True)
    result, receipt = apply(trial, source, "sanitized.pdf", {"op": "sanitize", "selectors": selectors})
    observed = PdfReader(result).pages[0].extract_text().strip()
    trial.observe(SECRET, receipt, result.read_bytes(), observed)
    clean = receipt["evidence"]["result"]["steps"][0]
    require(set(clean["selected"]) == set(selectors) and clean["cropped_pages"] == [1]
            and clean["invisible_text_operations_removed"] > 0 and clean["overlap_candidates"] == 0,
            "Expected selector evidence is missing")
    with pk.Pdf.open(result) as pdf:
        require(not (set(pdf.Root.keys()) & {"/AcroForm", "/OCProperties", "/SearchIndex", "/OpenAction",
                                             "/Outlines", "/Metadata"})
                and "/Info" not in pdf.trailer and not pdf.attachments and not pdf.pages[0].obj.get("/Annots"),
                "Hidden catalog objects remain")
    require(observed == "PUBLIC ANCHOR", "Hidden or cropped text remains")
    overlap = trial.watch(simple_pdf(trial.root / "overlap.pdf", b"10 10 40 40 re f 20 20 40 40 re f"))
    with rejects(ValueError, "SANITIZE_OVERLAPPING_OBJECTS_REQUIRES_NATIVE"):
        apply(trial, overlap, "overlap-result.pdf", {"op": "sanitize", "selectors": selectors})
    require(not (trial.root / "overlap-result.pdf").exists(), "Ambiguous overlap was published")
    return {"selectors": len(clean["selected"]), "overlap": "native_required"}


def reject_residues(trial):
    """Reject all seven planted residue classes, each for the expected reason."""
    categories = []
    for index, category in RESIDUE_CASES.items():
        sample = trial.watch(residue_fixture(trial.root / f"residue-{index}.pdf", index))
        try:
            verify_redaction_zero_residue(sample, keywords=[SECRET], regions=[Region(1, RECT)])
        except RedactionError as error:
            trial.observe(SECRET, error.receipt, str(error))
            require(error.code == "REDACTION_RESIDUE_DETECTED", "Detector did not report residue")
            require(category in {item["category"] for item in error.receipt["findings"]},
                    "Detector reported a different residue class")
            categories.append(category)
        else:
            raise CheckFailed("A planted residue reached the clean verdict")
    return {"rejected": len(categories), "categories": categories}


def private_receipts(trial):
    """Keep the confidential marker out of successful and rejected stdio responses and WAL."""
    source = trial.watch(simple_pdf(trial.root / "input.pdf", ANCHOR + REMOVABLE))
    output = trial.root / "result.pdf"

    async def exchange():
        async with acrobat_stdio(trial.root) as (read, write):
            async with ClientSession(read, write) as session, asyncio.timeout(40):
                await session.initialize()
                invalid = await session.call_tool("pdf_redact_and_sanitize", {"params": {
                    "file_path": str(source), "output_path": str(output), "keywords": [{"invalid": SECRET}],
                }})
                trial.observe(SECRET, invalid.model_dump(mode="json", by_alias=True))
                require(invalid.is_error and not output.exists(), "Invalid request reached publication")
                result = await invoke(session, "pdf_redact_and_sanitize",
                                      file_path=str(source), output_path=str(output), job_id="receipt", keywords=[SECRET])
                job = await invoke(session, "pdf_job_status", job_id="receipt")
                trial.observe(SECRET, result, job)
                require(result["code"] == "REDACTION_ZERO_RESIDUE" and job["state"] == "published",
                        "Redaction did not reach a verified publication")

    asyncio.run(exchange())
    ledger_surfaces = [path.read_bytes() for path in sorted(trial.root.glob("jobs.sqlite*")) if path.is_file()]
    require(bool(ledger_surfaces), "The job ledger was not observed")
    trial.observe(SECRET, *ledger_surfaces, (trial.root / "mcp-stderr.txt").read_bytes(), output.read_bytes())
    require(PdfReader(output).pages[0].extract_text().strip() == "PUBLIC ANCHOR", "Published redaction differs")
    return {"transport": "stdio", "ledger_files_checked": len(ledger_surfaces)}


def signing_material(trial):
    certs = certificate_files(trial.root)
    roots = [certs["root"]]
    return certs, {"pfx": certs["pfx"], "passphrase": b"fixture-passphrase", "trust_roots": roots, "trust_kind": "test"}


def pades_bb(trial):
    """Create and independently verify a PAdES B-B certification signature."""
    source = trial.watch(simple_pdf(trial.root / "input.pdf"))
    _, signing = signing_material(trial)
    output = trial.root / "signed.pdf"
    result = sign_pdf(source, output, field_name="Certification", docmdp="NO_CHANGES", stamp_box=(32, 75, 265, 120),
                      **signing)
    check = verify_signatures(output, trust_roots=signing["trust_roots"], trust_kind="test")
    signature, = check["signatures"]
    require(result["pades_profile"] == "B-B" and result["visual_stamp_present"] and check["all_signed_fields_valid"],
            "B-B certificate or visual stamp did not verify")
    require(signature["subfilter"] == "/ETSI.CAdES.detached" and signature["covers_whole_document"]
            and signature["docmdp_ok"] and output.read_bytes().startswith(source.read_bytes()),
            "B-B byte coverage or DocMDP changed")
    return {"pades": "B-B", "trust": "test_root", "external_esig_dss": check["external_esig_dss"]}


def pades_bt(trial):
    """Append a B-T approval and verify both signing revisions and an offline RFC 3161 timestamp."""
    source = trial.watch(simple_pdf(trial.root / "input.pdf"))
    certs, signing = signing_material(trial)
    certified = trial.root / "certified.pdf"
    sign_pdf(source, certified, field_name="Certification", docmdp="FILL_FORMS", **signing)
    trial.watch(certified)
    cert = asn1_x509.Certificate.load(certs["tsa_cert"].public_bytes(serialization.Encoding.DER))
    key = keys.PrivateKeyInfo.load(certs["tsa_key"].private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    output = trial.root / "timestamped.pdf"
    receipt = sign_pdf(certified, output, field_name="Approval", timestamper=DummyTimeStamper(cert, key),
                       tsa_trust_roots=signing["trust_roots"], **signing)
    check = verify_signatures(output, trust_roots=signing["trust_roots"], tsa_trust_roots=signing["trust_roots"])
    first, last = check["signatures"]
    timestamp = last["signature_timestamp"]
    require(receipt["pades_profile"] == "B-T" and check["all_signed_fields_valid"] and check["revision_count"] == 3,
            "The layered signing revisions did not verify")
    require(first["covers_signed_revision"] and not first["covers_whole_document"] and last["covers_whole_document"]
            and all(timestamp[k] for k in ("intact", "valid", "trusted")), "Timestamp or revision coverage differs")
    return {"pades": "B-T", "revisions": check["revision_count"], "tsa": "ephemeral_offline_fixture"}


def signature_changes(trial):
    """Detect byte-level, incremental content and locked-field signature changes."""
    source = trial.watch(simple_pdf(trial.root / "input.pdf"))
    _, signing = signing_material(trial)
    roots = signing["trust_roots"]
    signed = trial.root / "signed.pdf"
    sign_pdf(source, signed, docmdp="NO_CHANGES", **signing)
    trial.watch(signed)
    require(verify_signatures(signed, trust_roots=roots)["all_signed_fields_valid"], "Control signature failed")
    data = signed.read_bytes()
    require(data.count(b"PHASE BASELINE") == 1, "Single-byte control fixture differs")
    changed = trial.root / "byte.pdf"
    changed.write_bytes(data.replace(b"PHASE BASELINE", b"PHASE XASELINE"))
    changed_audit = verify_signatures(changed, trust_roots=roots)
    require(not changed_audit["all_signed_fields_valid"] and not changed_audit["signatures"][0]["intact"],
            "Single-byte change passed")
    incremental = trial.root / "incremental.pdf"
    update_page_contents(signed, incremental, b"BT /F1 16 Tf 24 290 Td (UPDATED TEST CONTENT) Tj ET")
    check = verify_signatures(incremental, trust_roots=roots)
    item, = check["signatures"]
    require(not check["all_signed_fields_valid"] and item["intact"] and not item["docmdp_ok"]
            and item["covers_signed_revision"] and not item["covers_whole_document"], "Incremental change passed")

    form_pdf = trial.root / "form.pdf"
    with pk.Pdf.open(source) as pdf:
        add_widget(pdf, pdf.pages[0], name="LockedValue", value="Original", rect=(36, 50, 180, 70))
        pdf.save(form_pdf)
    prepared = trial.root / "prepared.pdf"
    with form_pdf.open("rb") as stream, prepared.open("wb") as target:
        writer = IncrementalPdfFileWriter(stream)
        append_signature_field(writer, SigFieldSpec(
            "LockedFieldSignature", field_mdp_spec=FieldMDPSpec(FieldMDPAction.INCLUDE, ["LockedValue"]),
        ))
        writer.write(target)
    trial.watch(prepared)
    locked = trial.root / "locked.pdf"
    sign_pdf(prepared, locked, field_name="LockedFieldSignature", docmdp="ANNOTATIONS", **signing)
    trial.watch(locked)
    require(verify_signatures(locked, trust_roots=roots)["all_signed_fields_valid"], "FieldMDP control failed")
    locked_change = trial.root / "locked-change.pdf"
    with locked.open("rb") as stream, locked_change.open("wb") as target:
        writer = IncrementalPdfFileWriter(stream)
        field = writer.root["/AcroForm"]["/Fields"].raw_get(0)
        field.get_object()[generic.pdf_name("/V")] = generic.TextStringObject("Changed")
        writer.mark_update(field)
        writer.write(target)
    check = verify_signatures(locked_change, trust_roots=roots)
    item, = check["signatures"]
    require(not check["all_signed_fields_valid"] and item["intact"] and not item["fieldmdp_ok"]
            and item["changed_form_fields"] == ["LockedValue"], "Locked field change passed")
    return {"detected": 3}


def aes_pdf(trial):
    """Verify AES-256 permissions and linearization after reopening with both passwords."""
    source = trial.watch(simple_pdf(trial.root / "input.pdf"))
    output = trial.root / "encrypted.pdf"
    user, owner = "synthetic-user-AES", "synthetic-owner-AES"
    report = encrypt_and_linearize(source, output, user_password=user, owner_password=owner,
                                   permissions={"extract": False, "modify_annotation": False})
    trial.observe(user, report, output.read_bytes())
    trial.observe(owner, report, output.read_bytes())
    with rejects(pk.PasswordError, ""):
        with pk.Pdf.open(output, password="wrong"):
            pass
    with pk.Pdf.open(output, password=user) as pdf:
        require(pdf.user_password_matched and pdf.encryption.bits == 256 and pdf.encryption.R == 6
                and pdf.encryption.stream_method.name == "aesv3" and not pdf.allow.extract
                and not pdf.allow.modify_annotation and pdf.check_linearization(stream=io.StringIO()),
                "User permissions, encryption, or linearization differs")
    with pk.Pdf.open(output, password=owner) as pdf:
        require(pdf.owner_password_matched, "Owner password did not match")
    return {"cipher": "AES-256", "linearization_verified": True}


def pdfa_attachment(trial):
    """Reopen a PDF/A-3 claim and verify associated-file bytes and relationship."""
    source, data = trial.root / "archive.pdf", trial.root / "data.txt"
    with pk.Pdf.new() as pdf:
        page_with_content(pdf, b"")
        with pdf.open_metadata(set_pikepdf_as_editor=False, update_docinfo=False) as meta:
            meta["pdfaid:part"] = "3"
            meta["pdfaid:conformance"] = "B"
        pdf.save(source, min_version="1.7", fix_metadata_version=False)
    trial.watch(source)
    data.write_bytes(b"Associated fixture bytes\r\n")
    trial.watch(data)
    output = trial.root / "archive-with-data.pdf"
    receipt = embed_attachment(source, output, data, relationship="Data")
    item, = list_attachments(output)
    with pk.Pdf.open(output) as pdf:
        af, = pdf.Root.AF
        require(str(af.AFRelationship) == "/Data" and pdf.attachments[data.name].get_file().read_bytes() == data.read_bytes()
                and item["sha256"] == file_identity(data).sha256 and item["associated"], "Associated-file readback differs")
    require(receipt["pdfa_claim"] == {"part": "3", "conformance": "B"}
            and receipt["pdfa_conformance"] == "not_validated", "The structure report overstates PDF/A validation")
    return {"pdfa_claim": "PDF/A-3b", "conformance": receipt["pdfa_conformance"]}


def fixture_form(trial):
    source = trial.watch(simple_pdf(trial.root / "blank.pdf"))
    converted, _ = apply(trial, source, "interactive.pdf", {"op": "forms", "edit": {"create": [
        {"kind": "text", "name": "code", "rect": [24, 242, 150, 264], "value": "0009"},
        {"kind": "checkbox", "name": "approved", "rect": [24, 190, 44, 210], "value": True},
        {"kind": "radio_group", "name": "region", "radio_options": [
            {"rect": [24, 152, 44, 172], "export_value": "Road"},
            {"rect": [64, 152, 84, 172], "export_value": "Rail"}], "value": "Rail"},
        {"kind": "combobox", "name": "division", "rect": [175, 242, 310, 264], "editable": True,
         "options": ["001", "002"], "value": "0003"},
        {"kind": "listbox", "name": "districts", "rect": [175, 140, 310, 210], "multi_select": True,
         "options": ["01", "02", "03"], "value": ["01", "03"]},
        {"kind": "button", "name": "button", "rect": [175, 98, 240, 122], "caption": "Submit"},
        {"kind": "signature_field", "name": "unsigned", "rect": [175, 54, 320, 82]},
    ]}})
    return trial.watch(converted)


def control_types(trial):
    """Reopen six AcroForm control kinds and one unsigned signature widget."""
    source = fixture_form(trial)
    reader = PdfReader(source)
    fields = reader.get_fields()
    observed = {key: (v.get("/FT"), v.get("/V")) for key, v in fields.items()}
    require(observed == {
        "code": ("/Tx", "0009"), "approved": ("/Btn", "/Yes"), "region": ("/Btn", "/Rail"),
        "division": ("/Ch", "0003"), "districts": ("/Ch", ["01", "03"]),
        "button": ("/Btn", None), "unsigned": ("/Sig", None),
    }, "AcroForm types or values differ")
    with pk.Pdf.open(source) as pdf:
        widgets = list(pdf.pages[0].obj.Annots)
        require(len(widgets) == 8 and all("/N" in w.AP for w in widgets), "Widget appearances are missing")
    return {"control_kinds": 6, "signature_fields": 1, "widgets": 8}


def xfdf_roundtrip(trial):
    """Round-trip XFDF including leading zeros, the button states and multiple choices."""
    populated = fixture_form(trial)
    xfdf = trial.root / "form.xfdf"
    with pk.Pdf.open(populated) as pdf:
        xfdf.write_bytes(export_form_xfdf(pdf))
    trial.watch(xfdf)
    fields = read_form_xfdf(xfdf)
    require(fields == {"code": "0009", "approved": "Yes", "region": "Rail",
                       "division": "0003", "districts": ["01", "03"]}, "XFDF coerced an exported value")
    differing, _ = apply(trial, populated, "changed.pdf", {"op": "forms", "edit": {"values": {
        "code": "42", "approved": False, "region": "Road", "division": "002", "districts": ["02"],
    }}})
    trial.watch(differing)
    reproduced, _ = apply(trial, differing, "imported.pdf",
                          {"op": "forms", "edit": {"xfdf_input": str(xfdf)}})
    expected = {key: v.get("/V") for key, v in PdfReader(populated).get_fields().items()}
    actual = {key: v.get("/V") for key, v in PdfReader(reproduced).get_fields().items()}
    require(actual == expected and len(expected) == 7, "XFDF import changed form values")
    return {"exported_values": len(fields), "reopened_fields": len(actual)}


def flatten_form(trial):
    """Flatten appearances into page content and reopen with no remaining interactive fields."""
    source = fixture_form(trial)
    flattened, receipt = apply(trial, source, "flattened.pdf", {"op": "forms", "edit": {"flatten": True}})
    reader = PdfReader(flattened)
    page, = reader.pages
    text = page.extract_text()
    repainted = receipt["evidence"]["result"]["steps"][0]["flattened"]["appearances_painted"]
    require(not reader.get_fields() and not page.get("/Annots") and repainted == 8
            and all(value in text for value in ("PHASE BASELINE", "0009", "0003", "Submit")),
            "Flattened appearances or field removal differ")
    return {"appearances_painted": repainted}


def protect_xfa(trial):
    """Block rewriting an XFA source before it can be published."""
    source = trial.root / "xfa.pdf"
    with pk.Pdf.new() as pdf:
        page_with_content(pdf, b"")
        pdf.Root.AcroForm = pk.Dictionary(Fields=pk.Array(), XFA=pdf.make_stream(b"<xfa/>"))
        pdf.save(source)
    trial.watch(source)
    with rejects(ValueError, "XFA_DOCUMENT_PROTECTED"):
        apply(trial, source, "blocked.pdf", {"op": "forms", "edit": {"flatten": True}}, handoff=True)
    require(not (trial.root / "blocked.pdf").exists() and not (trial.root / HANDOFF_FILENAME).exists(),
            "A prohibited XFA plan published files")
    return {"result": "XFA_DOCUMENT_PROTECTED"}


def review_decoration(trial):
    """Reopen annotations, a watermark, and both repeating page decorations."""
    source = trial.watch(multipage_pdf(trial.root / "input.pdf"))
    output, _ = apply(trial, source, "decorated.pdf",
        {"op": "annotations", "edit": {"create": [
            {"kind": "Highlight", "name": "highlight", "rect": [24, 282, 165, 306], "contents": "Review"},
            {"kind": "Text", "name": "note", "page": 2, "rect": [25, 70, 45, 90], "contents": "Fixture note"},
        ]}},
        {"op": "watermark", "decoration": {"text": "REVIEW {page}", "angle": 18, "opacity": 0.5}},
        {"op": "header_footer", "header": {"text": "Header {page}"},
         "footer": {"text": "Footer {page} of {total_pages}"}},
    )
    with pk.Pdf.open(output) as pdf:
        notes = [(str(item.NM), str(item.Subtype), bool(item.AP.N))
                 for page in pdf.pages for item in page.obj.Annots]
        require(notes == [("highlight", "/Highlight", True), ("note", "/Text", True)], "Annotations were not preserved")
    for number, page in enumerate(PdfReader(output).pages, 1):
        require(all(s in page.extract_text() for s in (f"Header {number}", f"Footer {number} of 2", f"REVIEW {number}")),
                "Watermark or repeating decoration is missing")
    return {"annotated_pages": 2}


class CheckAdapter:
    """Record disposal and mode at the Acrobat boundary without claiming Acrobat conformance."""

    def __init__(self):
        self.calls = []

    def preflight_check(self, path, profile, *, installed, bOmitFixups, fingerprint=None):
        self.calls.append(("check", path, profile, installed, bOmitFixups, fingerprint))
        return {"errors": 1, "fixed": 0, "dirty_before": False, "dirty_after": False}

    def preflight_fix(self, path, profile, *, bOmitFixups):
        self.calls.append(("fix", path, profile, bOmitFixups))
        simple_pdf(path, b"BT /F1 16 Tf 24 290 Td (STAGED FIXTURE) Tj ET")
        return {"fixed": 1, "dirty_after": True}


def preflight_routing(trial):
    """Route PDF/X exclusively to Acrobat and handle an absent veraPDF CLI without a verdict."""
    source = trial.watch(simple_pdf(trial.root / "input.pdf"))
    adapter = CheckAdapter()
    router = PreflightRouter(acrobat=adapter, verapdf=trial.root / "unavailable-verapdf.exe")
    with patch("engines.preflight_router.find_verapdf", side_effect=CheckFailed("PDF/X probed veraPDF")):
        output = router.check_only(source, "PDF/X-4:2008")
    require(output["engine"] == "acrobat_preflight" and output["bOmitFixups"] is True
            and output["compliant"] is False and adapter.calls == [("check", source, "PDF/X-4:2008", False, True, None)],
            "PDF/X read-only route differs")
    require(route_standard("PDF/A-3b").engine == "verapdf" and route_standard("PDF/UA-1").profile == "ua1",
            "veraPDF profile routing differs")
    try:
        router.check_only(source, "PDF/A-3b")
    except PreflightError as error:
        require(error.code == "VALIDATOR_NOT_INSTALLED", "Missing validator has a wrong status")
    else:
        raise CheckFailed("Absent validator yielded a PDF/A verdict")
    return {"pdf_x_engine": "acrobat_adapter_fixture", "pdf_a_validator": "VALIDATOR_NOT_INSTALLED"}


def preflight_write_copy(trial):
    """Only a controller-approved copy reaches the Preflight fix adapter."""
    source = trial.watch(simple_pdf(trial.root / "original.pdf"))
    staged = trial.root / "staged.pdf"
    staged.write_bytes(source.read_bytes())
    auth = ControllerAuthorization(trial.root / "controller.sqlite")
    adapter = CheckAdapter()
    router = PreflightRouter(acrobat=adapter)
    binding = {"job_id": "benchmark-fix", "input_sha256": file_identity(source).sha256, "staged_target": staged,
               "allowed_op": preflight_fix_operation("PDF/X-4:2008", "Fixture fix")}
    grant = auth.issue(**binding)
    result = router.fix_on_copy(source, "PDF/X-4:2008", profile_name="Fixture fix", staged_target=staged,
                                job_id=binding["job_id"], token=grant, authorization=auth)
    trial.observe(grant, result, (trial.root / "controller.sqlite").read_bytes())
    require(result["bOmitFixups"] is False and adapter.calls == [("fix", staged, "Fixture fix", False)]
            and PdfReader(staged).pages[0].extract_text().strip() == "STAGED FIXTURE", "Fix did not target the staged copy")
    return {"mode": "fix_on_copy", "adapter": "fixture"}


def sequ_workflow(trial):
    """Compile a known workflow, execute it and report blocked steps before publishing."""
    source = trial.watch(simple_pdf(trial.root / "input.pdf"))
    unknown = compile_sequ(SEQU_FIXTURES / "prompt-and-unknown.sequ",
                           overrides={2: {"decoration": {"text": "Fixture watermark"}}})
    blocked_output = trial.root / "blocked.pdf"
    with runtime(trial) as manager:
        blocked = execute_sequ(unknown, source, blocked_output, runtime=manager)
    by_id = {row["step_id"]: row["status"] for row in blocked["blocked"]}
    require(not blocked["ready"] and not blocked_output.exists() and by_id == {
        "COMP:AddWatermark": "requires_user_prompt", "ExecuteJavaScript": "unsupported_step",
        "Scan:OPT": "unsupported_options", "CALS:Preflight": "native_required",
    }, "Unknown, prompted or native-only .sequ step was not reported")
    known = compile_sequ(ROOT / "examples/metadata-and-save.sequ")
    output = trial.root / "compiled.pdf"
    with runtime(trial) as manager:
        receipt = execute_sequ(known, source, output, runtime=manager, job_id="known-sequence")
    require(receipt["job"]["state"] == "published" and PdfReader(output).metadata.title == "Agent action smoke result",
            "Known .sequ output did not verify")
    return {"blocked_steps": len(by_id), "known_executed": True}


def conversion_matrix(trial):
    """Convert PDF to editable Office formats and PNG, then reimport the rendered image."""
    source = trial.watch(multipage_pdf(trial.root / "input.pdf"))
    expected = {
        "docx": CONVERSION_TEXT, "xlsx": (("Page 1", CONVERSION_TEXT[0], "s"), ("Page 2", CONVERSION_TEXT[1], "s")),
        "pptx": ((CONVERSION_TEXT[0],), (CONVERSION_TEXT[1],)), "png": ("PNG", (420, 360), (0, 255)),
    }
    for target, contents in expected.items():
        output = trial.root / f"export.{target}"
        params = {"page": 1, "dpi": 72} if target == "png" else {}
        receipt = convert_pdf(source, output, target=target, **params)
        require(receipt["sha256"] == file_identity(output).sha256 and contents == read_export(output, target),
                "Export bytes or independently reopened content differs")
    raster = trial.watch(trial.root / "export.png")
    pdf_path = trial.root / "image.pdf"
    convert_pdf(raster, pdf_path, target="pdf")
    page, = PdfReader(pdf_path).pages
    require((page.mediabox.width, page.mediabox.height) == (315, 270) and len(page.images) == 1
            and page.images[0].image.size == (420, 360), "Reimported image PDF geometry differs")
    return {"exports_reopened": sorted(expected), "image_to_pdf": True}


def optimize_copy(trial):
    """Optimize a copy and independently reopen the linearization and both text pages."""
    source = trial.watch(multipage_pdf(trial.root / "input.pdf"))
    output = trial.root / "optimized.pdf"
    result = optimize_pdf(source, output)
    with pk.Pdf.open(output) as pdf:
        require(pdf.is_linearized and pdf.check_linearization(stream=io.StringIO()), "Linearization did not verify")
    require(tuple(page.extract_text().strip() for page in PdfReader(output).pages) == CONVERSION_TEXT
            and result["bytes_after"] == output.stat().st_size and result["bytes_before"] == source.stat().st_size,
            "Optimized PDF contents or byte counts differ")
    return {"linearized": result["linearized"], "bytes_saved": result["bytes_saved"]}


def pdf_ua_checks(trial):
    """Detect PDF/UA defects, repair author-supplied fields and retain pending human checks."""
    source = trial.watch(defective_tagged_pdf(trial.root / "tagged.pdf"))
    router = PreflightRouter(verapdf=trial.root / "unavailable-verapdf.exe")
    audit = audit_accessibility(source, router=router)
    require({row["code"] for row in audit["issues"]} == ACCESSIBILITY_DEFECTS, "Expected tag or metadata defect was missed")
    output, _ = apply(trial, source, "repaired.pdf", {"op": "accessibility_fix", "fix": ACCESSIBILITY_FIX})
    fixed = audit_accessibility(output, router=router)
    checklist = fixed["matterhorn"]["manual_checks"]
    require(not fixed["issues"] and fixed["tag_count"] == audit["tag_count"]
            and fixed["validator"]["compliant"] is None and fixed["validator"]["code"] == "VALIDATOR_NOT_INSTALLED"
            and len(checklist) == 9 and all(row["status"] == "pending" for row in checklist),
            "PDF/UA repair, validator state or Matterhorn checks differ")
    return {"local_defects_repaired": len(ACCESSIBILITY_DEFECTS), "manual_checks_pending": len(checklist),
            "external_validator": "not_installed_in_fixture"}


def blueprint_layers(trial):
    """Toggle a blueprint layer and verify the change in the saved raster."""
    source = trial.root / "blueprint.pdf"
    with pk.Pdf.new() as pdf:
        page = page_with_content(pdf, ANCHOR + b"/OC /Visible BDC 0.1 0.3 0.7 rg 32 200 210 62 re f EMC")
        page.Resources.Properties = make_layers(pdf)
        pdf.save(source)
    trial.watch(source)
    output = trial.root / "layer-off.pdf"
    result = set_ocg_visibility(source, output, layer=1, visible=False, verify_render=True)
    with pk.Pdf.open(output) as pdf, render_page(source, 0, 1) as a, render_page(output, 0, 1) as b:
        require(str(pdf.Root.OCProperties.D.OFF[-1].Name) == "Visible blueprint"
                and ImageChops.difference(a, b).getbbox() is not None
                and a.getpixel((60, 125)) != b.getpixel((60, 125)), "Blueprint visibility did not alter its rendered region")
    require(result["changed_pages"] == [1], "Blueprint page change receipt differs")
    return {"changed_pages": 1}


def compare_channels(trial):
    """Detect independent text, raster and structural changes between two PDFs."""
    left = trial.watch(simple_pdf(trial.root / "before.pdf", b"BT /F1 16 Tf 24 290 Td (OLD TEXT) Tj ET"))
    right = simple_pdf(trial.root / "after.pdf", b"BT /F1 16 Tf 24 290 Td (NEW TEXT) Tj ET")
    with pk.Pdf.open(right, allow_overwriting_input=True) as pdf:
        pdf.docinfo.Title = "New title"
        pdf.save(right)
    trial.watch(right)
    difference = compare_pdfs(left, right, dpi=96)
    page, = difference["pages"]
    require("metadata" in difference["structure"] and "OLD TEXT" in page["text_diff"] and "NEW TEXT" in page["text_diff"]
            and page["pixels"]["changed_pixels"] > 0 and page["pixels"]["heat_regions"], "A compare channel missed its change")
    identical, = compare_pdfs(left, left, dpi=96)["pages"]
    require(identical["text_equal"] and identical["pixels"]["changed_pixels"] == 0, "An identical PDF was flagged")
    return {"channels": ["text", "pixels", "structure"]}


def plan_transaction(trial):
    """Publish one verified multi-step copy and handoff, then test replay and rollback."""
    source = trial.watch(multipage_pdf(trial.root / "input.pdf"))
    output = trial.root / "transaction.pdf"
    plan = PdfOpPlan.model_validate({"steps": [
        {"op": "reorder", "pages": [2, 1]}, {"op": "rotate", "degrees": 90, "pages": [1]},
        {"op": "metadata", "values": {"title": "Transaction fixture"}}, {"op": "optimize"},
    ]})
    with runtime(trial) as manager, patch.object(
            DocumentSession, "__enter__", autospec=True, side_effect=DocumentSession.__enter__) as sessions:
        first = execute_plan(source, output, plan, runtime=manager, job_id="transaction", handoff=True)
        replay = execute_plan(source, output, plan, runtime=manager, job_id="transaction", handoff=True)
        require(first == replay and sessions.call_count == 1 and first["state"] == "published",
                "Plan copied the input more than once or replayed differently")
    manifest = trial.root / HANDOFF_FILENAME
    require(validate_handoff(manifest) == first["handoff"], "Handoff artifact identity differs")
    reader = PdfReader(output)
    require(reader.metadata.title == "Transaction fixture" and reader.pages[0].rotation == 90
            and tuple(p.extract_text().strip() for p in reader.pages) == CONVERSION_TEXT[::-1],
            "Plan output changes were not composed")
    with rejects(ValueError, "UNKNOWN_FORM_FIELD"):
        apply(trial, source, "failed.pdf", {"op": "metadata", "values": {"title": "Rollback"}},
              {"op": "forms", "edit": {"values": {"absent": "fixture"}}}, job_id="rollback")
    require(not (trial.root / "failed.pdf").exists() and validate_handoff(manifest) == first["handoff"],
            "A failed plan changed public artifacts")
    return {"sessions_staged": 1, "manifest_verified": True, "replay_verified": True, "rollback_verified": True}


def native_degradation(trial):
    """.api coordinator reports Reader, Protected Mode and Certified Only through a local fixture."""
    source = trial.watch(simple_pdf(trial.root / "input.pdf"))

    def response(data):
        magic, version, query, opcode, request_id, argument = pipe.REQUEST.unpack(data)
        require((magic, version, query, opcode, argument) == (b"AAP1", 1, 0, 1, 0), "Invalid status request")
        return pipe.REPLY.pack(magic, version, 5, opcode, request_id, 0, pipe.HOST_PROTECTED)

    protected = pipe.NativeConnector(policy=pipe.HostPolicy,
        exchange=lambda data, timeout: loopback_exchange(data, timeout, respond=response))
    result = protected.status()
    require(result["code"] == "PROTECTED_MODE_POLICY_DENIED" and result["fallback_safe"], "Protected Mode degraded unsafely")
    def unexpected_exchange(*_):
        raise CheckFailed("Reader contacted broker")

    reader = pipe.NativeConnector(policy=lambda: pipe.HostPolicy(product="Reader"), exchange=unexpected_exchange)
    require(reader.status()["code"] == "READER_PLUGIN_REJECTED", "Reader unexpectedly accepted the plug-in")

    def missing(*_):
        raise pipe.PipeError("NATIVE_PIPE_UNAVAILABLE")

    certified = pipe.NativeConnector(policy=lambda: pipe.HostPolicy(certified_only=True), exchange=missing)
    output = trial.root / "fallback.txt"
    receipt = convert_pdf(source, output, target="txt", engine="prefer_native",
                          connector=certified, native_spool=trial.root / "spool")
    require(receipt["engine"] == "local" and receipt["native_fallback_reason"] == "CERTIFIED_PLUGINS_ONLY"
            and output.read_text(encoding="utf-8").strip() == "PHASE BASELINE", "Certified policy fallback did not verify")
    return {"transport": "Windows Named Pipe fixture", "supported_fallbacks": 3}


QUESTIONS = tuple(
    (f"Q{index:02}", group, scenario)
    for index, (group, scenario) in enumerate((
        ("redaction", redact_text), ("redaction", redact_raster), ("redaction", cleanup_selectors),
        ("redaction", reject_residues), ("redaction", private_receipts),
        ("signing_and_archival", pades_bb), ("signing_and_archival", pades_bt),
        ("signing_and_archival", signature_changes), ("signing_and_archival", aes_pdf), ("signing_and_archival", pdfa_attachment),
        ("forms_and_review", control_types), ("forms_and_review", xfdf_roundtrip), ("forms_and_review", flatten_form),
        ("forms_and_review", protect_xfa), ("forms_and_review", review_decoration),
        ("preflight_actions_conversion", preflight_routing), ("preflight_actions_conversion", preflight_write_copy),
        ("preflight_actions_conversion", sequ_workflow), ("preflight_actions_conversion", conversion_matrix),
        ("preflight_actions_conversion", optimize_copy),
        ("accessibility_engineering_native", pdf_ua_checks), ("accessibility_engineering_native", blueprint_layers),
        ("accessibility_engineering_native", compare_channels), ("accessibility_engineering_native", plan_transaction),
        ("accessibility_engineering_native", native_degradation),
    ), 1)
)

DOMAINS = {
    "legal_redaction_and_sanitization": [f"Q{i:02}" for i in range(1, 6)],
    "digital_signatures": ["Q06", "Q07", "Q08"],
    "encryption_and_archival": ["Q09", "Q10"],
    "forms": ["Q11", "Q12", "Q13", "Q14"],
    "annotations_and_page_decoration": ["Q15"],
    "preflight_and_action_wizard": ["Q16", "Q17", "Q18"],
    "document_conversion_and_optimization": ["Q19", "Q20"],
    "accessibility": ["Q21"],
    "engineering_and_native_workflows": ["Q22", "Q23", "Q24", "Q25"],
}
