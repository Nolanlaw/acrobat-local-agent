import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree
from zipfile import ZipFile

import pikepdf as pk
from pypdf import PdfReader

from core import phase23_mcp
from core.handoff import validate_handoff
from core.phase1_runtime import Phase1Runtime
from core.session import DocumentSession, file_identity
from core.wal import OperationLedger
from engines.accessibility import AccessibilityFix, audit_accessibility, fix_accessibility
from engines.conversion_optimize import convert_pdf, optimize_pdf
from engines.pdf_pipeline import HANDOFF_FILENAME, PdfOpPlan
from engines.preflight_router import PreflightRouter
from engines.signing_pyhanko import sign_pdf, verify_signatures
from tests.phase1_fixtures import certificate_files
from tests.phase23_fixtures import (
    ACCESSIBILITY_DEFECTS, ACCESSIBILITY_FIX, CONVERSION_TEXT, defective_tagged_pdf, multipage_pdf, read_export,
)


class ConversionAccessibilityPipelineTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory(prefix="acrobat-convert-a11y-")
        self.addCleanup(workspace.cleanup)
        self.directory = Path(workspace.name)
        self.source = multipage_pdf(self.directory / "source.pdf")
        self.original = file_identity(self.source)

    def test_page_exports_reopen_with_office_and_image_libraries(self):
        expected = {
            "docx": CONVERSION_TEXT,
            "xlsx": (("Page 1", CONVERSION_TEXT[0], "s"), ("Page 2", CONVERSION_TEXT[1], "s")),
            "pptx": ((CONVERSION_TEXT[0],), (CONVERSION_TEXT[1],)),
            "png": ("PNG", (840, 720), (0, 255)),
        }
        for target, contents in expected.items():
            with self.subTest(target=target):
                path = self.directory / f"export.{target}"
                page = 2 if target == "png" else None
                receipt = convert_pdf(self.source, path, target=target, page=page, dpi=144)
                self.assertEqual(receipt["format"], target)
                self.assertEqual(receipt["pages"], [2] if target == "png" else [1, 2])
                self.assertEqual(receipt["sha256"], file_identity(path).sha256)
                self.assertEqual(read_export(path, target), contents)
                if target == "docx":
                    with ZipFile(path) as package:
                        document = ElementTree.fromstring(package.read("word/document.xml"))
                    word = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
                    self.assertEqual([b.get(word + "type") for b in document.iter(word + "br")], ["page"])
                self.assertEqual(file_identity(self.source), self.original)
        missing = self.directory / "no-page.png"
        with self.assertRaisesRegex(ValueError, "MULTIPAGE_IMAGE_EXPORT_REQUIRES_PAGE_OR_TIFF"):
            convert_pdf(self.source, missing, target="png")
        self.assertFalse(missing.exists())

    def test_image_round_trip_and_linearized_optimization(self):
        image = self.directory / "render.png"
        convert_pdf(self.source, image, target="png", page=1, dpi=72)
        image_copy = self.directory / "image.pdf"
        convert_pdf(image, image_copy, target="pdf")
        page, = PdfReader(image_copy).pages
        self.assertEqual((page.mediabox.width, page.mediabox.height), (315, 270))
        embedded, = page.images
        self.assertEqual(embedded.image.size, (420, 360))
        self.assertEqual(embedded.image.convert("L").getextrema(), (0, 255))

        linear = self.directory / "linear.pdf"
        receipt = optimize_pdf(self.source, linear)
        with pk.Pdf.open(linear) as reopened:
            self.assertTrue(receipt["linearized"] and reopened.is_linearized)
            self.assertTrue(reopened.check_linearization(stream=io.StringIO()))
        self.assertEqual(tuple(p.extract_text().strip() for p in PdfReader(linear).pages), CONVERSION_TEXT)
        self.assertEqual(receipt["bytes_after"], linear.stat().st_size)
        self.assertEqual(file_identity(self.source), self.original)

    def test_pdf_ua_defects_repairs_and_pending_human_checks(self):
        source = defective_tagged_pdf(self.directory / "tagged.pdf")
        original = file_identity(source)
        output = self.directory / "repaired.pdf"
        router = PreflightRouter(verapdf=self.directory / "missing-verapdf.exe")
        audit = audit_accessibility(source, router=router)
        self.assertEqual({item["code"] for item in audit["issues"]}, ACCESSIBILITY_DEFECTS)
        self.assertEqual(audit["tag_count"], 6)
        self.assertEqual(audit["validator"]["code"], "VALIDATOR_NOT_INSTALLED")
        self.assertIsNone(audit["validator"]["compliant"])
        with pk.Pdf.open(source) as pdf:
            fix_accessibility(pdf, AccessibilityFix.model_validate(ACCESSIBILITY_FIX))
            pdf.save(output)
        repaired = audit_accessibility(output, router=router)
        self.assertEqual(repaired["issues"], [])
        self.assertEqual(repaired["headings"], [{"tag": "1", "level": 1}, {"tag": "2", "level": 2}])
        self.assertEqual(repaired["figures"], [{"tag": "3", "has_alt": True}])
        with pk.Pdf.open(output) as pdf:
            cell = pdf.Root.StructTreeRoot.K[3].K.K
            self.assertEqual((str(cell.S), str(cell.A.Scope)), ("/TH", "/Column"))
            self.assertEqual(str(pdf.Root.Lang), "en-US")
        self.assertIsNone(repaired["validator"]["compliant"])
        checklist = repaired["matterhorn"]
        self.assertEqual(checklist["protocol"], "Matterhorn 1.1 (PDF/UA-1)")
        self.assertEqual({r["checkpoint"] for r in checklist["manual_checks"]},
                         {"01", "04", "08", "11-007", "13", "14", "15", "27", "28"})
        self.assertTrue(all(r["review"] and r["method"] and r["status"] == "pending" for r in checklist["manual_checks"]))
        self.assertEqual(file_identity(source), original)

    def test_pdf_apply_plan_uses_one_session_and_replays_handoff(self):
        runtime = Phase1Runtime(OperationLedger(self.directory / "jobs.sqlite"))
        self.addCleanup(runtime.close)
        output = self.directory / "result.pdf"
        params = phase23_mcp.PlanInput(
            file_path=str(self.source), output_path=str(output), handoff=True, job_id="multi-step",
            plan=PdfOpPlan.model_validate({"steps": [
                {"op": "reorder", "pages": [2, 1]}, {"op": "rotate", "pages": [1], "degrees": 90},
                {"op": "metadata", "values": {"title": "Review copy"}},
                {"op": "header_footer", "footer": {"text": "Proof {page} of {total_pages}"}},
                {"op": "optimize"},
            ]}),
        )
        with patch.object(phase23_mcp, "_runtime", return_value=runtime), \
             patch.object(DocumentSession, "__enter__", autospec=True, side_effect=DocumentSession.__enter__) as sessions:
            receipt = phase23_mcp.pdf_apply_plan(params)
            self.assertEqual(receipt, phase23_mcp.pdf_apply_plan(params))
        self.assertEqual(sessions.call_count, 1)
        self.assertEqual(receipt["state"], "published")
        result = receipt["evidence"]["result"]
        self.assertEqual([s["op"] for s in result["steps"]],
                         ["reorder", "rotate", "metadata", "header_footer", "optimize"])
        self.assertEqual(result["file_path"], str(output))
        self.assertEqual(result["pdfium_rendered_pages"], [1, 2])
        manifest = self.directory / HANDOFF_FILENAME
        self.assertEqual(validate_handoff(manifest), receipt["handoff"])
        artifact, = receipt["handoff"]["artifacts"]
        self.assertEqual((artifact["path"], artifact["sha256"]), (output.name, file_identity(output).sha256))
        reader = PdfReader(output)
        self.assertEqual(reader.metadata.title, "Review copy")
        self.assertEqual([page.rotation for page in reader.pages], [90, 0])
        for index, (page, original_text) in enumerate(zip(reader.pages, reversed(CONVERSION_TEXT)), 1):
            self.assertIn(original_text, page.extract_text())
            self.assertIn(f"Proof {index} of 2", page.extract_text())
        self.assertEqual(file_identity(self.source), self.original)

    def test_plan_step_failure_and_signed_input_publish_nothing(self):
        runtime = Phase1Runtime(OperationLedger(self.directory / "jobs.sqlite"))
        self.addCleanup(runtime.close)
        certs = certificate_files(self.directory)
        signed = self.directory / "signed.pdf"
        sign_pdf(self.source, signed, pfx=certs["pfx"], passphrase=b"fixture-passphrase",
                 trust_roots=[certs["root"]], trust_kind="test", docmdp="NO_CHANGES")
        signed_before = file_identity(signed)
        cases = [
            (self.source, "bad-step", [{"op": "metadata", "values": {"title": "Discard this"}},
                                       {"op": "forms", "edit": {"values": {"unknown": "value"}}}], "UNKNOWN_FORM_FIELD"),
            (signed, "signed-input", [{"op": "rotate", "degrees": 90}], "SIGNED_DOCUMENT_PROTECTED"),
        ]
        with patch.object(phase23_mcp, "_runtime", return_value=runtime):
            for source, job, steps, code in cases:
                with self.subTest(job=job):
                    output = self.directory / f"{job}.pdf"
                    params = phase23_mcp.PlanInput(file_path=str(source), output_path=str(output), handoff=True,
                                                  job_id=job, plan=PdfOpPlan.model_validate({"steps": steps}))
                    with self.assertRaisesRegex(phase23_mcp.Phase23ToolError, "^" + code + "$"):
                        phase23_mcp.pdf_apply_plan(params)
                    self.assertEqual(runtime.job_status(job)["state"], "failed")
                    self.assertFalse(output.exists())
                    self.assertFalse((self.directory / HANDOFF_FILENAME).exists())
        self.assertEqual(file_identity(self.source), self.original)
        self.assertEqual(file_identity(signed), signed_before)
        self.assertTrue(verify_signatures(signed, trust_roots=[certs["root"]])["all_signed_fields_valid"])
