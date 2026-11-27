import json
import tempfile
import unittest
from contextlib import closing, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pikepdf as pk
from pypdf import PdfReader

from acrobat_mcp import AssembleInput, acrobat_assemble_pdf
from core.controller_auth import AuthorizationError, ControllerAuthorization
from core.handoff import validate_handoff, write_handoff
from core.phase1_runtime import Phase1Runtime
from core.session import file_identity
from core.wal import OperationLedger
from engines.acrobat_preflight import AcrobatPreflight
from engines.forms_full import FormEdit, export_form_xfdf, read_form_xfdf
from engines.pdf_geometry import open_pdfium
from engines.pdf_pipeline import PdfOpPlan, execute_plan
from engines.redaction_forensics import RedactionError, Region, verify_redaction_zero_residue
from engines.signing_pyhanko import sign_pdf, verify_signatures
from tests.phase1_fixtures import certificate_files, simple_pdf, update_page_contents
from tests.phase23_fixtures import multipage_pdf
from tests.test_phase1_redaction_forensics import ANCHOR, BOX, RECT, RESIDUE_CASES, SECRET, residue_fixture


def labeled_pdf(path, texts, rules):
    multipage_pdf(path, texts)
    with pk.Pdf.open(path, allow_overwriting_input=True) as pdf:
        tree = pk.NumberTree.new(pdf)
        for index, style, prefix, start in rules:
            tree[index] = pk.Dictionary(S=pk.Name(style), P=pk.String(prefix), St=start)
        pdf.Root.PageLabels = tree.obj
        with pdf.open_outline() as outline:
            outline.root = [pk.OutlineItem(text, i) for i, text in enumerate(texts)]
        pdf.save(path)
    return path


def navigation(path):
    reader = PdfReader(path)
    texts = [page.extract_text().strip() for page in reader.pages]
    bookmarks = {item.title: reader.get_destination_page_number(item) + 1 for item in reader.outline}
    return list(zip(texts, reader.page_labels)), bookmarks


def page_state(path):
    page, = PdfReader(path).pages
    with open_pdfium(path) as pdf, closing(pdf[0]) as rendered, closing(rendered.render(scale=1)) as bitmap:
        return (list(page.mediabox), list(page.cropbox), page.rotation, page.extract_text(),
                rendered.get_size(), bitmap.to_pil().tobytes())


class MetamorphicTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="acrobat-metamorphic-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.runtime = Phase1Runtime(OperationLedger(self.root / "jobs.sqlite"))
        self.addCleanup(self.runtime.close)

    def apply(self, source, filename, *steps):
        output = self.root / filename
        plan = PdfOpPlan.model_validate({"steps": steps})
        receipt = execute_plan(source, output, plan, runtime=self.runtime)
        self.assertEqual(receipt["state"], "published")
        return output

    def test_merge_then_extract_preserves_bookmarks_and_physical_logical_page_mapping(self):
        a = labeled_pdf(self.root / "a.pdf", ("FRONT A", "CHAPTER A"), [(0, "/r", "front-", 9), (1, "/D", "A-", 4)])
        b = labeled_pdf(self.root / "b.pdf", ("BLUEPRINT B", "INDEX B"), [(0, "/D", "B-", 20)])
        original = [file_identity(p) for p in (a, b)]
        merged = self.root / "merged.pdf"
        args = AssembleInput(output_path=str(merged), preserve_bookmarks=True, sources=[
            {"file_path": str(a), "pages": [2, 1]}, {"file_path": str(b)},
        ])
        # Only the legacy IAC page-count prerequisite is stubbed. Its selected-page route writes the real PDF.
        fake_iac = SimpleNamespace(GetNumPages=lambda: 2)
        with patch("acrobat_mcp.com_scope", nullcontext), patch("acrobat_mcp.open_pdf", return_value=nullcontext(fake_iac)):
            self.assertEqual(acrobat_assemble_pdf(args)["bookmarks_preserved"], 4)
        self.assertEqual(navigation(merged), (
            [("CHAPTER A", "A-4"), ("FRONT A", "front-ix"), ("BLUEPRINT B", "B-20"), ("INDEX B", "B-21")],
            {"CHAPTER A": 1, "FRONT A": 2, "BLUEPRINT B": 3, "INDEX B": 4},
        ))
        a_split = self.apply(merged, "a-split.pdf", {"op": "extract", "pages": [2, 1]})
        b_split = self.apply(merged, "b-split.pdf", {"op": "extract", "pages": [3, 4]})
        self.assertEqual(navigation(a_split), navigation(a))
        self.assertEqual(navigation(b_split), navigation(b))
        self.assertEqual([file_identity(p) for p in (a, b)], original)

    def test_xfdf_export_import_preserves_all_field_values(self):
        source = simple_pdf(self.root / "blank.pdf")
        form = FormEdit.model_validate({"create": [
            {"kind": "text", "name": "account", "rect": [24, 242, 150, 264], "value": "0009"},
            {"kind": "text", "name": "remarks", "rect": [24, 184, 150, 224], "multiline": True,
             "richtext": True, "value": "First line\n第二行"},
            {"kind": "checkbox", "name": "approved", "rect": [24, 154, 44, 174], "value": True},
            {"kind": "radio_group", "name": "choice", "radio_options": [
                {"rect": [24, 124, 44, 144], "export_value": "A"},
                {"rect": [64, 124, 84, 144], "export_value": "B"}], "value": "B"},
            {"kind": "combobox", "name": "division", "rect": [175, 242, 310, 264], "editable": True,
             "options": ["001", "002"], "value": "0003"},
            {"kind": "listbox", "name": "regions", "rect": [175, 124, 310, 188], "multi_select": True,
             "options": ["01", "02", "03"], "value": ["01", "03"]},
            {"kind": "button", "name": "button", "rect": [175, 88, 240, 112], "caption": "Submit"},
            {"kind": "signature_field", "name": "unsigned", "rect": [175, 54, 320, 78]},
        ]})
        filled = self.apply(source, "filled.pdf", {"op": "forms", "edit": form.model_dump()})
        changed = self.apply(filled, "changed.pdf", {"op": "forms", "edit": {"values": {
            "account": "9999", "remarks": "Updated", "approved": False, "choice": "A",
            "division": "002", "regions": ["02", "03"],
        }}})
        xfdf = self.root / "fields.xfdf"
        with pk.Pdf.open(filled) as pdf:
            xfdf.write_bytes(export_form_xfdf(pdf))
        self.assertEqual(read_form_xfdf(xfdf), {"account": "0009", "remarks": "First line\n第二行",
            "approved": "Yes", "choice": "B", "division": "0003", "regions": ["01", "03"]})
        restored = self.apply(changed, "restored.pdf", {"op": "forms", "edit": {"xfdf_input": str(xfdf)}})

        def values(path):
            return {name: (field["/FT"], field.get("/V")) for name, field in PdfReader(path).get_fields().items()}

        self.assertEqual(len(values(filled)), 8)
        self.assertTrue(all(values(filled)[name] != values(changed)[name] for name in read_form_xfdf(xfdf)))
        self.assertEqual(values(restored), values(filled))

    def test_four_successive_quarter_turns_restore_geometry_text_and_pixels(self):
        source = simple_pdf(self.root / "original.pdf")
        with pk.Pdf.open(source, allow_overwriting_input=True) as pdf:
            pdf.pages[0].obj.CropBox = pk.Array([10, 20, 360, 340])
            pdf.save(source)
        original = file_identity(source)
        before = page_state(source)
        current = source
        for turn in range(1, 5):
            current = self.apply(current, f"rotate-{turn}.pdf", {"op": "rotate", "degrees": 90})
            observed = page_state(current)
            with self.subTest(turn=turn):
                self.assertEqual(observed[2], turn * 90 % 360)
                self.assertEqual(observed[3], before[3])
                self.assertEqual(observed[4], before[4][::-1] if turn % 2 else before[4])
        self.assertEqual(page_state(current), before)
        self.assertEqual(file_identity(source), original)


class ValidatorFaultInjectionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="acrobat-validator-")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def test_signature_validator_rejects_byte_and_incremental_changes(self):
        source = simple_pdf(self.root / "source.pdf")
        signed = self.root / "signed.pdf"
        certs = certificate_files(self.root)
        roots = [certs["root"]]
        sign_pdf(source, signed, pfx=certs["pfx"], passphrase=b"fixture-passphrase",
                 trust_roots=roots, trust_kind="test", docmdp="NO_CHANGES")
        original = signed.read_bytes()
        self.assertTrue(verify_signatures(signed, trust_roots=roots)["all_signed_fields_valid"])
        changed = self.root / "byte.pdf"
        self.assertEqual(original.count(b"PHASE BASELINE"), 1)
        changed.write_bytes(original.replace(b"PHASE BASELINE", b"PHASE XASELINE"))
        self.assertEqual(sum(a != b for a, b in zip(original, changed.read_bytes(), strict=True)), 1)
        updated = self.root / "incremental.pdf"
        update_page_contents(signed, updated, b"BT /F1 16 Tf 24 290 Td (UPDATED TEST CONTENT) Tj ET")
        self.assertTrue(updated.read_bytes().startswith(original))
        for path, intact, full in ((changed, False, True), (updated, True, False)):
            with self.subTest(sample=path.stem):
                audit = verify_signatures(path, trust_roots=roots)
                signature, = audit["signatures"]
                self.assertFalse(audit["all_signed_fields_valid"])
                self.assertIs(signature["intact"], intact)
                self.assertIs(signature["covers_whole_document"], full)
                if not full:
                    self.assertFalse(signature["docmdp_ok"])
        self.assertEqual(signed.read_bytes(), original)

    def test_redaction_validator_rejects_every_fixture_category(self):
        clean = simple_pdf(self.root / "clean.pdf", ANCHOR + BOX)
        scope = {"keywords": [SECRET], "regions": [Region(1, RECT)]}
        self.assertEqual(verify_redaction_zero_residue(clean, **scope)["findings"], [])
        detected = []
        for index, category in RESIDUE_CASES.items():
            with self.subTest(category=category):
                sample = residue_fixture(self.root / f"sample-{index}.pdf", index)
                with self.assertRaisesRegex(RedactionError, "REDACTION_RESIDUE_DETECTED") as error:
                    verify_redaction_zero_residue(sample, **scope)
                self.assertIn(category, {r["category"] for r in error.exception.receipt["findings"]})
                self.assertNotIn(SECRET.casefold(), json.dumps(error.exception.receipt).casefold())
                detected.append(category)
        self.assertEqual(detected, list(RESIDUE_CASES.values()))

    def test_handoff_validator_rejects_nonlocal_manifest_path(self):
        workspace = self.root / "handoff"
        workspace.mkdir()
        local = simple_pdf(workspace / "file.pdf")
        sibling = self.root / local.name
        sibling.write_bytes(local.read_bytes())
        manifest = workspace / "handoff.manifest.v1.json"
        receipt = write_handoff(manifest, operation="pdf_apply_plan", artifacts={"pdf": local})
        self.assertEqual(validate_handoff(manifest), receipt)
        receipt["artifacts"][0]["path"] = "../file.pdf"
        manifest.write_text(json.dumps(receipt), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "escapes the manifest directory"):
            validate_handoff(manifest)
        self.assertEqual(sibling.read_bytes(), local.read_bytes())

    def test_controller_rejects_expired_replayed_and_mismatched_grants(self):
        staged = simple_pdf(self.root / "staged.pdf")
        different_path = self.root / "other.pdf"
        different_path.write_bytes(staged.read_bytes())
        auth = ControllerAuthorization(self.root / "controller.sqlite")
        binding = dict(job_id="fixture-check", input_sha256=file_identity(staged).sha256,
                       staged_target=staged, allowed_op="fixture-preflight")
        clock = SimpleNamespace(time=lambda: 100.0)
        with patch("core.controller_auth.time", clock):
            expired = auth.issue(**binding, ttl_seconds=1)
            clock.time = lambda: 101.0
            with self.subTest(sample="expired"):
                with self.assertRaises(AuthorizationError):
                    auth.consume(expired, **binding)
            valid = auth.issue(**binding)
            with self.subTest(sample="other_path"):
                with self.assertRaises(AuthorizationError):
                    auth.consume(valid, **{**binding, "staged_target": different_path})
            self.assertEqual(auth.consume(valid, **binding), staged.resolve())
            with self.subTest(sample="already_used"):
                with self.assertRaises(AuthorizationError):
                    auth.consume(valid, **binding)

    def test_preflight_rejects_fixups_at_read_only_boundary(self):
        source = simple_pdf(self.root / "source.pdf")
        original = file_identity(source)
        adapter = AcrobatPreflight()
        with patch("engines.acrobat_preflight.evaluate_on_copy", side_effect=AssertionError("Reached Acrobat")):
            with self.assertRaisesRegex(ValueError, "Read-only Preflight requires bOmitFixups=True"):
                adapter.preflight_check(source, "PDF/X-4:2008", installed=False, bOmitFixups=False)
        self.assertEqual(file_identity(source), original)
