import json
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import pikepdf as pk
from pypdf import PdfReader

from core.phase1_runtime import Phase1Runtime
from core.wal import OperationLedger
from engines.annotations_and_stamps import (AnnotationEdit, AnnotationSpec, AnnotationUpdate, Decoration,
                                            export_annotation_xfdf, inspect_annotations, read_annotation_xfdf)
from engines.forms_full import FieldSpec, FormEdit, RadioOption, export_form_xfdf, inspect_forms, read_form_xfdf
from engines.pdf_geometry import open_pdfium
from engines.pdf_pipeline import Annotations, Forms, HeaderFooter, PdfOpPlan, Watermark, execute_plan
from engines.preflight_router import PreflightRouter
from engines.redaction_sanitize import HIDDEN_INFO_OPTIONS
from engines.sequ_allowlist import compile_sequ, execute_sequ
from tests.phase1_fixtures import page_with_content, simple_pdf

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "phase23" / "sequ"


class FormsAnnotationsSequences(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory(prefix="acrobat-phase23-")
        self.addCleanup(workspace.cleanup)
        self.directory = Path(workspace.name)
        self.source = self.directory / "input.pdf"
        self.ledger = self.directory / "jobs.sqlite"
        self.runtime = Phase1Runtime(OperationLedger(self.ledger))
        self.addCleanup(self.runtime.close)
        with pk.Pdf.new() as pdf:
            page_with_content(pdf, b"BT /F1 14 Tf 30 290 Td (SOURCE ANCHOR) Tj ET")
            page_with_content(pdf, b"BT /F1 14 Tf 30 290 Td (ROTATED PAGE) Tj ET")
            pdf.pages[1].obj["/Rotate"] = 90
            pdf.pages[1].obj["/CropBox"] = pk.Array([10, 10, 360, 310])
            pdf.save(self.source)

    def apply(self, source, output, *steps):
        path = self.directory / output
        result = execute_plan(source, path, PdfOpPlan(steps=list(steps)), runtime=self.runtime)
        self.assertEqual(result["state"], "published")
        return path, result["evidence"]["result"]

    def test_all_controls_appearances_xfdf_and_flatten(self):
        source_before = self.source.read_bytes()
        specs = [
            FieldSpec(kind="text", name="account", rect=(24, 242, 150, 265), value="0009", max_len=4,
                      actions={"K": "event.rc = true;", "F": "event.value = event.value;",
                               "V": "event.rc = true;", "C": "event.value = '0009';"}),
            FieldSpec(kind="text", name="description", rect=(170, 170, 330, 245),
                      multiline=True, richtext=True, value="first line\n第二行"),
            FieldSpec(kind="checkbox", name="agree", rect=(30, 200, 52, 222), export_value="Accepted", value=True),
            FieldSpec(kind="radio_group", name="route", radio_options=[
                RadioOption(page=1, rect=(30, 160, 50, 180), export_value="Road"),
                RadioOption(page=2, rect=(45, 160, 65, 180), export_value="Rail")], value="Rail"),
            FieldSpec(kind="combobox", name="choice", rect=(24, 110, 155, 132),
                      options=["one", ("two", "Two")], editable=True, value="0003"),
            FieldSpec(kind="listbox", name="countries", rect=(175, 76, 330, 140),
                      options=[("01", "One"), ("02", "Two"), "03"], multi_select=True, value=["01", "03"]),
            FieldSpec(kind="button", name="proceed", rect=(24, 66, 108, 90), caption="Proceed"),
            FieldSpec(kind="signature_field", name="approval", page=2, rect=(100, 175, 220, 205)),
        ]
        editable, evidence = self.apply(self.source, "interactive.pdf",
                                        Forms(edit=FormEdit(create=specs, tab_order={1: "R", 2: "C"})))
        self.assertEqual(evidence["forms"]["widget_count"], 9)
        self.assertEqual(evidence["forms"]["orphan_widgets"], 0)
        self.assertEqual(evidence["forms"]["tab_order"], {"1": "R", "2": "C"})
        with pk.Pdf.open(editable) as pdf:
            rows = {row["name"]: row for row in inspect_forms(pdf)["fields"]}
            self.assertEqual({row["kind"] for row in rows.values()}, {
                "text", "checkbox", "radio_group", "combobox", "listbox", "button", "signature_field"})
            self.assertEqual(rows["account"]["actions"], ["C", "F", "K", "V"])
            self.assertEqual(len(pdf.Root.AcroForm.CO), 1)
            self.assertEqual(rows["description"]["value"], "first line\n第二行")
            self.assertTrue(rows["description"]["multiline"] and rows["description"]["richtext"])
            self.assertEqual([widget["appearance_state"] for widget in rows["route"]["widgets"]], ["/Off", "/Rail"])
            self.assertEqual(rows["agree"]["value"], "Accepted")
            self.assertFalse(rows["approval"]["value"])
            self.assertTrue(all(w["normal_appearance"] for row in rows.values() for w in row["widgets"]))
            xfdf = self.directory / "values.xfdf"
            xfdf.write_bytes(export_form_xfdf(pdf))
        self.assertEqual(read_form_xfdf(xfdf)["account"], "0009")
        changed, _ = self.apply(editable, "changed.pdf", Forms(edit=FormEdit(
            values={"account": "1222", "agree": False, "route": "Road", "choice": "two"})))
        fields = PdfReader(changed).get_fields()
        self.assertEqual(fields["route"]["/V"], "/Road")
        self.assertEqual(fields["agree"]["/V"], "/Off")
        flattened, result = self.apply(changed, "flattened.pdf",
                                       Forms(edit=FormEdit(xfdf_input=str(xfdf), flatten=True)))
        self.assertEqual(result["forms"]["widget_count"], 0)
        self.assertEqual(result["steps"][0]["flattened"]["appearances_painted"], 9)
        reader = PdfReader(flattened)
        self.assertFalse(reader.get_fields())
        text = reader.pages[0].extract_text()
        for expected in ("0009", "0003", "Proceed", "第二行"):
            self.assertIn(expected, text)
        self.assertEqual(source_before, self.source.read_bytes())

    def test_xfa_and_invalid_values_never_publish(self):
        xfa = self.directory / "xfa.pdf"
        with pk.Pdf.open(self.source) as pdf:
            pdf.Root.AcroForm = pk.Dictionary(Fields=pk.Array(), XFA=pdf.make_stream(b"<xfa/>"))
            pdf.save(xfa)
        original = xfa.read_bytes()
        with self.assertRaisesRegex(ValueError, "XFA_DOCUMENT_PROTECTED"):
            self.apply(xfa, "blocked.pdf", Forms(edit=FormEdit(flatten=True)))
        with self.assertRaisesRegex(ValueError, "TEXT_FIELD_MAX_LEN_EXCEEDED"):
            self.apply(self.source, "bad.pdf", Forms(edit=FormEdit(create=[
                FieldSpec(kind="text", name="id", rect=(24, 242, 150, 265), value="0009", max_len=3)])))
        self.assertFalse((self.directory / "blocked.pdf").exists())
        self.assertFalse((self.directory / "bad.pdf").exists())
        self.assertEqual(xfa.read_bytes(), original)
        with self.assertRaisesRegex(ValueError, "XFDF_XML_DECLARATIONS_FORBIDDEN"):
            read_form_xfdf(b'<!DOCTYPE x [<!ENTITY v SYSTEM "file:///absent">]><x/>')

    def test_review_types_threads_edit_delete_and_xfdf(self):
        kinds = ["Highlight", "Underline", "StrikeOut", "FreeText", "Text", "Stamp", "Ink", "Square", "Circle", "Line"]
        entries = []
        for index, kind in enumerate(kinds):
            x, y = (index % 3) * 108 + 25, 240 - (index // 3) * 48
            extras = {"ink": [[(x + 1, y + 1), (x + 20, y + 13), (x + 45, y + 9)]]} if kind == "Ink" else {}
            entries.append(AnnotationSpec(kind=kind, name=kind, rect=(x, y, x + 90, y + 24),
                                          contents=f"{kind} text", author="Reviewer", **extras))
        entries.extend([
            AnnotationSpec(kind="Text", name="reply", reply_to="Highlight", rect=(295, 60, 314, 79), contents="reply one"),
            AnnotationSpec(kind="Text", name="reply2", reply_to="reply", rect=(325, 60, 344, 79), contents="reply two"),
        ])
        path, result = self.apply(self.source, "review.pdf", Annotations(edit=AnnotationEdit(create=entries)))
        actual = result["annotations"]["annotations"]
        self.assertEqual({item["kind"] for item in actual}, set(kinds))
        self.assertTrue(all(annot["normal_appearance"] for annot in actual))
        xfdf = self.directory / "review.xfdf"
        with pk.Pdf.open(path) as pdf:
            by_name = {str(annot.NM): annot for annot in pdf.pages[0].obj.Annots}
            self.assertEqual(by_name["reply2"].IRT.objgen, by_name["reply"].objgen)
            self.assertEqual(list(by_name["Highlight"].QuadPoints)[:2], [25, 264])
            xfdf.write_bytes(export_annotation_xfdf(pdf))
        self.assertEqual(read_annotation_xfdf(xfdf)[-1].reply_to, "reply")
        roundtrip, result = self.apply(self.source, "xfdf-review.pdf", Annotations(
            edit=AnnotationEdit(xfdf_input=str(xfdf), update=[])))
        self.assertEqual(len(result["annotations"]["annotations"]), len(entries))
        edited, result = self.apply(roundtrip, "changed-review.pdf", Annotations(edit=AnnotationEdit(
            update=[AnnotationUpdate(name="FreeText", contents="edited comment", color=(.5, .1, .2))],
            delete=["Highlight"])))
        self.assertEqual(result["steps"][0]["deleted"], 3)
        with pk.Pdf.open(edited) as pdf:
            rows = {row["name"]: row for row in inspect_annotations(pdf)["annotations"]}
            self.assertNotIn("reply2", rows)
            self.assertEqual(rows["FreeText"]["contents"], "edited comment")
            self.assertEqual(rows["Ink"]["ink"][0][1], [45, 157])

    def test_vector_decoration_on_rotated_and_cropped_pages(self):
        output, result = self.apply(self.source, "decorated.pdf",
            Watermark(decoration=Decoration(text="REVIEW {page}", angle=24, opacity=.45,
                                            background=(.94, .98, .99), behind=True)),
            HeaderFooter(header=Decoration(text="Header {page}"), footer=Decoration(text="Footer {page} of {total_pages}")))
        self.assertEqual(result["pdfium_rendered_pages"], [1, 2])
        with open_pdfium(output) as pdf, closing(pdf[1]) as page, closing(page.render(scale=1)) as bitmap:
            image = bitmap.to_pil().convert("RGB")
            self.assertEqual(image.size, (300, 350))
            self.assertEqual(image.getpixel((295, 345)), (248, 252, 253))
        self.assertIn("Footer 2 of 2", PdfReader(output).pages[1].extract_text())

    def test_real_item_names_compile_locally_and_commit_as_one_job(self):
        source = simple_pdf(self.directory / "hide.pdf", b"BT /F1 14 Tf 30 265 Td 3 Tr (HIDDEN-TRACK) Tj "
                            b"0 Tr (VISIBLE) Tj ET")
        with pk.Pdf.open(source, allow_overwriting_input=True) as pdf:
            pdf.docinfo.Author = "Original author"
            pdf.Root.SearchIndex = pk.Dictionary()
            pdf.save(source)
        actual_calls = []

        class PreflightAdapter:
            def preflight_check(self, candidate, profile, *, installed, bOmitFixups, fingerprint):
                text = PdfReader(candidate).pages[0].extract_text()
                actual_calls.append((profile, installed, bOmitFixups, fingerprint, "VISIBLE" in text, "REVIEW" in text))
                return {"fixed": 0, "errors": 0, "dirty_before": False, "dirty_after": False}

        overrides = {4: {"decoration": {"text": "REVIEW {page}"}},
                     5: {"footer": {"text": "Page {page} / {total_pages}"}},
                     7: {"options": {"linearize": True}}}
        compiled = compile_sequ(FIXTURES / "silent-review.sequ", overrides=overrides)
        self.assertTrue(compiled.report()["ready"], compiled.report())
        self.assertEqual(set(compiled.plan.steps[2].selectors), HIDDEN_INFO_OPTIONS)
        path = self.directory / "compiled.pdf"
        result = execute_sequ(compiled, source, path, runtime=self.runtime, job_id="sequ",
                              router=PreflightRouter(acrobat=PreflightAdapter()))
        self.assertEqual(result["job"]["state"], "published")
        self.assertEqual(len(actual_calls), 1)
        self.assertEqual(actual_calls[0], ("Local test profile", True, True,
                                          "P01234567890123456789012345678901", True, True))
        with pk.Pdf.open(path) as pdf:
            self.assertTrue(pdf.is_linearized)
            self.assertTrue(pdf.Root.ViewerPreferences.DisplayDocTitle)
            self.assertNotIn("/HideToolbar", pdf.Root.ViewerPreferences)
            self.assertEqual(float(pdf.Root.OpenAction[4]), 1.25)
            self.assertEqual(str(pdf.docinfo.Title), "Review fixture result")
            self.assertEqual(str(pdf.docinfo.Author), "Original author")
            self.assertNotIn("/SearchIndex", pdf.Root)
        text = PdfReader(path).pages[0].extract_text()
        self.assertNotIn("HIDDEN-TRACK", text)
        self.assertIn("VISIBLE", text)

    def test_unsupported_and_prompted_steps_report_before_writing(self):
        compiled = compile_sequ(FIXTURES / "prompt-and-unknown.sequ",
                                overrides={2: {"decoration": {"text": "User supplied"}}})
        result = execute_sequ(compiled, self.source, self.directory / "blocked.pdf", runtime=self.runtime)
        self.assertFalse(result["ready"])
        blocked = {row["step_id"]: row for row in result["blocked"]}
        self.assertEqual(blocked["COMP:AddWatermark"]["status"], "requires_user_prompt")
        self.assertEqual(blocked["ExecuteJavaScript"]["ordinal"], 3)
        self.assertEqual(blocked["ExecuteJavaScript"]["status"], "unsupported_step")
        self.assertEqual(blocked["CALS:Preflight"]["status"], "native_required")
        self.assertTrue(all(row["native_entry"] for row in blocked.values()))
        self.assertFalse((self.directory / "blocked.pdf").exists())
        self.assertTrue(compile_sequ(FIXTURES.parents[3] / "examples" / "metadata-and-save.sequ").report()["ready"])

    def test_doc_security_explicit_aes256_and_secret_free_receipt(self):
        sequ = FIXTURES / "password-security.sequ"
        self.assertEqual(compile_sequ(sequ).report()["blocked"][0]["status"], "requires_user_prompt")
        parameters = {"owner_password": "owner-fixture-44", "user_password": "user-fixture-55"}
        self.assertEqual(compile_sequ(sequ, overrides={1: parameters}).report()["blocked"][0]["status"], "unsupported_options")
        compiled = compile_sequ(sequ, overrides={1: {**parameters, "replace_legacy_with_aes256": True}})
        path = self.directory / "encrypted.pdf"
        result = execute_sequ(compiled, self.source, path, runtime=self.runtime)
        self.assertNotIn(parameters["owner_password"], json.dumps(result))
        self.assertNotIn(parameters["user_password"].encode(), self.ledger.read_bytes())
        with pk.Pdf.open(path, password=parameters["user_password"]) as pdf:
            self.assertEqual(pdf.encryption.bits, 256)
            self.assertTrue(pdf.allow.modify_form)
            self.assertFalse(pdf.allow.extract)
