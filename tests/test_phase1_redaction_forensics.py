import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pikepdf as pk
from PIL import Image, ImageDraw, ImageFont
from pypdf import PdfReader

from engines.redaction_forensics import RedactionError, Region, redact_and_sanitize, verify_redaction_zero_residue
from engines.signing_pyhanko import sign_pdf, verify_signatures
from tests.phase1_fixtures import (
    certificate_files, form, make_layers, page_with_content, simple_pdf, update_page_contents,
)


SECRET = "VAULTRECORD"
ANCHOR = b"BT /F1 16 Tf 24 70 Td (PUBLIC ANCHOR) Tj ET\n"
REMOVABLE = b"BT /F1 17 Tf 27 266 Td (VAULTRECORD) Tj ET\n"
RECT = (20, 244, 334, 325)
BOX = b"q 0 g 20 244 314 81 re f Q\n"


def xmp(pdf):
    pdf.Root.Metadata = pdf.make_stream(
        f"<x:xmpmeta xmlns:x='adobe:ns:meta/'><private>{SECRET}</private></x:xmpmeta>".encode(),
        Type=pk.Name.Metadata, Subtype=pk.Name.XML,
    )


def attach(pdf, name, data, mime):
    pdf.attachments[name] = pk.AttachedFileSpec(
        pdf, data, filename=name, mime_type=mime, relationship=pk.Name.Data
    )


def structure(pdf, page):
    elem = pdf.make_indirect(pk.Dictionary(
        Type=pk.Name.StructElem, S=pk.Name.P, Pg=page.obj, K=0, ActualText=pk.String(SECRET), Alt=pk.String(SECRET),
    ))
    root = pdf.make_indirect(pk.Dictionary(Type=pk.Name.StructTreeRoot, K=elem))
    elem.P = root
    pdf.Root.StructTreeRoot = root
    pdf.Root.MarkInfo = pk.Dictionary(Marked=True)
    page.obj.StructParents = 0


def image_data():
    image = Image.new("RGB", (300, 80), "white")
    ImageDraw.Draw(image).text((12, 4), SECRET, font=ImageFont.load_default(size=38), fill="black")
    return image


def image_stream(pdf, image):
    return pdf.make_stream(image.tobytes(), Type=pk.Name.XObject, Subtype=pk.Name.Image,
                           Width=image.width, Height=image.height, ColorSpace=pk.Name.DeviceRGB, BitsPerComponent=8)


def add_widget(pdf, page, *, name, value, rect):
    widget = pdf.make_indirect(pk.Dictionary(
        Type=pk.Name.Annot, Subtype=pk.Name.Widget, FT=pk.Name.Tx, T=pk.String(name), V=pk.String(value),
        Rect=pk.Array(rect), P=page.obj, F=4, AP=pk.Dictionary(
            N=form(pdf, b"BT /F1 12 Tf 0 10 Td (" + value.encode() + b") Tj ET", bbox=(0, 0, 145, 20)),
        ),
    ))
    if "/AcroForm" not in pdf.Root:
        pdf.Root.AcroForm = pk.Dictionary(Fields=pk.Array())
    pdf.Root.AcroForm.Fields.append(widget)
    if "/Annots" not in page.obj:
        page.obj.Annots = pk.Array()
    page.obj.Annots.append(widget)


class RedactionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="phase1-redaction-")
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.source = self.directory / "source.pdf"
        self.output = self.directory / "output.pdf"

    def assert_no_plaintext(self, receipt):
        self.assertNotIn(SECRET.casefold(), json.dumps(receipt, ensure_ascii=False).casefold())

    def test_real_redaction_preserves_partial_text_and_reused_form_anchors(self):
        with pk.Pdf.new() as pdf:
            page = page_with_content(pdf, b"""BT /F1 16 Tf 24 313 Td (LEFT VAULTRECORD RIGHT) Tj ET
              q 1 0 0 1 25 228 cm /Wrapper Do Q
              q 1 0 0 1 27 179 cm /Wrapper Do Q
              /OC /Visible BDC BT /F1 13 Tf 24 102 Td (VISIBLE ANCHOR) Tj ET EMC
              /OC /Hidden BDC BT /F1 13 Tf 24 124 Td (NONPUBLIC WORKING NOTES) Tj ET EMC
              """ + ANCHOR)
            page.Resources.Properties = make_layers(pdf)
            leaf = form(pdf, b"BT /F1 15 Tf 0 15 Td [(FORM ) 20 (VAULTRECORD) -50 ( ANCHOR)] TJ ET")
            nested = form(pdf, b"q 1 0 0 1 0 0 cm /Leaf Do Q")
            nested.Resources.XObject = pk.Dictionary(Leaf=leaf)
            page.Resources.XObject = pk.Dictionary(Wrapper=nested)
            add_widget(pdf, page, name="private", value=SECRET, rect=RECT)
            page.obj.Annots.append(pdf.make_indirect(pk.Dictionary(
                Type=pk.Name.Annot, Subtype=pk.Name.Text, Rect=pk.Array([5, 10, 20, 30]),
                Contents=pk.String(SECRET), AP=pk.Dictionary(N=form(pdf, REMOVABLE)),
            )))
            page.obj.Thumb = image_stream(pdf, Image.new("RGB", (2, 2), "red"))
            page.obj.AA = pk.Dictionary(O=pk.Dictionary(S=pk.Name.JavaScript, JS=pk.String(SECRET)))
            pdf.Root.OpenAction = pk.Dictionary(S=pk.Name.JavaScript, JS=pk.String(SECRET))
            pdf.docinfo["/Title"] = pk.String(SECRET)
            xmp(pdf)
            attach(pdf, "notes.txt", SECRET.encode(), "text/plain")
            structure(pdf, page)
            pdf.save(self.source, fix_metadata_version=False)
        before = self.source.read_bytes()
        result = redact_and_sanitize(self.source, self.output, patterns=[r"VAULT[A-Z]+"])
        self.assertEqual(len(result["redactions"]), 3)
        self.assertTrue(all(row["black_fraction"] == 1 for row in result["black_coverage"]))
        self.assertEqual(len(result["checked"]), 7)
        self.assertTrue(result["outside_region_text_and_pixels_unchanged"])
        self.assert_no_plaintext(result)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertEqual(self.output.read_bytes().count(b"%%EOF"), 1)
        extracted = PdfReader(self.output).pages[0].extract_text()
        for anchor in ("LEFT", "RIGHT", "FORM", "ANCHOR", "VISIBLE ANCHOR", "PUBLIC ANCHOR"):
            self.assertIn(anchor, extracted)
        self.assertNotIn(SECRET, extracted)
        self.assertNotIn("NONPUBLIC WORKING NOTES", extracted)
        with pk.Pdf.open(self.output) as pdf:
            self.assertEqual(set(pdf.Root.keys()) & {"/Metadata", "/OCProperties", "/AF", "/StructTreeRoot",
                                                     "/OpenAction", "/AcroForm"}, set())
            self.assertEqual(set(pdf.pages[0].obj.keys()) & {"/Annots", "/AA", "/Thumb", "/StructParents"}, set())
            self.assertNotIn("/Info", pdf.trailer)
            self.assertFalse(pdf.attachments)

    def test_coordinate_redaction_scrubs_source_raster_pixels(self):
        with pk.Pdf.new() as pdf:
            page = page_with_content(pdf, ANCHOR + b"q 300 0 0 80 24 244 cm /Scan Do Q")
            page.Resources.XObject = pk.Dictionary(Scan=image_stream(pdf, image_data()))
            pdf.save(self.source)
        result = redact_and_sanitize(self.source, self.output, regions=[Region(1, RECT)])
        self.assert_no_plaintext(result)
        self.assertTrue(result["outside_region_text_and_pixels_unchanged"])
        self.assertEqual(result["black_coverage"][0]["black_fraction"], 1)
        self.assertEqual(PdfReader(self.output).pages[0].extract_text().strip(), "PUBLIC ANCHOR")
        with pk.Pdf.open(self.output) as pdf:
            self.assertFalse(any(isinstance(obj, pk.Stream) and str(obj.get("/Subtype")) == "/Image"
                                 for obj in pdf.objects))

    def test_partial_scan_redaction_keeps_raster_pixels_outside_rotated_crop(self):
        image = Image.new("RGB", (360, 150), "white")
        draw = ImageDraw.Draw(image)
        draw.text((20, 10), SECRET, font=ImageFont.load_default(size=38), fill="black")
        draw.rectangle((325, 100, 350, 130), fill=(25, 85, 140))
        with pk.Pdf.new() as pdf:
            page = page_with_content(pdf, ANCHOR + b"q 360 0 0 150 24 160 cm /Scan Do Q\n")
            page.Resources.XObject = pk.Dictionary(Scan=image_stream(pdf, image))
            page.obj.CropBox = pk.Array((12, 30, 406, 335))
            page.obj.Rotate = 90
            pdf.save(self.source)
        receipt = redact_and_sanitize(self.source, self.output, keywords=[SECRET],
                                       regions=[Region(1, (36, 255, 328, 304))])
        self.assert_no_plaintext(receipt)
        self.assertTrue(receipt["outside_region_text_and_pixels_unchanged"])
        with pk.Pdf.open(self.output) as pdf:
            stream, = list(pdf.pages[0].Resources.XObject.values())
            with pk.PdfImage(stream).as_pil_image() as image:
                self.assertEqual(image.getpixel((330, 110)), (25, 85, 140))
                self.assertEqual(image.getpixel((20, 19)), (0, 0, 0))

    def test_tagged_structure_prunes_dangling_leaf_and_rebuilds_parent_tree(self):
        with pk.Pdf.new() as pdf:
            page = page_with_content(pdf, b"/P <</MCID 0>> BDC " + REMOVABLE + b"EMC\n"
                                     b"/P <</MCID 1>> BDC " + ANCHOR + b"EMC")
            root = pdf.make_indirect(pk.Dictionary(Type=pk.Name.StructTreeRoot))
            removed = pdf.make_indirect(pk.Dictionary(Type=pk.Name.StructElem, S=pk.Name.P, Pg=page.obj,
                                                       K=0, P=root, ActualText=pk.String(SECRET)))
            retained = pdf.make_indirect(pk.Dictionary(Type=pk.Name.StructElem, S=pk.Name.P, Pg=page.obj,
                                                        K=1, P=root))
            root.K = pk.Array([removed, retained])
            root.ParentTree = pk.Dictionary(Nums=pk.Array([7, pk.Array([removed, retained])]))
            page.obj.StructParents = 7
            pdf.Root.StructTreeRoot = root
            pdf.Root.MarkInfo = pk.Dictionary(Marked=True)
            pdf.save(self.source)
        result = redact_and_sanitize(self.source, self.output, keywords=[SECRET])
        self.assert_no_plaintext(result)
        with pk.Pdf.open(self.output) as pdf:
            tree = pdf.Root.StructTreeRoot
            retained, = list(tree.K)
            self.assertEqual(list(retained.K), [1])
            key, reverse = list(tree.ParentTree.Nums)
            self.assertEqual(key, pdf.pages[0].obj.StructParents)
            self.assertIsNone(reverse[0])
            self.assertEqual(reverse[1].objgen, retained.objgen)
            self.assertEqual(retained.P.objgen, tree.objgen)

    def test_keep_form_option_leaves_only_unaffected_widgets(self):
        with pk.Pdf.new() as pdf:
            page = page_with_content(pdf, ANCHOR + REMOVABLE)
            add_widget(pdf, page, name="private", value=SECRET, rect=RECT)
            add_widget(pdf, page, name="public", value="Open field", rect=(24, 110, 169, 130))
            pdf.save(self.source)
        result = redact_and_sanitize(self.source, self.output, regions=[Region(1, RECT)], keep_unaffected_forms=True)
        self.assert_no_plaintext(result)
        with pk.Pdf.open(self.output) as pdf:
            self.assertEqual(len(pdf.pages[0].obj.Annots), 1)
            widget, = pdf.Root.AcroForm.Fields
            self.assertEqual(str(widget.T), "public")
            self.assertEqual(str(widget.V), "Open field")
            self.assertIsInstance(widget.AP.N, pk.Stream)

    def test_protects_real_signature_and_marks_explicit_unsigned_derivative(self):
        certs = certificate_files(self.directory)
        simple_pdf(self.source, ANCHOR + REMOVABLE)
        signed = self.directory / "source-signed.pdf"
        sign_pdf(self.source, signed, pfx=certs["pfx"], passphrase=b"fixture-passphrase",
                 trust_roots=[certs["root"]], docmdp="NO_CHANGES")
        signed_hash = hashlib.sha256(signed.read_bytes()).hexdigest()
        with self.assertRaisesRegex(RedactionError, "SIGNED_DOCUMENT_PROTECTED"):
            redact_and_sanitize(signed, self.output, keywords=[SECRET])
        self.assertFalse(self.output.exists())
        result = redact_and_sanitize(signed, self.output, keywords=[SECRET], strip_signatures_to_new_copy=True)
        self.assertEqual(result["derivation"], "unsigned_derivative_of_signed_source")
        self.assertEqual(result["source_sha256"], signed_hash)
        self.assertEqual(hashlib.sha256(signed.read_bytes()).hexdigest(), signed_hash)
        self.assertEqual(verify_signatures(self.output)["signature_count"], 0)
        self.assert_no_plaintext(result)

    def test_xfa_is_blocked_before_any_write(self):
        with pk.Pdf.new() as pdf:
            page_with_content(pdf, ANCHOR + REMOVABLE)
            pdf.Root.AcroForm = pk.Dictionary(Fields=pk.Array(), XFA=pdf.make_stream(b"<xfa/>"))
            pdf.save(self.source)
        with self.assertRaisesRegex(RedactionError, "XFA_DOCUMENT_PROTECTED"):
            redact_and_sanitize(self.source, self.output, keywords=[SECRET], strip_signatures_to_new_copy=True)
        self.assertFalse(self.output.exists())

    def test_encrypted_and_unparseable_attachment_require_explicit_drop(self):
        embedded = self.directory / "nested.pdf"
        with pk.Pdf.new() as pdf:
            page_with_content(pdf, REMOVABLE)
            pdf.save(embedded, encryption=pk.Encryption(owner="fixture-owner", user="fixture-user", R=6))
        fixtures = (embedded.read_bytes(), b"%PDF-1.7\nbroken fixture")
        for index, data in enumerate(fixtures):
            with self.subTest(attachment=index):
                source = self.directory / f"source-{index}.pdf"
                output = self.directory / f"output-{index}.pdf"
                with pk.Pdf.new() as pdf:
                    page_with_content(pdf, ANCHOR + REMOVABLE)
                    attach(pdf, "opaque.pdf", data, "application/pdf")
                    pdf.save(source)
                with self.assertRaisesRegex(RedactionError, "ATTACHMENT_POLICY_BLOCKED") as error:
                    redact_and_sanitize(source, output, keywords=[SECRET])
                self.assert_no_plaintext(error.exception.receipt)
                self.assertFalse(output.exists())
                result = redact_and_sanitize(source, output, keywords=[SECRET], encrypted_attachment_policy="drop")
                self.assert_no_plaintext(result)
                with pk.Pdf.open(output) as candidate:
                    self.assertFalse(candidate.attachments)

    def test_independent_oracle_detects_all_seven_false_redactions(self):
        def fake_pdf(target, index):
            if index == 6:
                old = simple_pdf(self.directory / "old-revision.pdf", ANCHOR + REMOVABLE)
                update_page_contents(old, target, ANCHOR + BOX)
                self.assertNotIn(SECRET, PdfReader(target).pages[0].extract_text())
                self.assertGreater(target.read_bytes().count(b"%%EOF"), 1)
                return
            with pk.Pdf.new() as pdf:
                injections = {
                    1: REMOVABLE,
                    2: b"q 1 0 0 1 26 260 cm /F Do Q q 1 0 0 1 33 284 cm /F Do Q ",
                    7: b"q 300 0 0 80 24 244 cm /Scan Do Q ",
                }
                page = page_with_content(pdf, ANCHOR + injections.get(index, b"") + BOX)
                if index == 2:
                    nested = form(pdf, b"BT /F1 16 Tf 0 0 Td (VAULTRECORD) Tj ET")
                    page.Resources.XObject = pk.Dictionary(F=nested)
                if index == 3:
                    structure(pdf, page)
                if index == 4:
                    xmp(pdf)
                if index == 5:
                    attach(pdf, "notes.txt", SECRET.encode(), "text/plain")
                if index == 7:
                    page.Resources.XObject = pk.Dictionary(Scan=image_stream(pdf, image_data()))
                pdf.save(target, fix_metadata_version=False)

        expected = {1: "text_in_redacted_region", 2: "form_xobject", 3: "structure_text", 4: "metadata_xmp",
                    5: "embedded_attachment", 6: "incremental_revision", 7: "embedded_image_ocr"}
        for index, category in expected.items():
            with self.subTest(injection=index):
                fake = self.directory / f"fake-{index}.pdf"
                fake_pdf(fake, index)
                with self.assertRaisesRegex(RedactionError, "REDACTION_RESIDUE_DETECTED") as error:
                    verify_redaction_zero_residue(fake, regions=[Region(1, RECT)], keywords=[SECRET])
                self.assertIn(category, {row["category"] for row in error.exception.receipt["findings"]},
                              error.exception.receipt)
                self.assert_no_plaintext(error.exception.receipt)
                self.assertNotIn(SECRET.casefold(), str(error.exception).casefold())

    def test_verifier_blocks_atomic_publication_when_candidate_has_residue(self):
        simple_pdf(self.source, ANCHOR + REMOVABLE)
        with patch("engines.redaction_forensics.ContentEditor.apply"):
            with self.assertRaisesRegex(RedactionError, "REDACTION_RESIDUE_DETECTED") as error:
                redact_and_sanitize(self.source, self.output, keywords=[SECRET])
        self.assert_no_plaintext(error.exception.receipt)
        self.assertFalse(self.output.exists())
        self.assertTrue(self.source.is_file())

    def test_independent_readback_detects_outside_anchor_and_pixel_loss(self):
        simple_pdf(self.source, ANCHOR + REMOVABLE)
        simple_pdf(self.output, BOX)
        with self.assertRaisesRegex(RedactionError, "REDACTION_RESIDUE_DETECTED") as error:
            verify_redaction_zero_residue(self.output, source=self.source, keywords=[SECRET], regions=[Region(1, RECT)])
        found = {row["category"] for row in error.exception.receipt["findings"]}
        self.assertTrue({"outside_region_text_changed", "outside_region_pixels_changed"} <= found, found)
        self.assert_no_plaintext(error.exception.receipt)
