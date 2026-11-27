import hashlib
import io
import tempfile
import unittest
from pathlib import Path

import pikepdf as pk
from asn1crypto import keys
from asn1crypto import x509 as asn1_x509
from cryptography.hazmat.primitives import serialization
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign.fields import FieldMDPAction, FieldMDPSpec, SigFieldSpec, append_signature_field
from pyhanko.sign.timestamps import DummyTimeStamper

from core.handoff import validate_handoff, write_handoff
from engines.archival_security import (
    RELATIONSHIPS,
    embed_attachment,
    encrypt_and_linearize,
    list_attachments,
    list_ocg_layers,
    set_ocg_visibility,
)
from engines.pdf_compare import compare_pdfs
from engines.page_model import inspect_pdf
from engines.signing_pyhanko import sign_pdf, verify_signatures
from tests.phase1_fixtures import certificate_files, make_layers, page_with_content, simple_pdf, update_page_contents


class SigningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory(prefix="phase1-sign-identity-")
        cls.addClassCleanup(folder.cleanup)
        cls.certs = certificate_files(Path(folder.name))

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="phase1-sign-")
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.source = simple_pdf(self.directory / "source.pdf")
        self.signed = self.directory / "signed.pdf"
        self.roots = [self.certs["root"]]

    def test_pades_certification_and_independent_verification(self):
        original = self.source.read_bytes()
        receipt = sign_pdf(
            self.source, self.signed, field_name="Certification", pfx=self.certs["pfx"],
            passphrase=b"fixture-passphrase", trust_roots=self.roots, trust_kind="test",
            docmdp="NO_CHANGES", stamp_box=(32, 75, 265, 120),
        )
        self.assertTrue(receipt["visual_stamp_present"])
        self.assertTrue(receipt["cryptographic_signature_valid"])
        self.assertEqual(receipt["pades_profile"], "B-B")
        self.assertTrue(self.signed.read_bytes().startswith(original))
        self.assertEqual(self.source.read_bytes(), original)
        independent = verify_signatures(self.signed, trust_roots=self.roots, trust_kind="test")
        self.assertTrue(independent["all_signed_fields_valid"], independent)
        self.assertEqual(independent["revision_count"], 2)
        row = independent["signatures"][0]
        self.assertEqual(row["subfilter"], "/ETSI.CAdES.detached")
        self.assertEqual(row["docmdp"], "NO_CHANGES")
        self.assertTrue(row["docmdp_ok"])
        self.assertTrue(row["intact"])
        self.assertTrue(row["certificate_chain_valid"])
        self.assertTrue(row["covers_whole_document"])
        self.assertEqual(row["byte_range"][2] + row["byte_range"][3], self.signed.stat().st_size)
        self.assertEqual(independent["trust"]["kind"], "test")
        self.assertEqual(len(independent["trust"]["root_sha256"]), 1)
        self.assertIn("+00:00", independent["trust"]["validation_time"])
        self.assertEqual(independent["ltv"]["status"], "absent")
        self.assertEqual(independent["external_esig_dss"], "not_configured")
        self.assertEqual(verify_signatures(self.signed, trust_roots=self.roots, dss_validator=lambda _: "passed")
                         ["external_esig_dss"], "passed")
        untrusted = verify_signatures(self.signed)["signatures"][0]
        self.assertTrue(untrusted["cryptographic_signature_valid"])
        self.assertEqual(untrusted["status"], "untrusted")
        self.assertFalse(untrusted["certificate_chain_valid"])

    def test_one_byte_tamper_and_incremental_page_override(self):
        sign_pdf(self.source, self.signed, certificate=self.certs["certificate"],
                 private_key=self.certs["private_key"], chain=self.roots, trust_roots=self.roots,
                 docmdp="NO_CHANGES")
        changed = self.directory / "changed-byte.pdf"
        data = self.signed.read_bytes()
        self.assertEqual(data.count(b"PHASE BASELINE"), 1)
        changed.write_bytes(data.replace(b"PHASE BASELINE", b"PHASE XASELINE"))
        raw = verify_signatures(changed, trust_roots=self.roots)
        self.assertFalse(raw["all_signed_fields_valid"])
        self.assertFalse(raw["signatures"][0]["intact"])
        entire = self.directory / "incremental-change.pdf"
        update_page_contents(self.signed, entire, b"BT /F1 16 Tf 24 290 Td (CHANGED CONTENT) Tj ET")
        self.assertTrue(entire.read_bytes().startswith(data))
        modified = verify_signatures(entire, trust_roots=self.roots)
        self.assertFalse(modified["all_signed_fields_valid"])
        self.assertTrue(modified["signatures"][0]["intact"])
        self.assertTrue(modified["signatures"][0]["covers_signed_revision"])
        self.assertFalse(modified["signatures"][0]["covers_whole_document"])
        self.assertFalse(modified["signatures"][0]["docmdp_ok"])

    def test_multiple_signatures_report_whole_file_and_prior_revision_separately(self):
        args = {"certificate": self.certs["certificate"], "private_key": self.certs["private_key"],
                "chain": self.roots, "trust_roots": self.roots}
        sign_pdf(self.source, self.signed, field_name="Certifier", docmdp="FILL_FORMS", **args)
        second = self.directory / "second-signature.pdf"
        sign_pdf(self.signed, second, field_name="Approver", **args)
        receipt = verify_signatures(second, trust_roots=self.roots)
        self.assertTrue(receipt["all_signed_fields_valid"], receipt)
        self.assertEqual(receipt["signature_count"], 2)
        by_name = {row["field"]: row for row in receipt["signatures"]}
        self.assertTrue(by_name["Certifier"]["covers_signed_revision"])
        self.assertFalse(by_name["Certifier"]["covers_whole_document"])
        self.assertTrue(by_name["Approver"]["covers_whole_document"])
        self.assertFalse(by_name["Approver"]["visual_stamp_present"])

    def test_real_rfc3161_token_from_offline_timestamp_provider(self):
        cert = asn1_x509.Certificate.load(self.certs["tsa_cert"].public_bytes(serialization.Encoding.DER))
        key = keys.PrivateKeyInfo.load(self.certs["tsa_key"].private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        receipt = sign_pdf(
            self.source, self.signed, certificate=self.certs["certificate"],
            private_key=self.certs["private_key"], chain=self.roots, trust_roots=self.roots,
            timestamper=DummyTimeStamper(cert, key), tsa_trust_roots=self.roots,
        )
        self.assertEqual(receipt["pades_profile"], "B-T")
        timestamp = receipt["verification"]["signatures"][0]["signature_timestamp"]
        self.assertTrue(timestamp["intact"] and timestamp["valid"] and timestamp["trusted"], timestamp)

    def test_fieldmdp_identifies_an_incremental_change_to_locked_field(self):
        form_source = self.directory / "form.pdf"
        prepared = self.directory / "prepared.pdf"
        with pk.Pdf.new() as pdf:
            page = page_with_content(pdf, b"")
            field = pdf.make_indirect(pk.Dictionary(Type=pk.Name.Annot, Subtype=pk.Name.Widget, FT=pk.Name.Tx,
                T=pk.String("LockedValue"), V=pk.String("Original"), Rect=pk.Array([36, 50, 256, 72]), P=page.obj))
            page.obj.Annots = pk.Array([field])
            pdf.Root.AcroForm = pk.Dictionary(Fields=pk.Array([field]))
            pdf.save(form_source)
        with form_source.open("rb") as src, prepared.open("wb") as out:
            writer = IncrementalPdfFileWriter(src)
            append_signature_field(writer, SigFieldSpec(
                "LockingSignature", field_mdp_spec=FieldMDPSpec(FieldMDPAction.INCLUDE, ["LockedValue"]),
            ))
            writer.write(out)
        receipt = sign_pdf(prepared, self.signed, field_name="LockingSignature", pfx=self.certs["pfx"],
                           passphrase=b"fixture-passphrase", trust_roots=self.roots, docmdp="ANNOTATIONS")
        result = receipt["verification"]["signatures"][0]
        self.assertEqual(result["docmdp"], "ANNOTATIONS")
        self.assertEqual(result["fieldmdp"], "INCLUDE")
        self.assertTrue(result["fieldmdp_ok"])
        changed = self.directory / "locked-value-change.pdf"
        with self.signed.open("rb") as src, changed.open("wb") as out:
            writer = IncrementalPdfFileWriter(src)
            fields = writer.root["/AcroForm"]["/Fields"]
            ref = fields.raw_get(0)
            ref.get_object()[generic.pdf_name("/V")] = generic.TextStringObject("Changed")
            writer.mark_update(ref)
            writer.write(out)
        audit = verify_signatures(changed, trust_roots=self.roots)
        result = audit["signatures"][0]
        self.assertTrue(result["intact"])
        self.assertFalse(audit["all_signed_fields_valid"])
        self.assertFalse(result["fieldmdp_ok"], result)
        self.assertEqual(result["changed_form_fields"], ["LockedValue"])


class ArchivalTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="phase1-archival-")
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)

    def test_aes_256_permissions_and_linearization_reopened(self):
        source = simple_pdf(self.directory / "input.pdf")
        output = self.directory / "encrypted.pdf"
        receipt = encrypt_and_linearize(
            source, output, user_password="phase1-test-user", owner_password="phase1-test-owner",
            permissions={"extract": False, "modify_annotation": False, "print_highres": False},
        )
        self.assertEqual(receipt["encryption"], "AES-256")
        self.assertTrue(receipt["linearized"] and receipt["linearization_valid"])
        self.assertIn(b"/Linearized", output.read_bytes()[:1024])
        with self.assertRaises(pk.PasswordError):
            pk.Pdf.open(output, password="incorrect")
        with pk.Pdf.open(output, password="phase1-test-user") as reopened:
            self.assertTrue(reopened.user_password_matched)
            self.assertEqual((reopened.encryption.R, reopened.encryption.bits), (6, 256))
            self.assertEqual(reopened.encryption.stream_method.name, "aesv3")
            self.assertFalse(reopened.allow.extract or reopened.allow.modify_annotation or reopened.allow.print_highres)
            self.assertTrue(reopened.check_linearization(stream=io.StringIO()))
        with pk.Pdf.open(output, password="phase1-test-owner") as reopened:
            self.assertTrue(reopened.owner_password_matched)
        self.assertEqual(inspect_pdf(output, password="phase1-test-owner")["page_count"], 1)
        with pk.Pdf.open(source) as original:
            self.assertFalse(original.is_encrypted)

    def test_pdfa_associated_files_and_payload_hash_round_trip(self):
        source = self.directory / "archive.pdf"
        with pk.Pdf.new() as pdf:
            page_with_content(pdf, b"")
            with pdf.open_metadata(set_pikepdf_as_editor=False, update_docinfo=False) as meta:
                meta["pdfaid:part"] = "3"
                meta["pdfaid:conformance"] = "B"
            pdf.save(source, min_version="1.7", fix_metadata_version=False)
        data = self.directory / "test-data.txt"
        data.write_bytes(b"preserve original bytes\r\n")
        digest = hashlib.sha256(data.read_bytes()).hexdigest()
        for relationship in RELATIONSHIPS:
            with self.subTest(relationship=relationship):
                output = self.directory / f"archive-{relationship}.pdf"
                receipt = embed_attachment(source, output, data, relationship=relationship)
                self.assertEqual(receipt["pdfa_claim"], {"part": "3", "conformance": "B"})
                self.assertEqual(receipt["pdfa_conformance"], "not_validated")
                row, = list_attachments(output)
                self.assertEqual((row["relationship"], row["sha256"], row["mime_type"]),
                                 (relationship, digest, "text/plain"))
                self.assertTrue(row["associated"] and row["sha256_matches"])
                with pk.Pdf.open(output) as reopened:
                    spec, = reopened.Root.AF
                    self.assertEqual(str(spec.AFRelationship), "/" + relationship)
                    self.assertEqual(reopened.attachments[data.name].get_file().read_bytes(), data.read_bytes())
        with self.assertRaisesRegex(ValueError, "PDF_A_ENCRYPTION_PROHIBITED"):
            encrypt_and_linearize(source, self.directory / "invalid-encrypted.pdf",
                                  user_password="phase1-test-user", owner_password="phase1-test-owner")

    def test_ocg_visibility_and_three_dimensions_of_compare(self):
        source = self.directory / "blueprint.pdf"
        output = self.directory / "blueprint-hidden.pdf"
        with pk.Pdf.new() as pdf:
            page = page_with_content(pdf, b"""/OC /Visible BDC
                0.1 0.3 0.7 rg 32 200 210 62 re f
                BT /F1 16 Tf 50 260 Td (BLUEPRINT ANCHOR) Tj ET EMC""")
            page.Resources.Properties = make_layers(pdf)
            pdf.save(source)
        original = source.read_bytes()
        self.assertTrue(list_ocg_layers(source)[0]["visible"])
        result = set_ocg_visibility(source, output, layer=1, visible=False, verify_render=True)
        self.assertTrue(result["render_verified"])
        self.assertEqual(result["changed_pages"], [1])
        self.assertEqual(source.read_bytes(), original)
        self.assertFalse(list_ocg_layers(output)[0]["visible"])
        layer_changes = compare_pdfs(source, output)
        self.assertIn("ocg_layers", layer_changes["structure"])
        self.assertTrue(layer_changes["pages"][0]["pixels"]["heat_regions"])
        different = simple_pdf(self.directory / "different.pdf", b"BT /F1 16 Tf 24 290 Td (SECOND TEXT) Tj ET")
        comparison = compare_pdfs(source, different, start_page=1, page_limit=1, dpi=144)
        self.assertIn("BLUEPRINT ANCHOR", comparison["pages"][0]["text_diff"])
        self.assertIn("SECOND TEXT", comparison["pages"][0]["text_diff"])
        self.assertGreater(comparison["pages"][0]["pixels"]["changed_pixels"], 0)

    def test_handoff_file_is_portable_and_bound_to_bytes(self):
        artifact = simple_pdf(self.directory / "artifact.pdf")
        manifest = self.directory / "handoff.json"
        receipt = write_handoff(manifest, operation="pdf_session", artifacts={"pdf": artifact})
        self.assertEqual(receipt["schema"], "desktop-handoff-icd/v1")
        self.assertEqual(receipt, validate_handoff(manifest))
        artifact.write_bytes(artifact.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "HANDOFF_ARTIFACT_CHANGED"):
            validate_handoff(manifest)
