import hashlib
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
from pathlib import Path
from subprocess import CompletedProcess
from threading import Barrier
from unittest.mock import Mock, call, patch

from pypdf import PdfReader, PdfWriter
from pypdf.constants import PageLabelStyle
from pypdf.generic import ArrayObject, DecodedStreamObject, NameObject, NumberObject, RectangleObject, TextStringObject

from core.controller_auth import AuthorizationError, ControllerAuthorization
from core.session import DocumentSession, HostVersion, VersionConflict, file_identity
from core.wal import OperationConflict, OperationLedger
from engines.acrobat_preflight import AcrobatPreflight, _active_document
from engines.page_model import inspect_page_model
from engines.preflight_router import PreflightError, PreflightRouter, preflight_fix_operation, route_standard
from tests.fixtures import blank_pdf, dictionary, form_page, page_contents


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory(prefix="acrobat-core-test-"))
        self.root = Path(workspace)


class WalTests(WorkspaceTest):
    def test_normalized_request_binding_and_state_receipt(self):
        database = self.root / "operations.sqlite"
        ledger = OperationLedger(database)
        request = {"z": ["第一页", 2], "options": {"x": 1, "flag": True}}
        accepted = ledger.accept("abc", request)
        self.assertEqual(accepted.state, "accepted")
        self.assertEqual(accepted.request_sha256,
                         hashlib.sha256('{"options":{"flag":true,"x":1},"z":["第一页",2]}'.encode()).hexdigest())
        self.assertEqual(accepted, ledger.accept("abc", {"options": {"flag": True, "x": 1}, "z": ["第一页", 2]}))
        with self.assertRaises(OperationConflict):
            ledger.accept("abc", {"z": [2, "第一页"], "options": {"x": 1, "flag": True}})
        with self.assertRaises(ValueError):
            ledger.transition("abc", "accepted", "published")
        with self.assertRaises(OperationConflict):
            ledger.transition("abc", "verified", "published")
        for a, b in zip(("accepted", "applying", "staged", "verified"), ("applying", "staged", "verified", "published")):
            ledger.transition("abc", a, b, evidence={"observation": b})
        reopened = OperationLedger(database)
        self.assertEqual(reopened.get("abc").evidence, {"observation": "published"})
        self.assertEqual(reopened.accept("abc", request).state, "published")
        with closing(sqlite3.connect(database)) as connection:
            self.assertEqual(connection.execute("PRAGMA journal_mode").fetchone()[0], "wal")

    def test_four_cancellation_outcomes_and_recovery(self):
        ledger = OperationLedger(self.root / "operations.sqlite")
        for name in ("accepted", "applying", "staged", "verified", "publishing", "published"):
            ledger.accept(name, {})
            if name != "accepted":
                ledger.transition(name, "accepted", "applying")
            if name in {"staged", "verified", "publishing", "published"}:
                ledger.transition(name, "applying", "staged")
            if name in {"verified", "publishing", "published"}:
                ledger.transition(name, "staged", "verified")
        self.assertEqual(ledger.cancel("accepted"), "cancelled")
        self.assertEqual(ledger.cancel("staged"), "cancelled")
        self.assertEqual(ledger.cancel("verified"), "cancelled")
        self.assertEqual(ledger.cancel("applying"), "cancel_requested")
        with self.assertRaises(OperationConflict):
            ledger.transition("applying", "applying", "staged")
        self.assertEqual(ledger.finish_cancel("applying").state, "cancelled")
        ledger.transition("publishing", "verified", "needs_reconcile", evidence={"expected_sha256": "a" * 64})
        self.assertEqual(ledger.cancel("publishing"), "needs_reconcile")
        self.assertEqual(ledger.get("publishing").evidence["expected_sha256"], "a" * 64)
        ledger.transition("publishing", "needs_reconcile", "published")
        ledger.transition("published", "verified", "published")
        self.assertEqual(ledger.cancel("published"), "too_late")

    def test_concurrent_workers_can_claim_applying_once(self):
        ledger = OperationLedger(self.root / "operations.sqlite")
        ledger.accept("job", {})
        gate = Barrier(2)

        def transition():
            gate.wait(timeout=5)
            try:
                ledger.transition("job", "accepted", "applying")
                return "applying"
            except OperationConflict:
                return "conflict"

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(lambda _: transition(), range(2)), ["applying", "conflict"])


class SessionTests(WorkspaceTest):
    def test_single_staged_path_survives_steps_and_verifies_once(self):
        source = blank_pdf(self.root / "source.pdf")
        original = file_identity(source)
        output = self.root / "output.pdf"
        with DocumentSession(source, output, host_version=lambda: HostVersion(2, False)) as session:
            staged = session.staged_path
            self.assertEqual(session.version.disk, original)
            self.assertEqual(session.version.host, HostVersion(2, False))
            for key, value in (("/Title", "Example"), ("/Author", "Test writer")):
                writer = PdfWriter(clone_from=staged)
                writer.add_metadata({key: value})
                writer.write(staged)
            verify = Mock(side_effect=lambda f: (
                PdfReader(f).metadata.title == "Example" and PdfReader(f).metadata.author == "Test writer"))
            self.assertEqual(session.commit(verify), output)
            verify.assert_called_once_with(staged)
        self.assertFalse(staged.parent.exists())
        self.assertEqual(file_identity(source), original)
        self.assertEqual(PdfReader(output).metadata.title, "Example")

    def test_abort_failed_verifier_and_output_collision_leave_source_intact(self):
        source = blank_pdf(self.root / "source.pdf")
        original = file_identity(source)
        output = self.root / "output.pdf"
        with DocumentSession(source, output) as session:
            workspace = session.staged_path.parent
        self.assertFalse(workspace.exists())
        self.assertFalse(output.exists())
        with self.assertRaisesRegex(ValueError, "failed verification"), DocumentSession(source, output) as session:
            session.commit(lambda _: False)
        self.assertFalse(session.staged_path.parent.exists())
        self.assertFalse(output.exists())
        with DocumentSession(source, output) as session:
            output.write_bytes(b"created by another job")
            with self.assertRaises(FileExistsError):
                session.commit(lambda _: True)
        self.assertEqual(output.read_bytes(), b"created by another job")
        self.assertEqual(file_identity(source), original)

    def test_disk_identity_and_host_generation_or_dirty_change_block_commit(self):
        for target in ("disk", "generation", "dirty"):
            with self.subTest(target=target):
                original = blank_pdf(self.root / "original.pdf")
                host = [HostVersion(1, False)]
                output = self.root / "output.pdf"
                with DocumentSession(original, output, host_version=lambda: host[0]) as session:
                    def verify(staged):
                        if target == "disk":
                            blank_pdf(original, count=2)
                        else:
                            host[0] = HostVersion(2, False) if target == "generation" else HostVersion(1, True)
                        return True

                    with self.assertRaises(VersionConflict):
                        session.commit(verify)
                self.assertFalse(output.exists())
        with self.assertRaises(VersionConflict), DocumentSession(original, output, host_version=lambda: HostVersion(1, True)):
            self.fail("A dirty source must be rejected before staging")


class AuthorizationTests(WorkspaceTest):
    def setUp(self):
        super().setUp()
        self.target = blank_pdf(self.root / "staged.pdf").resolve()
        self.authorization = ControllerAuthorization(self.root / "authorization.sqlite")
        self.binding = {"job_id": "job", "input_sha256": "a" * 64, "staged_target": self.target,
                        "allowed_op": "preflight_fix|pdf/x-4|Named fix"}

    def test_single_consumer_rejects_other_job_hash_path_and_operation(self):
        token = self.authorization.issue(**self.binding)
        other = blank_pdf(self.root / "another.pdf")
        for changes in ({"job_id": "other"}, {"input_sha256": "b" * 64},
                        {"staged_target": other}, {"allowed_op": "another_op"}):
            with self.subTest(changes=changes), self.assertRaises(AuthorizationError):
                self.authorization.consume(token, **(self.binding | changes))
        self.assertEqual(self.authorization.consume(token, **self.binding), self.target)
        with self.assertRaises(AuthorizationError):
            self.authorization.consume(token, **self.binding)

    def test_concurrent_consumption_expiry_and_changed_staged_bytes(self):
        token = self.authorization.issue(**self.binding)
        gate = Barrier(2)

        def consume():
            gate.wait(timeout=5)
            try:
                return self.authorization.consume(token, **self.binding)
            except AuthorizationError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(lambda _: consume(), range(2)), [self.target, None])
        with patch("core.controller_auth.time.time", return_value=100):
            expiring = self.authorization.issue(**self.binding, ttl_seconds=2)
        with patch("core.controller_auth.time.time", return_value=102), self.assertRaises(AuthorizationError):
            self.authorization.consume(expiring, **self.binding)
        token = self.authorization.issue(**self.binding)
        blank_pdf(self.target, count=2)
        with self.assertRaises(AuthorizationError):
            self.authorization.consume(token, **self.binding)


class PreflightTests(WorkspaceTest):
    def test_native_forms_bootstrap_keeps_application_and_owns_one_view(self):
        source = blank_pdf(self.root / "private.pdf")
        app, view, forms = Mock(), Mock(), Mock()
        view.Open.return_value = True
        with patch("acrobat_mcp.com_scope", return_value=nullcontext()), patch(
            "win32com.client.Dispatch", side_effect={"AcroExch.App": app, "AcroExch.AVDoc": view,
                                                     "AFormAut.App": forms}.__getitem__,
        ) as dispatch:
            with _active_document(source) as active:
                self.assertEqual(active, (view, forms))
            self.assertEqual(dispatch.call_args_list,
                             [call("AcroExch.App"), call("AcroExch.AVDoc"), call("AFormAut.App")])
        self.assertEqual(view.mock_calls, [call.Open(str(source), ""), call.BringToFront(), call.Close(True)])
        self.assertEqual(app.mock_calls, [])

    def test_routing_and_read_only_script_guard(self):
        self.assertEqual(route_standard("PDF/A-2u").profile, "2u")
        self.assertEqual(route_standard("PDF/UA-2").profile, "ua2")
        self.assertEqual(route_standard("WTPDF").profile, "wt1a")
        self.assertEqual(route_standard("WTPDF-1.0-Reuse").profile, "wt1r")
        self.assertEqual(route_standard("PDF/X-6").engine, "acrobat_preflight")
        source = blank_pdf(self.root / "ordinary.pdf")
        before = file_identity(source)
        backend = Mock(spec=AcrobatPreflight)
        backend.preflight_check.return_value = {"errors": 2, "fixed": 0, "dirty_before": False, "dirty_after": False}
        with patch("engines.preflight_router.find_verapdf", side_effect=AssertionError("wrong validation engine")):
            result = PreflightRouter(acrobat=backend).check_only(source, "PDF/X-4:2008")
        backend.preflight_check.assert_called_once_with(source, "PDF/X-4:2008", installed=False, bOmitFixups=True)
        self.assertEqual(result["mode"], "check_only")
        self.assertIs(result["bOmitFixups"], True)
        self.assertFalse(result["compliant"])
        self.assertFalse(result["structure"]["passed"])
        self.assertEqual(file_identity(source), before)
        native = AcrobatPreflight()
        with patch("engines.acrobat_preflight.evaluate_on_copy") as execute:
            native.preflight_check(source, "By name", installed=True, bOmitFixups=True)
            script = execute.call_args.args[1]
            self.assertIn('Preflight.getProfileByName("By name")', script)
            self.assertIn("this.preflight(profile, true)", script)
            self.assertNotIn("this.preflight(profile, false)", script)
            with self.assertRaises(ValueError):
                native.preflight_check(source, "By name", installed=True, bOmitFixups=False)

    def test_native_fix_uses_positional_flag_and_saves_staged_path_only(self):
        target = blank_pdf(self.root / "private.pdf")
        view, forms = Mock(), Mock()
        with patch("engines.acrobat_preflight._active_document", return_value=nullcontext((view, forms))), patch(
            "engines.acrobat_preflight._execute", return_value={"fixed": 1, "dirty_after": True}
        ) as execute:
            result = AcrobatPreflight().preflight_fix(target, "By name", bOmitFixups=False)
        self.assertEqual(result["fixed"], 1)
        self.assertEqual(execute.call_args.args[:2], (forms, target))
        self.assertIn("this.preflight(profile, false)", execute.call_args.args[2])
        view.GetPDDoc.return_value.Save.assert_called_once_with(1, str(target))

    def test_unavailable_verapdf_and_machine_only_report(self):
        source = blank_pdf(self.root / "source.pdf")
        router = PreflightRouter()
        with patch("engines.preflight_router.find_verapdf", return_value=None):
            with self.assertRaisesRegex(PreflightError, "VALIDATOR_NOT_INSTALLED"):
                router.check_only(source, "PDF/A-2b")
        xml = b'<report><validationReport isCompliant="false" profileName="PDF/UA-2"/><batchSummary /></report>'
        process = CompletedProcess([], 1, stdout=xml, stderr=b"")
        with patch("engines.preflight_router.find_verapdf", return_value="veraPDF.bat"):
            with patch("engines.preflight_router.subprocess.run", return_value=process) as execute:
                verdict = router.check_only(source, "PDF/UA-2")
        self.assertEqual(execute.call_args.args[0], ["veraPDF.bat", "--format", "xml", "--flavour", "ua2", "document.pdf"])
        self.assertFalse(verdict["compliant"])
        self.assertTrue(verdict["machine_checks_only"])
        self.assertEqual(verdict["exit_code"], 1)

    def test_pdfx_icc_fingerprint_boxes_font_and_colour_evidence(self):
        source = self.root / "synthetic-pdfx.pdf"
        writer = PdfWriter()
        page = form_page(writer, 0, widget=False)
        page.trimbox = RectangleObject((30, 40, 410, 340))
        writer.add_metadata({"/GTS_PDFXVersion": "PDF/X-4"})
        data = bytearray(128)
        data[:4] = (128).to_bytes(4, "big")
        data[16:20] = b"RGB "
        data[36:40] = b"acsp"
        icc = DecodedStreamObject()
        icc.set_data(data)
        icc[NameObject("/N")] = NumberObject(3)
        intent = writer._add_object(dictionary(S=NameObject("/GTS_PDFX"),
                        OutputConditionIdentifier=TextStringObject("synthetic"), DestOutputProfile=writer._add_object(icc)))
        writer.root_object[NameObject("/OutputIntents")] = ArrayObject([intent])
        content = page.get_contents().get_data() + b"\n1 0 0 rg 30 40 10 10 re f\n"
        page_contents(writer, page, content)
        writer.write(source)
        backend = Mock(spec=AcrobatPreflight)
        backend.preflight_check.return_value = {"errors": 0, "fixed": 0, "dirty_before": False, "dirty_after": False}
        result = PreflightRouter(acrobat=backend).check_only(source, "PDF/X-4:2008", profile_name="Subset check")
        structure = result["structure"]
        self.assertIsNone(result["compliant"])
        self.assertEqual(structure["output_intents"][0]["icc_sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(structure["output_intents"][0]["icc_color_space"], "RGB")
        self.assertEqual(structure["pages"][0]["boxes"]["TrimBox"], [30, 40, 410, 340])
        self.assertEqual(structure["pages"][0]["pdfium_visible_box"], [20, 30, 420, 350])
        self.assertEqual(structure["pages"][0]["fonts"][0]["name"], "/Helvetica")
        self.assertFalse(structure["pages"][0]["fonts"][0]["embedded"])
        self.assertIn("/DeviceRGB", structure["pages"][0]["color_spaces"])

    def test_fix_authorized_for_staged_file_and_exact_profile_only(self):
        source = blank_pdf(self.root / "source.pdf")
        staged = blank_pdf(self.root / "staged.pdf")
        before = file_identity(source)
        authorization = ControllerAuthorization(self.root / "authorization.sqlite")
        token = authorization.issue(job_id="scoped", input_sha256=before.sha256, staged_target=staged,
                                    allowed_op=preflight_fix_operation("PDF/X-4", "Named fix"))
        backend = Mock(spec=AcrobatPreflight)

        def write_staged(path, profile, *, bOmitFixups):
            self.assertEqual(path, staged.resolve())
            self.assertEqual(profile, "Named fix")
            self.assertIs(bOmitFixups, False)
            blank_pdf(path, count=2)
            return {"errors": 0, "fixed": 1}

        backend.preflight_fix.side_effect = write_staged
        router = PreflightRouter(acrobat=backend)
        args = {"job_id": "scoped", "token": token, "staged_target": staged, "authorization": authorization}
        with self.assertRaises(AuthorizationError):
            router.fix_on_copy(source, "PDF/X-4", profile_name="Other fix", **args)
        backend.preflight_fix.assert_not_called()
        result = router.fix_on_copy(source, "PDF/X-4", profile_name="Named fix", **args)
        self.assertEqual(result["mode"], "fix_on_copy")
        self.assertEqual(len(PdfReader(staged).pages), 2)
        self.assertEqual(file_identity(source), before)
        with self.assertRaises(AuthorizationError):
            router.fix_on_copy(source, "PDF/X-4", profile_name="Named fix", **args)
        backend.preflight_fix.assert_called_once()


class PageModelTests(WorkspaceTest):
    def test_labels_destinations_signature_and_xfa(self):
        path = self.root / "form.pdf"
        writer = PdfWriter()
        writer.add_blank_page(420, 360)
        writer.add_blank_page(420, 360)
        writer.set_page_label(0, 0, PageLabelStyle.LOWERCASE_ROMAN, "Intro-", 2)
        writer.set_page_label(1, 1, PageLabelStyle.DECIMAL, "Body-", 9)
        writer.add_named_destination("second", 1)
        outline = writer.add_outline_item("Named target", 0)
        del outline.get_object()[NameObject("/A")]
        outline.get_object()[NameObject("/Dest")] = TextStringObject("second")
        broken = writer.add_outline_item("Missing target", 1)
        del broken.get_object()[NameObject("/A")]
        broken.get_object()[NameObject("/Dest")] = TextStringObject("missing")
        writer.add_outline_item("Direct target", 0)
        value = dictionary(Type=NameObject("/Sig"), ByteRange=ArrayObject(map(NumberObject, (0, 8, 24, 16))))
        signature = writer._add_object(dictionary(FT=NameObject("/Sig"), T=TextStringObject("Approval"),
                                                  V=writer._add_object(value)))
        xfa = DecodedStreamObject()
        xfa.set_data(b"<xfa/>")
        writer.root_object[NameObject("/AcroForm")] = writer._add_object(dictionary(
            SigFlags=NumberObject(3), Fields=ArrayObject([signature]), XFA=writer._add_object(xfa)))
        writer.write(path)
        value = inspect_page_model(path)
        self.assertEqual(value["pages"], [{"page": 1, "label": "Intro-ii"}, {"page": 2, "label": "Body-9"}])
        self.assertTrue(value["has_page_labels"])
        self.assertEqual(value["named_destinations"], {"second": 2})
        self.assertEqual([item["page"] for item in value["bookmarks"]], [2, None, 1])
        self.assertIn({"code": "BOOKMARK_TARGET_UNRESOLVED", "title": "Missing target"}, value["issues"])
        self.assertTrue(value["xfa"])
        self.assertTrue(value["has_signatures"])
        self.assertEqual(value["sig_flags"], 3)
        self.assertEqual(value["signature_fields"], [{"name": "Approval", "has_value": True, "byte_range": [0, 8, 24, 16]}])
