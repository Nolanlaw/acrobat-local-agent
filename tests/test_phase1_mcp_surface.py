import ast
import asyncio
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.mcpserver.exceptions import ToolError
from pypdf import PdfReader

from core import phase1_mcp
from core.controller_auth import AuthorizationError, ControllerAuthorization
from core.handoff import validate_handoff
from core.phase1_runtime import Phase1Error, Phase1Runtime
from core.wal import OperationLedger
from engines.preflight_router import PreflightRouter, preflight_fix_operation
from tests.phase1_fixtures import simple_pdf


ROOT = Path(__file__).resolve().parents[1]
SECRET = "PRIVATE-MCP-FIXTURE"
ORIGINAL = b"BT /F1 15 Tf 25 290 Td (VISIBLE " + SECRET.encode() + b" ANCHOR) Tj ET"
LEGACY_READ = {"acrobat_status", "acrobat_inspect_action", "acrobat_verify_action_output", "acrobat_inspect_pdf",
               "acrobat_read_page_text", "acrobat_list_bookmarks", "acrobat_list_form_fields", "acrobat_detect_form_fields"}
LEGACY_WRITE = {"acrobat_prepare_action", "acrobat_run_action", "acrobat_add_bates_numbers", "acrobat_assemble_pdf",
                "acrobat_fill_text_fields", "acrobat_ocr_pdf", "acrobat_set_checkboxes", "acrobat_create_form_fields",
                "acrobat_rotate_pdf", "acrobat_add_note"}
PHASE1_READ = {"pdf_inspect", "pdf_preflight_check", "pdf_verify_signature", "pdf_compare", "pdf_job_status"}
PHASE1_WRITE = {"pdf_session", "pdf_redact_and_sanitize", "pdf_preflight_fix", "pdf_sign",
                "pdf_encrypt_and_linearize", "pdf_manage_attachments", "pdf_ocg_layers", "pdf_job_cancel"}


async def invoke(session, tool, **params):
    reply = await session.call_tool(tool, {"params": params})
    if reply.is_error:
        raise AssertionError(f"Unexpected {tool} failure: {reply.content}")
    return reply.structured_content or json.loads(reply.content[0].text)


class McpPhase1Tests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="phase1-mcp-")
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.source = simple_pdf(self.directory / "input.pdf", ORIGINAL)
        self.output = self.directory / "result.pdf"
        self.ledger = self.directory / "ledger.sqlite"

    def test_real_stdio_legacy_and_phase1_registration_and_session_commit(self):
        async def run(errlog):
            server = StdioServerParameters(
                command=sys.executable, args=["-B", str(ROOT / "acrobat_mcp.py")], cwd=str(ROOT),
                env={"ACROBAT_OPERATION_LEDGER": str(self.ledger)},
            )
            async with stdio_client(server, errlog=errlog) as (read, write), ClientSession(read, write) as session:
                await session.initialize()
                tools = {tool.name: tool for tool in (await session.list_tools()).tools}
                prior_tools = LEGACY_READ | LEGACY_WRITE | PHASE1_READ | PHASE1_WRITE
                self.assertEqual(prior_tools - tools.keys(), set())
                for name in sorted(prior_tools):
                    tool = tools[name]
                    self.assertEqual(tool.input_schema["type"], "object")
                    self.assertEqual(tool.annotations.read_only_hint, name in LEGACY_READ | PHASE1_READ, name)
                    self.assertEqual(tool.annotations.idempotent_hint, name in LEGACY_READ | PHASE1_READ, name)
                    self.assertFalse(tool.annotations.destructive_hint, name)
                    self.assertEqual(tool.annotations.open_world_hint, name == "pdf_sign", name)
                self.assertIn("initial_value", str(tools["acrobat_create_form_fields"].input_schema))
                self.assertNotIn("bOmitFixups", str(tools["pdf_preflight_check"].input_schema))
                original = self.source.read_bytes()
                inspected = await invoke(session, "pdf_inspect", file_path=str(self.source), page_limit=1)
                self.assertEqual(inspected["pages"][0]["label"], "1")
                self.assertEqual(inspected["pages"][0]["fonts"][0]["name"], "/Helvetica")
                self.assertIn("named_destinations", inspected)
                self.assertEqual((await invoke(session, "pdf_manage_attachments", action="list",
                                               file_path=str(self.source)))["attachments"], [])
                self.assertEqual((await invoke(session, "pdf_ocg_layers", action="list",
                                               file_path=str(self.source)))["layers"], [])
                self.assertEqual(self.source.read_bytes(), original)
                self.assertFalse(self.ledger.exists())

                invalid = await session.call_tool("pdf_redact_and_sanitize", {"params": {
                    "file_path": str(self.source), "output_path": str(self.output), "keywords": [{"unknown": SECRET}],
                }})
                self.assertTrue(invalid.is_error)
                self.assertNotIn(SECRET, str(invalid))
                begun = await invoke(session, "pdf_session", action="begin", file_path=str(self.source),
                                     output_path=str(self.output))
                session_id = begun["session_id"]
                self.assertFalse(self.output.exists())
                self.assertEqual(Path(begun["staged_target"]).read_bytes(), original)
                redact_params = {"session_id": session_id, "job_id": "mcp-redaction", "keywords": [SECRET]}
                redacted = await invoke(session, "pdf_redact_and_sanitize", **redact_params)
                self.assertEqual(redacted["code"], "REDACTION_ZERO_RESIDUE")
                self.assertNotIn(SECRET, json.dumps(redacted))
                self.assertEqual(await invoke(session, "pdf_redact_and_sanitize", **redact_params), redacted)
                self.assertFalse(self.output.exists())
                job = await invoke(session, "pdf_job_status", job_id="mcp-redaction")
                self.assertEqual(job["state"], "published")
                self.assertEqual(job["evidence"]["result"], redacted)
                cancelled = await invoke(session, "pdf_job_cancel", job_id="mcp-redaction")
                self.assertEqual(cancelled["cancellation"], "too_late")
                manifest = self.directory / "result.handoff.json"
                closed = await invoke(session, "pdf_session", action="commit", session_id=session_id,
                                      handoff_path=str(manifest))
                self.assertEqual(closed["state"], "committed")
                self.assertEqual(validate_handoff(manifest), closed["handoff"])
                self.assertEqual(self.source.read_bytes(), original)
                observed = PdfReader(self.output).pages[0].extract_text()
                self.assertIn("VISIBLE", observed)
                self.assertIn("ANCHOR", observed)
                self.assertNotIn(SECRET, observed)
                self.assertFalse(Path(begun["staged_target"]).exists())

                throwaway = self.directory / "abort.pdf"
                begun = await invoke(session, "pdf_session", action="begin", file_path=str(self.source),
                                     output_path=str(throwaway))
                await invoke(session, "pdf_session", action="abort", session_id=begun["session_id"])
                self.assertFalse(throwaway.exists())
                self.assertFalse(Path(begun["staged_target"]).exists())

        log = self.directory / "stdio-stderr.txt"
        with log.open("w", encoding="utf-8") as errlog:
            asyncio.run(run(errlog))
        self.assertNotIn(SECRET, log.read_text(encoding="utf-8"))

    def test_preflight_routes_read_only_and_binds_fix_to_controller_copy(self):
        runtime = Phase1Runtime(OperationLedger(self.ledger))
        self.addCleanup(runtime.close)
        begun = runtime.begin(self.source, self.output)
        controller_path = self.directory / "controller.sqlite"
        auth = ControllerAuthorization(controller_path)
        staged = Path(begun["staged_target"])
        arguments = {"job_id": "native-fix-test", "input_sha256": begun["input_sha256"], "staged_target": staged,
                     "allowed_op": preflight_fix_operation("PDF/X-4:2008", "Fixture fix")}
        grant = auth.issue(**arguments)
        before = self.source.read_bytes()
        seen = []

        class Adapter:
            def preflight_check(self, source, profile, *, installed, bOmitFixups):
                seen.append(("check", source, bOmitFixups))
                return {"errors": 0, "fixed": 0, "dirty_before": False, "dirty_after": False}

            def preflight_fix(self, target, profile, *, bOmitFixups):
                seen.append(("fix", target, bOmitFixups))
                simple_pdf(target, b"BT /F1 15 Tf 25 290 Td (FIXED FIXTURE) Tj ET")
                return {"fixed": 1, "dirty_after": True}

        with patch.object(phase1_mcp, "_runtime", return_value=runtime), \
             patch.object(phase1_mcp, "_preflight_router", return_value=PreflightRouter(acrobat=Adapter())), \
             patch.dict(os.environ, {"ACROBAT_CONTROLLER_AUTH_DB": str(controller_path)}):
            check = phase1_mcp.pdf_preflight_check(phase1_mcp.CheckInput(
                file_path=str(self.source), standard="PDF/X-4:2008"
            ))
            self.assertIs(check["bOmitFixups"], True)
            with self.assertRaises(ToolError):
                phase1_mcp.pdf_preflight_fix(phase1_mcp.FixInput(
                    session_id=begun["session_id"], standard="PDF/X-4:2008", profile_name="Different profile",
                    job_id="bad-fix-test", authorization_token=grant,
                ))
            self.assertEqual(staged.read_bytes(), before)
            job = phase1_mcp.pdf_preflight_fix(phase1_mcp.FixInput(
                session_id=begun["session_id"], standard="PDF/X-4:2008", profile_name="Fixture fix",
                job_id=arguments["job_id"], authorization_token=grant,
            ))
            self.assertIs(job["evidence"]["result"]["bOmitFixups"], False)
        self.assertEqual(seen, [("check", self.source, True), ("fix", staged, False)])
        with self.assertRaises(AuthorizationError):
            auth.consume(grant, **arguments)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertFalse(self.output.exists())
        runtime.finish(begun["session_id"], commit=True)
        self.assertIn("FIXED FIXTURE", PdfReader(self.output).pages[0].extract_text())

    def test_running_job_cancellation_stops_publication(self):
        runtime = Phase1Runtime(OperationLedger(self.ledger))
        arrived = threading.Event()
        release = threading.Event()
        errors = []

        def mutate(source, output):
            arrived.set()
            if not release.wait(10):
                raise AssertionError("Cancellation test did not release the engine")
            simple_pdf(output)
            return {"verified": True}

        def run():
            try:
                runtime.apply(job_id="cancel-fixture", request={"operation": "fixture"}, mutate=mutate,
                              source=self.source, output=self.output)
            except Exception as error:
                errors.append(error)

        thread = threading.Thread(target=run)
        thread.start()
        try:
            self.assertTrue(arrived.wait(10))
            self.assertEqual(runtime.cancel("cancel-fixture")["cancellation"], "cancel_requested")
        finally:
            release.set()
            thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], Phase1Error)
        self.assertEqual(str(errors[0]), "JOB_CANCELLED")
        self.assertEqual(runtime.job_status("cancel-fixture")["state"], "cancelled")
        self.assertFalse(self.output.exists())

    def test_repo_ast_has_no_agpl_pdf_imports(self):
        banned = {"pymupdf", "fitz"}
        found = []
        for path in ROOT.rglob("*.py"):
            for expression in ast.walk(ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))):
                modules = ([alias.name for alias in expression.names] if isinstance(expression, ast.Import) else
                           [expression.module] if isinstance(expression, ast.ImportFrom) and expression.module else [])
                for module in modules:
                    if module.partition(".")[0].lower() in banned:
                        found.append((path.relative_to(ROOT).as_posix(), expression.lineno, module))
        self.assertEqual(found, [])
