import asyncio
import re
import tempfile
import unittest
from pathlib import Path
from uuid import UUID, uuid4

import pikepdf as pk
from mcp import ClientSession
from pypdf import PdfReader

from bridge import native_api_pipe as pipe
from core.session import file_identity
from engines.conversion_optimize import NativeConversionError, convert_pdf
from tests.mcp_stdio import LEGACY, ROOT, acrobat_stdio
from tests.phase23_fixtures import ACCESSIBILITY_DEFECTS, ACCESSIBILITY_FIX, defective_tagged_pdf, loopback_exchange
from tests.test_phase1_mcp_surface import LEGACY_READ, LEGACY_WRITE, PHASE1_READ, PHASE1_WRITE, invoke


PHASE23_READ = {"pdf_accessibility_audit", "pdf_native_plugin_status"}
PHASE23_WRITE = {
    "pdf_apply_plan", "pdf_forms_edit", "pdf_annotations_edit", "pdf_convert",
    "pdf_accessibility_fix", "pdf_action_sequ_compile",
}
READ_TOOLS = LEGACY_READ | PHASE1_READ | PHASE23_READ
WRITE_TOOLS = LEGACY_WRITE | PHASE1_WRITE | PHASE23_WRITE


class NativePipeTests(unittest.TestCase):
    def test_reader_protected_mode_and_certified_policy(self):
        def no_transport(*_):
            self.fail("Reader request reached the pipe")

        reader = pipe.NativeConnector(policy=lambda: pipe.HostPolicy(product="Reader"), exchange=no_transport)
        rejected = reader.status()
        self.assertEqual(rejected["code"], "READER_PLUGIN_REJECTED")
        self.assertTrue(rejected["fallback_safe"])

        def unavailable(message, timeout):
            return pipe.exchange_named_pipe(message, timeout, name=pipe.PIPE_PREFIX + str(uuid4()))

        for policy, code in (
            (pipe.HostPolicy(protected_mode=True), "PROTECTED_MODE_BROKER_UNAVAILABLE"),
            (pipe.HostPolicy(certified_only=True), "CERTIFIED_PLUGINS_ONLY"),
        ):
            with self.subTest(code=code):
                checked = pipe.NativeConnector(policy=lambda: policy, exchange=unavailable).status()
                self.assertEqual((checked["state"], checked["code"], checked["fallback_safe"]),
                                 ("unavailable", code, True))

        def deny(message):
            magic, version, query, opcode, request_id, parameter = pipe.REQUEST.unpack(message)
            self.assertEqual((magic, version, query, opcode, parameter), (b"AAP1", 1, 0, 4, 1))
            return pipe.REPLY.pack(magic, version, 5, opcode, request_id, 0, pipe.HOST_PROTECTED)

        connector = pipe.NativeConnector(policy=pipe.HostPolicy,
            exchange=lambda data, timeout: loopback_exchange(data, timeout, respond=deny))
        denied = connector.call("convert_via_native_conv_id")
        self.assertEqual((denied["state"], denied["code"], denied["fallback_tool"], denied["fallback_safe"]),
                         ("policy_denied", "PROTECTED_MODE_POLICY_DENIED", "pdf_convert", True))
        self.assertTrue(denied["protected_mode"])

    def test_wire_binding_and_status_only_reconciliation(self):
        request_id = uuid4()
        flags = []

        def respond(message):
            magic, version, query, opcode, actual_id, parameter = pipe.REQUEST.unpack(message)
            self.assertEqual((magic, version, opcode, UUID(bytes=actual_id), parameter), (b"AAP1", 1, 4, request_id, 1))
            flags.append(query)
            echoed = actual_id if query else uuid4().bytes
            return pipe.REPLY.pack(magic, version, 0, opcode, echoed, 9, pipe.HOST_PROTECTED)

        connector = pipe.NativeConnector(policy=pipe.HostPolicy,
            exchange=lambda data, timeout: loopback_exchange(data, timeout, respond=respond))
        lost = connector.call("convert_via_native_conv_id", request_id=request_id)
        self.assertEqual((lost["state"], lost["code"], lost["fallback_safe"]),
                         ("needs_reconcile", "NATIVE_RESPONSE_BINDING_FAILED", False))
        found = connector.reconcile("convert_via_native_conv_id", request_id)
        self.assertEqual((found["state"], found["request_id"], found["query"]), ("ok", str(request_id), True))
        self.assertEqual(found["capabilities"], ["ping_capabilities", "convert_via_native_conv_id"])
        self.assertEqual(flags, [0, 1])

    def test_post_submission_timeout_cancels_owned_io_and_requires_reconciliation(self):
        request_id = uuid4()
        requests = []

        def no_reply(message):
            requests.append(pipe.REQUEST.unpack(message))
            return None

        connector = pipe.NativeConnector(policy=pipe.HostPolicy, timeout=1,
            exchange=lambda data, timeout: loopback_exchange(data, timeout, respond=no_reply))
        timed_out = connector.call("convert_via_native_conv_id", request_id=request_id)
        self.assertEqual(requests, [(b"AAP1", 1, 0, 4, request_id.bytes, 1)])
        self.assertEqual(timed_out["request_id"], str(request_id))
        self.assertEqual((timed_out["state"], timed_out["code"], timed_out["fallback_safe"]),
                         ("needs_reconcile", "NATIVE_PIPE_TIMEOUT", False))

    def test_local_conversion_fallback_preserves_source_and_require_native_blocks(self):
        with tempfile.TemporaryDirectory(prefix="acrobat-native-fallback-") as folder:
            root = Path(folder)
            source = defective_tagged_pdf(root / "source.pdf")
            before = file_identity(source)
            spool = root / "spool"
            connector = pipe.NativeConnector(policy=lambda: pipe.HostPolicy(product="Reader"),
                                             exchange=lambda *_: self.fail("Unexpected transport"))
            output = root / "fallback.txt"
            receipt = convert_pdf(source, output, target="txt", engine="prefer_native",
                                  connector=connector, native_spool=spool)
            self.assertEqual((receipt["engine"], receipt["native_fallback_reason"]),
                             ("local", "READER_PLUGIN_REJECTED"))
            self.assertIn("Section", output.read_text(encoding="utf-8"))
            blocked = root / "blocked.txt"
            with self.assertRaisesRegex(NativeConversionError, "READER_PLUGIN_REJECTED"):
                convert_pdf(source, blocked, target="txt", engine="require_native",
                            connector=connector, native_spool=spool)
            self.assertFalse(blocked.exists() or spool.exists())
            self.assertEqual(file_identity(source), before)

    def test_native_sources_retain_static_safety_boundaries(self):
        plugin = ROOT / "native_plugin"
        units = [p for p in sorted(plugin.rglob("*")) if p.suffix in {".cpp", ".hpp", ".def"}]
        self.assertGreaterEqual(len(units), 7)
        forbidden_calls = re.compile(
            r"\b(?:CreateProcess\w*|ShellExecute\w*|WinExec|system|_w?popen|_w?spawn\w*|"
            r"LoadLibrary\w*|GetProcAddress|WSAStartup|socket|WinHttp\w*|InternetOpen\w*|"
            r"RegSetValue\w*|AdjustTokenPrivileges|WriteProcessMemory|CreateRemoteThread|"
            r"AFExecuteThisScript|JSObject|ExecuteJavaScript)\b"
        )
        for path in units:
            with self.subTest(path=path.name):
                source = path.read_text(encoding="utf-8")
                self.assertIsNone(forbidden_calls.search(source))
                self.assertNotIn("JavaScripts/", source.replace("\\", "/"))
        endpoint = (plugin / "shared/PipeEndpoint.cpp").read_text(encoding="utf-8")
        for guard in ("TokenLogonSid", "PIPE_REJECT_REMOTE_CLIENTS", "GetNamedPipeClientSessionId",
                      "client_session == session", "FILE_FLAG_FIRST_PIPE_INSTANCE"):
            self.assertIn(guard, endpoint)
        protocol = (plugin / "shared/Protocol.hpp").read_text(encoding="utf-8")
        self.assertEqual(set(re.findall(r"case Command::(\w+):", protocol)), set(pipe.COMMANDS))
        self.assertIn("sizeof(Request) == 28", protocol)
        self.assertIn("sizeof(Reply) == 32", protocol)
        bridge = (plugin / "plugin/AcrobatAgentBridge.cpp").read_text(encoding="utf-8")
        for guard in ("PIHandshake", "acrobat_only()", "Setup", "FILE_ATTRIBUTE_REPARSE_POINT", "accessible_text_id"):
            self.assertIn(guard.lower(), bridge.lower())


class Phase23StdioTests(unittest.TestCase):
    def test_real_stdio_registration_and_phase23_calls(self):
        async def verify(root):
            source = defective_tagged_pdf(root / "source.pdf")
            original = file_identity(source)
            async with acrobat_stdio(root, import_trace=True) as (read, write):
                async with ClientSession(read, write) as session, asyncio.timeout(40):
                    self.assertEqual((await session.initialize()).protocol_version, LEGACY)
                    tools = {tool.name: tool for tool in (await session.list_tools()).tools}
                    self.assertEqual(set(tools), READ_TOOLS | WRITE_TOOLS)
                    self.assertEqual(len(tools), 39)
                    audit = await invoke(session, "pdf_accessibility_audit", file_path=str(source))
                    self.assertEqual({issue["code"] for issue in audit["issues"]}, ACCESSIBILITY_DEFECTS)
                    self.assertIsNone(audit["validator"]["compliant"])
                    repaired = root / "repaired.pdf"
                    await invoke(session, "pdf_accessibility_fix", file_path=str(source), output_path=str(repaired),
                                 fix=ACCESSIBILITY_FIX)
                    self.assertEqual((await invoke(session, "pdf_accessibility_audit", file_path=str(repaired)))["issues"], [])

                    form = root / "form.pdf"
                    await invoke(session, "pdf_forms_edit", file_path=str(repaired), output_path=str(form), edit={
                        "create": [{"kind": "text", "name": "form-code", "rect": [24, 100, 120, 124], "value": "0009"}],
                    })
                    self.assertEqual(PdfReader(form).get_fields()["form-code"]["/V"], "0009")
                    review = root / "review.pdf"
                    await invoke(session, "pdf_annotations_edit", file_path=str(form), output_path=str(review), edit={
                        "create": [{"kind": "Text", "name": "review", "rect": [25, 70, 45, 90], "contents": "Fixture"}],
                    })
                    with pk.Pdf.open(review) as pdf:
                        note, = [item for item in pdf.pages[0].obj.Annots if item.Subtype == pk.Name.Text]
                        self.assertEqual(str(note.Contents), "Fixture")
                    plan = root / "rotated.pdf"
                    receipt = await invoke(session, "pdf_apply_plan", file_path=str(review), output_path=str(plan),
                                           plan={"steps": [{"op": "rotate", "degrees": 90}]})
                    self.assertEqual(receipt["state"], "published")
                    self.assertEqual(PdfReader(plan).pages[0].rotation, 90)
                    text = root / "converted.txt"
                    await invoke(session, "pdf_convert", file_path=str(plan), output_path=str(text), format="txt")
                    self.assertIn("Section", text.read_text(encoding="utf-8"))
                    sequence = await invoke(session, "pdf_action_sequ_compile",
                                            action_path=str(ROOT / "examples/metadata-and-save.sequ"))
                    self.assertTrue(sequence["ready"])
                    # Parameter binding rejects a partial reconciliation without contacting any installed plug-in.
                    status = await session.call_tool("pdf_native_plugin_status", {"params": {"request_id": str(uuid4())}})
                    self.assertTrue(status.is_error)
                    self.assertIn("RECONCILIATION_REQUIRES_REQUEST_ID_AND_COMMAND", status.content[0].text)
            trace = (root / "mcp-stderr.txt").read_text(encoding="utf-8")
            imported = {line.rsplit("|", 1)[-1].strip().split(".", 1)[0].lower()
                        for line in trace.splitlines() if line.startswith("import time:") and "|" in line}
            self.assertTrue({"pypdfium2", "pikepdf", "mcp"} <= imported)
            self.assertFalse({"pymupdf", "fitz"} & imported)
            self.assertEqual(file_identity(source), original)

        with tempfile.TemporaryDirectory(prefix="acrobat-phase23-stdio-") as folder:
            asyncio.run(verify(Path(folder)))
