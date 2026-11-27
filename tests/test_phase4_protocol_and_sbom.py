import asyncio
from importlib.metadata import distributions
from importlib.util import find_spec
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest

from jsonschema import Draft202012Validator
from mcp import ClientSession
from packaging.licenses import canonicalize_license_expression
from packaging.utils import canonicalize_name

from tests.mcp_stdio import LEGACY, MODERN, ROOT, TASKS, VERSION_KEY, acrobat_stdio, modern_params, rpc
from tests.phase1_fixtures import simple_pdf
from tests.test_phase23_native_and_mcp import READ_TOOLS, WRITE_TOOLS


REQUIRED_PARAMS = {
    "acrobat_add_bates_numbers": {"inputs", "output_dir"},
    "acrobat_add_note": {"file_path", "output_path", "text"},
    "acrobat_assemble_pdf": {"sources", "output_path"},
    "acrobat_create_form_fields": {"file_path", "output_path", "fields"},
    "acrobat_detect_form_fields": {"file_path"},
    "acrobat_fill_text_fields": {"file_path", "output_path", "values"},
    "acrobat_inspect_action": {"file_path"},
    "acrobat_inspect_pdf": {"file_path"},
    "acrobat_list_bookmarks": {"file_path"},
    "acrobat_list_form_fields": {"file_path"},
    "acrobat_ocr_pdf": {"file_path", "output_path"},
    "acrobat_prepare_action": {"file_path", "inputs", "output_dir"},
    "acrobat_read_page_text": {"file_path"},
    "acrobat_rotate_pdf": {"file_path", "output_path", "pages", "rotation"},
    "acrobat_run_action": {"file_path", "inputs", "output_dir"},
    "acrobat_set_checkboxes": {"file_path", "output_path", "values"},
    "acrobat_status": set(),
    "acrobat_verify_action_output": {"file_path"},
    "pdf_accessibility_audit": {"file_path"},
    "pdf_accessibility_fix": {"file_path", "output_path", "fix"},
    "pdf_action_sequ_compile": {"action_path"},
    "pdf_annotations_edit": {"file_path"},
    "pdf_apply_plan": {"file_path", "output_path", "plan"},
    "pdf_compare": {"left_path", "right_path"},
    "pdf_convert": set(),
    "pdf_encrypt_and_linearize": {"user_password", "owner_password"},
    "pdf_forms_edit": {"file_path"},
    "pdf_inspect": {"file_path"},
    "pdf_job_cancel": {"job_id"},
    "pdf_job_status": {"job_id"},
    "pdf_native_plugin_status": set(),
    "pdf_preflight_check": {"file_path", "standard"},
    "pdf_preflight_fix": {"session_id", "standard", "profile_name", "job_id", "authorization_token"},
    "pdf_redact_and_sanitize": set(),
    "pdf_sign": set(),
    "pdf_verify_signature": {"file_path"},
}
TAGGED_PARAMS = {
    "pdf_manage_attachments": {"list", "embed"},
    "pdf_ocg_layers": {"list", "set"},
    "pdf_session": {"begin", "status", "commit", "abort"},
}


class ProtocolTests(unittest.TestCase):
    def assert_contracts(self, listed):
        by_name = {tool["name"]: tool for tool in listed}
        self.assertEqual(len(listed), 39)
        self.assertEqual(set(by_name), READ_TOOLS | WRITE_TOOLS)
        self.assertEqual(set(by_name), REQUIRED_PARAMS.keys() | TAGGED_PARAMS.keys())
        for name, tool in by_name.items():
            with self.subTest(tool=name):
                self.assertTrue(tool["description"].strip())
                hints = tool["annotations"]
                self.assertIs(hints["readOnlyHint"], name in READ_TOOLS)
                self.assertIs(hints["idempotentHint"], name in READ_TOOLS)
                self.assertIs(hints["destructiveHint"], False)
                self.assertIs(hints["openWorldHint"], name == "pdf_sign")
                self.assertNotIn("taskSupport", tool.get("execution", {}))
                schema = tool["inputSchema"]
                Draft202012Validator.check_schema(schema)
                self.assertEqual(schema["type"], "object")
                if name == "acrobat_status":
                    self.assertEqual(schema["properties"], {})
                    self.assertFalse(schema.get("required"))
                    continue
                self.assertEqual(schema["required"], ["params"])
                params = schema["properties"]["params"]
                if name in TAGGED_PARAMS:
                    discriminator = params["discriminator"]
                    self.assertEqual(discriminator["propertyName"], "action")
                    self.assertEqual(set(discriminator["mapping"]), TAGGED_PARAMS[name])
                    for route in discriminator["mapping"].values():
                        self.assertFalse(schema["$defs"][route.rsplit("/", 1)[-1]]["additionalProperties"])
                else:
                    if "$ref" in params:
                        params = schema["$defs"][params["$ref"].rsplit("/", 1)[-1]]
                    self.assertEqual(set(params.get("required", [])), REQUIRED_PARAMS[name])
                    self.assertFalse(params["additionalProperties"])
        return {name: tool["inputSchema"] for name, tool in by_name.items()}

    def test_stateless_request_per_request_version_and_legacy_contracts(self):
        async def check(root):
            source = simple_pdf(root / "input.pdf")
            modern = root / "modern"
            modern.mkdir()
            async with acrobat_stdio(modern) as streams:
                # tools/list is the first request on the new process.
                first = (await rpc(streams, 1, "tools/list", modern_params()))["result"]
                self.assertEqual(first["resultType"], "complete")
                schemas = self.assert_contracts(first["tools"])
                check_args = {"params": {"file_path": str(source), "standard": "PDF/X-4:2008", "bOmitFixups": False}}
                self.assertFalse(Draft202012Validator(schemas["pdf_preflight_check"]).is_valid(check_args))
                wrong = modern_params()
                wrong["_meta"][VERSION_KEY] = "1990-01-01"
                denied = (await rpc(streams, 2, "tools/list", wrong))["error"]
                self.assertEqual(denied["code"], -32022)
                self.assertIn(MODERN, denied["data"]["supported"])
                invoked = (await rpc(streams, 3, "tools/call", modern_params(
                    name="pdf_inspect", arguments={"params": {"file_path": str(source), "page_limit": 1}},
                )))["result"]
                self.assertEqual(invoked["resultType"], "complete")
                self.assertFalse(invoked.get("isError", False))
                result = invoked.get("structuredContent") or json.loads(invoked["content"][0]["text"])
                self.assertEqual((result["page_count"], result["pages"][0]["label"]), (1, "1"))
                discovery = (await rpc(streams, 4, "server/discover", modern_params()))["result"]
                self.assertIn(MODERN, discovery["supportedVersions"])
                self.assertEqual(discovery["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], "acrobat-local")
                self.assertNotIn(TASKS, discovery["capabilities"].get("extensions", {}))

            legacy = root / "legacy"
            legacy.mkdir()
            async with acrobat_stdio(legacy) as (read, write):
                async with ClientSession(read, write) as session, asyncio.timeout(30):
                    handshake = await session.initialize()
                    self.assertEqual(handshake.protocol_version, LEGACY)
                    tools = (await session.list_tools()).tools
                    self.assertEqual(self.assert_contracts([
                        tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in tools
                    ]), schemas)
            self.assertFalse((modern / "jobs.sqlite").exists() or (legacy / "jobs.sqlite").exists())

        with tempfile.TemporaryDirectory(prefix="acrobat-protocol-") as directory:
            asyncio.run(check(Path(directory)))

    def test_client_configuration_examples_parse_and_share_one_stdio_command(self):
        docs = (ROOT / "docs/MCP_CLIENTS.md").read_text(encoding="utf-8")
        json_configs = [json.loads(block) for block in re.findall(r"```json\n(.*?)```", docs, flags=re.S)]
        self.assertEqual(len(json_configs), 3)
        toml_config, = re.findall(r"```toml\n(.*?)```", docs, flags=re.S)
        clients = [cfg["mcpServers"]["acrobat-local"] for cfg in json_configs]
        clients.append(tomllib.loads(toml_config)["mcp_servers"]["acrobat-local"])
        self.assertEqual({setting["command"] for setting in clients}, {"C:/Tools/acrobat-agent/.venv/Scripts/python.exe"})
        self.assertTrue(all(setting["args"] == ["-X", "utf8", "-B", "C:/Tools/acrobat-agent/acrobat_mcp.py"]
                            for setting in clients))
        self.assertTrue(all(setting.get("type", "stdio") == "stdio" for setting in clients))


class SbomTests(unittest.TestCase):
    def test_release_inventory_license_graph_and_reproducibility(self):
        candidate = ROOT / "SBOM.json"
        bom = json.loads(candidate.read_text(encoding="utf-8"))
        self.assertEqual((bom["bomFormat"], bom["specVersion"]), ("CycloneDX", "1.6"))
        components = {component["bom-ref"]: component for component in bom["components"]}
        self.assertEqual(len(components), len(bom["components"]))
        installed = {canonicalize_name(d.metadata["Name"]): d.version for d in distributions()}
        banned = {"pymupdf", "pymupdfb", "fitz"}
        self.assertFalse(banned & installed.keys())
        self.assertTrue(all(find_spec(name) is None for name in ("pymupdf", "fitz")))
        labels = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        self.assertEqual(labels["acrobat:pymupdf_family_distributions"], "0")
        python_components = []
        for component in components.values():
            expression, = [entry["expression"] for entry in component["licenses"]]
            self.assertEqual(canonicalize_license_expression(expression), expression)
            if "purl" in component:
                python_components.append(component)
                name, version = component["name"], component["version"]
                self.assertEqual(installed[name], version)
                self.assertEqual(component["purl"], f"pkg:pypi/{name}@{version}")
        self.assertEqual(len(python_components), int(labels["acrobat:python_distributions"]))
        graph = {entry["ref"]: set(entry["dependsOn"]) for entry in bom["dependencies"]}
        self.assertEqual(set(graph), set(components) | {"acrobat-local-agent"})
        self.assertTrue(set().union(*graph.values()) <= components.keys())
        signer = labels["acrobat:pyhanko_dependency_root"]
        self.assertEqual(components[signer]["licenses"], [{"expression": "MIT"}])
        self.assertEqual({components[child]["name"] for child in graph[signer]},
                         {"asn1crypto", "tzlocal", "pyhanko-certvalidator", "aiohttp", "cryptography", "lxml"})
        self.assertIn("native:opencv-ffmpeg", graph[f"pkg:pypi/opencv-python@{installed['opencv-python']}"])
        ffmpeg = components["native:opencv-ffmpeg"]
        self.assertEqual(ffmpeg["licenses"], [{"expression": "LGPL-2.1-or-later"}])
        self.assertRegex(ffmpeg["hashes"][0]["content"], r"^[0-9a-f]{64}$")
        files = next(p["value"] for p in ffmpeg["properties"] if p["name"] == "acrobat:files")
        self.assertEqual(json.loads(files), ["cv2/opencv_videoio_ffmpeg500_64.dll"])
        self.assertEqual(components["external:verapdf"]["licenses"], [{"expression": "GPL-3.0-or-later OR MPL-2.0"}])
        verified = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/generate_sbom.py"), "--check"],
                                  cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=30, check=False)
        self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
        self.assertIn("SBOM matches the installed Windows release environment", verified.stdout)
