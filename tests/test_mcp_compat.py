import asyncio
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import acrobat_mcp
from tests.fixtures import blank_pdf


class McpCompatibilityTests(unittest.TestCase):
    def test_original_18_tools_and_new_form_argument(self):
        tools = {tool.name: tool for tool in asyncio.run(acrobat_mcp.mcp.list_tools())}
        self.assertEqual({name for name in tools if name.startswith("acrobat_")}, {
            "acrobat_status", "acrobat_inspect_action", "acrobat_prepare_action", "acrobat_run_action",
            "acrobat_verify_action_output", "acrobat_add_bates_numbers", "acrobat_inspect_pdf",
            "acrobat_read_page_text", "acrobat_list_bookmarks", "acrobat_assemble_pdf",
            "acrobat_list_form_fields", "acrobat_fill_text_fields", "acrobat_ocr_pdf",
            "acrobat_detect_form_fields", "acrobat_set_checkboxes", "acrobat_create_form_fields",
            "acrobat_rotate_pdf", "acrobat_add_note",
        })
        self.assertIn("initial_value", acrobat_mcp.NewField.model_json_schema()["properties"])
        self.assertIn("initial_value", str(tools["acrobat_create_form_fields"].input_schema))
        self.assertTrue(tools["acrobat_read_page_text"].annotations.read_only_hint)
        self.assertFalse(any(module.partition(".")[0] in {"pymupdf", "fitz"} for module in sys.modules))

    def test_normal_read_tool_uses_offline_path_by_default(self):
        with tempfile.TemporaryDirectory(prefix="acrobat-mcp-test-") as directory:
            source = blank_pdf(Path(directory) / "blank.pdf")
            with patch("acrobat_mcp.open_pdf", side_effect=AssertionError("Unexpected COM read")):
                result = acrobat_mcp.acrobat_read_page_text(acrobat_mcp.ReadTextInput(file_path=str(source)))
            self.assertTrue({"page", "file_path", "word_count", "start_word", "text", "next_word",
                             "needs_ocr", "engine"} <= result.keys())
            self.assertEqual((result["page"], result["page_count"], result["word_count"]), (1, 1, 0))
            self.assertTrue(result["needs_ocr"])

    def test_form_text_import_and_readback_both_use_exact_string(self):
        field = SimpleNamespace(type="text", richText=False, password=False, readonly=False, valueAsString="0009")

        class Form:
            numFields = 1

            def getNthFieldName(self, _index):
                return "test-field"

            def getField(self, _name):
                return field

            def importAnXFDF(self, path):
                self.imported_value = ET.parse(path).findtext(".//{*}value")

        form = Form()
        with patch.object(form, "importAnXFDF", wraps=form.importAnXFDF) as called:
            acrobat_mcp.import_form_text(form, {"test-field": "0009"})
            self.assertEqual(called.call_count, 1)
        self.assertEqual(form.imported_value, "0009")
        acrobat_mcp.verify_form_text(form, {"test-field": "0009"})
        field.valueAsString = "9"
        with self.assertRaisesRegex(acrobat_mcp.ToolError, "exact text"):
            acrobat_mcp.verify_form_text(form, {"test-field": "0009"})
