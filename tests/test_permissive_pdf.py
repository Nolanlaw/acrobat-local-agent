import ast
import os
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import numpy as np
from mcp.server.mcpserver.exceptions import ToolError
from pypdf import PdfReader, PdfWriter
from pypdf.constants import UserAccessPermissions
from pypdf.generic import NameObject, NumberObject

from desktop_pdf import add_bates_numbers, extract_page_text_fast, form_candidates, searchable_pdf
from engines.page_model import inspect_page_model
from engines.pdf_geometry import PageFrame, open_pdfium
from engines.pdf_overlay import TextLine, add_text_overlay
from tests.fixtures import blank_pdf, dictionary, form_page


class PermissivePdfTests(unittest.TestCase):
    def setUp(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory(prefix="acrobat-pdf-test-"))
        self.root = Path(workspace)

    def write_rotations(self, path: Path) -> Path:
        writer = PdfWriter()
        for rotation in (0, 90, 180, 270):
            form_page(writer, rotation)
        writer.add_metadata({"/Title": "Rotation and crop test"})
        writer.add_outline_item("Form", 2)
        writer.write(path)
        return path

    def test_text_pagination_and_placed_word_boxes(self):
        source = self.write_rotations(self.root / "forms.pdf")
        for index in range(4):
            with self.subTest(page=index + 1):
                result = extract_page_text_fast(source, index, start_word=0, max_words=2, include_word_boxes=True)
                self.assertEqual((result["page"], result["page_count"], result["word_count"], result["next_word"]),
                                 (index + 1, 4, 4, 2))
                self.assertEqual(result["text"].split(), ["Name:", "Agree"])
                self.assertEqual([box["text"] for box in result["word_boxes"]], ["Name:", "Agree"])
                x0, y0, x1, y1 = result["word_boxes"][0]["rect"]
                self.assertAlmostEqual(x0, 18, delta=1.5)
                self.assertTrue(50 < y0 < y1 < 74)
                self.assertLess(x1, 96)
                piece = extract_page_text_fast(source, index, 1, 3)
                self.assertEqual((piece["text"], piece["start_char"], piece["next_char"]), ("ame", 1, 4))
                rest = extract_page_text_fast(source, index, start_word=2, max_words=10)
                self.assertEqual(rest["text"].split(), ["Code", "Existing"])
                self.assertIsNone(rest["next_word"])
        with self.assertRaisesRegex(ToolError, "Page must be between"):
            extract_page_text_fast(source, 4)
        with self.assertRaisesRegex(ToolError, "start_char"):
            extract_page_text_fast(source, 0, 10000)
        blank = extract_page_text_fast(blank_pdf(self.root / "blank.pdf"), 0)
        self.assertTrue(blank["needs_ocr"])

    def test_read_respects_extraction_permission(self):
        source = self.root / "restricted.pdf"
        writer = PdfWriter()
        form_page(writer, 0, widget=False)
        permissions = UserAccessPermissions((4294967292 & ~int(UserAccessPermissions.EXTRACT)))
        writer.encrypt("", owner_password="synthetic-owner-password", permissions_flag=permissions)
        writer.write(source)
        with self.assertRaisesRegex(ToolError, "permissions prevent text extraction"):
            extract_page_text_fast(source, 0)

    def test_bates_numbering_reopens_and_lands_in_visual_footer(self):
        source = self.write_rotations(self.root / "forms.pdf")
        original = source.read_bytes()
        second = blank_pdf(self.root / "second.pdf")
        directory = self.root / "bates"
        result = add_bates_numbers([source, second], directory, 9, 4, "REF(", r")\A", "right", 14, 11)
        self.assertEqual((result["first"], result["last"]), (9, 13))
        saved = directory / "001.pdf"
        labels = [f"REF({number:04d})\\A" for number in range(9, 13)]
        self.assertEqual(inspect_page_model(saved, expected_bates=labels)["issues"], [])
        self.assertEqual(PdfReader(saved).metadata.title, "Rotation and crop test")
        self.assertEqual(inspect_page_model(saved)["bookmarks"][0]["page"], 3)
        for index, rotation in enumerate((0, 90, 180, 270)):
            page = PdfReader(saved).pages[index]
            self.assertEqual(page.rotation, rotation)
            self.assertIn("/Helvetica", [font.get_object()["/BaseFont"] for font in page["/Resources"]["/Font"].values()])
            footer = extract_page_text_fast(saved, index, include_word_boxes=True)["word_boxes"][-1]
            self.assertEqual(footer["text"], labels[index])
            height, width = (320, 400) if rotation % 180 == 0 else (400, 320)
            self.assertTrue(width - 140 < footer["rect"][0] < footer["rect"][2] <= width - 13)
            self.assertTrue(height - 35 < footer["rect"][1] < footer["rect"][3] <= height - 13)
        self.assertEqual(source.read_bytes(), original)

    def test_bates_rejects_existing_output_invalid_geometry_overflow_and_protected_input(self):
        source = blank_pdf(self.root / "blank.pdf", count=2)
        output = self.root / "output"
        self.assertRaisesRegex(ToolError, "digit count", add_bates_numbers,
                               [source], output, 999, 3, "", "", "center", 10, 9)
        self.assertRaisesRegex(ToolError, "outside", add_bates_numbers,
                               [source], output, 1, 4, "X" * 30, "", "center", 100, 30)
        self.assertFalse(output.exists())
        output.mkdir()
        (output / "user-file").write_bytes(b"keep")
        self.assertRaisesRegex(ToolError, "Output exists", add_bates_numbers,
                               [source], output, 1, 4, "", "", "center", 10, 9)
        self.assertEqual((output / "user-file").read_bytes(), b"keep")

        signatures = self.root / "signature.pdf"
        writer = PdfWriter(clone_from=source)
        writer.root_object[NameObject("/AcroForm")] = writer._add_object(dictionary(SigFlags=NumberObject(3)))
        writer.write(signatures)
        self.assertRaisesRegex(ToolError, "signature fields", add_bates_numbers,
                               [signatures], self.root / "never", 1, 4, "", "", "left", 10, 9)
        encrypted = self.root / "locked.pdf"
        writer = PdfWriter(clone_from=source)
        writer.encrypt("synthetic-password")
        writer.write(encrypted)
        self.assertRaisesRegex(ToolError, "unlocked", searchable_pdf,
                               encrypted, self.root / "never.pdf", None, 150, True)

    def test_form_candidates_detect_text_checkbox_line_and_exclude_widget(self):
        source = self.write_rotations(self.root / "forms.pdf")
        found = form_candidates(source, [1, 2, 3, 4, 2], False)
        for number in range(1, 5):
            with self.subTest(page=number):
                page = [field for field in found if field["page"] == number]
                self.assertEqual([(f["label"], f["type"], f["evidence"]) for f in page],
                                 [("Name", "text", "box"), ("Agree", "checkbox", "square"), ("Code", "text", "line")])
                for field, rect in zip(page, ((96, 50, 216, 74), (96, 109, 109, 122), (96, 162, 216, 179))):
                    for actual, expected in zip(field["rect"], rect):
                        self.assertAlmostEqual(actual, expected, delta=1.5)

    def test_scanned_checkbox_label_can_span_the_square(self):
        from PIL import Image, ImageDraw

        source = self.root / "scan.pdf"
        image = Image.new("RGB", (920, 720), "white")
        ImageDraw.Draw(image).rectangle((220, 233, 246, 259), outline="black", width=3)
        image.save(source, "PDF", resolution=144)
        # RapidOCR can include the leading square in the line bounds.
        rows = [([[214, 228], [360, 228], [360, 277], [214, 277]], " Agree", 0.99)]
        with patch("desktop_pdf.png_ocr", return_value=rows):
            candidates = form_candidates(source, [1], True)
        self.assertEqual([(item["type"], item["label"]) for item in candidates], [("checkbox", "Agree")])

    def test_ocr_writes_invisible_bilingual_text_at_rotated_polygon_and_reopens(self):
        # Rasterize a known digital fixture first, then remove its selectable layer.
        sentence = "Acrobat 中文测试 0009 café 𠀀"
        writer = PdfWriter()
        page = writer.add_blank_page(300, 260)
        frame = PageFrame((0, 0, 300, 260), 0)
        add_text_overlay(writer, page, frame, [TextLine(sentence, 15, frame.text_matrix(40, 75))], invisible=False)
        rendered = self.root / "digital.pdf"
        writer.write(rendered)
        raster = self.root / "raster.pdf"
        with open_pdfium(rendered) as doc, closing(doc[0]) as pdf_page, closing(pdf_page.render(scale=2)) as bitmap:
            bitmap.to_pil().convert("RGB").save(raster, "PDF", resolution=144)

        writer = PdfWriter()
        image_pdf = PdfReader(raster)
        for rotation in (0, 90, 180, 270):
            page = writer.add_page(image_pdf.pages[0])
            page.cropbox.lower_left = (12, 10)
            page.cropbox.upper_right = (288, 250)
            page.rotate(rotation)
        source = self.root / "scan.pdf"
        writer.write(source)
        self.assertTrue(extract_page_text_fast(source, 0)["needs_ocr"])
        rows = [
            ([[60, 80], [440, 80], [440, 120], [60, 120]], sentence, 0.99),
            ([[60, 140], [160, 140], [160, 160], [60, 160]], "drop-me", 0.4),
        ]
        output = self.root / "search.pdf"
        with patch("desktop_pdf.png_ocr", return_value=rows) as ocr:
            receipt = searchable_pdf(source, output, [1, 2, 3, 4], 144, True)
        self.assertEqual(ocr.call_count, 4)
        self.assertEqual([entry["lines"] for entry in receipt["processed"]], [1, 1, 1, 1])
        for index in range(4):
            with self.subTest(page=index + 1):
                page = PdfReader(output).pages[index]
                self.assertIn(sentence, page.extract_text())
                self.assertNotIn("drop-me", page.extract_text())
                self.assertIn(([3], b"Tr"), page.get_contents().operations)
                fast = extract_page_text_fast(output, index, include_word_boxes=True)
                self.assertEqual(fast["text"], sentence)
                first = fast["word_boxes"][0]["rect"]
                self.assertAlmostEqual(first[0], 30, delta=2)
                self.assertTrue(39 < first[1] < first[3] < 62)
                with open_pdfium(source) as original, open_pdfium(output) as saved:
                    with closing(original[index]) as a, closing(saved[index]) as b:
                        with closing(a.render()) as before, closing(b.render()) as after:
                            np.testing.assert_array_equal(before.to_numpy(), after.to_numpy())

    def test_selective_ocr_preserves_text_and_reports_empty_image(self):
        source = self.root / "mixed.pdf"
        writer = PdfWriter()
        form_page(writer, 0, widget=False)
        writer.add_blank_page(420, 360)
        writer.write(source)
        with patch("desktop_pdf.png_ocr", return_value=[]) as ocr:
            result = searchable_pdf(source, self.root / "no-ocr.pdf", None, 144, True)
        self.assertEqual(result["skipped_text"], [1])
        self.assertEqual(result["no_text_detected"], [2])
        self.assertEqual(ocr.call_count, 1)

    def test_repository_contains_no_restricted_pdf_imports(self):
        root = Path(__file__).resolve().parents[1]
        forbidden = {"pymupdf", "fitz"}
        for directory, folders, files in os.walk(root):
            folders[:] = [f for f in folders if not f.startswith(".") and f not in {"venv", "__pycache__"}]
            for name in files:
                if not name.endswith(".py"):
                    continue
                path = Path(directory) / name
                for node in ast.walk(ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))):
                    imports = [a.name for a in node.names] if isinstance(node, ast.Import) else []
                    if isinstance(node, ast.ImportFrom) and node.module:
                        imports.append(node.module)
                    for module in imports:
                        self.assertNotIn(module.partition(".")[0], forbidden, f"{path}:{node.lineno}")
        requirements = (root / "requirements.txt").read_text(encoding="utf-8")
        self.assertTrue(forbidden.isdisjoint(line.lower().split("==")[0].strip() for line in requirements.splitlines()))

    def test_requirements_disclose_windows_opencv_ffmpeg(self):
        requirements = (Path(__file__).resolve().parents[1] / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("opencv-python==5.0.0.93", requirements.splitlines())
        self.assertIn("opencv_videoio_ffmpeg500_64.dll (FFmpeg, LGPL-2.1)", requirements)
