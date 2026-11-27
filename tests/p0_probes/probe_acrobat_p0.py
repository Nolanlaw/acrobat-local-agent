"""Run P0 against generated fixtures.

    python tests/p0_probes/probe_acrobat_p0.py --output acrobat-p0.json

With Acrobat enabled this can briefly bring a private test document to the
foreground. It never closes the Acrobat application or an existing user PDF.
Use --per-word-pages 100 for a measured full run, or --offline-only for the
PDFium and structural checks. Exit 2 means some native evidence is missing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unicodedata
from contextlib import closing
from dataclasses import asdict
from difflib import SequenceMatcher
from importlib.metadata import distribution
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from pypdf import PdfReader, PdfWriter

from core.session import file_identity
from engines.acrobat_preflight import AcrobatPreflight, evaluate_on_copy
from engines.pdf_geometry import PageFrame, open_pdfium
from engines.pdf_overlay import TextLine, add_text_overlay
from engines.pdfx_structure import inspect_pdfx_structure
from engines.preflight_router import PreflightError, PreflightRouter, find_verapdf

PAGE_COUNT = 100
STANDARD = "PDF/X-4:2008"
PARTS = ("activation", "batch", "per_word", "profiles", "check", "initial_value")


def fixture(path: Path) -> list[str]:
    """Write 100 pages with visually placed Chinese, Latin and numeric text."""
    writer = PdfWriter()
    expected = []
    frame = PageFrame((0, 0, 612, 792), 0)
    for number in range(1, PAGE_COUNT + 1):
        page = writer.add_blank_page(612, 792)
        lines = [f"P{number:04d} L{row:02d} 中文地质 样品编号 Acrobat sample 0009"
                 for row in range(1, 15)]
        add_text_overlay(writer, page, frame, [
            TextLine(line, 12, frame.text_matrix(54, 64 + row * 24)) for row, line in enumerate(lines)
        ], invisible=False)
        expected.append("\n".join(lines))
    writer.write(path)
    return expected


def compare(texts: list[str], reference: list[str]) -> dict:
    """Compare NFC text after removing whitespace introduced by layout engines."""
    def normalize(value: str) -> str:
        return "".join(unicodedata.normalize("NFC", value).split())

    same = 0
    matched = 0
    total = 0
    for read, expected in zip(texts, reference, strict=True):
        read, expected = normalize(read), normalize(expected)
        same += read == expected
        total += len(read) + len(expected)
        if read == expected:
            matched += len(expected)
        else:
            matched += sum(block.size for block in SequenceMatcher(None, read, expected, autojunk=False).get_matching_blocks())
    return {"pages_compared": len(texts), "exact_pages": same,
            "character_similarity": round(2 * matched / total, 6) if total else 1.0}


def pdfium_texts(path: Path) -> list[str]:
    with open_pdfium(path) as document:
        result = []
        for index in range(len(document)):
            with closing(document[index]) as page, closing(page.get_textpage()) as text:
                result.append(text.get_text_range())
        return result


def _word_calls(source: Path, limit: int) -> dict:
    from acrobat_mcp import com_scope, open_pdf

    with com_scope(), open_pdf(source) as document:
        js = document.GetJSObject()
        js._FlagAsMethod("getPageNumWords", "getPageNthWord")
        texts, word_counts = [], []
        started = time.perf_counter()
        for page in range(min(limit, int(document.GetNumPages()))):
            count = int(js.getPageNumWords(page))
            word_counts.append(count)
            texts.append("".join(str(js.getPageNthWord(page, index, False)) for index in range(count)))
        elapsed = time.perf_counter() - started
        js = None
    return {"texts": texts, "word_counts": word_counts, "word_calls": sum(word_counts),
            "token_extraction_seconds": round(elapsed, 6)}


def _initial_value(source: Path) -> dict:
    from acrobat_mcp import CreateFormInput, NewField, PdfInput, acrobat_create_form_fields, acrobat_list_form_fields

    output = source.parent / "leading-zero-output.pdf"
    original = file_identity(source)
    field = "P0LeadingZero"
    value = "0009"
    created = acrobat_create_form_fields(CreateFormInput(
        file_path=str(source), output_path=str(output),
        fields=[NewField(name=field, page=1, rect=(60, 110, 210, 135), initial_value=value)],
    ))
    native = acrobat_list_form_fields(PdfInput(file_path=str(output)))
    readback = next(row["value"] for row in native["fields"] if row["name"] == field)
    file_value = (PdfReader(output).get_fields() or {})[field]["/V"]
    preserved = readback == value and isinstance(file_value, str) and file_value == value
    return {"requested": value, "acrobat_reopen": readback, "pypdf_reopen": str(file_value),
            "leading_zero_preserved": preserved, "source_unchanged": file_identity(source) == original,
            "page_count": created["page_count"], "output_sha256": file_identity(output).sha256}


def _native(part: str, source: Path, limit: int, profile_name: str | None) -> dict:
    if part == "activation":
        from acrobat_mcp import acrobat_status, com_scope, open_pdf

        with com_scope(), open_pdf(source) as document:
            return {"registration": acrobat_status()["registered"], "opened_pages": int(document.GetNumPages())}
    if part == "batch":
        return evaluate_on_copy(source, """
            var started = new Date().getTime();
            var texts = [], counts = [];
            for (var page = 0; page < this.numPages; page++) {
                var words = [];
                var count = this.getPageNumWords(page);
                counts.push(count);
                for (var i = 0; i < count; i++) words.push(this.getPageNthWord(page, i, false));
                texts.push(words.join(""));
            }
            return {texts: texts, word_counts: counts,
                    token_extraction_seconds: (new Date().getTime() - started) / 1000};
        """)
    if part == "per_word":
        return _word_calls(source, limit)
    if part == "profiles":
        receipt = AcrobatPreflight().profile_catalog(source, profile_name)
        for profile in receipt["profiles"]:
            descriptor = json.dumps(profile, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
            profile["descriptor_sha256"] = hashlib.sha256(descriptor.encode("utf-8")).hexdigest()
        return receipt
    if part == "check":
        before = file_identity(source)
        router = PreflightRouter()
        result = router.check_only(source, STANDARD, profile_name=profile_name)
        result["source_unchanged"] = file_identity(source) == before
        return result
    return _initial_value(source)


def _child(args) -> int:
    try:
        result = _native(args.native_part, args.source, args.per_word_pages, args.profile_name)
    except Exception as error:
        cause = error
        hresult = None
        while cause is not None:
            hresult = getattr(cause, "hresult", None)
            if hresult is not None:
                break
            cause = cause.__cause__
        print(json.dumps({"status": "error", "exception": type(error).__name__, "error": str(error), "hresult": hresult}))
        return 1
    print(json.dumps({"status": "ok", **result}))
    return 0


def run_native_child(part: str, source: Path, args) -> dict:
    cmd = [sys.executable, "-B", "-X", "utf8", str(Path(__file__).resolve()),
           "--native-part", part, "--source", str(source), "--per-word-pages", str(args.per_word_pages)]
    if args.profile_name:
        cmd.extend(("--profile-name", args.profile_name))
    started = time.perf_counter()
    try:
        child = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                               timeout=args.timeout, check=False,
                               creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "timeout_seconds": args.timeout}
    duration = round(time.perf_counter() - started, 6)
    try:
        result = json.loads(child.stdout)
    except ValueError:
        result = {"status": "error", "error": "Child returned no JSON receipt", "stderr": child.stderr[-1000:]}
    return {**result, "child_exit_code": child.returncode, "wall_seconds": duration}


def _run(args, workspace: Path) -> tuple[dict, bool]:
    source = workspace / "mixed-100-pages.pdf"
    expected = fixture(source)
    ordinary = workspace / "ordinary.pdf"
    writer = PdfWriter()
    writer.add_blank_page(420, 360)
    writer.write(ordinary)
    started = time.perf_counter()
    offline = pdfium_texts(source)
    offline_record = {"status": "ok", "pages": len(offline), "document_opens": 1,
                      "seconds": round(time.perf_counter() - started, 6), "vs_fixture": compare(offline, expected)}
    structure = inspect_pdfx_structure(ordinary, STANDARD)
    executable = find_verapdf(args.verapdf)
    vera_record = {"executable": executable, "installed_on_path_or_configured": bool(executable)}
    if executable:
        try:
            vera_record["ordinary_pdf_a_1b_check"] = PreflightRouter(verapdf=Path(executable), timeout=args.timeout).check_only(
                ordinary, "PDF/A-1b")
        except PreflightError as error:
            vera_record.update(code=error.code, error=str(error))
    else:
        vera_record["code"] = "VALIDATOR_NOT_INSTALLED"
    opencv = distribution("opencv-python")
    ffmpeg = "cv2/opencv_videoio_ffmpeg500_64.dll"
    report = {"schema": "acrobat-p0-probe/v1",
              "dependencies": {"opencv_python_version": opencv.version, "windows_wheel_ffmpeg": {
                  "file": ffmpeg, "license": "LGPL-2.1",
                  "present": any(entry.as_posix() == ffmpeg and entry.locate().is_file() for entry in opencv.files or ()),
              }},
              "pdf_p0_1": {"fixture": asdict(file_identity(source)), "pdfium": offline_record},
              "pdf_p0_2": {"pdfx_structure": structure, "verapdf": vera_record},
              "pdf_p0_3": {}}
    parts = report["pdf_p0_1"]
    compliance = report["pdf_p0_2"]
    forms = report["pdf_p0_3"]
    if args.offline_only or os.name != "nt":
        reason = "offline_only" if args.offline_only else "windows_required"
        parts.update(acrobat_batch={"status": reason}, acrobat_per_word={"status": reason})
        compliance.update(acrobat_profiles={"status": reason}, acrobat_check={"status": reason})
        forms["acrobat_initial_value"] = {"status": reason}
        return report, args.offline_only and offline_record["vs_fixture"]["exact_pages"] == PAGE_COUNT

    from acrobat_mcp import acrobat_status

    report["acrobat_registration"] = acrobat_status()["registered"]
    activation = run_native_child("activation", source, args)
    report["acrobat_activation"] = activation
    blocked = activation["status"] != "ok"
    for part in PARTS[1:]:
        target = source if part in ("batch", "per_word") else ordinary
        result = {"status": "blocked", "reason": "Earlier Acrobat activation or call did not return"} if blocked else run_native_child(
            part, target, args)
        if result["status"] == "timeout":
            blocked = True
        if part in ("batch", "per_word"):
            texts = result.pop("texts", None)
            if texts is not None:
                sampled = len(texts)
                result["vs_fixture"] = compare(texts, expected[:sampled])
                result["vs_pdfium"] = compare(texts, offline[:sampled])
                if sampled == 0 or sampled != (PAGE_COUNT if part == "batch" else args.per_word_pages):
                    result["status"] = "unexpected_page_count"
                if part == "per_word" and 0 < sampled < PAGE_COUNT:
                    result["estimated_100_page_token_seconds"] = round(
                        result["token_extraction_seconds"] * PAGE_COUNT / sampled, 6)
                if part == "batch":
                    result["javascript_executions"] = 1
            parts[f"acrobat_{part}"] = result
        elif part == "initial_value":
            forms["acrobat_initial_value"] = result
        else:
            compliance[f"acrobat_{part}"] = result
    complete = (activation["status"] == "ok" and offline_record["vs_fixture"]["exact_pages"] == PAGE_COUNT
                and parts["acrobat_batch"]["status"] == parts["acrobat_per_word"]["status"] == "ok"
                and compliance["acrobat_profiles"].get("by_name") is not None
                and compliance["acrobat_check"].get("source_unchanged") is True
                and forms["acrobat_initial_value"].get("leading_zero_preserved") is True
                and forms["acrobat_initial_value"].get("source_unchanged") is True)
    return report, complete


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Write the JSON receipt to a new path")
    parser.add_argument("--timeout", type=float, default=45, help="Seconds allowed for each native child")
    parser.add_argument("--per-word-pages", type=int, default=5, help="Pages measured by per-word Acrobat RPC, from 1 to 100")
    parser.add_argument("--profile-name", help="Installed Acrobat profile name for exact lookup and check")
    parser.add_argument("--verapdf", type=Path, help="Explicit path to the veraPDF CLI launcher")
    parser.add_argument("--offline-only", action="store_true")
    parser.add_argument("--native-part", choices=PARTS, help=argparse.SUPPRESS)
    parser.add_argument("--source", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not (0 < args.timeout <= 600 and 1 <= args.per_word_pages <= PAGE_COUNT):
        parser.error("Use a timeout between 0 and 600 seconds and a per-word sample between 1 and 100 pages")
    if args.native_part:
        if args.source is None:
            parser.error("Native child requires its fixture path")
        return _child(args)
    with tempfile.TemporaryDirectory(prefix="acrobat-p0-probe-") as directory:
        report, complete = _run(args, Path(directory))
    report["complete"] = complete
    output = json.dumps(report, ensure_ascii=True, indent=2) + "\n"
    if args.output is None:
        print(output, end="")
    else:
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(output)
        print(f"P0 receipt: {args.output}")
    return 0 if complete else 2


if __name__ == "__main__":
    raise SystemExit(main())
