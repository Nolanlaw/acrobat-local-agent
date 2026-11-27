# Acrobat Local Agent

[简体中文](README.zh-CN.md) · [MCP clients](docs/MCP_CLIENTS.md) · [Architecture](docs/ARCHITECTURE.md) · [SBOM](SBOM.json)

Acrobat Local Agent exposes 39 PDF tools over local MCP stdio on Windows. It combines Acrobat Pro IAC/COM with local PDF, Office export, OCR, and signature engines. A client supplies local file paths and gets either readback evidence or a new output file.

## Install and connect

Use Windows x64 and Python 3.12. Install from the repository root.

```powershell
py -3.12 -m venv .venv
$python = Join-Path $PWD '.venv/Scripts/python.exe'
& $python -m pip install -r requirements.txt
```

For the editable DOCX, XLSX, and PPTX exporters, install the additional pinned packages.

```powershell
& $python -m pip install python-docx==1.2.0 openpyxl==3.1.5 python-pptx==1.0.2
```

Add one `acrobat-local` stdio server using the absolute path to that Python interpreter. Its arguments are `-X`, `utf8`, `-B`, and the absolute path to `acrobat_mcp.py`. Start with `pdf_inspect` on a local PDF. Use `acrobat_status` to check local IAC availability before using native tools. The import and benchmark paths can run without loading Acrobat. [Four-client setup and wire verification](docs/MCP_CLIENTS.md).

## Workflows

| Workflow | Entry point and result |
| --- | --- |
| Inspect and navigate | `pdf_inspect` reports page geometry, labels, destinations, and fonts. `acrobat_assemble_pdf` with `preserve_bookmarks` preserves bookmark targets. Its local selected-page route also remaps custom page labels. |
| Redact and sanitize | `pdf_redact_and_sanitize` rewrites affected content and checks the closed PDF for residue before publication. `pdf_apply_plan` accepts the eleven explicit `sanitize` selectors used by the local Action Wizard compiler. Ambiguous overlapping objects require Acrobat. |
| Sign, encrypt and attach | `pdf_sign` and `pdf_verify_signature` report PAdES B-B/B-T, coverage by revision, trust, and modification policy. `pdf_encrypt_and_linearize` writes AES-256 copies. `pdf_manage_attachments` checks associated-file relationships and payload digests. |
| Review and decorate | `pdf_forms_edit` handles AcroForms, XFDF, and flattening. `pdf_annotations_edit` handles annotations and XFDF. Use `pdf_apply_plan` for watermarks, page-numbered headers and footers, and Bates stamps. |
| Convert and optimize | `pdf_convert` supports editable Office text exports, HTML/TXT, PNG/JPEG/TIFF, image or TXT input to PDF, and lossless optimization. Office exports reflow text. Image-to-PDF uses a 96-dpi placement grid. |
| Preflight and accessibility | `pdf_preflight_check` routes PDF/A, PDF/UA, and supported Well-Tagged PDF profiles to veraPDF. PDF/X uses Acrobat Preflight and structural checks. `pdf_preflight_fix` requires a controller-approved staged copy. `pdf_accessibility_audit` separates local checks, external validation and pending Matterhorn review. |
| Compose and hand off | `pdf_apply_plan` runs a `pdf-op-plan/v1` against one private document session. Set `handoff: true` for a sibling `handoff.manifest.v1.json` with the output path and digest. A stable job ID lets the client check or replay a publication. |
| Compare and inspect the bridge | `pdf_compare` reports text, pixels, and structure. `pdf_ocg_layers` inspects or toggles blueprint layers. `pdf_native_plugin_status` reports the optional Native API bridge and lets the caller reconcile an uncertain request. |

Use `pdf_action_sequ_compile` to see the full step report for an exported `.sequ`. The compiler requires explicit settings where the action asks for them. Supported local steps can run with `execute: true` against a new output path. For an action that needs Acrobat UI, `acrobat_prepare_action` stages the action package and PDF copies for import through Acrobat's Action Wizard. Inspect its file scope and save settings before running. [Adobe Action Wizard](https://helpx.adobe.com/acrobat/using/action-wizard-acrobat-pro.html).

### Validation and native dependencies

- Local accessibility repairs cover explicit language, title, display preferences, figure alternative text, heading levels, and table header attributes on an existing tag tree. Review reading order and other human checkpoints using the returned Matterhorn checklist. [PDF Association Matterhorn Protocol](https://pdfa.org/resource/the-matterhorn-protocol/).
- Set `ACROBAT_VERAPDF` to an absolute launcher path or put `verapdf` on PATH. A missing launcher yields `VALIDATOR_NOT_INSTALLED`. The benchmark uses a known-missing launcher to check this behavior. Set the appropriate use-case trust roots for signature checks. The optional eSig/DSS cross-check reports `not_configured` in the standalone checkout.
- The signed/XFA rewrite guards apply to the local copy engines. Plan and session examples always use a distinct output. The Acrobat SDK, compatible Acrobat host and broker approval are needed for the live `.api` route. [Native bridge build and policy details](native_plugin/README.md).

## Reproduce the release checks

```powershell
& $python -m pip install -r benchmarks/requirements.txt
& $python -B benchmarks/acrobat_pro_bench.py --output "$env:TEMP/acrobat_pro_bench_smoke.json"
& $python -B -m pytest -q -p no:cacheprovider
& $python -B -m unittest discover -s tests -p "test_*.py" -v
& $python -B scripts/generate_sbom.py --check
```

To recreate the exact wheel dependency versions in the Windows release inventory, use the pins from `SBOM.json` in a fresh environment instead of resolving the requirements with current transitive versions.

```powershell
$bom = Get-Content -Raw -Encoding UTF8 SBOM.json | ConvertFrom-Json
$pins = @($bom.components | Where-Object purl | ForEach-Object { "$($_.name)==$($_.version)" })
& $python -m pip install @pins
```

AcrobatProBench uses 25 synthetic questions across nine domains in five groups. The report includes each verdict, P50/P95 elapsed time, exact original-file checks, and confidential marker observations. It computes one-sided 95% binomial upper bounds using the number of monitored trials for each event. Native Acrobat certification, independent veraPDF/eSig/DSS results, and human Matterhorn observations require their own evidence. [Benchmark scope and result interpretation](docs/ARCHITECTURE.md#benchmark).

## Dependencies and licensing

The release inventory records zero installed AGPL PyMuPDF distributions and zero importable `fitz` bindings. PDFium is used for rendering and geometry, pypdf for structural/text inspection, and pikepdf/qpdf for PDF rewrites. The Windows `opencv-python` wheel includes the FFmpeg DLL `opencv_videoio_ffmpeg500_64.dll` under LGPL 2.1 or later. The SBOM records its SHA-256 and FFmpeg library versions. It also records pyHanko's MIT license and dependency licenses, and veraPDF's external GPLv3+ or MPL-2.0 option. Consult the wheel notices when redistributing binaries. [OpenCV wheel notices](https://github.com/opencv/opencv-python#licensing) · [FFmpeg license](https://www.ffmpeg.org/legal.html) · [veraPDF license](https://github.com/veraPDF/veraPDF-library#licensing).
