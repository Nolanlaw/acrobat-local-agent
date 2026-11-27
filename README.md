<div align="center">

# Acrobat Local Agent

**Forensic-grade Windows MCP server for Adobe Acrobat & PDF workflows** — 7-vector zero-residue redaction, real `pyHanko` PAdES B-B/B-T signing, dual Preflight routing (`veraPDF` + Acrobat), full AcroForms/XFDF/PDF-UA, and an optional x64 `.api` + `PIBrokerSDK` native bridge.

[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6?logo=windows&logoColor=white)](#quickstart)
[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](#quickstart)
[![MCP](https://img.shields.io/badge/MCP-2026--07--28%20%7C%202025--11--25-111111)](docs/MCP_CLIENTS.md)
[![License](https://img.shields.io/badge/License-Apache--2.0-2EA44F)](LICENSE)
[![Zero PyMuPDF](https://img.shields.io/badge/Dependencies-Zero%20PyMuPDF-0E8A16)](SBOM.json)
[![AcrobatProBench](https://img.shields.io/badge/AcrobatProBench-25%2F25%20Pass-blue)](#benchmark--live-evidence)

[**简体中文**](README.zh-CN.md) · [**Quickstart**](#quickstart) · [**Architecture**](docs/ARCHITECTURE.md) · [**MCP Clients**](docs/MCP_CLIENTS.md) · [**x64 `.api` Native Bridge**](native_plugin/README.md) · [**SBOM**](SBOM.json)

</div>

---

## Why Acrobat Local Agent?

Thin PDF/COM wrappers draw black rectangles over secret text (leaving the underlying text selectable!), skip cryptographic verification, and choke on word-by-word COM loops. **Acrobat Local Agent** combines Adobe Acrobat DC IAC/x64 native APIs with deterministic forensic PDF engines:

| Dimension | Typical PDF / COM Wrappers | Acrobat Local Agent (`v2.0.1`) |
| --- | --- | --- |
| **Redaction Security** | Paints black boxes on top; secrets survive in streams, XObjects, metadata, or prior revisions | **7-vector forensic redaction + zero-residue oracle** (content streams, Form XObjects, annotations, forms, metadata/XMP, incremental history, raster pixels) — **7/7 attacks detected, 0 plaintext secret echo** |
| **Digital Signatures & Crypto** | Visual image stamps or unverified wrappers | Real **`pyHanko` PAdES B-B & RFC 3161 B-T** signing, revision coverage & **FieldMDP locked-field tamper detection**, **`pikepdf` AES-256 R6** encryption, linearization & PDF/A-3 `AFRelationship` |
| **Preflight & Accessibility** | Conflates checking with silent in-place mutation; no ISO PDF/A or PDF/UA validator | **Dual Preflight router**: external **`veraPDF` CLI** (verified live on **`1.30.4`** for PDF/A-2b, PDF/UA-1, WTPDF) + Acrobat `bOmitFixups=True` read-only PDF/X checks + controller-authorized staged fixes |
| **Speed & Batch Automation** | Word-by-word COM takes `12.4 s` / 100 pages; `.sequ` wizards pop modal dialogs | **`pypdfium2`** reads 100 pages in **`3.25 s`**; single-shot in-host **batch JS** in **`1.64 s`**; **`.sequ` unattended allowlist compiler**; composable **`pdf-op-plan/v1`** WAL pipelines |
| **Native x64 Plugin Ceiling** | Limited to IAC / JS surface | Optional x64 **`AcrobatAgentBridge.api` + `AcrobatAgentSandboxBroker.exe`** (Protected-Mode `PIBrokerSDK`, timeout I/O cancellation & `needs_reconcile`) — **verified live on Acrobat DC `26.1.21529.0`** |
| **License Transparency** | Bundles AGPL `PyMuPDF` (`fitz`) silently | **Zero `PyMuPDF` / Zero `fitz`**; full CycloneDX 1.6 [SBOM.json](SBOM.json) with explicit disclosure of Windows OpenCV FFmpeg (`LGPL-2.1-or-later`) and external `veraPDF` (`GPL-3.0-or-later OR MPL-2.0`) |

---

## Architecture

```mermaid
flowchart LR
    Client["MCP Client<br/>Claude Code · Cursor · Antigravity · Codex"] -->|"Stdio (MCP 2026-07-28 / 2025-11-25)"| Server["acrobat_mcp.py<br/>39 Typed Tools"]
    Server --> Guard["Session & Safety Layer<br/>WAL · Controller Auth · Private Copy Guards<br/>Signed / XFA Rewrite Protection"]
    Guard --> Engines["9-Domain Engines<br/>7-Vector Redaction · pyHanko PAdES · AES-256/OCG<br/>Forms/XFDF · Annots · .sequ Compiler · Convert/A11y"]
    Engines --> Local["Local Engines<br/>pikepdf · pypdfium2 · pypdf · RapidOCR"]
    Engines --> Host["Adobe Acrobat DC x64<br/>IAC/Batch JS + Optional .api / SandboxBroker"]
    Engines --> External["External ISO Validator<br/>veraPDF CLI (PDF/A · PDF/UA · WTPDF)"]
    Local --> Oracle["Post-Close Verifiers<br/>Zero-Residue Oracle · Signature Diff · Readback"]
    Host --> Oracle
    External --> Oracle
```

---

## Core Capabilities (39 MCP Tools across 9 Domains)

| Domain | What You Can Do | Key Tools |
| --- | --- | --- |
| **Forensic Redaction & Sanitization** | True 7-vector redaction with closed-file zero-residue verification; explicit 11-selector metadata/hidden-info sanitization matching Adobe Action Wizard keys. | `pdf_redact_and_sanitize`, `pdf_apply_plan` |
| **Digital Signatures & Archival Security** | Sign and verify PAdES B-B / RFC 3161 B-T signatures with FieldMDP & revision tamper detection; AES-256 R6 encryption & linearization; PDF/A-3 `AFRelationship` attachments. | `pdf_sign`, `pdf_verify_signature`, `pdf_encrypt_and_linearize`, `pdf_manage_attachments` |
| **Preflight & Accessibility (PDF/UA)** | Route PDF/A, PDF/UA, and WTPDF to `veraPDF`, PDF/X to read-only Acrobat Preflight, staged fixes under controller authorization, and Matterhorn checklist auditing/fixes. | `pdf_preflight_check`, `pdf_preflight_fix`, `pdf_accessibility_audit`, `pdf_accessibility_fix` |
| **Forms, Annotations & Page Assembly** | Create/fill/flatten AcroForms & XFDF; sticky notes/stamps/watermarks/headers/Bates numbering; selective page merge preserving bookmarks & logical page labels; local Chinese/Latin OCR. | `pdf_forms_edit`, `pdf_annotations_edit`, `acrobat_assemble_pdf`, `acrobat_ocr_pdf`, `acrobat_add_bates_numbers` |
| **Conversion, Comparison & Blueprints** | Convert PDF ↔ DOCX/XLSX/PPTX/HTML/TXT/PNG/JPEG/TIFF with readback checks; lossless optimization; text/pixel/structural diff; inspect/toggle CAD/blueprint OCG layers. | `pdf_convert`, `pdf_compare`, `pdf_ocg_layers`, `pdf_inspect` |
| **Action Wizard `.sequ` & Native Bridge** | Compile/audit `.sequ` XML against an unattended allowlist; stage/verify Acrobat desktop wizard runs; inspect or reconcile x64 `.api` / `SandboxBroker` native jobs. | `pdf_action_sequ_compile`, `acrobat_prepare_action`, `pdf_native_plugin_status`, `pdf_job_status`, `pdf_job_cancel` |

<details>
<summary><strong>View all 39 registered MCP tools</strong></summary>

- **Legacy-Compatible Core (18 tools):** `acrobat_status`, `acrobat_inspect_action`, `acrobat_prepare_action`, `acrobat_run_action`, `acrobat_verify_action_output`, `acrobat_add_bates_numbers`, `acrobat_inspect_pdf`, `acrobat_read_page_text`, `acrobat_list_bookmarks`, `acrobat_assemble_pdf`, `acrobat_list_form_fields`, `acrobat_fill_text_fields`, `acrobat_ocr_pdf`, `acrobat_detect_form_fields`, `acrobat_set_checkboxes`, `acrobat_create_form_fields`, `acrobat_rotate_pdf`, `acrobat_add_note`
- **v2.0 Forensic, Security, Preflight, Pipeline & Native Tools (21 tools):** `pdf_inspect`, `pdf_preflight_check`, `pdf_verify_signature`, `pdf_compare`, `pdf_job_status`, `pdf_session`, `pdf_redact_and_sanitize`, `pdf_preflight_fix`, `pdf_encrypt_and_linearize`, `pdf_manage_attachments`, `pdf_ocg_layers`, `pdf_job_cancel`, `pdf_sign`, `pdf_apply_plan`, `pdf_forms_edit`, `pdf_annotations_edit`, `pdf_convert`, `pdf_accessibility_audit`, `pdf_accessibility_fix`, `pdf_action_sequ_compile`, `pdf_native_plugin_status`

</details>

---

## Quickstart

### 1. Install in a dedicated Python 3.12 (x64) environment

```powershell
git clone https://github.com/Nolanlaw/acrobat-local-agent.git
cd acrobat-local-agent
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
# Optional: enable editable DOCX / XLSX / PPTX export
.\.venv\Scripts\python.exe -m pip install python-docx==1.2.0 openpyxl==3.1.5 python-pptx==1.0.2
```

### 2. Add to your MCP client

Drop this into Claude Code (`.mcp.json`), Cursor (`~/.cursor/mcp.json`), or Antigravity (`~/.gemini/config/mcp_config.json`) — see [docs/MCP_CLIENTS.md](docs/MCP_CLIENTS.md) for Codex TOML and verification checklists:

```json
{
  "mcpServers": {
    "acrobat-local": {
      "command": "C:/path/to/acrobat-local-agent/.venv/Scripts/python.exe",
      "args": [
        "-X", "utf8", "-B",
        "C:/path/to/acrobat-local-agent/acrobat_mcp.py"
      ],
      "env": {
        "PYTHONIOENCODING": "utf-8",
        "ACROBAT_VERAPDF": "C:/path/to/verapdf/verapdf.bat"
      }
    }
  }
}
```

> **`ACROBAT_VERAPDF` (Optional):** Point to your local `veraPDF` CLI launcher (or place `verapdf` on `PATH`) to enable live ISO PDF/A, PDF/UA, and WTPDF validation. Without it, `pdf_preflight_check` fails closed with `VALIDATOR_NOT_INSTALLED`.

---

## Try Asking Your Agent

- *"Permanently redact all occurrences of SSN and confidential client names in `contract_draft.pdf` into `contract_redacted.pdf`, strip hidden metadata, and confirm zero residue across all 7 vectors."*
- *"Verify every PAdES digital signature on `signed_agreement.pdf` and report whether any FieldMDP-locked form fields were tampered with in later revisions."*
- *"Run `pdf_preflight_check` against `PDF/A-2b` and `PDF/UA-1` using `veraPDF`, repair missing title/language/alt-text tags into a new copy, and output the remaining manual Matterhorn items."*

---

## Benchmark & Live Evidence

`AcrobatProBench` executes **25 end-to-end tasks across 9 professional PDF domains** plus **14 anti-cheating negative chaos tests**:

| Verification Surface | Observed Result | Scope & Notes |
| --- | --- | --- |
| **AcrobatProBench (25 tasks / 9 domains)** | **`25/25`** (`100%`) | P50 `129.82 ms` / P95 `6,146.66 ms` (incl. fixture setup & readback); `44/44` source files `0` bytes changed; `36/36` redaction surfaces `0` secret leaks |
| **Anti-Cheating Chaos & Metamorphic** | **`14/14`** negatives caught | Tampered signatures, residual redaction markers, handoff path escapes, forged controller tokens, read-only Preflight enforcement, Named Pipe timeout `needs_reconcile` |
| **Automated Test Suites** | **`81/81`** `pytest` (`143` subtests) · **`81/81`** `unittest` | Real MCP stdio verification of all 39 tools on both `2025-11-25` handshake and `2026-07-28` sessionless modes |
| **Live Host (`Acrobat.exe 26.1.21529.0` x64)** | **`.api` `NATIVE_OK` + live native conversion** | Loaded `AcrobatAgentBridge.api` + `AcrobatAgentSandboxBroker.exe`; executed real `convert_via_native_conv_id` (`com.adobe.acrobat.accesstext`) extracting live PDF text; P0 batch JS `1.64 s`, `pypdfium2` `3.25 s` / 100 pages |
| **Live External `veraPDF 1.30.4` CLI** | **3/3 ISO profiles live-verified** | Verified end-to-end through `acrobat-local` MCP for `PDF/A-2b`, `PDF/UA-1`, and `WTPDF` |

<details>
<summary><strong>Reproduce AcrobatProBench, Tests & SBOM Audit</strong></summary>

```powershell
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r benchmarks/requirements.txt
& $py -B benchmarks/acrobat_pro_bench.py --output "$env:TEMP/acrobat_pro_bench_smoke.json"
& $py -B scripts/generate_sbom.py --check
& $py -B -m pytest -q -p no:cacheprovider
& $py -B -m unittest discover -s tests -p "test_*.py" -v
```

</details>

<details>
<summary><strong>Optional: Build & Install x64 <code>AcrobatAgentBridge.api</code> + <code>AcrobatAgentSandboxBroker.exe</code></strong></summary>

Requires **Windows x64 MSVC (VS 2022 Build Tools)**, **CMake 3.25+**, and the official Windows x64 **Adobe Acrobat DC SDK** (with `PIBrokerSDK`) obtained directly from [Adobe Developer Console](https://developer.adobe.com/console/). No Adobe SDK files are bundled in this repository.

```powershell
# 1. Build SDK ipc_lib.lib (x64 Release)
msbuild.exe "<SDK>/PluginSupport/PIBrokerSDK/simple-ipc-lib/build/win/ipc_lib/ipc_lib.vcxproj" `
  /p:Configuration=Release /p:Platform=x64 /p:PlatformToolset=v143 /p:OutDir="C:/build/ipc/"

# 2. Configure, build & package .api + SandboxBroker
cmake -S native_plugin -B build-api -G Ninja -DCMAKE_BUILD_TYPE=Release `
  -DADOBE_PLUGIN_SUPPORT="<SDK>/PluginSupport" `
  -DADOBE_IPC_LIB="C:/build/ipc/ipc_lib.lib"
cmake --build build-api
cmake --install build-api --prefix build-api-pkg
```

See [native_plugin/README.md](native_plugin/README.md) for Protected Mode, Certified Plug-ins Only policy, and installation layout.

</details>

---

## License & Compliance

- **Repository License**: Licensed under the **[Apache License, Version 2.0](LICENSE)** (see [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).
- **Zero `PyMuPDF` / Transparent SBOM**: CycloneDX 1.6 [SBOM.json](SBOM.json) (`76` components, `0` PyMuPDF/`fitz`) transparently discloses the Windows `opencv-python` bundled FFmpeg DLL (`LGPL-2.1-or-later`, SHA-256 recorded), `pyHanko` (MIT), and optional out-of-process `veraPDF` (`GPL-3.0-or-later OR MPL-2.0`).
- **Disclaimer**: Independent project — not affiliated with, endorsed by, or sponsored by Adobe Inc.

---

> **Related Independent Projects** *(100% separate repositories with zero shared runtime or cross-repo imports)*:
> [`illustrator-local-agent`](https://github.com/Nolanlaw/illustrator-local-agent) (Adobe Illustrator prepress & vector MCP) · [`wps-local-agent`](https://github.com/Nolanlaw/wps-local-agent) (Zero-AGPL WPS Office Writer/ET/WPP/OFD MCP)
