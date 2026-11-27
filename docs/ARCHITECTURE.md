# Acrobat Local Agent architecture

The Windows stdio entry point is `acrobat_mcp.py`. It registers 18 original Acrobat tools, 13 Phase 1 tools, and eight Phase 2+3 tools. The pinned MCP SDK serves both the 2025-11-25 handshake and the 2026-07-28 stateless wire. The two lifecycles expose the same tool input schemas. [Client configurations and protocol checks](MCP_CLIENTS.md).

## Execution routes

| Layer | What runs there |
| --- | --- |
| Acrobat IAC/COM | Legacy document operations, Acrobat-specific form features, Acrobat Preflight profiles, and workflow staging for Action Wizard. COM wrappers own the document handles they open. Acrobat remains the editor for tasks that need an interactive/native feature. |
| Local engines | PDFium renders and reads page geometry, pypdf reads text and structure, pikepdf/qpdf rewrites objects, and RapidOCR provides local scan recognition. pyHanko performs incremental signing and revision analysis. Office converters reopen outputs with python-docx, openpyxl, and python-pptx. Pillow verifies raster outputs. |
| Local document state | `core.session` binds the source file identity and stages a copy. `core.phase1_runtime` executes the operation and uses the SQLite WAL to bind the job request and verified result to the output digest. File publication requires a new destination. |
| External native bridge | `bridge/native_api_pipe.py` exchanges fixed messages with an optional Windows `.api` endpoint or Adobe Protected Mode broker. The checked-in C++ code restricts access to the Windows logon session and uses a fixed command allowlist. |

## Copies, receipts and authorization

A standalone write operates in a private working directory and checks the source's identity and candidate readback before publication. `pdf_apply_plan` validates and executes ordered `pdf-op-plan/v1` steps in one document session. It reopens the PDF and checks geometry, navigation, modified structures, and relevant text or raster readback for the selected steps. A failed step prevents candidate publication. Signing and optimization obey the source protection checks. An explicitly authorized unsigned redaction derivative is a separate operation.

The optional `handoff.manifest.v1.json` is published alongside the PDF after its release, with relative path, size and SHA-256. The PDF and manifest are separate files. A retry with the same bound job ID can reconcile a completed PDF and produce a missing manifest. Put each job that needs a sidecar in its own output directory.

A controller owns the grant database and staged file for Acrobat fixups. The grant binds expiry, job ID, operation, source digest, staged path and staged digest. The read-only tool supplies `bOmitFixups=True`. Only the authorized fix route calls the adapter with `False`. Action Wizard compilation lists unsupported or prompted steps and can run a plan once all steps are resolved. The overlapping-object selector requests a native workflow if the local check finds ambiguous overlaps.

## Validation boundaries

| Feature | Evidence and boundary |
| --- | --- |
| PDF/A, PDF/UA, WTPDF | veraPDF CLI through the matching profile. Missing tool returns `VALIDATOR_NOT_INSTALLED`. A PDF/A identification claim plus a correct attachment relationship and checksum is structural evidence. |
| PDF/X | Acrobat Preflight applies the requested check-only profile. Local checks evaluate PDF/X structure. A site-specific profile can check a subset of conformance rules. veraPDF is outside this route. |
| Accessibility repairs | A local tag and metadata audit reports defects and targeted repairs. The Matterhorn 1.1 checklist leaves reading order, screen-reader observations, figure meaning, and other manual checks pending. |
| PAdES | pyHanko verifies cryptographic integrity, certificate trust, signed-revision coverage and DocMDP/FieldMDP. The B-T case uses an offline RFC 3161 issuer and temporary test roots. eSig/DSS is an independent external validation option and is unconfigured in the test environment. |
| Acrobat native API | Source inspection and an actual Windows Named Pipe loopback test establish the local transport and degradation behavior. The Reader and policy decisions in the suite use fixture responses. Building, signing, loading and certifying the Adobe plug-in require the SDK and an eligible licensed host. |

The native bridge reserves the fixed Preflight and ClearScan commands and currently exposes Adobe's accessible-text conversion ID where that handler is available. Use `pdf_preflight_check` and `acrobat_ocr_pdf` for the supported Preflight and local OCR routes. After a submitted request returns an uncertain result, use its request ID for status reconciliation before choosing any fallback. [Native bridge protocol and build](../native_plugin/README.md).

## Benchmark

AcrobatProBench runs these five groups of five questions. Inputs are created under the system temporary directory or retrieved from checked-in synthetic fixtures. The driver invokes repository engines and the stdio entry point, and checkers reopen artifacts or inspect independently produced validation results.

| IDs | Checks |
| --- | --- |
| Q01–Q05 | Text and raster redaction, 11 cleanup selectors, seven residue classes, and confidential markers across output, validator errors, stdio responses, and a job ledger. |
| Q06–Q10 | PAdES B-B and B-T, single-byte and incremental changes, locked form fields, AES-256, and PDF/A-3 associated file readback. |
| Q11–Q15 | Six AcroForm control kinds plus an unsigned signature widget, XFDF with leading zeros, flattening, XFA protection, and review annotations with page decoration. |
| Q16–Q20 | PDF/X and veraPDF routing, authorized staged fixups, `.sequ` allowlist decisions, editable Office/raster conversion and inverse image conversion, linearized optimization. |
| Q21–Q25 | PDF/UA defect detection and repairs, OCG blueprints, text/pixel/structure comparison, one staged plan with a verified handoff, and safe native fallback. |

```powershell
& .\.venv\Scripts\python.exe -B benchmarks/acrobat_pro_bench.py --output "$env:TEMP/acrobat_pro_bench_smoke.json"
```

The CLI exits 1 if a question or an original-file/confidential-marker check fails. `--repeat` repeats all questions and reports each repetition. P50 and P95 are nearest-rank percentiles over per-question elapsed time, including fixture creation, execution and readback. Expect cold OCR initialization to contribute to the upper tail.

The damage count is the number of watched inputs whose bytes changed or whose file disappeared. The leak count is the number of observed surfaces containing their designated synthetic marker. A question can contribute several observations. The one-sided 95% Clopper–Pearson bound counts each monitored question as one binary trial per event. With zero observed bad trials in `n` monitored trials, the upper rate is `1 - 0.05 ** (1 / n)`. Record the different denominators when comparing runs. That calculation assumes independent Bernoulli trials, while the benchmark intentionally shares parsers and fixtures across questions.

`tests/test_phase4_metamorphic_chaos.py` additionally checks merge/extract navigation and labels, complete XFDF value round trips, and four quarter-turns. It challenges validators with 14 failed-control samples spanning PDF signature integrity, seven redaction residue classes, manifest containment, controller grant binding, and read-only Preflight. Positive controls exercise the matching clean paths.

## Release inventory

`scripts/generate_sbom.py` builds a CycloneDX 1.6 inventory from the Windows x64 dependency closure of `requirements.txt` and the benchmark requirements. It resolves active dependency markers and extras, validates package license expressions, preserves wheel notice paths, and records SHA-256 for selected installed native libraries. The inventory includes the pyHanko dependency graph, the OpenCV FFmpeg DLL, and the external licensing of veraPDF. The generated file has no timestamps or host-specific paths. Run `--check` in the matching environment to compare the checked-in inventory with actual installed metadata and binaries.
