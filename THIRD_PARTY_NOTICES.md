# Third-Party Notices & Compliance Boundaries

`acrobat-local-agent` is licensed under the **Apache License, Version 2.0** (see [LICENSE](LICENSE)).

## 1. Trademark & Non-Affiliation Notice

This repository is an independent local integration project. It is **not** affiliated with, endorsed by, or sponsored by **Adobe Inc.** Adobe, Adobe Acrobat, and Adobe PDF Library are registered trademarks or trademarks of Adobe Inc.

## 2. Adobe Acrobat DC SDK Non-Redistribution

- Original C++20 bridge and sandbox broker source files under `native_plugin/` are licensed under Apache-2.0.
- **No Adobe Acrobat DC SDK headers, `PIMain.c`, `PIBrokerSDK` libraries, or compiled binaries are redistributed in this repository.**
- Building the optional `AcrobatAgentBridge.api` and `AcrobatAgentSandboxBroker.exe` requires obtaining the official Windows x64 Acrobat DC SDK directly from [Adobe Developer Console](https://developer.adobe.com/console/) under Adobe's developer terms.

## 3. Runtime Dependencies, Wheel Notices & External Tools

The exact Windows dependency graph, wheel notices, and hashes are recorded in [SBOM.json](SBOM.json) (CycloneDX 1.6, verified via `python -B scripts/generate_sbom.py --check`).

- **Zero PyMuPDF**: Neither `PyMuPDF` (AGPL-3.0) nor `fitz` is installed or imported. Rendering uses `pypdfium2` (Apache-2.0 / BSD-3-Clause), inspection uses `pypdf` (BSD-3-Clause), structural PDF rewrites use `pikepdf` / `qpdf` (MPL-2.0 / Apache-2.0), and PAdES signing/verification uses `pyHanko` (MIT).
- **Windows `opencv-python` Wheel Notice**: The upstream Windows wheel for `opencv-python` bundles `opencv_videoio_ffmpeg500_64.dll` under **LGPL-2.1-or-later**. Its SHA-256 and FFmpeg library versions are transparently disclosed in `SBOM.json`. Consult [opencv-python licensing](https://github.com/opencv/opencv-python#licensing) if redistributing binary bundles.
- **Optional External `veraPDF` CLI**: Invoked strictly as an out-of-process external CLI (never bundled in this repository) for ISO PDF/A, PDF/UA, and WTPDF validation. Upstream `veraPDF` is dual-licensed under **GPL-3.0-or-later OR MPL-2.0** ([veraPDF licensing](https://github.com/veraPDF/veraPDF-library#licensing)).
