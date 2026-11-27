<div align="center">

# Acrobat Local Agent

**取证级 Windows Adobe Acrobat 与 PDF 本地 MCP 服务器** —— 7 向量零残留真涂黑、真实 `pyHanko` PAdES B-B/B-T 密码学签章、双引擎预检路由（`veraPDF` + Acrobat）、完整 AcroForm/XFDF/PDF-UA，以及可选 x64 `.api` + `PIBrokerSDK` 原生插件桥。

[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6?logo=windows&logoColor=white)](#快速开始)
[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](#快速开始)
[![MCP](https://img.shields.io/badge/MCP-2026--07--28%20%7C%202025--11--25-111111)](docs/MCP_CLIENTS.md)
[![License](https://img.shields.io/badge/License-Apache--2.0-2EA44F)](LICENSE)
[![Zero PyMuPDF](https://img.shields.io/badge/Dependencies-Zero%20PyMuPDF-0E8A16)](SBOM.json)
[![AcrobatProBench](https://img.shields.io/badge/AcrobatProBench-25%2F25%20全通-blue)](#公开基准与真机实测)

[**English**](README.md) · [**快速开始**](#快速开始) · [**架构与证据矩阵**](docs/ARCHITECTURE.md) · [**四端接入指南**](docs/MCP_CLIENTS.md) · [**x64 `.api` 原生桥**](native_plugin/README.md) · [**SBOM 账单**](SBOM.json)

</div>

---

## 为什么选择 Acrobat Local Agent？

普通 PDF/COM 包装器涂黑只是盖黑框（底层文字照样可复制！）、签章只是贴图、逐词读页慢如蜗牛。**Acrobat Local Agent** 把 Adobe Acrobat DC 原生接口与取证级离线 PDF 引擎合二为一：

| 维度 | 普通 PDF / COM 包装器 | Acrobat Local Agent (`v2.0.1`) |
| --- | --- | --- |
| **取证级真涂黑** | 在页面上盖黑色矩形；机密仍残留在内容流、XObject、元数据或历史版本中 | **7 向量取证涂黑 + 关档后零残留验真器**（正文/Form XObject/批注/表单/XMP/增量旧版本/光栅像素）——**7/7 攻击全检出，日志零明文回显** |
| **真密码学签章与加密** | 贴章图片或未校验信任链 | 真实 **`pyHanko` PAdES B-B 与 RFC 3161 B-T** 签章、版本覆盖与 **FieldMDP 锁定表单篡改检测**、**`pikepdf` AES-256 R6** 加密、线性化与 PDF/A-3 关联附件 |
| **权威合规预检** | 检查与静默修改混为一谈；缺少权威 PDF/A 与 PDF/UA 裁判 | **双引擎预检路由**：外部 **`veraPDF` CLI**（已实测 **`1.30.4`** 跑通 PDF/A-2b / PDF/UA-1 / WTPDF）+ Acrobat `bOmitFixups=True` 只读 PDF/X 检查 + 控制器令牌授权的副本修复 |
| **性能与批处理自动化** | 逐词 COM 读 100 页耗时 `12.4 s`；`.sequ` 向导弹窗卡死 | **`pypdfium2`** 读 100 页仅 **`3.25 s`**；单次宿主内 **批量 JS** **`1.64 s`**；**`.sequ` 无人值守白名单编译器**；可编排 **`pdf-op-plan/v1`** WAL 流水线 |
| **x64 原生插件上限** | 受限于 IAC/JS 暴露面 | 可选 x64 **`AcrobatAgentBridge.api` + `AcrobatAgentSandboxBroker.exe`**（保护模式 `PIBrokerSDK` + 管道超时取消 I/O 与 `needs_reconcile`）——**已在真机 Acrobat DC `26.1.21529.0` 实测跑通原生转换** |
| **许可证透明度** | 隐性引入 AGPL `PyMuPDF`（`fitz`） | **零 `PyMuPDF` / 零 `fitz`**；CycloneDX 1.6 [SBOM.json](SBOM.json) 透明披露 Windows OpenCV FFmpeg（`LGPL-2.1-or-later`）与外部 `veraPDF`（`GPL-3.0-or-later OR MPL-2.0`） |

---

## 分层架构

```mermaid
flowchart LR
    Client["MCP 客户端<br/>Claude Code · Cursor · Antigravity · Codex"] -->|"Stdio (MCP 2026-07-28 / 2025-11-25)"| Server["acrobat_mcp.py<br/>39 个强类型工具"]
    Server --> Guard["会话与安全护栏<br/>WAL · 控制器令牌授权 · 私有副本会话<br/>已签章 / XFA 改写保护"]
    Guard --> Engines["9 大专业领域引擎<br/>7 向量涂黑 · pyHanko PAdES · AES-256/OCG<br/>表单/XFDF · 批注 · .sequ 编译器 · 转换/PDF-UA"]
    Engines --> Local["本地离线引擎<br/>pikepdf · pypdfium2 · pypdf · RapidOCR"]
    Engines --> Host["Adobe Acrobat DC x64<br/>IAC/批量 JS + 可选 .api / SandboxBroker"]
    Engines --> External["外部权威校验器<br/>veraPDF CLI（PDF/A · PDF/UA · WTPDF）"]
    Local --> Oracle["关档后机械反证器<br/>零残留验真 · 签章篡改对比 · 产物回读"]
    Host --> Oracle
    External --> Oracle
```

---

## 核心能力矩阵（9 大领域 · 39 个 MCP 工具）

| 专业领域 | 核心能力 | 入口工具 |
| --- | --- | --- |
| **取证涂黑与文档净化** | 7 向量物理级真涂黑与关档后零残留复查；支持对齐 Adobe 动作向导的 11 项隐藏信息显式净化选择器。 | `pdf_redact_and_sanitize`, `pdf_apply_plan` |
| **数字签章与归档加密** | 真实 PAdES B-B / RFC 3161 B-T 签章与 FieldMDP 篡改核验；AES-256 R6 加密与 Web 线性化；PDF/A-3 `AFRelationship` 附件摘要校验。 | `pdf_sign`, `pdf_verify_signature`, `pdf_encrypt_and_linearize`, `pdf_manage_attachments` |
| **预检与无障碍 PDF/UA** | PDF/A、PDF/UA、WTPDF 自动路由至 `veraPDF`，PDF/X 路由至只读 Acrobat 预检；控制器授权副本修复；无障碍标签审计与 Matterhorn 清单输出。 | `pdf_preflight_check`, `pdf_preflight_fix`, `pdf_accessibility_audit`, `pdf_accessibility_fix` |
| **表单、批注与页码装配** | AcroForm 创建/填写/压平与 XFDF 互导；批注、图章、水印、页眉页脚与 Bates 编号；选页合并同时重映射书签与逻辑页码；本地中英文 OCR。 | `pdf_forms_edit`, `pdf_annotations_edit`, `acrobat_assemble_pdf`, `acrobat_ocr_pdf`, `acrobat_add_bates_numbers` |
| **格式转换、对比与图纸** | PDF 与 DOCX/XLSX/PPTX/HTML/TXT/PNG/JPEG/TIFF 互转并回读验证；无损优化；文本/像素/结构三维比对；建筑/工程图纸 OCG 图层读写。 | `pdf_convert`, `pdf_compare`, `pdf_ocg_layers`, `pdf_inspect` |
| **`.sequ` 向导与原生桥** | 按无人值守白名单编译审计 `.sequ` 动作；暂存并验证 Acrobat 桌面动作向导；查询或对账 x64 `.api` / `SandboxBroker` 原生任务。 | `pdf_action_sequ_compile`, `acrobat_prepare_action`, `pdf_native_plugin_status`, `pdf_job_status`, `pdf_job_cancel` |

<details>
<summary><strong>展开查看全部 39 个已注册 MCP 工具</strong></summary>

- **向后兼容基础工具（18 个）**：`acrobat_status`, `acrobat_inspect_action`, `acrobat_prepare_action`, `acrobat_run_action`, `acrobat_verify_action_output`, `acrobat_add_bates_numbers`, `acrobat_inspect_pdf`, `acrobat_read_page_text`, `acrobat_list_bookmarks`, `acrobat_assemble_pdf`, `acrobat_list_form_fields`, `acrobat_fill_text_fields`, `acrobat_ocr_pdf`, `acrobat_detect_form_fields`, `acrobat_set_checkboxes`, `acrobat_create_form_fields`, `acrobat_rotate_pdf`, `acrobat_add_note`
- **v2.0 取证、签章、预检、编排与原生工具（21 个）**：`pdf_inspect`, `pdf_preflight_check`, `pdf_verify_signature`, `pdf_compare`, `pdf_job_status`, `pdf_session`, `pdf_redact_and_sanitize`, `pdf_preflight_fix`, `pdf_encrypt_and_linearize`, `pdf_manage_attachments`, `pdf_ocg_layers`, `pdf_job_cancel`, `pdf_sign`, `pdf_apply_plan`, `pdf_forms_edit`, `pdf_annotations_edit`, `pdf_convert`, `pdf_accessibility_audit`, `pdf_accessibility_fix`, `pdf_action_sequ_compile`, `pdf_native_plugin_status`

</details>

---

## 快速开始

### 1. 在独立 Python 3.12（64 位）环境中安装

```powershell
git clone https://github.com/Nolanlaw/acrobat-local-agent.git
cd acrobat-local-agent
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
# 可选：启用可编辑 DOCX / XLSX / PPTX 导出
.\.venv\Scripts\python.exe -m pip install python-docx==1.2.0 openpyxl==3.1.5 python-pptx==1.0.2
```

### 2. 接入你的 MCP 客户端

将以下配置粘贴到 Claude Code（`.mcp.json`）、Cursor（`~/.cursor/mcp.json`）或 Antigravity（`~/.gemini/config/mcp_config.json`），详见 [docs/MCP_CLIENTS.md](docs/MCP_CLIENTS.md)：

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

> **`ACROBAT_VERAPDF`（可选）**：指向本机 `veraPDF` 启动脚本（或将 `verapdf` 加入系统 `PATH`）即可开启真机 ISO PDF/A、PDF/UA 与 WTPDF 校验；未安装时 fail-closed 返回 `VALIDATOR_NOT_INSTALLED`。

---

## 试试这样对你的 Agent 说

- *“将 `contract_draft.pdf` 中的身份证号和客户机密名称彻底取证涂黑输出为 `contract_redacted.pdf`，清理隐藏元数据，并验证 7 个向量零残留。”*
- *“核验 `signed_agreement.pdf` 上的全部 PAdES 数字签名，检查后续增量版本里有没有篡改被 FieldMDP 锁定的表单域。”*
- *“用 `veraPDF` 对 `annual_report.pdf` 跑一遍 `PDF/A-2b` 和 `PDF/UA-1` 预检，自动补齐缺失的文档标题、语言和图片替代文本，并列出需要人工核查的 Matterhorn 条目。”*

---

## 公开基准与真机实测

`AcrobatProBench` 覆盖 **9 大专业领域共 25 道端到端测试题**，外加 **14 项抗作弊负例混沌测试**：

| 验证接触面 | 实测结果 | 口径与说明 |
| --- | --- | --- |
| **AcrobatProBench（25 题 / 9 领域）** | **`25/25`**（`100%`） | P50 `129.82 ms` / P95 `6,146.66 ms`（含夹具创建与回读）；`44/44` 原件 `0` 字节变化；`36/36` 涂黑观测面 `0` 泄漏 |
| **抗作弊混沌与蜕变测试** | **`14/14`** 负例全检出 | 签名篡改、涂黑残留、交接清单路径越界、伪造控制器令牌、只读预检防护、管道超时 `needs_reconcile` |
| **全量自动化回归** | **`81/81`** `pytest`（`143` 子测）· **`81/81`** `unittest` | 真实 stdio 在 `2025-11-25` 握手与 `2026-07-28` 无握手双模式下均核验全部 39 个工具 |
| **真机宿主验收（`Acrobat.exe 26.1.21529.0` x64）** | **`.api` `NATIVE_OK` + 实机原生转换** | 实机加载 `AcrobatAgentBridge.api` 与 `AcrobatAgentSandboxBroker.exe`，跑通 `convert_via_native_conv_id`（`com.adobe.acrobat.accesstext`）提取真 PDF 文本；批量 JS `1.64 s`，`pypdfium2` 100 页 `3.25 s` |
| **真机外部 `veraPDF 1.30.4` CLI** | **3/3 ISO 标准档案实跑通过** | 经 `acrobat-local` MCP 实测跑通 `PDF/A-2b`、`PDF/UA-1`、`WTPDF` |

<details>
<summary><strong>复现 AcrobatProBench、全量测试与 SBOM 核验</strong></summary>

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
<summary><strong>进阶：自行编译并安装 x64 <code>AcrobatAgentBridge.api</code> + <code>AcrobatAgentSandboxBroker.exe</code></strong></summary>

需要 **Windows x64 MSVC（VS 2022 生成工具）**、**CMake 3.25+** 与你自行从 [Adobe Developer Console](https://developer.adobe.com/console/) 下载的官方 Windows x64 **Acrobat DC SDK**（含 `PIBrokerSDK`）。本仓库不包含任何 Adobe SDK 文件。

```powershell
# 1. 编译 SDK ipc_lib.lib (x64 Release)
msbuild.exe "<SDK>/PluginSupport/PIBrokerSDK/simple-ipc-lib/build/win/ipc_lib/ipc_lib.vcxproj" `
  /p:Configuration=Release /p:Platform=x64 /p:PlatformToolset=v143 /p:OutDir="C:/build/ipc/"

# 2. 编译并打包 .api 与 SandboxBroker
cmake -S native_plugin -B build-api -G Ninja -DCMAKE_BUILD_TYPE=Release `
  -DADOBE_PLUGIN_SUPPORT="<SDK>/PluginSupport" `
  -DADOBE_IPC_LIB="C:/build/ipc/ipc_lib.lib"
cmake --build build-api
cmake --install build-api --prefix build-api-pkg
```

保护模式、认证插件策略与安装路径见 [native_plugin/README.md](native_plugin/README.md)。

</details>

---

## 开源协议与合规声明

- **仓库协议**：采用 **[Apache License 2.0](LICENSE)**（详见 [NOTICE](NOTICE) 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）。
- **零 `PyMuPDF` 与透明 SBOM**：CycloneDX 1.6 [SBOM.json](SBOM.json)（76 个组件、0 个 PyMuPDF/`fitz`）显式记录了 Windows `opencv-python` 内嵌 FFmpeg DLL（`LGPL-2.1-or-later` 及 SHA-256）、`pyHanko`（MIT）及外部进程 `veraPDF`（`GPL-3.0-or-later OR MPL-2.0`）。
- **商标免责**：本项目为独立第三方本地工具，与 Adobe Inc. 无隶属、赞助或官方背书关系。

---

> **同系列独立仓库** *(三个仓库 100% 物理与依赖隔离，无共享运行时、无跨仓导入)*：
> [`illustrator-local-agent`](https://github.com/Nolanlaw/illustrator-local-agent)（Adobe Illustrator 印前与矢量 MCP）· [`wps-local-agent`](https://github.com/Nolanlaw/wps-local-agent)（零 AGPL 净室 WPS Writer/ET/WPP/OFD MCP）
