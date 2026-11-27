# Acrobat Local Agent

[English](README.md) · [四客户端接入](docs/MCP_CLIENTS.md) · [架构与基准](docs/ARCHITECTURE.md) · [依赖清单](SBOM.json)

在 Windows 上通过本地 MCP stdio 调用 39 个 PDF 工具。项目结合 Acrobat Pro IAC/COM 和本地 PDF、Office 导出、OCR、电子签名引擎。客户端传入本地文件的绝对路径，工具返回回读证据或写出新的结果文件。

## 安装与接入

使用 Windows x64 和 Python 3.12，在仓库根目录执行以下命令。

```powershell
py -3.12 -m venv .venv
$python = Join-Path $PWD '.venv/Scripts/python.exe'
& $python -m pip install -r requirements.txt
```

需要导出可编辑 DOCX、XLSX、PPTX 时，再安装对应的固定版本。

```powershell
& $python -m pip install python-docx==1.2.0 openpyxl==3.1.5 python-pptx==1.0.2
```

添加名为 `acrobat-local` 的 stdio 服务。命令填写此虚拟环境的 Python 绝对路径，参数依次填写 `-X`、`utf8`、`-B`、`acrobat_mcp.py` 的绝对路径。用 `pdf_inspect` 读取一份本地 PDF，再用 `acrobat_status` 查看 IAC 是否可用。导入模块和运行基准时可以保持 Acrobat 关闭。[Claude Code、Codex、Antigravity、Cursor 配置](docs/MCP_CLIENTS.md)。

## 常用工作流

| 工作 | 入口与产出 |
| --- | --- |
| 读取、合并与拆页 | `pdf_inspect` 查看页面尺寸、页标签、命名目标和字体。`acrobat_assemble_pdf` 开启 `preserve_bookmarks` 可保留书签指向。选页合并的本地路径还会重映射自定义页标签。 |
| 真涂黑与隐藏信息清理 | `pdf_redact_and_sanitize` 重写受影响内容，关闭并回读候选 PDF，检出残留时拦截发布。`pdf_apply_plan` 支持 11 项显式 `sanitize` 选择。遇到无法区分遮挡关系的重叠对象，交给 Acrobat 做选择性清理。 |
| 签名、加密与归档 | `pdf_sign`、`pdf_verify_signature` 报告 PAdES B-B/B-T、修订覆盖范围、信任链和修改限制。`pdf_encrypt_and_linearize` 生成 AES-256 副本。`pdf_manage_attachments` 核对关联文件关系和数据摘要。 |
| 表单、批注与版面标记 | `pdf_forms_edit` 编辑 AcroForm、导入或导出 XFDF、扁平化控件。`pdf_annotations_edit` 编辑批注及交换 XFDF。`pdf_apply_plan` 支持水印、带页码的页眉页脚和 Bates 编号。 |
| 转换与优化 | `pdf_convert` 支持可编辑的 Office 文本重排、HTML/TXT、PNG/JPEG/TIFF、图像或 TXT 转 PDF、PDF 无损优化。图像转 PDF 按 96 dpi 放置像素。 |
| 预检与无障碍 | `pdf_preflight_check` 将 PDF/A、PDF/UA 和支持的 Well-Tagged PDF 规格交给 veraPDF。PDF/X 使用 Acrobat Preflight 和结构检查。`pdf_preflight_fix` 只在控制器授权的暂存副本上运行。`pdf_accessibility_audit` 分别报告本地检查、外部验证和待人工核对项。 |
| 多步骤与交接 | `pdf_apply_plan` 在一个私有文档会话中执行 `pdf-op-plan/v1`。设置 `handoff: true` 可在结果旁写出 `handoff.manifest.v1.json`，包含输出相对路径和摘要。为任务使用稳定的 job ID，便于核对和重取发布回执。 |
| 比对、图层与插件 | `pdf_compare` 比对文本、像素和结构。`pdf_ocg_layers` 查看或切换蓝图图层。`pdf_native_plugin_status` 查看可选原生桥接状态，也可查询结果未明的原生请求。 |

对 Acrobat 导出的 `.sequ`，先用 `pdf_action_sequ_compile` 看完整步骤报告，按报告补充所需的显式参数。可完整本地编译的动作设 `execute: true` 后写入新结果。需要交互的动作可通过 `acrobat_prepare_action` 暂存动作包和 PDF 副本，在 Acrobat 动作向导导入时核对输入范围和保存设置。[Adobe 动作向导](https://helpx.adobe.com/acrobat/using/action-wizard-acrobat-pro.html)。

### 外部验证与原生依赖

- 无障碍修复以已有标签树为基础，接受明确的语言、标题、显示设置、图形替代文本、标题层级和表头属性。阅读顺序等项目仍需按 Matterhorn 清单人工核对。[PDF Association Matterhorn 协议](https://pdfa.org/resource/the-matterhorn-protocol/)。
- 将 veraPDF CLI 放入 PATH，或将 `ACROBAT_VERAPDF` 指向启动器绝对路径。启动器缺失时返回 `VALIDATOR_NOT_INSTALLED`。基准用确定缺失的启动器检查降级行为。签名验证应传入对应业务的信任根，本仓库独立运行时 eSig/DSS 显示 `not_configured`。
- 本地副本重写引擎保护已签名或带 XFA 的输入。管道和会话使用不同于原件的输出路径。真实 `.api` 加载需要 Acrobat SDK、兼容的 Acrobat 安装和相应 Broker 策略。[原生桥接构建与策略](native_plugin/README.md)。

## 复测与发布

```powershell
& $python -m pip install -r benchmarks/requirements.txt
& $python -B benchmarks/acrobat_pro_bench.py --output "$env:TEMP/acrobat_pro_bench_smoke.json"
& $python -B -m pytest -q -p no:cacheprovider
& $python -B -m unittest discover -s tests -p "test_*.py" -v
& $python -B scripts/generate_sbom.py --check
```

需要精确复刻 Windows 发布环境的传递依赖版本时，在新虚拟环境安装 SBOM 中记录的所有 Python 包版本。

```powershell
$bom = Get-Content -Raw -Encoding UTF8 SBOM.json | ConvertFrom-Json
$pins = @($bom.components | Where-Object purl | ForEach-Object { "$($_.name)==$($_.version)" })
& $python -m pip install @pins
```

AcrobatProBench 用 5 组共 25 个合成题覆盖 9 个专业领域。报告记录逐题判定、P50/P95 耗时、原件 SHA-256 比对结果和机密标记观测结果，并按两类事件各自的监测题数计算二项分布单侧 95% 上界。原生 Acrobat 认证、veraPDF/eSig/DSS 外部结果以及 Matterhorn 人工检查均需要各自的实测证据。[基准设计与指标口径](docs/ARCHITECTURE.md#benchmark)。

## 依赖与许可

发布清单核验了 AGPL PyMuPDF 安装数为 0，`fitz` 也无法导入。PDFium 提供渲染和几何读取，pypdf 用于结构和文本提取，pikepdf/qpdf 用于 PDF 重写。Windows `opencv-python` wheel 随附 LGPL 2.1 或更高版本的 FFmpeg 动态库 `opencv_videoio_ffmpeg500_64.dll`。SBOM 记录它的 SHA-256 和各 FFmpeg 库版本，也列出 MIT 的 pyHanko 及其依赖树，以及外部 veraPDF 的 GPLv3+ 或 MPL-2.0 许可。分发 wheel 或二进制时请同时查阅对应第三方许可文件。[OpenCV wheel 许可](https://github.com/opencv/opencv-python#licensing) · [FFmpeg 许可](https://www.ffmpeg.org/legal.html) · [veraPDF 双许可](https://github.com/veraPDF/veraPDF-library#licensing)。
