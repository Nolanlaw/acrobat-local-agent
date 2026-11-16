# Acrobat Local Agent

在 Windows 上通过 MCP 调用本机 Acrobat Pro，处理 PDF 页面、书签、表单、扫描文字、动作包和批量页脚编号。

## 安装

需要可正常使用的 Acrobat Pro 与 64 位 Python 3.12。在仓库目录执行：

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

在 MCP 客户端加入 stdio 服务器，`command` 指向这个虚拟环境的 Python 绝对路径，`args` 填 `["-X", "utf8", "-B", "C:/path/acrobat_mcp.py"]`。用 `acrobat_status` 确认 IAC 注册。

## 动作包和批处理

- `acrobat_inspect_action` 读取 Acrobat 导出的 `.sequ`，列出步骤、提示选项和本机执行资格。
- `acrobat_prepare_action` 将原始包与输入 PDF 副本放入新目录。在 Acrobat 的“动作向导 → 管理动作 → 导入”中导入，选择动作并加入暂存副本。检查包内文件范围和保存设置，再开始运行。包含 JavaScript、预检、OCR 专用配置或交互提示的包由 Acrobat 动作向导处理。
- `acrobat_run_action` 直接批量执行可映射到 Acrobat IAC 的无提示 `GeneralInfo` 和 `Save` 组合，使用调用者提供的输入顺序及新输出目录。未支持的动作在产生输出前返回原因。
- `acrobat_verify_action_output` 通过 Acrobat 重开文件并核对元数据。样例包 `examples/metadata-and-save.sequ` 已在 Acrobat Pro 里导入、运行、另存并独立比对。
- `acrobat_add_bates_numbers` 按 PDF 输入顺序添加递增、可搜索的 Bates 页脚编号，返回每份文件的首尾编号。此工具写普通 PDF 文本，生成的页脚可用文本选择或搜索验证。

原有工具提供页面组合和书签重映射、笔记、原生文本框和复选框、识别候选表单字段，以及用本机 RapidOCR 为扫描页添加不可见文本层。数据保存在本机。PyMuPDF 和 OCR 依赖按各自许可安装。

- [Adobe 动作向导](https://helpx.adobe.com/acrobat/using/action-wizard-acrobat-pro.html)
- [Acrobat SDK 社区问答](https://community.adobe.com/questions-18/how-to-execute-sequ-file-using-acrobat-sdk-593412)
- [Adobe Bates 编号](https://helpx.adobe.com/acrobat/desktop/edit-documents/apply-bates-numbering/add-bates.html)
