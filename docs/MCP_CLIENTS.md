# MCP clients for Acrobat Local Agent

Use an installed Windows x64 Python 3.12 environment and a single `acrobat-local` registration in each client. The examples assume the checkout lives at `C:/Tools/acrobat-agent`. Replace both paths if the checkout or virtual environment is elsewhere. Merge the entry into any existing configuration object. Use the executable as `command` and pass the flags and script as separate arguments, so spaces in Windows paths need no extra quoting.

## Claude Code

Save this entry in the project's `.mcp.json`. Approve the project server when Claude Code prompts for it. Check the server with `claude mcp get acrobat-local` and open `/mcp` in a project session to see connection status. [Claude Code MCP setup and scopes](https://code.claude.com/docs/en/mcp).

```json
{
  "mcpServers": {
    "acrobat-local": {
      "type": "stdio",
      "command": "C:/Tools/acrobat-agent/.venv/Scripts/python.exe",
      "args": ["-X", "utf8", "-B", "C:/Tools/acrobat-agent/acrobat_mcp.py"]
    }
  }
}
```

## Codex

Add the following table to the active Codex `config.toml`, normally `~/.codex/config.toml`. Start a fresh Codex session with that configuration. Use `codex mcp list` to check registration and `/mcp` to inspect the connection. [Codex MCP configuration](https://developers.openai.com/codex/mcp).

```toml
[mcp_servers.acrobat-local]
command = "C:/Tools/acrobat-agent/.venv/Scripts/python.exe"
args = ["-X", "utf8", "-B", "C:/Tools/acrobat-agent/acrobat_mcp.py"]
```

## Antigravity

In the IDE use **MCP Servers → Manage MCP Servers → View raw config**. Save the workspace entry in `.agents/mcp_config.json`, or use the global `~/.gemini/config/mcp_config.json` for a shared setup. Reload the server and check its status in the MCP server manager. In Antigravity CLI, use `/mcp` to open the manager. [Antigravity MCP documentation](https://antigravity.google/docs/ide-mcp).

```json
{
  "mcpServers": {
    "acrobat-local": {
      "command": "C:/Tools/acrobat-agent/.venv/Scripts/python.exe",
      "args": ["-X", "utf8", "-B", "C:/Tools/acrobat-agent/acrobat_mcp.py"]
    }
  }
}
```

## Cursor

Save the project entry in `.cursor/mcp.json` or use `~/.cursor/mcp.json` for all projects. Open the MCP settings and enable the `acrobat-local` entry for the workspace. Use Agent to call the read-only inspection tool. [Cursor MCP configuration](https://cursor.com/docs/mcp).

```json
{
  "mcpServers": {
    "acrobat-local": {
      "type": "stdio",
      "command": "C:/Tools/acrobat-agent/.venv/Scripts/python.exe",
      "args": ["-X", "utf8", "-B", "C:/Tools/acrobat-agent/acrobat_mcp.py"]
    }
  }
}
```

## Verify a connection

1. Check that the chosen configuration scope resolves a single `acrobat-local` server. The tool inventory has 39 entries.
2. Call `pdf_inspect` with `params.file_path` set to a local PDF and `params.page_limit` set to `1`. Verify the reported page count and first page label against the file.
3. For an Acrobat installation check, call `acrobat_status`. To test a write, use `pdf_apply_plan` with one rotation step and a fresh output path, then reopen the output.
4. For a host-independent protocol check, run the following command in the checkout. This verifies the JSON/TOML examples and starts the real entry point for both wire lifecycles. Current client UI behavior still requires following steps 1–3 in that client.

```powershell
& .\.venv\Scripts\python.exe -B -m unittest tests.test_phase4_protocol_and_sbom.ProtocolTests -v
```

## Protocol compatibility

`mcp==2.3.0` provides both stdio lifecycles on the same command. A legacy client can negotiate `2025-11-25` through `initialize`. A modern client can send a first `tools/list` or `tools/call` with the protocol version and client capabilities in `params._meta`. The metadata keys are `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities`. Optional `server/discover` reports the modern version and capabilities. An unsupported request version receives JSON-RPC error `-32022`, even on a process that accepted a previous request. The regression test checks these exchanges and compares all 39 input schemas across both lifecycles. [MCP 2026-07-28 specification changes](https://modelcontextprotocol.io/specification/2026-07-28/changelog).

MCP tool annotations are fixed per tool. A tool capable of writing uses the write declaration even if it has a read-only mode such as `action: "inspect"` or `action: "catalog"`. `pdf_preflight_check` is a separate read-only tool and rejects caller-supplied fixup flags. `pdf_sign` alone declares `openWorldHint` because it can use a configured timestamp service.

The official `io.modelcontextprotocol/tasks` extension is optional in the 2026-07-28 revision. A server that implements it can return a typed task handle which the client polls through `tasks/get`. Acrobat Local Agent does not advertise this extension. Its tools return ordinary results, and its document-session and WAL job identifiers are explicit application-level values passed to `pdf_session`, `pdf_job_status`, and `pdf_job_cancel`. [MCP Tasks extension](https://tasks.extensions.modelcontextprotocol.io/specification/2026-07-28/tasks).
