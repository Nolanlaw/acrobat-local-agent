"""Start the actual MCP entry point with an isolated ledger and capture its wire."""

from contextlib import asynccontextmanager
from pathlib import Path
import sys

import anyio
from mcp import StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.shared.message import SessionMessage


ROOT = Path(__file__).resolve().parents[1]
MODERN = "2026-07-28"
LEGACY = "2025-11-25"
VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CLIENT_CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"
TASKS = "io.modelcontextprotocol/tasks"


@asynccontextmanager
async def acrobat_stdio(workspace, *, import_trace=False):
    args = ["-X", "utf8", "-B"]
    if import_trace:
        args.extend(["-X", "importtime"])
    params = StdioServerParameters(
        command=sys.executable, args=[*args, str(ROOT / "acrobat_mcp.py")], cwd=str(ROOT),
        env={"ACROBAT_OPERATION_LEDGER": str(workspace / "jobs.sqlite"),
             "ACROBAT_VERAPDF": str(workspace / "absent-verapdf.exe")},
    )
    error = None
    with (workspace / "mcp-stderr.txt").open("w", encoding="utf-8") as log:
        async with stdio_client(params, errlog=log) as streams:
            try:
                yield streams
            except Exception as exc:
                # Complete the Windows subprocess shutdown before surfacing a failed assertion.
                error = exc
    if error is not None:
        raise error


async def rpc(streams, identifier, method, params=None):
    read, write = streams
    request = types.JSONRPCRequest(jsonrpc="2.0", id=identifier, method=method, params=params)
    with anyio.fail_after(20):
        await write.send(SessionMessage(request))
        wrapped = await read.receive()
    if isinstance(wrapped, Exception):
        raise wrapped
    response = wrapped.message
    if response.id != identifier:
        raise AssertionError("Response is not bound to the request ID")
    return response.model_dump(mode="json", by_alias=True, exclude_none=True)


def modern_params(**params):
    return {**params, "_meta": {VERSION_KEY: MODERN, CLIENT_CAPABILITIES_KEY: {}}}
