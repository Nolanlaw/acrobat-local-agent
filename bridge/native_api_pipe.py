"""Fixed Acrobat native connector, with guarded degradation and status-only reconciliation."""

from __future__ import annotations

import ctypes
import os
import struct
import uuid
from dataclasses import dataclass
from time import monotonic

MAGIC = b"AAP1"
VERSION = 1
PIPE_PREFIX = r"\\.\pipe" + "\\"
REQUEST = struct.Struct("<4sBBH16sI")
REPLY = struct.Struct("<4sBBH16sII")
COMMANDS = {
    "ping_capabilities": (1, 0, None),
    "run_fixed_preflight_profile": (2, 1, "pdf_preflight_check"),
    "run_clearscan_ocr": (3, 1, "acrobat_ocr_pdf"),
    "convert_via_native_conv_id": (4, 1, "pdf_convert"),
}
CONVERSION_ID = "com.adobe.acrobat.accesstext"
STATUSES = {0: "ok", 1: "unsupported", 2: "busy", 3: "unknown_request", 4: "invalid_request",
            5: "policy_denied", 6: "native_failed", 7: "pending"}
CAPABILITIES = {1: "ping_capabilities", 2: "run_fixed_preflight_profile", 4: "run_clearscan_ocr",
                8: "convert_via_native_conv_id"}
HOST_PROTECTED, HOST_CERTIFIED, HOST_READER = 1, 2, 4


@dataclass(frozen=True)
class HostPolicy:
    product: str | None = None
    protected_mode: bool | None = None
    certified_only: bool | None = None


def read_host_policy():
    """Observe configured DWORDs. An absent key makes no assertion about the running edition."""
    if os.name != "nt":
        return HostPolicy()
    import winreg

    base = r"SOFTWARE\Adobe\Adobe Acrobat\DC"
    machine = r"SOFTWARE\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown"

    def bit(names, keys):
        for hive, key in keys:
            for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
                try:
                    with winreg.OpenKey(hive, key, 0, winreg.KEY_READ | view) as handle:
                        for name in names:
                            try:
                                value, kind = winreg.QueryValueEx(handle, name)
                            except OSError:
                                continue
                            if kind == winreg.REG_DWORD and value in (0, 1):
                                return bool(value)
                except OSError:
                    continue
        return None

    protected = bit(("bProtectedMode",), [(winreg.HKEY_LOCAL_MACHINE, machine),
                                         (winreg.HKEY_CURRENT_USER, base + r"\Privileged")])
    certified = bit(("bUseOnlyCertifiedPlugins", "bUseCertifiedPlugins"),
                    [(winreg.HKEY_LOCAL_MACHINE, machine),
                     (winreg.HKEY_CURRENT_USER, base + r"\AVGeneral")])
    return HostPolicy(protected_mode=protected, certified_only=certified)


class PipeError(OSError):
    def __init__(self, code, *, sent=False):
        self.code, self.sent = code, sent
        super().__init__(code)


def pipe_name():
    session = ctypes.c_ulong()
    if os.name != "nt" or not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session)):
        raise PipeError("WINDOWS_SESSION_ID_UNAVAILABLE")
    return rf"\\.\pipe\AcrobatLocalAgent.v1.{session.value}"


def _overlapped(handle, operation, deadline):
    import pywintypes
    import win32event
    import win32file

    pending = pywintypes.OVERLAPPED()
    pending.hEvent = win32event.CreateEvent(None, True, False, None)
    try:
        error, _ = operation(pending)
        if error == 997:  # ERROR_IO_PENDING
            remaining_ms = max(0, int((deadline - monotonic()) * 1000))
            if win32event.WaitForSingleObject(pending.hEvent, remaining_ms) != win32event.WAIT_OBJECT_0:
                try:
                    # The exchange owns the handle and issues one I/O at a time on this thread.
                    win32file.CancelIo(handle)
                except pywintypes.error:
                    pass
                try:
                    win32file.GetOverlappedResult(handle, pending, True)
                except pywintypes.error:
                    pass
                raise TimeoutError("Native pipe I/O deadline")
        elif error != 0:
            raise OSError(f"Native pipe I/O completion error {error}")
        return win32file.GetOverlappedResult(handle, pending, False)
    finally:
        pending.hEvent.Close()


def exchange_named_pipe(message, timeout, *, name=None):
    """Exchange one fixed message with the current logon session's broker."""
    import pywintypes
    import win32file
    import win32pipe

    name = pipe_name() if name is None else name  # a local test endpoint may inject a name
    if not name.startswith(PIPE_PREFIX) or len(message) != REQUEST.size:
        raise PipeError("INVALID_LOCAL_NATIVE_PIPE_REQUEST")
    deadline = monotonic() + timeout
    try:
        win32pipe.WaitNamedPipe(name, max(1, int(timeout * 1000)))
        handle = win32file.CreateFile(name, win32file.GENERIC_READ | win32file.GENERIC_WRITE, 0, None,
                                      win32file.OPEN_EXISTING, win32file.FILE_FLAG_OVERLAPPED, None)
    except pywintypes.error as error:
        code = "NATIVE_PIPE_DENIED" if error.winerror == 5 else "NATIVE_PIPE_UNAVAILABLE"
        raise PipeError(code) from None
    submitted = False
    try:
        win32pipe.SetNamedPipeHandleState(handle, win32pipe.PIPE_READMODE_MESSAGE, None, None)
        submitted = True
        if _overlapped(handle, lambda operation: win32file.WriteFile(handle, message, operation), deadline) != REQUEST.size:
            raise PipeError("NATIVE_PIPE_PARTIAL_WRITE", sent=True)
        buffer = win32file.AllocateReadBuffer(REPLY.size)
        size = _overlapped(handle, lambda operation: win32file.ReadFile(handle, buffer, operation), deadline)
        return bytes(buffer[:size])
    except TimeoutError:
        raise PipeError("NATIVE_PIPE_TIMEOUT", sent=submitted) from None
    except (OSError, pywintypes.error) as error:
        raise PipeError(getattr(error, "code", "NATIVE_PIPE_IO_FAILED"), sent=submitted) from None
    finally:
        handle.Close()


class NativeConnector:
    def __init__(self, *, exchange=exchange_named_pipe, policy=read_host_policy, timeout=1.5):
        if not 0 < timeout <= 30:
            raise ValueError("NATIVE_TIMEOUT_OUT_OF_RANGE")
        self.exchange, self.policy, self.timeout = exchange, policy, timeout

    def call(self, command, *, request_id=None, query=False):
        if not isinstance(command, str) or command not in COMMANDS:
            raise ValueError("UNKNOWN_NATIVE_COMMAND")
        if query and request_id is None:
            raise ValueError("NATIVE_QUERY_REQUIRES_REQUEST_ID")
        request_id = uuid.UUID(str(request_id)) if request_id is not None else uuid.uuid4()
        if not request_id.int:
            raise ValueError("NATIVE_REQUEST_ID_REQUIRED")
        opcode, argument, fallback = COMMANDS[command]
        policy = self.policy()
        result = {"command": command, "request_id": str(request_id), "query": query,
                  "protected_mode_configured": policy.protected_mode, "certified_only_configured": policy.certified_only,
                  "fallback_tool": fallback}
        if policy.product == "Reader":
            return {**result, "state": "unavailable", "code": "READER_PLUGIN_REJECTED", "fallback_safe": not query}
        message = REQUEST.pack(MAGIC, VERSION, int(query), opcode, request_id.bytes, argument)
        try:
            reply = self.exchange(message, self.timeout)
            magic, version, status, observed_op, observed_id, caps, flags = REPLY.unpack(reply)
            if (magic, version, observed_op, observed_id) != (MAGIC, VERSION, opcode, request_id.bytes) or status not in STATUSES:
                raise PipeError("NATIVE_RESPONSE_BINDING_FAILED", sent=True)
        except (PipeError, struct.error) as error:
            sent = error.sent if isinstance(error, PipeError) else True
            code = error.code if isinstance(error, PipeError) else "NATIVE_PROTOCOL_MISMATCH"
            if query or (sent and opcode != 1):
                return {**result, "state": "needs_reconcile", "code": code, "fallback_safe": False}
            if not sent and policy.certified_only is True:
                code = "CERTIFIED_PLUGINS_ONLY"
            elif not sent and policy.protected_mode is True:
                code = "PROTECTED_MODE_BROKER_UNAVAILABLE"
            return {**result, "state": "unavailable", "code": code, "fallback_safe": True}
        state = STATUSES[status]
        if flags & HOST_READER:
            code = "READER_PLUGIN_REJECTED"
        elif status == 5 and flags & HOST_CERTIFIED:
            code = "CERTIFIED_PLUGINS_ONLY"
        elif status == 5 and flags & HOST_PROTECTED:
            code = "PROTECTED_MODE_POLICY_DENIED"
        else:
            code = "NATIVE_" + state.upper()
        return {**result, "state": state, "code": code,
                "capabilities": [name for bit, name in CAPABILITIES.items() if caps & bit],
                "protected_mode": bool(flags & HOST_PROTECTED), "certified_only": bool(flags & HOST_CERTIFIED),
                "fallback_safe": not query and state in ("unsupported", "policy_denied", "native_failed")}

    def status(self):
        return {**self.call("ping_capabilities"), "protocol": VERSION,
                "command_allowlist": list(COMMANDS), "native_conversion_ids": [CONVERSION_ID]}

    def reconcile(self, command, request_id):
        return self.call(command, request_id=request_id, query=True)
