# Acrobat Agent Native Bridge

The project builds a Windows x64 `AcrobatAgentBridge.api` module and an
`AcrobatAgentSandboxBroker.exe` Adobe plug-in broker. Use a licensed Acrobat DC
SDK with its Windows x64 PIBrokerSDK, CMake 3.25 or later, and the MSVC C++20
toolchain. Follow Adobe's SDK license and redistribution terms. The SDK headers
and vendor libraries come from the SDK you supply.

## Configure and package

```powershell
cmake -S native_plugin -B native_plugin/build -G "Visual Studio 17 2022" -A x64 -DADOBE_PLUGIN_SUPPORT="C:/Path/To/Acrobat SDK/Version 1/PluginSupport"
cmake --build native_plugin/build --config Release
cmake --install native_plugin/build --config Release --prefix native_plugin/package
```

Set `ADOBE_BROKER_SUPPORT` if your SDK puts `PIBrokerSDK` outside
`PluginSupport`. The project uses the SDK's Release x64 client and server
libraries and compiles its `ipc_lib.vcxproj` when found. Supply
`ADOBE_IPC_PROJECT` if your SDK has multiple project copies, or
`ADOBE_IPC_LIB` for a matching x64 Release build. Keep MSVC runtime options
consistent with the SDK libraries used by both targets.

The package layout is `plug_ins/AcrobatAgentBridge.api` and
`plug_ins/pi_brokers/AcrobatAgentSandboxBroker.exe`. Installation into a
licensed Acrobat installation is a separate administrator-controlled step.
The loader uses Adobe's shipped `PIMain.c`. The plug-in decorates its handshake
callback to refuse Reader before initialization and checks the running product
mode again before serving native work.

## Protected Mode and certified builds

With Protected Mode active, Acrobat launches the fixed-name plug-in broker through
the Adobe SandboxPISDK. The privileged broker owns the Windows Named Pipe and
holds requests and receipts. Its only Adobe cross-call exchanges readiness,
request UUIDs and results. PDF access and the fixed converter run inside the
plug-in and follow Acrobat's document permissions and Protected Mode policy.
Use `pdf_native_plugin_status` to inspect an active connection. If the host
blocks access to the private job files, `pdf_convert` with `prefer_native` can
use its local conversion engine for a confirmed failure.

Acrobat's Certified Plug-ins Only policy governs the load decision. Use the
offline routes when the policy excludes the bridge. Acrobat controls broker
signing requirements. Approval and signing follow Adobe's process and any
applicable organizational policy.

## Protocol v1

The desktop client connects to a local message-mode pipe named
`\\\\.\\pipe\\AcrobatLocalAgent.v1.<session>`. Its DACL grants access to the
process token's Windows logon SID, and the endpoint checks the connecting
process's session. It rejects remote clients. The wire accepts one fixed
28-byte request and returns one 32-byte reply after binding the version,
opcode and UUID. See `shared/Protocol.hpp` and `bridge/native_api_pipe.py`.

| Command | Behavior |
| --- | --- |
| `ping_capabilities` | Active host and handler availability |
| `run_fixed_preflight_profile` | Reserved. Use `pdf_preflight_check` |
| `run_clearscan_ocr` | Reserved. Use `acrobat_ocr_pdf` for the local searchable-text route |
| `convert_via_native_conv_id` | Acrobat's registered `com.adobe.acrobat.accesstext` handler |

For conversion the client prepares a new
`%LOCALAPPDATA%/AcrobatLocalAgent/native-v1/<uuid>/input.pdf`. The plug-in
derives that path from the opaque UUID, checks the path and PDF permissions,
and publishes `output.txt` inside that job directory. The Python engine
reopens the result and publishes the caller's new output in a document session.
After an uncertain timeout, the UUID identifies a status-only query and
allows `pdf_convert` to recover the same job with `native_request_id`.

The checkout contains the source and Python protocol tests. The x64 build,
Adobe load and protected-broker smoke test require the licensed SDK and a
policy-compatible Acrobat host.

- [Adobe x64 development and Reader mode](https://opensource.adobe.com/dc-acrobat-sdk-docs/acrobatsdk/64bitdev.html)
- [Adobe Sandbox Broker Extensibility](https://developer.adobe.com/acrobat-pdfl-sdk/guides/overview/sandboxbrokerext)
- [Adobe conversion handler API](https://opensource.adobe.com/dc-acrobat-sdk-docs/acrobatsdk/apireference/AV_Layer/AVConversion.html)
