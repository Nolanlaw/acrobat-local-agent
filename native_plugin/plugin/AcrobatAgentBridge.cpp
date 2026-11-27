#include "PIHeaders.h"
#include "PIMain.h"
#include "SandboxCalls.h"

#include "PipeEndpoint.hpp"

#include <windows.h>
#include <ShlObj.h>
#include <cstring>
#include <filesystem>
#include <memory>

// SDK PIMain.c is compiled unmodified with one private PlugInMain alias.
extern "C" ASBool CALLBACK AcrobatSdkPlugInMain(ASInt32, ASInt32*, PISetupSDKProcType*, void*);
extern "C" ASAtom GetExtensionName();
extern "C" ACCB1 ASBool ACCB2 PluginExportHFTs();
extern "C" ACCB1 ASBool ACCB2 PluginImportReplaceAndRegister();
extern "C" ACCB1 ASBool ACCB2 PluginInit();
extern "C" ACCB1 ASBool ACCB2 PluginUnload();
bool open_adobe_broker();
bool exchange_adobe_broker(std::uint32_t, std::uint32_t, const std::string&, agent::Status, std::string&);

HFT gSandboxHFT = nullptr;
ASUns32 gSandboxVersion = 0;

namespace {
PISetupSDKProcType sdk_setup = nullptr;
AVIdleProc idle_callback = nullptr;
std::unique_ptr<agent::PipeEndpoint> direct_pipe;
bool protected_host = false;
bool broker_open = false;
std::string completed;
agent::Status last_outcome = agent::Status::pending;

bool acrobat_only() {
    auto product = ASGetConfiguration(ASAtomFromString("Product"));
    if (!product || product == UNDEFINED_CONFIGURATION_SELECTOR) {
        return false;
    }
    const auto* name = static_cast<const char*>(product);
    if (std::strcmp(name, "Reader") == 0) {
        return false;
    }
    return std::strcmp(name, "Exchange") == 0 || std::strcmp(name, "Exchange-Pro") == 0;
}

static ACCB1 ASBool ACCB2 find_converter(AVConversionFromPDFHandler handler, AVConversionEnumProcData data) {
    if (handler && handler->canDoSync &&
        std::strncmp(handler->uniqueID, agent::accessible_text_id, sizeof(handler->uniqueID)) == 0) {
        *reinterpret_cast<AVConversionFromPDFHandler*>(data) = handler;
        return false;
    }
    return true;
}

bool ordinary_path(const std::filesystem::path& path, bool directory) {
    const DWORD flags = GetFileAttributesW(path.c_str());
    return flags != INVALID_FILE_ATTRIBUTES && (flags & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
           ((flags & FILE_ATTRIBUTE_DIRECTORY) != 0) == directory;
}

bool absent(const std::filesystem::path& path) {
    return GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND;
}

agent::Status convert_text(const std::string& id, AVConversionFromPDFHandler converter) {
    using agent::Status;
    if (!agent::parse_id(id) || !converter) {
        return Status::native_failed;
    }
    PWSTR local_data = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY, nullptr, &local_data))) {
        return Status::policy_denied;
    }
    const std::filesystem::path base(local_data);
    CoTaskMemFree(local_data);
    const auto app = base / L"AcrobatLocalAgent";
    const auto spool = app / L"native-v1";
    const auto folder = spool / id;
    const auto incoming = folder / L"input.pdf";
    const auto candidate = folder / L"candidate.txt";
    const auto output = folder / L"output.txt";
    if (!ordinary_path(base, true) || !ordinary_path(app, true) || !ordinary_path(spool, true) ||
        !ordinary_path(folder, true) || !ordinary_path(incoming, false) ||
        !absent(candidate) || !absent(output)) {
        return Status::policy_denied;
    }

    ASFileSys file_system = nullptr;
    ASText text = nullptr;
    ASPathName source_name = nullptr;
    ASPathName candidate_name = nullptr;
    PDDoc document = nullptr;
    auto outcome = Status::native_failed;
    DURING
        file_system = ASGetDefaultUnicodeFileSys();
        auto path_type = ASAtomFromString("ASTextPath");
        text = ASTextNew();
        ASTextSetUnicode(text, reinterpret_cast<const ASUTF16Val*>(incoming.c_str()), kUTF16HostEndian);
        source_name = ASFileSysCreatePathName(file_system, path_type, text, nullptr);
        ASTextSetUnicode(text, reinterpret_cast<const ASUTF16Val*>(candidate.c_str()), kUTF16HostEndian);
        candidate_name = ASFileSysCreatePathName(file_system, path_type, text, nullptr);
        document = PDDocOpen(source_name, file_system, nullptr, false);
        if (!(PDDocGetPermissions(document) & pdPermCopy)) {
            outcome = Status::policy_denied;
        } else if (AVConversionConvertFromPDFWithHandler(converter, nullptr, kAVConversionDontOverwrite,
                                                        document, candidate_name, file_system, nullptr)
                   == kAVConversionSuccess) {
            outcome = Status::ok;
        }
    HANDLER
        // An Adobe or Windows policy can deny access to the private spool.
        // Return a failure and leave the file operation inside Acrobat.
        outcome = Status::native_failed;
    END_HANDLER
    if (document) PDDocClose(document);
    if (candidate_name) ASFileSysReleasePath(file_system, candidate_name);
    if (source_name) ASFileSysReleasePath(file_system, source_name);
    if (text) ASTextDestroy(text);
    if (outcome != Status::ok) {
        return outcome;
    }
    return ordinary_path(candidate, false) && MoveFileExW(candidate.c_str(), output.c_str(), MOVEFILE_WRITE_THROUGH)
           ? Status::ok : Status::native_failed;
}

static ACCB1 void ACCB2 poll_jobs(void*) {
    try {
        const bool reader = !acrobat_only();
        std::uint32_t flags = (protected_host ? agent::protected_mode : 0) | (reader ? agent::reader_mode : 0);
        AVConversionFromPDFHandler handler = nullptr;
        if (!reader) {
            auto callback = ASCallbackCreateProto(AVConversionFromPDFEnumProc, &find_converter);
            DURING
                AVConversionEnumFromPDFConverters(callback, reinterpret_cast<AVConversionEnumProcData>(&handler));
            HANDLER
                handler = nullptr;
            END_HANDLER
            ASCallbackDestroy(reinterpret_cast<ASCallback>(callback));
        }
        const std::uint32_t caps = agent::ping_capability | (handler ? agent::text_conversion_capability : 0);
        std::string next;
        if (protected_host) {
            if (!broker_open) {
                const auto now = std::chrono::steady_clock::now();
                static auto retry = std::chrono::steady_clock::time_point{};
                if (now >= retry) {
                    retry = now + std::chrono::seconds(10);
                    broker_open = !reader && open_adobe_broker();
                }
            }
            if (!broker_open || !exchange_adobe_broker(caps, flags, completed, last_outcome, next)) {
                return;
            }
        } else {
            if (!direct_pipe) direct_pipe = std::make_unique<agent::PipeEndpoint>(0);
            next = direct_pipe->exchange(caps, flags, completed, last_outcome);
        }
        completed = next;
        if (!next.empty()) {
            last_outcome = reader ? agent::Status::policy_denied : convert_text(next, handler);
        }
    } catch (...) {
        if (!completed.empty()) last_outcome = agent::Status::native_failed;
    }
}

extern "C" ACCB1 ASBool ACCB2 PIHandshake(ASUns32 version, void* data) {
    // This callback runs after SDK setup initialized the Acrobat HFTs.
    // Refuse Reader even in a unified Acrobat installation.
    if (version != HANDSHAKE_V0200 || !data || !acrobat_only()) {
        return false;
    }
    auto* hs = static_cast<PIHandshakeData_V0200*>(data);
    hs->extensionName = GetExtensionName();
    hs->exportHFTsCallback = reinterpret_cast<void*>(ASCallbackCreateProto(PIExportHFTsProcType, &PluginExportHFTs));
    hs->importReplaceAndRegisterCallback = reinterpret_cast<void*>(
        ASCallbackCreateProto(PIImportReplaceAndRegisterProcType, &PluginImportReplaceAndRegister));
    hs->initCallback = reinterpret_cast<void*>(ASCallbackCreateProto(PIInitProcType, &PluginInit));
    hs->unloadCallback = reinterpret_cast<void*>(ASCallbackCreateProto(PIUnloadProcType, &PluginUnload));
    return true;
}

static ACCB1 ASBool ACCB2 setup_with_reader_gate(ASUns32 version, void* data) {
    if (!sdk_setup || !data || version != HANDSHAKE_V0200 || !sdk_setup(version, data)) {
        return false;
    }
    auto* setup_data = static_cast<PISDKData_V0200*>(data);
    if (setup_data->handshakeCallback) {
        ASCallbackDestroy(setup_data->handshakeCallback);
    }
    setup_data->handshakeCallback = reinterpret_cast<ASCallback>(ASCallbackCreateProto(PIHandshakeProcType, &PIHandshake));
    return setup_data->handshakeCallback != nullptr;
}
} // namespace

extern "C" ASBool CALLBACK PlugInMain(ASInt32 host_version, ASInt32* negotiated, PISetupSDKProcType* setup, void* data) {
    if (!AcrobatSdkPlugInMain(host_version, negotiated, setup, data)) {
        return false;
    }
    sdk_setup = *setup;
    *setup = &setup_with_reader_gate;
    return true;
}

extern "C" ASAtom GetExtensionName() {
    return ASAtomFromString("Local:AcrobatAgentBridge");
}

extern "C" ACCB1 ASBool ACCB2 PluginExportHFTs() { return true; }

extern "C" ACCB1 ASBool ACCB2 PluginImportReplaceAndRegister() {
    if (!acrobat_only()) return false;
    gSandboxHFT = ASExtensionMgrGetHFT(ASAtomFromString("SandboxHFT"), SandboxHFT_LATEST_VERSION);
    if (!gSandboxHFT) return false;
    gSandboxVersion = SandboxHFT_LATEST_VERSION;
    return true;
}

extern "C" ACCB1 ASBool ACCB2 PluginInit() {
    protected_host = SbxAppGetIsSandboxed() != 0;
    idle_callback = ASCallbackCreateProto(AVIdleProc, &poll_jobs);
    AVAppRegisterIdleProc(idle_callback, nullptr, 12);
    return true;
}

extern "C" ACCB1 ASBool ACCB2 PluginUnload() {
    if (idle_callback) {
        AVAppUnregisterIdleProc(idle_callback, nullptr);
        ASCallbackDestroy(reinterpret_cast<ASCallback>(idle_callback));
        idle_callback = nullptr;
    }
    direct_pipe.reset();
    return true;
}
