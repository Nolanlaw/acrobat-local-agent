#include "PipeEndpoint.hpp"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>

#include <chrono>
#include <string>
#include <vector>

namespace agent {
namespace {
using Clock = std::chrono::steady_clock;

struct Handle {
    HANDLE value{INVALID_HANDLE_VALUE};
    ~Handle() {
        if (value && value != INVALID_HANDLE_VALUE) {
            CloseHandle(value);
        }
    }
    explicit operator bool() const { return value && value != INVALID_HANDLE_VALUE; }
};

struct Descriptor {
    PSECURITY_DESCRIPTOR value{};
    ~Descriptor() { if (value) LocalFree(value); }
};

bool logon_session_descriptor(Descriptor& descriptor) {
    Handle token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value)) {
        return false;
    }
    DWORD size = 0;
    GetTokenInformation(token.value, TokenLogonSid, nullptr, 0, &size);
    if (!size) {
        return false;
    }
    std::vector<std::byte> bytes(size);
    if (!GetTokenInformation(token.value, TokenLogonSid, bytes.data(), size, &size)) {
        return false;
    }
    const auto* groups = reinterpret_cast<const TOKEN_GROUPS*>(bytes.data());
    if (groups->GroupCount != 1 || (groups->Groups[0].Attributes & SE_GROUP_LOGON_ID) != SE_GROUP_LOGON_ID) {
        return false;
    }
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(groups->Groups[0].Sid, &text)) {
        return false;
    }
    const std::wstring sddl = std::wstring(L"D:P(A;;GA;;;") + text + L")";
    LocalFree(text);
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl.c_str(), SDDL_REVISION_1, &descriptor.value, nullptr);
}

bool complete(HANDLE pipe, OVERLAPPED& operation, std::stop_token stop, Clock::time_point deadline,
              DWORD& count) {
    while (!stop.stop_requested() && Clock::now() < deadline) {
        const auto signaled = WaitForSingleObject(operation.hEvent, 30);
        if (signaled == WAIT_OBJECT_0) {
            return GetOverlappedResult(pipe, &operation, &count, FALSE) != 0;
        }
        if (signaled != WAIT_TIMEOUT) {
            break;
        }
    }
    CancelIoEx(pipe, &operation);
    GetOverlappedResult(pipe, &operation, &count, TRUE);
    return false;
}

bool connect(HANDLE pipe, HANDLE event, std::stop_token stop) {
    ResetEvent(event);
    OVERLAPPED operation{};
    operation.hEvent = event;
    if (ConnectNamedPipe(pipe, &operation)) {
        return true;
    }
    const auto error = GetLastError();
    DWORD count{};
    return error == ERROR_PIPE_CONNECTED ||
           (error == ERROR_IO_PENDING && complete(pipe, operation, stop, Clock::time_point::max(), count));
}

bool transfer(HANDLE pipe, HANDLE event, void* buffer, DWORD size, bool write, std::stop_token stop,
              std::chrono::milliseconds timeout = std::chrono::milliseconds(1500)) {
    ResetEvent(event);
    OVERLAPPED operation{};
    operation.hEvent = event;
    DWORD count{};
    const auto done = write ? WriteFile(pipe, buffer, size, &count, &operation)
                            : ReadFile(pipe, buffer, size, &count, &operation);
    if (!done && (GetLastError() != ERROR_IO_PENDING ||
                  !complete(pipe, operation, stop, Clock::now() + timeout, count))) {
        return false;
    }
    return count == size;
}
} // namespace

PipeEndpoint::PipeEndpoint(std::uint32_t host_flags)
    : host_flags_(host_flags), worker_([this](std::stop_token stop) { serve(stop); }) {}

Reply PipeEndpoint::dispatch(const Request& request) {
    const std::scoped_lock guard(lock_);
    const bool live = Clock::now() - heartbeat_ < std::chrono::seconds(5);
    Reply reply{magic, version, Status::invalid_request, request.command, request.id,
                live ? capabilities_ : 0u, host_flags_};
    if (!valid(request)) {
        return reply;
    }
    if (request.command == Command::ping_capabilities) {
        reply.status = live ? Status::ok : Status::busy;
        return reply;
    }
    if (request.command != Command::convert_via_native_conv_id) {
        reply.status = Status::unsupported;
        return reply;
    }
    const auto found = jobs_.find(request.id);
    if (found != jobs_.end()) {
        reply.status = found->second.state;
        return reply;
    }
    if (request.flags == query_only) {
        reply.status = Status::unknown_request;
    } else if (host_flags_ & (reader_mode | certified_only)) {
        reply.status = Status::policy_denied;
    } else if (!live) {
        reply.status = Status::busy;
    } else if (!(capabilities_ & text_conversion_capability)) {
        reply.status = Status::unsupported;
    } else if (jobs_.size() == 4096) {
        // Keep terminal receipts for the host lifetime. A bounded ledger
        // must never evict an ID and accidentally perform it twice.
        reply.status = Status::busy;
    } else {
        jobs_.try_emplace(request.id);
        reply.status = Status::pending;
    }
    return reply;
}

std::string PipeEndpoint::exchange(std::uint32_t capabilities, std::uint32_t flags,
                                  std::string_view completed, Status outcome) {
    const std::scoped_lock guard(lock_);
    capabilities_ = capabilities & (ping_capability | text_conversion_capability);
    host_flags_ = flags & (protected_mode | certified_only | reader_mode);
    heartbeat_ = Clock::now();
    const auto id = parse_id(completed);
    if (id && (outcome == Status::ok || outcome == Status::native_failed || outcome == Status::policy_denied)) {
        const auto record = jobs_.find(*id);
        if (record != jobs_.end() && record->second.assigned && record->second.state == Status::pending) {
            record->second.state = outcome;
        }
    }
    for (auto& [job_id, job] : jobs_) {
        if (!job.assigned && job.state == Status::pending) {
            if (host_flags_ & (reader_mode | certified_only)) {
                job.state = Status::policy_denied;
            } else {
                job.assigned = true;
                return hex_id(job_id);
            }
        }
    }
    return {};
}

void PipeEndpoint::serve(std::stop_token stop) {
    Descriptor descriptor;
    DWORD session{};
    if (!logon_session_descriptor(descriptor) || !ProcessIdToSessionId(GetCurrentProcessId(), &session)) {
        return;
    }
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor.value, FALSE};
    const std::wstring name = L"\\\\.\\pipe\\AcrobatLocalAgent.v1." + std::to_wstring(session);
    Handle pipe{CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
                                  FILE_FLAG_FIRST_PIPE_INSTANCE,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
                                  1, sizeof(Reply), sizeof(Request), 0, &security)};
    Handle event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    if (!pipe || !event) {
        return;
    }
    while (!stop.stop_requested()) {
        if (!connect(pipe.value, event.value, stop)) {
            break;
        }
        ULONG client_session{};
        Request request{};
        if (GetNamedPipeClientSessionId(pipe.value, &client_session) && client_session == session &&
            transfer(pipe.value, event.value, &request, sizeof(request), false, stop)) {
            auto reply = dispatch(request);
            if (transfer(pipe.value, event.value, &reply, sizeof(reply), true, stop)) {
                // Wait briefly for the client to read and close the pipe.
                // A blocking FlushFileBuffers would let a stalled client hold the broker indefinitely.
                std::byte unused{};
                transfer(pipe.value, event.value, &unused, 1, false, stop, std::chrono::milliseconds(500));
            }
        }
        DisconnectNamedPipe(pipe.value);
    }
}

} // namespace agent
