#pragma once

#include "Protocol.hpp"

#include <chrono>
#include <map>
#include <mutex>
#include <thread>

namespace agent {

class PipeEndpoint {
public:
    explicit PipeEndpoint(std::uint32_t host_flags);
    ~PipeEndpoint() = default;

    // The host calls exchange at idle time. Only a fixed command and an opaque
    // ID cross this boundary. No buffers from the desktop client reach SDK calls.
    std::string exchange(std::uint32_t capabilities, std::uint32_t flags,
                         std::string_view completed, Status outcome);

private:
    struct Job {
        Status state{Status::pending};
        bool assigned{};
    };
    void serve(std::stop_token stop);
    Reply dispatch(const Request& request);

    std::mutex lock_;
    std::map<RequestId, Job> jobs_;
    std::uint32_t capabilities_{};
    std::uint32_t host_flags_{};
    std::chrono::steady_clock::time_point heartbeat_{};
    // Declared last so the thread is stopped and joined before shared state
    // and synchronization primitives are destroyed.
    std::jthread worker_;
};

} // namespace agent
