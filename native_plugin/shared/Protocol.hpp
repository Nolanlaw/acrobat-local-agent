#pragma once

#include <array>
#include <bit>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace agent {

inline constexpr std::array<char, 4> magic{'A', 'A', 'P', '1'};
inline constexpr std::uint8_t version = 1;
inline constexpr std::uint8_t query_only = 1;
inline constexpr std::uint32_t ping_capability = 1;
inline constexpr std::uint32_t text_conversion_capability = 8;
inline constexpr std::uint32_t protected_mode = 1;
inline constexpr std::uint32_t certified_only = 2;
inline constexpr std::uint32_t reader_mode = 4;
inline constexpr char accessible_text_id[] = "com.adobe.acrobat.accesstext";
inline constexpr wchar_t broker_basename[] = L"AcrobatAgentSandboxBroker.exe";

enum class Command : std::uint16_t {
    ping_capabilities = 1,
    run_fixed_preflight_profile = 2,
    run_clearscan_ocr = 3,
    convert_via_native_conv_id = 4,
};

enum class Status : std::uint8_t {
    ok = 0, unsupported = 1, busy = 2, unknown_request = 3,
    invalid_request = 4, policy_denied = 5, native_failed = 6, pending = 7,
};

using RequestId = std::array<std::uint8_t, 16>;

#pragma pack(push, 1)
struct Request {
    std::array<char, 4> signature{};
    std::uint8_t wire_version{};
    std::uint8_t flags{};
    Command command{};
    RequestId id{};
    std::uint32_t parameter{};
};

struct Reply {
    std::array<char, 4> signature{magic};
    std::uint8_t wire_version{version};
    Status status{};
    Command command{};
    RequestId id{};
    std::uint32_t capabilities{};
    std::uint32_t host_flags{};
};
#pragma pack(pop)

static_assert(std::endian::native == std::endian::little);
static_assert(sizeof(Request) == 28);
static_assert(sizeof(Reply) == 32);

inline bool valid(const Request& request) {
    if (request.signature != magic || request.wire_version != version ||
        request.flags > query_only || request.id == RequestId{}) {
        return false;
    }
    switch (request.command) {
    case Command::ping_capabilities:
        return request.parameter == 0 && request.flags == 0;
    case Command::run_fixed_preflight_profile:
    case Command::run_clearscan_ocr:
    case Command::convert_via_native_conv_id:
        return request.parameter == 1;
    }
    return false;
}

inline std::string hex_id(const RequestId& id) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string text;
    text.reserve(32);
    for (auto byte : id) {
        text.push_back(digits[byte >> 4]);
        text.push_back(digits[byte & 15]);
    }
    return text;
}

inline std::optional<RequestId> parse_id(std::string_view text) {
    constexpr std::string_view digits = "0123456789abcdef";
    if (text.size() != 32) {
        return std::nullopt;
    }
    RequestId id{};
    for (std::size_t i = 0; i < id.size(); ++i) {
        auto hi = digits.find(text[2 * i]);
        auto lo = digits.find(text[2 * i + 1]);
        if (hi == digits.npos || lo == digits.npos) {
            return std::nullopt;
        }
        id[i] = static_cast<std::uint8_t>(16 * hi + lo);
    }
    return id == RequestId{} ? std::nullopt : std::optional{id};
}

} // namespace agent
