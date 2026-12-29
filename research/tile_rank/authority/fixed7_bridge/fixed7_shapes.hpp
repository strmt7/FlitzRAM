// Original invented fixed-seven declaration and bounded read facts.
// Pure source geometry only; no reflection, marshalling or native file I/O.
#pragma once
#include "fixed7_acl_shape.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace flitz::research::fixed7_bridge {
enum class Abi : std::uint8_t { none, string, intptr, uint32, int32, intptr_ref, boolean, uint64 };
enum class Search : std::uint8_t { system32, legacy, combined };
enum class Direction : std::uint8_t { ordinary, in_out, out_only };
struct Declaration {
    std::string_view name, dll, entry;
    Abi result{};
    std::array<Abi, 8U> params{};
    std::size_t count{};
    bool last_error{}, exact{}, sig_attr{}, sig_method{}, unicode{}, winapi{},
        is_public{}, is_static{}, pinvoke{};
    Search search{Search::system32};
    Direction last{Direction::ordinary};
};
[[nodiscard]] constexpr Declaration declared(
    std::string_view name, std::string_view dll, Abi result,
    std::array<Abi, 8U> params, std::size_t count, bool last_error,
    Direction last = Direction::ordinary) noexcept {
    return {name, dll, name, result, params, count, last_error, true, true, true,
            true, true, true, true, true, Search::system32, last};
}
inline constexpr std::array<Declaration, 7U> declarations{
    declared("CreateFileW", "kernel32.dll", Abi::intptr,
             {Abi::string,Abi::uint32,Abi::uint32,Abi::intptr,Abi::uint32,
              Abi::uint32,Abi::intptr}, 7U, true),
    declared("GetFileInformationByHandleEx", "kernel32.dll", Abi::int32,
             {Abi::intptr,Abi::int32,Abi::intptr,Abi::uint32}, 4U, true),
    declared("CloseHandle", "kernel32.dll", Abi::int32, {Abi::intptr}, 1U, true),
    declared("GetSecurityInfo", "advapi32.dll", Abi::uint32,
             {Abi::intptr,Abi::int32,Abi::uint32,Abi::intptr,Abi::intptr,
              Abi::intptr,Abi::intptr,Abi::intptr_ref}, 8U, false, Direction::in_out),
    declared("IsValidSecurityDescriptor", "advapi32.dll", Abi::int32,
             {Abi::intptr}, 1U, false),
    declared("GetSecurityDescriptorLength", "advapi32.dll", Abi::uint32,
             {Abi::intptr}, 1U, false),
    declared("LocalFree", "kernel32.dll", Abi::intptr, {Abi::intptr}, 1U, true),
};
enum class DeclShape : std::uint8_t {
    ok, method_count, method_name_count, is_public, is_static, return_type,
    pinvoke_flag, method_preserve_sig, param_count, param_type, param_attr,
    dll, entry, exact_spelling, set_last_error, preserve_sig_attr, charset,
    calling_convention, system32_path
};
[[nodiscard]] constexpr std::string_view label(DeclShape value) noexcept {
    switch (value) {
    case DeclShape::ok: return "OK";
    case DeclShape::method_count: return "METHOD_COUNT";
    case DeclShape::method_name_count: return "METHOD_NAME_COUNT";
    case DeclShape::is_public: return "PUBLIC";
    case DeclShape::is_static: return "STATIC";
    case DeclShape::return_type: return "RETURN_TYPE";
    case DeclShape::pinvoke_flag: return "PINVOKE_FLAG";
    case DeclShape::method_preserve_sig: return "METHOD_PRESERVE_SIG";
    case DeclShape::param_count: return "PARAM_COUNT";
    case DeclShape::param_type: return "PARAM_TYPE";
    case DeclShape::param_attr: return "PARAM_ATTR";
    case DeclShape::dll: return "DLL";
    case DeclShape::entry: return "ENTRY";
    case DeclShape::exact_spelling: return "EXACT_SPELLING";
    case DeclShape::set_last_error: return "SET_LAST_ERROR";
    case DeclShape::preserve_sig_attr: return "PRESERVE_SIG_ATTR";
    case DeclShape::charset: return "CHARSET";
    case DeclShape::calling_convention: return "CALLING_CONVENTION";
    case DeclShape::system32_path: return "SYSTEM32_PATH";
    }
    return "UNKNOWN";
}
[[nodiscard]] constexpr DeclShape check_declarations(
    std::span<const Declaration> observed) noexcept {
    if (observed.size() != declarations.size()) return DeclShape::method_count;
    for (const auto& wanted : declarations) {
        const Declaration* actual = nullptr;
        std::size_t matches = 0U;
        for (const auto& found : observed)
            if (found.name == wanted.name) { actual = &found; ++matches; }
        if (matches != 1U || actual == nullptr) return DeclShape::method_name_count;
        if (!actual->is_public) return DeclShape::is_public;
        if (!actual->is_static) return DeclShape::is_static;
        if (actual->result != wanted.result) return DeclShape::return_type;
        if (!actual->pinvoke) return DeclShape::pinvoke_flag;
        if (!actual->sig_method) return DeclShape::method_preserve_sig;
        if (actual->count != wanted.count) return DeclShape::param_count;
        for (std::size_t i = 0U; i < wanted.count; ++i)
            if (actual->params[i] != wanted.params[i]) return DeclShape::param_type;
        if (actual->last != wanted.last) return DeclShape::param_attr;
        if (actual->dll != wanted.dll) return DeclShape::dll;
        if (actual->entry != wanted.entry) return DeclShape::entry;
        if (!actual->exact) return DeclShape::exact_spelling;
        if (actual->last_error != wanted.last_error) return DeclShape::set_last_error;
        if (!actual->sig_attr) return DeclShape::preserve_sig_attr;
        if (!actual->unicode) return DeclShape::charset;
        if (!actual->winapi) return DeclShape::calling_convention;
        if (actual->search != Search::system32) return DeclShape::system32_path;
    }
    return DeclShape::ok;
}

enum class ReadShape : std::uint8_t {
    bound, call_cap, unknown, result_unknown, early_eof, position_unknown,
    eof_result_unknown, tail, complete
};
[[nodiscard]] constexpr std::string_view label(ReadShape value) noexcept {
    switch (value) {
    case ReadShape::bound: return "READ_BOUND";
    case ReadShape::call_cap: return "READ_CALL_CAP";
    case ReadShape::unknown: return "READ_UNKNOWN";
    case ReadShape::result_unknown: return "READ_RESULT_UNKNOWN";
    case ReadShape::early_eof: return "READ_EARLY_EOF";
    case ReadShape::position_unknown: return "READ_POSITION_UNKNOWN";
    case ReadShape::eof_result_unknown: return "EOF_RESULT_UNKNOWN";
    case ReadShape::tail: return "READ_TAIL";
    case ReadShape::complete: return "READ_COMPLETE";
    }
    return "UNKNOWN";
}
struct ReadValue { bool natural{}, integer{}; std::int64_t value{}; };
struct ReadReceipt {
    ReadShape shape{ReadShape::bound};
    std::uint32_t attempts{}, known_data_calls{}, eof_attempts{}, budget{};
    std::uint64_t bytes{};
    bool complete{}, held{};
    [[nodiscard]] constexpr bool operator==(const ReadReceipt&) const noexcept = default;
};
[[nodiscard]] constexpr ReadReceipt read_finish(ReadReceipt out, ReadShape shape,
                                                 bool held = false) noexcept {
    out.shape = shape; out.held = held; out.complete = shape == ReadShape::complete;
    return out;
}
[[nodiscard]] constexpr ReadReceipt read_shape(
    std::int64_t size, std::int64_t start_length, std::span<const ReadValue> values,
    std::int64_t final_position, ReadValue eof) noexcept {
    ReadReceipt out{};
    if (size < 512 || size > static_cast<std::int64_t>(fo::leaf_cap) || start_length != size)
        return out;
    const auto extent = static_cast<std::uint64_t>(size);
    out.budget = static_cast<std::uint32_t>((extent+read_chunk-1U)/read_chunk + 8U);
    for (const auto value : values) {
        if (out.bytes == extent) break;
        if (out.attempts == out.budget) return read_finish(out, ReadShape::call_cap);
        const auto remaining = extent-out.bytes;
        const auto requested = remaining < read_chunk ? remaining : read_chunk;
        ++out.attempts;
        if (!value.natural) return read_finish(out, ReadShape::unknown, true);
        if (!value.integer || value.value < 0 ||
            static_cast<std::uint64_t>(value.value) > requested)
            return read_finish(out, ReadShape::result_unknown, true);
        ++out.known_data_calls;
        if (value.value == 0) return read_finish(out, ReadShape::early_eof);
        out.bytes += static_cast<std::uint64_t>(value.value);
    }
    if (out.bytes != extent) return read_finish(out, ReadShape::unknown, true);
    if (final_position != size) return read_finish(out, ReadShape::position_unknown, true);
    ++out.eof_attempts;
    if (!eof.natural || !eof.integer || eof.value < 0 || eof.value > 1)
        return read_finish(out, ReadShape::eof_result_unknown, true);
    if (eof.value != 0) return read_finish(out, ReadShape::tail);
    return read_finish(out, ReadShape::complete);
}
} // namespace flitz::research::fixed7_bridge
