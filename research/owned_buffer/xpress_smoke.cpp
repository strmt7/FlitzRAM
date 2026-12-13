// Developer-only Windows Compression API baseline. No access to the system store.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <compressapi.h>

#include "owned_unit.hpp"

#include <array>
#include <cstdio>
#include <string>
#include <utility>

namespace {
using namespace flitzram::research;

struct ApiFailure {
    const char* operation;
    unsigned long code;
};

// No COMPRESS_RAW flag: the entire buffer-mode representation is charged.
// Use fresh independent handles. Check every API result, including close.
std::size_t encode_xpress(View input, Buffer output) {
    COMPRESSOR_HANDLE writer{};
    if (!::CreateCompressor(COMPRESS_ALGORITHM_XPRESS, nullptr, &writer))
        throw ApiFailure{"CreateCompressor", ::GetLastError()};
    SIZE_T size = 0;
    const auto ok = ::Compress(writer, input.data(), input.size(), output.data(), output.size(), &size);
    const auto error = ok ? 0UL : ::GetLastError();
    const auto closed = ::CloseCompressor(writer);
    const auto close_error = closed ? 0UL : ::GetLastError();
    if (!ok) throw ApiFailure{"Compress", error};
    if (!closed) throw ApiFailure{"CloseCompressor", close_error};
    return size;
}

std::size_t restore_xpress(View frame, Buffer output) {
    DECOMPRESSOR_HANDLE reader{};
    if (!::CreateDecompressor(COMPRESS_ALGORITHM_XPRESS, nullptr, &reader))
        throw ApiFailure{"CreateDecompressor", ::GetLastError()};
    SIZE_T size = 0;
    const auto ok = ::Decompress(reader, frame.data(), frame.size(), output.data(), output.size(), &size);
    const auto error = ok ? 0UL : ::GetLastError();
    const auto closed = ::CloseDecompressor(reader);
    const auto close_error = closed ? 0UL : ::GetLastError();
    if (!ok) throw ApiFailure{"Decompress", error};
    if (!closed) throw ApiFailure{"CloseDecompressor", close_error};
    return size;
}

std::string hex(View bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string text;
    text.reserve(2 * bytes.size());
    for (auto b : bytes) {
        text.push_back(digits[b >> 4U]);
        text.push_back(digits[b & 15U]);
    }
    return text;
}

std::string digest(Bytes& bytes) {
    if (!std::in_range<ULONG>(bytes.size())) throw Failure::frame_extent;
    std::array<unsigned char, 32> hash{};
    const auto status = ::BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0,
                                     bytes.data(), static_cast<ULONG>(bytes.size()),
                                     hash.data(), static_cast<ULONG>(hash.size()));
    if (status < 0) throw ApiFailure{"BCryptHash", static_cast<unsigned long>(status)};
    return hex(hash);
}

std::string evidence(const Fixture& fixture) {
    auto input = make_input(fixture);
    const auto before = digest(input);
    if (before != fixture.sha256) throw Failure::input_changed;
    auto trial = round_trip(input, encode_xpress, restore_xpress);
    const auto after = digest(trial.restored);
    if (after != before || input != trial.restored) throw Failure::bytes;

    std::string line = "XPRESS_BUFFER_V1 id=";
    line += fixture.id;
    line += " n=" + std::to_string(input.size());
    line += " input_sha256=" + before;
    line += " stored=" + std::to_string(trial.frame.size());
    line += " capacity=" + std::to_string(trial.frame.capacity());
    line += " frame_sha256=" + digest(trial.frame);
    line += " restored=" + std::to_string(trial.restored.size());
    line += " restored_sha256=" + after;
    line += " frame_hex=" + hex(trial.frame) + "\n";
    return line;
}
} // namespace

int main(int argc, char*[]) {
    if (argc != 1) return 2;
    try {
        std::string report;
        for (const auto& fixture : flitzram::research::fixtures) report += evidence(fixture);
        report += "XPRESS_BUFFER_OK cases=" + std::to_string(flitzram::research::fixtures.size()) + "\n";
        if (std::fwrite(report.data(), 1, report.size(), stdout) != report.size() ||
            std::fflush(stdout) != 0) return 3;
        return 0;
    } catch (const ApiFailure& error) {
        std::fprintf(stderr, "%s failed (0x%08lx)\n", error.operation, error.code);
    } catch (flitzram::research::Failure failure) {
        std::fprintf(stderr, "Owned-unit check failed (%u)\n", static_cast<unsigned>(failure));
    } catch (...) {
        std::fputs("Unexpected probe failure\n", stderr);
    }
    return 1;
}
