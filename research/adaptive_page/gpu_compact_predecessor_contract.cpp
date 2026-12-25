// Real standalone portable CPU transport/owner contract. The optional fixed
// three raw fixture roles are the previously evaluated neutral-model bytes.
// Neither this test nor the portable header executes D3D12 or HLSL.
#include "gpu_compact_predecessor.hpp"
#include "owned_adaptive_page.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <span>
#include <string_view>
#include <vector>

namespace g = flitzram::experimental::adaptive_page::gpu_compact;
namespace a = flitzram::experimental::adaptive_page;
namespace {
void require(bool ok, std::string_view what) {
    if (!ok) {
        std::cerr << "gpu_compact_contract: " << what << '\n';
        std::exit(1);
    }
}
[[nodiscard]] std::vector<g::Octet> exact_file(const char* path, std::size_t n) {
    std::ifstream in(path, std::ios::binary);
    require(static_cast<bool>(in), "fixture open");
    std::vector<g::Octet> bytes(n);
    require(static_cast<bool>(in.read(reinterpret_cast<char*>(bytes.data()),
                                     static_cast<std::streamsize>(n))), "fixture exact body");
    char tail{};
    require(!in.get(tail) && in.eof() && !in.bad(), "fixture exact EOF");
    return bytes;
}
[[nodiscard]] g::Word read_word(g::ConstOctets x, std::size_t i) {
    return static_cast<g::Word>(x[i]) | (static_cast<g::Word>(x[i + 1U]) << 8U) |
        (static_cast<g::Word>(x[i + 2U]) << 16U) | (static_cast<g::Word>(x[i + 3U]) << 24U);
}
void expect_words(g::ConstWords got, g::ConstOctets want) {
    require(want.size() == got.size() * 4U, "whole expected word extent");
    for (std::size_t i = 0; i < got.size(); ++i)
        require(got[i] == read_word(want, 4U * i), "whole previously observed numeric words");
}
struct Batch {
    std::vector<g::Octet> raw;
    std::vector<g::Word> source, output, status;
    std::vector<g::Octet> compact;
    explicit Batch(std::size_t n) :
        raw(n * g::page_bytes), source(n * g::input_stride),
        output(n * g::output_stride, 0x31415926U), status(n * g::status_stride, 0x27182818U),
        compact(n * g::compact_bytes, 0xD5U) {}
};

void check_batch(Batch& b, std::size_t pages) {
    const auto old_raw = b.raw;
    require(g::pack_input(pages, b.raw, b.source) == g::Result::admissible, "input pack");
    for (std::size_t i = 0; i < b.source.size(); ++i)
        require(b.source[i] == read_word(b.raw, 4U * i), "numeric input");
    const auto old_source = b.source;
    require(g::cpu_fallback(pages, b.source, b.output, b.status) == g::Result::admissible, "CPU exact fallback");
    require(g::materialize(pages, b.source, b.output, b.status, b.compact) == g::Result::admissible,
            "whole materialize");
    require(g::validate(pages, b.source, b.output, b.status) == g::Result::admissible, "whole validate");
    for (std::size_t k = 0; k < pages; ++k) {
        a::EncodeScratch work{};
        a::HistoryExtra extra{};
        a::CompactParseScratch old{};
        old.predecessors.fill(0xE7U);
        const auto q = g::ConstOctets(b.raw).subspan(k * g::page_bytes, g::page_bytes);
        require(a::writer_detail::surrogate_matches(q, work, extra, old), "actual compact writer chain");
        const auto result = g::ConstOctets(b.compact).subspan(k * g::compact_bytes, g::compact_bytes);
        require(std::equal(result.begin(), result.end(), old.predecessors.begin(), old.predecessors.end()),
                "whole byte parity with actual compact writer");
        for (std::size_t i = 0; i < g::chunks; ++i)
            require(b.status[k * g::status_stride + i] == 0, "active status");
        for (std::size_t i = g::chunks; i < g::status_stride; ++i) {
            const auto j = k * g::status_stride + i;
            require(b.status[j] == (0xD0000000U | static_cast<g::Word>(j)), "status guard");
        }
        for (std::size_t i = g::payload_words; i < g::output_stride; ++i) {
            const auto j = k * g::output_stride + i;
            require(b.output[j] == (0xA5A50000U ^ (static_cast<g::Word>(j) * 0x9E3779B1U)),
                    "payload guard");
        }
    }
    require(b.raw == old_raw && b.source == old_source, "immutable input");
}
void authored_controls() {
    Batch b(1);
    for (std::size_t i = 0; i < b.raw.size(); ++i)
        b.raw[i] = static_cast<g::Octet>((i * 73U + i / 127U + 19U) & 255U);
    check_batch(b, 1);
    // Directed exact zero sequence also exercises a densely occupied bucket,
    // maximum predecessor 4092 and two explicit tail sentinels.
    b.raw.assign(g::page_bytes, 0);
    check_batch(b, 1);
    const auto field = [&](std::size_t i) {
        const auto base = 3U * (i / 2U);
        const auto x = static_cast<g::Word>(b.compact[base]);
        const auto y = static_cast<g::Word>(b.compact[base + 1U]);
        const auto z = static_cast<g::Word>(b.compact[base + 2U]);
        return i % 2U == 0 ? x | ((y & 15U) << 8U) : (y >> 4U) | (z << 4U);
    };
    require(field(0) == 4095U && field(1) == 0u && field(4093) == 4092u &&
            field(4094) == 4095u && field(4095) == 4095u, "exact dense/tail fields");

    const auto before_source = b.source;
    const auto before_output = b.output;
    const auto before_status = b.status;
    unsigned refusals = 0;
    for (auto n : {std::size_t{0}, std::size_t{33}}) {
        require(g::cpu_fallback(n, b.source, b.output, b.status) == g::Result::count, "count");
        ++refusals;
    }
    for (unsigned role = 0; role < 3; ++role) {
        for (bool extra : {false, true}) {
            auto source = b.source, out = b.output, st = b.status;
            auto& target = role == 0 ? source : (role == 1 ? out : st);
            if (extra) target.push_back(1u);
            else target.pop_back();
            const auto saved_source = source, saved_out = out, saved_st = st;
            require(g::cpu_fallback(1, source, out, st) == g::Result::extent, "extent");
            require(source == saved_source && out == saved_out && st == saved_st, "extent unchanged");
            ++refusals;
        }
    }
    std::vector<g::Word> shared(g::input_stride + g::output_stride + g::status_stride, 0xAABBCCDDU);
    const auto all = g::Words(shared);
    for (unsigned role = 0; role < 3; ++role) {
        auto src = all.first(g::input_stride);
        auto dst = all.subspan(g::input_stride, g::output_stride);
        auto st = all.last(g::status_stride);
        if (role == 0) dst = all.first(g::output_stride);
        else if (role == 1) st = all.first(g::status_stride);
        else st = all.subspan(g::input_stride, g::status_stride);
        const auto saved = shared;
        require(g::cpu_fallback(1, src, dst, st) == g::Result::overlap && shared == saved, "role alias");
        ++refusals;
    }
    require(g::pack_input(0, b.raw, b.source) == g::Result::count, "pack count");
    require(g::pack_input(1, g::ConstOctets(b.raw).first(g::page_bytes - 1U), b.source) == g::Result::extent,
            "pack extent");
    const g::ConstOctets input_alias(reinterpret_cast<const g::Octet*>(b.source.data()), g::page_bytes);
    require(g::pack_input(1, input_alias, b.source) == g::Result::overlap, "pack alias");
    refusals += 3;
    require(b.source == before_source && b.output == before_output && b.status == before_status,
            "all transport refusals unchanged");

    b.compact.assign(g::compact_bytes, 0xD5U);
    const auto before = b.compact;
    const auto deny = [&](g::Result want) {
        require(g::materialize(1, b.source, b.output, b.status, b.compact) == want && b.compact == before,
                "whole refusal unchanged");
    };
    b.output[47] ^= 1U;
    deny(g::Result::content);
    b.output = before_output;
    b.output[g::payload_words] ^= 1U;
    deny(g::Result::guard);
    b.output = before_output;
    b.status[21] = 1U;
    deny(g::Result::status);
    b.status = before_status;
    b.status[g::chunks] ^= 1U;
    deny(g::Result::guard);
    b.status = before_status;
    require(g::materialize(1, b.source, b.output, b.status,
                           g::Octets(b.compact).first(g::compact_bytes - 1U)) == g::Result::extent &&
            b.compact == before, "materialize extent");
    g::Octets output_alias(reinterpret_cast<g::Octet*>(b.output.data()), g::compact_bytes);
    require(g::materialize(1, b.source, b.output, b.status, output_alias) == g::Result::overlap &&
            b.output == before_output, "materialize alias");
    require(refusals == 14u, "transport refusal census");
    require(b.source == before_source && b.output == before_output && b.status == before_status,
            "all final transport roles unchanged");
    require(g::materialize(1, b.source, b.output, b.status, b.compact) == g::Result::admissible,
            "fresh complete acceptance after private corruption removal");
}
void prior_actual(const char* input, const char* output, const char* status) {
    constexpr std::size_t pages = 32;
    const auto old16 = exact_file(input, 16U * g::page_bytes);
    const auto expected_output = exact_file(output, pages * g::output_stride * sizeof(g::Word));
    const auto expected_status = exact_file(status, pages * g::status_stride * sizeof(g::Word));
    Batch b(pages);
    std::copy(old16.begin(), old16.end(), b.raw.begin());
    std::copy(old16.begin(), old16.end(), b.raw.begin() + static_cast<std::ptrdiff_t>(old16.size()));
    check_batch(b, pages);
    expect_words(b.output, expected_output);
    expect_words(b.status, expected_status);
    // Entire first-page observed prefix, not a sampling claim.
    Batch first(1);
    std::copy_n(old16.begin(), g::page_bytes, first.raw.begin());
    check_batch(first, 1);
    expect_words(first.output, g::ConstOctets(expected_output).first(g::output_stride * sizeof(g::Word)));
    expect_words(first.status, g::ConstOctets(expected_status).first(g::status_stride * sizeof(g::Word)));
    require(std::equal(first.compact.begin(), first.compact.end(), b.compact.begin()), "one-page prefix");
}
} // namespace

int main(int argc, char** argv) {
    require(argc == 1 || argc == 4, "usage: fixture [prior-input prior-output prior-status]");
    authored_controls();
    if (argc == 4) prior_actual(argv[1], argv[2], argv[3]);
    std::cout << "gpu_compact_cpu authored_pages=2 transport_refusals=14 materialize_refusals=6 "
                 "prior_pages=" << (argc == 4 ? 33 : 0) <<
                 " owner_byte_parity=YES gpu=NO native=NO timing=NO\n";
    return 0;
}
