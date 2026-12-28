// Original exact stable radix predecessor source/math controls.
#include "owned_stable_radix_predecessor.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <map>
#include <source_location>
#include <vector>

namespace {
namespace rp = flitz::research::stable_radix_predecessor;
namespace sp = flitz::research::owned_phrase;
using sp::Byte;
using sp::View;
using Bytes = std::vector<Byte>;
using Prior = std::vector<std::uint32_t>;
std::size_t checks = 0U, binary = 0U, duplicate_rows = 0U, key_rows = 0U, directed = 0U, refused = 0U;
void check(bool good, std::source_location where = std::source_location::current()) {
    ++checks;
    if (!good) {
        std::cerr << "RADIX_PRIOR_CHECK line=" << where.line() << " ordinal=" << checks << '\n';
        std::abort();
    }
}
[[nodiscard]] rp::Admission admission(View s) {
    const auto count = s.size() >= 4U ? s.size() - 3U : 0U;
    return {rp::named(s.size()), 4U * count, 4U * count, 8U * count, 1024U};
}
[[nodiscard]] Prior independent(View source) {
    // Independent exact four-byte sequence map; no integer sort/radix keys.
    std::map<std::array<Byte, 4U>, std::uint32_t> recent;
    Prior out(source.size(), rp::unavailable);
    for (std::size_t i = 0U; i + 4U <= source.size(); ++i) {
        std::array<Byte, 4U> key{};
        for (std::size_t j = 0U; j < key.size(); ++j)
            key[j] = source[i + j];
        const auto old = recent.find(key);
        if (old != recent.end())
            out[i] = old->second;
        recent[key] = static_cast<std::uint32_t>(i);
    }
    return out;
}
[[nodiscard]] rp::Result compare(View source) {
    const auto got = rp::chain(source, admission(source));
    const auto old = sp::detail::previous(source);
    const auto want = independent(source);
    const auto k = source.size() >= 4U ? source.size() - 3U : 0U;
    check(got.previous == old && got.previous == want && got.previous.size() == source.size() &&
          got.previous.capacity() == source.size() && got.work.logical == source.size() &&
          got.work.count == k && got.work.named_bytes == rp::named(source.size()));
    const auto duplicate = static_cast<std::size_t>(std::ranges::count_if(want,
        [](auto v) { return v != rp::unavailable; }));
    check(got.work.duplicates == duplicate && got.work.histogram == 4U * k && got.work.scatter == 4U * k &&
          got.work.source_reads == 8U * k && got.work.prefixes == 1024U && got.work.passes == 4U);
    for (std::size_t i = k; i < source.size(); ++i)
        check(got.previous[i] == rp::unavailable);
    return got;
}
void all_binary() {
    for (std::size_t n = 1U; n <= 10U; ++n)
        for (std::size_t mask = 0U; mask < (std::size_t{1U} << n); ++mask) {
            Bytes source(n);
            for (std::size_t i = 0U; i < n; ++i)
                source[i] = Byte{static_cast<unsigned char>((mask >> i) & 1U)};
            const auto r = compare(source);
            ++binary;
            duplicate_rows += r.work.duplicates;
            key_rows += r.work.count;
        }
    check(binary == 2046U && duplicate_rows == 1598U && key_rows == 12304U);
}
[[nodiscard]] Bytes unique_four() {
    std::array<std::uint32_t, 4096U> next{};
    std::vector<std::uint32_t> nodes{0U};
    Bytes digits, result;
    digits.reserve(65536U);
    result.reserve(65536U);
    while (!nodes.empty()) {
        const auto node = nodes.back();
        auto& edge = next[node];
        if (edge < 16U) {
            const auto d = edge;
            ++edge;
            nodes.push_back((16U * node + d) % 4096U);
            digits.push_back(Byte{static_cast<unsigned char>(d)});
        } else {
            nodes.pop_back();
            if (!digits.empty()) {
                result.push_back(digits.back());
                digits.pop_back();
            }
        }
    }
    check(result.size() == 65536U);
    std::reverse(result.begin(), result.end());
    std::vector<std::uint32_t> keys(result.size() - 3U);
    for (std::size_t i = 0U; i < keys.size(); ++i)
        for (std::size_t k = 0U; k < 4U; ++k)
            keys[i] = (keys[i] << 8U) | std::to_integer<std::uint32_t>(result[i + k]);
    std::ranges::sort(keys);
    check(std::adjacent_find(keys.begin(), keys.end()) == keys.end());
    return result;
}
void directed_cases() {
    {
        const auto source = unique_four();
        const auto r = compare(source);
        check(r.work.duplicates == 0U && std::ranges::all_of(r.previous,
            [](auto v) { return v == rp::unavailable; }));
        ++directed;
    }
    {
        const Bytes source(65536U, Byte{0x78U});
        const auto r = compare(source);
        check(r.work.duplicates == 65532U && r.previous[0] == rp::unavailable);
        for (std::size_t i = 1U; i < 65533U; ++i)
            check(r.previous[i] == i - 1U);
        ++directed;
    }
    {
        Bytes source(20U);
        for (std::size_t i = 0U; i < source.size(); ++i)
            source[i] = Byte{static_cast<unsigned char>(i % 16U)};
        const auto r = compare(source);
        check(r.work.duplicates == 1U && r.previous[16U] == 0U);
        ++directed;
    }
    {
        const Bytes source{Byte{0xffU}, Byte{0x00U}, Byte{0x80U}, Byte{0x01U},
                           Byte{0x00U}, Byte{0xffU}, Byte{0x01U}, Byte{0x80U},
                           Byte{0xffU}, Byte{0x00U}, Byte{0x80U}, Byte{0x01U}};
        const auto r = compare(source);
        check(r.previous[8U] == 0U);
        ++directed;
    }
    {
        Bytes source(65536U);
        std::uint32_t seed = 0xa72f189dU;
        for (auto& b : source) {
            seed ^= seed << 13U;
            seed ^= seed >> 17U;
            seed ^= seed << 5U;
            b = Byte{static_cast<unsigned char>(seed & 255U)};
        }
        for (std::size_t p = 112U; p < source.size() - 113U; p += 257U) {
            std::array<Byte, 113U> prior{};
            for (std::size_t j = 0U; j < prior.size(); ++j)
                prior[j] = source[p - 112U + j];
            for (std::size_t j = 0U; j < prior.size(); ++j)
                source[p + j] = prior[j];
        }
        (void)compare(source);
        ++directed;
    }
}
void geometry() {
    for (std::size_t n = 1U; n <= 65536U; ++n) {
        const auto count = n >= 4U ? n - 3U : 0U;
        const auto prior = (std::max)(16U * count, 8U * count + 4U * n) + 4096U;
        check(rp::named(n) == prior && prior <= sp::graph_named_max && rp::profile(n) == (n >= 1024U));
        if (rp::profile(n))
            check(prior <= 20U * n);
    }
}
template<class F> void refusal(rp::Fault why, F call) {
    try {
        call();
        check(false);
    } catch (const rp::Hold& e) {
        check(e.why() == why);
        ++refused;
    }
}
void negatives() {
    const Bytes source(1024U, Byte{1U}), too_large(65537U, Byte{1U});
    const auto caps = admission(source);
    const std::atomic_bool stopped{true};
    const auto invoke = [&](rp::Admission a) {
        (void)rp::chain(source, a);
    };
    refusal(rp::Fault::extent, [&] { (void)rp::chain({}, {}); });
    refusal(rp::Fault::extent, [&] { (void)rp::chain(too_large, {}); });
    refusal(rp::Fault::budget, [&] { auto a = caps; --a.named_bytes; invoke(a); });
    refusal(rp::Fault::budget, [&] { auto a = caps; --a.histogram; invoke(a); });
    refusal(rp::Fault::budget, [&] { auto a = caps; --a.scatter; invoke(a); });
    refusal(rp::Fault::budget, [&] { auto a = caps; --a.source_reads; invoke(a); });
    refusal(rp::Fault::budget, [&] { auto a = caps; --a.prefixes; invoke(a); });
    refusal(rp::Fault::budget, [&] { auto a = caps; a.named_bytes = sp::graph_named_max + 1U; invoke(a); });
    refusal(rp::Fault::cancelled, [&] { (void)rp::chain(source, caps, &stopped); });
}
} // namespace
int main() {
    all_binary();
    directed_cases();
    geometry();
    negatives();
    check(directed == 5U && refused == 9U && rp::named(65536U) == 1052624U);
    std::cout << "FLITZ_STABLE_RADIX_PRIOR_SOURCE_PASS binary=" << binary << " keys=" << key_rows
              << " duplicates=" << duplicate_rows << " directed=" << directed << " named=" << rp::named(65536U)
              << " geometries=65536 refused=" << refused << " checks=" << checks
              << " complete_wire=NO timing=NO corpus=NO device=NO\n";
}
