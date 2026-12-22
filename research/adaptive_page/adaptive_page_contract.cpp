// Private exact positive U16.1 page contract. No OS/test framework dependency.
#include "adaptive_page.hpp"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdio>
#include <span>

namespace ap = flitzram::experimental::adaptive_page;
namespace contract_peer {
[[nodiscard]] ap::Result restore(ap::View body, ap::Mode mode, ap::Transform t,
                                 ap::Output scratch, ap::Output out) noexcept;
}

namespace {
using ap::Octet;
using Page = std::array<Octet, ap::page_bytes>;
using Guarded = std::array<Octet, ap::page_bytes + 2>;

constexpr std::array<Octet, 32> literals{0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 254, 255, 196, 230, 9, 65, 122, 177, 7, 3, 0, 131, 25, 48, 95, 101, 149, 203};
constexpr std::array<Octet, 103> pooled{16, 2, 7, 1, 79, 174, 0, 6, 183, 161, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 236, 4, 60, 115, 216, 227, 120, 180, 36, 145, 110, 208, 144, 183, 146, 0, 238, 56, 158, 61, 113, 124, 174, 2, 211, 36, 53, 240, 148, 205, 236, 128, 0, 0};
constexpr std::array<Octet, 103> causal{16, 2, 7, 1, 79, 174, 0, 6, 183, 161, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 236, 4, 60, 115, 216, 217, 224, 65, 253, 147, 86, 79, 157, 241, 175, 155, 78, 144, 244, 178, 253, 160, 112, 72, 100, 145, 220, 114, 136, 128, 73, 128, 0, 0};
constexpr std::array<ap::Transform, 5> transforms{ap::Transform::identity, ap::Transform::lanes4,
    ap::Transform::delta4, ap::Transform::delta4_lanes, ap::Transform::delta2_4_lanes};
constexpr Octet left = 0x37, right = 0x91;

Page independent_expected(ap::Transform t) noexcept {
    Page out{};
    // This independent reference walks output order and indexes lane-packed input directly.
    const auto tag = static_cast<unsigned>(t);
    const bool lane = tag == 3 || tag == 22 || tag == 32;
    const bool delta = tag == 13 || tag == 22 || tag == 32;
    for (std::size_t i = 0; i < out.size(); ++i) {
        const auto src = lane ? i % 4 * (ap::page_bytes / 4) + i / 4 : i;
        const int folded = src < 64 ? literals[src % literals.size()] : src < 95 ? 208 : 0;
        int raw = folded;
        if (delta && i >= 4) {
            const int d = folded % 2 == 0 ? folded / 2 : -(folded + 1) / 2;
            raw = static_cast<int>(out[i - 4]) + d;
            if (tag == 32 && i >= 8) raw += static_cast<int>(out[i - 4]) - static_cast<int>(out[i - 8]);
        }
        out[i] = static_cast<Octet>(raw);
    }
    return out;
}

void poison(Guarded& out, const Page& expected) noexcept {
    out.front() = left;
    out.back() = right;
    for (std::size_t i = 0; i < expected.size(); ++i) out[i + 1] = static_cast<Octet>(expected[i] ^ 255U);
}

bool valid_rows() noexcept {
    Guarded storage{}, working{};
    const auto out = ap::Output{storage}.subspan(1, ap::page_bytes);
    const auto scratch = ap::Output{working}.subspan(1, ap::page_bytes);
    for (auto t : transforms) {
        const auto oracle = independent_expected(t);
        for (auto m : {ap::Mode::pooled, ap::Mode::causal}) {
            poison(storage, oracle);
            working.front() = left;
            working.back() = right;
            const auto body = m == ap::Mode::pooled ? ap::View{pooled} : ap::View{causal};
            const auto result = m == ap::Mode::pooled ? ap::restore(body, m, t, scratch, out)
                : contract_peer::restore(body, m, t, scratch, out);
            if (result != ap::Result::restored || storage.front() != left || storage.back() != right ||
                working.front() != left || working.back() != right ||
                !std::equal(out.begin(), out.end(), oracle.begin(), oracle.end())) return false;
        }
    }
    return true;
}

bool refusal_rows() noexcept {
    Guarded storage{}, working{};
    const auto out = ap::Output{storage}.subspan(1, ap::page_bytes);
    const auto scratch = ap::Output{working}.subspan(1, ap::page_bytes);
    const auto oracle = independent_expected(ap::Transform::identity);
    poison(storage, oracle);
    const auto before = storage;
    const auto r = [&](ap::View body, ap::Mode m, ap::Transform t, ap::Output w, ap::Output o,
                       ap::Result expected) noexcept { return ap::restore(body, m, t, w, o) == expected &&
                           storage == before; };
    const auto mode = ap::Mode::pooled;
    const auto transform = ap::Transform::identity;
    const auto body = ap::View{pooled};
    if (!r(body, mode, transform, scratch.first(ap::page_bytes - 1), out, ap::Result::extent)) return false;
    if (!r(body, mode, transform, scratch, out.first(ap::page_bytes - 1), ap::Result::extent)) return false;
    if (!r(body.first(body.size() - 1), mode, transform, scratch, out, ap::Result::record)) return false;
    if (!r(body, mode, transform, out, out, ap::Result::overlap)) return false;
    std::copy(pooled.begin(), pooled.end(), scratch.begin());
    if (!r(ap::View{scratch}.first(pooled.size()), mode, transform, scratch, out, ap::Result::overlap)) return false;
    if (!r(body, static_cast<ap::Mode>(17), transform, scratch, out, ap::Result::profile)) return false;
    if (!r(body, mode, static_cast<ap::Transform>(1), scratch, out, ap::Result::profile)) return false;
    auto bad_pad = pooled;
    bad_pad.back() = static_cast<Octet>(bad_pad.back() ^ 1U); // Known one-bit side padding of this authored fixture.
    if (!r(ap::View{bad_pad}, mode, transform, scratch, out, ap::Result::record)) return false;
    return true;
}
} // namespace

int main() {
    if (!valid_rows()) return 1;
    if (!refusal_rows()) return 2;
    std::puts("adaptive_page_contract cases=10 bytes=40960 holds=8");
    return 0;
}
