// Original fixed synthetic tail-plane controls, no corpus or device.
#include "distance_tail_stripe.hpp"
#include "distance_tail_stripe_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
namespace d = flitz::research::distance_class;
namespace od = flitz::research::distance_class_oracle;
namespace s = flitz::research::distance_tail_stripe;
namespace o = flitz::research::distance_tail_stripe_oracle;
using d::Bytes;
using d::View;
using d::Work;
using s::Counts;
void require(bool ok) {
    if (!ok) {
        throw std::runtime_error("private tail stripe test failed");
    }
}
[[nodiscard]] unsigned nibble(char c) {
    require((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    return c <= '9' ? static_cast<unsigned>(c - '0') : static_cast<unsigned>(c - 'a') + 10U;
}
[[nodiscard]] Bytes hex(std::string_view text) {
    require(text.size() % 2U == 0U);
    Bytes b(text.size() / 2U);
    for (std::size_t i = 0U; i < b.size(); ++i) {
        b[i] = static_cast<std::byte>(16U * nibble(text[2U * i]) + nibble(text[2U * i + 1U]));
    }
    return b;
}
[[nodiscard]] Bytes plane(std::span<const std::uint32_t> values) {
    require(values.size() <= d::kMaxCount);
    Bytes b(values.size() * 2U);
    for (std::size_t i = 0U; i < values.size(); ++i) {
        require(values[i] >= 1U && values[i] <= 65536U);
        const auto u = values[i] - 1U;
        b[i] = static_cast<std::byte>(u % 256U);
        b[values.size() + i] = static_cast<std::byte>(u / 256U);
    }
    return b;
}
[[nodiscard]] s::Packed exact(View original, std::size_t count) {
    const auto old = d::encode(original, count);
    const auto old_oracle = od::encode(original, count);
    require(old.tags == old_oracle.tags && old.tail == old_oracle.tail && old.work == old_oracle.work);
    auto a = s::encode(original, count);
    const auto b = o::encode(original, count);
    require(a.tags == old.tags && a.tags == b.tags && a.tail == b.tail && a.work == old.work && a.work == b.work &&
            a.planes == b.planes && a.tail.size() == old.tail.size());
    const auto da = s::decode(a.tags, a.tail, count);
    const auto db = o::decode(a.tags, a.tail, count);
    require(std::ranges::equal(da.plane, original) && da.plane == db.plane && da.work == a.work && db.work == a.work &&
            da.planes == a.planes && db.planes == a.planes);
    return a;
}
struct Kat {
    std::vector<std::uint32_t> values;
    std::string_view tags, old_tail, stripe;
    Work work{};
    Counts planes{};
};
const std::array<Kat, 8U> kKats{
    {Kat{{}, "", "", "", Work{0U, 0U, 0U}, Counts{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
     Kat{{1U}, "04", "", "", Work{1U, 0U, 0U}, Counts{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
     Kat{{2U, 1U, 2U, 1U},
         "05040101",
         "",
         "",
         Work{2U, 2U, 0U},
         Counts{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
     Kat{{1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 12U, 65536U},
         "04050606070707070808080814",
         "46c14ffff8",
         "556670fff8",
         Work{13U, 0U, 37U},
         Counts{11U, 9U, 5U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U}},
     Kat{{32769U, 32770U, 32771U, 32772U, 32773U, 32769U, 65536U, 32770U},
         "1414141414141414",
         "00000004001000300080003fff8001",
         "53320a020202020202020202020202",
         Work{8U, 0U, 120U},
         Counts{8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U}},
     Kat{{5U, 7U, 5U, 8U, 7U, 9U, 5U, 7U},
         "0707010702080302",
         "2c00",
         "2600",
         Work{4U, 4U, 9U},
         Counts{4U, 4U, 1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
     Kat{{3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U},
         "060607070707080808",
         "46c140",
         "551900",
         Work{9U, 0U, 19U},
         Counts{9U, 7U, 3U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
     Kat{{65536U, 32769U, 65536U, 32770U, 32771U, 32772U, 32773U, 32769U},
         "1414011414141414",
         "fffe000000080020006001000000",
         "a932140810204081020408102000",
         Work{7U, 1U, 105U},
         Counts{7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U}}}};
void kats() {
    for (const auto& k : kKats) {
        const auto p = plane(k.values);
        const auto old = d::encode(p, k.values.size());
        const auto a = exact(p, k.values.size());
        require(old.tail == hex(k.old_tail) && a.tags == hex(k.tags) && a.tail == hex(k.stripe) && a.work == k.work &&
                a.planes == k.planes);
    }
}
void generated() {
    constexpr std::array<std::size_t, 11U> lengths{1U, 2U, 3U, 7U, 8U, 15U, 16U, 31U, 127U, 256U, 1025U};
    for (std::size_t g = 0U; g < lengths.size(); ++g) {
        std::vector<std::uint32_t> values(lengths[g]);
        for (std::size_t i = 0U; i < values.size(); ++i) {
            if (i > 3U && (i + g) % 5U < 2U) {
                values[i] = values[i - (1U + (i + g) % 4U)];
            } else {
                const auto w = static_cast<unsigned>((i + g) % 17U);
                const auto base = w == 0U ? 0U : (std::uint32_t{1U} << (w - 1U));
                const auto mix = static_cast<std::uint32_t>(i * 37U + g * 13U);
                values[i] = 1U + base + (base == 0U ? 0U : mix % base);
            }
        }
        const auto p = plane(values);
        const auto a = exact(p, values.size());
        require(a.work.fresh + a.work.repeated == values.size());
    }
}
void max_case() {
    constexpr std::size_t n = 16384U;
    std::vector<std::uint32_t> values(n);
    for (std::size_t i = 0U; i < n; ++i) {
        values[i] = 32769U + static_cast<std::uint32_t>(i % 5U);
    }
    const auto p = plane(values);
    const auto a = exact(p, n);
    const auto old = d::encode(p, n);
    require(a.tags.size() == n && std::ranges::all_of(a.tags, [](std::byte b) { return b == std::byte{20U}; }) &&
            a.work == Work{n, 0U, 245760U} && a.tail.size() == 30720U && old.tail.size() == 30720U &&
            std::ranges::all_of(a.planes, [](std::size_t c) { return c == n; }));
    // Independent full expected old and striped bytes for the cycle-five
    // maximum case. Compute each expected byte directly from its bit position.
    for (std::size_t i = 0U; i < a.tail.size(); ++i) {
        unsigned sa = 0U, ob = 0U;
        for (std::size_t j = 0U; j < 8U; ++j) {
            const auto site = i * 8U + j;
            const auto plane_index = site / n;
            const auto pos = site % n;
            const auto phrase = site / 15U;
            const auto old_significance = 14U - site % 15U;
            auto sv = pos % 5U;
            auto ov = phrase % 5U;
            for (std::size_t shift = 0U; shift < plane_index; ++shift) {
                sv /= 2U;
            }
            for (std::size_t shift = 0U; shift < old_significance; ++shift) {
                ov /= 2U;
            }
            sa = 2U * sa + static_cast<unsigned>(sv % 2U);
            ob = 2U * ob + static_cast<unsigned>(ov % 2U);
        }
        require(a.tail[i] == static_cast<std::byte>(sa) && old.tail[i] == static_cast<std::byte>(ob));
    }
}
template <class A, class B> void rejects(d::Fault why, A&& a, B&& b) {
    bool ar = false, br = false;
    try {
        a();
    } catch (const d::Hold& e) {
        ar = e.why() == why;
    }
    try {
        b();
    } catch (const o::Refusal&) {
        br = true;
    }
    require(ar && br);
}
void bad_encode(View p, std::size_t count, d::Fault fault) {
    rejects(fault, [&] { (void)s::encode(p, count); }, [&] { (void)o::encode(p, count); });
}
void bad_decode(View tags, View tail, std::size_t count, d::Fault fault) {
    rejects(fault, [&] { (void)s::decode(tags, tail, count); }, [&] { (void)o::decode(tags, tail, count); });
}
void refused() {
    using F = d::Fault;
    const Bytes empty{};
    bad_encode(empty, 16385U, F::extent);
    bad_encode(hex("0000"), 2U, F::extent);
    bad_decode(empty, empty, 16385U, F::extent);
    bad_decode(hex("04"), empty, 2U, F::extent);
    bad_decode(hex("15"), empty, 1U, F::tag);
    bad_decode(hex("00"), empty, 1U, F::history);
    bad_decode(hex("040001"), empty, 3U, F::canonical);
    bad_decode(hex("0404"), empty, 2U, F::canonical);
    bad_decode(hex("06"), empty, 1U, F::tail);
    bad_decode(hex("04"), hex("00"), 1U, F::tail);
    bad_decode(hex("06"), hex("01"), 1U, F::padding);
    bad_decode(hex("14"), hex("00"), 1U, F::tail);
    bad_decode(hex("06"), Bytes(30721U), 1U, F::tail);
    bad_decode(hex("04050003"), empty, 4U, F::history);
    bad_decode(hex("0402"), empty, 2U, F::history);
}
void crossed() {
    const auto& k = kKats[3U];
    const auto p = plane(k.values);
    const auto tags = hex(k.tags);
    const auto old = hex(k.old_tail);
    require(old != hex(k.stripe));
    std::optional<Bytes> a, b;
    try {
        a = s::decode(tags, old, k.values.size()).plane;
    } catch (const d::Hold&) {
    }
    try {
        b = o::decode(tags, old, k.values.size()).plane;
    } catch (const o::Refusal&) {
    }
    require(a.has_value() == b.has_value() && (!a.has_value() || (*a == *b && *a != p)));
}
void valid_alternative() {
    // A changed bit can be another valid distance; this permutation is not authentication.
    const std::array<std::uint32_t, 1U> first{3U}, second{4U};
    const auto a = exact(plane(first), 1U);
    const auto b = exact(plane(second), 1U);
    require(a.tags == b.tags && a.tags == hex("06") && a.tail == hex("00") && b.tail == hex("80"));
    require(s::decode(a.tags, b.tail, 1U).plane == plane(second) &&
            o::decode(a.tags, b.tail, 1U).plane == plane(second));
}
}  // namespace

int main() {
    kats();
    generated();
    max_case();
    refused();
    crossed();
    valid_alternative();
    std::cout << "PASS t21_p_distance_tail_stripe synthetic_kat=8 generated=11 max=1 refused=15 crossed=1 "
                 "valid_alternative=1 max_bits=245760 max_tail=30720 max_named=110952 no_frame=1 no_device=1\n";
}
