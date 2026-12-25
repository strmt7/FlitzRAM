#pragma once

// Private C++20 first-party owned-page restore candidate for U16.1 modes 18/19.
// No legacy FRM1/OwnedPool interpretation, allocation, or platform dependency.
#include <array>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <span>

namespace flitzram::experimental::adaptive_page {
using Octet = unsigned char;
using View = std::span<const Octet>;
using Output = std::span<Octet>;
static_assert(CHAR_BIT == 8);

inline constexpr std::size_t page_bytes = 4096;
inline constexpr std::size_t body_max_bytes = 4080;
inline constexpr std::size_t scratch_bytes = page_bytes;

enum class Result { restored, extent, overlap, profile, record };
enum class Mode : unsigned { pooled = 18, causal = 19 };
enum class Transform : unsigned {
    identity = 0, lanes4 = 3, delta4 = 13, delta4_lanes = 22, delta2_4_lanes = 32
};

namespace detail {
using U32 = std::uint32_t;
inline constexpr U32 top = U32{1} << 24, half = top / 2, quarter = top / 4;
inline constexpr unsigned side_guard = 22;
inline constexpr std::array<unsigned, 24> model{
    24, 8, 8, 8, 24, 0, 0, 0, 24, 0, 0, 0,
    24, 24, 24, 24, 0, 24, 24, 24, 2, 1, 1, 0
};
inline constexpr std::array<std::array<unsigned, 4>, 24> permutations = []{
    std::array<std::array<unsigned, 4>, 24> table{};
    std::size_t i = 0;
    for (unsigned a = 0; a < 4; ++a)
        for (unsigned b = 0; b < 4; ++b)
            for (unsigned c = 0; c < 4; ++c)
                for (unsigned d = 0; d < 4; ++d)
                    if (a != b && a != c && a != d && b != c && b != d && c != d)
                        table[i++] = {a, b, c, d};
    return table;
}();
inline constexpr std::array<std::array<unsigned, 4>, 8> tree{{
    {4, 1, 4, 113}, {2, 2, 3, 128}, {1, 8, 9, 128}, {3, 10, 11, 128},
    {6, 5, 6, 102}, {5, 12, 13, 128}, {7, 14, 7, 85}, {8, 15, 16, 128}
}};
inline constexpr std::array<unsigned, 4> len_width{7, 6, 6, 6}, len_short{0, 2, 3, 4};

[[nodiscard]] constexpr std::size_t ceil_octets(std::size_t n) noexcept { return (n + 7) / 8; }
[[nodiscard]] inline bool overlaps(View a, View b) noexcept {
    if (a.empty() || b.empty()) return false;
    const auto lt = std::less<const Octet*>{};
    return lt(a.data(), b.data() + b.size()) && lt(b.data(), a.data() + a.size());
}
[[nodiscard]] constexpr unsigned classify(Octet v) noexcept {
    if (v == 0) return 0;
    if (v <= 32) return 1;
    return (v >= 48 && v <= 57) || (v >= 65 && v <= 90) || (v >= 97 && v <= 122) ? 2U : 3U;
}
[[nodiscard]] constexpr unsigned group(Octet v) noexcept {
    return v == 0 ? 0U : v < 8 ? 1U : v < 64 ? 2U : 3U;
}
[[nodiscard]] constexpr unsigned octet_bit(View v, std::size_t pos) noexcept {
    return (static_cast<unsigned>(v[pos / 8]) >> (7 - pos % 8)) & 1U;
}
[[nodiscard]] inline bool canonical_byte_tail(View v, std::size_t bits) noexcept {
    const auto spare = v.size() * 8 - bits; // v.size() is exactly ceil_octets(bits).
    return spare == 0 || (v.back() & ((1U << spare) - 1U)) == 0;
}
struct Bits {
    View source;
    std::size_t bits{}, read{};
    bool good{true};
    [[nodiscard]] U32 take(unsigned width) noexcept {
        if (!good || width > 16 || read > bits || width > bits - read) {
            good = false;
            return 0;
        }
        U32 value = 0;
        for (unsigned i = 0; i < width; ++i) value = value * 2 + octet_bit(source, read++);
        return value;
    }
};
class Side {
    Bits input_;
    U32 used_{}, lo_{}, hi_{top - 1};
    std::size_t proof_{}, owed_{};
    bool good_{true};

    void same(unsigned bit) noexcept {
        if (!good_ || proof_ >= input_.bits || octet_bit(input_.source, proof_) != bit) {
            good_ = false;
            return;
        }
        ++proof_;
    }
    void emit(unsigned bit) noexcept {
        same(bit);
        while (owed_ != 0 && good_) {
            --owed_;
            same(1U - bit);
        }
    }
public:
    Side(View view, std::size_t bits) noexcept : input_{view, bits} {
        const auto first = input_.take(16);
        const auto last = input_.take(8);
        used_ = first * 256 + last;
        good_ = input_.good;
    }

    [[nodiscard]] unsigned pull(unsigned p0) noexcept {
        if (!good_ || used_ < lo_ || used_ > hi_ || p0 < 16 || p0 > 240) {
            good_ = false;
            return 0;
        }
        const U32 width = hi_ - lo_ + 1;
        if (width < quarter || width > top) {
            good_ = false;
            return 0;
        }
        // width * p0 <= 2^24 * 240 < 2^32; all exact unsigned integers.
        const U32 cut = lo_ + (width * static_cast<U32>(p0)) / 256;
        const unsigned bit = used_ < cut ? 0U : 1U;
        if (bit == 0) hi_ = cut - 1;
        else lo_ = cut;
        unsigned n = 0;
        while (good_) {
            U32 base = 0;
            if (hi_ < half) emit(0);
            else if (lo_ >= half) {
                emit(1);
                base = half;
            } else if (lo_ >= quarter && hi_ < 3 * quarter) {
                ++owed_;
                base = quarter;
            } else break;
            if (++n > 6) {
                good_ = false;
                break;
            }
            lo_ = (lo_ - base) * 2;
            hi_ = (hi_ - base) * 2 + 1;
            const auto one = input_.take(1);
            if (!input_.good) {
                good_ = false;
                break;
            }
            used_ = (used_ - base) * 2 + one;
        }
        if (used_ < lo_ || used_ > hi_) good_ = false;
        return bit;
    }
    [[nodiscard]] bool good() const noexcept { return good_; }

    [[nodiscard]] bool finish() noexcept {
        if (!good_) return false;
        ++owed_;
        emit(lo_ < quarter ? 0U : 1U);
        for (unsigned i = 0; i < side_guard; ++i) same(0);
        return good_ && proof_ == input_.bits && input_.read == input_.bits;
    }
};
[[nodiscard]] constexpr unsigned update(unsigned p, unsigned bit) noexcept {
    if (bit == 0) {
        const auto n = p + (256U - p + 31U) / 32U;
        return n > 240 ? 240 : n;
    }
    const auto n = p - (p + 31U) / 32U;
    return n < 16 ? 16 : n;
}
struct Prob {
    std::array<std::uint16_t, 64> magnitude{};
    std::array<std::uint16_t, 112> suffix{};
    Prob() noexcept {
        for (std::size_t i = 0; i < magnitude.size(); ++i)
            magnitude[i] = static_cast<std::uint16_t>(tree[i % 8][3]);
        suffix.fill(128);
    }
    [[nodiscard]] unsigned literal(Octet preceding, bool diff, bool causal, Side& side) noexcept {
        const auto c = group(preceding);
        const std::size_t off = 8U * (c + (diff ? 4U : 0U));
        unsigned node = 0;
        while (node < tree.size() && side.good()) {
            const auto key = off + node;
            const unsigned p = magnitude[key];
            const unsigned b = side.pull(p);
            magnitude[key] = static_cast<std::uint16_t>(update(p, b));
            node = tree[node][1 + b];
        }
        if (!side.good()) return 0;
        const auto mag = node - 8;
        if (mag <= 1) return mag;
        const auto w = mag - 1;
        auto at = static_cast<std::size_t>((causal ? 28U * c : 0U) + w * (w - 1U) / 2U);
        unsigned v = 1;
        for (unsigned j = 0; j < w; ++j, ++at) {
            const unsigned p = suffix[at];
            const unsigned b = side.pull(p);
            if (!side.good()) return 0;
            suffix[at] = static_cast<std::uint16_t>(update(p, b));
            v = v * 2 + b;
        }
        return v;
    }
};
struct Shape { unsigned stride, order; bool lanes; };
[[nodiscard]] constexpr Shape shape(Transform t) noexcept {
    switch (t) {
    case Transform::identity: return {1, 0, false};
    case Transform::lanes4: return {4, 0, true};
    case Transform::delta4: return {4, 1, false};
    case Transform::delta4_lanes: return {4, 1, true};
    case Transform::delta2_4_lanes: return {4, 2, true};
    }
    return {};
}
inline void inverse(View encoded, Shape tu, Output out) noexcept {
    // All shape and record checks are complete before this non-failing publication.
    if (!tu.lanes && tu.order == 0) {
        std::memcpy(out.data(), encoded.data(), page_bytes);
        return;
    }
    std::size_t at = 0;
    const auto one = [&](std::size_t i) noexcept {
        const int residual = encoded[at++];
        if (tu.order == 0 || i < tu.stride) {
            out[i] = static_cast<Octet>(residual);
        } else {
            const int last = out[i - tu.stride];
            const int pred = tu.order == 2 && i >= 2U * tu.stride
                ? 2 * last - out[i - 2U * tu.stride] : last;
            const int delta = residual % 2 ? 255 - residual / 2 : residual / 2;
            out[i] = static_cast<Octet>(pred + delta);
        }
    };
    if (tu.lanes) {
        for (std::size_t lane = 0; lane < tu.stride; ++lane)
            for (auto i = lane; i < page_bytes; i += tu.stride) one(i);
    } else {
        for (std::size_t i = 0; i < page_bytes; ++i) one(i);
    }
}
} // namespace detail

// Caller retains a stable immutable selected body and provides separate owned
// output and scratch. A refusal leaves output unchanged; scratch is disposable.
// The mode is explicit in the new owning record; size is never a format tag.
[[nodiscard]] inline Result restore(View body, Mode mode, Transform transform,
                                    Output scratch, Output out) noexcept {
    using namespace detail;
    if (out.size() != page_bytes || scratch.size() != scratch_bytes ||
        body.size() < 8 || body.size() > body_max_bytes) return Result::extent;
    if (overlaps(out, scratch) || overlaps(body, out) || overlaps(body, scratch)) return Result::overlap;
    const auto cfg = shape(transform);
    if (!cfg.stride || (mode != Mode::pooled && mode != Mode::causal)) return Result::profile;
    const auto read16 = [&](std::size_t i) noexcept {
        return static_cast<std::size_t>(body[i]) + 256 * static_cast<std::size_t>(body[i + 1]);
    };
    const auto front_n = read16(0), side_n = read16(2);
    const auto front_b = ceil_octets(front_n), side_b = ceil_octets(side_n);
    if (!front_n || side_n < 24 || 4 + front_b + side_b != body.size()) return Result::record;
    const auto front_v = body.subspan(4, front_b), side_v = body.subspan(4 + front_b, side_b);
    if (!canonical_byte_tail(front_v, front_n) || !canonical_byte_tail(side_v, side_n)) return Result::record;
    Bits front{front_v, front_n};
    Side side{side_v, side_n};
    Prob prob;
    std::size_t at = 0;
    unsigned prior = 4;
    while (at < page_bytes) {
        const auto last = at == 0 ? Octet{0} : scratch[at - 1];
        const auto tag = model[prior * 4U + classify(last)];
        const unsigned act = tag == 24 ? front.take(2)
            : permutations[tag][!front.take(1) ? 0 : !front.take(1) ? 1 : !front.take(1) ? 2 : 3];
        const unsigned short_bits = len_short[model[20 + act]], width = len_width[act];
        const bool full = short_bits != 0 && front.take(1) != 0;
        const auto n = front.take(short_bits != 0 && !full ? short_bits : width);
        const auto count = static_cast<std::size_t>(n) + (act == 0 ? 1 : 4);
        if (!front.good || (full && n < (1U << short_bits)) ||
            count > page_bytes - at) return Result::record;
        if (act == 0) {
            for (std::size_t i = at; i < at + count; ++i) {
                const auto preceding = i == 0 ? Octet{0} : scratch[i - 1];
                const auto v = prob.literal(preceding, cfg.order != 0, mode == Mode::causal, side);
                if (!side.good()) return Result::record;
                scratch[i] = static_cast<Octet>(v);
            }
        } else if (act == 1) {
            const auto src = static_cast<std::size_t>(front.take(12));
            if (!front.good || src > at || count > at - src) return Result::record;
            std::memcpy(scratch.data() + at, scratch.data() + src, count);
        } else if (act == 2) {
            const auto v = front.take(8);
            if (!front.good || !v) return Result::record;
            std::memset(scratch.data() + at, static_cast<int>(v), count);
        } else {
            std::memset(scratch.data() + at, 0, count);
        }
        at += count;
        prior = act;
    }
    if (!front.good || front.read != front_n || !side.finish()) return Result::record;
    inverse(scratch, cfg, out);
    return Result::restored;
}
} // namespace flitzram::experimental::adaptive_page
