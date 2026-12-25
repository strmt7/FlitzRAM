#pragma once

// Private opt-in one-page owning U16.1 writer. Uses the independent page-restore
// leaf and never changes stock FRM1, OwnedPool, or their intrinsic RAW/RLE tags.
#include "adaptive_page.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <new>
#include <optional>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>

namespace flitzram::experimental::adaptive_page {
enum class Retain { stored, extent, overlap, profile, quota, allocation, record };
enum class RecordKind { empty, raw, runs, adaptive_pooled, adaptive_causal };
// Explicit experimental encoder effort. No level is serialized.
enum class Quality { base, quick, balanced, deep };

// Owner supplies one exclusive scratch object per active writer. Its contents
// may change on refusal. Neither source nor committed record may overlap it.
struct EncodeScratch {
    std::array<Octet, page_bytes> transformed{};
    std::array<Octet, body_max_bytes> front{}, side{};
    std::array<std::int16_t, 1024> recent{};
};

// Optional extra two older positions per bucket for an explicit expanded
// deep trial. Caller-owned disposable scratch; never retained in the page.
struct HistoryExtra {
    std::array<std::int16_t, 1024> older{};
};

// Explicit additional caller-owned disposable work for the fixed-weight
// surrogate parse. These arrays are never retained by an owning page.
struct ParseScratch {
    std::array<std::uint32_t, page_bytes> matches{};
    std::array<Octet, page_bytes * 4U> decisions{};
    std::array<std::array<std::uint32_t, 256>, 4> trees{};
};

// Explicit compact alternative, not a change to the original ParseScratch.
// Every two 12-bit predecessors occupy three complete disposable octets.
// The rolling tree words are no longer live after the selected plan; an
// exclusive compact offer may then reuse their prefix as checked-copy escrow.
struct CompactParseScratch {
    std::array<Octet, page_bytes * 3U / 2U> predecessors{};
    std::array<Octet, page_bytes * 4U> decisions{};
    std::array<std::array<std::uint32_t, 256>, 4> trees{};
};

namespace writer_detail {
inline constexpr std::size_t header = 16;
inline constexpr std::uint8_t raw_kind = 0, pairs_kind = 1;
inline constexpr std::array<Octet, 4> magic{0x4c, 0x31, 0x36, 0x50}; // private L16P
[[nodiscard]] constexpr std::size_t round16(std::size_t n) noexcept { return (n + 15U) & ~std::size_t{15}; }
// Keep the cost proof on the same emitters that write the real front stream.
inline constexpr std::size_t literal_limit = 128, match_limit = 67;

template<class Front>
[[nodiscard]] constexpr bool emit_action(Front& front, unsigned tag, unsigned act) noexcept {
    if (tag == 24) front.put(act, 2);
    else {
        constexpr std::array<unsigned, 4> widths{1, 2, 3, 3}, ranks{0, 2, 6, 7};
        const auto& permutation = detail::permutations[tag];
        const auto i = static_cast<std::size_t>(std::find(permutation.begin(), permutation.end(), act) -
            permutation.begin());
        if (i >= ranks.size()) return false;
        front.put(ranks[i], widths[i]);
    }
    return true;
}
template<class Front>
constexpr void emit_length(Front& front, unsigned act, std::size_t len) noexcept {
    const auto value = static_cast<unsigned>(len - (act == 0 ? 1U : 4U));
    const auto short_bits = detail::len_short[detail::model[20 + act]], width = detail::len_width[act];
    if (short_bits == 0) front.put(value, width);
    else if (value < (1U << short_bits)) { front.put(0, 1); front.put(value, short_bits); }
    else { front.put(1, 1); front.put(value, width); }
}

[[nodiscard]] consteval bool covers_front_floor() noexcept {
    struct Count {
        std::size_t bits{};
        bool valid{true};
        constexpr void put(unsigned v, unsigned w) noexcept {
            if (w>16 || v>=(1U<<w)) valid=false;
            bits+=w;
        }
    };
    for (unsigned act=0;act<4;++act) {
        // Check every legal action tag, not only the current profile's subset.
        std::size_t least=(std::numeric_limits<std::size_t>::max)();
        for (unsigned tag=0;tag<=24;++tag) {
            Count write{};
            if (!emit_action(write,tag,act) || !write.valid) return false;
            least=(std::min)(least,write.bits);
        }
        const auto first=act==0 ? 1U : 4U;
        const auto last=act==0 ? literal_limit : match_limit;
        for (auto len=std::size_t{first};len<=last;++len) {
            Count write{};
            emit_length(write,act,len);
            if (!write.valid || len>16U*(least+write.bits)) return false;
        }
    }
    return true;
}
static_assert(covers_front_floor());
// Even ignoring the side stream, each complete body has the front octets
// and their four-byte count header. Only a strictly smaller stripe can win.
inline constexpr auto minimum_trial_stripe =
    round16(4U + detail::ceil_octets((page_bytes+15U)/16U));
[[nodiscard]] constexpr bool is_mode(unsigned m) noexcept {
    return m == static_cast<unsigned>(Mode::pooled) || m == static_cast<unsigned>(Mode::causal);
}
struct Sink {
    Output out;
    std::size_t bits{};
    bool good{true};
    void put(unsigned value, unsigned width) noexcept {
        if (!good || width > 16 || value >= (1U << width) ||
            bits > out.size() * 8 || width > out.size() * 8 - bits) {
            good = false;
            return;
        }
        if (value == 0) { bits += width; return; }
        if (width == 1) {
            out[bits / 8] |= static_cast<Octet>(1U << (7 - bits % 8));
            ++bits;
            return;
        }
        // The accepted 2..16 bits span at most three octets. Align them
        // in a 24-bit MSB-first window, preserving all prior set bits.
        const auto at = bits / 8;
        const auto used = static_cast<unsigned>(bits % 8);
        const auto n = (used + width + 7U) / 8U;
        const auto window = static_cast<std::uint32_t>(value) << (24U - used - width);
        const auto first = static_cast<Octet>(window >> 16);
        const auto second = static_cast<Octet>(window >> 8);
        const auto third = static_cast<Octet>(window);
        if (first != 0) out[at] |= first;
        if (n > 1 && second != 0) out[at + 1U] |= second;
        if (n > 2 && third != 0) out[at + 2U] |= third;
        bits += width;
    }

    // Equivalent to count one-bit calls until the first refusal. The return
    // includes that failed call, which the side writer has already retired.
    [[nodiscard]] std::size_t put_repeated(unsigned bit, std::size_t count) noexcept {
        if (!good || count == 0) return 0;
        if (bit > 1 || out.size() > (std::numeric_limits<std::size_t>::max)() / 8) {
            good = false;
            return 1;
        }
        const auto capacity = out.size() * 8;
        if (bits > capacity) {
            good = false;
            return 1;
        }
        const auto wrote = (std::min)(count, capacity - bits);
        if (bit != 0 && wrote != 0) {
            auto at = bits, remain = wrote;
            const auto used = static_cast<unsigned>(at % 8);
            if (used != 0) {
                const auto take = static_cast<unsigned>((std::min)(remain, std::size_t{8U - used}));
                const auto mask = ((1U << take) - 1U) << (8U - used - take);
                out[at / 8] |= static_cast<Octet>(mask);
                at += take;
                remain -= take;
            }
            const auto bytes = remain / 8;
            std::ranges::fill(out.subspan(at / 8, bytes), static_cast<Octet>(0xff));
            at += bytes * 8;
            remain -= bytes * 8;
            if (remain != 0) {
                out[at / 8] |= static_cast<Octet>(0xffU << (8U - static_cast<unsigned>(remain)));
            }
        }
        bits += wrote;
        if (wrote != count) {
            good = false;
            return wrote + 1;
        }
        return wrote;
    }
};

class SideWriter {
    using U32 = detail::U32;
    Sink& dst_;
    U32 lo_{}, hi_{detail::top - 1U};
    std::size_t owed_{}, shifts_{};
    bool good_{true};

    void emit(unsigned bit) noexcept {
        dst_.put(bit, 1);
        if (owed_ != 0 && dst_.good)
            owed_ -= dst_.put_repeated(1U - bit, owed_);
    }
public:
    explicit SideWriter(Sink& dst) noexcept : dst_(dst) {}
    [[nodiscard]] bool good() const noexcept { return good_ && dst_.good; }
    [[nodiscard]] std::size_t minimum_bits() const noexcept { return shifts_ + 24; }

    void push(unsigned v, unsigned p0) noexcept {
        if (!good() || v > 1 || p0 < 16 || p0 > 240) { good_ = false; return; }
        const U32 width = hi_ - lo_ + 1U;
        if (width < detail::quarter || width > detail::top) { good_ = false; return; }
        // Exactly the reciprocal bounds/probabilities of the already separate decoder.
        const U32 cut = lo_ + (width * static_cast<U32>(p0)) / 256U;
        if (v == 0) hi_ = cut - 1U;
        else lo_ = cut;
        unsigned n = 0;
        while (good()) {
            if (hi_ < detail::half) emit(0);
            else if (lo_ >= detail::half) {
                emit(1); lo_ -= detail::half; hi_ -= detail::half;
            } else if (lo_ >= detail::quarter && hi_ < 3U * detail::quarter) {
                ++owed_; lo_ -= detail::quarter; hi_ -= detail::quarter;
            } else break;
            if (++n > 6) { good_ = false; return; }
            lo_ *= 2; hi_ = 2U * hi_ + 1U; ++shifts_;
        }
    }
    [[nodiscard]] bool finish() noexcept {
        if (!good()) return false;
        ++owed_;
        emit(lo_ < detail::quarter ? 0U : 1U);
        dst_.put(0, 16);
        dst_.put(0, 6);
        return good() && dst_.bits == minimum_bits();
    }
};

inline void literal(SideWriter& side, detail::Prob& model, Octet now, Octet prev,
                    bool diff, bool causal) noexcept {
    const auto c = detail::group(prev);
    const auto mag = static_cast<unsigned>(std::bit_width(static_cast<unsigned>(now)));
    const std::size_t off = 8U * (c + (diff ? 4U : 0U));
    unsigned node = 0;
    while (node < detail::tree.size() && side.good()) {
        const auto key = off + node;
        const auto p = model.magnitude[key];
        const auto b = static_cast<unsigned>(mag >= detail::tree[node][0]);
        side.push(b, p);
        model.magnitude[key] = static_cast<std::uint16_t>(detail::update(p, b));
        node = detail::tree[node][1U + b];
    }
    if (!side.good() || mag <= 1) return;
    const auto w = mag - 1U;
    auto at = static_cast<std::size_t>((causal ? 28U * c : 0U) + w * (w - 1U) / 2U);
    for (auto j = w; j > 0 && side.good(); --j, ++at) {
        const auto p = model.suffix[at];
        const auto b = (static_cast<unsigned>(now) >> (j - 1U)) & 1U;
        side.push(b, p);
        model.suffix[at] = static_cast<std::uint16_t>(detail::update(p, b));
    }
}

inline void forward(View raw, detail::Shape cfg, Output out) noexcept {
    if (!cfg.lanes && cfg.order == 0) {
        std::memcpy(out.data(), raw.data(), page_bytes);
        return;
    }
    std::size_t written = 0;
    const auto emit = [&](std::size_t i) noexcept {
        if (cfg.order == 0 || i < cfg.stride) out[written++] = raw[i];
        else {
            const int last = raw[i - cfg.stride];
            const int pred = cfg.order == 2 && i >= 2U * cfg.stride
                ? 2 * last - raw[i - 2U * cfg.stride] : last;
            const auto v = static_cast<unsigned>(static_cast<Octet>(static_cast<int>(raw[i]) - pred));
            out[written++] = static_cast<Octet>(v < 128 ? 2U * v : 511U - 2U * v);
        }
    };
    if (cfg.lanes) {
        for (std::size_t lane = 0; lane < cfg.stride; ++lane)
            for (auto i = lane; i < page_bytes; i += cfg.stride) emit(i);
    } else {
        for (std::size_t i = 0; i < page_bytes; ++i) emit(i);
    }
}

// Narrow private helpers: caller has checked complete immutable q, and
// every subsequent load is wholly within the admitted prefix geometry.
// Eight-octet equality is endian-independent; no unaligned typed access.
static_assert(sizeof(std::uint64_t) == 8 && std::numeric_limits<Octet>::digits == 8);
[[nodiscard]] inline std::uint64_t prefix_word(View q, std::size_t at) noexcept {
    std::uint64_t word{};
    std::memcpy(&word, q.data() + at, sizeof(word));
    return word;
}
// Address-order index of the first differing octet in an admitted word.
// The sentinel preserves the scalar path for mixed-endian representations.
[[nodiscard]] constexpr std::size_t first_differing_octet(std::uint64_t diff) noexcept {
    if (diff == 0) return 8;
    if constexpr (std::endian::native == std::endian::little)
        return static_cast<std::size_t>(std::countr_zero(diff)) / 8U;
    else if constexpr (std::endian::native == std::endian::big)
        return static_cast<std::size_t>(std::countl_zero(diff)) / 8U;
    else return 8;
}
[[nodiscard]] inline std::size_t equal_prefix(View q, std::size_t a, std::size_t b,
                                               std::size_t limit) noexcept {
    std::size_t n = 0;
    const auto first = (std::min)(limit, std::size_t{4});
    while (n < first && q[a+n] == q[b+n]) ++n;
    if (n != first) return n;
    while (limit - n >= 8) {
        const auto diff = prefix_word(q, a+n) ^ prefix_word(q, b+n);
        if (diff != 0) {
            const auto lane = first_differing_octet(diff);
            if (lane < 8) return n + lane;
            break;
        }
        n += 8;
    }
    while (n < limit && q[a+n] == q[b+n]) ++n;
    return n;
}
// At least the first octet is already known equal to value, and limit>=1.
[[nodiscard]] inline std::size_t repeat_prefix(View q, std::size_t at, std::size_t limit,
                                                Octet value) noexcept {
    std::size_t n = 1;
    const auto first = (std::min)(limit, std::size_t{4});
    while (n < first && q[at+n] == value) ++n;
    if (n != first) return n;
    const auto repeat = static_cast<std::uint64_t>(value) * 0x0101010101010101ULL;
    while (limit - n >= 8) {
        const auto diff = prefix_word(q, at+n) ^ repeat;
        if (diff != 0) {
            const auto lane = first_differing_octet(diff);
            if (lane < 8) return n + lane;
            break;
        }
        n += 8;
    }
    while (n < limit && q[at+n] == value) ++n;
    return n;
}

// Path-invariant full four-slot history and bounded shortest path for one
// declared integer surrogate, NOT the adaptive arithmetic stream's true
// cost. Weight two on both actual front bits and literal push count; only
// the common real encoder and strict complete aligned charge can win.
static_assert(page_bytes == 4096U && literal_limit == 128U && match_limit == 67U);
inline constexpr std::size_t surrogate_ring = 128U;
inline constexpr std::uint32_t surrogate_scale = 8192U, surrogate_index = 4096U;
inline constexpr std::uint32_t surrogate_cost_bound = 147456U;
inline constexpr std::uint32_t surrogate_pack_bound = 237568U;
inline constexpr auto surrogate_inf = (std::numeric_limits<std::uint32_t>::max)();
static_assert(surrogate_pack_bound * surrogate_scale + surrogate_index < (std::uint32_t{1} << 31));

struct SurrogateCount {
    std::uint32_t bits{};
    constexpr void put(unsigned, unsigned width) noexcept { bits += width; }
};

[[nodiscard]] constexpr std::uint32_t literal_proxy(Octet v) noexcept {
    const auto mag = static_cast<unsigned>(std::bit_width(static_cast<unsigned>(v)));
    unsigned node = 0;
    std::uint32_t n = 0;
    while (node < detail::tree.size()) {
        node = detail::tree[node][1U + static_cast<unsigned>(mag >= detail::tree[node][0])];
        ++n;
    }
    return n + (mag > 1U ? mag - 1U : 0U);
}

[[nodiscard]] constexpr std::uint32_t surrogate_front(unsigned tag, unsigned act,
                                                       std::size_t len) noexcept {
    SurrogateCount count{};
    if (!emit_action(count, tag, act)) return surrogate_inf;
    emit_length(count, act, len);
    return count.bits + (act == 1U ? 12U : act == 2U ? 8U : 0U);
}

[[nodiscard]] consteval bool surrogate_bounds() noexcept {
    // All singleton literal routes cost at most 2*(7+11) per byte;
    // a separate absolute weighted literal prefix adds at most 2*11.
    for (unsigned v = 0; v < 256U; ++v)
        if (literal_proxy(static_cast<Octet>(v)) > 11U) return false;
    for (unsigned tag = 0; tag <= 24U; ++tag)
        if (surrogate_front(tag, 0, 1) > 7U) return false;
    return surrogate_cost_bound == page_bytes * 36U &&
           surrogate_pack_bound == surrogate_cost_bound + page_bytes * 22U;
}
static_assert(surrogate_bounds());

struct SurrogateMatch { std::size_t source, copy, repeat; };
[[nodiscard]] constexpr SurrogateMatch surrogate_match(std::uint32_t packed) noexcept {
    return {packed & 4095U, (packed >> 12U) & 127U, (packed >> 19U) & 127U};
}

// Same complete chronological valid triples as a scalar consume, independent
// of the chosen parse; the nearest source wins equal maximum copy length.
// All lengths down to four are legal non-overlapping prefixes of that source.
[[nodiscard]] inline bool surrogate_matches(View q, EncodeScratch& work, HistoryExtra& history,
                                             ParseScratch& parse) noexcept {
    if (q.size() != page_bytes) return false;
    work.recent.fill(-1);
    history.older.fill(-1);
    const auto bucket = [&](std::size_t i) noexcept {
        return 2U * ((251U * q[i] ^ 31U * q[i + 1U] ^ q[i + 2U]) & 511U);
    };
    for (std::size_t at = 0; at < page_bytes; ++at) {
        const auto limit = (std::min)(match_limit, page_bytes - at);
        const auto run = repeat_prefix(q, at, limit, q[at]);
        std::size_t best = 0, from = 0;
        if (limit >= 4U) {
            const auto k = bucket(at);
            for (std::size_t j = 0; j < 4U; ++j) {
                const auto old = j < 2U ? work.recent[k + j] : history.older[k + j - 2U];
                if (old < 0) continue;
                const auto prev = static_cast<std::size_t>(old);
                if (prev >= at) return false;
                const auto upper = (std::min)(limit, at - prev);
                if (upper < 4U) continue;
                const auto n = equal_prefix(q, at, prev, upper);
                if (n >= 4U && n > best) { best = n; from = prev; }
            }
        }
        parse.matches[at] = static_cast<std::uint32_t>(from) |
            (static_cast<std::uint32_t>(best) << 12U) |
            (static_cast<std::uint32_t>(run >= 4U ? run : 0U) << 19U);
        if (at + 2U < page_bytes) {
            const auto k = bucket(at);
            history.older[k + 1U] = history.older[k];
            history.older[k] = work.recent[k + 1U];
            work.recent[k + 1U] = work.recent[k];
            work.recent[k] = static_cast<std::int16_t>(at);
        }
    }
    return true;
}

// A separate compact chronological representation of the exact same four
// nearest prior bucket positions. Build all pair bytes without reading dirty
// predecessor storage; the last two positions never start valid triples.
inline constexpr std::size_t compact_no_predecessor = page_bytes - 1U;
inline constexpr std::size_t compact_invalid_predecessor = page_bytes - 2U;
[[nodiscard]] constexpr std::size_t compact_bucket(View q, std::size_t at) noexcept {
    return 2U * ((251U * q[at] ^ 31U * q[at + 1U] ^ q[at + 2U]) & 511U);
}
[[nodiscard]] inline bool surrogate_matches(View q, EncodeScratch& work, HistoryExtra&,
                                             CompactParseScratch& parse) noexcept {
    if (q.size() != page_bytes) return false;
    work.recent.fill(-1);
    std::size_t even = compact_no_predecessor;
    for (std::size_t at = 0; at < page_bytes; ++at) {
        auto value = compact_no_predecessor;
        if (at + 2U < page_bytes) {
            const auto k = compact_bucket(q, at);
            const auto old = work.recent[k];
            if (old >= 0) {
                value = static_cast<std::size_t>(old);
                if (value >= at) return false;
            }
            work.recent[k] = static_cast<std::int16_t>(at);
        }
        if (at % 2U == 0) even = value;
        else {
            const auto i = 3U * (at / 2U);
            parse.predecessors[i] = static_cast<Octet>(even & 255U);
            parse.predecessors[i + 1U] = static_cast<Octet>((even >> 8U) | ((value & 15U) << 4U));
            parse.predecessors[i + 2U] = static_cast<Octet>(value >> 4U);
        }
    }
    return true;
}
[[nodiscard]] constexpr std::size_t compact_predecessor(const CompactParseScratch& parse,
                                                         std::size_t at) noexcept {
    if (at >= page_bytes) return compact_invalid_predecessor;
    const auto i = 3U * (at / 2U);
    const auto a = static_cast<std::size_t>(parse.predecessors[i]);
    const auto b = static_cast<std::size_t>(parse.predecessors[i + 1U]);
    const auto c = static_cast<std::size_t>(parse.predecessors[i + 2U]);
    return at % 2U == 0 ? a | ((b & 15U) << 8U) : (b >> 4U) | (c << 4U);
}
[[nodiscard]] inline bool surrogate_match_at(View q, const ParseScratch& parse, std::size_t at,
                                              SurrogateMatch& result) noexcept {
    if (q.size() != page_bytes || at >= page_bytes) return false;
    result = surrogate_match(parse.matches[at]);
    return true;
}
[[nodiscard]] inline bool surrogate_match_at(View q, const CompactParseScratch& parse, std::size_t at,
                                              SurrogateMatch& result) noexcept {
    if (q.size() != page_bytes || at >= page_bytes) return false;
    const auto limit = (std::min)(match_limit, page_bytes - at);
    const auto run = repeat_prefix(q, at, limit, q[at]);
    SurrogateMatch next{0U, 0U, run >= 4U ? run : 0U};
    if (limit >= 4U) {
        const auto k = compact_bucket(q, at);
        auto cursor = at;
        for (unsigned j = 0; j < 4U; ++j) {
            const auto prev = compact_predecessor(parse, cursor);
            if (prev == compact_no_predecessor) break;
            if (prev >= compact_invalid_predecessor || prev >= cursor ||
                compact_bucket(q, prev) != k) return false;
            cursor = prev;
            // Each prior link counts, even when too close for a legal copy.
            const auto upper = (std::min)(limit, at - prev);
            // The nearest candidate already owns equal-length ties. Keep
            // validating every link, but do not compare bytes that cannot
            // strictly improve the admitted copy length.
            if (upper < 4U || upper <= next.copy) continue;
            const auto n = equal_prefix(q, at, prev, upper);
            if (n >= 4U && n > next.copy) { next.copy = n; next.source = prev; }
        }
    }
    result = next;
    return true;
}

[[nodiscard]] constexpr Octet encode_surrogate_decision(unsigned act, std::size_t len) noexcept {
    return static_cast<Octet>(act == 0U ? len - 1U : act == 1U ? 192U + len - 4U : 128U + len - 4U);
}
struct SurrogateStep { unsigned act; std::size_t len, source; };
struct SurrogatePlan { bool good{}; Octet root{}; std::uint32_t cost{}; };

[[nodiscard]] inline SurrogateStep decode_surrogate_decision(View q, std::size_t at,
                                                               unsigned code, std::size_t source) noexcept {
    if (code < 128U) return {0U, code + 1U, 0U};
    if (code < 192U) return {q[at] == 0U ? 3U : 2U, code - 128U + 4U, 0U};
    return {1U, code - 192U + 4U, source};
}
[[nodiscard]] inline SurrogateStep surrogate_step(View q, const ParseScratch& parse,
                                                  std::size_t at, unsigned prior, Octet root) noexcept {
    const auto code = static_cast<unsigned>(prior == 4U ? root : parse.decisions[at * 4U + prior]);
    return decode_surrogate_decision(q, at, code, code >= 192U ?
        surrogate_match(parse.matches[at]).source : 0U);
}
template<class Parse>
[[nodiscard]] inline bool checked_surrogate_step(View q, const Parse& parse, std::size_t at,
                                                  unsigned prior, Octet root, SurrogateStep& step,
                                                  SurrogateMatch& match) noexcept {
    if (prior > 4U || !surrogate_match_at(q, parse, at, match)) return false;
    const auto code = static_cast<unsigned>(prior == 4U ? root : parse.decisions[at * 4U + prior]);
    step = decode_surrogate_decision(q, at, code, match.source);
    return true;
}

// Exact interval minima in four 128-position rolling trees. A low packed
// value prefers low cost, then the rightmost absolute target (longest tie).
// Only after ALL queries and prior states at a position are done may the
// live at+128 residue be overwritten. No arithmetic stream cost is inferred.
template<class Parse>
[[nodiscard]] inline SurrogatePlan plan_surrogate_impl(View q, Parse& parse) noexcept {
    if (q.size() != page_bytes) return {};
    for (auto& tree : parse.trees) tree.fill(surrogate_inf);
    std::uint32_t prefix = 0;
    for (const auto v : q) prefix += literal_proxy(v);
    const auto update = [&](unsigned act, std::size_t at, std::uint32_t cost) noexcept {
        if (cost > surrogate_pack_bound || at > page_bytes) return false;
        auto& tree = parse.trees[act];
        auto i = surrogate_ring + at % surrogate_ring;
        tree[i] = cost * surrogate_scale + surrogate_index - static_cast<std::uint32_t>(at);
        for (i /= 2U; i != 0; i /= 2U) tree[i] = (std::min)(tree[2U*i], tree[2U*i+1U]);
        return true;
    };
    const auto part = [&](unsigned act, std::size_t lo, std::size_t hi) noexcept {
        const auto& tree = parse.trees[act];
        auto a = lo + surrogate_ring, b = hi + surrogate_ring;
        std::uint32_t value = surrogate_inf;
        while (a <= b) {
            if (a % 2U != 0) value = (std::min)(value, tree[a++]);
            if (b % 2U == 0) value = (std::min)(value, tree[b--]);
            a /= 2U; b /= 2U;
        }
        return value;
    };
    const auto query = [&](unsigned act, std::size_t lo, std::size_t hi) noexcept {
        if (lo > hi || hi > page_bytes || hi - lo >= surrogate_ring) return surrogate_inf;
        const auto a = lo % surrogate_ring, b = hi % surrogate_ring;
        if (lo / surrogate_ring == hi / surrogate_ring) return part(act, a, b);
        return (std::min)(part(act, a, surrogate_ring - 1U), part(act, 0, b));
    };
    for (unsigned a = 0; a < 4U; ++a)
        if (!update(a, page_bytes, a == 0U ? 2U * prefix : 0U)) return {};
    SurrogatePlan result{};
    for (auto at = page_bytes; at != 0;) {
        --at;
        const auto one = literal_proxy(q[at]);
        if (prefix < one) return {};
        prefix -= one;
        SurrogateMatch m{};
        if (!surrogate_match_at(q, parse, at, m)) return {};
        const auto remaining = page_bytes - at;
        const auto match_max = (std::min)(match_limit, remaining);
        if ((m.copy != 0 && (m.copy < 4U || m.copy > match_max || m.source >= at ||
                              m.copy > at - m.source)) ||
            (m.repeat != 0 && (m.repeat < 4U || m.repeat > match_max))) return {};
        struct Choice { unsigned act; std::size_t len; std::uint32_t adjusted; };
        std::array<Choice, 6> choices{};
        std::size_t nchoices = 0;
        const auto append = [&](unsigned act, std::size_t lo, std::size_t hi) noexcept {
            if (lo > hi) return true;
            if (nchoices >= choices.size() || lo == 0 || hi > remaining) return false;
            const auto packed = query(act, at + lo, at + hi);
            if (packed == surrogate_inf || packed % surrogate_scale > surrogate_index) return false;
            const auto j = surrogate_index - packed % surrogate_scale;
            const auto absolute = packed / surrogate_scale;
            const auto offset = act == 0U ? 2U * prefix : 0U;
            if (j < at + lo || j > at + hi || absolute < offset) return false;
            choices[nchoices++] = {act, j - at, absolute - offset};
            return true;
        };
        // Same emitter's length-width classes, descending lengths; then
        // literal, repeat, copy in that exact strict-earlier tie order.
        const auto add = [&](unsigned act, std::size_t cap) noexcept {
            const std::size_t first = act == 0U ? 1U : 4U;
            if (cap < first) return true;
            const auto short_bits = detail::len_short[detail::model[20U + act]];
            if (short_bits == 0U) return append(act, first, cap);
            const auto short_last = first + (std::size_t{1} << short_bits) - 1U;
            return append(act, short_last + 1U, cap) &&
                   append(act, first, (std::min)(short_last, cap));
        };
        if (!add(0U, (std::min)(literal_limit, remaining)) ||
            !add(q[at] == 0U ? 3U : 2U, m.repeat) || !add(1U, m.copy) || nchoices == 0) return {};
        std::array<std::uint32_t, 4> pending{};
        const auto preceding = at == 0 ? Octet{0} : q[at - 1U];
        for (unsigned prior = 0; prior < (at == 0 ? 5U : 4U); ++prior) {
            const auto tag = detail::model[4U * prior + detail::classify(preceding)];
            std::uint32_t best = surrogate_inf;
            Octet decision{};
            for (std::size_t i = 0; i < nchoices; ++i) {
                const auto c = choices[i];
                const auto front_bits = surrogate_front(tag, c.act, c.len);
                if (front_bits == surrogate_inf || front_bits > 32U) return {};
                const auto cost = c.adjusted + 2U * front_bits;
                if (cost < best) {
                    best = cost; decision = encode_surrogate_decision(c.act, c.len);
                }
            }
            if (best > surrogate_cost_bound || best > 36U * remaining) return {};
            if (prior == 4U) result = {true, decision, best};
            else {
                parse.decisions[at * 4U + prior] = decision;
                pending[prior] = best;
            }
        }
        // Invariant: at+128 was possibly queried above. Next at-1 has
        // max target at+127. Only these now-complete values replace it.
        for (unsigned act = 0; act < 4U; ++act)
            if (!update(act, at, pending[act] + (act == 0U ? 2U * prefix : 0U))) return {};
    }
    return prefix == 0 ? result : SurrogatePlan{};
}
[[nodiscard]] inline SurrogatePlan plan_surrogate(View q, ParseScratch& parse) noexcept {
    return plan_surrogate_impl(q, parse);
}
[[nodiscard]] inline SurrogatePlan plan_surrogate(View q, CompactParseScratch& parse) noexcept {
    return plan_surrogate_impl(q, parse);
}

// Check the whole selected route before any real token emission, including
// full matching source geometry and exact declared cost, not a side bound.
template<class Parse, class CaptureCopy>
[[nodiscard]] inline bool check_surrogate_impl(View q, const Parse& parse,
                                               SurrogatePlan plan, CaptureCopy capture_copy) noexcept {
    if (!plan.good || q.size() != page_bytes) return false;
    unsigned prior = 4;
    std::uint32_t cost = 0;
    for (std::size_t at = 0; at < page_bytes;) {
        SurrogateStep step{};
        SurrogateMatch m{};
        if (!checked_surrogate_step(q, parse, at, prior, plan.root, step, m) ||
            step.len == 0 || step.len > page_bytes - at) return false;
        std::uint32_t proxy = 0;
        if (step.act == 0U) {
            if (step.len > literal_limit) return false;
            for (auto j = at; j < at + step.len; ++j) proxy += literal_proxy(q[j]);
        } else if (step.act == 1U) {
            if (step.len < 4U || step.len > m.copy || step.source >= at ||
                step.len > at - step.source ||
                equal_prefix(q, at, step.source, step.len) != step.len) return false;
        } else {
            if (step.len < 4U || step.len > m.repeat ||
                step.act != (q[at] == 0U ? 3U : 2U) ||
                repeat_prefix(q, at, step.len, q[at]) != step.len) return false;
        }
        const auto preceding = at == 0 ? Octet{0} : q[at - 1U];
        const auto tag = detail::model[4U * prior + detail::classify(preceding)];
        const auto bits = surrogate_front(tag, step.act, step.len);
        if (bits == surrogate_inf || bits > 32U) return false;
        cost += 2U * bits + 2U * proxy;
        if (cost > plan.cost) return false;
        if (step.act == 1U && !capture_copy(at, prior, step)) return false;
        at += step.len;
        prior = step.act;
    }
    return cost == plan.cost;
}
template<class Parse>
[[nodiscard]] inline bool check_surrogate_impl(View q, const Parse& parse, SurrogatePlan plan) noexcept {
    return check_surrogate_impl(q, parse, plan,
        [](std::size_t, unsigned, SurrogateStep) noexcept { return true; });
}
[[nodiscard]] inline bool check_surrogate(View q, const ParseScratch& parse, SurrogatePlan plan) noexcept {
    return check_surrogate_impl(q, parse, plan);
}
[[nodiscard]] inline bool check_surrogate(View q, const CompactParseScratch& parse, SurrogatePlan plan) noexcept {
    return check_surrogate_impl(q, parse, plan);
}

// No extra arrays: the four actual rolling trees are dead after planning.
// A non-overlapping copy needs four bytes and cannot start at zero, so a
// complete page has at most 1023 copies. Only this verified prefix is written;
// the remainder stays disposable. These words are internal, never wire bytes.
inline constexpr std::size_t compact_escrow_limit = page_bytes / 4U - 1U;
inline constexpr std::size_t compact_escrow_row = 2U * surrogate_ring;
using CompactEscrowTrees = decltype(CompactParseScratch::trees);
static_assert(page_bytes == 4096U && match_limit == 67U &&
              compact_escrow_limit == 1023U && compact_escrow_row == 256U);
static_assert(std::tuple_size_v<CompactEscrowTrees> == 4U &&
              std::tuple_size_v<CompactEscrowTrees::value_type> == compact_escrow_row);

[[nodiscard]] constexpr bool compact_escrow_word(std::size_t at, unsigned prior, SurrogateStep step,
                                                 std::uint32_t& word) noexcept {
    if (at == 0U || at >= page_bytes || prior >= 4U || step.act != 1U ||
        step.source >= at || step.len < 4U || step.len > match_limit ||
        step.len > at - step.source || step.len > page_bytes - at) return false;
    word = (static_cast<std::uint32_t>(at) << 20U) |
        (static_cast<std::uint32_t>(step.source) << 8U) |
        (static_cast<std::uint32_t>(step.len - 4U) << 2U) |
        static_cast<std::uint32_t>(prior);
    return true;
}

[[nodiscard]] inline bool check_compact_surrogate_escrow(View q, CompactParseScratch& parse,
                                                         SurrogatePlan plan, std::size_t& count) noexcept {
    count = 0;
    std::size_t filled = 0;
    const auto capture_copy = [&](std::size_t at, unsigned prior, SurrogateStep step) noexcept {
        std::uint32_t word{};
        if (filled >= compact_escrow_limit || !compact_escrow_word(at, prior, step, word)) return false;
        parse.trees[filled / compact_escrow_row][filled % compact_escrow_row] = word;
        ++filled;
        return true;
    };
    // Same whole selected route, match/content checks and exact price as the
    // old checker. A partial failure never publishes an escrow count. Scratch
    // content on any refusal is disposable, not secure-erased.
    if (!check_surrogate_impl(q, parse, plan, capture_copy)) return false;
    count = filled;
    return true;
}

[[nodiscard]] inline bool compact_escrow_step(View q, const CompactParseScratch& parse, std::size_t at,
                                              unsigned prior, Octet root, std::size_t count,
                                              std::size_t& used, SurrogateStep& step) noexcept {
    if (q.size() != page_bytes || at >= page_bytes || prior > 4U ||
        ((at == 0U) != (prior == 4U)) || count > compact_escrow_limit || used > count) return false;
    const auto code = static_cast<unsigned>(prior == 4U ? root : parse.decisions[at * 4U + prior]);
    step = decode_surrogate_decision(q, at, code, 0U);
    if (step.len == 0U || step.len > page_bytes - at ||
        (step.act == 0U ? step.len > literal_limit : step.len > match_limit)) return false;
    if (step.act == 1U) {
        if (used >= count) return false;
        const auto word = parse.trees[used / compact_escrow_row][used % compact_escrow_row];
        step.source = (word >> 8U) & 4095U;
        std::uint32_t expected{};
        if (!compact_escrow_word(at, prior, step, expected) || word != expected) return false;
        ++used;
    }
    // The complete checker already verified literal/repeat/copy content and
    // exact selected source under exclusive scratch, immutable q/decisions.
    // No second match-chain/prefix walk and no independent authenticity claim.
    return true;
}

struct Body { std::size_t used{}, front_bits{}, side_bits{}; };

// A successful body obeys 4 + F + S <= prior_aligned - 16, where
// F >= 1 and S >= 3 are its final front and side octet counts.
struct TrialSinkLimits { std::size_t front, side; };
[[nodiscard]] constexpr TrialSinkLimits bounded_trial_sinks(std::size_t prior_aligned) noexcept {
    const auto body = prior_aligned >= 16U ? prior_aligned - 16U : std::size_t{0};
    return {(std::min)(body_max_bytes, body >= 7U ? body - 7U : std::size_t{0}),
            (std::min)(body_max_bytes, body >= 5U ? body - 5U : std::size_t{0})};
}
enum class TrialScratchUse { full_each, same_source_pass };

// One immutable source and exclusive workspace for one synchronous offer sequence.
class TrialPass final {
    View raw;
    EncodeScratch& work;
    detail::Shape prepared{}; // stride zero cannot be an admitted transform.
    TrialScratchUse scratch_use;
    bool initial_full_clear{};
    template<bool Expanded, bool Surrogate = false, class Parse = ParseScratch>
    [[nodiscard]] Body price_impl(Mode mode, detail::Shape cfg, std::size_t prior_aligned,
                                  HistoryExtra* history, Parse* parse = nullptr,
                                  bool* plan_ok = nullptr) noexcept;
public:
    TrialPass(View source, EncodeScratch& scratch,
              TrialScratchUse policy = TrialScratchUse::full_each) noexcept
        : raw(source), work(scratch), scratch_use(policy) {}
    TrialPass(const TrialPass&) = delete;
    TrialPass& operator=(const TrialPass&) = delete;
    [[nodiscard]] Body price(Mode mode, detail::Shape cfg, std::size_t prior_aligned) noexcept {
        return price_impl<false>(mode, cfg, prior_aligned, nullptr);
    }
    [[nodiscard]] Body price_expanded(Mode mode, detail::Shape cfg, std::size_t prior_aligned,
                                      HistoryExtra& history) noexcept {
        return price_impl<true>(mode, cfg, prior_aligned, &history);
    }
    [[nodiscard]] Body price_surrogate(Mode mode, detail::Shape cfg, std::size_t prior_aligned,
                                       HistoryExtra& history, ParseScratch& parse,
                                       bool& plan_ok) noexcept {
        return price_impl<true, true>(mode, cfg, prior_aligned, &history, &parse, &plan_ok);
    }
    [[nodiscard]] Body price_compact_surrogate(Mode mode, detail::Shape cfg, std::size_t prior_aligned,
                                               HistoryExtra& history, CompactParseScratch& parse,
                                               bool& plan_ok) noexcept {
        return price_impl<true, true>(mode, cfg, prior_aligned, &history, &parse, &plan_ok);
    }
};

template<bool Expanded, bool Surrogate, class Parse>
[[nodiscard]] inline Body TrialPass::price_impl(Mode mode, detail::Shape cfg,
                                                std::size_t prior_aligned,
                                                HistoryExtra* history, Parse* parse,
                                                bool* plan_ok) noexcept {
    static_assert(!Surrogate || Expanded);
    if constexpr (Surrogate) {
        if (!plan_ok) return {};
        *plan_ok = false;
        if (!parse || !history) return {};
    }
    if (raw.size() != page_bytes || !is_mode(static_cast<unsigned>(mode)) ||
        (cfg.stride != 1 && cfg.stride != 4) || cfg.order > 2 || prior_aligned < 16 ||
        prior_aligned > page_bytes || prior_aligned % 16 != 0) return {};
    if (prepared.stride != cfg.stride || prepared.order != cfg.order || prepared.lanes != cfg.lanes) {
        forward(raw, cfg, work.transformed);
        prepared = cfg;
    }
    Output front_store{work.front}, side_store{work.side};
    if (scratch_use == TrialScratchUse::same_source_pass && initial_full_clear) {
        // Only a later offer on this same immutable source can narrow its
        // disposable sinks. Any successful old stream fits these prefixes.
        // Bytes outside the spans cannot be touched or published by the sinks.
        const auto cap = bounded_trial_sinks(prior_aligned);
        front_store = front_store.first(cap.front);
        side_store = side_store.first(cap.side);
        std::ranges::fill(front_store, Octet{0});
        std::ranges::fill(side_store, Octet{0});
    } else {
        // First valid offer of every new pass, and all standalone default
        // calls, retain the original full initialization; not secure erasure.
        work.front.fill(0);
        work.side.fill(0);
        initial_full_clear = true;
    }
    if constexpr (!Surrogate) {
        work.recent.fill(-1);
        if constexpr (Expanded) history->older.fill(-1);
    }
    const View q{work.transformed};
    Sink front{front_store}, back{side_store};
    SideWriter side{back};
    detail::Prob codes;
    std::size_t at = 0, lit_start = 0, pending = 0;
    unsigned prior = 4;
    const auto room = [&]() noexcept {
        return front.good && side.good() &&
            round16(4 + detail::ceil_octets(front.bits) + detail::ceil_octets(side.minimum_bits())) <
                prior_aligned;
    };
    const auto token = [&](unsigned act, std::size_t offset, std::size_t len,
                           std::size_t source) noexcept {
        const auto preceding = offset == 0 ? Octet{0} : q[offset - 1];
        const auto tag = detail::model[prior * 4U + detail::classify(preceding)];
        if (!emit_action(front, tag, act)) return false;
        emit_length(front, act, len);
        if (act == 0) {
            for (auto j = offset; j < offset + len; ++j) {
                if (!room()) return false;
                literal(side, codes, q[j], j == 0 ? Octet{0} : q[j - 1],
                    cfg.order != 0, mode == Mode::causal);
            }
        } else if (act == 1) front.put(static_cast<unsigned>(source), 12);
        else if (act == 2) front.put(q[offset], 8);
        prior = act;
        return room();
    };
    const auto flush = [&]() noexcept {
        if (!pending) return true;
        const bool ok = token(0, lit_start, pending, 0);
        pending = 0;
        return ok;
    };
    if constexpr (Surrogate) {
        if (!surrogate_matches(q, work, *history, *parse)) return {};
        const auto plan = plan_surrogate(q, *parse);
        // This receipt distinguishes internal route refusal from the real
        // common sink's expected strict-price refusal.
        if constexpr (std::is_same_v<Parse, CompactParseScratch>) {
            std::size_t count = 0, used = 0;
            if (!check_compact_surrogate_escrow(q, *parse, plan, count)) return {};
            *plan_ok = true;
            while (at < page_bytes) {
                SurrogateStep step{};
                if (!compact_escrow_step(q, *parse, at, prior, plan.root, count, used, step)) {
                    *plan_ok = false;
                    return {};
                }
                // A real sink's early strict-price refusal still retains its
                // checked-plan receipt; no artificial requirement to consume
                // unused escrow on that path.
                if (!token(step.act, at, step.len, step.source)) return {};
                at += step.len;
            }
            if (used != count) {
                *plan_ok = false;
                return {};
            }
        } else {
            if (!check_surrogate(q, *parse, plan)) return {};
            *plan_ok = true;
            while (at < page_bytes) {
                const auto step = surrogate_step(q, *parse, at, prior, plan.root);
                if (!token(step.act, at, step.len, step.source)) return {};
                at += step.len;
            }
        }
    } else {
    constexpr unsigned slots = Expanded ? 4U : 2U;
    const auto bucket = [&](std::size_t i) noexcept {
        return 2U * ((251U * q[i] ^ 31U * q[i + 1] ^ q[i + 2]) & 511U);
    };
    const auto consume = [&](std::size_t n, bool flat) noexcept {
        const auto end = at + n;
        // For a verified selected repeat, all internal triples hash alike.
        // The last slots internal positions overwrite every history slot;
        // still visit every valid boundary triple in the original order.
        const auto first = flat && n >= slots + 2U ? end - (slots + 2U) : at;
        for (auto i = first; i < end && i + 2 < page_bytes; ++i) {
            const auto k = bucket(i);
            if constexpr (Expanded) {
                history->older[k + 1] = history->older[k];
                history->older[k] = work.recent[k + 1];
            }
            work.recent[k + 1] = work.recent[k];
            work.recent[k] = static_cast<std::int16_t>(i);
        }
        at = end;
    };
    while (at < page_bytes) {
        const auto limit = (std::min)(match_limit, page_bytes - at);
        const auto v = q[at];
        const auto repetition = repeat_prefix(q, at, limit, v);
        std::size_t from = 0;
        std::size_t best = repetition >= 4 ? repetition : 0;
        unsigned cost = best ? 2U : 0U;
        bool copy = false;
        if (limit >= 4) {
            const auto k = bucket(at);
            for (unsigned j = 0; j < slots; ++j) {
                const auto old = [&]() noexcept {
                    if constexpr (Expanded) {
                        if (j >= 2U) return history->older[k + j - 2U];
                    }
                    return work.recent[k + j];
                }();
                if (old < 0) continue;
                const auto prev = static_cast<std::size_t>(old);
                if (prev >= at) return {};
                const auto max = (std::min)(limit, at - prev);
                // A copy earns at most max-3; strict ties retain the current action.
                // Do not inspect payload bytes when even a full match cannot win.
                if (max < 4 || max - 3 <= (best ? best - cost : 0)) continue;
                const auto n = equal_prefix(q, at, prev, max);
                if (n >= 4 && n - 3 > (best ? best - cost : 0)) {
                    best = n; cost = 3; from = prev; copy = true;
                }
            }
        }
        if (!best) {
            if (!pending) lit_start = at;
            ++pending;
            consume(1, false);
            if (pending == literal_limit && !flush()) return {};
        } else {
            if (!flush() || !token(copy ? 1U : v == 0 ? 3U : 2U, at, best, from)) return {};
            consume(best, !copy); // Only a selected noncopy repeat is flat.
        }
    }
    }
    if (!flush() || !side.finish()) return {};
    const auto bytes = 4 + detail::ceil_octets(front.bits) + detail::ceil_octets(back.bits);
    if (!front.bits || bytes > body_max_bytes || round16(bytes) >= prior_aligned) return {};
    return {bytes, front.bits, back.bits};
}

// Stand-alone single-offer pricing always prepares its own source.
[[nodiscard]] inline Body trial(View raw, Mode mode, detail::Shape cfg,
                               std::size_t prior_aligned, EncodeScratch& work) noexcept {
    return TrialPass{raw, work}.price(mode, cfg, prior_aligned);
}

[[nodiscard]] constexpr std::size_t pair_run(View input, std::size_t at) noexcept {
    // Preserve the scalar constant-evaluation path. Runtime calls share the
    // exact bounded equality primitive, now with the independent 255 run cap.
    if (!std::is_constant_evaluated() && at < input.size()) {
        const auto limit = (std::min)(std::size_t{255}, input.size() - at);
        return repeat_prefix(input, at, limit, input[at]);
    }
    std::size_t run = 1;
    while (run < 255 && run < input.size() - at && input[at + run] == input[at]) ++run;
    return run;
}

// Caller has validated one complete page. The baseline uses the exact pair
// price only if the aligned body can strictly beat RAW; ties retain RAW.
// Never use this sentinel-valued function to size an output allocation.
[[nodiscard]] constexpr std::size_t raw_pair_price(View input) noexcept {
    static_assert(page_bytes >= 16U && page_bytes % 16U == 0U);
    std::size_t at = 0, n = 0;
    while (at < input.size()) {
        // There is at least one outstanding run. Two more encoded bytes
        // take this nonempty tail into the RAW stripe or beyond.
        if (n >= page_bytes - 16U) return page_bytes;
        at += pair_run(input, at);
        n += 2;
    }
    return n;
}
inline std::size_t pairs(View input, Output output = {}) noexcept {
    std::size_t at = 0, n = 0;
    while (at < input.size()) {
        const auto run = pair_run(input, at);
        if (!output.empty()) {
            if (n > output.size() || 2 > output.size() - n) return 0;
            output[n] = static_cast<Octet>(run);
            output[n + 1] = input[at];
        }
        n += 2;
        at += run;
    }
    return n;
}
inline void put16(Output out, std::size_t at, std::size_t n) noexcept {
    out[at] = static_cast<Octet>(n & 255U);
    out[at + 1] = static_cast<Octet>((n >> 8) & 255U);
}
[[nodiscard]] inline std::size_t get16(View in, std::size_t at) noexcept {
    return static_cast<std::size_t>(in[at]) + 256U * static_cast<std::size_t>(in[at + 1]);
}
} // namespace writer_detail

// Move-only app-owned value. No borrowed view, raw record importer, implicit
// decoder escape, driver, access to another process, or OS paging integration.
class OwnedAdaptivePage final {
    // The separate pool checks every live record region before writing any
    // caller scratch or restore destination. No record view is exposed.
    friend class AdaptivePagePool;
    friend class AnchoredAdaptivePagePair;
    friend class AnchoredAdaptivePagePool;
    std::vector<Octet> record_;
public:
    OwnedAdaptivePage() = default;
    OwnedAdaptivePage(const OwnedAdaptivePage&) = delete;
    OwnedAdaptivePage& operator=(const OwnedAdaptivePage&) = delete;
    // A move from a distinct live owner leaves that source empty and reusable.
    // Self move assignment remains a no-op.
    OwnedAdaptivePage(OwnedAdaptivePage&& other) noexcept { record_.swap(other.record_); }
    OwnedAdaptivePage& operator=(OwnedAdaptivePage&& other) noexcept {
        if (this != &other) {
            std::vector<Octet> former;
            former.swap(record_);
            record_.swap(other.record_);
        }
        return *this;
    }

    [[nodiscard]] RecordKind kind() const noexcept {
        if (record_.empty()) return RecordKind::empty;
        if (record_[5] == writer_detail::raw_kind) return RecordKind::raw;
        if (record_[5] == writer_detail::pairs_kind) return RecordKind::runs;
        return record_[5] == static_cast<Octet>(Mode::pooled) ?
            RecordKind::adaptive_pooled : RecordKind::adaptive_causal;
    }

    struct Charge {
        std::size_t object_bytes, payload_bytes, envelope_bytes, stripe_pad, spare, actual_capacity;
        [[nodiscard]] std::size_t retained() const noexcept { return object_bytes + actual_capacity; }
    };
    [[nodiscard]] Charge charge() const noexcept {
        using namespace writer_detail;
        if (record_.empty()) return {sizeof(*this), 0, 0, 0, record_.capacity(), record_.capacity()};
        const auto n = get16(View{record_}, 8);
        return {sizeof(*this), n, header, record_.size() - header - n,
                record_.capacity() - record_.size(), record_.capacity()};
    }

    // Strong guarantee for the old owner. Scratch is disposable and must be
    // disjoint; its content may change on refusal, and input stays immutable.
    // Charge is retained object plus actual vector capacity, not peak memory.
    [[nodiscard]] Retain put_below(View source, Mode m, Transform t,
                                   EncodeScratch& work, std::size_t exclusive) noexcept {
        if (source.size() != page_bytes) return Retain::extent;
        if (!detail::shape(t).stride || !writer_detail::is_mode(static_cast<unsigned>(m))) return Retain::profile;
        const Offer offer{m, t};
        return put_offers(source, std::span<const Offer, 1>{&offer, 1}, &work, exclusive);
    }

    // The basic RAW/RLE alternatives are always available. Tiers extend one
    // ordered list; on an aligned tie the earlier price and body are retained.
    [[nodiscard]] Retain put_tier_below(View source, Quality quality, EncodeScratch& work,
                                        std::size_t exclusive) noexcept {
        if (source.size() != page_bytes) return Retain::extent;
        std::size_t limit{};
        switch (quality) {
        case Quality::base: break;
        case Quality::quick: limit = 1; break;
        case Quality::balanced: limit = 3; break;
        case Quality::deep: limit = offers.size(); break;
        default: return Retain::profile;
        }
        return put_offers(source, std::span<const Offer>{offers}.first(limit), &work, exclusive);
    }

    // Explicit RAW/RLE-only admission; no encoder scratch is required.
    // The same strict retained quota and old-owner guarantee apply.
    [[nodiscard]] Retain put_base_below(View source, std::size_t exclusive) noexcept {
        if (source.size() != page_bytes) return Retain::extent;
        return put_offers(source, std::span<const Offer>{}, nullptr, exclusive);
    }

    // Explicit higher effort: first admit the genuine existing deep profile.
    // Replace that incumbent only with a strictly smaller complete wire AND
    // actual retained charge. Extra scratch and both temporary owners are
    // not retained by this page; the caller must budget their transient use.
    [[nodiscard]] Retain put_expanded_deep_below(View source, EncodeScratch& work,
                                                HistoryExtra& history,
                                                std::size_t exclusive) noexcept {
        using namespace writer_detail;
        if (source.size() != page_bytes) return Retain::extent;
        const auto disjoint = check_storage<true>(source, &work, &history);
        if (disjoint != Retain::stored) return disjoint;
        OwnedAdaptivePage baseline;
        const auto original = baseline.put_tier_below(source, Quality::deep, work, exclusive);
        if (original != Retain::stored) return original;
        const auto baseline_wire = baseline.record_.size();
        if (baseline_wire < header + 16U || baseline_wire > header + page_bytes ||
            (baseline_wire - header) % 16U != 0) return Retain::record;
        OwnedAdaptivePage expanded;
        const auto candidate = expanded.put_offers_impl<true>(
            source, offers, &work, (std::min)(exclusive, baseline.charge().retained()),
            &history, baseline_wire - header);
        if (candidate == Retain::stored) {
            if (expanded.record_.size() >= baseline_wire ||
                expanded.record_.capacity() >= baseline.record_.capacity()) return Retain::record;
            record_.swap(expanded.record_);
            return Retain::stored;
        }
        // Only expected lack of benefit/quota or allocation refusal can
        // choose the genuine existing baseline. Other failures preserve us.
        if (candidate != Retain::quota && candidate != Retain::allocation) return candidate;
        record_.swap(baseline.record_);
        return Retain::stored;
    }

    // Fixed surrogate trial on just the genuine H4 incumbent adaptive shape.
    // No original quota rescue, shared grammar and strict complete aligned
    // wire AND actual retained capacity. Both workspaces and temporary owners
    // are transient caller-budgeted; no secure erasure or OS memory claim.
    [[nodiscard]] Retain put_surrogate_deep_below(View source, EncodeScratch& work,
                                                 HistoryExtra& history, ParseScratch& parse,
                                                 std::size_t exclusive) noexcept {
        return put_surrogate_deep_impl(source, work, history, parse, exclusive);
    }

    // Same exact fixed surrogate and incumbent, with explicit compact caller
    // storage. No default, retained representation, or physical memory claim.
    [[nodiscard]] Retain put_compact_surrogate_deep_below(View source, EncodeScratch& work,
                                                         HistoryExtra& history, CompactParseScratch& parse,
                                                         std::size_t exclusive) noexcept {
        return put_surrogate_deep_impl(source, work, history, parse, exclusive);
    }

private:
    template<class Parse>
    [[nodiscard]] Retain put_surrogate_deep_impl(View source, EncodeScratch& work,
                                                 HistoryExtra& history, Parse& parse,
                                                 std::size_t exclusive) noexcept {
        using namespace writer_detail;
        if (source.size() != page_bytes) return Retain::extent;
        const auto disjoint = check_storage<true>(source, &work, &history);
        if (disjoint != Retain::stored) return disjoint;
        if (!check_parse_storage(source, work, history, parse)) return Retain::overlap;
        OwnedAdaptivePage baseline;
        const auto original = baseline.put_expanded_deep_below(source, work, history, exclusive);
        if (original != Retain::stored) return original;
        const auto baseline_wire = baseline.record_.size();
        if (baseline_wire < header + 16U || baseline_wire > header + page_bytes ||
            (baseline_wire - header) % 16U != 0) return Retain::record;
        const auto kind = baseline.kind();
        if (kind == RecordKind::raw || kind == RecordKind::runs) {
            record_.swap(baseline.record_);
            return Retain::stored;
        }
        // This is an internally admitted owning record, not a byte importer.
        // Price exactly the existing winning adaptive mode/transform.
        const View all{baseline.record_};
        if (!is_mode(all[5]) || all[7] != 1U || all[4] != 1U ||
            get16(all, 12) != baseline_wire - header) return Retain::record;
        const auto mode = static_cast<Mode>(all[5]);
        const auto transform = static_cast<Transform>(all[6]);
        if (!detail::shape(transform).stride) return Retain::record;
        const Offer offer{mode, transform};
        OwnedAdaptivePage candidate;
        const auto admitted = candidate.put_offers_impl<true, true>(
            source, std::span<const Offer, 1>{&offer, 1}, &work,
            (std::min)(exclusive, baseline.charge().retained()), &history,
            baseline_wire - header, &parse);
        if (admitted == Retain::stored) {
            if (candidate.record_.size() >= baseline_wire ||
                candidate.record_.capacity() >= baseline.record_.capacity() ||
                candidate.record_[5] != all[5] || candidate.record_[6] != all[6]) return Retain::record;
            record_.swap(candidate.record_);
            return Retain::stored;
        }
        if (admitted != Retain::quota && admitted != Retain::allocation) return admitted;
        record_.swap(baseline.record_);
        return Retain::stored;
    }

    struct Offer { Mode mode; Transform transform; };
    static constexpr std::array<Offer, 10> offers{{
        {Mode::pooled, Transform::identity},
        {Mode::causal, Transform::identity},
        {Mode::pooled, Transform::delta4},
        {Mode::causal, Transform::delta4},
        {Mode::pooled, Transform::lanes4},
        {Mode::causal, Transform::lanes4},
        {Mode::pooled, Transform::delta4_lanes},
        {Mode::causal, Transform::delta4_lanes},
        {Mode::pooled, Transform::delta2_4_lanes},
        {Mode::causal, Transform::delta2_4_lanes}
    }};

    // Caller byte spans must also be disjoint from this live owning object.
    // Use typed one-past endpoints; never form/read a byte representation of
    // the owner itself. Same total-order overlap convention as the existing
    // valid caller-span checks, including half-open adjacent ranges.
    template<class T, std::size_t Extent>
    [[nodiscard]] bool overlaps_self(std::span<T, Extent> region) const noexcept {
        if (region.empty()) return false;
        const auto less = std::less<const void*>{};
        return less(static_cast<const void*>(this),
                    static_cast<const void*>(region.data() + region.size())) &&
            less(static_cast<const void*>(region.data()), static_cast<const void*>(this + 1));
    }

    // Original committed storage must be included before staging a new
    // baseline in a separate owner. The old work/source checks keep order.
    template<bool Expanded>
    [[nodiscard]] Retain check_storage(View source, EncodeScratch* work,
                                       HistoryExtra* history) const noexcept {
        View scratch_repr{};
        if (work) {
            const auto work_region = std::span<EncodeScratch, 1>{work, 1};
            if (overlaps_self(work_region)) return Retain::overlap;
            const auto work_bytes = std::as_writable_bytes(work_region);
            scratch_repr = View{reinterpret_cast<const Octet*>(work_bytes.data()), work_bytes.size()};
            if (detail::overlaps(source, scratch_repr) || detail::overlaps(View{record_}, scratch_repr))
                return Retain::overlap;
        }
        if (detail::overlaps(View{record_}, source) || overlaps_self(source)) return Retain::overlap;
        if constexpr (Expanded) {
            if (!history || !work) return Retain::profile;
            const auto history_region = std::span<HistoryExtra, 1>{history, 1};
            if (overlaps_self(history_region)) return Retain::overlap;
            const auto history_bytes = std::as_writable_bytes(history_region);
            const View history_repr{reinterpret_cast<const Octet*>(history_bytes.data()), history_bytes.size()};
            if (detail::overlaps(source, history_repr) || detail::overlaps(View{record_}, history_repr) ||
                detail::overlaps(scratch_repr, history_repr)) return Retain::overlap;
        }
        return Retain::stored;
    }

    // Same valid typed caller-storage address-only convention as the
    // old work/history check. Never read an owner's object representation.
    [[nodiscard]] bool check_parse_storage(View source, EncodeScratch& work,
                                           HistoryExtra& history, ParseScratch& parse) const noexcept {
        const auto region = std::span<ParseScratch, 1>{&parse, 1};
        if (overlaps_self(region)) return false;
        const auto bytes = std::as_writable_bytes(region);
        const View representation{reinterpret_cast<const Octet*>(bytes.data()), bytes.size()};
        const auto work_bytes = std::as_writable_bytes(std::span<EncodeScratch, 1>{&work, 1});
        const auto history_bytes = std::as_writable_bytes(std::span<HistoryExtra, 1>{&history, 1});
        return !detail::overlaps(source, representation) && !detail::overlaps(View{record_}, representation) &&
            !detail::overlaps(View{reinterpret_cast<const Octet*>(work_bytes.data()), work_bytes.size()},
                              representation) &&
            !detail::overlaps(View{reinterpret_cast<const Octet*>(history_bytes.data()), history_bytes.size()},
                              representation);
    }

    // The new compact path checks live typed caller extents directly. Keep
    // the original dense overload and its established check order unchanged.
    [[nodiscard]] bool check_parse_storage(View source, EncodeScratch& work,
                                           HistoryExtra& history, CompactParseScratch& parse) const noexcept {
        const auto region = std::span<CompactParseScratch, 1>{&parse, 1};
        if (overlaps_self(region)) return false;
        const auto overlaps = [](auto a, auto b) noexcept {
            if (a.empty() || b.empty()) return false;
            const auto less = std::less<const void*>{};
            return less(static_cast<const void*>(a.data()),
                        static_cast<const void*>(b.data() + b.size())) &&
                less(static_cast<const void*>(b.data()),
                     static_cast<const void*>(a.data() + a.size()));
        };
        return !overlaps(source, region) && !overlaps(View{record_}, region) &&
            !overlaps(std::span<EncodeScratch, 1>{&work, 1}, region) &&
            !overlaps(std::span<HistoryExtra, 1>{&history, 1}, region);
    }

    // Inputs and offers are validated by the public entry points. No extra
    // payload is allocated; the retained winner plan contains scalar fields.
    [[nodiscard]] Retain put_offers(View source, std::span<const Offer> request,
                                    EncodeScratch* work, std::size_t exclusive) noexcept {
        return put_offers_impl<false>(source, request, work, exclusive, nullptr, page_bytes);
    }

    template<bool Expanded, bool Surrogate = false, class Parse = ParseScratch>
    [[nodiscard]] Retain put_offers_impl(View source, std::span<const Offer> request,
                                         EncodeScratch* work, std::size_t exclusive,
                                         HistoryExtra* history, std::size_t wire_upper,
                                         Parse* parse = nullptr) noexcept {
        using namespace writer_detail;
        static_assert(!Surrogate || Expanded);
        static_assert(static_cast<std::size_t>((std::numeric_limits<std::int16_t>::max)()) >= page_bytes - 1);
        // Only the explicit empty-offer route may omit scratch. Legacy
        // callers still supply and validate the same disjoint work object.
        if (!work && !request.empty()) return Retain::profile;
        if constexpr (Expanded) {
            if (!history || !work || request.empty() || wire_upper < 16U ||
                wire_upper > page_bytes || wire_upper % 16U != 0) return Retain::profile;
        }
        const auto disjoint = check_storage<Expanded>(source, work, history);
        if (disjoint != Retain::stored) return disjoint;
        if constexpr (Surrogate) {
            if (!parse || !work || !history || request.size() != 1U) return Retain::profile;
            if (!check_parse_storage(source, *work, *history, *parse)) return Retain::overlap;
        }
        if (exclusive <= sizeof(*this)) return Retain::quota;
        const auto room = exclusive - sizeof(*this);
        if (header + 16 >= room) return Retain::quota;

        // Trials cannot publish a stripe at or above the exclusive payload room.
        // Clamp before rounding; keep the incumbent separately for wire ties.
        const auto quota_upper = round16((std::min)(page_bytes, room - header));

        const auto old_pairs = raw_pair_price(source);
        std::size_t used = page_bytes;
        Octet kind = raw_kind;
        if (round16(old_pairs) < page_bytes) {
            used = old_pairs;
            kind = pairs_kind;
        }
        using Limit = std::numeric_limits<std::size_t>;
        constexpr auto no_winner = (Limit::max)();
        std::size_t winner = no_winner, incoming = 0;
        Transform t = Transform::identity;
        Body adaptive{};
        std::optional<TrialPass> pass;
        if (!request.empty()) {
            // The local pass cannot outlive this admitted immutable source
            // and exclusive scratch. Public scratch objects gain no fields.
            pass.emplace(source, *work, TrialScratchUse::same_source_pass);
        }
        [[maybe_unused]] bool plan_ok = false;
        const auto price = [&](const Offer& spec, std::size_t upper) noexcept {
            if constexpr (Surrogate) {
                if constexpr (std::is_same_v<Parse, CompactParseScratch>)
                    return pass->price_compact_surrogate(spec.mode, detail::shape(spec.transform), upper, *history,
                                                         *parse, plan_ok);
                else
                    return pass->price_surrogate(spec.mode, detail::shape(spec.transform), upper, *history,
                                                 *parse, plan_ok);
            } else if constexpr (Expanded)
                return pass->price_expanded(spec.mode, detail::shape(spec.transform), upper, *history);
            else
                return pass->price(spec.mode, detail::shape(spec.transform), upper);
        };
        for (std::size_t i = 0; i < request.size(); ++i) {
            auto upper = (std::min)(round16(used), quota_upper);
            if constexpr (Expanded) upper = (std::min)(upper, wire_upper);
            if (upper <= minimum_trial_stripe) break;
            const auto spec = request[i];
            if (!pass) return Retain::record;
            const auto attempt = price(spec, upper);
            if constexpr (Surrogate) {
                if (!plan_ok) return Retain::record;
            }
            if (attempt.used != 0 && round16(attempt.used) < upper) {
                winner = i;
                incoming = upper;
                adaptive = attempt;
                used = attempt.used;
                kind = static_cast<Octet>(spec.mode);
                t = spec.transform;
            }
        }
        const auto stripe = round16(used);
        if constexpr (Expanded) {
            if (stripe >= wire_upper) return Retain::quota;
        }
        const auto total = header + stripe;
        if (total >= room) return Retain::quota;
        if (winner != no_winner && winner != request.size() - 1U) {
            // Later trials overwrote the only workspace. Replaying under the
            // winning price itself would reject the exact winner as a tie.
            const auto spec = request[winner];
            if (!pass) return Retain::record;
            const auto again = price(spec, incoming);
            if (again.used != adaptive.used || again.front_bits != adaptive.front_bits ||
                again.side_bits != adaptive.side_bits || round16(again.used) != stripe)
                return Retain::record;
        }
        try {
            std::vector<Octet> next(total, 0);
            if (next.capacity() >= room) return Retain::quota;
            const auto view = Output{next};
            std::copy(magic.begin(), magic.end(), view.begin());
            view[4] = 1; // private envelope revision, not the older U16 research frame revision
            view[5] = kind;
            view[6] = is_mode(kind) ? static_cast<Octet>(t) : Octet{0};
            view[7] = is_mode(kind) ? Octet{1} : Octet{0}; // exact compiled A24 profile only
            put16(view, 8, used);
            put16(view, 10, page_bytes);
            put16(view, 12, stripe);
            const auto target = view.subspan(header, used);
            if (kind == raw_kind) std::memcpy(target.data(), source.data(), used);
            else if (kind == pairs_kind) {
                if (pairs(source, target) != used) return Retain::record;
            } else {
                if (!work) return Retain::record;
                const auto a = detail::ceil_octets(adaptive.front_bits),
                           b = detail::ceil_octets(adaptive.side_bits);
                if (4 + a + b != used || a > work->front.size() || b > work->side.size())
                    return Retain::record;
                put16(target, 0, adaptive.front_bits);
                put16(target, 2, adaptive.side_bits);
                std::memcpy(target.data() + 4, work->front.data(), a);
                std::memcpy(target.data() + 4 + a, work->side.data(), b);
            }
            record_.swap(next);
        } catch (const std::bad_alloc&) {
            return Retain::allocation;
        } catch (const std::length_error&) {
            return Retain::allocation;
        }
        return Retain::stored;
    }

public:
    // No outward writes on owner, extent, overlap or codec errors.
    [[nodiscard]] Result copy_page_into(Output scratch, Output out) const noexcept {
        return copy_owned(out, &scratch);
    }

    // Restore only RAW/RLE without decoder scratch. A recognized adaptive
    // mode is outside this route; use copy_page_into for that full decoder.
    [[nodiscard]] Result copy_base_page_into(Output out) const noexcept {
        return copy_owned(out, nullptr);
    }

private:
    [[nodiscard]] Result copy_owned(Output out, const Output* scratch) const noexcept {
        using namespace writer_detail;
        if (out.size() != page_bytes || (scratch && scratch->size() != scratch_bytes)) return Result::extent;
        const View all{record_};
        if ((scratch && detail::overlaps(*scratch, out)) || detail::overlaps(all, out) ||
            (scratch && detail::overlaps(all, *scratch)) || overlaps_self(out) ||
            (scratch && overlaps_self(*scratch))) return Result::overlap;
        if (all.size() < header || !std::equal(magic.begin(), magic.end(), all.begin()) ||
            all[4] != 1 || get16(all, 10) != page_bytes || get16(all, 14) != 0) return Result::record;
        const auto used = get16(all, 8), stripe = get16(all, 12);
        if (used == 0 || used > page_bytes || stripe != round16(used) ||
            stripe != all.size() - header) return Result::record;
        const auto body = all.subspan(header, used);
        const auto pad = all.subspan(header + used);
        if (!std::all_of(pad.begin(), pad.end(), [](auto b) { return b == 0; })) return Result::record;
        const auto kind = all[5];
        if (is_mode(kind)) {
            if (all[7] != 1 || stripe >= page_bytes) return Result::record;
            // No adaptive-body validation is implied by this base-only refusal.
            if (!scratch) return Result::profile;
            return restore(body, static_cast<Mode>(kind), static_cast<Transform>(all[6]), *scratch, out);
        }
        if (all[6] != 0 || all[7] != 0) return Result::record;
        if (kind == raw_kind && used == page_bytes) {
            std::memcpy(out.data(), body.data(), page_bytes);
            return Result::restored;
        }
        if (kind != pairs_kind || stripe >= page_bytes || used % 2 != 0) return Result::record;
        std::size_t n = 0;
        for (std::size_t i = 0; i < used; i += 2) {
            const auto count = body[i];
            if (!count || count > page_bytes - n ||
                (i != 0 && body[i - 1] == body[i + 1] && body[i - 2] != 255)) return Result::record;
            n += count;
        }
        if (n != page_bytes) return Result::record;
        n = 0;
        for (std::size_t i = 0; i < used; i += 2) {
            std::memset(out.data() + n, body[i + 1], body[i]);
            n += body[i];
        }
        return Result::restored;
    }
};

namespace writer_detail {
// Saturating incarnation allocator. Identity is unique in this linked image
// until exhaustion, never reused. Zero is a permanently exhausted counter.
// Relaxed atomic ordering only provides uniqueness, not pool synchronization.
[[nodiscard]] inline std::uint64_t take_pool_incarnation(std::atomic<std::uint64_t>& counter) noexcept {
    auto current = counter.load(std::memory_order_relaxed);
    while (current != 0U) {
        const auto next = current == (std::numeric_limits<std::uint64_t>::max)() ? 0U : current + 1U;
        if (counter.compare_exchange_weak(current, next, std::memory_order_relaxed,
                                         std::memory_order_relaxed)) return current;
    }
    return 0U;
}
// Named request arithmetic only: do not subtract a staged extent which
// already exceeds the caller's limit. No allocator capacity/peak inference.
[[nodiscard]] constexpr bool can_stage_compact_candidate(
    std::size_t limit, std::size_t staged, std::size_t requirement) noexcept {
    return staged <= limit && requirement <= limit - staged;
}
} // namespace writer_detail

// Separate opt-in application-owned pool. No change to OwnedAdaptivePage,
// the older packed OwnedPool, or the retained page wire. Single-threaded:
// the caller must serialize access and keep all supplied objects live.
class AdaptivePagePool final {
    static_assert(std::is_nothrow_default_constructible_v<OwnedAdaptivePage> &&
                  std::is_nothrow_move_assignable_v<OwnedAdaptivePage>);
public:
    static constexpr std::size_t slot_count = 16U;
    struct WriterScratch {
        EncodeScratch encode{};
        HistoryExtra history{};
        CompactParseScratch parse{};
    };
    [[nodiscard]] static constexpr std::size_t named_writer_scratch_bytes() noexcept {
        return sizeof(WriterScratch);
    }
    static constexpr std::size_t named_restore_scratch_bytes = scratch_bytes;

    enum class Status {
        stored, restored, erased, index, extent, overlap, scratch_quota,
        quota, allocation, profile, record, ticket, exhausted, duplicate, staging_quota
    };
    class Ticket {
        friend class AdaptivePagePool;
        std::uint64_t incarnation_{};
        std::size_t index_{};
        std::uint64_t generation_{};
        Ticket(std::uint64_t incarnation, std::size_t index, std::uint64_t generation) noexcept
            : incarnation_(incarnation), index_(index), generation_(generation) {}
    public:
        Ticket() = default;
    };
    struct PutResult { Status status; Ticket ticket; };
    struct Charge {
        bool valid;
        std::size_t object_bytes, record_capacity_bytes, retained_bytes, live_slots;
    };
    struct SlotCharge { RecordKind kind; OwnedAdaptivePage::Charge record; };

    // A generation expectation may describe an empty live slot; it is not
    // a restoration ticket. The originating pool and generation are opaque.
    class SlotExpectation {
        friend class AdaptivePagePool;
        std::uint64_t incarnation_{};
        std::size_t index_{};
        std::uint64_t generation_{};
        SlotExpectation(std::uint64_t incarnation, std::size_t index,
                        std::uint64_t generation) noexcept
            : incarnation_(incarnation), index_(index), generation_(generation) {}
    public:
        SlotExpectation() = default;
    };
    struct BatchEntry { SlotExpectation expected; View source; };
    struct BatchResult {
        Status status;
        std::size_t count;
        std::array<Ticket, slot_count> tickets;
    };

    // The existing compact path calls expanded deep, which can retain two
    // overlapping vector requests while its outer surrogate baseline and
    // both expanded-path temporary owners are live. Count those three owner
    // objects and two worst-case record requests, in addition to prior staged
    // outer candidates. This is not all stack locals, allocator overhead,
    // a capacity limit on the nested allocations, RSS or physical peak.
    [[nodiscard]] static constexpr std::size_t named_compact_candidate_request_bytes() noexcept {
        return 3U * sizeof(OwnedAdaptivePage) +
            2U * (writer_detail::header + page_bytes);
    }
    [[nodiscard]] static constexpr std::optional<std::size_t>
    named_batch_stage_request_bytes(std::size_t count) noexcept {
        if (count == 0U || count > slot_count) return std::nullopt;
        return sizeof(std::array<OwnedAdaptivePage, slot_count>) +
            (count - 1U) * (writer_detail::header + page_bytes) +
            named_compact_candidate_request_bytes();
    }

    [[nodiscard]] std::optional<SlotExpectation>
    expect_slot(std::size_t index) const noexcept {
        if (index >= slot_count || incarnation_ == 0U) return std::nullopt;
        return SlotExpectation{incarnation_, index, generations_[index]};
    }

    AdaptivePagePool() = default;
    AdaptivePagePool(const AdaptivePagePool&) = delete;
    AdaptivePagePool& operator=(const AdaptivePagePool&) = delete;
    AdaptivePagePool(AdaptivePagePool&&) = delete;
    AdaptivePagePool& operator=(AdaptivePagePool&&) = delete;

    [[nodiscard]] Charge charge() const noexcept {
        std::size_t capacity = 0, live = 0;
        for (const auto& page : pages_) {
            const auto c = page.charge().actual_capacity;
            if (c > max_size - sizeof(*this) - capacity) return {false, sizeof(*this), 0, 0, 0};
            capacity += c;
            if (page.kind() != RecordKind::empty) ++live;
        }
        // The per-page objects are already included in sizeof(*this).
        return {true, sizeof(*this), capacity, sizeof(*this) + capacity, live};
    }
    [[nodiscard]] std::optional<SlotCharge> charge(Ticket ticket) const noexcept {
        if (!valid(ticket)) return std::nullopt;
        const auto& page = pages_[ticket.index_];
        return SlotCharge{page.kind(), page.charge()};
    }

    // An exclusive retained-storage bound for the complete proposed pool,
    // plus an independent inclusive bound on the caller's named writer
    // scratch. Neither is a peak allocation, RSS, or physical-memory limit.
    // The existing compact offer's no-rescue policy remains intact.
    [[nodiscard]] PutResult put_compact_below(std::size_t index, View source, WriterScratch& work,
                                               std::size_t retained_exclusive,
                                               std::size_t named_scratch_limit) noexcept {
        const auto refuse = [](Status status) noexcept { return PutResult{status, {}}; };
        if (index >= slot_count) return refuse(Status::index);
        if (source.size() != page_bytes) return refuse(Status::extent);
        if (named_scratch_limit < sizeof(work)) return refuse(Status::scratch_quota);
        if (overlaps_object(source, *this) || overlaps_object(source, work) ||
            intersects(this, this+1, &work, &work+1)) return refuse(Status::overlap);
        for (const auto& page : pages_) {
            const View record{page.record_};
            if (detail::overlaps(record, source) || overlaps_object(record, work))
                return refuse(Status::overlap);
        }
        const auto current = generations_[index];
        if (incarnation_ == 0U || current == max_generation) return refuse(Status::exhausted);
        const auto next = current + 1U;
        std::size_t other = sizeof(*this);
        for (std::size_t i = 0; i < slot_count; ++i) {
            if (i == index) continue;
            const auto cap = pages_[i].charge().actual_capacity;
            if (cap > max_size - other) return refuse(Status::record);
            other += cap;
        }
        if (retained_exclusive <= other) return refuse(Status::quota);
        const auto room = retained_exclusive - other;
        // The temporary owner counts its own object; the pool counts it
        // inside sizeof(*this) already. Translate once, with checked addition.
        if (room > max_size - sizeof(OwnedAdaptivePage)) return refuse(Status::record);
        const auto local_exclusive = room + sizeof(OwnedAdaptivePage);
        OwnedAdaptivePage candidate;
        const auto code = candidate.put_compact_surrogate_deep_below(
            source, work.encode, work.history, work.parse, local_exclusive);
        if (code != Retain::stored) return refuse(from_retain(code));
        const auto new_charge = candidate.charge();
        if (candidate.kind() == RecordKind::empty || new_charge.object_bytes != sizeof(OwnedAdaptivePage) ||
            new_charge.actual_capacity >= room) return refuse(Status::record);
        // No throwing operation lies between these two owner/generation
        // writes. The old record and every neighboring ticket remain valid
        // on all prior refusals.
        pages_[index] = std::move(candidate);
        generations_[index] = next;
        return {Status::stored, Ticket{incarnation_, index, next}};
    }


    // Fixed opt-in all-or-nothing transaction under caller serialization.
    // Every expectation is checked before pricing any candidate. Sources and
    // descriptors are immutable live caller objects; the same read-only
    // source may be reused by multiple entries. Scratch is exclusive and may
    // be overwritten by a late fail; no old owner or generation is changed.
    // Staging is a conservative named REQUEST bound and a separate check of
    // observed live candidate capacities, not a physical allocation ceiling.
    [[nodiscard]] BatchResult put_compact_batch_below(
        std::span<const BatchEntry> request, WriterScratch& work,
        std::size_t retained_exclusive, std::size_t named_scratch_limit,
        std::size_t named_stage_limit) noexcept {
        const auto refuse = [](Status status) noexcept { return BatchResult{status, 0U, {}}; };
        const auto stage_request = named_batch_stage_request_bytes(request.size());
        if (!stage_request) return refuse(Status::extent);
        if (named_scratch_limit < sizeof(work)) return refuse(Status::scratch_quota);
        if (named_stage_limit < *stage_request) return refuse(Status::staging_quota);
        const auto* begin = request.data();
        const auto* end = begin + request.size();
        if (intersects(begin, end, this, this+1) ||
            intersects(begin, end, &work, &work+1) ||
            intersects(this, this+1, &work, &work+1)) return refuse(Status::overlap);
        for (const auto& page : pages_) {
            const View record{page.record_};
            if (overlaps_object(record, work) ||
                (!record.empty() && intersects(begin, end, record.data(),
                                                record.data()+record.size())))
                return refuse(Status::overlap);
        }
        std::array<bool, slot_count> touched{};
        for (const auto& entry : request) {
            const auto expectation = entry.expected;
            const auto index = expectation.index_;
            if (incarnation_ == 0U) return refuse(Status::exhausted);
            if (expectation.incarnation_ != incarnation_ || index >= slot_count ||
                expectation.generation_ != generations_[index]) return refuse(Status::ticket);
            if (touched[index]) return refuse(Status::duplicate);
            if (generations_[index] == max_generation) return refuse(Status::exhausted);
            if (entry.source.size() != page_bytes) return refuse(Status::extent);
            if (overlaps_object(entry.source, *this) || overlaps_object(entry.source, work) ||
                intersects(begin, end, entry.source.data(),
                            entry.source.data()+entry.source.size())) return refuse(Status::overlap);
            for (const auto& page : pages_)
                if (detail::overlaps(View{page.record_}, entry.source)) return refuse(Status::overlap);
            touched[index] = true;
        }

        // All unaffected old capacity is charged once; replaced old storage
        // remains live until commit, but is not part of the final proposed
        // retained state. Stage capacity is tracked separately.
        std::size_t proposed = sizeof(*this);
        for (std::size_t i = 0; i < slot_count; ++i) {
            if (touched[i]) continue;
            const auto cap = pages_[i].charge().actual_capacity;
            if (cap > max_size - proposed) return refuse(Status::record);
            proposed += cap;
        }
        if (retained_exclusive <= proposed) return refuse(Status::quota);
        std::array<OwnedAdaptivePage, slot_count> candidates{};
        std::size_t staged = sizeof(candidates);
        for (std::size_t i = 0; i < request.size(); ++i) {
            // Previous outer record capacities are actual; reserve the
            // complete next nested named request before starting its codec.
            if (!writer_detail::can_stage_compact_candidate(
                    named_stage_limit, staged, named_compact_candidate_request_bytes()))
                return refuse(Status::staging_quota);
            const auto room = retained_exclusive - proposed;
            if (room > max_size - sizeof(OwnedAdaptivePage)) return refuse(Status::record);
            const auto code = candidates[i].put_compact_surrogate_deep_below(
                request[i].source, work.encode, work.history, work.parse,
                room + sizeof(OwnedAdaptivePage));
            if (code != Retain::stored) return refuse(from_retain(code));
            const auto c = candidates[i].charge();
            if (candidates[i].kind() == RecordKind::empty ||
                c.object_bytes != sizeof(OwnedAdaptivePage) || c.actual_capacity >= room)
                return refuse(Status::record);
            if (!writer_detail::can_stage_compact_candidate(
                    named_stage_limit, staged, c.actual_capacity))
                return refuse(Status::staging_quota);
            staged += c.actual_capacity;
            proposed += c.actual_capacity;
        }

        // Each old record and every neighboring ticket remain unchanged
        // through all prior refusal points. All moves and ticket writes below
        // are nonthrowing; no operation may observe partial publication under
        // the required caller serialization.
        BatchResult result{Status::stored, request.size(), {}};
        for (std::size_t i = 0; i < request.size(); ++i) {
            const auto index = request[i].expected.index_;
            const auto next = generations_[index] + 1U;
            pages_[index] = std::move(candidates[i]);
            generations_[index] = next;
            result.tickets[i] = Ticket{incarnation_, index, next};
        }
        return result;
    }

    // Scratch and output are exact caller buffers, never pool storage.
    // Invalid/stale/foreign tickets do not grant any access to a page.
    [[nodiscard]] Status copy_page_into(Ticket ticket, Output scratch, Output out) const noexcept {
        if (scratch.size() != scratch_bytes || out.size() != page_bytes) return Status::extent;
        if (overlaps_object(View{scratch}, *this) || overlaps_object(View{out}, *this) ||
            detail::overlaps(scratch, out)) return Status::overlap;
        for (const auto& page : pages_) {
            const View record{page.record_};
            if (detail::overlaps(record, scratch) || detail::overlaps(record, out))
                return Status::overlap;
        }
        if (!valid(ticket)) return Status::ticket;
        return from_restore(pages_[ticket.index_].copy_page_into(scratch, out));
    }
    [[nodiscard]] Status erase(Ticket ticket) noexcept {
        if (!valid(ticket)) return Status::ticket;
        // A maximum-generation slot may still release its allocation. It
        // remains retired: the next put refuses rather than wrapping.
        pages_[ticket.index_] = OwnedAdaptivePage{};
        auto& current = generations_[ticket.index_];
        if (current != max_generation) ++current;
        return Status::erased;
    }

private:
    static constexpr auto max_size = (std::numeric_limits<std::size_t>::max)();
    static constexpr auto max_generation = (std::numeric_limits<std::uint64_t>::max)();
    inline static std::atomic<std::uint64_t> next_incarnation_{1U};
    const std::uint64_t incarnation_{writer_detail::take_pool_incarnation(next_incarnation_)};
    std::array<OwnedAdaptivePage, slot_count> pages_{};
    std::array<std::uint64_t, slot_count> generations_{};

    [[nodiscard]] bool valid(Ticket ticket) const noexcept {
        return incarnation_ != 0U && ticket.incarnation_ == incarnation_ &&
            ticket.index_ < slot_count && ticket.generation_ != 0U &&
            ticket.generation_ == generations_[ticket.index_] &&
            pages_[ticket.index_].kind() != RecordKind::empty;
    }
    [[nodiscard]] static bool intersects(const void* a, const void* a_end,
                                         const void* b, const void* b_end) noexcept {
        const std::less<const void*> less{};
        return less(a, b_end) && less(b, a_end);
    }
    template<class T>
    [[nodiscard]] static bool overlaps_object(View span, const T& object) noexcept {
        return !span.empty() && intersects(span.data(), span.data()+span.size(),
                                           &object, &object+1);
    }
    [[nodiscard]] static Status from_retain(Retain code) noexcept {
        switch (code) {
        case Retain::stored: return Status::stored;
        case Retain::extent: return Status::extent;
        case Retain::overlap: return Status::overlap;
        case Retain::profile: return Status::profile;
        case Retain::quota: return Status::quota;
        case Retain::allocation: return Status::allocation;
        case Retain::record: return Status::record;
        }
        return Status::record;
    }
    [[nodiscard]] static Status from_restore(Result code) noexcept {
        switch (code) {
        case Result::restored: return Status::restored;
        case Result::extent: return Status::extent;
        case Result::overlap: return Status::overlap;
        case Result::profile: return Status::profile;
        case Result::record: return Status::record;
        }
        return Status::record;
    }
};

// Separate opt-in fixed two-page owner. Only the target may depend on the
// immutable same-length anchor, by one bytewise XOR. Both stored records
// retain the existing complete OwnedAdaptivePage wire; the relation is a
// private in-memory scalar in this owner, not a new serialized format.
// Caller serialization and valid live exclusive scratch/spans are required.
class AnchoredAdaptivePagePair final {
    friend class AnchoredAdaptivePagePool;
    static_assert(std::is_nothrow_default_constructible_v<OwnedAdaptivePage> &&
                  std::is_nothrow_move_assignable_v<OwnedAdaptivePage>);
public:
    using CompactScratch = AdaptivePagePool::WriterScratch;
    struct WriterScratch {
        CompactScratch compact{};
        std::array<Octet, page_bytes> residual{};
    };
    struct RestoreScratch {
        std::array<Octet, scratch_bytes> codec{};
        std::array<Octet, page_bytes> anchor{};
        std::array<Octet, page_bytes> residual{};
    };
    enum class Status { stored, restored, extent, overlap, scratch_quota,
                        staging_quota, quota, allocation, profile, record, empty };
    struct PutResult {
        Status status;
        bool relative;
        std::size_t direct_retained, relative_retained, selected_retained;
        // Actual capacity of the three completed candidate records, not
        // their transient internal allocation peak.
        std::size_t staged_record_capacity;
    };
    struct Charge {
        bool valid, ready, relative;
        std::size_t object_bytes, anchor_capacity, target_capacity, retained_bytes;
    };

    [[nodiscard]] static constexpr std::size_t named_writer_scratch_bytes() noexcept {
        return sizeof(WriterScratch);
    }
    [[nodiscard]] static constexpr std::size_t named_restore_scratch_bytes() noexcept {
        return sizeof(RestoreScratch);
    }
    [[nodiscard]] static constexpr std::size_t named_stage_request_bytes() noexcept {
        // Three outer temporary owner objects, at most two earlier final
        // record requests, and one existing nested compact candidate request.
        // Old committed records, other stack locals, allocator overhead and
        // actual nested capacities/RSS/physical peak are not inferred.
        return 3U * sizeof(OwnedAdaptivePage) +
            2U * (writer_detail::header + page_bytes) +
            AdaptivePagePool::named_compact_candidate_request_bytes();
    }

    AnchoredAdaptivePagePair() = default;
    AnchoredAdaptivePagePair(const AnchoredAdaptivePagePair&) = delete;
    AnchoredAdaptivePagePair& operator=(const AnchoredAdaptivePagePair&) = delete;
    AnchoredAdaptivePagePair(AnchoredAdaptivePagePair&&) = delete;
    AnchoredAdaptivePagePair& operator=(AnchoredAdaptivePagePair&&) = delete;

    [[nodiscard]] Charge charge() const noexcept {
        const auto a = anchor_.charge().actual_capacity;
        const auto b = target_.charge().actual_capacity;
        const auto total = retained(a, b);
        if (!total) return {false, ready_, relative_, sizeof(*this), 0U, 0U, 0U};
        return {true, ready_, relative_, sizeof(*this), a, b, *total};
    }

    // Same exact underlying compact quality/grammar for every page. The
    // pair selects a strictly lower full observed retained charge, with the
    // direct pair retained on a tie. No promise about a different allocator
    // or hypothetical unobserved trial. All old records stay live until the
    // final nonthrowing replacement; scratch may be dirty on late refusal.
    [[nodiscard]] PutResult put_below(View anchor, View target, WriterScratch& work,
                                      std::size_t retained_exclusive,
                                      std::size_t named_scratch_limit,
                                      std::size_t named_stage_limit) noexcept {
        const auto refuse = [](Status status) noexcept {
            return PutResult{status, false, 0U, 0U, 0U, 0U};
        };
        if (anchor.size() != page_bytes || target.size() != page_bytes) return refuse(Status::extent);
        if (named_scratch_limit < sizeof(work)) return refuse(Status::scratch_quota);
        if (named_stage_limit < named_stage_request_bytes()) return refuse(Status::staging_quota);
        if (intersects(this, this+1, &work, &work+1) ||
            overlaps_object(anchor, *this) || overlaps_object(target, *this) ||
            overlaps_object(anchor, work) || overlaps_object(target, work))
            return refuse(Status::overlap);
        for (const auto* old : {&anchor_, &target_}) {
            const View record{old->record_};
            if (detail::overlaps(record, anchor) || detail::overlaps(record, target) ||
                overlaps_object(record, work)) return refuse(Status::overlap);
        }
        if (retained_exclusive <= sizeof(*this)) return refuse(Status::quota);

        OwnedAdaptivePage a, direct, residual;
        std::size_t staged = 3U * sizeof(OwnedAdaptivePage);
        const auto stage = [&](OwnedAdaptivePage& candidate, View source) noexcept {
            if (!writer_detail::can_stage_compact_candidate(
                    named_stage_limit, staged, AdaptivePagePool::named_compact_candidate_request_bytes()))
                return Status::staging_quota;
            const auto code = candidate.put_compact_surrogate_deep_below(
                source, work.compact.encode, work.compact.history, work.compact.parse, max_size);
            if (code != Retain::stored) return from_retain(code);
            const auto c = candidate.charge();
            if (candidate.kind() == RecordKind::empty || c.object_bytes != sizeof(OwnedAdaptivePage))
                return Status::record;
            if (!writer_detail::can_stage_compact_candidate(
                    named_stage_limit, staged, c.actual_capacity)) return Status::staging_quota;
            staged += c.actual_capacity;
            return Status::stored;
        };
        if (const auto code = stage(a, anchor); code != Status::stored) return refuse(code);
        if (const auto code = stage(direct, target); code != Status::stored) return refuse(code);
        for (std::size_t i = 0; i < page_bytes; ++i)
            work.residual[i] = static_cast<Octet>(anchor[i] ^ target[i]);
        if (const auto code = stage(residual, work.residual); code != Status::stored) return refuse(code);
        const auto direct_total = retained(a.charge().actual_capacity, direct.charge().actual_capacity);
        const auto relative_total = retained(a.charge().actual_capacity, residual.charge().actual_capacity);
        if (!direct_total || !relative_total) return refuse(Status::record);
        const bool relative = *relative_total < *direct_total;
        const auto selected = relative ? *relative_total : *direct_total;
        if (selected >= retained_exclusive) return refuse(Status::quota);

        anchor_ = std::move(a);
        target_ = relative ? std::move(residual) : std::move(direct);
        relative_ = relative;
        ready_ = true;
        return {Status::stored, relative, *direct_total, *relative_total, selected,
                staged - 3U * sizeof(OwnedAdaptivePage)};
    }

    [[nodiscard]] Status copy_anchor_into(RestoreScratch& work, Output out,
                                          std::size_t named_scratch_limit) const noexcept {
        return copy(false, work, out, named_scratch_limit);
    }
    [[nodiscard]] Status copy_target_into(RestoreScratch& work, Output out,
                                          std::size_t named_scratch_limit) const noexcept {
        return copy(true, work, out, named_scratch_limit);
    }

private:
    static constexpr auto max_size = (std::numeric_limits<std::size_t>::max)();
    OwnedAdaptivePage anchor_{}, target_{};
    bool relative_{}, ready_{};

    [[nodiscard]] static constexpr std::optional<std::size_t>
    retained(std::size_t a, std::size_t b) noexcept {
        if (a > max_size - sizeof(AnchoredAdaptivePagePair) ||
            b > max_size - sizeof(AnchoredAdaptivePagePair) - a) return std::nullopt;
        return sizeof(AnchoredAdaptivePagePair) + a + b;
    }
    [[nodiscard]] static bool intersects(const void* a, const void* a_end,
                                         const void* b, const void* b_end) noexcept {
        const std::less<const void*> less{};
        return less(a, b_end) && less(b, a_end);
    }
    template<class T>
    [[nodiscard]] static bool overlaps_object(View span, const T& object) noexcept {
        return !span.empty() && intersects(span.data(), span.data()+span.size(),
                                           &object, &object+1);
    }
    [[nodiscard]] Status copy(bool target, RestoreScratch& work, Output out,
                              std::size_t named_scratch_limit) const noexcept {
        if (out.size() != page_bytes) return Status::extent;
        if (named_scratch_limit < sizeof(work)) return Status::scratch_quota;
        if (intersects(this, this+1, &work, &work+1) ||
            overlaps_object(View{out}, *this) || overlaps_object(View{out}, work))
            return Status::overlap;
        for (const auto* old : {&anchor_, &target_}) {
            const View record{old->record_};
            if (detail::overlaps(record, out) || overlaps_object(record, work))
                return Status::overlap;
        }
        if (!ready_) return Status::empty;
        if (!target || !relative_)
            return from_restore((target ? target_ : anchor_).copy_page_into(work.codec, out));
        // No outward target write until both complete private restores pass.
        const auto a = anchor_.copy_page_into(work.codec, work.anchor);
        if (a != Result::restored) return from_restore(a);
        const auto b = target_.copy_page_into(work.codec, work.residual);
        if (b != Result::restored) return from_restore(b);
        for (std::size_t i = 0; i < page_bytes; ++i)
            out[i] = static_cast<Octet>(work.anchor[i] ^ work.residual[i]);
        return Status::restored;
    }
    [[nodiscard]] static Status from_retain(Retain code) noexcept {
        switch (code) {
        case Retain::stored: return Status::stored;
        case Retain::extent: return Status::extent;
        case Retain::overlap: return Status::overlap;
        case Retain::profile: return Status::profile;
        case Retain::quota: return Status::quota;
        case Retain::allocation: return Status::allocation;
        case Retain::record: return Status::record;
        }
        return Status::record;
    }
    [[nodiscard]] static Status from_restore(Result code) noexcept {
        switch (code) {
        case Result::restored: return Status::restored;
        case Result::extent: return Status::extent;
        case Result::overlap: return Status::overlap;
        case Result::profile: return Status::profile;
        case Result::record: return Status::record;
        }
        return Status::record;
    }
};

// Eight independent immutable anchor/target pairs (sixteen logical pages).
// Unlike the older single-page pool, each slot is replaced as one complete
// pair via its generation expectation. There is no cross-slot dependency.
// All storage is application-owned; caller serialization is required.
class AnchoredAdaptivePagePool final {
    friend class AnchoredAdaptiveBuffer; // Closed application-buffer alias admission only.
public:
    using Pair = AnchoredAdaptivePagePair;
    using Status = AdaptivePagePool::Status;
    using WriterScratch = Pair::WriterScratch;
    using RestoreScratch = Pair::RestoreScratch;
    static constexpr std::size_t pair_count = 8U;
    static constexpr std::size_t logical_page_count = 2U * pair_count;

    class Ticket {
        friend class AnchoredAdaptivePagePool;
        std::uint64_t incarnation_{};
        std::size_t index_{};
        std::uint64_t generation_{};
        Ticket(std::uint64_t incarnation, std::size_t index, std::uint64_t generation) noexcept
            : incarnation_(incarnation), index_(index), generation_(generation) {}
    public:
        Ticket() = default;
    };
    class SlotExpectation {
        friend class AnchoredAdaptivePagePool;
        std::uint64_t incarnation_{};
        std::size_t index_{};
        std::uint64_t generation_{};
        SlotExpectation(std::uint64_t incarnation, std::size_t index, std::uint64_t generation) noexcept
            : incarnation_(incarnation), index_(index), generation_(generation) {}
    public:
        SlotExpectation() = default;
    };
    struct PutResult { Status status; Ticket ticket; };
    struct BatchEntry { SlotExpectation expected; View anchor, target; };
    struct BatchResult {
        Status status;
        std::size_t count;
        std::array<Ticket, pair_count> tickets;
    };
    struct Charge {
        bool valid;
        std::size_t object_bytes, record_capacity_bytes, retained_bytes, live_pairs;
    };

    AnchoredAdaptivePagePool() = default;
    AnchoredAdaptivePagePool(const AnchoredAdaptivePagePool&) = delete;
    AnchoredAdaptivePagePool& operator=(const AnchoredAdaptivePagePool&) = delete;
    AnchoredAdaptivePagePool(AnchoredAdaptivePagePool&&) = delete;
    AnchoredAdaptivePagePool& operator=(AnchoredAdaptivePagePool&&) = delete;

    [[nodiscard]] static constexpr std::size_t named_writer_scratch_bytes() noexcept {
        return Pair::named_writer_scratch_bytes();
    }
    [[nodiscard]] static constexpr std::size_t named_restore_scratch_bytes() noexcept {
        return Pair::named_restore_scratch_bytes();
    }
    [[nodiscard]] static constexpr std::size_t named_stage_request_bytes() noexcept {
        return Pair::named_stage_request_bytes();
    }
    [[nodiscard]] static constexpr std::optional<std::size_t>
    named_batch_stage_request_bytes(std::size_t count) noexcept {
        if (count == 0U || count > pair_count) return std::nullopt;
        // Eight in-place temporary pair objects, two earlier final record
        // requests per candidate, plus one complete nested pair request.
        // Old committed records, actual prior capacities and scratch are
        // separately accounted; this is not a heap/RSS/physical ceiling.
        return sizeof(std::array<Pair, pair_count>) +
            (count - 1U) * 2U * (writer_detail::header + page_bytes) +
            Pair::named_stage_request_bytes();
    }

    [[nodiscard]] std::optional<SlotExpectation> expect_slot(std::size_t index) const noexcept {
        if (index >= pair_count || incarnation_ == 0U) return std::nullopt;
        return SlotExpectation{incarnation_, index, generations_[index]};
    }
    [[nodiscard]] Charge charge() const noexcept {
        std::size_t total = sizeof(*this), live = 0U;
        for (const auto& pair : pairs_) {
            const auto c = pair.charge();
            if (!add_capacity(c, total)) return {false, sizeof(*this), 0U, 0U, 0U};
            if (c.ready) ++live;
        }
        // Every pair object is already included in the containing pool.
        return {true, sizeof(*this), total - sizeof(*this), total, live};
    }
    [[nodiscard]] std::optional<Pair::Charge> charge(Ticket ticket) const noexcept {
        if (!valid(ticket)) return std::nullopt;
        return pairs_[ticket.index_].charge();
    }

    // Only the expected pair may change. The old pair and neighbors stay
    // owned until the underlying exact pair's nonthrowing commit. The whole
    // proposed retained quota is exclusive; scratch and stage are inclusive
    // named bounds, not a physical or transient heap capacity ceiling.
    [[nodiscard]] PutResult put_pair_below(SlotExpectation expected, View anchor, View target,
                                           WriterScratch& work, std::size_t retained_exclusive,
                                           std::size_t named_scratch_limit,
                                           std::size_t named_stage_limit) noexcept {
        const auto refuse = [](Status reason) noexcept { return PutResult{reason, {}}; };
        const auto index = expected.index_;
        if (incarnation_ == 0U) return refuse(Status::exhausted);
        if (index >= pair_count || expected.incarnation_ != incarnation_ ||
            expected.generation_ != generations_[index]) return refuse(Status::ticket);
        if (generations_[index] == max_generation) return refuse(Status::exhausted);
        if (anchor.size() != page_bytes || target.size() != page_bytes) return refuse(Status::extent);
        if (named_scratch_limit < named_writer_scratch_bytes()) return refuse(Status::scratch_quota);
        if (named_stage_limit < named_stage_request_bytes()) return refuse(Status::staging_quota);
        if (pool_overlap(anchor, target, work)) return refuse(Status::overlap);

        std::size_t other = sizeof(*this);
        for (std::size_t i = 0U; i < pair_count; ++i) {
            const auto c = pairs_[i].charge();
            if (i == index) {
                if (!valid_charge(c)) return refuse(Status::record);
            } else if (!add_capacity(c, other)) return refuse(Status::record);
        }
        if (retained_exclusive <= other) return refuse(Status::quota);
        const auto room = retained_exclusive - other;
        // The pair's own charge includes its in-place object whereas the
        // whole pool already counts it. Translate that charge exactly once.
        if (room > max_size - sizeof(Pair)) return refuse(Status::record);
        const auto next = generations_[index] + 1U;
        const auto accepted = pairs_[index].put_below(anchor, target, work, room + sizeof(Pair),
                                                       named_scratch_limit, named_stage_limit);
        if (accepted.status != Pair::Status::stored) return refuse(from_pair(accepted.status));
        // No fallible step follows the pair's exact commit. Publication and
        // the ticket update are one serialized operation.
        generations_[index] = next;
        return {Status::stored, Ticket{incarnation_, index, next}};
    }

    // All-or-nothing replacement of one through eight independent pairs.
    // Immutable request descriptors and read-only input spans must be live;
    // callers serialize access. Shared or overlapping inputs are allowed
    // because no candidate writes them. No old record or generation changes
    // until the final nonthrowing publication. Scratch may be dirty on a
    // late refusal. Retained quota is exclusive; named scratch and staging
    // limits are inclusive and do not claim a physical peak bound.
    [[nodiscard]] BatchResult put_pair_batch_below(
        std::span<const BatchEntry> request, WriterScratch& work,
        std::size_t retained_exclusive, std::size_t named_scratch_limit,
        std::size_t named_stage_limit) noexcept {
        const auto refuse = [](Status reason) noexcept { return BatchResult{reason, 0U, {}}; };
        const auto stage_request = named_batch_stage_request_bytes(request.size());
        if (!stage_request) return refuse(Status::extent);
        if (named_scratch_limit < named_writer_scratch_bytes()) return refuse(Status::scratch_quota);
        if (named_stage_limit < *stage_request) return refuse(Status::staging_quota);
        const auto* begin = request.data();
        const auto* end = begin + request.size();
        if (Pair::intersects(begin, end, this, this+1) ||
            Pair::intersects(begin, end, &work, &work+1) ||
            pool_overlap({}, {}, work)) return refuse(Status::overlap);
        for (const auto& pair : pairs_) {
            for (const auto* page : {&pair.anchor_, &pair.target_}) {
                const View record{page->record_};
                if (!record.empty() && Pair::intersects(begin, end, record.data(),
                                                        record.data()+record.size()))
                    return refuse(Status::overlap);
            }
        }
        if (incarnation_ == 0U) return refuse(Status::exhausted);
        std::array<bool, pair_count> touched{};
        for (const auto& entry : request) {
            const auto expectation = entry.expected;
            const auto index = expectation.index_;
            if (index >= pair_count || expectation.incarnation_ != incarnation_ ||
                expectation.generation_ != generations_[index]) return refuse(Status::ticket);
            if (touched[index]) return refuse(Status::duplicate);
            if (generations_[index] == max_generation) return refuse(Status::exhausted);
            if (entry.anchor.size() != page_bytes || entry.target.size() != page_bytes)
                return refuse(Status::extent);
            if (pool_overlap(entry.anchor, entry.target, work) ||
                Pair::intersects(begin, end, entry.anchor.data(),
                                 entry.anchor.data()+entry.anchor.size()) ||
                Pair::intersects(begin, end, entry.target.data(),
                                 entry.target.data()+entry.target.size()))
                return refuse(Status::overlap);
            touched[index] = true;
        }

        // Every pair object is already included in sizeof(*this). Charge
        // unaffected actual capacity once; old replaced pairs stay owned
        // until commit but only new candidate capacity is finally retained.
        std::size_t proposed = sizeof(*this);
        for (std::size_t i = 0U; i < pair_count; ++i) {
            const auto charge = pairs_[i].charge();
            if (touched[i]) {
                if (!valid_charge(charge)) return refuse(Status::record);
            } else if (!add_capacity(charge, proposed)) return refuse(Status::record);
        }
        if (retained_exclusive <= proposed) return refuse(Status::quota);
        static_assert(std::is_nothrow_default_constructible_v<Pair>);
        std::array<Pair, pair_count> candidates{};
        std::size_t staged = sizeof(candidates);
        for (std::size_t i = 0U; i < request.size(); ++i) {
            if (!writer_detail::can_stage_compact_candidate(
                    named_stage_limit, staged, Pair::named_stage_request_bytes()))
                return refuse(Status::staging_quota);
            const auto room = retained_exclusive - proposed;
            if (room > max_size - sizeof(Pair)) return refuse(Status::record);
            const auto local_exclusive = room + sizeof(Pair);
            // The complete existing pair requests the anchor, direct and
            // residual candidates, reserves its nested work, and chooses
            // only a strict full-charge relative win. Give it only the
            // remaining staged allowance; no prior staged record is lent.
            const auto accepted = candidates[i].put_below(
                request[i].anchor, request[i].target, work, local_exclusive,
                named_scratch_limit, named_stage_limit - staged);
            if (accepted.status != Pair::Status::stored) return refuse(from_pair(accepted.status));
            const auto charge = candidates[i].charge();
            if (!valid_charge(charge) || !charge.ready || charge.relative != accepted.relative ||
                charge.retained_bytes != accepted.selected_retained ||
                charge.retained_bytes >= local_exclusive)
                return refuse(Status::record);
            const auto capacity = charge.retained_bytes - sizeof(Pair);
            if (capacity >= room) return refuse(Status::record);
            if (!writer_detail::can_stage_compact_candidate(named_stage_limit, staged, capacity))
                return refuse(Status::staging_quota);
            staged += capacity;
            proposed += capacity;
        }

        BatchResult result{Status::stored, request.size(), {}};
        for (std::size_t i = 0U; i < request.size(); ++i) {
            const auto index = request[i].expected.index_;
            const auto next = generations_[index] + 1U;
            auto& dst = pairs_[index];
            auto& src = candidates[i];
            dst.anchor_ = std::move(src.anchor_);
            dst.target_ = std::move(src.target_);
            dst.relative_ = src.relative_;
            dst.ready_ = true;
            generations_[index] = next;
            result.tickets[i] = Ticket{incarnation_, index, next};
        }
        return result;
    }

    [[nodiscard]] Status copy_anchor_into(Ticket ticket, RestoreScratch& work, Output out,
                                          std::size_t named_scratch_limit) const noexcept {
        return copy(ticket, false, work, out, named_scratch_limit);
    }
    [[nodiscard]] Status copy_target_into(Ticket ticket, RestoreScratch& work, Output out,
                                          std::size_t named_scratch_limit) const noexcept {
        return copy(ticket, true, work, out, named_scratch_limit);
    }
    [[nodiscard]] Status erase(Ticket ticket) noexcept {
        if (!valid(ticket)) return Status::ticket;
        auto& pair = pairs_[ticket.index_];
        pair.anchor_ = OwnedAdaptivePage{};
        pair.target_ = OwnedAdaptivePage{};
        pair.relative_ = pair.ready_ = false;
        auto& generation = generations_[ticket.index_];
        if (generation != max_generation) ++generation;
        return Status::erased;
    }

private:
    static constexpr auto max_size = (std::numeric_limits<std::size_t>::max)();
    static constexpr auto max_generation = (std::numeric_limits<std::uint64_t>::max)();
    inline static std::atomic<std::uint64_t> next_incarnation_{1U};
    const std::uint64_t incarnation_{writer_detail::take_pool_incarnation(next_incarnation_)};
    std::array<Pair, pair_count> pairs_{};
    std::array<std::uint64_t, pair_count> generations_{};

    [[nodiscard]] static bool valid_charge(const Pair::Charge& c) noexcept {
        return c.valid && c.object_bytes == sizeof(Pair) &&
            (c.ready ? (c.anchor_capacity != 0U && c.target_capacity != 0U) :
                       (!c.relative && c.anchor_capacity == 0U && c.target_capacity == 0U));
    }
    [[nodiscard]] static bool add_capacity(const Pair::Charge& c, std::size_t& total) noexcept {
        if (!valid_charge(c) || c.anchor_capacity > max_size - total ||
            c.target_capacity > max_size - total - c.anchor_capacity) return false;
        total += c.anchor_capacity + c.target_capacity;
        return true;
    }
    [[nodiscard]] bool valid(Ticket ticket) const noexcept {
        return incarnation_ != 0U && ticket.incarnation_ == incarnation_ &&
            ticket.index_ < pair_count && ticket.generation_ != 0U &&
            ticket.generation_ == generations_[ticket.index_] && pairs_[ticket.index_].ready_;
    }
    template<class Scratch>
    [[nodiscard]] bool pool_overlap(View first, View second, const Scratch& work) const noexcept {
        if (Pair::intersects(this, this+1, &work, &work+1) ||
            Pair::overlaps_object(first, *this) || Pair::overlaps_object(first, work) ||
            Pair::overlaps_object(second, *this) || Pair::overlaps_object(second, work))
            return true;
        for (const auto& pair : pairs_) {
            for (const auto* page : {&pair.anchor_, &pair.target_}) {
                const View record{page->record_};
                if (detail::overlaps(record, first) || detail::overlaps(record, second) ||
                    Pair::overlaps_object(record, work))
                    return true;
            }
        }
        return false;
    }
    [[nodiscard]] Status copy(Ticket ticket, bool target, RestoreScratch& work, Output out,
                              std::size_t named_scratch_limit) const noexcept {
        if (out.size() != page_bytes) return Status::extent;
        if (named_scratch_limit < named_restore_scratch_bytes()) return Status::scratch_quota;
        if (pool_overlap(View{out}, {}, work)) return Status::overlap;
        if (!valid(ticket)) return Status::ticket;
        const auto& pair = pairs_[ticket.index_];
        return from_pair(target ? pair.copy_target_into(work, out, named_scratch_limit) :
                                  pair.copy_anchor_into(work, out, named_scratch_limit));
    }
    [[nodiscard]] static Status from_pair(Pair::Status code) noexcept {
        switch (code) {
        case Pair::Status::stored: return Status::stored;
        case Pair::Status::restored: return Status::restored;
        case Pair::Status::extent: return Status::extent;
        case Pair::Status::overlap: return Status::overlap;
        case Pair::Status::scratch_quota: return Status::scratch_quota;
        case Pair::Status::staging_quota: return Status::staging_quota;
        case Pair::Status::quota: return Status::quota;
        case Pair::Status::allocation: return Status::allocation;
        case Pair::Status::profile: return Status::profile;
        case Pair::Status::record: return Status::record;
        case Pair::Status::empty: return Status::record;
        }
        return Status::record;
    }
};
} // namespace flitzram::experimental::adaptive_page
