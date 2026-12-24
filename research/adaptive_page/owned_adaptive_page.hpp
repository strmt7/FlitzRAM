#pragma once

// Private opt-in one-page owning U16.1 writer. Uses the independent page-restore
// leaf and never changes stock FRM1, OwnedPool, or their intrinsic RAW/RLE tags.
#include "adaptive_page.hpp"

#include <algorithm>
#include <array>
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
    const auto small = detail::len_short[detail::model[20 + act]], width = detail::len_width[act];
    if (small == 0) front.put(value, width);
    else if (value < (1U << small)) { front.put(0, 1); front.put(value, small); }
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
    template<bool Expanded>
    [[nodiscard]] Body price_impl(Mode mode, detail::Shape cfg, std::size_t prior_aligned,
                                  HistoryExtra* history) noexcept;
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
};

template<bool Expanded>
[[nodiscard]] inline Body TrialPass::price_impl(Mode mode, detail::Shape cfg,
                                                std::size_t prior_aligned,
                                                HistoryExtra* history) noexcept {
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
    work.recent.fill(-1);
    if constexpr (Expanded) history->older.fill(-1);
    constexpr unsigned slots = Expanded ? 4U : 2U;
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
    std::vector<Octet> record_;
public:
    OwnedAdaptivePage() = default;
    OwnedAdaptivePage(const OwnedAdaptivePage&) = delete;
    OwnedAdaptivePage& operator=(const OwnedAdaptivePage&) = delete;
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

private:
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

    // Inputs and offers are validated by the public entry points. No extra
    // payload is allocated; the retained winner plan contains scalar fields.
    [[nodiscard]] Retain put_offers(View source, std::span<const Offer> request,
                                    EncodeScratch* work, std::size_t exclusive) noexcept {
        return put_offers_impl<false>(source, request, work, exclusive, nullptr, page_bytes);
    }

    template<bool Expanded>
    [[nodiscard]] Retain put_offers_impl(View source, std::span<const Offer> request,
                                         EncodeScratch* work, std::size_t exclusive,
                                         HistoryExtra* history, std::size_t wire_upper) noexcept {
        using namespace writer_detail;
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
        const auto price = [&](const Offer& spec, std::size_t upper) noexcept {
            if constexpr (Expanded)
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
} // namespace flitzram::experimental::adaptive_page
