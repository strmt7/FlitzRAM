#pragma once

// Original bounded causal lag-conditioned arithmetic research frame.
// No product/default/old-codec changes, external model, GPU or timing claim.
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>

namespace flitz::research::lag_context {

using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;
inline constexpr std::array<std::uint32_t, 11> lags{1U, 2U, 4U, 8U, 16U, 24U, 32U, 64U, 128U, 256U, 1024U};
inline constexpr std::size_t max_n = 65536U;
inline constexpr std::size_t max_model = 783870U;
inline constexpr std::size_t probe_scratch = 132096U;
inline constexpr std::size_t operation_budget = 1247742U;
inline constexpr std::uint32_t max_probe_steps = 43497U;
inline constexpr std::uint32_t frame_fixed = 44U;
inline constexpr std::uint32_t outer_price = 64U;
inline constexpr std::array<std::uint8_t, 8> magic{70U, 90U, 84U, 50U, 49U, 76U, 67U, 49U};
static_assert(max_model + 5U * max_n + probe_scratch + 4096U == operation_budget);

struct Refusal : std::runtime_error {
    explicit Refusal(const char* x) : std::runtime_error(x) {}
};
inline void need(bool v, const char* text) {
    if (!v)
        throw Refusal(text);
}
inline void check_cancel(const std::atomic_bool* stop) {
    need(stop == nullptr || !stop->load(std::memory_order_relaxed), "CANCELLED");
}
inline bool allowed_lag(std::uint32_t lag) noexcept {
    return std::find(lags.begin(), lags.end(), lag) != lags.end();
}
inline std::uint32_t cap_bits(std::size_t n) {
    need(n > 0U && n <= max_n, "N");
    return static_cast<std::uint32_t>(80U * n + 34U);
}
inline std::uint32_t byte_count(std::uint32_t bits) noexcept {
    return (bits + 7U) / 8U;
}
inline std::uint32_t crc32c(View data) noexcept {
    std::uint32_t c = UINT32_MAX;
    for (auto v : data) {
        c ^= v;
        for (unsigned j = 0U; j < 8U; ++j)
            c = (c >> 1U) ^ ((c & 1U) != 0U ? UINT32_C(0x82f63b78) : 0U);
    }
    return c ^ UINT32_MAX;
}
inline std::uint32_t read32(View a, std::size_t off) {
    need(off <= a.size() && a.size() - off >= 4U, "LE32");
    std::uint32_t v = 0U;
    for (unsigned i = 0U; i < 4U; ++i)
        v |= static_cast<std::uint32_t>(a[off + i]) << (8U * i);
    return v;
}
inline void put32(Bytes& a, std::size_t off, std::uint32_t v) {
    need(off <= a.size() && a.size() - off >= 4U, "LE32");
    for (unsigned i = 0U; i < 4U; ++i)
        a[off + i] = static_cast<std::uint8_t>(v >> (8U * i));
}
inline bool equal(View a, View b) noexcept {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}

struct Score {
    std::uint32_t lag{}, n{}, X{}, D{}, Y{}, B{}, cond{}, global{};
    std::int32_t score{};
    bool eligible{}, skip{}, dense{};
    bool operator==(const Score&) const = default;
};
struct Selection {
    std::array<std::uint32_t, 2> lag{};
    std::size_t count{};
    bool operator==(const Selection&) const = default;
};
struct Scan {
    std::uint32_t m{}, iterations{};
    std::array<Score, lags.size()> rows{};
    Selection selected{};
    bool operator==(const Scan&) const = default;
};
inline Selection select_scores(std::span<const Score> rows) {
    need(rows.size() <= lags.size(), "SCORE_GEOMETRY");
    std::array<bool, lags.size()> seen{};
    std::array<Score, lags.size()> ordered{};
    std::size_t count = 0U;
    for (const auto& r : rows) {
        const auto it = std::find(lags.begin(), lags.end(), r.lag);
        need(it != lags.end() && r.D <= 16773120U && r.score >= -65536 && r.score <= 65536, "SCORE_GEOMETRY");
        const auto ix = static_cast<std::size_t>(it - lags.begin());
        need(!seen[ix], "SCORE_GEOMETRY");
        seen[ix] = true;
        if (r.D < 256U || r.score < 512)
            continue;
        std::size_t pos = count;
        while (pos > 0U && (r.score > ordered[pos - 1U].score ||
                            (r.score == ordered[pos - 1U].score && r.lag < ordered[pos - 1U].lag))) {
            ordered[pos] = ordered[pos - 1U];
            --pos;
        }
        ordered[pos] = r;
        ++count;
    }
    Selection out{};
    out.count = std::min<std::size_t>(2U, count);
    for (std::size_t i = 0U; i < out.count; ++i)
        out.lag[i] = ordered[i].lag;
    return out;
}
inline Scan probe(View x, const std::atomic_bool* stop = nullptr) {
    need(!x.empty() && x.size() <= max_n, "PROBE_N");
    check_cancel(stop);
    Scan out{};
    out.m = static_cast<std::uint32_t>(std::min<std::size_t>(x.size(), 4096U));
    auto counts = std::make_unique<std::uint16_t[]>(65536U + 512U);
    for (std::size_t i = 0U; i < lags.size(); ++i) {
        check_cancel(stop);
        auto& r = out.rows[i];
        r.lag = lags[i];
        r.n = out.m >= r.lag ? out.m - r.lag : 0U;
        if (r.n < 256U) {
            r.skip = true;
            continue;
        }
        std::fill_n(counts.get(), 65536U + 512U, std::uint16_t{});
        for (std::size_t p = r.lag; p < out.m; ++p) {
            const auto a = static_cast<std::size_t>(x[p - r.lag]);
            const auto b = static_cast<std::size_t>(x[p]);
            auto& pair = counts[a * 256U + b];
            auto& left = counts[65536U + a];
            auto& right = counts[65792U + b];
            r.X += 2U * pair++;
            r.D += 2U * left++;
            r.Y += 2U * right++;
            ++out.iterations;
        }
        r.B = r.n * (r.n - 1U);
        need(r.X <= r.D && r.D <= r.B && r.Y <= r.B && r.B <= 16773120U && out.iterations <= max_probe_steps,
             "PROBE_COUNTS");
        if (r.D < 256U)
            continue;
        r.dense = true;
        r.cond = static_cast<std::uint32_t>(UINT64_C(65536) * r.X / r.D);
        r.global = static_cast<std::uint32_t>(UINT64_C(65536) * r.Y / r.B);
        r.score = static_cast<std::int32_t>(r.cond) - static_cast<std::int32_t>(r.global);
        r.eligible = r.score >= 512;
    }
    out.selected = select_scores(out.rows);
    return out;
}
struct Work {
    std::uint32_t decisions{};
    std::array<std::uint32_t, 4> lookups{}, updates{}, virtual_counts{}, rescales{};
    std::array<std::uint32_t, 3> renorm{};
    std::uint32_t pendingHigh{}, maxW{}, maxZ{}, minF0{256U}, maxF0{};
    bool operator==(const Work&) const = default;
};
inline std::uint32_t renorm_count(const Work& w) noexcept {
    return w.renorm[0] + w.renorm[1] + w.renorm[2];
}
struct Raw {
    std::uint32_t lag{}, bits{}, bytes{};
    Bytes payload{};
    bool retained{};
    Work work{};
};
struct Pair {
    std::uint8_t zero{}, one{};
};
static_assert(sizeof(Pair) == 2U);
namespace detail {
class Model {
  public:
    explicit Model(std::uint32_t lag)
        : lag_(lag), pairs_(std::make_unique<Pair[]>(255U + 2U * 256U * 255U + lag * 255U)) {}
    struct Key {
        std::array<Pair*, 4> ptr{};
        std::uint32_t f0{};
    };
    Key predict(View source, std::size_t p, std::uint32_t prefix) {
        const auto u = static_cast<std::size_t>(prefix - 1U);
        Key k{};
        k.ptr[0] = &pairs_[u];
        if (p > 0U)
            k.ptr[1] = &pairs_[255U + static_cast<std::size_t>(source[p - 1U]) * 255U + u];
        if (p >= lag_)
            k.ptr[2] = &pairs_[255U + 256U * 255U + static_cast<std::size_t>(source[p - lag_]) * 255U + u];
        k.ptr[3] = &pairs_[255U + 2U * 256U * 255U + (p % lag_) * 255U + u];
        std::uint32_t W = 0U, Z = 0U;
        for (std::size_t i = 0U; i < 4U; ++i) {
            if (k.ptr[i] == nullptr)
                continue;
            const auto pair = *k.ptr[i];
            std::uint32_t a = pair.zero, b = pair.one;
            if (a == 0U && b == 0U) {
                a = 1U;
                b = 1U;
                ++work.virtual_counts[i];
            }
            need(a > 0U && b > 0U && a + b <= 254U, "MODEL_COUNT");
            const auto t = a + b - 2U;
            const auto weight = i == 0U ? 8U : i == 2U ? 2U * std::min(16U, t) : std::min(8U, t);
            W += weight;
            Z += weight * (256U * a / (a + b));
            ++work.lookups[i];
        }
        need(W >= 8U && W <= 56U && Z >= W && Z <= 255U * W, "MODEL_WEIGHT");
        k.f0 = (Z + W / 2U) / W;
        need(k.f0 > 0U && k.f0 < 256U, "MODEL_FREQ");
        ++work.decisions;
        work.maxW = std::max(work.maxW, W);
        work.maxZ = std::max(work.maxZ, Z);
        work.minF0 = std::min(work.minF0, k.f0);
        work.maxF0 = std::max(work.maxF0, k.f0);
        return k;
    }
    void update(const Key& k, std::uint32_t bit) {
        for (std::size_t i = 0U; i < 4U; ++i) {
            if (k.ptr[i] == nullptr)
                continue;
            std::uint32_t a = k.ptr[i]->zero, b = k.ptr[i]->one;
            if (a == 0U && b == 0U) {
                a = 1U;
                b = 1U;
            }
            if (a + b == 254U) {
                a = (a + 1U) / 2U;
                b = (b + 1U) / 2U;
                ++work.rescales[i];
            }
            a += 1U - bit;
            b += bit;
            need(a > 0U && b > 0U && a + b <= 254U, "MODEL_UPDATE");
            *k.ptr[i] = Pair{static_cast<std::uint8_t>(a), static_cast<std::uint8_t>(b)};
            ++work.updates[i];
        }
    }
    Work work{};

  private:
    std::uint32_t lag_;
    std::unique_ptr<Pair[]> pairs_;
};
inline constexpr std::uint64_t Q = UINT64_C(1) << 30U, H = UINT64_C(1) << 31U, T = 3U * Q, U = UINT64_C(1) << 32U;
class Sink {
  public:
    Sink(std::uint32_t capacity, std::uint32_t limit) : buffer_(capacity, 0U), limit_(limit) {
        need(buffer_.capacity() == capacity, "SINK_CAPACITY");
    }
    void emit(std::uint32_t bit) {
        need(bits < limit_ && bit <= 1U, "BIT_CAP");
        if (bits / 8U < buffer_.size())
            buffer_[bits / 8U] |= static_cast<std::uint8_t>(bit << (7U - bits % 8U));
        ++bits;
    }
    void follow(std::uint32_t bit, std::uint32_t& pending) {
        emit(bit);
        while (pending > 0U) {
            emit(1U - bit);
            --pending;
        }
    }
    Raw finish(std::uint32_t lag, const Work& work) {
        const auto count = byte_count(bits);
        const bool kept = count <= buffer_.size();
        if (kept)
            buffer_.resize(count);
        else
            Bytes{}.swap(buffer_);
        return {lag, bits, count, std::move(buffer_), kept, work};
    }
    std::uint32_t bits{};

  private:
    Bytes buffer_;
    std::uint32_t limit_;
};
}  // namespace detail

inline Raw encode_raw(View source, std::uint32_t lag, std::uint32_t capacity, const std::atomic_bool* stop = nullptr) {
    const auto limit = cap_bits(source.size());
    need(allowed_lag(lag) && capacity <= byte_count(limit) &&
             static_cast<std::size_t>(capacity) + max_model + 4096U <= operation_budget,
         "ENC_GEOMETRY");
    check_cancel(stop);
    detail::Model model(lag);
    detail::Sink sink(capacity, limit);
    using namespace detail;
    std::uint64_t lo = 0U, hi = U - 1U;
    std::uint32_t pending = 0U;
    for (std::size_t p = 0U; p < source.size(); ++p) {
        check_cancel(stop);
        std::uint32_t prefix = 1U;
        for (unsigned j = 8U; j > 0U; --j) {
            const auto bit = (static_cast<std::uint32_t>(source[p]) >> (j - 1U)) & 1U;
            const auto key = model.predict(source, p, prefix);
            const auto cut = lo + (hi - lo + 1U) * key.f0 / 256U;
            need(lo < cut && cut <= hi, "ENC_SPLIT");
            if (bit == 0U)
                hi = cut - 1U;
            else
                lo = cut;
            model.update(key, bit);
            prefix = 2U * prefix + bit;
            unsigned steps = 0U;
            for (;;) {
                std::size_t kind = 0U;
                std::uint64_t sub = 0U;
                if (hi < H)
                    sink.follow(0U, pending);
                else if (lo >= H) {
                    kind = 1U;
                    sub = H;
                    sink.follow(1U, pending);
                } else if (lo >= Q && hi < T) {
                    kind = 2U;
                    sub = Q;
                    need(pending < limit, "PENDING");
                    ++pending;
                    model.work.pendingHigh = std::max(model.work.pendingHigh, pending);
                } else
                    break;
                need(++steps <= 10U, "ENC_RENORM");
                ++model.work.renorm[kind];
                lo = 2U * (lo - sub);
                hi = 2U * (hi - sub) + 1U;
                need(lo <= hi && hi < U, "ENC_INTERVAL");
            }
            need(hi - lo + 1U > Q, "ENC_NORMALIZED");
        }
        need(prefix == 256U + source[p], "ENC_PREFIX");
    }
    need(pending < limit, "PENDING");
    ++pending;
    model.work.pendingHigh = std::max(model.work.pendingHigh, pending);
    sink.follow(lo < Q ? 0U : 1U, pending);
    for (unsigned i = 0U; i < 32U; ++i)
        sink.emit(0U);
    need(sink.bits == renorm_count(model.work) + 34U && pending == 0U && model.work.decisions == 8U * source.size(),
         "ENC_FINAL");
    return sink.finish(lag, model.work);
}

struct FrameShape {
    std::uint32_t lag{}, n{}, P{}, K{}, sourceCrc{};
};
inline std::uint32_t bit_at(View p, std::uint32_t i) noexcept {
    return (static_cast<std::uint32_t>(p[i / 8U]) >> (7U - i % 8U)) & 1U;
}
inline Bytes pack(View source, const Raw& raw) {
    // Raw is also a public fixture value, not an authority token. Complete
    // geometry before addition/allocation/copy, even for caller-forged fields.
    need(!source.empty() && source.size() <= max_n, "FRAME_GEOMETRY");
    need(allowed_lag(raw.lag), "FRAME_PROFILE");
    need(std::min<std::size_t>(source.size(), 4096U) >= raw.lag + 256U && raw.bits >= 34U &&
             raw.bits <= cap_bits(source.size()) && raw.bytes == byte_count(raw.bits) &&
             raw.payload.size() == raw.bytes,
         "FRAME_GEOMETRY");
    need(raw.retained && source.size() > frame_fixed && raw.bytes < source.size() - frame_fixed, "FRAME_STRICT");
    const View payload{raw.payload};
    for (auto i = raw.bits - 32U; i < raw.bits; ++i)
        need(bit_at(payload, i) == 0U, "FRAME_SUFFIX");
    for (auto i = raw.bits; i < raw.bytes * 8U; ++i)
        need(bit_at(payload, i) == 0U, "FRAME_PAD");
    const auto body = static_cast<std::size_t>(frame_fixed) + raw.bytes;
    Bytes out(body, 0U);
    need(out.capacity() == out.size(), "FRAME_CAPACITY");
    std::copy(magic.begin(), magic.end(), out.begin());
    put32(out, 8U, 1U);
    put32(out, 12U, raw.lag);
    put32(out, 16U, static_cast<std::uint32_t>(source.size()));
    put32(out, 20U, raw.bytes);
    put32(out, 24U, raw.bits);
    put32(out, 28U, crc32c(source));
    put32(out, 32U, 1U);
    put32(out, 36U, 0U);
    std::copy(raw.payload.begin(), raw.payload.end(), out.begin() + 40);
    put32(out, out.size() - 4U, crc32c(View{out}.first(out.size() - 4U)));
    return out;
}
inline FrameShape inspect(View wire) {
    need(wire.size() >= 49U && wire.size() < max_n && equal(wire.first(8U), magic), "FRAME_MARKER");
    FrameShape s{read32(wire, 12U), read32(wire, 16U), read32(wire, 20U), read32(wire, 24U), read32(wire, 28U)};
    need(read32(wire, 8U) == 1U && read32(wire, 32U) == 1U && read32(wire, 36U) == 0U && allowed_lag(s.lag),
         "FRAME_PROFILE");
    need(s.n > 0U && s.n <= max_n && std::min(4096U, s.n) >= s.lag + 256U && s.K >= 34U && s.K <= cap_bits(s.n) &&
             s.P == byte_count(s.K) && wire.size() == frame_fixed + s.P && wire.size() < s.n,
         "FRAME_GEOMETRY");
    need(read32(wire, wire.size() - 4U) == crc32c(wire.first(wire.size() - 4U)), "FRAME_CRC");
    auto payload = wire.subspan(40U, s.P);
    for (auto i = s.K - 32U; i < s.K; ++i)
        need(bit_at(payload, i) == 0U, "FRAME_SUFFIX");
    for (auto i = s.K; i < s.P * 8U; ++i)
        need(bit_at(payload, i) == 0U, "FRAME_PAD");
    return s;
}
struct Decode {
    Bytes source{};
    Work work{};
    std::uint32_t read{};
};
inline Decode decode_raw(View payload, std::uint32_t bits, std::uint32_t n, std::uint32_t lag,
                         const std::atomic_bool* stop = nullptr) {
    need(n > 0U && n <= max_n && allowed_lag(lag) && bits >= 34U && bits <= cap_bits(n) &&
             payload.size() == byte_count(bits),
         "DEC_GEOMETRY");
    check_cancel(stop);
    detail::Model model(lag);
    Bytes output(n, 0U);
    need(output.capacity() == n, "OUTPUT_CAPACITY");
    using namespace detail;
    std::uint64_t lo = 0U, hi = U - 1U, code = 0U;
    std::uint32_t read = 0U, pending = 0U;
    auto next = [&]() {
        need(read < bits, "DEC_BIT_EOF");
        return bit_at(payload, read++);
    };
    for (unsigned i = 0U; i < 32U; ++i)
        code = 2U * code + next();
    for (std::size_t p = 0U; p < n; ++p) {
        check_cancel(stop);
        std::uint32_t prefix = 1U;
        for (unsigned j = 0U; j < 8U; ++j) {
            const auto key = model.predict(output, p, prefix);
            const auto split = lo + (hi - lo + 1U) * key.f0 / 256U;
            need(lo < split && split <= hi && code >= lo && code <= hi, "DEC_SPLIT");
            const std::uint32_t bit = code < split ? 0U : 1U;
            if (bit == 0U)
                hi = split - 1U;
            else
                lo = split;
            model.update(key, bit);
            prefix = 2U * prefix + bit;
            unsigned steps = 0U;
            for (;;) {
                std::size_t kind = 0U;
                std::uint64_t sub = 0U;
                if (hi < H)
                    pending = 0U;
                else if (lo >= H) {
                    kind = 1U;
                    sub = H;
                    pending = 0U;
                } else if (lo >= Q && hi < T) {
                    kind = 2U;
                    sub = Q;
                    need(pending < bits, "PENDING");
                    ++pending;
                    model.work.pendingHigh = std::max(model.work.pendingHigh, pending);
                } else
                    break;
                need(++steps <= 10U, "DEC_RENORM");
                ++model.work.renorm[kind];
                need(code >= sub, "DEC_INTERVAL");
                lo = 2U * (lo - sub);
                hi = 2U * (hi - sub) + 1U;
                code = 2U * (code - sub) + next();
                need(lo <= code && code <= hi && hi < U, "DEC_INTERVAL");
            }
            need(hi - lo + 1U > Q, "DEC_NORMALIZED");
        }
        output[p] = static_cast<std::uint8_t>(prefix - 256U);
    }
    need(pending < bits, "PENDING");
    ++pending;
    model.work.pendingHigh = std::max(model.work.pendingHigh, pending);
    need(read == 32U + renorm_count(model.work) && read == bits - 2U && model.work.decisions == 8U * n, "DEC_FINAL");
    return {std::move(output), model.work, read};
}
inline Decode cold_frame(View wire, std::size_t quota, const std::atomic_bool* stop = nullptr) {
    const auto s = inspect(wire);
    need(quota >= operation_budget, "QUOTA");
    check_cancel(stop);
    const auto payload = wire.subspan(40U, s.P);
    auto d = decode_raw(payload, s.K, s.n, s.lag, stop);  // model retired at return
    need(crc32c(d.source) == s.sourceCrc, "SOURCE_CRC");
    {  // model retired before probe scratch; exact bytes and work
        const auto re = encode_raw(d.source, s.lag, s.P, stop);
        need(re.retained && re.bits == s.K && re.bytes == s.P && equal(re.payload, payload) && re.work == d.work,
             "FRAME_CANONICAL");
    }
    const auto pr = probe(d.source, stop);
    bool found = false;
    for (std::size_t i = 0U; i < pr.selected.count; ++i)
        found = found || pr.selected.lag[i] == s.lag;
    need(found, "FRAME_PROBE");
    check_cancel(stop);
    return d;
}
struct PriceRow {
    std::uint32_t lag{}, bits{}, payloadBytes{}, body{}, complete{};
    bool offered{};
    Work work{};
    bool operator==(const PriceRow&) const = default;
};
struct Offer {
    Scan screen{};
    std::array<PriceRow, 2> rows{};
    std::size_t count{};
    std::uint32_t selectedComplete{};
    Bytes wire{};
};
inline Offer compare(View source, std::uint32_t priorComplete, std::size_t quota,
                     const std::atomic_bool* stop = nullptr) {
    need(!source.empty() && source.size() <= max_n && priorComplete > outer_price &&
             priorComplete <= source.size() + outer_price,
         "INCUMBENT");
    need(quota >= operation_budget, "QUOTA");
    check_cancel(stop);
    const auto inner = priorComplete - outer_price;
    const auto cap = inner > 45U ? inner - 45U : 0U;
    Offer result{};
    result.screen = probe(source, stop);
    result.count = result.screen.selected.count;
    result.selectedComplete = priorComplete;
    for (std::size_t i = 0U; i < result.count; ++i) {
        check_cancel(stop);
        const auto lag = result.screen.selected.lag[i];
        const auto raw = encode_raw(source, lag, cap, stop);
        auto& row = result.rows[i];
        row = {lag,   raw.bits, raw.bytes, raw.bytes + frame_fixed, raw.bytes + frame_fixed + outer_price,
               false, raw.work};
        row.offered = row.complete < priorComplete && row.body < source.size();
        need(row.offered == raw.retained, "STRICT_SINK");
        if (row.offered) {
            auto wire = pack(source, raw);
            auto decoded = cold_frame(wire, quota, stop);
            need(equal(source, decoded.source) && decoded.work == raw.work, "FRAME_COLD");
            if (row.complete < result.selectedComplete) {
                result.wire = std::move(wire);
                result.selectedComplete = row.complete;
            }
        }
    }
    check_cancel(stop);
    return result;
}
// Valid readable spans and independently held destination objects are a
// cooperative caller precondition. Total pointer order checks only endpoints
// of these valid representations, never probes an address or asserts native
// concurrent ownership. Reject even a source alias into a fresh object.
inline bool representation_overlap(View input, std::span<const std::byte> rep) noexcept {
    if (input.empty() || rep.empty())
        return false;
    const std::less<const void*> before{};
    return before(static_cast<const void*>(input.data()), static_cast<const void*>(rep.data() + rep.size())) &&
           before(static_cast<const void*>(rep.data()), static_cast<const void*>(input.data() + input.size()));
}
static_assert(std::is_nothrow_move_assignable_v<Offer>);
// Publication requires a fresh destination, immutable source/old incumbent
// and caller serialization. All exceptions/cancellation leave it untouched.
inline void publish_offer(View source, std::uint32_t priorComplete, std::size_t quota, Offer& destination,
                          const std::atomic_bool* stop = nullptr) {
    need(destination.wire.empty() && destination.wire.capacity() == 0U && destination.count == 0U &&
             destination.selectedComplete == 0U && destination.screen == Scan{} &&
             destination.rows == std::array<PriceRow, 2>{},
         "DIRTY");
    need(source.size() <= max_n, "INCUMBENT");
    const auto rep = std::as_bytes(std::span<Offer, 1>{&destination, 1U});
    need(!representation_overlap(source, rep), "ALIAS");
    auto next = compare(source, priorComplete, quota, stop);
    check_cancel(stop);
    destination = std::move(next);
}
inline void publish_restore(View wire, std::size_t quota, Bytes& destination, const std::atomic_bool* stop = nullptr) {
    need(destination.empty() && destination.capacity() == 0U, "DIRTY");
    need(wire.size() < max_n, "FRAME_MARKER");
    const auto rep = std::as_bytes(std::span<Bytes, 1>{&destination, 1U});
    need(!representation_overlap(wire, rep), "ALIAS");
    auto next = cold_frame(wire, quota, stop);
    check_cancel(stop);
    destination.swap(next.source);
}
}  // namespace flitz::research::lag_context
