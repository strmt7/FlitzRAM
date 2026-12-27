#pragma once

// Independent original prefix-major packed-count and half-open interval
// reference. Shared public value types only; no primary predictor, probe,
// coder, decoder, CRC or frame validation calls.
#include "lag_context_reference.hpp"

namespace flitz::research::lag_context::oracle {

inline constexpr std::uint64_t total = UINT64_C(4294967296), quarter = total / 4U, half = total / 2U;
inline constexpr std::uint64_t three_quarters = 3U * quarter;
inline bool known(std::uint32_t d) noexcept {
    for (auto lag : lags)
        if (lag == d)
            return true;
    return false;
}
inline Selection select(std::span<const Score> rows) {
    need(rows.size() <= 11U, "SCORE_GEOMETRY");
    for (std::size_t i = 0U; i < rows.size(); ++i) {
        const auto& r = rows[i];
        need(known(r.lag) && r.D <= 16773120U && r.score >= -65536 && r.score <= 65536, "SCORE_GEOMETRY");
        for (std::size_t j = 0U; j < i; ++j)
            need(rows[j].lag != r.lag, "SCORE_GEOMETRY");
    }
    Selection out{};
    for (std::size_t attempt = 0U; attempt < 2U; ++attempt) {
        const Score* winner = nullptr;
        for (const auto& r : rows) {
            if (r.D < 256U || r.score < 512 || (out.count != 0U && r.lag == out.lag[0]))
                continue;
            if (winner == nullptr || winner->score < r.score || (winner->score == r.score && winner->lag > r.lag))
                winner = &r;
        }
        if (winner != nullptr)
            out.lag[out.count++] = winner->lag;
    }
    return out;
}
inline Scan probe(View x, const std::atomic_bool* stop = nullptr) {
    need(x.size() > 0U && x.size() <= max_n, "PROBE_N");
    Scan out{};
    out.m = static_cast<std::uint32_t>(x.size() < 4096U ? x.size() : 4096U);
    auto joint = std::make_unique<std::uint16_t[]>(65536U);
    std::array<std::uint16_t, 256> left{}, right{};
    for (std::size_t i = 0U; i < 11U; ++i) {
        check_cancel(stop);
        auto& r = out.rows[i];
        r.lag = lags[i];
        r.n = out.m > r.lag ? out.m - r.lag : 0U;
        if (r.n < 256U) {
            r.skip = true;
            continue;
        }
        std::fill_n(joint.get(), 65536U, std::uint16_t{});
        left.fill(0U);
        right.fill(0U);
        for (std::size_t p = r.lag; p < out.m; ++p) {
            auto a = static_cast<std::size_t>(x[p - r.lag]), b = static_cast<std::size_t>(x[p]);
            ++joint[b * 256U + a];
            ++left[a];
            ++right[b];
            ++out.iterations;
        }
        for (std::size_t j = 0U; j < 65536U; ++j) {
            const auto v = static_cast<std::uint32_t>(joint[j]);
            if (v > 1U)
                r.X += v * (v - 1U);
        }
        for (std::size_t j = 0U; j < 256U; ++j) {
            const auto a = static_cast<std::uint32_t>(left[j]), b = static_cast<std::uint32_t>(right[j]);
            if (a > 1U)
                r.D += a * (a - 1U);
            if (b > 1U)
                r.Y += b * (b - 1U);
        }
        r.B = r.n * (r.n - 1U);
        need(r.X <= r.D && r.D <= r.B && r.Y <= r.B && r.B <= 16773120U && out.iterations <= 43497U, "PROBE_COUNTS");
        if (r.D < 256U)
            continue;
        r.dense = true;
        r.cond = static_cast<std::uint32_t>((static_cast<std::uint64_t>(r.X) << 16U) / r.D);
        r.global = static_cast<std::uint32_t>((static_cast<std::uint64_t>(r.Y) << 16U) / r.B);
        r.score = static_cast<std::int32_t>(r.cond) - static_cast<std::int32_t>(r.global);
        r.eligible = r.score >= 512;
    }
    out.selected = select(out.rows);
    return out;
}
namespace detail {
class Packed {
  public:
    explicit Packed(std::uint32_t lag)
        : delta_(lag), g_(std::make_unique<std::uint16_t[]>(255U)), p_(std::make_unique<std::uint16_t[]>(255U * 256U)),
          l_(std::make_unique<std::uint16_t[]>(255U * 256U)), f_(std::make_unique<std::uint16_t[]>(255U * lag)) {}
    struct Positions {
        std::array<std::uint16_t*, 4> slot{};
    };
    Positions find(View produced, std::size_t p, std::uint32_t prefix) {
        Positions out{};
        const auto q = static_cast<std::size_t>(prefix - 1U);
        out.slot[0] = &g_[q];
        if (p != 0U)
            out.slot[1] = &p_[q * 256U + produced[p - 1U]];
        if (p >= delta_)
            out.slot[2] = &l_[q * 256U + produced[p - delta_]];
        out.slot[3] = &f_[q * delta_ + p % delta_];
        return out;
    }
    std::uint32_t frequency(const Positions& r) {
        std::uint32_t numerator = 0U, denominator = 0U;
        for (std::size_t i = 0U; i < r.slot.size(); ++i) {
            if (r.slot[i] == nullptr)
                continue;
            auto v = static_cast<std::uint32_t>(*r.slot[i]);
            if (v == 0U) {
                v = 257U;
                ++stats.virtual_counts[i];
            }
            auto a = v % 256U, b = v / 256U;
            need(a != 0U && b != 0U && a + b <= 254U, "ORACLE_COUNT");
            std::uint32_t w = 8U;
            if (i == 2U)
                w = std::min(32U, 2U * (a + b - 2U));
            if (i == 1U || i == 3U)
                w = std::min(8U, a + b - 2U);
            numerator += w * ((a << 8U) / (a + b));
            denominator += w;
            ++stats.lookups[i];
        }
        need(denominator >= 8U && denominator <= 56U && numerator >= denominator && numerator <= 255U * denominator,
             "ORACLE_WEIGHT");
        const auto x = (numerator + denominator / 2U) / denominator;
        need(x >= 1U && x <= 255U, "ORACLE_FREQ");
        ++stats.decisions;
        stats.maxW = std::max(stats.maxW, denominator);
        stats.maxZ = std::max(stats.maxZ, numerator);
        stats.minF0 = std::min(stats.minF0, x);
        stats.maxF0 = std::max(stats.maxF0, x);
        return x;
    }
    void observe(const Positions& r, bool bit) {
        for (std::size_t i = 0U; i < r.slot.size(); ++i) {
            if (r.slot[i] == nullptr)
                continue;
            auto v = static_cast<std::uint32_t>(*r.slot[i]);
            if (v == 0U)
                v = 257U;
            auto a = v % 256U, b = v / 256U;
            if (a + b == 254U) {
                a = (a >> 1U) + (a & 1U);
                b = (b >> 1U) + (b & 1U);
                ++stats.rescales[i];
            }
            if (bit)
                ++b;
            else
                ++a;
            need(a >= 1U && b >= 1U && a + b <= 254U, "ORACLE_UPDATE");
            *r.slot[i] = static_cast<std::uint16_t>(a | (b << 8U));
            ++stats.updates[i];
        }
    }
    Work stats{};

  private:
    std::uint32_t delta_;
    std::unique_ptr<std::uint16_t[]> g_, p_, l_, f_;
};
inline std::uint32_t ceilbyte(std::uint32_t k) noexcept {
    return k / 8U + (k % 8U != 0U ? 1U : 0U);
}
inline std::uint32_t getbit(View p, std::uint32_t bit) noexcept {
    return (p[bit / 8U] & (128U >> (bit % 8U))) != 0U ? 1U : 0U;
}
inline bool same(View a, View b) noexcept {
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0U; i < a.size(); ++i)
        if (a[i] != b[i])
            return false;
    return true;
}
inline std::uint32_t crc(View data) noexcept {
    // Nibble-sized recurrence generated from the reflected polynomial.
    std::array<std::uint32_t, 16> table{};
    for (std::uint32_t j = 0U; j < 16U; ++j) {
        auto v = j;
        for (unsigned i = 0U; i < 4U; ++i)
            v = (v >> 1U) ^ ((v & 1U) != 0U ? UINT32_C(0x82f63b78) : 0U);
        table[j] = v;
    }
    std::uint32_t a = UINT32_MAX;
    for (auto v : data) {
        a ^= v;
        a = (a >> 4U) ^ table[a & 15U];
        a = (a >> 4U) ^ table[a & 15U];
    }
    return ~a;
}
inline std::uint32_t field(View a, std::size_t off) {
    need(off <= a.size() && a.size() - off >= 4U, "LE32");
    std::uint32_t v = 0U;
    for (unsigned j = 4U; j > 0U; --j)
        v = (v << 8U) | a[off + j - 1U];
    return v;
}
inline void write(Bytes& v, std::size_t off, std::uint32_t x) {
    need(off <= v.size() && v.size() - off >= 4U, "LE32");
    for (unsigned j = 0U; j < 4U; ++j) {
        v[off + j] = static_cast<std::uint8_t>(x & 255U);
        x >>= 8U;
    }
}
}  // namespace detail
inline Raw encode_raw(View source, std::uint32_t lag, std::uint32_t capacity, const std::atomic_bool* stop = nullptr) {
    need(!source.empty() && source.size() <= max_n && known(lag), "ENC_GEOMETRY");
    const auto limit = static_cast<std::uint32_t>(source.size() * 80U + 34U);
    need(capacity <= detail::ceilbyte(limit) &&
             static_cast<std::size_t>(capacity) + max_model + 4096U <= operation_budget,
         "ENC_GEOMETRY");
    check_cancel(stop);
    detail::Packed model(lag);
    Bytes bytes(capacity, 0U);
    need(bytes.capacity() == capacity, "SINK_CAPACITY");
    std::uint32_t bits = 0U, pending = 0U;
    std::uint64_t low = 0U, high = total;
    auto emit = [&](bool bit) {
        need(bits < limit, "BIT_CAP");
        if (bit && bits / 8U < bytes.size())
            bytes[bits / 8U] |= static_cast<std::uint8_t>(128U >> (bits % 8U));
        ++bits;
    };
    auto follow = [&](bool bit) {
        emit(bit);
        const auto n = pending;
        pending = 0U;
        for (std::uint32_t i = 0U; i < n; ++i)
            emit(!bit);
    };
    for (std::size_t p = 0U; p < source.size(); ++p) {
        check_cancel(stop);
        std::uint32_t prefix = 1U;
        for (std::uint32_t mask = 128U; mask != 0U; mask >>= 1U) {
            auto offsets = model.find(source, p, prefix);
            const auto f = model.frequency(offsets);
            const bool bit = (source[p] & mask) != 0U;
            const auto mid = low + ((high - low) * f >> 8U);
            need(low < mid && mid < high, "ENC_SPLIT");
            if (bit)
                low = mid;
            else
                high = mid;
            model.observe(offsets, bit);
            prefix = 2U * prefix + (bit ? 1U : 0U);
            unsigned trips = 0U;
            while (true) {
                std::size_t kind = 0U;
                std::uint64_t offset = 0U;
                if (high <= half)
                    follow(false);
                else if (low >= half) {
                    kind = 1U;
                    offset = half;
                    follow(true);
                } else if (low >= quarter && high <= three_quarters) {
                    kind = 2U;
                    offset = quarter;
                    need(pending < limit, "PENDING");
                    ++pending;
                    model.stats.pendingHigh = std::max(model.stats.pendingHigh, pending);
                } else
                    break;
                need(++trips <= 10U, "ENC_RENORM");
                ++model.stats.renorm[kind];
                low = (low - offset) * 2U;
                high = (high - offset) * 2U;
                need(low < high && high <= total, "ENC_INTERVAL");
            }
            need(high - low > quarter, "ENC_NORMALIZED");
        }
        need(prefix == source[p] + 256U, "ENC_PREFIX");
    }
    need(pending < limit, "PENDING");
    ++pending;
    model.stats.pendingHigh = std::max(model.stats.pendingHigh, pending);
    follow(low >= quarter);
    for (unsigned j = 0U; j < 32U; ++j)
        emit(false);
    need(bits == model.stats.renorm[0] + model.stats.renorm[1] + model.stats.renorm[2] + 34U && pending == 0U &&
             model.stats.decisions == 8U * source.size(),
         "ENC_FINAL");
    const auto extent = detail::ceilbyte(bits);
    const bool kept = extent <= bytes.size();
    if (kept)
        bytes.resize(extent);
    else
        Bytes{}.swap(bytes);
    return {lag, bits, extent, std::move(bytes), kept, model.stats};
}
inline Decode decode_raw(View packet, std::uint32_t bits, std::uint32_t n, std::uint32_t lag,
                         const std::atomic_bool* stop = nullptr) {
    need(n > 0U && n <= max_n && known(lag) && bits >= 34U && bits <= 80U * n + 34U &&
             packet.size() == detail::ceilbyte(bits),
         "DEC_GEOMETRY");
    check_cancel(stop);
    detail::Packed model(lag);
    Bytes out(n, 0U);
    need(out.capacity() == n, "OUTPUT_CAPACITY");
    std::uint32_t read = 0U, pending = 0U;
    std::uint64_t low = 0U, high = total, code = 0U;
    auto fetch = [&]() {
        need(read < bits, "DEC_BIT_EOF");
        return detail::getbit(packet, read++);
    };
    for (unsigned i = 0U; i < 32U; ++i)
        code = (code << 1U) | fetch();
    for (std::size_t p = 0U; p < n; ++p) {
        check_cancel(stop);
        std::uint32_t prefix = 1U;
        for (unsigned j = 0U; j < 8U; ++j) {
            const auto positions = model.find(out, p, prefix);
            const auto f = model.frequency(positions);
            const auto middle = low + ((high - low) * f >> 8U);
            need(low < middle && middle < high && code >= low && code < high, "DEC_SPLIT");
            const bool bit = code >= middle;
            if (bit)
                low = middle;
            else
                high = middle;
            model.observe(positions, bit);
            prefix = 2U * prefix + (bit ? 1U : 0U);
            unsigned trips = 0U;
            for (;;) {
                std::size_t kind = 0U;
                std::uint64_t offset = 0U;
                if (high <= half)
                    pending = 0U;
                else if (low >= half) {
                    kind = 1U;
                    offset = half;
                    pending = 0U;
                } else if (low >= quarter && high <= three_quarters) {
                    kind = 2U;
                    offset = quarter;
                    need(pending < bits, "PENDING");
                    ++pending;
                    model.stats.pendingHigh = std::max(model.stats.pendingHigh, pending);
                } else
                    break;
                need(++trips <= 10U && code >= offset, "DEC_RENORM");
                ++model.stats.renorm[kind];
                low = 2U * (low - offset);
                high = 2U * (high - offset);
                code = 2U * (code - offset) + fetch();
                need(low <= code && code < high && high <= total, "DEC_INTERVAL");
            }
            need(high - low > quarter, "DEC_NORMALIZED");
        }
        out[p] = static_cast<std::uint8_t>(prefix - 256U);
    }
    need(pending < bits, "PENDING");
    ++pending;
    model.stats.pendingHigh = std::max(model.stats.pendingHigh, pending);
    need(read == 32U + model.stats.renorm[0] + model.stats.renorm[1] + model.stats.renorm[2] && read + 2U == bits &&
             model.stats.decisions == 8U * n,
         "DEC_FINAL");
    return {std::move(out), model.stats, read};
}
inline Bytes pack(View source, const Raw& raw) {
    // Separate fixture admission; no claim that a supplied Raw was produced
    // by this oracle. Validate before size addition, allocation or any copy.
    const auto n = source.size();
    need(n >= 1U && n <= 65536U, "FRAME_GEOMETRY");
    need(known(raw.lag), "FRAME_PROFILE");
    need((n < 4096U ? n : 4096U) >= static_cast<std::size_t>(raw.lag) + 256U && raw.bits >= 34U &&
             raw.bits <= 80U * n + 34U && raw.bytes == detail::ceilbyte(raw.bits) && raw.payload.size() == raw.bytes,
         "FRAME_GEOMETRY");
    need(raw.retained && n > 44U && raw.bytes < n - 44U, "FRAME_STRICT");
    for (auto bit = raw.bits - 32U; bit < raw.bits; ++bit)
        need(detail::getbit(raw.payload, bit) == 0U, "FRAME_SUFFIX");
    for (auto bit = raw.bits; bit < raw.bytes * 8U; ++bit)
        need(detail::getbit(raw.payload, bit) == 0U, "FRAME_PAD");
    Bytes out(static_cast<std::size_t>(raw.bytes) + 44U, 0U);
    need(out.capacity() == out.size(), "FRAME_CAPACITY");
    constexpr std::array<std::uint8_t, 8> signature{70, 90, 84, 50, 49, 76, 67, 49};
    for (std::size_t i = 0U; i < 8U; ++i)
        out[i] = signature[i];
    detail::write(out, 8U, 1U);
    detail::write(out, 12U, raw.lag);
    detail::write(out, 16U, static_cast<std::uint32_t>(source.size()));
    detail::write(out, 20U, raw.bytes);
    detail::write(out, 24U, raw.bits);
    detail::write(out, 28U, detail::crc(source));
    detail::write(out, 32U, 1U);
    for (std::size_t i = 0U; i < raw.payload.size(); ++i)
        out[40U + i] = raw.payload[i];
    detail::write(out, out.size() - 4U, detail::crc(View{out}.first(out.size() - 4U)));
    return out;
}
inline Decode cold_frame(View wire, std::size_t quota, const std::atomic_bool* stop = nullptr) {
    constexpr std::array<std::uint8_t, 8> signature{70, 90, 84, 50, 49, 76, 67, 49};
    need(wire.size() >= 49U && wire.size() < 65536U && detail::same(wire.first(8U), signature), "FRAME_MARKER");
    const auto version = detail::field(wire, 8U), lag = detail::field(wire, 12U), n = detail::field(wire, 16U);
    const auto P = detail::field(wire, 20U), K = detail::field(wire, 24U), src_crc = detail::field(wire, 28U);
    need(version == 1U && detail::field(wire, 32U) == 1U && detail::field(wire, 36U) == 0U && known(lag),
         "FRAME_PROFILE");
    need(n >= 1U && n <= 65536U && (n < 4096U ? n : 4096U) >= 256U + lag && K >= 34U && K <= 80U * n + 34U &&
             P == detail::ceilbyte(K) && wire.size() == 44U + P && wire.size() < n,
         "FRAME_GEOMETRY");
    need(detail::crc(wire.first(wire.size() - 4U)) == detail::field(wire, wire.size() - 4U), "FRAME_CRC");
    auto payload = wire.subspan(40U, P);
    for (auto i = K - 32U; i < K; ++i)
        need(detail::getbit(payload, i) == 0U, "FRAME_SUFFIX");
    for (auto i = K; i < P * 8U; ++i)
        need(detail::getbit(payload, i) == 0U, "FRAME_PAD");
    need(quota >= operation_budget, "QUOTA");
    check_cancel(stop);
    auto decoded = oracle::decode_raw(payload, K, n, lag, stop);
    need(detail::crc(decoded.source) == src_crc, "SOURCE_CRC");
    {
        const auto raw = oracle::encode_raw(decoded.source, lag, P, stop);
        need(raw.retained && raw.bits == K && raw.bytes == P && detail::same(raw.payload, payload) &&
                 raw.work == decoded.work,
             "FRAME_CANONICAL");
    }
    const auto sel = oracle::probe(decoded.source, stop).selected;
    bool found = false;
    for (std::size_t i = 0U; i < sel.count; ++i)
        found = found || sel.lag[i] == lag;
    need(found, "FRAME_PROBE");
    check_cancel(stop);
    return decoded;
}
inline Offer compare(View source, std::uint32_t priorComplete, std::size_t quota,
                     const std::atomic_bool* stop = nullptr) {
    need(!source.empty() && source.size() <= 65536U && priorComplete >= 65U && priorComplete <= source.size() + 64U,
         "INCUMBENT");
    need(quota >= operation_budget, "QUOTA");
    check_cancel(stop);
    Offer out{};
    out.selectedComplete = priorComplete;
    out.screen = oracle::probe(source, stop);
    out.count = out.screen.selected.count;
    const auto cap = priorComplete > 109U ? priorComplete - 109U : 0U;
    for (std::size_t i = 0U; i < out.count; ++i) {
        const auto raw = oracle::encode_raw(source, out.screen.selected.lag[i], cap, stop);
        auto& row = out.rows[i];
        row = {raw.lag, raw.bits, raw.bytes, raw.bytes + 44U, raw.bytes + 108U, false, raw.work};
        row.offered = row.body < source.size() && row.complete < priorComplete;
        need(row.offered == raw.retained, "STRICT_SINK");
        if (!row.offered)
            continue;
        auto frame = oracle::pack(source, raw);
        const auto cold = oracle::cold_frame(frame, quota, stop);
        need(detail::same(cold.source, source) && cold.work == raw.work, "FRAME_COLD");
        if (row.complete < out.selectedComplete) {
            out.selectedComplete = row.complete;
            out.wire = std::move(frame);
        }
    }
    check_cancel(stop);
    return out;
}
}  // namespace flitz::research::lag_context::oracle
