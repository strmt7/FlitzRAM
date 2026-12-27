// Original LC versus the complete strongest earlier Plan, RP and RPL.
// New twelve source identities frozen before any metric. No natural data,
// product/default, carrier migration, device or timing.
#include "lc_full_plan_compare_reference.hpp"

namespace {
namespace ref = flitz::research::lc_full_plan_reference;
namespace lc = flitz::research::lag_context;
using ref::Bytes;
using ref::check;
using ref::compare;
using ref::FullRow;
using ref::joint_lc_named;
using ref::outer;
using ref::sha;
using ref::View;

struct Kat {
    std::size_t recipe, extent;
    std::uint32_t seed, lag;
    std::string_view id, source;
};
constexpr std::array<Kat, 12> kats{
    {{0U, 61441U, 0x874c19a1U, 0U, "IID_61K", "21f237620d5623e050e7a17d3650ad7aedadd1f11989481de8654c4a9028f15d"},
     {1U, 49157U, 0x6d2fbf17U, 0U, "ZERO_49K", "c143a71b1c97171cc7d69558f602be55435ec76eaf4f151c686a1de830d5ef89"},
     {2U, 65521U, 0xf37c281bU, 17U, "OFF_ROSTER_17",
      "316f6697a5f2a87b93a266066727bea0c4d7d18d8539d2ada5d7d372cac85715"},
     {3U, 53249U, 0x1e4f882dU, 24U, "STRIDE_24_DRIFT",
      "1dd86c30f03c37a2d4fec36ea8cc7d6f2cf067801183de1a41d3721c4e916122"},
     {4U, 65536U, 0xb9672d41U, 64U, "STRIDE_64_BIT_FLIP",
      "181269c3686d436d75480c45ff6987baa2c2ee0796194fe633612df285c63c47"},
     {5U, 65519U, 0x4ab3e95dU, 128U, "STRIDE_128_COMPLEMENT",
      "255bf1e93518887e29b9954a0a22a630b1918b5f8680aa568707a7317ba6a7ce"},
     {6U, 57347U, 0xd119c67fU, 256U, "STRIDE_256_FIELD_DRIFT",
      "5a68c54b0f78e9dc98139e08cc6e69150338965c62fabd143053a33793e51e2e"},
     {7U, 65536U, 0x752e81a3U, 1024U, "STRIDE_1024_LONG_RECORD",
      "b82d573342ebe61fec9ae0143b5e04f55213e6a1b92ed936e0485aca5d256e22"},
     {8U, 48001U, 0x9c46b2d5U, 0U, "MIXED_LENGTH_TAG_PAYLOAD",
      "a1e4c70581a107b98658cd0934b6f6d09d1181d35669793bd2f639ad84089686"},
     {9U, 65521U, 0x31c8e7f9U, 0U, "PHASE_SWITCH_8_96",
      "03e0affe32f3823a9fa9efca875475a7a1cf2388f983f63e2896c5da2b0d8d95"},
     {10U, 49157U, 0xe6579a21U, 0U, "LOCAL_TEXTLIKE_FIELDS",
      "2c89d4a7f82b102188033240e0d416ff6ac03b89a0256c6f50c98932a350b74c"},
     {11U, 193U, 0x5d1a84c7U, 0U, "TINY_193", "4c8a46fe23976a144d5cce2545aea124776553c5f3bcaefbcad419aac023d0c2"}}};
std::uint32_t advance(std::uint32_t& x) {
    x ^= x << 13U;
    x ^= x >> 17U;
    x ^= x << 5U;
    return x;
}
std::string hex4(std::uint32_t x) {
    constexpr std::string_view h = "0123456789abcdef";
    std::string s(4U, '0');
    for (std::size_t j = 4U; j > 0U; --j) {
        s[j - 1U] = h[x & 15U];
        x >>= 4U;
    }
    return s;
}
Bytes make(const Kat& k) {
    check(k.recipe < kats.size() && k.extent >= 1U && k.extent <= 65536U);
    Bytes out(k.extent);
    check(out.capacity() == out.size());
    auto state = k.seed;
    const auto n = out.size();
    auto next = [&]() { return advance(state); };
    auto put = [&](std::size_t p, std::uint32_t x) { out[p] = static_cast<std::byte>(x & 255U); };
    auto at = [&](std::size_t p) { return std::to_integer<std::uint32_t>(out[p]); };
    if (k.recipe == 0U) {
        for (std::size_t p = 0U; p < n; ++p)
            put(p, next());
        return out;
    }
    if (k.recipe == 1U)
        return out;
    if (k.recipe >= 2U && k.recipe <= 7U) {
        const auto lag = static_cast<std::size_t>(k.lag);
        check(lag >= 1U && lag <= 1024U);
        for (std::size_t p = 0U; p < n; ++p) {
            const auto u = next();
            if (p < lag) {
                put(p, u);
                continue;
            }
            const auto prior = at(p - lag);
            if (k.recipe == 2U)
                put(p, prior + 1U + (u & 3U));
            else if (k.recipe == 3U)
                put(p, (u & 7U) == 0U ? prior + 5U : prior + (u & 3U) - 1U);
            else if (k.recipe == 4U)
                put(p, (p % lag) % 5U == 0U ? prior : prior ^ (1U << (u & 7U)));
            else if (k.recipe == 5U)
                put(p, prior ^ 0xa5U ^ (u & 3U));
            else if (k.recipe == 6U)
                put(p, prior + static_cast<std::uint32_t>((p / lag + p % lag) & 3U) + (u & 1U));
            else
                put(p, (prior & 0xfcU) | (u & 3U));
        }
        return out;
    }
    if (k.recipe == 8U) {
        std::size_t pos = 0U;
        std::uint32_t row = 0U;
        while (pos < n) {
            const auto kind = next() & 7U, len = 13U + next() % 48U;
            const std::array<std::uint32_t, 4> marker{0xb3U, 0x6dU, kind, row & 255U};
            for (std::size_t j = 0U; j < len && pos < n; ++j, ++pos)
                put(pos, j < 4U ? marker[j] : next());
            ++row;
        }
        return out;
    }
    if (k.recipe == 9U) {
        const auto mid = n / 2U;
        for (std::size_t p = 0U; p < n; ++p) {
            const auto u = next();
            const auto start = p < mid ? 0U : mid;
            const auto lag = p < mid ? 8U : 96U;
            put(p, p - start < lag ? u : at(p - lag) ^ (1U << (u & 7U)));
        }
        return out;
    }
    if (k.recipe == 10U) {
        std::size_t pos = 0U;
        std::uint32_t row = 0U;
        constexpr std::array<std::string_view, 5> labels{"amber", "indigo", "quartz", "ion", "phase"};
        while (pos < n) {
            const auto u = next(), v = next();
            const auto line = std::string("cell=") + hex4(row & 65535U) +
                              ";kind=" + std::string(labels[u % labels.size()]) +
                              ";level=" + std::to_string(u & 1023U) + ";sample=" + hex4(v & 65535U) + ";\n";
            for (char c : line) {
                if (pos == n)
                    break;
                put(pos++, static_cast<unsigned char>(c));
            }
            ++row;
        }
        return out;
    }
    check(k.recipe == 11U);
    for (std::size_t p = 0U; p < n; ++p)
        put(p, p % 7U == 0U ? 0xe2U : next());
    return out;
}

// Same frozen comparator regression also witnesses the new synchronous body
// observation, without publishing any body or adding a new metric.
struct BodyWitness {
    std::size_t calls{};
};
void witness_body(void* opaque, const FullRow& row, View old_body, View next_body) {
    check(opaque != nullptr);
    auto& witness = *static_cast<BodyWitness*>(opaque);
    check(old_body.size() + outer == row.old && next_body.size() + outer == row.selected &&
          sha(old_body) == row.old_sha && sha(next_body) == row.new_sha);
    if (row.selected == row.old)
        check(row.selected_arm == row.incumbent_arm && std::ranges::equal(old_body, next_body));
    else
        check(row.selected_arm == 17U && next_body.size() < old_body.size());
    ++witness.calls;
}

void print_work(const lc::Work& w) {
    std::printf(" decisions=%u lookups=", w.decisions);
    for (auto x : w.lookups)
        std::printf("%u,", x);
    std::printf(" updates=");
    for (auto x : w.updates)
        std::printf("%u,", x);
    std::printf(" virtual=");
    for (auto x : w.virtual_counts)
        std::printf("%u,", x);
    std::printf(" rescale=");
    for (auto x : w.rescales)
        std::printf("%u,", x);
    std::printf(" renorm=");
    for (auto x : w.renorm)
        std::printf("%u,", x);
    std::printf(" pending=%u maxW=%u maxZ=%u minF0=%u maxF0=%u", w.pendingHigh, w.maxW, w.maxZ, w.minF0, w.maxF0);
}
}  // namespace
int main() {
    try {
        std::size_t logical = 0U, plan_total = 0U, rp_total = 0U, old_total = 0U, new_total = 0U, wins = 0U,
                    eligible = 0U;
        check(sha({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        // Verify all frozen bodies before any probe or comparative metric.
        for (const auto& k : kats) {
            const auto body = make(k);
            check(body.size() == k.extent && sha(body) == k.source);
            logical += body.size();
        }
        check(logical == 646178U);
        BodyWitness witness{};
        for (const auto& k : kats) {
            const auto body = make(k);
            check(sha(body) == k.source);
            const auto row = compare(body, {&witness, witness_body});
            const auto& p = row.prior;
            plan_total += p.plan_size;
            rp_total += p.old_size;
            old_total += row.old;
            new_total += row.selected;
            wins += static_cast<std::size_t>(row.selected < row.old);
            eligible += static_cast<std::size_t>((row.old - row.selected) * 100U >= 2U * row.old);
            std::printf("LC_FULL_ROW ordinal=%zu id=%.*s logical=%zu source=%s prices=", k.recipe + 1U,
                        static_cast<int>(k.id.size()), k.id.data(), body.size(), sha(body).c_str());
            for (auto value : p.prices)
                std::printf("%zu,", value);
            std::printf(" th=%zu plan_arm=%zu plan=%zu rp=%zu rp_model=%zu rp_old_arm=%zu rp_old=%zu rpl=%zu "
                        "rpl_mode=%zu literal=%zu ordinary=%zu alternate=%zu old_arm=%zu old=%zu new_arm=%zu new=%zu "
                        "plan_sha=%s rp_sha=%s old_sha=%s new_sha=%s probe_m=%u iterations=%u modes=%zu\n",
                        p.th_price, p.plan_arm, p.plan_size, p.rp_price, p.rp_model, p.old_arm, p.old_size, p.rpl_price,
                        p.mode, p.literal, p.ordinary_count, p.alternate_count, row.incumbent_arm, row.old,
                        row.selected_arm, row.selected, p.plan_sha.c_str(), p.incumbent_sha.c_str(),
                        row.old_sha.c_str(), row.new_sha.c_str(), row.screen.m, row.screen.iterations, row.count);
            for (const auto& x : row.screen.rows)
                std::printf("LC_PROBE ordinal=%zu lag=%u n=%u X=%u D=%u Y=%u B=%u cond=%u global=%u score=%d "
                            "eligible=%u skip=%u dense=%u\n",
                            k.recipe + 1U, x.lag, x.n, x.X, x.D, x.Y, x.B, x.cond, x.global, x.score,
                            x.eligible ? 1U : 0U, x.skip ? 1U : 0U, x.dense ? 1U : 0U);
            for (std::size_t i = 0U; i < row.count; ++i) {
                const auto& m = row.modes[i];
                const auto& x = m.price;
                std::printf("LC_MODE ordinal=%zu order=%zu lag=%u bits=%u payload=%u body=%u complete=%u offer=%u "
                            "payload_sha=%s wire_sha=%s",
                            k.recipe + 1U, i, x.lag, x.bits, x.payloadBytes, x.body, x.complete, x.offered ? 1U : 0U,
                            m.payload_sha.empty() ? "NONE" : m.payload_sha.c_str(),
                            m.wire_sha.empty() ? "NONE" : m.wire_sha.c_str());
                print_work(x.work);
                std::printf("\n");
            }
        }
        check(witness.calls == kats.size());
        check(plan_total >= rp_total && rp_total >= old_total && old_total >= new_total && old_total != 0U);
        const bool passed = eligible >= 3U && (old_total - new_total) * 100U >= 2U * old_total;
        std::printf("RAM_LC_FULL_PLAN_COMPARE_R1 PASS synthetic=12 logical=%zu prior_plan=%zu old_with_rp=%zu "
                    "old_with_rpl=%zu selected=%zu wins=%zu eligible2pct=%zu gate=%s cold=YES independent=YES "
                    "graph_retired=YES lc_named=%zu natural=NO device=NO\n",
                    logical, plan_total, rp_total, old_total, new_total, wins, eligible, passed ? "PASS" : "HOLD",
                    joint_lc_named);
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "RAM_LC_FULL_PLAN_COMPARE_R1 HOLD %s\n", e.what());
        return 2;
    }
}
