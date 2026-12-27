// Original standalone synthetic reference; no corpus, carrier or device.
#include "origin_motif.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace om = flitz::research::origin_motif;
using om::Bytes;
using om::Fault;
using om::Roots;
using om::View;
using U32 = std::vector<std::uint32_t>;
constexpr om::Admission full{om::kNamed, om::kMax, om::kRow};

void require(bool ok, const char* phase) {
    if (!ok)
        throw std::runtime_error(phase);
}
struct Case {
    const char* name;
    U32 runs, distances, lengths;
    Bytes literals;
    std::size_t n{}, bits{}, motif{}, matched{};
    std::array<std::size_t, 3U> modes{};
};
[[nodiscard]] Bytes seq(std::size_t n) {
    Bytes out(n);
    for (std::size_t i = 0U; i < n; ++i)
        out[i] = static_cast<std::byte>((i * 29U + i / 17U) & 255U);
    return out;
}
[[nodiscard]] Bytes literal(std::initializer_list<unsigned> in) {
    Bytes out;
    for (auto v : in)
        out.push_back(static_cast<std::byte>(v));
    return out;
}
[[nodiscard]] Bytes raw_plane(const U32& values, std::uint32_t bias) {
    Bytes out(2U * values.size());
    for (std::size_t i = 0U; i < values.size(); ++i) {
        const auto v = values[i] - bias;
        out[i] = static_cast<std::byte>(v & 255U);
        out[i + values.size()] = static_cast<std::byte>(v >> 8U);
    }
    return out;
}
struct Raw {
    Bytes source, control, distance, length, literal_lane;
    Roots roots;
    [[nodiscard]] om::RawLanes lanes() const {
        return {control, distance, length, literal_lane};
    }
};
[[nodiscard]] Raw independent_raw(const Case& k) {
    Raw raw{};
    raw.literal_lane = k.literals;
    raw.distance = raw_plane(k.distances, 1U);
    raw.length = raw_plane(k.lengths, 4U);
    Roots parents(k.n), rank(k.n, 65536U);
    std::size_t p = 0U, lit = 0U;
    for (std::size_t i = 0U; i < k.runs.size(); ++i) {
        auto n = k.runs[i];
        do {
            const auto part = n & 127U;
            n >>= 7U;
            raw.control.push_back(static_cast<std::byte>(part + (n != 0U ? 128U : 0U)));
        } while (n != 0U);
        for (std::size_t j = 0U; j < k.runs[i]; ++j) {
            require(lit < k.literals.size() && p < k.n, "ORACLE_LITERAL");
            raw.source.push_back(k.literals[lit]);
            rank[p] = static_cast<std::uint32_t>(lit++);
            parents[p] = static_cast<std::uint32_t>(p);
            ++p;
        }
        if (i == k.lengths.size())
            break;
        const auto d = static_cast<std::size_t>(k.distances[i]);
        const auto len = static_cast<std::size_t>(k.lengths[i]);
        require(d != 0U && d <= p && len >= 4U && len <= k.n - p, "ORACLE_MATCH");
        for (std::size_t j = 0U; j < len; ++j) {
            raw.source.push_back(raw.source[p + j - d]);
            parents[p + j] = static_cast<std::uint32_t>(p + j - d);
        }
        p += len;
    }
    require(p == k.n && lit == k.literals.size(), "ORACLE_COVERAGE");
    // Independently resolve backward parent forest by pointer doubling, not
    // the candidate's one-pass literal-rank induction.
    Roots ancestor = parents, next(k.n);
    for (std::size_t round = 0U; round < 16U; ++round) {
        for (std::size_t i = 0U; i < k.n; ++i)
            next[i] = ancestor[ancestor[i]];
        ancestor.swap(next);
    }
    raw.roots.resize(k.n);
    for (std::size_t i = 0U; i < k.n; ++i) {
        require(parents[ancestor[i]] == ancestor[i] && rank[ancestor[i]] < lit, "ORACLE_ROOT");
        raw.roots[i] = rank[ancestor[i]];
        require(raw.source[i] == raw.literal_lane[raw.roots[i]], "ORACLE_ROOT_VALUE");
    }
    return raw;
}
[[nodiscard]] std::size_t width(std::size_t x) {
    std::size_t n = 0U;
    while (x != 0U) {
        x /= 2U;
        ++n;
    }
    return n;
}
[[nodiscard]] std::size_t z_period(std::span<const std::uint32_t> seq0) {
    const auto n = seq0.size();
    std::vector<std::size_t> z(n);
    std::size_t left = 0U, right = 0U;
    for (std::size_t i = 1U; i < n; ++i) {
        if (i < right)
            z[i] = std::min(right - i, z[i - left]);
        while (i + z[i] < n && seq0[z[i]] == seq0[i + z[i]])
            ++z[i];
        if (i + z[i] > right) {
            left = i;
            right = i + z[i];
        }
    }
    for (std::size_t p = 1U; p < n; ++p)
        if (z[p] >= n - p)
            return p;
    return n;
}
[[nodiscard]] Bytes independent_wire(const Case& k, const Raw& raw) {
    std::vector<unsigned> bits;
    const auto put = [&](std::size_t v, std::size_t w) {
        require(v < (std::size_t{1U} << w), "ORACLE_BIT");
        for (std::size_t i = w; i != 0U; --i)
            bits.push_back(static_cast<unsigned>((v >> (i - 1U)) & 1U));
    };
    std::size_t p = 0U, lit = 0U, motifs = 0U, matched = 0U;
    std::array<std::size_t, 3U> modes{};
    for (std::size_t i = 0U; i < k.lengths.size(); ++i) {
        p += k.runs[i];
        lit += k.runs[i];
        const auto len = static_cast<std::size_t>(k.lengths[i]);
        const auto s = std::span<const std::uint32_t>(raw.roots).subspan(p, len);
        const auto m = z_period(s);
        bool ascending = true;
        for (std::size_t j = 0U; j < m; ++j) {
            require(s[j] < lit, "ORACLE_RANK");
            ascending = ascending && s[j] == s[0] + static_cast<std::uint32_t>(j);
        }
        const auto kind = m == 1U ? 0U : ascending ? 1U : 2U;
        put(kind, 2U);
        if (kind != 0U)
            put(m - 1U, width(len - 1U));
        for (std::size_t j = 0U; j < (kind == 2U ? m : 1U); ++j)
            put(s[j], width(lit - 1U));
        ++modes[kind];
        motifs += m;
        matched += len;
        p += len;
    }
    require(bits.size() == k.bits && motifs == k.motif && matched == k.matched && modes == k.modes, "ORACLE_KAT");
    Bytes out((bits.size() + 7U) / 8U);
    for (std::size_t i = 0U; i < bits.size(); ++i)
        if (bits[i] != 0U)
            out[i / 8U] |= static_cast<std::byte>(std::size_t{1U} << (7U - i % 8U));
    return out;
}
[[nodiscard]] std::vector<Case> fixtures() {
    std::vector<Case> out;
    out.push_back({"LITERAL_ONLY", {17}, {}, {}, seq(17), 17, 0, 0, 0, {0, 0, 0}});
    out.push_back({"CONSTANT", {1, 0}, {1}, {64}, literal({65}), 65, 2, 1, 64, {1, 0, 0}});
    out.push_back({"CONTIG_PARTIAL", {4, 0}, {4}, {37}, literal({1, 2, 3, 4}), 41, 10, 4, 37, {0, 1, 0}});
    out.push_back(
        {"NONCONTIG_CHAIN", {4, 0, 0, 0}, {2, 5, 6}, {4, 6, 23}, literal({10, 20, 30, 40}), 37, 40, 13, 33, {0, 1, 2}});
    out.push_back({"RANK_WIDTH_EDGE", {256, 1, 0}, {256, 200}, {48, 77}, seq(257), 382, 34, 125, 125, {0, 2, 0}});
    Case max{"MAX_COUNT", U32(16384U), U32(16383U, 1U), U32(16383U, 4U), literal({65, 1, 2, 3}),
             65536,       32766,       16383,           65532,           {16383, 0, 0}};
    max.runs.front() = 1U;
    max.runs.back() = 3U;
    out.push_back(std::move(max));
    out.push_back({"MAX_MATCH", {1, 0}, {1}, {65535}, literal({123}), 65536, 2, 1, 65535, {1, 0, 0}});
    Case chain{"LONG_ORIGIN_CHAIN", U32(121U), U32(120U), U32(120U), seq(32), 2316, 1171, 185, 2284, {115, 1, 4}};
    chain.runs.front() = 32U;
    for (std::uint32_t i = 0U; i < 120U; ++i) {
        chain.distances[i] = 1U + ((i * 37U + 7U) % 32U);
        chain.lengths[i] = 4U + ((i * 13U) % 31U);
    }
    out.push_back(std::move(chain));
    return out;
}
template <class F> void refusal(F&& action, Fault expected, std::size_t& count) {
    try {
        action();
    } catch (const om::Refusal& e) {
        require(e.why() == expected, "REFUSAL_KIND");
        ++count;
        return;
    }
    throw std::runtime_error("MISSING_REFUSAL");
}
void directed(std::size_t& count) {
    const Case k{"THREE", {3, 0}, {1}, {4}, literal({11, 22, 33}), 7, 4, 1, 4, {1, 0, 0}};
    const auto raw = independent_raw(k);
    const auto lanes = raw.lanes();
    const auto good = om::encode(raw.source, 1U, lanes, full);
    require(good.row == literal({0x20}) && good.work.bits == 4U, "DIRECTED_GOOD");
    refusal([&] { (void)om::encode(raw.source, 1U, lanes, {om::kNamed - 1U, om::kMax, om::kRow}); }, Fault::budget,
            count);
    refusal([&] { (void)om::encode(raw.source, 1U, lanes, {om::kNamed, 6U, om::kRow}); }, Fault::budget, count);
    refusal([&] { (void)om::encode(raw.source, 1U, lanes, {om::kNamed, om::kMax, 0U}); }, Fault::budget, count);
    refusal([&] { (void)om::encode({}, 1U, lanes, full); }, Fault::geometry, count);
    auto wrong = raw.source;
    wrong.back() ^= std::byte{1U};
    refusal([&] { (void)om::encode(wrong, 1U, lanes, full); }, Fault::source, count);
    auto distance = literal({255, 0});
    refusal([&] { (void)om::encode(raw.source, 1U, {raw.control, distance, raw.length, raw.literal_lane}, full); },
            Fault::coverage, count);
    refusal([&] { (void)om::encode(raw.source, 1U, {raw.control, {}, raw.length, raw.literal_lane}, full); },
            Fault::geometry, count);
    auto malformed = literal({0x83, 0, 0});
    refusal([&] { (void)om::encode(raw.source, 1U, {malformed, raw.distance, raw.length, raw.literal_lane}, full); },
            Fault::control, count);
    const auto decode = [&](View row, std::size_t bits) {
        return om::decode(k.n, 1U, raw.control, raw.length, raw.literal_lane, row, bits, full);
    };
    refusal([&] { (void)decode(literal({0, 0}), 4U); }, Fault::tail, count);
    refusal([&] { (void)decode(literal({1}), 4U); }, Fault::tail, count);
    refusal([&] { (void)decode(literal({0xC0}), 2U); }, Fault::tag, count);
    refusal([&] { (void)decode(literal({0x40}), 4U); }, Fault::tag, count);
    refusal([&] { (void)decode(literal({0x30}), 4U); }, Fault::coverage, count);
    refusal([&] { (void)decode(literal({0x91}), 8U); }, Fault::canonical, count);
    refusal([&] { (void)decode(literal({0x90}), 8U); }, Fault::canonical, count);
    refusal([&] { (void)decode(literal({0x20}), 5U); }, Fault::coverage, count);
    refusal([&] { (void)decode(literal({0}), 1U); }, Fault::tail, count);
    auto longer = raw.length;
    longer[0] = std::byte{4U};
    refusal([&] { (void)om::decode(k.n, 1U, raw.control, longer, raw.literal_lane, good.row, 4U, full); },
            Fault::coverage, count);
    refusal(
        [&] {
            (void)om::decode(k.n, 1U, raw.control, raw.length, raw.literal_lane, good.row, 4U,
                             {om::kNamed, om::kMax, 0U});
        },
        Fault::tail, count);
    const Case q{"PARTIAL", {4, 0}, {4}, {37}, literal({1, 2, 3, 4}), 41, 10, 4, 37, {0, 1, 0}};
    const auto pr = independent_raw(q);
    refusal([&] { (void)om::decode(q.n, 1U, pr.control, pr.length, pr.literal_lane, literal({0x7F}), 8U, full); },
            Fault::tag, count);
    const auto altered = decode(literal({0}), 4U);
    require(altered.source == literal({11, 22, 33, 11, 11, 11, 11}) && altered.source != raw.source &&
                altered.origins.back() == 0U,
            "VALID_ALTERED");
}
}  // namespace

int main() {
    try {
        const auto cases = fixtures();
        std::size_t tested = 0U, refused = 0U;
        for (const auto& k : cases) {
            const auto raw = independent_raw(k);
            const auto expected = independent_wire(k, raw);
            const auto packed = om::encode(raw.source, k.lengths.size(), raw.lanes(), full);
            require(packed.row == expected && packed.origins == raw.roots && packed.work.bits == k.bits &&
                        packed.work.matched == k.matched && packed.work.motif == k.motif &&
                        packed.work.modes == k.modes,
                    "PRIMARY_PARITY");
            const auto restored = om::decode(k.n, k.lengths.size(), raw.control, raw.length, raw.literal_lane,
                                             packed.row, packed.work.bits, full);
            require(restored.source == raw.source && restored.origins == raw.roots && restored.work == packed.work,
                    "COLD_PARITY");
            if (std::string_view(k.name) == "MAX_COUNT")
                require(packed.row.size() == 4096U &&
                            std::ranges::all_of(packed.row, [](auto byte) { return byte == std::byte{0}; }),
                        "MAX_COUNT_WIRE");
            ++tested;
        }
        directed(refused);
        require(tested == 8U && refused == 20U, "TOTAL");
        std::printf("RAM_ORIGIN_MOTIF_R1 PASS kat=%zu refused=%zu max_count=16383 max_n=65536 max_bits=1343488 "
                    "named=1024000 cold_bytes=YES cold_roots=YES independent=YES corpus=NO device=NO\n",
                    tested, refused);
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "RAM_ORIGIN_MOTIF_R1 HOLD %s\n", e.what());
        return 2;
    }
}
