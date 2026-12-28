// Original directed exact suffix/LCP proof controls, fixed neutral identities.
// No source corpus, runtime default, codec or performance measurement.
#include "owned_suffix_proof_test_helper.hpp"
#include "owned_v2_sha256.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
namespace p = flitz::research::owned_phrase;
namespace s = p::suffix_proof;
namespace d = flitz::research::app_owned_v2::digest;
using p::Byte;
using p::Bytes;
using p::View;
using GraphRows = std::vector<p::Match>;
std::size_t checks = 0U;
void check(bool good) {
    ++checks;
    if (!good)
        throw std::runtime_error("suffix proof directed mismatch");
}
enum class Family { zero, period17, iid, tail, motif };
struct Fixture {
    std::size_t n;
    Family family;
    std::string_view sha;
    std::uint64_t pairs, passes, scatter, rank_pairs, count_work, compared, build_reads, queries, query_reads;
    std::size_t named;
};
constexpr std::array<Fixture, 12U> fixtures{{
    {1U, Family::iid, "68aa2e2ee5dff96e3355e6c7ee373e3d6a4e17f75f9518d843709c0c9bc3e3d4", 1ULL, 0ULL, 0ULL, 0ULL, 0ULL,
     0ULL, 0ULL, 0ULL, 0ULL, 5140U},
    {4U, Family::zero, "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119", 7ULL, 2ULL, 16ULL, 6ULL,
     1056ULL, 3ULL, 4ULL, 7ULL, 9ULL, 5188U},
    {17U, Family::period17, "3e5718fea51a8f3f5baca61c77afab473c1810f8b9db330273b4011ce92c787e", 33ULL, 1ULL, 34ULL,
     16ULL, 1062ULL, 16ULL, 19ULL, 32ULL, 113ULL, 5396U},
    {255U, Family::iid, "0886199d1960afc7f9c0c83f30b947d9ea46c4297a9b35b31b7fb6099103d99a", 747ULL, 1ULL, 510ULL,
     254ULL, 1538ULL, 347ULL, 271ULL, 746ULL, 14189ULL, 9204U},
    {256U, Family::motif, "2156256510c59218217442cbaa3027357dce0f977f442359dd0c28ed9170eab1", 750ULL, 8ULL, 4096ULL,
     2040ULL, 9696ULL, 255ULL, 272ULL, 750ULL, 14839ULL, 9220U},
    {257U, Family::tail, "f711ad28d70014fdfdd08a2cf1eabc26b9a4f21c1a4f0c8951fa640f38aa3098", 753ULL, 8ULL, 4112ULL,
     2048ULL, 6212ULL, 511ULL, 276ULL, 752ULL, 9025ULL, 9240U},
    {4097U, Family::motif, "3c92c56fe1a5074e9f04a498b43066ef8cf6a5657d5715e08835a224bbad3ce1", 12273ULL, 12ULL,
     98328ULL, 49152ULL, 121320ULL, 4096ULL, 4373ULL, 12272ULL, 424481ULL, 86040U},
    {65535U, Family::tail, "b9386cc055dcc714869826d2c3ed6d10a3acfeb8268b752eac0dd842aa525101", 196587ULL, 16ULL,
     2097120ULL, 1048544ULL, 2360404ULL, 131067ULL, 69903ULL, 196586ULL, 4341366ULL, 1314800U},
    {65536U, Family::zero, "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31", 196590ULL, 16ULL,
     2097152ULL, 1048560ULL, 2360376ULL, 65535ULL, 69904ULL, 196590ULL, 4341242ULL, 1314820U},
    {65536U, Family::period17, "24d777f2f4b3fed439ae1dc17391b1eae65d8626e32d2364b8c6a12bd6fb7476", 196590ULL, 16ULL,
     2097152ULL, 1048560ULL, 2361336ULL, 65535ULL, 69904ULL, 196590ULL, 6195821ULL, 1314820U},
    {65536U, Family::iid, "653f5cec98c039706a34d4a6d36ac73eedd26cf31dd0daac69656ab776b3ed33", 196590ULL, 2ULL,
     262144ULL, 131070ULL, 429180ULL, 130813ULL, 69904ULL, 196590ULL, 9500372ULL, 1314820U},
    {65536U, Family::tail, "76b9c5685e9900f14f234add8ddc67f5d835d6bce14fd2c78096b8610009b569", 196590ULL, 16ULL,
     2097152ULL, 1048560ULL, 2360436ULL, 131069ULL, 69904ULL, 196590ULL, 4341392ULL, 1314820U},
}};
[[nodiscard]] Bytes source(std::size_t n, Family family) {
    Bytes value(n);
    std::uint32_t x = 0x9e3779b9U;
    for (std::size_t i = 0U; i < n; ++i) {
        switch (family) {
        case Family::zero:
            value[i] = Byte{0U};
            break;
        case Family::period17:
            value[i] = static_cast<Byte>(i % 17U);
            break;
        case Family::iid:
            x ^= x << 13U;
            x ^= x >> 17U;
            x ^= x << 5U;
            value[i] = static_cast<Byte>(x & 255U);
            break;
        case Family::tail:
            value[i] = static_cast<Byte>(i + 1U == n ? 1U : 0U);
            break;
        case Family::motif:
            value[i] = static_cast<Byte>((i % 127U * 37U) % 251U);
            break;
        }
    }
    return value;
}
[[nodiscard]] bool identity(View value, std::string_view expected) {
    const auto hash = d::sha256(value);
    if (!hash || expected.size() != 64U)
        return false;
    constexpr std::string_view hex = "0123456789abcdef";
    for (std::size_t i = 0U; i < hash->size(); ++i) {
        const auto x = std::to_integer<unsigned>((*hash)[i]);
        if (hex[x >> 4U] != expected[2U * i] || hex[x & 15U] != expected[2U * i + 1U])
            return false;
    }
    return true;
}
[[nodiscard]] std::size_t slow(View data, std::size_t i, std::size_t j) {
    std::size_t k = 0U;
    while (k < data.size() - i && k < data.size() - j && data[i + k] == data[j + k])
        ++k;
    return k;
}
[[nodiscard]] std::size_t oracle(View data, Family kind, std::size_t i, std::size_t j) {
    const auto n = data.size(), top = (std::max)(i, j);
    if (i == j)
        return n - top;
    if (kind == Family::zero)
        return n - top;
    if (kind == Family::period17)
        return i % 17U == j % 17U ? n - top : 0U;
    if (kind == Family::tail)
        return n - 1U - top;
    return slow(data, i, j);
}
[[nodiscard]] bool before(View data, std::size_t i, std::size_t j, std::size_t k) {
    if (k == data.size() - i)
        return k != data.size() - j;
    return k != data.size() - j && data[i + k] < data[j + k];
}
class Query final {
  public:
    Query(View data, s::Work& work)
        : base_(s::internals::adjacent(data, work)), minimum_(std::move(base_.adjacent), work), n_(data.size()) {}
    [[nodiscard]] std::size_t lcp(std::size_t i, std::size_t j, s::Work& work) const {
        if (i == j)
            return n_ - i;
        const auto a = base_.rank[i], b = base_.rank[j];
        return minimum_.query((std::min)(a, b), (std::max)(a, b), work);
    }
    [[nodiscard]] std::vector<std::size_t> order() const {
        std::vector<std::size_t> out(n_);
        for (std::size_t i = 0U; i < n_; ++i)
            out[base_.rank[i] - 1U] = i;
        return out;
    }

  private:
    s::internals::Base base_;
    s::internals::Minimum minimum_;
    std::size_t n_{};
};
struct Totals {
    std::uint64_t strings{}, exhaustive_checks{}, exhaustive_queries{}, fixed_queries{}, fixed_compared{};
};
void exhaustive(Totals& total) {
    for (std::size_t n = 1U; n <= 10U; ++n)
        for (std::size_t mask = 0U; mask < (std::size_t{1U} << n); ++mask) {
            Bytes data(n);
            for (std::size_t i = 0U; i < n; ++i)
                data[i] = static_cast<Byte>((mask >> i) & 1U);
            s::Work work{};
            const Query query(data, work);
            const auto ranks = query.order();
            for (std::size_t i = 1U; i < n; ++i) {
                const auto k = slow(data, ranks[i - 1U], ranks[i]);
                check(before(data, ranks[i - 1U], ranks[i], k));
                ++total.exhaustive_checks;
            }
            for (std::size_t i = 0U; i < n; ++i)
                for (std::size_t j = 0U; j < n; ++j) {
                    check(query.lcp(i, j, work) == slow(data, i, j));
                    ++total.exhaustive_checks;
                }
            ++total.strings;
            total.exhaustive_queries += work.queries;
        }
}
void fixed(const Fixture& f, Totals& total) {
    const auto data = source(f.n, f.family);
    check(identity(data, f.sha));
    s::Work work{};
    const Query query(data, work);
    const auto ranks = query.order();
    for (std::size_t i = 1U; i < f.n; ++i) {
        const auto a = ranks[i - 1U], b = ranks[i], k = oracle(data, f.family, a, b);
        check(before(data, a, b, k));
        // Adjacent LCP is additionally checked by a separate query and
        // excluded from the fixed pair-operation roster below.
        s::Work read{};
        check(query.lcp(a, b, read) == k);
    }
    std::uint64_t pairs = 0U;
    const auto compare = [&](std::size_t i, std::size_t j) {
        check(query.lcp(i, j, work) == oracle(data, f.family, i, j));
        ++pairs;
    };
    for (std::size_t i = 0U; i < f.n; ++i) {
        compare(i, (i * 17U + 3U) % f.n);
        if (i >= 1U)
            compare(i, i - 1U);
        if (i >= 17U)
            compare(i, i - 17U);
    }
    check(pairs == f.pairs && work.passes == f.passes && work.scatter == f.scatter && work.rank_pairs == f.rank_pairs &&
          work.count_work == f.count_work && work.lcp_compared == f.compared && work.hierarchy_reads == f.build_reads &&
          work.queries == f.queries && work.query_reads == f.query_reads && s::proof_named(f.n) == f.named);
    total.fixed_queries += work.queries;
    total.fixed_compared += work.lcp_compared;
}
void paired(View data, const GraphRows& rows, std::uint64_t cap, std::optional<p::Fault> expected,
            std::uint64_t logical = 0U) {
    std::optional<p::Fault> old_fault, new_fault;
    try {
        check(p::detail::verify(data, rows, cap) == logical && !expected);
    } catch (const p::Refusal& error) {
        old_fault = error.why();
    }
    try {
        check(s::verify(data, rows, cap).logical == logical && !expected);
    } catch (const p::Refusal& error) {
        new_fault = error.why();
    }
    check(old_fault == expected && new_fault == expected);
}
void controls() {
    const Bytes data{Byte{1U}, Byte{1U}, Byte{1U}, Byte{1U}, Byte{1U}, Byte{1U}, Byte{2U}, Byte{2U},
                     Byte{1U}, Byte{1U}, Byte{1U}, Byte{1U}, Byte{1U}, Byte{1U}, Byte{2U}, Byte{2U}};
    const Bytes overlap(5U, Byte{7U});
    GraphRows ov(5U);
    ov[1U] = {1U, 4U, 0U, 0U};
    paired(overlap, ov, 4U, {}, 4U);
    GraphRows good(data.size());
    good[8U] = {8U, 8U, 0U, 0U};
    paired(data, good, 8U, {}, 8U);
    paired(data, GraphRows(data.size()), 0U, {});
    paired({}, {}, 0U, p::Fault::graph_extent);
    paired(data, GraphRows(data.size() - 1U), p::verify_max, p::Fault::graph_extent);
    paired(data, good, p::verify_max + 1U, p::Fault::graph_budget);
    paired(data, good, 7U, p::Fault::graph_budget);
    struct Bad {
        std::size_t at;
        p::Match match;
        p::Fault fault;
    };
    constexpr std::array<Bad, 6U> bad{{{9U, {1U, 0U, 0U, 0U}, p::Fault::graph_unmatched},
                                       {8U, {0U, 8U, 0U, 0U}, p::Fault::graph_shape},
                                       {8U, {9U, 8U, 0U, 0U}, p::Fault::graph_shape},
                                       {8U, {8U, 3U, 0U, 0U}, p::Fault::graph_shape},
                                       {8U, {8U, 9U, 0U, 0U}, p::Fault::graph_shape},
                                       {8U, {7U, 8U, 0U, 0U}, p::Fault::graph_source}}};
    for (const auto& x : bad) {
        auto wrong = good;
        wrong[x.at] = x.match;
        paired(data, wrong, p::verify_max, x.fault);
    }
    auto wrong = good;
    wrong[4U] = {4U, 4U, 0U, 0U};
    wrong[15U] = {1U, 0U, 0U, 0U};
    paired(data, wrong, p::verify_max, p::Fault::graph_unmatched);
    wrong = good;
    wrong[8U] = {7U, 8U, 0U, 0U};
    paired(data, wrong, 7U, p::Fault::graph_budget);
}
}  // namespace
int main() {
    Totals total{};
    exhaustive(total);
    for (const auto& fixture : fixtures)
        fixed(fixture, total);
    controls();
    const auto zero = source(p::kMaxWindow, Family::zero);
    GraphRows graph(zero.size());
    for (std::size_t i = 1U; i + p::kMinMatch <= zero.size(); ++i)
        graph[i] = {1U, static_cast<std::uint16_t>(zero.size() - i), 0U, 0U};
    const auto maximum = s::verify(zero, graph, p::verify_max);
    check(maximum.logical == 2147450874ULL && maximum.work.named_bytes == s::max_proof_named);
    std::size_t smallest_slack = p::plan_named_max;
    for (std::size_t n = 1U; n <= p::kMaxWindow; ++n) {
        const auto old = 2U * p::detail::cell_count(n + 1U) * sizeof(p::detail::Cell) + 2U * n * sizeof(s::U32) +
                         (n / p::kMinMatch) * sizeof(p::Phrase) + 8192U;
        check(s::proof_named(n) <= old);
        smallest_slack = (std::min)(smallest_slack, old - s::proof_named(n));
    }
    check(smallest_slack == 3108U && total.strings == 2046U && total.exhaustive_checks == 186366U &&
          total.exhaustive_queries == 151544U && total.fixed_queries == 997505U && total.fixed_compared == 529247U);
    std::cout << "FLITZRAM_OWNED_SUFFIX_PROOF_DIRECTED PASS strings=" << total.strings
              << " exhaustive_checks=" << total.exhaustive_checks << " exhaustive_queries=" << total.exhaustive_queries
              << " fixed=12 fixed_queries=" << total.fixed_queries << " lcp_compared=" << total.fixed_compared
              << " max_logical=" << maximum.logical << " named=" << maximum.work.named_bytes
              << " slack=" << smallest_slack << " controls=15 checks=" << checks
              << " synthetic=YES speed=NO corpus=NO device=NO default=NO\n";
}
