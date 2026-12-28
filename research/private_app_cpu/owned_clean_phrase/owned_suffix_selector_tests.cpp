// Original separate conditional exact suffix proof, directed preregistered source only.
// No device, runtime default, corpus or timing claim.
#include "owned_suffix_selector.hpp"
#include "owned_v2_sha256.hpp"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {
namespace p = flitz::research::owned_phrase;
namespace s = p::suffix_selector;
namespace d = flitz::research::app_owned_v2::digest;
using p::Byte;
using p::Bytes;
using p::View;
using s::Route;
using Rows = std::vector<p::Match>;
void check(bool good) {
    if (!good)
        throw std::runtime_error("conditional suffix proof directed mismatch");
}
// Test-only larger exact digest, same previously qualified original SHA
// recurrence. No change to public bounded digest or product ownership.
std::string hash(View input) {
    check(input.size() <= 8U * p::kMaxWindow);
    d::detail::Hash state{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                          0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    std::size_t pos = 0U;
    while (input.size() - pos >= 64U) {
        d::detail::sha_block(state, std::span<const Byte, 64U>{input.data() + pos, 64U});
        pos += 64U;
    }
    std::array<Byte, 128U> last{};
    const auto remain = input.size() - pos;
    std::ranges::copy(input.subspan(pos), last.begin());
    last[remain] = Byte{0x80U};
    const auto extent = remain <= 55U ? 64U : 128U;
    const auto bits = static_cast<std::uint64_t>(input.size()) * 8U;
    for (unsigned j = 0U; j < 8U; ++j)
        last[extent - 1U - j] = static_cast<Byte>((bits >> (8U * j)) & 255U);
    d::detail::sha_block(state, std::span<const Byte, 64U>{last.data(), 64U});
    if (extent == 128U)
        d::detail::sha_block(state, std::span<const Byte, 64U>{last.data() + 64U, 64U});
    constexpr std::string_view hex = "0123456789abcdef";
    std::string result;
    result.reserve(64U);
    for (auto x : state)
        for (unsigned j = 8U; j != 0U; --j)
            result.push_back(hex[(x >> (4U * (j - 1U))) & 15U]);
    return result;
}
void append16(Bytes& b, std::uint16_t x) {
    b.push_back(static_cast<Byte>(x & 255U));
    b.push_back(static_cast<Byte>(x >> 8U));
}
std::uint32_t step(std::uint32_t& x) {
    x ^= x << 13U;
    x ^= x >> 17U;
    x ^= x << 5U;
    return x;
}

enum class Family { zero, period, period257, mixed };
enum class Shape { dense, short_rows, sparse, prefix, empty, budget_refused, shape_refused, threshold };
struct Fixture {
    std::size_t n;
    Family family;
    Shape shape;
    std::size_t period, length;
    int delta;
    std::uint64_t cap, logical;
    std::size_t matched;
    std::uint64_t upper, loops;
    Route route;
    bool refused;
    p::Fault fault;
    std::string_view source_sha, graph_sha;
};
constexpr std::array<Fixture, 15U> fixtures{
    {{769U, Family::zero, Shape::dense, 1U, 0U, 0, 2147450880ULL, 295290ULL, 765U, 1548889ULL, 453190ULL, Route::direct,
      false, p::Fault::graph_work, "40c304d7194f12847904a6f6d3c98c3bd0eb72a46c219cac712e48ed42af2369",
      "824ecbc889357738c05b457984b8270d4827efdb164800071b9db7d8baeebdfd"},
     {3073U, Family::period, Shape::dense, 11U, 0U, 0, 2147450880ULL, 4689447ULL, 3059U, 7073749ULL, 1866029ULL,
      Route::suffix, false, p::Fault::graph_work, "af097980480d8b0145756fe95943cd82c6a7ff334314c5e46290371ca58a1ed7",
      "5d29675cadbc90c3d38a070ca19529e6c2df9e6ee985640762a471d1c65223bb"},
     {8193U, Family::zero, Shape::dense, 1U, 0U, 0, 2147450880ULL, 33558522ULL, 8189U, 22201777ULL, 7342686ULL,
      Route::suffix, false, p::Fault::graph_work, "b1fb0079828ab653919011a9f8cfdd3704387eb08e1dc971155b33c03e0da1ef",
      "cf8d377a5981038be80ae1ba68c7c596de47a2b79b3442975ce990c7db323b94"},
     {16385U, Family::period, Shape::short_rows, 19U, 64U, 0, 2147450880ULL, 1045402ULL, 16363U, 46759921ULL,
      14831826ULL, Route::direct, false, p::Fault::graph_work,
      "ee27fc18183aa6eb45c1ca39b5fa691869227c255b15392e4ca5075da6cf9581",
      "886fe9b9588bf33ed51df26e9f1a39834d10ece4def2700b34dde7240c30ae07"},
     {32767U, Family::zero, Shape::dense, 1U, 0U, 0, 2147450880ULL, 536821755ULL, 32763U, 93510835ULL, 29660803ULL,
      Route::suffix, false, p::Fault::graph_work, "65dd4ac834511120d81d123f3e01b8acf90c895e88ace62916581fc8e952a62a",
      "acbf087d5879059983dafb3a2354a800143490e609c7f59b16961d69db06fb44"},
     {65535U, Family::period257, Shape::dense, 257U, 0U, 0, 2147450880ULL, 2130641275ULL, 65275U, 196461211ULL,
      59912215ULL, Route::suffix, false, p::Fault::graph_work,
      "b30dacbf237bfa9fa93904dce19718e4de948571233048ccf1c9d6e9accfb460",
      "537dfeac0fa5d9d12fdfa4a26ca075158fe72d373e20d6f7d4a6d89fd765f181"},
     {65535U, Family::period, Shape::short_rows, 17U, 128U, 0, 2147450880ULL, 8378170ULL, 65515U, 196461211ULL,
      59912215ULL, Route::direct, false, p::Fault::graph_work,
      "d12b938656cb04de6525c4e04f556db0a1e412ded7b4ff01d1fee080b2522735",
      "67c09c80806caa5bc422d038a9b873a0f56702eed2d5b94497ecc4d9e5fb91bf"},
     {12289U, Family::period, Shape::sparse, 31U, 17U, 0, 2147450880ULL, 51ULL, 3U, 33301117ULL, 11013521ULL,
      Route::direct, false, p::Fault::graph_work, "c6cafe13ab71a2bb2023dd618f09f37d61e639300b9051e498802b61b5e5af00",
      "5bb7c0fb5a8cb0f5943e8df9d7b87fb1d3c1bfdf4686dd36462905b3cfedfcc0"},
     {24577U, Family::mixed, Shape::prefix, 1U, 0U, 0, 2147450880ULL, 8386554ULL, 4092U, 70138249ULL, 22247224ULL,
      Route::direct, false, p::Fault::graph_work, "0af70e253ec126a5c8275bc4d5016ec512db804efe6ae8e55a8610ae55955f60",
      "ba55880f7a84495ad1a6817f2f5c046da1f4a31051a9640837119b6e9d637764"},
     {4098U, Family::zero, Shape::empty, 1U, 0U, 0, 2147450880ULL, 0ULL, 0U, 10515010ULL, 3635860ULL, Route::direct,
      false, p::Fault::graph_work, "9f65dac5e3cdc605e2878452e9c4a76c31a9b49a8213c5b456804b123b97c1a1",
      "5ae64f6d7628a3b3a900494bf767de06418d00bbdf28c947a78ebe9def670494"},
     {10007U, Family::zero, Shape::budget_refused, 1U, 0U, 0, 50065014ULL, 0ULL, 0U, 0ULL, 0ULL, Route::direct, true,
      p::Fault::graph_budget, "16283258c6acf8ce37049cace8b8ffcfd106214be0f2497a67ac5428c6d94f69",
      "c54667fbf97d9546c3d9c2c83fe66d98b00a23d235412cd0e9fdd920538450d1"},
     {1025U, Family::zero, Shape::shape_refused, 1U, 0U, 0, 2147450880ULL, 0ULL, 0U, 0ULL, 0ULL, Route::direct, true,
      p::Fault::graph_shape, "c55b90509b8cb9bac53fbdddfc93d4e572685c509f1218423c43a5d6013bbd48",
      "43005b786710d3945b35a59ffd3497dba176937af494115f78edb606d6062b7e"},
     {8192U, Family::zero, Shape::threshold, 1U, 0U, -1, 2147450880ULL, 10509679ULL, 1404U, 21019360ULL, 7268048ULL,
      Route::direct, false, p::Fault::graph_work, "9f1dcbc35c350d6027f98be0f5c8b43b42ca52b7604459c0c42be3aa88913d47",
      "fbcf37986aa609f6c81c0795e1ad4688bc0e40c3dd605fc7de8947938dd5fc39"},
     {8192U, Family::zero, Shape::threshold, 1U, 0U, 0, 2147450880ULL, 10509680ULL, 1404U, 21019360ULL, 7268048ULL,
      Route::direct, false, p::Fault::graph_work, "9f1dcbc35c350d6027f98be0f5c8b43b42ca52b7604459c0c42be3aa88913d47",
      "c9951ce306892c3195ac8c517ca13d9dec07b4a6bc1d40f009bdfff0fc1a81ed"},
     {8192U, Family::zero, Shape::threshold, 1U, 0U, 1, 2147450880ULL, 10509681ULL, 1404U, 21019360ULL, 7268048ULL,
      Route::suffix, false, p::Fault::graph_work, "9f1dcbc35c350d6027f98be0f5c8b43b42ca52b7604459c0c42be3aa88913d47",
      "e7cacba07cc1a0b75207c662a5259ecbb7374999d284dcd33ddbb3423c1db2b9"}}};
struct Input {
    Bytes source;
    Rows rows;
    std::uint64_t cap{p::verify_max};
};
[[nodiscard]] Bytes make_source(const Fixture& f) {
    Bytes out(f.n);
    std::uint32_t x = 0x5ab4df91U;
    for (std::size_t i = 0U; i < f.n; ++i) {
        switch (f.family) {
        case Family::zero:
            break;
        case Family::mixed:
            if (i >= 4096U)
                out[i] = static_cast<Byte>(step(x) & 255U);
            break;
        case Family::period257:
            out[i] = static_cast<Byte>(((i % 257U) * 71U) % 251U);
            break;
        case Family::period:
            out[i] = static_cast<Byte>(((i % f.period) * 7U) & 255U);
            break;
        }
    }
    return out;
}
void set(Rows& rows, std::size_t i, std::size_t distance, std::size_t length) {
    check(i < rows.size() && distance <= 65535U && length <= 65535U);
    rows[i] = {static_cast<std::uint16_t>(distance), static_cast<std::uint16_t>(length), 0U, 0U};
}
[[nodiscard]] Input make(const Fixture& f) {
    Input v{make_source(f), Rows(f.n), p::verify_max};
    auto& rows = v.rows;
    const auto n = f.n;
    if (f.shape == Shape::threshold) {
        const auto half = s::bounded_cost(n).payload_touches / 2U;
        check(half <= p::verify_max && half > 1U);
        auto left = half;
        if (f.delta < 0)
            --left;
        else if (f.delta > 0)
            ++left;
        for (std::size_t i = 1U; i + p::kMinMatch <= n && left != 0U; ++i) {
            const auto limit = static_cast<std::uint64_t>(n - i);
            auto take = (std::min)(left, limit);
            if (left > take && left - take < p::kMinMatch)
                take -= p::kMinMatch - (left - take);
            check(take >= p::kMinMatch);
            set(rows, i, 1U, static_cast<std::size_t>(take));
            left -= take;
        }
        check(left == 0U);
    } else if (f.shape == Shape::sparse) {
        for (const auto i : std::array<std::size_t, 3U>{f.period, 3U * f.period, n - 32U})
            set(rows, i, f.period, (std::min)(f.length, n - i));
    } else if (f.shape == Shape::prefix) {
        for (std::size_t i = 1U; i + p::kMinMatch <= 4096U; ++i)
            set(rows, i, 1U, 4096U - i);
    } else if (f.shape != Shape::empty) {
        for (auto i = f.period; i + p::kMinMatch <= n; ++i)
            set(rows, i, f.period, f.shape == Shape::short_rows ? (std::min)(f.length, n - i) : n - i);
    }
    if (f.shape == Shape::shape_refused)
        set(rows, n - 1U, 1U, 4U);
    if (f.shape == Shape::budget_refused) {
        std::uint64_t sum = 0U;
        for (const auto& row : rows)
            sum += row.length;
        check(sum > 0U);
        v.cap = sum - 1U;
    }
    return v;
}
[[nodiscard]] Bytes row_wire(const Rows& rows) {
    Bytes out;
    out.reserve(8U * rows.size());
    for (const auto& row : rows) {
        append16(out, row.distance);
        append16(out, row.length);
        append16(out, row.candidates_examined);
        append16(out, row.bytes_compared);
    }
    return out;
}
template <class F> void refuse(p::Fault fault, F f) {
    bool refused = false;
    try {
        f();
    } catch (const p::Refusal& e) {
        refused = e.why() == fault;
    }
    check(refused);
}
[[nodiscard]] s::Bound independent_bound(std::size_t n0) {
    const auto n = static_cast<std::uint64_t>(n0);
    s::Bound r{};
    auto bits = n - 1U;
    while (bits != 0U) {
        bits /= 2U;
        ++r.passes;
    }
    r.slots = n >= 256U ? n + 1U : 257U;
    std::array<std::uint64_t, 6U> levels{};
    levels[0] = n;
    std::size_t used = 1U;
    while (levels[used - 1U] > 1U) {
        check(used < levels.size());
        const auto below = levels[used - 1U];
        levels[used] = below / 16U + (below % 16U != 0U ? 1U : 0U);
        ++used;
    }
    r.levels = used;
    for (std::size_t i = 0U; i < used; ++i)
        r.cells += levels[i];
    r.parents = r.cells - n;
    r.query_limit = 30U * r.levels + 1U;
    const auto per_stable_pass = 3U * r.slots + 5U * n + 6U * n;
    r.sorting = n + n + n + n + r.slots + n + n + r.passes * (2U * per_stable_pass + 8U * n) + 4U * n;
    r.adjacent = n + n + n + n;
    for (std::size_t i = 1U; i < used; ++i)
        r.tree += 2U * levels[i];
    r.tree += r.cells;
    r.queries = n * (2U + r.query_limit);
    r.words = r.sorting + r.adjacent + r.tree + r.queries;
    r.source_bytes = n + 8U * n;
    r.row_bytes = 8U * n;
    r.payload_touches = 4U * r.words + r.source_bytes + r.row_bytes;
    const std::uint64_t array_init = 4U * n + r.slots, outer = n + n;
    const auto pass_body = 4U * r.slots + 5U * n + 1U;
    r.loop_bodies = array_init + outer + r.passes * pass_body + 6U * n + 2U * r.parents + r.cells + r.levels + n +
                    n * r.query_limit * r.levels + 32U;
    return r;
}
void all_sizes() {
    std::uint64_t upper = 0U, loops = 0U;
    std::size_t named = 0U, slack = p::plan_named_max;
    for (std::size_t n = 1U; n <= p::kMaxWindow; ++n) {
        const auto a = s::bounded_cost(n), b = independent_bound(n);
        check(a == b && s::decide(n, 0U).route == Route::direct);
        const auto half = a.payload_touches / 2U;
        check(half < p::verify_max && s::decide(n, half).route == Route::direct &&
              s::decide(n, half + 1U).route == Route::suffix);
        const auto proof = p::suffix_proof::proof_named(n);
        const auto plan = 16U * p::detail::cell_count(n + 1U) + 8U * n + 12U * (n / 4U) + 8192U;
        check(proof <= plan);
        upper = (std::max)(upper, a.payload_touches);
        loops = (std::max)(loops, a.loop_bodies);
        named = (std::max)(named, proof);
        slack = (std::min)(slack, plan - proof);
    }
    check(upper == 196464208ULL && loops == 59913129ULL && named == 1314820U && slack == 3108U);
}
void analytic(const Fixture& f, const Input& v) {
    std::uint64_t logical = 0U;
    std::size_t matches = 0U;
    for (std::size_t i = 0U; i < f.n; ++i) {
        const auto row = v.rows[i];
        if (row.length == 0U)
            continue;
        check(row.distance > 0U && row.distance <= i && row.length >= 4U && row.length <= f.n - i);
        if (f.family == Family::mixed)
            check(row.distance == 1U && i + row.length <= 4096U);
        else if (f.family == Family::zero)
            check(row.distance == 1U);
        else
            check(row.distance == f.period);
        logical += row.length;
        ++matches;
    }
    if (f.family == Family::zero)
        for (auto x : v.source)
            check(x == Byte{0U});
    else if (f.family == Family::mixed)
        for (std::size_t i = 0U; i < 4096U; ++i)
            check(v.source[i] == Byte{0U});
    else
        for (std::size_t i = f.period; i < f.n; ++i)
            check(v.source[i] == v.source[i - f.period]);
    check(logical == f.logical && matches == f.matched);
}
struct Totals {
    std::size_t direct{}, suffix{}, refused{}, logical_sources{}, matched{};
    std::uint64_t direct_logical{}, suffix_logical{};
};
void fixed(const Fixture& f, Totals& t) {
    const auto v = make(f);
    check(v.cap == f.cap && hash(v.source) == f.source_sha && hash(row_wire(v.rows)) == f.graph_sha);
    t.logical_sources += f.n;
    if (f.refused) {
        refuse(f.fault, [&] { (void)s::verify_conditional(v.source, v.rows, v.cap); });
        ++t.refused;
        return;
    }
    analytic(f, v);
    const auto checked = s::verify_conditional(v.source, v.rows, v.cap);
    check(checked.logical == f.logical && checked.decision.route == f.route &&
          checked.decision.bound.payload_touches == f.upper && checked.decision.bound.loop_bodies == f.loops &&
          checked.decision.direct_operands == 2U * f.logical);
    t.matched += f.matched;
    if (f.route == Route::direct) {
        check(checked.proof == p::suffix_proof::Work{});
        ++t.direct;
        t.direct_logical += f.logical;
    } else {
        check(checked.proof.named_bytes == p::suffix_proof::proof_named(f.n) && checked.proof.queries == f.matched);
        const auto explicit_proof = p::suffix_proof::verify(v.source, v.rows, v.cap);
        check(explicit_proof.logical == checked.logical && explicit_proof.work == checked.proof);
        ++t.suffix;
        t.suffix_logical += f.logical;
    }
}
void controls() {
    const Bytes data(16U);
    Rows good(data.size());
    good[8U] = {1U, 8U, 0U, 0U};
    const auto refuse_rows = [&](View source, std::span<const p::Match> rows, std::uint64_t cap, p::Fault fault) {
        refuse(fault, [&] { (void)s::verify_conditional(source, rows, cap); });
    };
    refuse_rows({}, {}, 0U, p::Fault::graph_extent);
    refuse_rows(View{data}.first(8U), std::span<const p::Match>{good}.first(7U), p::verify_max, p::Fault::graph_extent);
    refuse_rows(data, good, p::verify_max + 1U, p::Fault::graph_budget);
    refuse_rows(data, good, 7U, p::Fault::graph_budget);
    auto wrong = Rows(data.size());
    wrong[9U] = {1U, 0U, 0U, 0U};
    refuse_rows(data, wrong, p::verify_max, p::Fault::graph_unmatched);
    wrong = Rows(data.size());
    wrong[8U] = {0U, 8U, 0U, 0U};
    refuse_rows(data, wrong, p::verify_max, p::Fault::graph_shape);
    wrong[8U] = {9U, 8U, 0U, 0U};
    refuse_rows(data, wrong, p::verify_max, p::Fault::graph_shape);
    wrong[8U] = {1U, 3U, 0U, 0U};
    refuse_rows(data, wrong, p::verify_max, p::Fault::graph_shape);
    wrong[8U] = {1U, 9U, 0U, 0U};
    refuse_rows(data, wrong, p::verify_max, p::Fault::graph_shape);
    wrong = Rows(data.size());
    wrong[4U] = {4U, 4U, 0U, 0U};
    wrong[15U] = {1U, 0U, 0U, 0U};
    Bytes changed(data.size());
    for (std::size_t i = 0U; i < changed.size(); ++i)
        changed[i] = static_cast<Byte>(i);
    refuse_rows(changed, wrong, p::verify_max, p::Fault::graph_unmatched);
    // Exact geometry remains admissible; both selected paths must refuse source mismatch.
    for (const auto i : std::array<std::size_t, 2U>{0U, 1U}) {
        auto v = make(fixtures[i]);
        check(s::decide(v.source.size(), fixtures[i].logical).route == fixtures[i].route);
        v.source[0U] ^= Byte{1U};
        refuse_rows(v.source, v.rows, v.cap, p::Fault::graph_source);
    }
}
void plan_parity() {
    for (const auto i : std::array<std::size_t, 3U>{0U, 1U, 12U}) {
        const auto v = make(fixtures[i]);
        const p::ParseAdmission limits{p::plan_named_max, p::verify_max};
        const auto a = p::minimum_raw_lane_plan(v.source, v.rows, limits);
        const auto b = s::minimum_raw_lane_plan_conditional(v.source, v.rows, limits);
        check(a.phrases == b.plan.phrases && a.raw_lane_price == b.plan.raw_lane_price &&
              a.graph_verified_bytes == b.plan.graph_verified_bytes && a.named_bytes == b.plan.named_bytes &&
              b.decision.route == fixtures[i].route);
    }
}
}  // namespace
int main() {
    all_sizes();
    Totals t{};
    for (const auto& f : fixtures)
        fixed(f, t);
    controls();
    plan_parity();
    check(t.direct == 8U && t.suffix == 5U && t.refused == 2U && t.logical_sources == 268829U && t.matched == 200236U &&
          t.direct_logical == 39124826ULL && t.suffix_logical == 2716220680ULL);
    std::cout << "FLITZRAM_OWNED_SUFFIX_SELECTOR_DIRECTED PASS sizes=65536 fixed=15 direct=8 suffix=5 "
                 "geometry_refused=2 controls=12 plan_parity=3 logical_sources=268829 matched=200236 "
                 "logical_direct=39124826 logical_suffix=2716220680 max_payload=196464208 max_loops=59913129 "
                 "named=1314820 slack=3108 synthetic=YES speed=NO corpus=NO device=NO default=NO\n";
}
