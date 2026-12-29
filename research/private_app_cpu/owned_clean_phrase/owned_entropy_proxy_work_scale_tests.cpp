// Original directed entropy-proxy alternate Plan control. No complete price, corpus, product or device.
#include "owned_entropy_proxy_plan.hpp"
#include "owned_entropy_proxy_monotone.hpp"
#include "owned_entropy_proxy_work_scale.hpp"
#include "owned_entropy_proxy_plan_oracle.hpp"
#include "owned_v2_sha256.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <source_location>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {
namespace ep = flitz::research::owned_entropy_proxy;
namespace mn = flitz::research::owned_entropy_proxy_monotone;
namespace th = flitz::research::owned_entropy_proxy_work_scale;
namespace sp = flitz::research::owned_phrase;
namespace independent = ep::oracle;
namespace dg = flitz::research::app_owned_v2::digest;
using sp::Byte;
using sp::Bytes;
using sp::Match;
using sp::Phrase;
using sp::Plan;
using sp::View;
using Graph = std::vector<Match>;
std::uint64_t checks = 0U;
std::uint64_t monotone_plans{}, monotone_cold{}, prior_children{}, parent_joins{}, prior_nodes{}, cover_visits{};
std::uint64_t routed_old{},routed_monotone{},routed_cold{};
std::size_t case_id = 0U;
void check(bool good, const std::source_location loc = std::source_location::current()) {
    ++checks;
    if (!good) {
        std::cerr << "ENTROPY_PROXY_CHECK case=" << case_id << " check=" << checks << " line=" << loc.line() << '\n';
        throw std::runtime_error("original entropy proxy directed fixture mismatch");
    }
}
template <class E, class F> void refuse(F fn, E reason) {
    bool got = false;
    try {
        fn();
    } catch (const sp::Refusal& e) {
        if constexpr (std::is_same_v<E, sp::Fault>)
            got = e.why() == reason;
    } catch (const ep::Hold& e) {
        if constexpr (std::is_same_v<E, ep::Fault>)
            got = e.why() == reason;
    }
    check(got);
}
std::string hash(View b) {
    // Test-only fixed-block padding over the separately genuine original SHA compression function.
    // Imported component public cap remains unchanged. This authored verifier has a closed 917509-byte cap.
    check(b.size() <= 917509U);
    dg::detail::Hash h{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                       0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    std::size_t at = 0U;
    while (b.size() - at >= 64U) {
        dg::detail::sha_block(h, std::span<const Byte, 64U>(b.data() + at, 64U));
        at += 64U;
    }
    std::array<Byte, 128U> last{};
    const auto remain = b.size() - at;
    for (std::size_t i = 0U; i < remain; ++i)
        last[i] = b[at + i];
    last[remain] = Byte{0x80};
    const std::size_t n = remain <= 55U ? 64U : 128U;
    const auto bits = static_cast<std::uint64_t>(b.size()) * 8U;
    for (unsigned i = 0U; i < 8U; ++i)
        last[n - 1U - i] = static_cast<Byte>((bits >> (8U * i)) & 255U);
    dg::detail::sha_block(h, std::span<const Byte, 64U>(last.data(), 64U));
    if (n == 128U)
        dg::detail::sha_block(h, std::span<const Byte, 64U>(last.data() + 64U, 64U));
    constexpr std::string_view hex = "0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for (auto word : h)
        for (unsigned i = 0U; i < 8U; ++i)
            out.push_back(hex[(word >> (28U - 4U * i)) & 15U]);
    return out;
}
void append16(Bytes& b, std::uint32_t x) {
    check(x <= 65535U);
    b.push_back(static_cast<Byte>(x & 255U));
    b.push_back(static_cast<Byte>(x >> 8U));
}
void append32(Bytes& b, std::uint64_t x) {
    check(x <= 0xffffffffULL);
    for (unsigned i = 0U; i < 4U; ++i)
        b.push_back(static_cast<Byte>((x >> (8U * i)) & 255U));
}
void add(Bytes& a, View b) {
    a.insert(a.end(), b.begin(), b.end());
}
Bytes graph_wire(const Graph& g) {
    Bytes b;
    b.reserve(8U * g.size());
    for (const auto& r : g) {
        append16(b, r.distance);
        append16(b, r.length);
        append16(b, r.candidates_examined);
        append16(b, r.bytes_compared);
    }
    return b;
}
Bytes prefix_wire(std::span<const std::uint32_t> p) {
    Bytes b;
    b.reserve(4U * p.size());
    for (auto x : p) {
        append32(b, x);
    }
    return b;
}
Bytes plan_wire(std::span<const Phrase> p) {
    Bytes b;
    b.reserve(12U * p.size());
    for (const auto& f : p) {
        append32(b, f.start);
        append32(b, f.distance);
        append32(b, f.length);
    }
    return b;
}
struct Fixture {
    Bytes b;
    Graph g;
};
Fixture zeros(Bytes b) {
    const auto n = b.size();
    return {std::move(b), Graph(n)};
}
void row(Graph& g, std::size_t at, std::size_t d, std::size_t l) {
    check(at < g.size() && at >= 1U && d >= 1U && d <= at && d <= 65535U && l >= 4U && l <= 65535U &&
          l <= g.size() - at && g[at] == Match{});
    g[at] = {static_cast<std::uint16_t>(d), static_cast<std::uint16_t>(l), 0U, 0U};
}
Bytes iid(std::size_t n, std::uint32_t x) {
    Bytes b(n);
    for (auto& v : b) {
        x ^= x << 13U;
        x ^= x >> 17U;
        x ^= x << 5U;
        v = static_cast<Byte>(x & 255U);
    }
    return b;
}
Bytes period(std::size_t n, std::size_t k, std::uint32_t seed) {
    const auto m = iid(k, seed);
    Bytes b(n);
    for (std::size_t i = 0U; i < n; ++i) {
        b[i] = m[i % k];
    }
    return b;
}
Graph brute_graph(View b) {
    check(b.size() <= 256U);
    Graph g(b.size());
    for (std::size_t at = 1U; at + 4U <= b.size(); ++at) {
        std::size_t best = 0U, bd = 0U;
        for (std::size_t d = 1U; d <= at; ++d) {
            std::size_t l = 0U;
            while (at + l < b.size() && b[at + l] == b[at + l - d]) {
                ++l;
            }
            if (l > best) {
                best = l;
                bd = d;
            }
        }
        if (best >= 4U)
            row(g, at, bd, best);
    }
    return g;
}
Fixture full(Bytes b) {
    auto g = brute_graph(b);
    return {std::move(b), std::move(g)};
}
Fixture fixed(std::size_t i) {
    if (i == 0U)
        return zeros(Bytes{Byte{0xa7}});
    if (i == 1U)
        return zeros(iid(257U, 0x7d92ac41U));
    if (i == 2U)
        return full(Bytes(96U, Byte{0x63}));
    if (i == 3U)
        return full(period(192U, 7U, 0x9a2c83f1U));
    if (i == 4U) {
        Bytes b(256U);
        std::uint32_t x = 0xa8e27719U;
        for (std::size_t k = 0U; k < b.size(); ++k)
            if (k == 0U)
                b[k] = Byte{0x27};
            else if (k % 19U == 0U) {
                x ^= x << 13U;
                x ^= x >> 17U;
                x ^= x << 5U;
                b[k] = static_cast<Byte>(x & 7U);
            } else
                b[k] = static_cast<Byte>(((std::to_integer<unsigned>(b[k - 1U]) + 1U) & 7U) + 0x50U);
        return full(std::move(b));
    }
    if (i == 5U) {
        auto f = zeros(period(1024U, 17U, 0x8c4fb2d3U));
        for (std::size_t k = 17U; k + 4U <= f.b.size(); k += 34U) {
            row(f.g, k, 17U, (std::min)(f.b.size() - k, 4U + (k * 13U) % 93U));
        }
        return f;
    }
    if (i == 6U) {
        auto f = zeros(period(4096U, 31U, 0xc12d7e83U));
        for (std::size_t k = 31U; k + 4U <= f.b.size(); k += 31U) {
            row(f.g, k, 31U, f.b.size() - k);
        }
        return f;
    }
    if (i == 7U) {
        auto f = zeros(Bytes(20000U, Byte{0x5d}));
        row(f.g, 1U, 1U, 4U);
        row(f.g, 127U, 1U, 5U);
        row(f.g, 128U, 1U, 18U);
        row(f.g, 16383U, 1U, 4U);
        row(f.g, 16384U, 1U, 131U);
        row(f.g, 19980U, 1U, 20U);
        return f;
    }
    if (i == 8U) {
        auto f = zeros(Bytes(65536U, Byte{0xb7}));
        row(f.g, 1U, 1U, 65535U);
        row(f.g, 32768U, 1U, 32768U);
        row(f.g, 65532U, 1U, 4U);
        return f;
    }
    if (i == 9U) {
        auto f = zeros(iid(65536U, 0xe5574c39U));
        for (std::size_t k = 0U; k < 4U; ++k) {
            f.b[65532U + k] = f.b[k];
        }
        row(f.g, 65532U, 65532U, 4U);
        return f;
    }
    if (i == 10U) {
        auto f = zeros(Bytes(4096U, Byte{0x93}));
        constexpr std::array<std::size_t, 18U> lens{4U,  5U,  6U,  7U,   10U,  11U,  18U,  19U,  34U,
                                                    35U, 66U, 67U, 130U, 131U, 258U, 259U, 514U, 515U};
        for (std::size_t k = 0U; k < lens.size(); ++k) {
            row(f.g, 1U + 113U * k, 1U, lens[k]);
        }
        return f;
    }
    check(i == 11U);
    return zeros(iid(65536U, 0x52e6f38bU));
}
struct Spec {
    std::string_view id;
    std::size_t extent;
    std::uint64_t verified;
    std::string_view source, graph, prefix, proxy_plan, old_plan;
    std::uint32_t lookup, updates, max_count, max_total, total, score;
    std::size_t phrases, raw, literal, control, old_raw;
    std::uint32_t old_proxy;
    std::size_t old_phrases, old_raw_repeat;
    std::uint64_t sets, children, queries, nodes, length_queries, start_queries;
    bool distinct, brute;
    std::uint64_t terminal_ties, match_ties;
};
constexpr std::array<Spec, 12U> specs{{{"EP_F01_ONE",
                                        1U,
                                        0ULL,
                                        "2dbf9365a0b09d85bbd6176d8b2332aa5ae97bef652712473bc69165e74b22ed",
                                        "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc",
                                        "22f23252fcd4f43ed48d75ca5e7323df657fbff031410740d914a01433e7580f",
                                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                        0U,
                                        0U,
                                        0U,
                                        0U,
                                        128U,
                                        256U,
                                        0U,
                                        2U,
                                        1U,
                                        1U,
                                        2U,
                                        256U,
                                        0U,
                                        2U,
                                        2ULL,
                                        4ULL,
                                        2ULL,
                                        2ULL,
                                        0ULL,
                                        1ULL,
                                        false,
                                        true,
                                        0ULL,
                                        0ULL},
                                       {"EP_F02_IID257",
                                        257U,
                                        0ULL,
                                        "f611a4208581643c6dbe22e636592f9e53bcf1723a64c95ecb7bb9329d290fca",
                                        "d5fe696dc1aa5c0a800bf800ce8fc6e26ab622c7dd7de4b9fd0c304fe4036256",
                                        "bdb05a91b6315a3fa4ae012392d5b03a7360aacaacd0409b49231ab21fc6dec4",
                                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                        256U,
                                        256U,
                                        2U,
                                        6U,
                                        32880U,
                                        33136U,
                                        0U,
                                        259U,
                                        257U,
                                        2U,
                                        259U,
                                        33136U,
                                        0U,
                                        259U,
                                        258ULL,
                                        8714ULL,
                                        387ULL,
                                        5914ULL,
                                        0ULL,
                                        386ULL,
                                        false,
                                        false,
                                        0ULL,
                                        0ULL},
                                       {"EP_F03_EQUAL96",
                                        96U,
                                        4554ULL,
                                        "86b7302252481ab71ea6932c1e8ce1493aa0bc24e61f02ac5b3c23e3d2055b97",
                                        "c9077ee98dd5f4a356a8eac1835f6081c969b8c0e52ca6dc10612524ddcb30be",
                                        "2e6e540d0c8c126b9e99b2a0befc8c54f005607a1e8424b09605e7efdf98c5ef",
                                        "962007756f56f4b9d76143538958e774cf10d1a81a1bcaca329535baf358a623",
                                        "962007756f56f4b9d76143538958e774cf10d1a81a1bcaca329535baf358a623",
                                        95U,
                                        95U,
                                        95U,
                                        95U,
                                        4763U,
                                        624U,
                                        1U,
                                        7U,
                                        1U,
                                        2U,
                                        7U,
                                        624U,
                                        1U,
                                        7U,
                                        189ULL,
                                        4332ULL,
                                        621ULL,
                                        4285ULL,
                                        524ULL,
                                        96ULL,
                                        false,
                                        true,
                                        0ULL,
                                        0ULL},
                                       {"EP_F04_PERIOD192",
                                        192U,
                                        17199ULL,
                                        "16422151ee7db6cbae1f4fc16e978a9775ed304e5c690e465f6e1e9fec207b22",
                                        "3d49cd03910b203e59c82912a5baf0fbd67fb4e7dd01eb36cbb4400d8d92f44a",
                                        "73768fb384735c529a891b0d90800d2808c2e897446ecfb851d937c92c313d7a",
                                        "ddd44e81d98d37bf16f34c6b353bdcb47c92b41aeadfbe026446c5fdaae5d0f2",
                                        "ddd44e81d98d37bf16f34c6b353bdcb47c92b41aeadfbe026446c5fdaae5d0f2",
                                        191U,
                                        191U,
                                        28U,
                                        28U,
                                        14241U,
                                        1488U,
                                        1U,
                                        13U,
                                        7U,
                                        2U,
                                        13U,
                                        1488U,
                                        1U,
                                        13U,
                                        375ULL,
                                        10860ULL,
                                        1466ULL,
                                        12757ULL,
                                        1209ULL,
                                        256ULL,
                                        false,
                                        true,
                                        0ULL,
                                        0ULL},
                                       {"EP_F05_CONTEXT256",
                                        256U,
                                        2127ULL,
                                        "da19185fa5231fbd846580b91820e0e85382c2b060caf667ab6f46a00505a774",
                                        "d2106d0dbbd828faa1c821fe49bd61a0738aeb43944d9b68d417ce5c20b6abdd",
                                        "793562580fa4c291d36290b656ea846afaadf92312186745a65999e0fc695c00",
                                        "1d330bb462d3c16ab83faf1e772731df17c60b4c80bc52d17ff8b3525d338130",
                                        "1d330bb462d3c16ab83faf1e772731df17c60b4c80bc52d17ff8b3525d338130",
                                        255U,
                                        255U,
                                        30U,
                                        32U,
                                        20155U,
                                        8940U,
                                        14U,
                                        97U,
                                        26U,
                                        15U,
                                        97U,
                                        8940U,
                                        14U,
                                        97U,
                                        454ULL,
                                        15406ULL,
                                        1026ULL,
                                        7193ULL,
                                        641ULL,
                                        384ULL,
                                        false,
                                        true,
                                        0ULL,
                                        0ULL},
                                       {"EP_F06_SPARSE1024",
                                        1024U,
                                        1579ULL,
                                        "1e4460ea7e055b3d018ced374a0cccc8560a76430bd0fd6d9df47c029aa523d2",
                                        "34c1ec3b2883f2f66bb6545c7bded9c17668f6de9caffeee9bd79eeb02363812",
                                        "f4e2d3823a6350e4047b71c3896a862f630f3341a9707017e286355571d577df",
                                        "cae110ffd6dabd75e2bdeac7b36441fc4050f851f79c63ee8dac900adb236919",
                                        "c3de3550f53cca27298e342e058ea28dd0fd766563046c8b900aeea901949470",
                                        1023U,
                                        1023U,
                                        61U,
                                        61U,
                                        59263U,
                                        18857U,
                                        22U,
                                        242U,
                                        131U,
                                        23U,
                                        238U,
                                        18924U,
                                        23U,
                                        238U,
                                        1055ULL,
                                        39005ULL,
                                        2100ULL,
                                        36390ULL,
                                        179ULL,
                                        1920ULL,
                                        true,
                                        false,
                                        0ULL,
                                        0ULL},
                                       {"EP_F07_PERIOD4096",
                                        4096U,
                                        268554ULL,
                                        "4b4f6b3bf4fd0698556b2c1233a93cf0f81266ff6d27409b35f08f1d453931c3",
                                        "f5f1aba89ccbb83de035e92b77a7906042e53fdbda2eec0c72c9d54b30eb6226",
                                        "91d89531d8a30502f050bd65cff5bd9925c9854ef059bbaddef17a9d3f6643c6",
                                        "db1dac61313618613213af40e620e94f3a2a2c9a9ac6fe2c0c2ff68a80e090d1",
                                        "db1dac61313618613213af40e620e94f3a2a2c9a9ac6fe2c0c2ff68a80e090d1",
                                        4095U,
                                        4095U,
                                        133U,
                                        264U,
                                        176472U,
                                        4752U,
                                        1U,
                                        37U,
                                        31U,
                                        2U,
                                        37U,
                                        4752U,
                                        1U,
                                        37U,
                                        4229ULL,
                                        211405ULL,
                                        9510ULL,
                                        198770ULL,
                                        1445ULL,
                                        8064ULL,
                                        false,
                                        false,
                                        0ULL,
                                        0ULL},
                                       {"EP_F08_RUN_WIDTHS",
                                        20000U,
                                        182ULL,
                                        "a6f1b5d755e09045ed55a68c50695f7795c1839d8c96aed253540fcef6e4d2f0",
                                        "905924c0d76ffe8011e6f535dea241c5bd6ada94e494d26651a54473e84ffd67",
                                        "e43d5f35f54a17162c426cb93e1298ce19373cd0cfce511a53c3d63e34a464b1",
                                        "1654735a810fee286da75d82fd9d0c2eaff883d943164611f0c6d7b4a6202a40",
                                        "2d2058a0485545d25976c911f381f5af568d5574bb3a07c1b7998319e2ce8139",
                                        19999U,
                                        19999U,
                                        19999U,
                                        19999U,
                                        38496U,
                                        38468U,
                                        2U,
                                        19991U,
                                        19978U,
                                        5U,
                                        19850U,
                                        39021U,
                                        4U,
                                        19850U,
                                        20007ULL,
                                        1056295ULL,
                                        43510ULL,
                                        1277445ULL,
                                        21ULL,
                                        43488ULL,
                                        true,
                                        false,
                                        0ULL,
                                        0ULL},
                                       {"EP_F09_MAX_MATCH",
                                        65536U,
                                        98307ULL,
                                        "eeafb9a87b8ce8bfd1c381378f3e18a8a91ad66901304fdce0f466e8a1bc5ecf",
                                        "e39b67d97775827d8b872f475bca0414e79d69c735448150f799884c08bfd8b4",
                                        "71bd356ac96480ac95898c9b4d7bea0e14ddcef3541e84efaed843bc52f78ae6",
                                        "acc3035f3f44d55702b6ed79ba323304677464158eb0062c612c8e3ac9c45525",
                                        "acc3035f3f44d55702b6ed79ba323304677464158eb0062c612c8e3ac9c45525",
                                        65535U,
                                        65535U,
                                        65535U,
                                        65535U,
                                        84032U,
                                        912U,
                                        1U,
                                        7U,
                                        1U,
                                        2U,
                                        7U,
                                        912U,
                                        1U,
                                        7U,
                                        65540ULL,
                                        4325580ULL,
                                        180129ULL,
                                        5567810ULL,
                                        32ULL,
                                        180096ULL,
                                        false,
                                        false,
                                        0ULL,
                                        0ULL},
                                       {"EP_F10_MAX_DISTANCE",
                                        65536U,
                                        4ULL,
                                        "b037f050ff268ffeca3a2de60d034b12389dca6dcf6c9d4378c67823d8dfce74",
                                        "e0fbda10efd988afaa29127498956c6f93a2c8b0e01a7e95fc727264c2359fe6",
                                        "19f141258e4761cbbccc71e3f0f00392c5fca487ea5a07943a5151a2d60b0a69",
                                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                        65535U,
                                        65535U,
                                        7U,
                                        300U,
                                        8426657U,
                                        8427041U,
                                        0U,
                                        65539U,
                                        65536U,
                                        3U,
                                        65539U,
                                        8427041U,
                                        0U,
                                        65539U,
                                        65538ULL,
                                        4325448ULL,
                                        180098ULL,
                                        5567028ULL,
                                        1ULL,
                                        180096ULL,
                                        false,
                                        false,
                                        0ULL,
                                        0ULL},
                                       {"EP_F11_GAMMA_WIDTHS",
                                        4096U,
                                        2089ULL,
                                        "730a414f6b17e1570106acf9a90254b69fbe3317a5da3cbe0efd96648813ff32",
                                        "fce8074eb2f7ea435f449a9462d4cca02f6e59f1c379b3b0e091ae5a08574f2b",
                                        "8178636ad170edc493c4fa8b7be77779e367c3dd9666bf98fed6b315b49f4192",
                                        "687010b03976eddad4515f3b3288d31b8eb72a71d1db945b4da8b4218b9db21e",
                                        "67e4260765bfe23ab84c7edc28dcd2e53849597b83960120c8c00996f703c743",
                                        4095U,
                                        4095U,
                                        4095U,
                                        4095U,
                                        22592U,
                                        21233U,
                                        5U,
                                        3154U,
                                        3126U,
                                        8U,
                                        2820U,
                                        22966U,
                                        16U,
                                        2820U,
                                        4115ULL,
                                        205705ULL,
                                        8164ULL,
                                        177522ULL,
                                        99ULL,
                                        8064ULL,
                                        true,
                                        false,
                                        0ULL,
                                        0ULL},
                                       {"EP_F12_IID_MAX",
                                        65536U,
                                        0ULL,
                                        "711fc04e16bbf7d5cc45f82397d171ae3331c041ac7a700033ee5a452c2b9904",
                                        "07854d2fef297a06ba81685e660c332de36d5d18d546927d30daad6d7fda1541",
                                        "76977587626d036c45056ccc9837a412bd71f82909ba8aede469e4ccfbb3d1c0",
                                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                        65535U,
                                        65535U,
                                        7U,
                                        301U,
                                        8430584U,
                                        8430968U,
                                        0U,
                                        65539U,
                                        65536U,
                                        3U,
                                        65539U,
                                        8430968U,
                                        0U,
                                        65539U,
                                        65537ULL,
                                        4325382ULL,
                                        180097ULL,
                                        5567027ULL,
                                        0ULL,
                                        180096ULL,
                                        false,
                                        false,
                                        0ULL,
                                        0ULL}}};
struct Cold {
    std::size_t raw{}, literal{}, control{};
};
Cold cold(View b, const Plan& plan) {
    const auto lanes = sp::pack_raw_lanes(b, plan, {1U << 20U, 65536U});
    const auto decoded = sp::decode_raw_lanes(b.size(), plan.phrases.size(), lanes, 65536U);
    check(std::equal(decoded.begin(), decoded.end(), b.begin(), b.end()));
    // Independent byte-plane and canonical varint restoration, with no Plan or source access on reconstruct.
    const auto n = b.size(), c = plan.phrases.size();
    Bytes out(n);
    check(lanes[1U].size() == 2U * c && lanes[2U].size() == 2U * c);
    std::size_t pos = 0U, lit = 0U, control = 0U;
    for (std::size_t phrase = 0U; phrase <= c; ++phrase) {
        std::size_t run = 0U, mul = 1U;
        bool lastByte = false;
        for (std::size_t j = 0U; j < 3U; ++j) {
            check(control < lanes[0U].size());
            const auto v = std::to_integer<unsigned>(lanes[0U][control++]);
            run += static_cast<std::size_t>(v & 127U) * mul;
            if ((v & 128U) == 0U) {
                check(j == 0U || (v & 127U) != 0U);
                lastByte = true;
                break;
            }
            mul *= 128U;
        }
        check(lastByte && run <= n - pos && run <= lanes[3U].size() - lit);
        for (std::size_t j = 0U; j < run; ++j)
            out[pos++] = lanes[3U][lit++];
        if (phrase == c)
            break;
        const auto plane = [&](std::size_t k) {
            return static_cast<std::size_t>(std::to_integer<unsigned>(lanes[k][phrase])) +
                   256U * std::to_integer<unsigned>(lanes[k][c + phrase]);
        };
        const auto d = 1U + plane(1U), len = 4U + plane(2U);
        check(d <= pos && len <= n - pos && len <= 65535U);
        for (std::size_t j = 0U; j < len; ++j) {
            out[pos] = out[pos - d];
            ++pos;
        }
    }
    check(pos == n && control == lanes[0U].size() && lit == lanes[3U].size() &&
          std::equal(out.begin(), out.end(), b.begin(), b.end()));
    std::size_t raw = 0U;
    for (const auto& lane : lanes) {
        raw += lane.size();
    }
    check(raw == plan.raw_lane_price);
    return {raw, lit, control};
}
struct Comparison {
    ep::Result proxy;
    Plan ordinary;
    std::vector<std::uint32_t> prefix;
    std::uint32_t old_proxy{};
    Cold proxy_cold, ordinary_cold;
    std::uint64_t terminal_ties{}, match_ties{};
};
Comparison compare(const Fixture& f, bool do_brute) {
    const auto n = f.b.size();
    ep::Work prefixWork{};
    auto p = ep::detail::prefix(f.b, prefixWork, nullptr);
    const auto m = independent::model(f.b);
    const auto verified = independent::verify(f.b, f.g, sp::verify_max);
    check(p == m.prefix && prefixWork.lookups == m.lookups && prefixWork.updates == m.updates &&
          prefixWork.max_count == m.max_count && prefixWork.max_total == m.max_total &&
          prefixWork.prefix_total == p.back());
    auto a = ep::plan(f.b, f.g, {ep::named(n), verified});
    const auto selected = mn::plan(f.b, f.g, {ep::named(n), verified});
    check(a.plan.phrases == selected.plan.phrases && a.plan.raw_lane_price == selected.plan.raw_lane_price &&
          a.plan.named_bytes == selected.plan.named_bytes &&
          a.plan.graph_verified_bytes == selected.plan.graph_verified_bytes &&
          a.proxy_q4 == selected.proxy_q4 && a.work == selected.work);
    std::uint64_t levels = 0U;
    for (auto extent = n + 1U; extent != 1U; extent = (extent + 15U) / 16U)
        ++levels;
    check(selected.actual.parent_joins == levels * a.work.sets && selected.actual.cover_visits == a.work.nodes &&
          selected.actual.parent_joins <= a.work.children);
    const auto old_lanes = sp::pack_raw_lanes(f.b, a.plan, {1U << 20U, 65536U});
    const auto new_lanes = sp::pack_raw_lanes(f.b, selected.plan, {1U << 20U, 65536U});
    check(old_lanes == new_lanes);
    const auto routed=th::plan(f.b,f.g,{ep::named(n),verified});
    const auto expected_route=n>=1792U?th::Route::monotone:th::Route::old;
    check(routed.selection.route==expected_route &&
          routed.value.plan.phrases==a.plan.phrases &&
          routed.value.plan.raw_lane_price==a.plan.raw_lane_price &&
          routed.value.plan.named_bytes==a.plan.named_bytes &&
          routed.value.plan.graph_verified_bytes==a.plan.graph_verified_bytes &&
          routed.value.proxy_q4==a.proxy_q4 && routed.value.work==a.work);
    if(expected_route==th::Route::monotone){
        check(routed.actual_known && routed.actual==selected.actual);
        ++routed_monotone;
    }else{
        check(!routed.actual_known && routed.actual==mn::Actual{});
        ++routed_old;
    }
    const auto routed_lanes=sp::pack_raw_lanes(f.b,routed.value.plan,{1U<<20U,65536U});
    check(routed_lanes==old_lanes);
    const auto rcold=cold(f.b,routed.value.plan);
    check(rcold.raw==a.plan.raw_lane_price);
    ++routed_cold;
    const auto mcold = cold(f.b, selected.plan);
    check(mcold.raw == a.plan.raw_lane_price);
    ++monotone_plans;
    ++monotone_cold;
    prior_children += a.work.children;
    parent_joins += selected.actual.parent_joins;
    prior_nodes += a.work.nodes;
    cover_visits += selected.actual.cover_visits;
    const auto b = independent::optimize(m.prefix, f.g);
    check(a.plan.phrases == b.phrases && a.plan.raw_lane_price == b.raw && a.proxy_q4 == b.score &&
          a.work.verified == verified && a.plan.graph_verified_bytes == verified && a.plan.named_bytes == ep::named(n));
    check(a.work.lookups == prefixWork.lookups && a.work.updates == prefixWork.updates &&
          a.work.max_count == prefixWork.max_count && a.work.max_total == prefixWork.max_total &&
          a.work.prefix_total == prefixWork.prefix_total);
    auto old = sp::minimum_raw_lane_plan(f.b, f.g, {sp::plan_named_max, verified});
    const auto old_score = independent::reprice(m.prefix, old.phrases);
    check(a.proxy_q4 <= old_score && a.plan.raw_lane_price >= old.raw_lane_price &&
          old.graph_verified_bytes == verified);
    auto ac = cold(f.b, a.plan);
    auto oc = cold(f.b, old);
    std::uint64_t terminal = 0U, match = 0U;
    if (do_brute) {
        const auto exact = independent::brute(m.prefix, f.g);
        check(exact.phrases == a.plan.phrases && exact.score == a.proxy_q4 && exact.raw == a.plan.raw_lane_price);
        terminal = exact.terminal_ties;
        match = exact.match_ties;
    }
    return {std::move(a), std::move(old), std::move(p), old_score, ac, oc, terminal, match};
}
void fixed_controls() {
    std::size_t logical = 0U, changed = 0U;
    for (std::size_t i = 0U; i < specs.size(); ++i) {
        case_id = i + 1U;
        const auto& s = specs[i];
        auto f = fixed(i);
        check(f.b.size() == s.extent && f.g.size() == s.extent && hash(f.b) == s.source &&
              hash(graph_wire(f.g)) == s.graph);
        const auto c = compare(f, s.brute);
        const auto& w = c.proxy.work;
        check(w.verified == s.verified && hash(prefix_wire(c.prefix)) == s.prefix && w.lookups == s.lookup &&
              w.updates == s.updates && w.max_count == s.max_count && w.max_total == s.max_total &&
              w.prefix_total == s.total);
        check(c.proxy.proxy_q4 == s.score && c.proxy.plan.phrases.size() == s.phrases && c.proxy_cold.raw == s.raw &&
              c.proxy_cold.literal == s.literal && c.proxy_cold.control == s.control &&
              hash(plan_wire(c.proxy.plan.phrases)) == s.proxy_plan);
        check(c.ordinary.raw_lane_price == s.old_raw && c.ordinary_cold.raw == s.old_raw_repeat &&
              c.old_proxy == s.old_proxy && c.ordinary.phrases.size() == s.old_phrases &&
              hash(plan_wire(c.ordinary.phrases)) == s.old_plan);
        check(w.sets == s.sets && w.children == s.children && w.queries == s.queries && w.nodes == s.nodes &&
              w.length_queries == s.length_queries && w.start_queries == s.start_queries);
        const auto distinct = c.proxy.plan.phrases != c.ordinary.phrases;
        check(distinct == s.distinct && c.terminal_ties == s.terminal_ties && c.match_ties == s.match_ties);
        if (distinct)
            ++changed;
        logical += s.extent;
    }
    check(logical == 226626U && changed == 3U);
}
struct Aggregate {
    Bytes sources, graphs, new_plans, old_plans, prefixes;
    std::uint64_t count{}, logical{}, verified{}, changed{}, cold{}, terminal{}, match{};
};
void head(Bytes& b, std::uint32_t n, std::uint32_t mask) {
    b.push_back(static_cast<Byte>(n));
    append16(b, mask);
}
void exhaustive() {
    case_id = 13U;
    Aggregate a{};
    for (std::uint32_t n = 1U; n <= 10U; ++n)
        for (std::uint32_t mask = 0U; mask < (1U << n); ++mask) {
            Bytes b(n);
            for (std::uint32_t i = 0U; i < n; ++i)
                b[i] = (mask & (1U << i)) != 0U ? Byte{0x71} : Byte{0x2d};
            auto f = full(std::move(b));
            const auto c = compare(f, true);
            head(a.sources, n, mask);
            add(a.sources, f.b);
            head(a.graphs, n, mask);
            add(a.graphs, graph_wire(f.g));
            head(a.new_plans, n, mask);
            append32(a.new_plans, c.proxy.proxy_q4);
            append32(a.new_plans, c.proxy_cold.raw);
            append32(a.new_plans, c.proxy.plan.phrases.size());
            add(a.new_plans, plan_wire(c.proxy.plan.phrases));
            head(a.old_plans, n, mask);
            append32(a.old_plans, c.ordinary.raw_lane_price);
            append32(a.old_plans, c.old_proxy);
            append32(a.old_plans, c.ordinary.phrases.size());
            add(a.old_plans, plan_wire(c.ordinary.phrases));
            head(a.prefixes, n, mask);
            add(a.prefixes, prefix_wire(c.prefix));
            ++a.count;
            a.logical += n;
            a.verified += c.proxy.work.verified;
            a.cold += 2U;
            a.terminal += c.terminal_ties;
            a.match += c.match_ties;
            if (c.proxy.plan.phrases != c.ordinary.phrases)
                ++a.changed;
        }
    check(a.count == 2046U && a.logical == 18434U && a.verified == 7178U && a.cold == 4092U && a.changed == 880U &&
          a.terminal == 0U && a.match == 0U);
    check(a.sources.size() == 24572U &&
          hash(a.sources) == "f560d3affd94665f99e38e13eb8c2b688e38730b6155b4eeeb315e0bc2c3b11c");
    check(a.graphs.size() == 153610U &&
          hash(a.graphs) == "4b66a923645b9f8b4377d46e27cc59f20444ec07d087d6a5f70efcfa5fab6934");
    check(a.new_plans.size() == 42954U &&
          hash(a.new_plans) == "f25673cceb94e7b0024d9cc064e6d513c0ca4f66d15d8b64d324a2e03668b13c");
    check(a.old_plans.size() == 32178U &&
          hash(a.old_plans) == "4fc3851123b222ac284dec1e02b1a2fdffac26f081793738e69c8e70d0a28a31");
    check(a.prefixes.size() == 88058U &&
          hash(a.prefixes) == "250e3947fa85ae7334d8a02a061ad0947e114db52364253c58513bbf0e858d10");
}
struct Tie {
    Fixture f;
    std::vector<std::uint32_t> weights;
    std::vector<Phrase> plan;
    std::uint32_t score;
    std::uint64_t verified, terminal, match, sets, children, queries, nodes, length_queries, start_queries;
};
Tie tie(std::size_t k) {
    if (k == 0U) {
        auto f = zeros(Bytes(5U, Byte{0x53}));
        row(f.g, 1U, 1U, 4U);
        return {std::move(f), {128U, 44U, 44U, 44U, 44U}, {}, 432U, 4U, 2U, 0U, 7U, 42U, 7U, 17U, 1U, 5U};
    }
    if (k == 1U) {
        auto f = zeros(Bytes(10U, Byte{0x2a}));
        row(f.g, 1U, 1U, 4U);
        row(f.g, 2U, 1U, 4U);
        std::vector<std::uint32_t> w(10U, 100U);
        w[0] = 128U;
        return {std::move(f), std::move(w), {{1U, 1U, 4U}}, 932U, 8U, 0U, 2U, 13U, 143U, 13U, 58U, 2U, 10U};
    }
    if (k == 2U) {
        auto f = zeros(Bytes(7U, Byte{0x6a}));
        row(f.g, 1U, 1U, 5U);
        return {std::move(f),
                {128U, 100U, 100U, 100U, 100U, 32U, 100U},
                {{1U, 1U, 5U}},
                564U,
                5U,
                0U,
                2U,
                9U,
                72U,
                10U,
                31U,
                2U,
                7U};
    }
    check(k == 3U);
    auto f = zeros(Bytes(135U, Byte{0x39}));
    row(f.g, 127U, 1U, 4U);
    row(f.g, 128U, 1U, 4U);
    std::vector<std::uint32_t> w(135U, 128U);
    w[127U] = 16U;
    w[128U] = w[129U] = w[130U] = 120U;
    w[131U] = 144U;
    return {std::move(f), std::move(w), {{127U, 1U, 4U}}, 17088U, 8U, 0U, 1U, 138U, 3378U, 145U, 2343U, 2U, 142U};
}
void tie_controls() {
    for (std::size_t k = 0U; k < 4U; ++k) {
        case_id = 14U + k;
        const auto t = tie(k);
        const auto n = t.f.b.size();
        std::vector<std::uint32_t> p(n + 1U);
        for (std::size_t i = 0U; i < n; ++i)
            p[i + 1U] = p[i] + t.weights[i];
        const auto verified = independent::verify(t.f.b, t.f.g, t.verified);
        check(verified == t.verified);
        ep::Work w{};
        const auto c = ep::detail::optimize(p, t.f.g, w, nullptr);
        ep::Work new_work{};
        mn::Actual actual{};
        const auto candidate = mn::detail::optimize(p, t.f.g, new_work, actual, nullptr);
        check(candidate.start == c.start && candidate.length == c.length && candidate.score == c.score &&
              new_work == w && actual.cover_visits == w.nodes);
        const auto new_plan = ep::detail::reconstruct(p, t.f.g, candidate, ep::named(n), verified, nullptr);
        check(new_plan.phrases == t.plan);
        const auto new_cold = cold(t.f.b, new_plan);
        check(new_cold.raw == new_plan.raw_lane_price);
        ++monotone_cold;
        const auto a = ep::detail::reconstruct(p, t.f.g, c, ep::named(n), verified, nullptr);
        const auto b = independent::optimize(p, t.f.g), d = independent::brute(p, t.f.g);
        check(a.phrases == t.plan && b.phrases == t.plan && d.phrases == t.plan && c.score == t.score &&
              b.score == t.score && d.score == t.score && d.terminal_ties == t.terminal && d.match_ties == t.match);
        check(w.sets == t.sets && w.children == t.children && w.queries == t.queries && w.nodes == t.nodes &&
              w.length_queries == t.length_queries && w.start_queries == t.start_queries);
    }
}
void arithmetic() {
    case_id = 18U;
    std::size_t pre = 0U, dp = 0U, rec = 0U, peak = 0U;
    std::uint64_t qmax = 0U, nodes = 0U, children = 0U;
    for (std::size_t n = 1U; n <= 65536U; ++n) {
        std::size_t cell = 0U;
        for (std::size_t k = n + 1U;; k = (k + 15U) / 16U) {
            cell += k;
            if (k == 1U)
                break;
        }
        const auto a = 263168U + 4U * (n + 1U) + 8192U, b = 16U * cell + 8U * n + 4U * (n + 1U) + 8192U,
                   c = 8U * n + 4U * (n + 1U) + 12U * (n / 4U) + 8192U;
        check(ep::prepass_named(n) == a && ep::optimize_named(n) == b && ep::reconstruct_named(n) == c &&
              ep::named(n) == (std::max)({a, b, c}));
        pre = (std::max)(pre, a);
        dp = (std::max)(dp, b);
        rec = (std::max)(rec, c);
        peak = (std::max)(peak, ep::named(n));
        const auto queries = 16ULL * (n - 1U) + 3ULL * n + 1ULL;
        qmax = (std::max)(qmax, static_cast<std::uint64_t>(queries));
        nodes = (std::max)(nodes, static_cast<std::uint64_t>(181ULL * queries));
        children = (std::max)(children, static_cast<std::uint64_t>(160ULL * n));
    }
    check(pre == 533508U && dp == 1913204U && rec == 991236U && peak == 1913204U && qmax == 1245169U &&
          nodes == 225375589U && children == 10485760U);
    std::uint32_t last = 0U, m = 0U;
    for (std::uint32_t x = 1U; x <= 65791U; ++x) {
        const auto q = ep::detail::q4(x);
        check(q == independent::q4(x) && q >= last);
        last = q;
        if (x >= 256U)
            m = (std::max)(m, q);
    }
    check(m == 256U);
    for (std::uint32_t x = 0U; x <= 65534U; ++x)
        check(ep::detail::gamma(x) == independent::gamma(x));
}
void bad_controls() {
    case_id = 19U;
    const auto equal = Bytes(8U, Byte{0x5d});
    const Bytes different{Byte{1}, Byte{2}, Byte{3}, Byte{4}, Byte{5}, Byte{6}, Byte{7}, Byte{8}};
    const auto limit = ep::maximum_named;
    auto reject = [&](View source, std::span<const Match> g, std::uint64_t cap, sp::Fault why) {
        refuse([&] { (void)ep::plan(source, g, {limit, cap}); }, why);
        refuse([&] { (void)mn::plan(source, g, {limit, cap}); }, why);
        refuse([&] { (void)th::plan(source, g, {limit, cap}); }, why);
        refuse([&] { (void)independent::verify(source, g, cap); }, why);
    };
    Graph g(8U), empty, excess_graph(65537U);
    const Bytes no, excess(65537U);
    reject(no, empty, 0U, sp::Fault::graph_extent);
    reject(equal, std::span<const Match>(g).first(7U), 0U, sp::Fault::graph_extent);
    reject(excess, excess_graph, 0U, sp::Fault::graph_extent);
    reject(equal, g, sp::verify_max + 1U, sp::Fault::graph_budget);
    g[0] = {1U, 0U, 0U, 0U};
    reject(equal, g, 0U, sp::Fault::graph_unmatched);
    g[0] = {};
    g[1] = {0U, 4U, 0U, 0U};
    reject(equal, g, 10U, sp::Fault::graph_shape);
    g[1] = {2U, 4U, 0U, 0U};
    reject(equal, g, 10U, sp::Fault::graph_shape);
    g[1] = {1U, 3U, 0U, 0U};
    reject(equal, g, 0U, sp::Fault::graph_shape);
    g[1] = {};
    g[6] = {1U, 4U, 0U, 0U};
    reject(equal, g, 9U, sp::Fault::graph_shape);
    g[6] = {};
    g[1] = {1U, 4U, 0U, 0U};
    reject(different, g, 3U, sp::Fault::graph_budget);
    reject(different, g, 4U, sp::Fault::graph_source);
    check(ep::plan(equal, g, {ep::named(equal.size()), 4U}).work.verified == 4U);
    refuse([&] { (void)ep::plan(equal, g, {ep::named(equal.size()) - 1U, 4U}); }, ep::Fault::budget);
    refuse([&] { (void)mn::plan(equal, g, {ep::named(equal.size()) - 1U, 4U}); }, ep::Fault::budget);
    refuse([&] { (void)th::plan(equal, g, {ep::named(equal.size()) - 1U, 4U}); }, ep::Fault::budget);
    const std::atomic_bool stop{true};
    refuse([&] { (void)ep::plan(equal, g, {limit, 4U}, &stop); }, ep::Fault::cancelled);
    refuse([&] { (void)mn::plan(equal, g, {limit, 4U}, &stop); }, ep::Fault::cancelled);
    refuse([&] { (void)th::plan(equal, g, {limit, 4U}, &stop); }, ep::Fault::cancelled);
    auto large=fixed(6U);
    const auto large_n=large.b.size();
    check(large_n==4096U && th::geometry(large_n,large.g.size()).route==th::Route::monotone);
    const ep::Admission admitted{ep::named(large_n),sp::verify_max};
    refuse([&]{(void)th::plan(large.b,large.g,{admitted.named_bytes-1U,admitted.max_verified_bytes});},ep::Fault::budget);
    refuse([&]{(void)th::plan(large.b,large.g,admitted,&stop);},ep::Fault::cancelled);
    auto broken=large.g;broken[0U]={1U,0U,0U,0U};
    refuse([&]{(void)th::plan(large.b,broken,admitted);},sp::Fault::graph_unmatched);
    refuse([&]{(void)th::plan(large.b,std::span<const Match>{large.g}.first(large_n-1U),admitted);},sp::Fault::graph_extent);
    const std::vector<std::uint32_t> empty_prefix, flat(9U), bad_first{1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U},
        too_high{0U, 257U, 258U, 259U, 260U, 261U, 262U, 263U, 264U};
    for (const auto* p : {&empty_prefix, &flat, &bad_first, &too_high}) {
        ep::Work w{};
        refuse([&] { (void)ep::detail::optimize(*p, g, w, nullptr); }, ep::Fault::geometry);
        mn::Actual actual{};
        refuse([&] { (void)mn::detail::optimize(*p, g, w, actual, nullptr); }, ep::Fault::geometry);
        refuse([&] { (void)independent::optimize(*p, g); }, ep::Fault::geometry);
    }
}
// Frozen prospective R0a neutral fixtures. The 99 exact UTF-8 digests and
// every modeled/actual counter were sealed before the C++ candidate.
struct FrozenTree {
    std::size_t n{};
    bool later{}, sparse{};
    std::size_t outputs{};
    std::string_view sha{};
    std::array<std::uint64_t, 6U> work{};
};
constexpr std::array<FrozenTree, 32U> frozen_trees{{
    {1U, false, false, 3U, "7b19a2d132da9fb278c7e8088520e46a218498bf096134dd0565dc5fd0a215b9", {1ULL, 0ULL, 3ULL, 3ULL, 0ULL, 3ULL}},
    {1U, true, true, 3U, "7b19a2d132da9fb278c7e8088520e46a218498bf096134dd0565dc5fd0a215b9", {1ULL, 0ULL, 3ULL, 3ULL, 0ULL, 3ULL}},
    {2U, false, false, 7U, "79d8e784e53b9bf5b383a8c592bb66c30eea4a07bd64e53fd3a9030bcca93e5b", {2ULL, 4ULL, 7ULL, 12ULL, 2ULL, 12ULL}},
    {2U, true, true, 7U, "79d8e784e53b9bf5b383a8c592bb66c30eea4a07bd64e53fd3a9030bcca93e5b", {2ULL, 4ULL, 7ULL, 12ULL, 2ULL, 12ULL}},
    {15U, false, false, 46U, "46ff67099e2ca9b6bd592a3670bd437957024f79e52555f4eeb36a4ae89f1783", {15ULL, 225ULL, 46ULL, 324ULL, 15ULL, 324ULL}},
    {15U, true, true, 25U, "f906ae61502aa265cf6399b510db3b6763b81c73640d65e6058f85cf0c1faea8", {8ULL, 120ULL, 25ULL, 178ULL, 8ULL, 178ULL}},
    {16U, false, false, 49U, "51c0e580b078a81442f8df49ab3be22538b3e92ee985bd9786c517541f48d5e3", {16ULL, 256ULL, 49ULL, 107ULL, 16ULL, 107ULL}},
    {16U, true, true, 25U, "962d5f7de10486f56f01bd842fc5f5234b37917b6fa461e6facd0c675d698641", {8ULL, 128ULL, 25ULL, 52ULL, 8ULL, 52ULL}},
    {17U, false, false, 69U, "83c7e2ecdd33e4466f4becee5b28f3a3869b7f44c56bfaa02f66fc9fc9552db5", {17ULL, 291ULL, 69ULL, 183ULL, 34ULL, 183ULL}},
    {17U, true, true, 37U, "7adf016f94b11065148a183d09a8ca5357dd23aed90d950d133b4f69f8ae8587", {9ULL, 147ULL, 37ULL, 95ULL, 18ULL, 95ULL}},
    {31U, false, false, 125U, "4997e5cba8775fbe8366fae9ea1876add9f5c3edee595c52100137fa840cbbfa", {31ULL, 543ULL, 125ULL, 816ULL, 62ULL, 816ULL}},
    {31U, true, true, 61U, "f125416f8c6e77a6169d9b7bad0501555ea4a3f496b63e26f299b96ca516cf5b", {15ULL, 263ULL, 61ULL, 400ULL, 30ULL, 400ULL}},
    {32U, false, false, 9U, "58a0606a3b4d872fac77ff6c8c9c6faabffea0f4652adb2af323e6a86e7b8dd5", {32ULL, 576ULL, 9ULL, 22ULL, 64ULL, 22ULL}},
    {32U, true, true, 9U, "58a0606a3b4d872fac77ff6c8c9c6faabffea0f4652adb2af323e6a86e7b8dd5", {15ULL, 270ULL, 9ULL, 22ULL, 30ULL, 22ULL}},
    {255U, false, false, 9U, "b2de5b708412886fc8425160f7d91dad182f9e3fab2a6e79ee4830a1dd863b9b", {255ULL, 8145ULL, 9ULL, 106ULL, 510ULL, 106ULL}},
    {255U, true, true, 9U, "d930ccba2123e80f80f84dabfe9f3ab4eabc85ac986968fd8ec386431b3fcf38", {111ULL, 3545ULL, 9ULL, 106ULL, 222ULL, 106ULL}},
    {256U, false, false, 9U, "e7408e63eb299ad532ce3a059406c71c9a445880fd8ec7eed218b9be5447dec0", {256ULL, 8192ULL, 9ULL, 19ULL, 512ULL, 19ULL}},
    {256U, true, true, 9U, "ca24ca512fd66c8eb948f9637eaa560f1ef20ce70a075fc4e68ab21a4323a518", {111ULL, 3552ULL, 9ULL, 19ULL, 222ULL, 19ULL}},
    {257U, false, false, 11U, "7048aca04b9217ee331feebc5e67f966e440993a944ba5d7a151500c35a0e764", {257ULL, 8708ULL, 11ULL, 28ULL, 771ULL, 28ULL}},
    {257U, true, true, 11U, "2dd93ff85f781b7de84eed02b7ec64acb39636417663a447be3e5d66a23ed028", {112ULL, 3778ULL, 11ULL, 28ULL, 336ULL, 28ULL}},
    {4095U, false, false, 86U, "f7ca71b1e57172e0dc3c060832e5fe6097f82a7e06d40c2d2327ad498ed25bab", {4095ULL, 196545ULL, 86ULL, 1044ULL, 12285ULL, 1044ULL}},
    {4095U, true, true, 41U, "8b73e6508f3c499809df67ee2b9fc9d2712f1ba2abc8263e435bede48b84ef3f", {1757ULL, 84329ULL, 41ULL, 513ULL, 5271ULL, 513ULL}},
    {4096U, false, false, 86U, "0b79b3bb620283b8078ea963fa48a5909773f6661d53b4e534ce0020a300ae81", {4096ULL, 196608ULL, 86ULL, 252ULL, 12288ULL, 252ULL}},
    {4096U, true, true, 41U, "d1a7a046b71b6a92dac8a3be4d269edc4f4919d35520ad80daec6286b237d7d9", {1757ULL, 84336ULL, 41ULL, 117ULL, 5271ULL, 117ULL}},
    {4097U, false, false, 103U, "e6c6be98f0b6983e6df4ced5b3f5d599969404c5e9b30e818e12f0e97bff6d53", {4097ULL, 204805ULL, 103ULL, 321ULL, 16388ULL, 321ULL}},
    {4097U, true, true, 49U, "de970ccc30d146899d2c2dd7c0a349afbde460487344e8a6f9e732ed26cbb574", {1757ULL, 87805ULL, 49ULL, 150ULL, 7028ULL, 150ULL}},
    {65535U, false, false, 1537U, "2b40a546457b523c3516cb7e8bde7553b113682484d9d0ae5f7ae2a80c0b034b", {65535ULL, 4194225ULL, 1537ULL, 20024ULL, 262140ULL, 20024ULL}},
    {65535U, true, true, 667U, "0425cc23b422fbf966426c7fe097cf572ce0a6fc438768d46316a673d57907ec", {28088ULL, 1797625ULL, 667ULL, 8714ULL, 112352ULL, 8714ULL}},
    {65536U, false, false, 1543U, "b23899822082ee930eab4001932f014ca3f9f68c79ab0b35cabeb9056160862d", {65536ULL, 4194304ULL, 1543ULL, 4879ULL, 262144ULL, 4879ULL}},
    {65536U, true, true, 667U, "2ac39ea081ac5c3ae13df71f7cfd3b86bae808474f24363591bb6d623c32cc17", {28088ULL, 1797632ULL, 667ULL, 2106ULL, 112352ULL, 2106ULL}},
    {65537U, false, false, 1543U, "a09c0d396c6ea1fed0e2626f18d11a1890b4ee958590f019f52867340b837274", {65537ULL, 4325382ULL, 1543ULL, 5138ULL, 327685ULL, 5138ULL}},
    {65537U, true, true, 667U, "2d96f65d4fd0c7a0009d7eecbf216dfe8ec410e6ecff74393daee51b63d3ea83", {28089ULL, 1853814ULL, 667ULL, 2218ULL, 140445ULL, 2218ULL}},
}};
struct FrozenDp {
    std::size_t n{}, profile{};
    std::uint32_t score{};
    std::string_view sha{};
    std::array<std::uint64_t, 8U> work{};
};
constexpr std::array<FrozenDp, 66U> frozen_dp{{
    {8U, 0U, 136U, "ae0ac1996cb9e2f21b7a5421531baced3337d077c8e3c9f79ebf6ae41d276b6d", {9ULL, 81ULL, 9ULL, 37ULL, 9ULL, 37ULL, 0ULL, 8ULL}},
    {8U, 1U, 752U, "7e0a9b5a4960ec888ad08ab0e5c6c2497b337e4d02458671bcc018160aeea85a", {12ULL, 108ULL, 13ULL, 41ULL, 12ULL, 41ULL, 4ULL, 8ULL}},
    {8U, 2U, 624U, "548c803fdced122621adebe945c78d2441c76829a4edad745abbae09830921cf", {12ULL, 108ULL, 15ULL, 45ULL, 12ULL, 45ULL, 6ULL, 8ULL}},
    {8U, 3U, 690U, "04da8c5a31cd3d90a00cc9f5299204cf44149fe90ee93c303191278dd7d90b36", {13ULL, 117ULL, 13ULL, 41ULL, 13ULL, 41ULL, 4ULL, 8ULL}},
    {8U, 4U, 602U, "72ca58b4ec2c05def9343d56f14894c65656de6efc31989f7ad59b3796080432", {12ULL, 108ULL, 14ULL, 42ULL, 12ULL, 42ULL, 5ULL, 8ULL}},
    {8U, 5U, 637U, "33707c70df9acf0b927ed973933a5063e26bd99af48612ad3d303af74155111a", {12ULL, 108ULL, 14ULL, 44ULL, 12ULL, 44ULL, 5ULL, 8ULL}},
    {15U, 0U, 143U, "af4b1e4732312eededb10a89e64a246afff239c95bc26cc190d63948986a5fd4", {16ULL, 256ULL, 16ULL, 121ULL, 16ULL, 121ULL, 0ULL, 15ULL}},
    {15U, 1U, 864U, "7b0850b89aef462387f8e47ebf0b045b1b37445598c7ba1207083556d784c99e", {25ULL, 400ULL, 33ULL, 144ULL, 25ULL, 144ULL, 17ULL, 15ULL}},
    {15U, 2U, 864U, "4b29c05b423d45a4b68f4c0041c5a32d031c663f045117f9f7b55e891b175165", {25ULL, 400ULL, 40ULL, 162ULL, 25ULL, 162ULL, 24ULL, 15ULL}},
    {15U, 3U, 1089U, "275e1f3abd56188ba62c73201d81c333df884a82aaf0fcb47b64c20b766750f0", {24ULL, 384ULL, 34ULL, 152ULL, 24ULL, 152ULL, 18ULL, 15ULL}},
    {15U, 4U, 838U, "a56d0996ac3eb4ae7f573db3ae87c63060d69790d3e4141d238879ab416cff88", {25ULL, 400ULL, 35ULL, 147ULL, 25ULL, 147ULL, 19ULL, 15ULL}},
    {15U, 5U, 420U, "9845202c62c484379d8ed69af55ff127799a240b1a0d7600f1f874170dbd393e", {25ULL, 400ULL, 40ULL, 166ULL, 25ULL, 166ULL, 24ULL, 15ULL}},
    {16U, 0U, 144U, "1bb4d5d69fc2500f7a357ba6d71e8791aa96936896aa9761878144d9f55d609e", {17ULL, 291ULL, 17ULL, 122ULL, 34ULL, 122ULL, 0ULL, 16ULL}},
    {16U, 1U, 656U, "c620d9743da7395a9dd9ec4adaf8453aee191a8037ea3810feee5d832606d3ff", {27ULL, 471ULL, 39ULL, 159ULL, 54ULL, 159ULL, 22ULL, 16ULL}},
    {16U, 2U, 656U, "81d5d752554d0e19ced044e1328bf9ef99eb72d49ac0da8324fad1b5fbb36625", {26ULL, 453ULL, 44ULL, 173ULL, 52ULL, 173ULL, 27ULL, 16ULL}},
    {16U, 3U, 1038U, "c2b319fb13cf8a61a15aa76bb7c3137677d5001295548bbc3df6b908b850a928", {27ULL, 471ULL, 34ULL, 149ULL, 54ULL, 149ULL, 17ULL, 16ULL}},
    {16U, 4U, 1225U, "229de17af9ae6b5601137f474fc28722c6e2885b76e0d3ef73af46271907060a", {26ULL, 453ULL, 35ULL, 144ULL, 52ULL, 144ULL, 18ULL, 16ULL}},
    {16U, 5U, 654U, "955e6edbcca24b1d843bbc508b6fe6a77089034ae33d972800ac2137979c29d1", {27ULL, 471ULL, 37ULL, 154ULL, 54ULL, 154ULL, 20ULL, 16ULL}},
    {17U, 0U, 145U, "2fd5389a4c3599defe772a7d82ae6ddd84ac800ab4d5e7da79b2af22f38666da", {18ULL, 296ULL, 18ULL, 139ULL, 36ULL, 139ULL, 0ULL, 17ULL}},
    {17U, 1U, 896U, "1b349c89864b78507c61a446af77da5b6cd14bf22bc2c9a4a8fe93e9126f4d69", {28ULL, 476ULL, 38ULL, 169ULL, 56ULL, 169ULL, 20ULL, 17ULL}},
    {17U, 2U, 896U, "441387a0f216cd5442ba62d4df7361084544809ac830c2413dd99b76958942df", {29ULL, 494ULL, 43ULL, 178ULL, 58ULL, 178ULL, 25ULL, 17ULL}},
    {17U, 3U, 858U, "a8379cb0f643c0fa0ad65f9abdc98d955cd7a492b152487422a89170066e97e9", {28ULL, 476ULL, 40ULL, 175ULL, 56ULL, 175ULL, 22ULL, 17ULL}},
    {17U, 4U, 644U, "da363cb176787f099ac022f85d92cb62d413eaf2096342c3b1f4e3ff60425820", {29ULL, 494ULL, 49ULL, 196ULL, 58ULL, 196ULL, 31ULL, 17ULL}},
    {17U, 5U, 633U, "8f157c15c857ce19fc6f256a2ed0c8339b8ea57186281c0ef1d1d3c5193963d9", {28ULL, 476ULL, 43ULL, 184ULL, 56ULL, 184ULL, 25ULL, 17ULL}},
    {31U, 0U, 159U, "1ed832fe5d107420fc2f315b9305a0504f93934fe285cef08881623914a7ca7f", {32ULL, 576ULL, 32ULL, 482ULL, 64ULL, 482ULL, 0ULL, 31ULL}},
    {31U, 1U, 960U, "9f67ef39af3549f839a7057af10e96b21739351d3a8cea112fed95ce5f76dbe4", {54ULL, 972ULL, 92ULL, 643ULL, 108ULL, 643ULL, 60ULL, 31ULL}},
    {31U, 2U, 688U, "1cb0d84e1203612c2f1350374046b74dadc3c1d35c823ee044094024d8f5c44b", {53ULL, 954ULL, 106ULL, 688ULL, 106ULL, 688ULL, 74ULL, 31ULL}},
    {31U, 3U, 961U, "908470bf22a78ab54025f58e8a9615c09030427a4d5986fef974bfa8702672ad", {54ULL, 972ULL, 95ULL, 629ULL, 108ULL, 629ULL, 63ULL, 31ULL}},
    {31U, 4U, 987U, "7cb24b46905d413616c831087fdf5ca8608ae54c82aabc183ee8839ba08963d2", {53ULL, 954ULL, 92ULL, 596ULL, 106ULL, 596ULL, 60ULL, 31ULL}},
    {31U, 5U, 789U, "5484cf37abfad180155c7b13ac2d19527591afd4d8210e512c30fa2f6cfc5130", {54ULL, 972ULL, 96ULL, 644ULL, 108ULL, 644ULL, 64ULL, 31ULL}},
    {32U, 0U, 160U, "28547922fbbbe480c0e7c089b77d9f69054b02b85ce6da61834a98464174de6d", {33ULL, 612ULL, 33ULL, 259ULL, 66ULL, 259ULL, 0ULL, 32ULL}},
    {32U, 1U, 928U, "513323da5dc023a944b8ca92070f5bbd0dad57d9814d72713f250cb089c12f29", {55ULL, 1030ULL, 99ULL, 443ULL, 110ULL, 443ULL, 66ULL, 32ULL}},
    {32U, 2U, 896U, "cfcf68db633330adf9cc6a932a3a1ad10f12cc24b31f09aee84e9bba65f7558a", {56ULL, 1049ULL, 102ULL, 427ULL, 112ULL, 427ULL, 69ULL, 32ULL}},
    {32U, 3U, 947U, "3696b82ae42260f98754268bcb6e469f7d4fe22d6c863c1defa8bfb49d6c0f69", {55ULL, 1030ULL, 100ULL, 429ULL, 110ULL, 429ULL, 67ULL, 32ULL}},
    {32U, 4U, 861U, "8154f49bd979d2de9b91020adce18dd34b8d17a486e8f88d2f5d30763c231930", {56ULL, 1049ULL, 108ULL, 458ULL, 112ULL, 458ULL, 75ULL, 32ULL}},
    {32U, 5U, 1192U, "96510c05dd43c9f3d0184deb45d7a05d2f9de9b800912dac313520397dee99a7", {55ULL, 1030ULL, 97ULL, 402ULL, 110ULL, 402ULL, 64ULL, 32ULL}},
    {63U, 0U, 191U, "d1e1dbd53ac071a4b107216c0ffa4b97cd53137d21453efd8f0ecc1eb74d9bf6", {64ULL, 1280ULL, 64ULL, 1252ULL, 128ULL, 1252ULL, 0ULL, 63ULL}},
    {63U, 1U, 1344U, "f775d16e00cf69258852c85a134722152a71aafaf8b1e7723d6a27eb9a9799b5", {111ULL, 2220ULL, 239ULL, 1957ULL, 222ULL, 1957ULL, 175ULL, 63ULL}},
    {63U, 2U, 1344U, "73ecde3f210cfeb9e6560de67d0361e4b004747806785ccc40e2f4f252f7d211", {111ULL, 2220ULL, 253ULL, 2007ULL, 222ULL, 2007ULL, 189ULL, 63ULL}},
    {63U, 3U, 1260U, "5901b23281503195bb183ef5557264056b10a8dd78e5e8ca0ac93decf6cef650", {112ULL, 2240ULL, 236ULL, 1913ULL, 224ULL, 1913ULL, 172ULL, 63ULL}},
    {63U, 4U, 1158U, "0b13fc8b5198665ecfc196f075ab0fa5f10da7a639eabed95becb8f813606a7b", {111ULL, 2220ULL, 246ULL, 1906ULL, 222ULL, 1906ULL, 182ULL, 63ULL}},
    {63U, 5U, 885U, "0d3de15d8d111304f40a2a34e1c4dfc72eff5e2d2db02a428eb90719ef5271f7", {111ULL, 2220ULL, 254ULL, 1987ULL, 222ULL, 1987ULL, 190ULL, 63ULL}},
    {127U, 0U, 255U, "0cc225f392572cd73d76ca5606d00f0c80663ad67cc55dec9132a8f4cf2ea107", {128ULL, 3072ULL, 128ULL, 2984ULL, 256ULL, 2984ULL, 0ULL, 127ULL}},
    {127U, 1U, 1056U, "3b211da694d3c87e3972f65b51b13cc44b6aa8fbf2684392ad9d4786e4089e66", {226ULL, 5424ULL, 617ULL, 5802ULL, 452ULL, 5802ULL, 489ULL, 127ULL}},
    {127U, 2U, 1184U, "7a1cf69752139852c00bc1cb425b7a06c18866c34443b5f0ecdf91361fcf52ad", {227ULL, 5448ULL, 612ULL, 5687ULL, 454ULL, 5687ULL, 484ULL, 127ULL}},
    {127U, 3U, 1233U, "3e19b707766b5eebe590f6ec6ed2cf8bc61db1c76880d93b211e1cf67459be05", {226ULL, 5424ULL, 598ULL, 5613ULL, 452ULL, 5613ULL, 470ULL, 127ULL}},
    {127U, 4U, 811U, "98ea63707029354806783bef313778c8528dcb0ed37daae8464cc8e8a181afb3", {227ULL, 5448ULL, 611ULL, 5667ULL, 454ULL, 5667ULL, 483ULL, 127ULL}},
    {127U, 5U, 972U, "2e61c15473edf1f8efffb761a4cb7bee61407ea60a668042e1f24bb1d96fdcec", {226ULL, 5424ULL, 599ULL, 5673ULL, 452ULL, 5673ULL, 471ULL, 127ULL}},
    {128U, 0U, 384U, "f61dfeb168b20a1d3875021af794b0949dc7b6eccc449e01393ca1a059133c22", {129ULL, 3210ULL, 129ULL, 1417ULL, 258ULL, 1417ULL, 0ULL, 128ULL}},
    {128U, 1U, 1344U, "e87869221deda3d16539a591b1cd43bc6261ce4057642ece130a6c945584e8d8", {228ULL, 5685ULL, 611ULL, 3981ULL, 456ULL, 3981ULL, 482ULL, 128ULL}},
    {128U, 2U, 1088U, "a1f9a92b0b46823063b4c567babd42e7d066b7f3760d8cc748753d528ea4ef54", {228ULL, 5685ULL, 597ULL, 3991ULL, 456ULL, 3991ULL, 468ULL, 128ULL}},
    {128U, 3U, 1554U, "96a42af19524a6f2069822445f7223f7b5cf5114df3e989a694c3d146e4ee2bc", {229ULL, 5710ULL, 575ULL, 4009ULL, 458ULL, 4009ULL, 446ULL, 128ULL}},
    {128U, 4U, 1025U, "85a735fbf4df801fe8fcbaab945eac5c9e3cefca6653048e25fc289c1ebbac21", {228ULL, 5685ULL, 591ULL, 4100ULL, 456ULL, 4100ULL, 462ULL, 128ULL}},
    {128U, 5U, 1052U, "4be41d2adeca1758c49630fa3acbd785e37f580d817e2e7613ac6f9f7e450442", {228ULL, 5685ULL, 622ULL, 4301ULL, 456ULL, 4301ULL, 493ULL, 128ULL}},
    {129U, 0U, 385U, "48e5fdb9a6e92ecab40a3b3d8b06136a20b885657a4a5ba8d9ad63dd4c9314b3", {130ULL, 3222ULL, 131ULL, 1546ULL, 260ULL, 1546ULL, 0ULL, 130ULL}},
    {129U, 1U, 1152U, "ca55e64c5f9e6501e2d0c6e417df0e056a3430c59540f056317ac73f957c9b92", {230ULL, 5722ULL, 620ULL, 4401ULL, 460ULL, 4401ULL, 489ULL, 130ULL}},
    {129U, 2U, 1648U, "e4dd9acae61b7e99ce86cb327d9a69e3a7793d8e13502e10f31e42e520076a8a", {230ULL, 5722ULL, 620ULL, 4283ULL, 460ULL, 4283ULL, 489ULL, 130ULL}},
    {129U, 3U, 1365U, "cb05c1d8baa4115472d275d334aea8a693d1cf2c7d910ca36e32b7673db29e41", {230ULL, 5722ULL, 613ULL, 4420ULL, 460ULL, 4420ULL, 482ULL, 130ULL}},
    {129U, 4U, 965U, "65d20adb13510d47bb3a378309f4918b5fcfdf4fa256c9ecb9241d36c09a4f6d", {230ULL, 5722ULL, 634ULL, 4295ULL, 460ULL, 4295ULL, 503ULL, 130ULL}},
    {129U, 5U, 867U, "a3b59885ec229c06385f734945520a0f63e6dc03d152556605dfcfbaf5351f9e", {230ULL, 5722ULL, 613ULL, 4120ULL, 460ULL, 4120ULL, 482ULL, 130ULL}},
    {160U, 0U, 416U, "6ac69e2c68d4a64b0ba3cea14eb2d7dd46904ce2f2dc569eb53027435ab4e4a8", {161ULL, 4332ULL, 193ULL, 2381ULL, 322ULL, 2381ULL, 0ULL, 192ULL}},
    {160U, 1U, 1056U, "e174c920102bc57e73c1118d9297d8a5ecd3f10f569bb0449a86380b49c8cf32", {286ULL, 7707ULL, 863ULL, 6618ULL, 572ULL, 6618ULL, 670ULL, 192ULL}},
    {160U, 2U, 1184U, "fcffe28ff67eb09eb22142d7658fa76cd30413749029fc0ebd5912609fa23c14", {286ULL, 7707ULL, 854ULL, 6508ULL, 572ULL, 6508ULL, 661ULL, 192ULL}},
    {160U, 3U, 1662U, "c70143da461964dc38928521520c0f41800b03ab95bb8ba3ce0a96bcf8c383a6", {285ULL, 7680ULL, 825ULL, 6385ULL, 570ULL, 6385ULL, 632ULL, 192ULL}},
    {160U, 4U, 1117U, "ab7e586b9e4e21f067de24f1b1b13be4b89ee1196ca1b6e9099df3d863cc5976", {286ULL, 7707ULL, 820ULL, 6160ULL, 572ULL, 6160ULL, 627ULL, 192ULL}},
    {160U, 5U, 1349U, "81e7ca78b01d481584a57d8d70737451f1150251f1376e719a88c7821f1c4ab9", {286ULL, 7707ULL, 815ULL, 6227ULL, 572ULL, 6227ULL, 622ULL, 192ULL}},
}};
template <class V> void json_unsigned(std::string& out, V number) {
    out += std::to_string(number);
}
void comma(std::string& out) { out += ','; }
void quote(std::string& out, std::string_view word) {
    out += '"'; out += word; out += '"';
}
template <class Array> void numbers(std::string& out, const Array& values) {
    out += '[';
    bool first = true;
    for (auto x : values) {
        if (!first) comma(out);
        first = false;
        json_unsigned(out, x);
    }
    out += ']';
}
std::string text_hash(std::string_view s) {
    return hash(std::as_bytes(std::span<const char>{s.data(), s.size()}));
}
std::array<std::uint64_t, 6U> counters(const ep::Work& w, const mn::Actual& a) {
    return {w.sets, w.children, w.queries, w.nodes, a.parent_joins, a.cover_visits};
}
template <std::size_t N> void add_counters(std::array<std::uint64_t,8U>& totals,
                                         const std::array<std::uint64_t,N>& w) {
    for (std::size_t i=0U; i<N; ++i) totals[i]+=w[i];
}
void frozen_minima() {
    case_id = 20U;
    std::array<std::uint64_t, 8U> totals{};
    std::string aggregate = "[";
    bool first_profile = true;
    for (const auto& f : frozen_trees) {
        ep::Work old_work{}, new_work{};
        mn::Actual actual{};
        ep::detail::ChargedMinima old(f.n, f.later, old_work);
        mn::detail::MonotoneMinima now(f.n, f.later, new_work, actual);
        std::string rows = "[";
        std::size_t seen = 0U;
        auto get = [&](std::size_t lo, std::size_t hi) {
            const auto prior = old.query(lo, hi), result = now.query(lo, hi);
            check(prior.price == result.price && prior.ordinal == result.ordinal);
            if (seen != 0U) comma(rows);
            ++seen;
            numbers(rows, std::array<std::uint64_t,4U>{lo,hi,result.price,result.ordinal});
        };
        get(0U, f.n);
        for (auto i = f.n; i != 0U;) {
            --i;
            if (f.sparse && i != 0U && i != f.n-1U && (i*17U+13U)%7U>=3U)
                continue;
            const auto v = static_cast<std::uint32_t>(1U+(i*37U+f.n*11U+(i>>3U))%97U);
            old.set(i,v);
            now.set(i,v);
            if (f.n<32U || i==0U || i==f.n-1U || new_work.sets%257U==0U) {
                get(0U,f.n); get(i,i+1U);
                for (std::size_t cut : {16U,256U,4096U})
                    if (cut < f.n) get(cut-2U,(std::min)(f.n,cut+2U));
                if (f.n>1U) get(i<2U?0U:i-2U,(std::min)(f.n,i+3U));
            }
        }
        rows += ']';
        const auto w = counters(new_work,actual);
        check(seen==f.outputs && text_hash(rows)==f.sha && w==f.work && old_work==new_work);
        add_counters(totals,w);
        if (!first_profile) comma(aggregate);
        first_profile=false;
        aggregate+="[\"tree\",";
        json_unsigned(aggregate,f.n);comma(aggregate);json_unsigned(aggregate,static_cast<unsigned>(f.later));
        comma(aggregate);json_unsigned(aggregate,static_cast<unsigned>(f.sparse));comma(aggregate);
        json_unsigned(aggregate,seen);comma(aggregate);quote(aggregate,f.sha);
        for (auto x:w) {comma(aggregate);json_unsigned(aggregate,x);}
        aggregate+=']';
    }
    for (const auto& f : frozen_dp) {
        Graph g(f.n);
        std::vector<std::uint32_t> prefix(f.n+1U);
        for (std::size_t i=0U;i<f.n;++i) {
            const auto price=f.profile==0U?1U:f.profile==1U?128U:f.profile==2U?256U:
                1U+(i*19U+f.n*7U+f.profile*31U)%256U;
            prefix[i+1U]=prefix[i]+static_cast<std::uint32_t>(price);
            const auto remaining=f.n-i;
            if (i!=0U && remaining>=4U && (i*13U+f.profile*19U+f.n)%5U!=0U && f.profile!=0U)
                row(g,i,1U+(i*17U+f.profile*13U)%i,4U+(i*29U+f.profile*37U+f.n)%(remaining-3U));
        }
        ep::Work old_work{},new_work{};
        mn::Actual actual{};
        const auto before=ep::detail::optimize(prefix,g,old_work,nullptr);
        const auto after=mn::detail::optimize(prefix,g,new_work,actual,nullptr);
        check(before.score==after.score && before.start==after.start && before.length==after.length && old_work==new_work);
        std::string rows="[";
        json_unsigned(rows,after.score);comma(rows);numbers(rows,after.start);comma(rows);numbers(rows,after.length);rows+=']';
        const auto w0=counters(new_work,actual);
        const std::array<std::uint64_t,8U> w{w0[0],w0[1],w0[2],w0[3],w0[4],w0[5],new_work.length_queries,new_work.start_queries};
        check(after.score==f.score && text_hash(rows)==f.sha && w==f.work);
        add_counters(totals,w);
        comma(aggregate);aggregate+="[\"dp\",";
        json_unsigned(aggregate,f.n);comma(aggregate);json_unsigned(aggregate,f.profile);comma(aggregate);
        json_unsigned(aggregate,after.score);comma(aggregate);quote(aggregate,f.sha);
        for(auto x:w){comma(aggregate);json_unsigned(aggregate,x);}
        aggregate+=']';
    }
    aggregate+=']';
    check(hash(std::as_bytes(std::span<const char>{aggregate.data(),aggregate.size()}))=="65a6ac1e31b1757ada2e04fdab07b29d0d4ca5fcfff7eca01ab889f97eff1002");
    check(totals==std::array<std::uint64_t,8U>{306856ULL,19224521ULL,24511ULL,178786ULL,1292601ULL,178786ULL,12328ULL,4554ULL});
    ep::Work w{};mn::Actual a{};
    refuse([&]{mn::detail::MonotoneMinima t(0U,false,w,a);},ep::Fault::geometry);
    refuse([&]{mn::detail::MonotoneMinima t(65538U,true,w,a);},ep::Fault::geometry);
    mn::detail::MonotoneMinima t(17U,true,w,a);
    t.set(16U,3U);t.set(8U,3U);
    const auto before=w;const auto before_actual=a;
    constexpr auto bad=(std::numeric_limits<std::size_t>::max)();
    refuse([&]{t.set(bad,1U);},ep::Fault::price);
    refuse([&]{t.set(17U,1U);},ep::Fault::price);
    refuse([&]{t.set(0U,ep::unavailable);},ep::Fault::price);
    refuse([&]{t.set(8U,1U);},ep::Fault::price);
    refuse([&]{t.set(9U,1U);},ep::Fault::price);
    refuse([&]{(void)t.query(bad,1U);},ep::Fault::geometry);
    refuse([&]{(void)t.query(4U,4U);},ep::Fault::geometry);
    refuse([&]{(void)t.query(0U,18U);},ep::Fault::geometry);
    refuse([&]{(void)t.query(6U,5U);},ep::Fault::geometry);
    check(w==before && a==before_actual);
    const auto result=t.query(0U,17U);
    check(result.price==3U && result.ordinal==16U);
}
// Independent frozen R0 work-scale rows; this streaming test verifier
// never expands the old public SHA input cap or allocates the whole row set.
class ScaleRowHash final {
  public:
    void feed(std::string_view text) {
        check(total_<=2459664U && text.size()<=2459664U-total_);
        for(char c:text){
            block_[used_++]=static_cast<Byte>(static_cast<unsigned char>(c));
            ++total_;
            if(used_==64U){dg::detail::sha_block(state_,std::span<const Byte,64U>(block_));used_=0U;}
        }
    }
    std::string finish(){
        check(total_==2459664U && used_<64U);
        std::fill(block_.begin()+static_cast<std::ptrdiff_t>(used_),block_.end(),Byte{0});
        block_[used_]=Byte{0x80};
        if(used_>55U){dg::detail::sha_block(state_,std::span<const Byte,64U>(block_));block_.fill(Byte{0});}
        const auto bits=static_cast<std::uint64_t>(total_)*8U;
        for(unsigned i=0U;i<8U;++i)block_[63U-i]=static_cast<Byte>((bits>>(8U*i))&255U);
        dg::detail::sha_block(state_,std::span<const Byte,64U>(block_));
        constexpr std::string_view hex="0123456789abcdef";
        std::string out;
        for(auto word:state_)for(unsigned i=0U;i<8U;++i)out.push_back(hex[(word>>(28U-4U*i))&15U]);
        return out;
    }
  private:
    dg::detail::Hash state_{0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U};
    std::array<Byte,64U> block_{};
    std::size_t used_{},total_{};
};
void scale_rows(){
    case_id=20U;
    constexpr std::array<std::size_t,15U> boundaries{1U,15U,16U,17U,255U,256U,257U,1024U,1791U,1792U,1793U,4095U,4096U,65535U,65536U};
    std::array<std::uint64_t,5U> increment{};
    std::array<std::uint64_t,6U> hist{};
    std::uint64_t all_old=0U,all_joins=0U,all_saved=0U,previous=0U,brute_joins=0U;
    std::size_t old=0U,mono=0U,first=0U,directed=0U;
    ScaleRowHash hash_rows;
    for(std::uint64_t e=1U;e<=65537U;++e){
        std::uint64_t child=1U;
        for(auto& cost:increment){
            const auto prior=(e-1U)%(16U*child);
            const auto c0=(prior+child-1U)/child,c1=(prior+child)/child;
            cost+=c1+prior*(c1-c0);child*=16U;
        }
        if(e==1U)continue;
        const auto n=static_cast<std::size_t>(e-1U);
        const auto got=th::geometry(n,n);
        std::uint32_t height=0U;
        for(std::uint64_t extent=e;extent>1U;extent=(extent+15U)/16U)++height;
        std::uint64_t c=0U;
        for(std::uint32_t l=0U;l<height;++l)c+=increment[l];
        const auto j=e*height;
        check(got.levels==height && got.old_children==c && got.new_joins==j && got.saved==c-j && got.saved>previous);
        previous=got.saved;
        const bool eligible=got.route==th::Route::monotone;
        check(eligible==(n>=1792U) && (eligible || got.route==th::Route::old));
        if(eligible){++mono;if(first==0U)first=n;}else{++old;check(first==0U);}
        ++hist[height];all_old+=c;all_joins+=j;all_saved+=got.saved;
        std::string row;
        const std::array<std::uint64_t,7U> fields{n,e,height,c,j,got.saved,static_cast<std::uint64_t>(eligible)};
        for(std::size_t k=0U;k<fields.size();++k){
            if(k!=0U)row+=',';
            std::array<char,32U> digits{};
            const auto r=std::to_chars(digits.data(),digits.data()+digits.size(),fields[k]);
            check(r.ec==std::errc{});row.append(digits.data(),r.ptr);
        }
        row+='\n';hash_rows.feed(row);
        if(std::binary_search(boundaries.begin(),boundaries.end(),n)){
            std::uint64_t bc=0U,bj=0U;
            for(std::uint64_t pos=0U;pos<e;++pos){
                auto extent=e,at=pos;
                while(extent>1U){
                    const auto parent=at/16U;
                    bc+=(std::min)(extent,16U*(parent+1U))-16U*parent;
                    ++bj;at=parent;extent=(extent+15U)/16U;
                }
            }
            check(bc==c && bj==j);brute_joins+=bj;++directed;
        }
    }
    check(old==1791U && mono==63745U && first==1792U && directed==15U && brute_joins==639862U &&
          all_old==126340806397ULL && all_joins==8581969660ULL && all_saved==117758836737ULL && previous==3997697U);
    check(hist==std::array<std::uint64_t,6U>{0U,15U,240U,3840U,61440U,1U});
    check(hash_rows.finish()=="8115ee61224d8b44117d6bf2bf184fd039478e5e07a88c79d7bef4d3d2d47c6d");
    constexpr std::array<std::array<std::size_t,2U>,6U> bad{{{0U,0U},{65537U,65537U},{1U,0U},{1792U,1791U},{65536U,65535U},{1U,2U}}};
    for(const auto& item:bad)check(th::geometry(item[0U],item[1U])==th::Geometry{});
    for(const auto n:{1U,1791U,1792U,1793U,65536U})check(th::geometry(n,n).route==(n>=1792U?th::Route::monotone:th::Route::old));
}
}  // namespace
int main() {
    check(hash({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    fixed_controls();
    exhaustive();
    tie_controls();
    arithmetic();
    bad_controls();
    frozen_minima();
    scale_rows();
    check(routed_old==2052U && routed_monotone==6U && routed_cold==2058U);
    check(monotone_plans==2058U && monotone_cold==2062U && prior_children==14753820U &&
          parent_joins==1124988U && prior_nodes==18520779U && cover_visits==18520779U);
    std::cout << "FLITZRAM_ENTROPY_PROXY_WORK_SCALE_R1 PASS trees=32 dp=66 tree_refused=11 fixed=12 exhaustive=2046 "
                 "same_plans=2058 same_cold=2062 prior_children=" << prior_children << " parent_joins=" << parent_joins
              << " prior_nodes=" << prior_nodes << " cover_visits=" << cover_visits << " neutral_sets=306856 "
                 "neutral_children=19224521 neutral_joins=1292601 row=65a6ac1e31b1757ada2e04fdab07b29d0d4ca5fcfff7eca01ab889f97eff1002 "
                 "old_fixed=12 logical=226626 changed=3 exhaustive=2046 "
                 "small_logical=18434 small_changed=880 small_verified=7178 cold=4092 tie_cases=4 graph_refusals=22 "
                 "additional_refusals=10 named="
              << ep::maximum_named << " routed_old=" << routed_old << " routed_monotone=" << routed_monotone
              << " routed_cold=" << routed_cold << " threshold=65792 first=1792 rows=65536 directed=15 shape=11 "
                 "row=8115ee61224d8b44117d6bf2bf184fd039478e5e07a88c79d7bef4d3d2d47c6d checks=" << checks
              << " complete=NO corpus=NO timing=NO device=NO default=NO\n";
}
