// Original directed entropy-proxy alternate Plan control. No complete price, corpus, product or device.
#include "owned_entropy_proxy_plan.hpp"
#include "owned_entropy_proxy_plan_oracle.hpp"
#include "owned_v2_sha256.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <iostream>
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
    const std::atomic_bool stop{true};
    refuse([&] { (void)ep::plan(equal, g, {limit, 4U}, &stop); }, ep::Fault::cancelled);
    const std::vector<std::uint32_t> empty_prefix, flat(9U), bad_first{1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U},
        too_high{0U, 257U, 258U, 259U, 260U, 261U, 262U, 263U, 264U};
    for (const auto* p : {&empty_prefix, &flat, &bad_first, &too_high}) {
        ep::Work w{};
        refuse([&] { (void)ep::detail::optimize(*p, g, w, nullptr); }, ep::Fault::geometry);
        refuse([&] { (void)independent::optimize(*p, g); }, ep::Fault::geometry);
    }
}
}  // namespace
int main() {
    check(hash({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    fixed_controls();
    exhaustive();
    tie_controls();
    arithmetic();
    bad_controls();
    std::cout << "FLITZRAM_ENTROPY_PROXY_PLAN_DIRECTED PASS fixed=12 logical=226626 changed=3 exhaustive=2046 "
                 "small_logical=18434 small_changed=880 small_verified=7178 cold=4092 tie_cases=4 graph_refusals=22 "
                 "additional_refusals=10 named="
              << ep::maximum_named << " checks=" << checks << " complete=NO corpus=NO device=NO default=NO\n";
}
