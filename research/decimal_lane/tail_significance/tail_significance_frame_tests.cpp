// Original specialist full-frame synthetic controls only. All four Q
// literal frame bodies are frozen by the separately expressed neutral model.
#include "tail_significance_frame.hpp"
#include "tail_significance_frame_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
namespace f = flitz::research::tail_significance_frame;
namespace o = flitz::research::tail_significance_frame_oracle;
namespace p = flitz::research::distance_tail_stripe_frame;
namespace op = flitz::research::distance_tail_stripe_frame_oracle;
namespace d = flitz::research::distance_class_frame;
namespace od = flitz::research::distance_class_frame_oracle;
namespace stripe = flitz::research::distance_tail_stripe;
namespace ac = flitz::research::adaptive_context;
namespace sp = flitz::research::selected_phrase_dependencies::phrase;
using f::Bytes;
using f::View;
void require(bool v) {
    if (!v)
        throw std::runtime_error("private Q frame control failed");
}
unsigned nibble(char c) {
    require((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    return static_cast<unsigned>(c <= '9' ? c - '0' : c - 'a' + 10);
}
Bytes hex(std::string_view s) {
    require(s.size() % 2U == 0U);
    Bytes out(s.size() / 2U);
    for (std::size_t i = 0U; i < out.size(); ++i)
        out[i] = static_cast<std::byte>((nibble(s[2U * i]) << 4U) | nibble(s[2U * i + 1U]));
    return out;
}
struct Kat {
    std::size_t n, start, count;
    bool cycle;
    std::size_t raw, sites, d_bytes, p_bytes, q_bytes;
    ac::Work tail;
    std::string_view frame;
};
const std::array<Kat, 4U> kKats{
    {{512U,
      1U,
      16U,
      false,
      530U,
      0U,
      154U,
      154U,
      154U,
      {0U, 0U, 0U, 0U, 0U},
      "465a44513030303100020000100000000500000000000000120000000c0000005900000001000000100000000a000000"
      "4a0000000100000000000000000000000000000000000000200000000a0000004c00000001000000c00100000e000000"
      "6c00000001000000010000000296e6800000000004000000004000000000000000000010000000000000000000000000"
      "001000000000198d28c6"},
     {65536U,
      32773U,
      128U,
      true,
      65669U,
      1920U,
      408U,
      359U,
      356U,
      {1920U, 377U, 159U, 0U, 9U},
      "465a4451303030310000010080000000050000000000000085000000130000009500000001000000800000000c000000"
      "5c00000001000000f0000000340000009b01000001000000000100000d000000650000000100000000fe000098000000"
      "c004000001000000855552ce65eb800000000f5e6df47800000000142649b49520cca0000000006372fb9f6110d51f87"
      "fe35578010337fbf833bd83adbbaa835a1a74f3c338967e3d166e214e8c4d60000000000000020000000000000000000"
      "000000080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
      "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
      "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
      "00000000000000000000000100000000a5ba33b2"},
     {65536U,
      32773U,
      2048U,
      true,
      67589U,
      30720U,
      1188U,
      495U,
      788U,
      {30720U, 3792U, 1823U, 126U, 11U},
      "465a44513030303100000100000800000500000000000000050800001a000000cb000000010000000008000011000000"
      "8600000001000000000f0000df010000f20e0000010000000010000016000000ab0000000100000000e0000088000000"
      "3d04000001000000855552ce65eb80000000000000000000d59a693f14c000000000142649b49520cca096b63e0bb800"
      "0000006372fb9f6110d51f87fe355780cdc42aee2568f16297c8f78f7c4fb11d6b8776999656be7ceacaba19252c3f21"
      "8c8dfabac9bb5cbed552e40034ad6996bcd26488e0c1653f1185f20dcb821e76fd0ee3581bebeb95bb2246bcad31f06a"
      "30238d76983b30fab5bc1490d5b13c23cedd97dab3d13571be650b15edfbb924956b3764c4ecbe28467477af0e51f632"
      "66c44ffa81e63d017265d1db8d64e0dfcaf6ae9d456e0b93a017cc36922069512addc2bdcbf934d96aff01ecf1b3c722"
      "df315f8a74cec311785cd9efa2eca2be9daff9fa0df3a7621c85d6200b7d2daea51505464c272e9fa4d756953b072d2a"
      "d815fdd6fb4218bea4d13378cf0e4762ef841d4436716da8581c715b95b4f100771ca300d9fc0d0f2cffa40240cda0a2"
      "f6681229ffbb9f4487489712bfb2cdc1daeb23225fa368d1b215bc510ead2c4c0d2733cb25982b3efdcc0485a4d83bbe"
      "3c3e50060809584d4780b434f85c2a211fc4dd0cc2ca9697aa901dea3157e63575e951b3be66df842aa8b4fefb77fdbc"
      "de328c6cbf52b8193aa9e071985a3f4b51b2e34cc7a3682175c977093ad6397fec3d84029cb651af2352d4bc75e65c64"
      "e92d4b3abf56fcb9b1fc2b1dbd848dd294900c86754713d460b9e514ae50000000000000000000000000000000400000"
      "000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000"
      "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
      "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
      "00000000000000000000000800000000cd559a05"},
     {65536U,
      32773U,
      8190U,
      true,
      73729U,
      122850U,
      3139U,
      610U,
      2131U,
      {122850U, 14575U, 7062U, 664U, 13U},
      "465a44513030303100000100fe1f0000050000000000000001200000230000001501000001000000fe1f00001e000000"
      "eb00000001000000fd3b0000230700001139000001000000fc3f0000300000007e010000010000000880000053000000"
      "9702000001000000855552ce65eb80000000000000000000000000000000000000000000004e7800000000142649b495"
      "20cca096b63e0bb6a0e5bd745721fb8858e3f929e0000000006372fb9f6110d51f87fe355780cdc42aee2568f16297c8"
      "f78f7c4fb11d6b8776999656be7ceacaba19252c3f218c8dfabac9bb5cbed552e40034ad6996bcd26488e0c1653f1185"
      "f20dcb821e76fd0ee3581bebeb95bb2246bcad31f06a30238d76983b30fab5bc1490d5b13c23cedd97dab3d13571be65"
      "0b15edfbb924956b3764c4ecbe28467477af0e51f63266c44ffa81e63d017265d1db8d64e0dfcaf6ae9d456e0b93a017"
      "cc369220695131c80b801c9b03863887993466681e1bdc6fa9d78766e8ffb41991d8044f107befa92bff29b466f5ba92"
      "2dbb043de3bc17b8495f0a1032f9b010fdb1308e904acb98664867e0631c53f10cc5cb2f1d20d5d2a8c121092d5894ee"
      "556561d49b3986dc622cb05c0d8e27cbb3443fb38cdb28a131f005e3b9e68df3f45894f8881a6fca1542d4fe5c5851e3"
      "e4ba064525ca6fbe219045bb951b45ce6a12b1c26d9aeaacb8b64c7e84a3a28fa81baf41256538481b934e894e5e8708"
      "1b0fe8c1b4ebdad2a6b92b6daab3bb066ea42c0c63548aa8baf1453422cb76b9bb141b4c73b9be891252f23d34adfda4"
      "bb255b3488bb55a6e265f968d30a495fd58caa3393cbd00d6be13ff80a8e7ae0a657c18ac1fca22bbf1915e06c4baa2a"
      "0c6a753b62d8e707f7290b97709c9989f76534e607c9df2b23631e305ef5c177883a2b43c1885326ca2d47deb6c8c1d1"
      "1321deab0bb0cc2810760e489364fb0daf3d2f655f1a5737d7de194485ab5eeadb9aecfa95ec75e15f05a22f90d69689"
      "64f153baeaeee21fdb786cb7a76a458d15e8379eab74625a465c6cae32272ebeeef3fc54c9ef58862493d9cd615a0a22"
      "aaa597fe09290caca09903f52f41cc3bed13c28a9a1e991b5bbc56517756de6d89fdf2685512b4e00baa627c011403e0"
      "161a90a785cbb3da14905059617c5f0ce6ed81c6002e03bed75f357dd1a7d876c10a6c04dd57d04726e7f4b510a3167f"
      "f614fc0e1c31001668848b9056fcab2dd9d1bc43e7ae463f2443841052af2fa3ca03f1f08ee0151e9e7153cd6e7665e9"
      "8b2a7445c0aeb558c34b93571a3e2ac92d53717e3e28bc94ee26df2f68c47e1d683ae5a860c33935a2acd10266bb75ed"
      "0e5ec5d5cffbef92988a753939a12bc2c7e05a0024e3c3dfa73b039b1f77bb6441695de63d906f2219e9aeff4d233be1"
      "102e1b3f18a3af46f9c2a29ab629c4f2d7594db4214c58040b06e6073bd2094f04de90865063cff49fd6e4d7a839a143"
      "101859064b6d041d8f2e74d7e9c1dba12974f3b97d5839b525e312ef319daa884189cddd48829b7620a0487c6997bbd5"
      "96222c5a84372443ae299b777f5bddc456a9a7714f1e9cbc3e2adcb156ca333a583452e365935a539aed0e8b589061ef"
      "b4f838c48b2b13e176fa7c203a395403b99a04ef80be06db6dda7f7710dd60f2d7ff81f1a09a867104887e4ae82fe532"
      "29b4b2c3e83ed41ffe21400ea94da178265bec480976549eddfc29c47ef67d617a853e8916dc3ccbbbf17ba7212cce8e"
      "a9c1b82aba87cfffb7f917dff8ca556dcb2bf5c5169eaf4258458ead86fb70d252384298c40c32ddaba839c7db4c0890"
      "fbd387b6ad1b6136294b864bb1e9a643b29641eb4de9f471a195a121a90fcf493aca008800e036e2baf553f83966e6b6"
      "bad09562ccb4952d31d86865a295cf199ad36efefeb40ef3a8922d504595a3eb9d3d35b226ce45dd356510ee1de196c2"
      "dad5a0b3cd05ce67887974b4f59435247959f2dd62ac04089854dd9a84758360e2151f1da09d08251f5ba65d18c8f1fa"
      "0d00f5e96bcaf3b289a460f0b7959d34d238611162c9ccfc07a54ba7e763768a4dbbe928b60572cd2200f459d9b2a937"
      "d0ce1e51c5da6947f6de33a9a712c573de4a96532c4d7dcf28b2f74f49c45c03e3757065cf00dd7dba3601ad4b657091"
      "9a108aa23ca0af8fad9ec146b6b14a90b7857530c5f9618027e662585aacd7b90f51b970bff3eded656cba352e480fde"
      "bde7dfc7bdaf89e2695369c7497205b8174838ac99cd5d678c24ad1df7d4933ed362c35de24116f8b80c34ca2bd9d1c6"
      "2221695b52e139dd3f5ca05da9c5c65a045870b7451f859f57f76eddbb74a32461d25387d6108153ce1c639a78fd730e"
      "477b55e9bed208e5acd98cc56d6385124e0ac01a46aa777f0917f1468cd46e70ebc03840b726868971f5f0d1f09f3fd8"
      "f760cc93c56698a1ec873ddcc46bf372becf0c656547d3e44246032fd646264924929f86447fb94a8642ffd005806d10"
      "cd7f3a9b894f8cf7f5898e0d0ca17da0a47cd556981a48788215149105881b660bdcd02eee5f2a6195682b082a3ab49f"
      "ea20ea29cfc4d3dd4df66297d3b546c7bbca58d42739671c52f4f1f4d6636bc7ae3876427c152b62228f2238428b0229"
      "537f43e60ffe1f9b3c8fcf70e0b05e86f095f9ee00c5c33ed4bea84327f0e5e953ccbda3b8e2c12f8aae959a9cba2f17"
      "2369ed2f905c6817975d6211dc66d9703b8a3044b307f21256fe7db4fb9245031017faf0000000000000000000000000"
      "000000000000000000000000000000000000000000000080000000000000000000000000000000000000000000000000"
      "000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000"
      "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
      "000000000000000000000200000000c98636f7"}}};

[[nodiscard]] std::size_t test_run_width(std::size_t value) {
#if defined(FLITZ_RAM_CLEAN_PHRASE_PROFILE)
    require(value <= 65536U);
    return value < 128U ? 1U : (value < 16384U ? 2U : 3U);
#else
    return sp::varint_size(value);
#endif
}
sp::Plan plan(const Kat& k) {
    sp::Plan full{};
    full.phrases.reserve(k.count);
    require(full.phrases.capacity() <= k.count);
    std::size_t pos = 0U;
    for (std::size_t i = 0U; i < k.count; ++i) {
        const auto start = k.start + 4U * i;
        const auto distance = k.cycle ? 32769U + i % 5U : 1U;
        require(start >= distance && start >= pos && start + 4U <= k.n);
        full.raw_lane_price += start - pos + test_run_width(start - pos) + 4U;
        full.phrases.push_back({static_cast<std::uint32_t>(start), static_cast<std::uint32_t>(distance), 4U});
        pos = start + 4U;
    }
    full.raw_lane_price += k.n - pos + test_run_width(k.n - pos);
    full.graph_verified_bytes = 4U * k.count;
    require(full.raw_lane_price == k.raw);
    return full;
}
std::uint32_t get(View wire, std::size_t at) {
    require(at <= wire.size() && wire.size() - at >= 4U);
    std::uint32_t v = 0U;
    for (unsigned j = 0U; j < 4U; ++j)
        v += std::to_integer<std::uint32_t>(wire[at + j]) << (8U * j);
    return v;
}
void put(Bytes& wire, std::size_t at, std::uint32_t v) {
    require(at <= wire.size() && wire.size() - at >= 4U);
    for (unsigned j = 0U; j < 4U; ++j) {
        wire[at + j] = static_cast<std::byte>(v & 255U);
        v >>= 8U;
    }
}
std::uint32_t crc(View b) {
    auto state = UINT32_MAX;
    for (const auto v : b) {
        state ^= std::to_integer<std::uint32_t>(v);
        for (unsigned k = 0U; k < 8U; ++k)
            state = (state >> 1U) ^ ((state & 1U) ? 0x82f63b78U : 0U);
    }
    return ~state;
}
void repair(Bytes& b) {
    require(b.size() >= 4U);
    put(b, b.size() - 4U, crc(View{b}.first(b.size() - 4U)));
}
std::size_t offset(View b, std::size_t row) {
    require(row < 5U);
    std::size_t start = 104U;
    for (std::size_t j = 0U; j < row; ++j)
        start += get(b, 28U + 16U * j);
    require(start <= b.size());
    return start;
}
void compare_other(View first, View second) {
    for (auto k : std::array<std::size_t, 4U>{0U, 1U, 3U, 4U}) {
        const auto at = 24U + 16U * k;
        const auto bytes = get(first, at + 4U);
        require(std::ranges::equal(first.subspan(at, 16U), second.subspan(at, 16U)) &&
                std::ranges::equal(first.subspan(offset(first, k), bytes), second.subspan(offset(second, k), bytes)));
    }
}
template <class F> void held_ref(F&& fn) {
    bool refused = false;
    try {
        fn();
    } catch (const ac::Hold&) {
        refused = true;
    } catch (const flitz::research::distance_class::Hold&) {
        refused = true;
    }
    require(refused);
}
template <class F> void held_oracle(F&& fn) {
    bool refused = false;
    try {
        fn();
    } catch (const flitz::research::adaptive_oracle::Refused&) {
        refused = true;
    } catch (const flitz::research::distance_class_oracle::Refusal&) {
        refused = true;
    }
    require(refused);
}
void controls() {
    std::size_t wins = 0U, ties = 0U, retains = 0U;
    for (const auto& k : kKats) {
        const Bytes source(k.n);
        const auto exact = plan(k);
        const f::Admission cap{f::kNamed, k.n, k.n};
        const auto dr = d::encode_phrase(source, exact, k.n, cap), dor = od::phrase(source, exact, k.n, cap);
        const auto pr = p::encode_phrase(source, exact, k.n, cap), por = op::phrase(source, exact, k.n, cap);
        const auto qr = f::encode_phrase(source, exact, k.n, cap), qor = o::phrase(source, exact, k.n, cap);
        require(dr && dor && pr && por && qr && qor);
        require(dr->body == dor->body && dr->work == dor->work && dr->body.size() == k.d_bytes);
        require(pr->body == por->body && pr->work == por->work && pr->body.size() == k.p_bytes);
        require(qr->body == qor->body && qr->body == hex(k.frame) && qr->work == qor->work &&
                qr->body.size() == k.q_bytes && qr->work.tail == k.tail &&
                qr->work.frame.distance.tail_bits == k.sites && qr->work.frame.lane_count == 5U &&
                qr->body.size() == 108U + qr->work.frame.stored);
        require(qr->work.joins.lower == (k.sites == 0U ? 0U : 14U * k.count) && qr->work.joins.previous_only == 0U);
        compare_other(dr->body, pr->body);
        compare_other(pr->body, qr->body);
        const auto decoded = f::decode(qr->body, cap.named_bytes), independent = o::decode(qr->body, cap.named_bytes);
        require(decoded.bytes == source && independent.bytes == source && decoded.work == qr->work &&
                independent.work == qr->work);
        const auto incumbent = (std::min)(dr->body.size(), pr->body.size());
        const auto strict = f::encode_phrase(source, exact, incumbent, cap);
        const auto strict_oracle = o::phrase(source, exact, incumbent, cap);
        if (k.q_bytes < incumbent) {
            require(strict && strict_oracle && strict->body == qr->body && strict_oracle->body == qr->body);
            ++wins;
        } else {
            require(!strict && !strict_oracle);
            if (k.q_bytes == incumbent)
                ++ties;
            else
                ++retains;
        }
        require(!f::encode_phrase(source, exact, qr->body.size(), cap) &&
                !o::phrase(source, exact, qr->body.size(), cap));
        require(!f::encode_phrase(source, exact, 108U, cap) && !o::phrase(source, exact, 108U, cap));
        held_ref([&] { (void)d::decode(qr->body, cap.named_bytes); });
        held_oracle([&] { (void)od::decode(qr->body, cap.named_bytes); });
        held_ref([&] { (void)p::decode(qr->body, cap.named_bytes); });
        held_oracle([&] { (void)op::decode(qr->body, cap.named_bytes); });
        held_ref([&] { (void)f::decode(dr->body, cap.named_bytes); });
        held_oracle([&] { (void)o::decode(dr->body, cap.named_bytes); });
        held_ref([&] { (void)f::decode(pr->body, cap.named_bytes); });
        held_oracle([&] { (void)o::decode(pr->body, cap.named_bytes); });
    }
    require(wins == 1U && ties == 1U && retains == 2U);
}
void directed() {
    const auto base = hex(kKats[1U].frame);
    std::size_t refused = 0U;
    const auto bad = [&](Bytes b, bool update = true) {
        if (update)
            repair(b);
        held_ref([&] { (void)f::decode(b, f::kNamed); });
        held_oracle([&] { (void)o::decode(b, f::kNamed); });
        ++refused;
    };
    auto b = base;
    b[0U] ^= std::byte{1U};
    bad(b);
    b = base;
    put(b, 8U, 0U);
    bad(b);
    b = base;
    put(b, 8U, 65537U);
    bad(b);
    b = base;
    put(b, 12U, 16385U);
    bad(b);
    b = base;
    put(b, 16U, 4U);
    bad(b);
    b = base;
    put(b, 20U, 1U);
    bad(b);
    b = base;
    put(b, 24U, 0U);
    bad(b);
    b = base;
    put(b, 28U, 65536U);
    bad(b);
    b = base;
    put(b, 36U, 2U);
    bad(b);
    b = base;
    put(b, 32U, 0U);
    bad(b);
    b = base;
    put(b, 56U, 30721U);
    bad(b);
    b = base;
    put(b, 56U, 239U);
    bad(b);  // exact decoded tag-derived S disagrees
    b = base;
    put(b, 64U, 33U);
    bad(b);
    b = base;
    put(b, 68U, 2U);
    bad(b);
    b = base;
    b.back() ^= std::byte{1U};
    bad(b, false);
    b = base;
    b.insert(b.end() - 4, std::byte{0U});
    bad(b);
    b = base;
    b.erase(b.end() - 5);
    bad(b);
    b = base;
    const auto tail_at = offset(b, 2U), tail_stored = static_cast<std::size_t>(get(b, 60U));
    b[tail_at + tail_stored - 1U] ^= std::byte{1U};
    bad(b);  // nonzero byte pad
    b = base;
    const auto bits = get(b, 64U);
    const auto last_bit = bits - 1U;
    b[tail_at + last_bit / 8U] ^= static_cast<std::byte>(1U << (7U - last_bit % 8U));
    bad(b);

    // Reconstruct the exact raw stripe of the fixed valid Plan. Raw fallback
    // remains invalid when the specialist strictly reduces its exact price.
    const auto exact = plan(kKats[1U]);
    const Bytes source(kKats[1U].n);
    const auto old =
        sp::pack_raw_lanes(source, exact, sp::LaneAdmission{d::kOldRawMaximum + sizeof(sp::Lanes), source.size()});
    const auto dist = stripe::encode(old[1U], exact.phrases.size());
    require(dist.tail.size() == 240U && dist.work.tail_bits == 1920U);
    b = base;
    b.erase(b.begin() + static_cast<std::ptrdiff_t>(tail_at),
            b.begin() + static_cast<std::ptrdiff_t>(tail_at + tail_stored));
    b.insert(b.begin() + static_cast<std::ptrdiff_t>(tail_at), dist.tail.begin(), dist.tail.end());
    put(b, 60U, 240U);
    put(b, 64U, 1920U);
    put(b, 68U, 0U);
    bad(b);
    put(b, 64U, 1919U);
    bad(b);

    // One raw residual bit with nonzero padding forbidden and exact S
    // derived only after reading tags.
    sp::Plan short_plan{};
    short_plan.phrases.push_back({3U, 3U, 4U});
    short_plan.raw_lane_price = 515U;
    short_plan.graph_verified_bytes = 4U;
    const Bytes short_source(512U);
    const f::Admission cap{f::kNamed, short_source.size(), short_source.size()};
    const auto small = f::encode_phrase(short_source, short_plan, short_source.size(), cap);
    const auto small_o = o::phrase(short_source, short_plan, short_source.size(), cap);
    require(small && small_o && small->body == small_o->body && small->work == small_o->work &&
            small->work.frame.distance.tail_bits == 1U && get(small->body, 56U) == 1U && get(small->body, 60U) == 1U &&
            get(small->body, 64U) == 1U && get(small->body, 68U) == 0U &&
            f::decode(small->body, f::kNamed).bytes == short_source &&
            o::decode(small->body, f::kNamed).bytes == short_source);
    b = small->body;
    b[offset(b, 2U)] |= std::byte{1U};
    bad(b);
    b = small->body;
    put(b, 64U, 2U);
    bad(b);
    require(refused == 23U);
    held_ref([&] { (void)f::decode(base, f::kNamed - 1U); });
    held_oracle([&] { (void)o::decode(base, f::kNamed - 1U); });
    held_ref([&] {
        (void)f::encode_phrase(source, exact, source.size(),
                               f::Admission{f::kNamed - 1U, source.size(), source.size()});
    });
    held_oracle([&] {
        (void)o::phrase(source, exact, source.size(), f::Admission{f::kNamed - 1U, source.size(), source.size()});
    });
    held_ref([&] {
        (void)f::encode_phrase(source, exact, source.size(),
                               f::Admission{f::kNamed, source.size() - 1U, source.size()});
    });
    held_oracle([&] {
        (void)o::phrase(source, exact, source.size(), f::Admission{f::kNamed, source.size() - 1U, source.size()});
    });
}
}  // namespace

int main() {
    try {
        controls();
        directed();
        std::cout << "FLITZ_T21_Q_SIGNIFICANCE_FRAME_R1 full_kat=4 strict=1 tie=1 retains=2 nooffer=8 old_reader=32 "
                     "partial_raw=1 frame_refused=23 paired=46 admission_refused=6 corpus=NO device=NO\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "private Q significance frame control failure\n";
        return 1;
    }
}
