// Original independent fixed oracle KATs. No Windows, shader compiler or device.
#include "tile_r7c_fixture.hpp"
#include "../../private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp"
#include <array>
#include <cstdio>
#include <string_view>

namespace {
namespace tr = flitz::research::tile_r7c;
namespace digest = flitz::research::app_owned_v2::digest;
using std::string_view;
constexpr std::array<std::array<string_view, 15>, 8> expected{
    {{"eb1784afdc47e3fdd6de97ce54bef13954c50af30f42cc80e746d64bc6029dbf",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "6b1e73a0094b7b812d3b9e22cffb4f8239319847522c4fa103753b6950020f93",
      "67abdd721024f0ff4e0b3f4c2fc13bc5bad42d0b7851d456d88d203d15aaa450",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "d6daafe3dfbc6f26cebbfef13dba8216f3ce07972f0755b0a39c92abf6858e70",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
      "d6daafe3dfbc6f26cebbfef13dba8216f3ce07972f0755b0a39c92abf6858e70",
      "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
      "225e02eb78c19a52a208ed8fed6c3b5177ee932b90a2476819e21c31e9e920a7",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"},
     {"236f5a8196032e1ada337ac2eb31e6b52120fffebc3a2e4adbeb95b8ff973948",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "6b1e73a0094b7b812d3b9e22cffb4f8239319847522c4fa103753b6950020f93",
      "67abdd721024f0ff4e0b3f4c2fc13bc5bad42d0b7851d456d88d203d15aaa450",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "d6daafe3dfbc6f26cebbfef13dba8216f3ce07972f0755b0a39c92abf6858e70",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
      "d6daafe3dfbc6f26cebbfef13dba8216f3ce07972f0755b0a39c92abf6858e70",
      "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
      "225e02eb78c19a52a208ed8fed6c3b5177ee932b90a2476819e21c31e9e920a7",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"},
     {"224ba274500e9f4eecd7a11d39ea13290707def2e2837e20fa282355c8fb8e20",
      "3f0545ec7d075e861ac4cf7ef94273d4ccc0ef70bdf7ce82be2550b78ea65a41",
      "6fe2a8e0b1297c6398b8951fb8a8759a30996217e32aaf57dac020fd547fb3b4",
      "bd960e6125997c97424760c155daf589cb4d2237fb651d23fc753ec28fec4a22",
      "725739cbc91e168e8df12591c1c8e30211c6b6c553550b6af938758138a263b5",
      "431712cda4741cc96b76f551e38c562525ef328c8b2a4f4bd590683efdb9bff8",
      "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc",
      "74212e294edf0148a1c6fc840682c345a1dd78b81894d02083f0eba2bb6afefe",
      "1d7bfc27342ad4701338a07cbc61331bd21665ed01852d8869e3eadfa0eb97c9",
      "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
      "cabc2baee4e1495998fd010d504d8419a383345a077868c43a7c92aa55e0ed26",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "04445f8e3a90a8b9fd2b5c49fbc351e1225dc688a0bd9e900afa8eb8175e7063",
      "209d217622a18af3b9b46fb381dccf582d6bf595dab04f9609b2d3d8575c32a4",
      "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc"},
     {"67632526f87b38e908c84bcb3793377cda7ee2e022065ffad3e6b8b5889ca471",
      "3f0545ec7d075e861ac4cf7ef94273d4ccc0ef70bdf7ce82be2550b78ea65a41",
      "6fe2a8e0b1297c6398b8951fb8a8759a30996217e32aaf57dac020fd547fb3b4",
      "bd960e6125997c97424760c155daf589cb4d2237fb651d23fc753ec28fec4a22",
      "642a9ea3cdd2755ff1a71393d0e35eef9a7a39ce01de6de005df98fc1b90fba1",
      "1d7bfc27342ad4701338a07cbc61331bd21665ed01852d8869e3eadfa0eb97c9",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
      "1d7bfc27342ad4701338a07cbc61331bd21665ed01852d8869e3eadfa0eb97c9",
      "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
      "cabc2baee4e1495998fd010d504d8419a383345a077868c43a7c92aa55e0ed26",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "04445f8e3a90a8b9fd2b5c49fbc351e1225dc688a0bd9e900afa8eb8175e7063",
      "209d217622a18af3b9b46fb381dccf582d6bf595dab04f9609b2d3d8575c32a4",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"},
     {"59c5535bae3a41920710a5bb23d8460cd8a987e3383d1a112ee69de2282e0d75",
      "c21295f1d466b7abae89c1e19ba8c8a57a78c90ffb67cb4a414a2327f873e483",
      "112fe5392ebd54863390895d1c395710ecd0c373177e053e056f513cee2397bc",
      "306be07a1b8d7a73380887c1d2208410963dc139f1c36b245ef0014546341d9a",
      "4c59d17fb0a52a89e4854763cf3a709db1ec22c9924aa9fa6954983af414cdff",
      "59d2ff4b79c3bbedbc3227d01f171f76d01770584e5ce19039d747c9e217eca0",
      "15ec7bf0b50732b49f8228e07d24365338f9e3ab994b00af08e5a3bffe55fd8b",
      "a867c116510780f340adc8364a48f7c9cc7c921f8bc357ca2753fa52c41ffc55",
      "d4ae43ab713ead76db2fc029146034a60c28f6e11369429a8f87f800963edef6",
      "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
      "1df1a8bf73a5c3b0981c784391121084b66cca75db86c03badd8a10f2888e39b",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "465db8f7e8be37ac9faa1d9a2eca819340f0bf48ac92c968caf5524ea504e4a8",
      "ce45b8b418638cc2eb4806008de0370f5371d191a00bfdc3c5933a12617042f7",
      "15ec7bf0b50732b49f8228e07d24365338f9e3ab994b00af08e5a3bffe55fd8b"},
     {"e0c83c5da142930bbb66cb9d44d0674c0d09e86f9e8164d146b3486662438a4c",
      "c21295f1d466b7abae89c1e19ba8c8a57a78c90ffb67cb4a414a2327f873e483",
      "112fe5392ebd54863390895d1c395710ecd0c373177e053e056f513cee2397bc",
      "306be07a1b8d7a73380887c1d2208410963dc139f1c36b245ef0014546341d9a",
      "64192a8d471d0ced45947f82addf44539e22d056e87f9085061ecf21b6ed5951",
      "3e4158c677b35f1567628df9e9ae116e2bda4376554fb26826e176e4046d90bf",
      "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc",
      "5fc1f26028b64e137c534f86bbcf703c036429a93828244072bb34e5376a196a",
      "d4ae43ab713ead76db2fc029146034a60c28f6e11369429a8f87f800963edef6",
      "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
      "1df1a8bf73a5c3b0981c784391121084b66cca75db86c03badd8a10f2888e39b",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "465db8f7e8be37ac9faa1d9a2eca819340f0bf48ac92c968caf5524ea504e4a8",
      "ce45b8b418638cc2eb4806008de0370f5371d191a00bfdc3c5933a12617042f7",
      "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc"},
     {"11ecfd804c2d54c1e958fc89b602e494a5426787e20ff75e8f6368c279b555b7",
      "b455cb2867085116c3a899f2b11032c8dd34104431340ab7603a969e4e0ff036",
      "361e2fa2844085a06747533cf2ea2821b360971388345be0a582722eeeb698d7",
      "e320ab4101862f612d1dedd587d4cbf757c9e849d9520235c9004c45d9dc7870",
      "869713a9cf926080f2fdffb7c38e556897d988c08c651feac311a60979c5e5b8",
      "4f1a735e20ce539d59d817c806cbb7cef2e6aa65959d1b52c312eeef5706d197",
      "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc",
      "906b70bbbbd87ecee0d54befac921c5d3cdcdd4faf60167d5ae83e2e2ffae3cd",
      "0c242e5fd9fa0f2f5fa576955e056419f9ad77e3eb3e03c5f151256c9b4146ab",
      "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
      "0e089ea226285a9c3c771521093f69713fb5ee16533b72861356d694bb6697e8",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "b455cb2867085116c3a899f2b11032c8dd34104431340ab7603a969e4e0ff036",
      "8808405eec6fbe306fe3369f88daed79dd5613ddbb5e801f632b01d6218c5f08",
      "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc"},
     {"4a62f023ea4d67f6a6d4eae406749f17a4fb366975acc0ee60d03c36a847931e",
      "b455cb2867085116c3a899f2b11032c8dd34104431340ab7603a969e4e0ff036",
      "361e2fa2844085a06747533cf2ea2821b360971388345be0a582722eeeb698d7",
      "e320ab4101862f612d1dedd587d4cbf757c9e849d9520235c9004c45d9dc7870",
      "8808405eec6fbe306fe3369f88daed79dd5613ddbb5e801f632b01d6218c5f08",
      "0c242e5fd9fa0f2f5fa576955e056419f9ad77e3eb3e03c5f151256c9b4146ab",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
      "0c242e5fd9fa0f2f5fa576955e056419f9ad77e3eb3e03c5f151256c9b4146ab",
      "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
      "0e089ea226285a9c3c771521093f69713fb5ee16533b72861356d694bb6697e8",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "b455cb2867085116c3a899f2b11032c8dd34104431340ab7603a969e4e0ff036",
      "8808405eec6fbe306fe3369f88daed79dd5613ddbb5e801f632b01d6218c5f08",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"}}};
[[nodiscard]] bool match(std::span<const std::uint32_t> words, string_view hex) noexcept {
    if (words.empty() || words.size() > tr::max_role_words || hex.size() != 64)
        return false;
    std::array<std::byte, tr::max_role_words * 4U> bytes{};
    for (std::size_t i = 0; i < words.size(); ++i)
        for (unsigned j = 0; j < 4U; ++j)
            bytes[4U * i + j] = static_cast<std::byte>((words[i] >> (8U * j)) & 255U);
    const auto sha = digest::sha256(std::span<const std::byte>{bytes}.first(4U * words.size()));
    if (!sha)
        return false;
    constexpr std::string_view digits = "0123456789abcdef";
    for (std::size_t i = 0; i < sha->size(); ++i) {
        const auto u = std::to_integer<unsigned>((*sha)[i]);
        if (hex[2U * i] != digits[u >> 4U] || hex[2U * i + 1U] != digits[u & 15U])
            return false;
    }
    return true;
}
}  // namespace
int main() {
    std::uint32_t groups = 0, threads = 0, logical = 0, compared = 0, readback = 0, dispatches = 0;
    tr::Fixture f{}, old{};
    tr::Layout layout{};
    for (std::uint32_t i = 0; i < tr::cases; ++i) {
        if (!tr::build_fixture(i, f) || !match(f.control, expected[i][0]))
            return 1;
        const auto n = f.control[0], t = f.control[1], width = f.control[5];
        if (n == 0 || n > tr::max_n || t == 0 || t > 3 || tr::role_words(f) != 6U * n + 34U * t + 49U)
            return 2;
        for (std::size_t j = 0; j < tr::role_count; ++j) {
            if (!match(f.roles[j].view(), expected[i][j + 1U]))
                return 3;
            ++compared;
        }
        if (i % 2U == 1U) {
            auto a = old.role(tr::Role::output_order).view(), b = f.role(tr::Role::output_order).view();
            auto x = old.role(tr::Role::destination_by_input).view(), y = f.role(tr::Role::destination_by_input).view();
            if (a.size() != b.size() || x.size() != y.size())
                return 4;
            for (std::size_t j = 0; j < a.size(); ++j)
                if (a[j] != b[j] || x[j] != y[j])
                    return 4;
        } else
            old = f;
        if (!tr::layout(f, layout) || layout.total != 4U * tr::role_words(f))
            return 5;
        for (std::size_t j = 0; j < tr::role_count; ++j) {
            if (layout.bytes[j] != 4U * f.roles[j].used ||
                layout.offset[j] != (j == 0 ? 0U : layout.offset[j - 1U] + layout.bytes[j - 1U]))
                return 5;
        }
        logical += n;
        readback += layout.total;
        std::array<bool, tr::role_count> available{};
        available[0] = available[1] = true;
        for (std::uint32_t s = 1; s <= 4; ++s) {
            const auto binding = tr::bind(static_cast<tr::Stage>(s), t);
            if (!tr::disjoint(binding))
                return 5;
            ++dispatches;
            groups += binding.groups;
            threads += binding.groups * width;
            for (std::uint32_t j = 0; j < binding.read_count; ++j)
                if (!available[static_cast<std::size_t>(binding.reads[j])])
                    return 5;
            for (std::uint32_t j = 0; j < binding.write_count; ++j) {
                const auto k = static_cast<std::size_t>(binding.writes[j]);
                if (available[k])
                    return 5;
                available[k] = true;
                readback += layout.bytes[k];
            }
        }
        for (bool v : available)
            if (!v)
                return 5;
    }
    if (tr::build_fixture(tr::cases, f) || tr::disjoint(tr::bind(tr::Stage::local, 0)) ||
        tr::disjoint(tr::bind(tr::Stage::base, 4)) || tr::disjoint(tr::bind(static_cast<tr::Stage>(5), 1)))
        return 6;
    auto bad = tr::bind(tr::Stage::scatter, 1);
    bad.writes[0] = bad.reads[0];
    if (tr::disjoint(bad))
        return 6;
    bad = tr::bind(tr::Stage::local, 1);
    bad.reads[0] = tr::Role::count;
    if (tr::disjoint(bad))
        return 6;
    bad = tr::bind(tr::Stage::local, 1);
    bad.groups = 17;
    if (tr::disjoint(bad))
        return 6;
    const auto saved = layout;
    f.control[7] = 1;
    if (tr::layout(f, layout) || layout.offset != saved.offset || layout.bytes != saved.bytes ||
        layout.total != saved.total)
        return 6;
    f.control[7] = 0;
    f.roles[0].used = 0;
    if (tr::layout(f, layout) || layout.offset != saved.offset || layout.bytes != saved.bytes ||
        layout.total != saved.total)
        return 6;
    if (logical != 1286U || groups != 162U || threads != 30720U || dispatches != 32U || compared != 112U ||
        readback != 58112U)
        return 7;
    std::printf("RAM_R7C_TINY_SCALAR_KAT cases=8 logical=%u dispatches=%u groups=%u threads=%u role_hashes=%u "
                "control_hashes=8 readback_model=%u refused=9 device=NO\n",
                logical, dispatches, groups, threads, compared, readback);
    return 0;
}
