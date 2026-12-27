// Original A6 private producer component controls. One fixed 64KiB
// codec comparison, not the full historical 16MiB producer/retention trial.
#include "a6_private_producer_reference.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <stdexcept>
#include <string_view>

namespace {
namespace p = flitz::research::self_residency::producer;
namespace w = flitz::research::self_residency::wire;
using p::Byte;
using p::Bytes;
using p::Mutable;
using p::need;
using p::View;

template <class Callback> bool refuses(Callback action) {
    try {
        action();
    } catch (const std::runtime_error&) {
        return true;
    }
    return false;
}
bool cancelled() noexcept {
    return true;
}
void generators() {
    struct Kat {
        p::Fixture fixture;
        std::size_t ordinal;
        std::string_view sha;
    };
    constexpr std::array<Kat, 4U> rows{
        {{p::Fixture::zero, 0U, "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"},
         {p::Fixture::near, 0U, "68259d698b221d6e05dfd90476468fb4e91991705658c71e3897a04fd5e5c752"},
         {p::Fixture::near, 1U, "4315b795871881ee49410c142374d366b393b8eb887f40b1952cd56f95a009d4"},
         {p::Fixture::near, 255U, "4c333590e20c21656470eb547ef69b56a9a8b8b60d00652185e3650be3260872"}}};
    constexpr std::array<Byte, 3U> abc{Byte{'a'}, Byte{'b'}, Byte{'c'}};
    need(p::hex(p::digest(abc)) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" &&
         p::hex(p::digest({})) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    Bytes source(w::kBlock, Byte{0});
    for (const auto& k : rows) {
        p::generate(k.fixture, k.ordinal, source);
        need(p::hex(p::digest(source)) == k.sha && p::ref::sha(source) == k.sha);
    }
    const auto exact = source;
    need(refuses([&] { p::generate(p::Fixture::near, 256U, source); }) && source == exact);
    need(refuses([&] { p::generate(static_cast<p::Fixture>(2U), 0U, source); }) && source == exact);
}
void raw_geometry(const Bytes& source, const w::Digest& logical) {
    need(refuses([] { p::RegionBuilder bad(std::numeric_limits<std::size_t>::max()); }) &&
         refuses([] { p::RegionBuilder bad(3U); }));
    p::RegionBuilder builder(1U);
    need(refuses([&] { (void)builder.finish(); }));
    need(refuses([&] { builder.append(17U, source, logical); }) &&
         refuses([&] { builder.append(0U, View{source}.first(1U), logical); }) &&
         refuses([&] { builder.append(18U, View{source}.first(1U), logical); }) &&
         refuses([&] { builder.append(0U, {}, logical); }));
    builder.append(0U, source, logical);
    need(refuses([&] { builder.append(0U, source, logical); }));
    const auto region = builder.finish();
    need(refuses([&] { (void)builder.finish(); }));
    need(region.size() == 69632U &&
         p::hex(p::digest(region)) == "be476331fbfa34065f4c0ad52561a8e997fe50ca716f2630d8b27a2c144c919d");
    Bytes frame(w::kHeader + w::kBlock, Byte{0});
    need(w::raw_frame(source, 0U, p::hash, frame) == w::Status::ok &&
         std::ranges::equal(View{region}.subspan(w::kEntry, frame.size()), frame) &&
         p::hex(p::digest(frame)) == "c8b2202de78e4e71f75ee26dbbd528026ebbbc7b47db8a87b03ed36cb2fc4210");
    const std::array<w::Digest, 1U> roster{logical};
    p::verify_region(region, p::Fixture::zero, roster, p::decode_primary, nullptr);
}
void compressed_component(const Bytes& source, const w::Digest& logical) {
    p::VerifiedBodies stage{};
    p::ref::FullRow invalid{};
    need(refuses([&] { p::capture(&stage, invalid, source, source); }) && !stage.captured);
    p::compare_block(source, stage);
    need(stage.captured && stage.selectedArm >= 1U && stage.selectedSize < w::kBlock &&
         refuses([&] { p::compare_block(source, stage); }));
    p::RegionBuilder old(1U), selected(1U);
    old.append(stage.oldArm, View{stage.old}.first(stage.oldSize), logical);
    selected.append(stage.selectedArm, View{stage.selected}.first(stage.selectedSize), logical);
    const auto oldRegion = old.finish(), newRegion = selected.finish();
    const std::array<std::uint32_t, 1U> oldBody{static_cast<std::uint32_t>(stage.oldSize)};
    const std::array<std::uint32_t, 1U> newBody{static_cast<std::uint32_t>(stage.selectedSize)};
    w::Price price{};
    need(w::strict_price(1U, oldBody, newBody, true, price) == w::Status::ok && price.old_packed == oldRegion.size() &&
         price.new_packed == newRegion.size());
    const std::array<w::Digest, 1U> roster{logical};
    p::verify_region(oldRegion, p::Fixture::zero, roster, p::decode_primary, nullptr);
    p::verify_region(oldRegion, p::Fixture::zero, roster, p::decode_independent, nullptr);
    p::verify_region(newRegion, p::Fixture::zero, roster, p::decode_primary, nullptr);
    p::verify_region(newRegion, p::Fixture::zero, roster, p::decode_independent, nullptr);
    // Outer metadata/CRC deliberately recomputed after damaging the exact
    // selected underlying frame marker. Cold decoder still refuses.
    auto damaged = newRegion;
    damaged[w::kEntry + w::kHeader] ^= Byte{1U};
    auto frame = Mutable{damaged}.subspan(w::kEntry, w::kHeader + stage.selectedSize);
    w::detail::put(frame, 56U, w::crc32c(View{frame}.subspan(w::kHeader)));
    w::detail::put(frame, 60U, w::crc32c(View{frame}.first(60U)));
    w::Geometry meta{};
    need(w::inspect_region(damaged, 1U, meta) == w::Status::ok);
    w::Workspace scratch{};
    w::Reader reader;
    need(reader.admit(damaged, 1U, roster, p::hash, p::decode_primary, scratch) == w::Status::decoder_failed &&
         !reader.admitted());
    std::array<Byte, w::kBlock> dirty{};
    dirty.fill(Byte{0xa5U});
    const auto before = dirty;
    need(!p::decode_primary(0U, View{source}.first(1U), dirty) && dirty == before &&
         !p::decode_primary(18U, View{source}.first(1U), dirty) && dirty == before &&
         !p::decode_primary(stage.selectedArm, View{frame}.subspan(w::kHeader), dirty) && dirty == before);
}
}  // namespace

int main() {
    try {
        generators();
        Bytes source(w::kBlock, Byte{0});
        const auto logical = p::digest(source);
        raw_geometry(source, logical);
        compressed_component(source, logical);
        need(refuses([] { (void)p::produce_full(p::Fixture::zero, cancelled); }));
        std::printf("RAM_A6_PRODUCER_COMPONENT PASS generator_kat=4 sha_kat=2 raw_geometry=1 "
                    "compressed_component=1 compare_calls=1 cold_regions=4 repaired_crc_refusal=1 "
                    "dirty_decode_refused=3 full_producer=NO retention=NO ratio=NO native=NO device=NO\n");
        return 0;
    } catch (...) {
        std::fprintf(stderr, "RAM_A6_PRODUCER_COMPONENT HOLD\n");
        return 2;
    }
}
