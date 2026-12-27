// Original private A6a producer for separate self-residency trials.
// Exact existing codec comparison, no default/product, runtime retention,
// encoder allocation-cap, kernel, device, timing, or system RAM claim.
#pragma once

#include "../decimal_lane/lag_context/lc_full_plan_compare_reference.hpp"
#include "a6_wire_geometry.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace flitz::research::self_residency::producer {
namespace ref = flitz::research::lc_full_plan_reference;
namespace rl = flitz::research::causal_literal_rank;
namespace rx = flitz::research::causal_literal_rank_oracle;
namespace lc = flitz::research::lag_context;
namespace lcx = flitz::research::lag_context::oracle;
using ref::Bytes;
using wire::Byte;
using wire::Digest;
using wire::Mutable;
using wire::View;

static_assert(ref::cap == wire::kBlock && ref::outer == wire::kHeader);
constexpr std::size_t full_slots = wire::kMaxSlots;
constexpr std::size_t page = wire::kPage;
constexpr std::string_view zero_sha = "080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e";
constexpr std::string_view near_sha = "b33fe032d1c00014d4a59096c4feddc3426df169c83785ed5c5dc146cbd7fad9";
enum class Fixture : std::uint8_t { zero, near };
inline void need(bool value) {
    if (!value)
        throw std::runtime_error("A6 private producer refuses");
}
inline void active(wire::CancelFn cancel) {
    need(cancel == nullptr || !cancel());
}

// Same exact independent per-ordinal source as the historical A5 witness.
// No corpus or synthetic selection based on compression outcomes.
inline void generate(Fixture fixture, std::size_t ordinal, Mutable output) {
    need(ordinal < full_slots && output.size() == wire::kBlock &&
         (fixture == Fixture::zero || fixture == Fixture::near));
    if (fixture == Fixture::zero) {
        std::ranges::fill(output, Byte{0});
        return;
    }
    for (std::size_t k = 0U; k < wire::kBlock / (2U * page); ++k) {
        const auto pair = static_cast<std::uint32_t>(ordinal * (wire::kBlock / (2U * page)) + k);
        std::uint32_t state = 0x9e3779b9U + pair * 0x85ebca6bU;
        if (state == 0U)
            state = 1U;
        const auto start = k * 2U * page;
        for (std::size_t j = 0U; j < page; ++j) {
            state ^= state << 13U;
            state ^= state >> 17U;
            state ^= state << 5U;
            const auto v = static_cast<Byte>(state & 255U);
            output[start + j] = output[start + page + j] = v;
        }
        output[start + page + 11U] ^= Byte{0x91U};
    }
}

// Fixed-state SHA using the exact prior original SHA-256 compression
// recurrence. One complete-region hash is allowed up to the exact A6 cap.
constexpr ref::Hash initial{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                            0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
inline Digest digest_words(const ref::Hash& state) noexcept {
    Digest out{};
    for (std::size_t i = 0U; i < state.size(); ++i)
        for (unsigned j = 0U; j < 4U; ++j)
            out[i * 4U + j] = static_cast<Byte>((state[i] >> (24U - 8U * j)) & 255U);
    return out;
}
inline Digest finish(ref::Hash state, View tail, std::size_t total) {
    need(total <= wire::kRegionMax && tail.size() == total % 64U);
    std::array<Byte, 128U> last{};
    std::ranges::copy(tail, last.begin());
    last[tail.size()] = Byte{0x80U};
    const auto extent = tail.size() <= 55U ? 64U : 128U;
    const auto bits = static_cast<std::uint64_t>(total) * 8U;
    for (unsigned j = 0U; j < 8U; ++j)
        last[extent - 1U - j] = static_cast<Byte>((bits >> (8U * j)) & 255U);
    ref::sha_block(state, View{last}.first(64U));
    if (extent == 128U)
        ref::sha_block(state, View{last}.subspan(64U));
    return digest_words(state);
}
inline Digest digest(View bytes) {
    need(bytes.size() <= wire::kRegionMax);
    auto state = initial;
    std::size_t cursor = 0U;
    while (bytes.size() - cursor >= 64U) {
        ref::sha_block(state, bytes.subspan(cursor, 64U));
        cursor += 64U;
    }
    return finish(state, bytes.subspan(cursor), bytes.size());
}
inline std::string hex(const Digest& bytes) {
    constexpr std::string_view chars = "0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for (auto v : bytes) {
        const auto n = std::to_integer<unsigned>(v);
        out.push_back(chars[n >> 4U]);
        out.push_back(chars[n & 15U]);
    }
    return out;
}
inline bool hash(View bytes, Digest& result) noexcept {
    try {
        result = digest(bytes);
        return true;
    } catch (...) {
        return false;
    }
}
class WholeSource {
  public:
    void append(View block) {
        need(block.size() == wire::kBlock && slots_ < full_slots && !finished_);
        for (std::size_t p = 0U; p < block.size(); p += 64U)
            ref::sha_block(state_, block.subspan(p, 64U));
        ++slots_;
    }
    Digest complete() {
        need(slots_ == full_slots && !finished_);
        const auto value = finish(state_, {}, slots_ * wire::kBlock);
        finished_ = true;
        return value;
    }

  private:
    ref::Hash state_ = initial;
    std::size_t slots_{};
    bool finished_{};
};

// Borrowed callback body views are copied to two fixed private slots only.
// Nothing is published until the unchanged strongest comparison returns and
// its post-callback source/body hashes have repeated.
struct VerifiedBodies {
    std::array<Byte, wire::kBlock> old{};
    std::array<Byte, wire::kBlock> selected{};
    std::size_t oldSize{}, selectedSize{};
    std::uint32_t oldArm{}, selectedArm{};
    bool captured{};
};
inline void capture(void* opaque, const ref::FullRow& row, View old, View selected) {
    auto& out = *static_cast<VerifiedBodies*>(opaque);
    need(!out.captured && !old.empty() && old.size() <= wire::kBlock && !selected.empty() &&
         selected.size() <= old.size() && row.incumbent_arm <= 16U && row.selected_arm <= 17U &&
         (row.incumbent_arm == 0U) == (old.size() == wire::kBlock) &&
         (row.selected_arm == 0U) == (selected.size() == wire::kBlock) && row.old == old.size() + wire::kHeader &&
         row.selected == selected.size() + wire::kHeader && ref::sha(old) == row.old_sha &&
         ref::sha(selected) == row.new_sha);
    if (row.old == row.selected)
        need(row.incumbent_arm == row.selected_arm && std::ranges::equal(old, selected));
    else
        need(row.selected_arm == 17U);
    std::ranges::copy(old, out.old.begin());
    std::ranges::copy(selected, out.selected.begin());
    out.oldSize = old.size();
    out.selectedSize = selected.size();
    out.oldArm = static_cast<std::uint32_t>(row.incumbent_arm);
    out.selectedArm = static_cast<std::uint32_t>(row.selected_arm);
    out.captured = true;
}
inline void compare_block(const Bytes& source, VerifiedBodies& stage) {
    need(source.size() == wire::kBlock && !stage.captured);
    const auto row = ref::compare(source, {&stage, capture});
    need(stage.captured && stage.oldSize + wire::kHeader == row.old &&
         stage.selectedSize + wire::kHeader == row.selected &&
         ref::sha(View{stage.old}.first(stage.oldSize)) == row.old_sha &&
         ref::sha(View{stage.selected}.first(stage.selectedSize)) == row.new_sha);
}

// All exact old frame dispatches use the same previously qualified
// implementation lineage. Arms 1/2 and 3 have no independent decoder in
// that lineage; repeat their exact canonical encoder choice instead and
// disclose this narrower scope. Other arms use both distinct cold decoders.
inline Bytes restore(std::uint32_t arm, View body, bool independent) {
    need(!body.empty() && body.size() < wire::kBlock && arm >= 1U && arm <= 17U);
    switch (arm) {
    case 1U:
    case 2U: {
        auto output = ref::lex::decode(body);
        need(output.size() == wire::kBlock);
        const auto choice = ref::lex::encode(output, 9U);
        const auto& exact = arm == 1U ? choice.baseline : choice.chosen;
        need(std::ranges::equal(exact, body));
        return output;
    }
    case 3U: {
        auto output = ref::sp::decode_frame(body, ref::cold_named);
        need(output.size() == wire::kBlock);
        const auto effort = ref::sp::kEfforts[8U];
        const auto graph =
            ref::sp::discover(output, effort,
                              {ref::graph_named, static_cast<std::uint64_t>(output.size()) * effort.max_candidates,
                               static_cast<std::uint64_t>(output.size()) * effort.max_byte_comparisons});
        const auto plan = ref::sp::minimum_raw_lane_plan(output, graph.rows, {ref::plan_named, ref::graph_verify});
        const auto exact = independent
                               ? ref::sp::encode_cpu_candidate(output, plan, 30U, output.size(), ref::phrase_cap)
                               : ref::sp::encode_scalar_candidate(output, plan, 30U, output.size(), ref::phrase_cap);
        need(exact && std::ranges::equal(*exact, body));
        return output;
    }
    case 4U:
    case 5U:
    case 11U:
        return independent ? ref::ax::decode(body, ref::af::kNamedLogicalBound).bytes
                           : ref::af::decode(body, ref::af::kNamedLogicalBound).bytes;
    case 6U:
        return independent ? ref::dx::decode(body, ref::df::kNamed).bytes
                           : ref::df::decode(body, ref::df::kNamed).bytes;
    case 7U:
        return independent ? ref::px::decode(body, ref::pf::kNamed).bytes
                           : ref::pf::decode(body, ref::pf::kNamed).bytes;
    case 8U:
        return independent ? ref::qx::decode(body, ref::qf::kNamed).bytes
                           : ref::qf::decode(body, ref::qf::kNamed).bytes;
    case 9U:
    case 12U:
        return independent ? ref::cx::decode(body, ref::cf::kNamed, ref::cap).bytes
                           : ref::cf::decode(body, ref::cf::kNamed, ref::cap).bytes;
    case 10U:
    case 13U:
        return independent ? ref::sx::decode(body, ref::sf::kNamed, ref::cap).bytes
                           : ref::sf::decode(body, ref::sf::kNamed, ref::cap).bytes;
    case 14U:
        return independent ? ref::thx::decode(body, ref::th::kNamed).bytes
                           : ref::th::decode(body, ref::th::kNamed).bytes;
    case 15U:
        return independent ? ref::o::decode(body, ref::rp::kNamed, ref::cap).bytes
                           : ref::f::decode(body, ref::rp::kNamed, ref::cap).bytes;
    case 16U:
        return independent ? rx::decode(body, rl::kNamed, ref::cap).bytes
                           : rl::decode(body, rl::kNamed, ref::cap).bytes;
    case 17U: {
        lc::Bytes payload(body.size());
        for (std::size_t i = 0U; i < body.size(); ++i)
            payload[i] = std::to_integer<std::uint8_t>(body[i]);
        const auto result = independent ? lcx::cold_frame(payload, lc::operation_budget).source
                                        : lc::cold_frame(payload, lc::operation_budget).source;
        need(result.size() == wire::kBlock);
        Bytes output(result.size());
        for (std::size_t i = 0U; i < result.size(); ++i)
            output[i] = static_cast<Byte>(result[i]);
        return output;
    }
    default:
        throw std::runtime_error("A6 fixed arm refuses");
    }
}
inline bool decode(std::uint32_t arm, View body, std::span<Byte, wire::kBlock> output, bool independent) noexcept {
    try {
        const auto bytes = restore(arm, body, independent);
        need(bytes.size() == output.size());
        std::ranges::copy(bytes, output.begin());
        return true;
    } catch (...) {
        return false;
    }
}
inline bool decode_primary(std::uint32_t arm, View body, std::span<Byte, wire::kBlock> output) noexcept {
    return decode(arm, body, output, false);
}
inline bool decode_independent(std::uint32_t arm, View body, std::span<Byte, wire::kBlock> output) noexcept {
    return decode(arm, body, output, true);
}

class RegionBuilder {
  public:
    explicit RegionBuilder(std::size_t slots) : slots_(slots) {
        need(wire::detail::slots_ok(slots_));
        cursor_ = slots_ * wire::kEntry;
        const auto cap = wire::detail::rounded(slots_ * (wire::kEntry + wire::kHeader + wire::kBlock));
        storage_.resize(cap, Byte{0});
        need(storage_.size() == cap && storage_.capacity() == cap && cap <= wire::kRegionMax);
    }
    RegionBuilder(const RegionBuilder&) = delete;
    RegionBuilder& operator=(const RegionBuilder&) = delete;
    void append(std::uint32_t arm, View body, const Digest& logical) {
        need(!complete_ && ordinal_ < slots_ && !body.empty() && body.size() <= wire::kBlock && arm <= 17U &&
             (arm == 0U) == (body.size() == wire::kBlock) && !wire::detail::overlap(body, View{storage_}));
        const auto extent = wire::kHeader + body.size();
        need(cursor_ <= storage_.size() && extent <= storage_.size() - cursor_);
        std::array<Byte, wire::kHeader> hdr{};
        std::ranges::copy(wire::kMagic, hdr.begin());
        wire::detail::put(hdr, 8U, static_cast<std::uint32_t>(wire::kBlock));
        wire::detail::put(hdr, 12U, static_cast<std::uint32_t>(body.size()));
        wire::detail::put(hdr, 16U, arm);
        wire::detail::put(hdr, 20U, static_cast<std::uint32_t>(ordinal_));
        std::ranges::copy(logical, hdr.begin() + 24);
        wire::detail::put(hdr, 56U, wire::crc32c(body));
        wire::detail::put(hdr, 60U, wire::crc32c(View{hdr}.first(60U)));
        auto target = Mutable{storage_};
        std::ranges::copy(hdr, target.subspan(cursor_, wire::kHeader).begin());
        std::ranges::copy(body, target.subspan(cursor_ + wire::kHeader, body.size()).begin());
        const auto at = ordinal_ * wire::kEntry;
        wire::detail::put(target, at, static_cast<std::uint32_t>(cursor_));
        wire::detail::put(target, at + 4U, static_cast<std::uint32_t>(extent));
        wire::detail::put(target, at + 8U, static_cast<std::uint32_t>(ordinal_));
        wire::detail::put(target, at + 12U, 1U);
        cursor_ += extent;
        ++ordinal_;
    }
    Bytes finish() {
        need(!complete_ && ordinal_ == slots_);
        const auto charged = wire::detail::rounded(cursor_);
        need(charged <= storage_.size());
        storage_.resize(charged);
        wire::Geometry geometry{};
        need(wire::inspect_region(storage_, slots_, geometry) == wire::Status::ok && geometry.used == cursor_ &&
             geometry.charged == charged);
        complete_ = true;
        return std::move(storage_);
    }

  private:
    std::size_t slots_{}, cursor_{}, ordinal_{};
    Bytes storage_;
    bool complete_{};
};
struct Prepared {
    Bytes priorRegion;
    Bytes selectedRegion;
    std::array<Digest, full_slots> logical{};
    std::array<std::uint32_t, full_slots> oldBody{}, selectedBody{}, oldArm{}, selectedArm{};
    Digest wholeSource{}, oldRegion{}, newRegion{};
    wire::Price price{};
    std::size_t compareCalls{}, ordinals{};
    bool allCold{};
};

// Complete byte-by-byte cold reproduction of every frame through the
// existing A6a reader, first exact predecessor then new; no raw output
// or reader survives this separate producer function.
inline void verify_region(View region, Fixture fixture, std::span<const Digest> logical, wire::DecodeFn decoder,
                          wire::CancelFn cancel) {
    wire::Workspace scratch{};
    wire::Reader reader;
    need(reader.admit(region, logical.size(), logical, hash, decoder, scratch, cancel) == wire::Status::ok);
    std::array<Byte, wire::kBlock> expected{}, restored{};
    for (std::size_t i = 0U; i < logical.size(); ++i) {
        active(cancel);
        generate(fixture, i, expected);
        need(digest(expected) == logical[i] &&
             reader.read(i * wire::kBlock, restored, scratch, cancel) == wire::Status::ok && restored == expected);
    }
    reader.retire();
    need(!reader.admitted());
}

// Exactly the two full historical 16-MiB synthetic recipes. One distinct
// encoder invocation for zero only after every subsequent generated source
// equals the original 65536-byte source, 256 for near. This internal staging
// result is NOT cold-admitted: allCold stays false and no publication is
// authorized. The ordinary full producer below retains all four real passes.
inline Prepared prepare_unverified_full(Fixture fixture, wire::CancelFn cancel = nullptr) {
    need(fixture == Fixture::zero || fixture == Fixture::near);
    active(cancel);
    Prepared out{};
    RegionBuilder prior(full_slots), selected(full_slots);
    {
        WholeSource whole;
        Bytes source(wire::kBlock, Byte{0});
        need(source.capacity() == wire::kBlock);
        std::array<Byte, wire::kBlock> firstZero{};
        VerifiedBodies stage{};
        for (std::size_t ordinal = 0U; ordinal < full_slots; ++ordinal) {
            active(cancel);
            generate(fixture, ordinal, source);
            whole.append(source);
            const auto logical = digest(source);
            need(hex(logical) == ref::sha(source));
            if (fixture == Fixture::zero && ordinal != 0U) {
                need(std::ranges::equal(source, firstZero) && logical == out.logical[0U] && stage.captured);
            } else {
                stage = {};
                compare_block(source, stage);
                ++out.compareCalls;
                if (fixture == Fixture::zero)
                    std::ranges::copy(source, firstZero.begin());
            }
            active(cancel);
            out.logical[ordinal] = logical;
            out.oldBody[ordinal] = static_cast<std::uint32_t>(stage.oldSize);
            out.selectedBody[ordinal] = static_cast<std::uint32_t>(stage.selectedSize);
            out.oldArm[ordinal] = stage.oldArm;
            out.selectedArm[ordinal] = stage.selectedArm;
            prior.append(stage.oldArm, View{stage.old}.first(stage.oldSize), logical);
            selected.append(stage.selectedArm, View{stage.selected}.first(stage.selectedSize), logical);
            ++out.ordinals;
        }
        out.wholeSource = whole.complete();
        need(hex(out.wholeSource) == (fixture == Fixture::zero ? zero_sha : near_sha) && out.ordinals == full_slots &&
             out.compareCalls == (fixture == Fixture::zero ? 1U : full_slots));
    }  // Source, retained callback stage and generator state retired.
    out.priorRegion = prior.finish();
    out.selectedRegion = selected.finish();
    need(wire::strict_price(full_slots, out.oldBody, out.selectedBody, true, out.price) == wire::Status::ok &&
         out.price.old_packed == out.priorRegion.size() && out.price.new_packed == out.selectedRegion.size());
    out.oldRegion = digest(out.priorRegion);
    out.newRegion = digest(out.selectedRegion);
    need(!out.allCold);
    return out;
}

// Original complete cold proof: no cached or equivalence-only callback.
// This is not an actual retention witness or a bounded total codec heap.
inline Prepared produce_full(Fixture fixture, wire::CancelFn cancel = nullptr) {
    auto out = prepare_unverified_full(fixture, cancel);
    // Producer source and staged body lifetimes end before a caller could
    // retain only the selected charged region. No successful output on
    // any failure or cancellation, and no partial externally visible file.
    verify_region(out.priorRegion, fixture, out.logical, decode_primary, cancel);
    verify_region(out.priorRegion, fixture, out.logical, decode_independent, cancel);
    verify_region(out.selectedRegion, fixture, out.logical, decode_primary, cancel);
    verify_region(out.selectedRegion, fixture, out.logical, decode_independent, cancel);
    active(cancel);
    need(digest(out.priorRegion) == out.oldRegion && digest(out.selectedRegion) == out.newRegion);
    out.allCold = true;
    return out;
}
}  // namespace flitz::research::self_residency::producer
