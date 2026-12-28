#include "distance_class_frame_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace f = flitz::research::distance_class_frame;
namespace o = flitz::research::distance_class_frame_oracle;
namespace af = flitz::research::adaptive_frame;
namespace ac = flitz::research::adaptive_context;
namespace ao = flitz::research::adaptive_oracle;
namespace dc = flitz::research::distance_class;
namespace dco = flitz::research::distance_class_oracle;
namespace sp = flitz::research::selected_phrase_dependencies::phrase;
namespace atom = flitz::research::selected_phrase_dependencies::wire;
using f::Bytes;
using f::View;
inline constexpr f::Admission admitted{f::kNamed, ac::kMaxLogical, ac::kMaxLogical};
inline constexpr af::Admission old_admitted{af::kNamedLogicalBound, ac::kMaxLogical, ac::kMaxLogical};
void check(bool good) {
    if (!good) {
        throw std::logic_error("fixed distance frame fixture refusal");
    }
}
[[nodiscard]] Bytes hex(std::string_view text) {
    check(text.size() % 2U == 0U);
    auto digit = [](char ch) -> unsigned {
        check((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'));
        return ch <= '9' ? static_cast<unsigned>(ch - '0') : 10U + static_cast<unsigned>(ch - 'a');
    };
    Bytes out(text.size() / 2U);
    for (std::size_t i = 0U; i < out.size(); ++i) {
        out[i] = static_cast<std::byte>((digit(text[2U * i]) << 4U) | digit(text[2U * i + 1U]));
    }
    return out;
}
void set32(Bytes& data, std::size_t at, std::uint32_t x) {
    check(at <= data.size() && 4U <= data.size() - at);
    for (unsigned i = 0U; i < 4U; ++i) {
        data[at + i] = static_cast<std::byte>((x >> (8U * i)) & 255U);
    }
}
void repair(Bytes& data) {
    check(data.size() >= 4U);
    const auto at = data.size() - 4U;
    set32(data, at, atom::crc(View{data}.first(at)));
}
[[nodiscard]] Bytes change(Bytes data, std::size_t at, std::uint32_t value) {
    set32(data, at, value);
    repair(data);
    return data;
}
struct Location {
    std::size_t at{}, size{}, raw{};
    std::uint32_t bits{}, mode{};
};
[[nodiscard]] Location locate(View wire, std::size_t row) {
    check(row < 5U && wire.size() >= f::kFixed);
    auto cursor = f::kHeader + 5U * f::kDescriptor;
    const auto end = wire.size() - 4U;
    for (std::size_t i = 0U; i <= row; ++i) {
        const auto at = f::kHeader + i * f::kDescriptor;
        const auto logical = static_cast<std::size_t>(atom::get(wire, at, 4U));
        const auto stored = static_cast<std::size_t>(atom::get(wire, at + 4U, 4U));
        check(cursor <= end && stored <= end - cursor);
        if (i == row) {
            return {cursor, stored, logical, atom::get(wire, at + 8U, 4U), atom::get(wire, at + 12U, 4U)};
        }
        cursor += stored;
    }
    throw std::logic_error("fixture row");
}
[[nodiscard]] Bytes replace_raw(Bytes wire, std::size_t row, const Bytes& replacement) {
    const auto loc = locate(wire, row);
    check(replacement.size() <= 65536U);
    const auto begin = wire.begin() + static_cast<std::ptrdiff_t>(loc.at);
    wire.erase(begin, begin + static_cast<std::ptrdiff_t>(loc.size));
    wire.insert(wire.begin() + static_cast<std::ptrdiff_t>(loc.at), replacement.begin(), replacement.end());
    const auto descriptor = f::kHeader + row * f::kDescriptor;
    set32(wire, descriptor, static_cast<std::uint32_t>(replacement.size()));
    set32(wire, descriptor + 4U, static_cast<std::uint32_t>(replacement.size()));
    set32(wire, descriptor + 8U, 0U);
    set32(wire, descriptor + 12U, 0U);
    repair(wire);
    return wire;
}

[[nodiscard]] std::optional<f::Candidate> compare(View input, const sp::Plan& plan, std::size_t incumbent) {
    auto a = f::encode_phrase(input, plan, incumbent, admitted);
    const auto b = o::phrase(input, plan, incumbent, admitted);
    check(a.has_value() == b.has_value());
    if (a) {
        check(a->body == b->body && a->work == b->work && a->body.size() < incumbent && a->body.size() < input.size() &&
              a->body.size() == f::kFixed + a->work.stored);
        const auto cold_a = f::decode(b->body, admitted.named_bytes);
        const auto cold_b = o::decode(a->body, admitted.named_bytes);
        check(cold_a.work == a->work && cold_b.work == b->work && std::ranges::equal(cold_a.bytes, input) &&
              std::ranges::equal(cold_b.bytes, input));
    }
    return a;
}
[[nodiscard]] f::Candidate require_offer(View input, const sp::Plan& plan, std::size_t incumbent) {
    auto offered = compare(input, plan, incumbent);
    check(offered.has_value());
    return std::move(*offered);
}

enum class FrameWhy : std::uint8_t {
    frame,
    canonical,
    suffix,
    padding,
    history,
    distance_canonical,
    distance_padding,
    distance_tail,
    old
};
void refuse_frame(View wire, std::size_t budget, FrameWhy why) {
    bool first = false, second = false;
    try {
        (void)f::decode(wire, budget);
    } catch (const ac::Hold& e) {
        first = (why == FrameWhy::frame && e.why() == ac::Fault::frame) ||
                (why == FrameWhy::canonical && e.why() == ac::Fault::canonical) ||
                (why == FrameWhy::suffix && e.why() == ac::Fault::suffix) ||
                (why == FrameWhy::padding && e.why() == ac::Fault::padding);
    } catch (const dc::Hold& e) {
        first = (why == FrameWhy::history && e.why() == dc::Fault::history) ||
                (why == FrameWhy::distance_canonical && e.why() == dc::Fault::canonical) ||
                (why == FrameWhy::distance_padding && e.why() == dc::Fault::padding) ||
                (why == FrameWhy::distance_tail && e.why() == dc::Fault::tail);
#if defined(FLITZ_RAM_CLEAN_PHRASE_PROFILE)
    } catch (const sp::Refusal& e) {
        first = why == FrameWhy::old && e.why() == sp::Fault::lane_match;
    }
#else
    } catch (const std::runtime_error& e) {
        first = why == FrameWhy::old && std::string_view(e.what()) == "invalid same-window match extent";
    }
#endif
    try {
        (void)o::decode(wire, budget);
    } catch (const ao::Refused&) {
        second =
            why == FrameWhy::frame || why == FrameWhy::canonical || why == FrameWhy::suffix || why == FrameWhy::padding;
    } catch (const dco::Refusal&) {
        second = why == FrameWhy::history || why == FrameWhy::distance_canonical || why == FrameWhy::distance_padding ||
                 why == FrameWhy::distance_tail;
#if defined(FLITZ_RAM_CLEAN_PHRASE_PROFILE)
    } catch (const sp::Refusal& e) {
        second = why == FrameWhy::old && e.why() == sp::Fault::lane_match;
    }
#else
    } catch (const std::runtime_error& e) {
        second = why == FrameWhy::old && std::string_view(e.what()) == "invalid same-window match extent";
    }
#endif
    check(first && second);
}
void refuse_admission(View input, const sp::Plan& plan, std::size_t incumbent, f::Admission limits) {
    bool first = false, second = false;
    try {
        (void)f::encode_phrase(input, plan, incumbent, limits);
    } catch (const ac::Hold& e) {
        first = e.why() == ac::Fault::extent;
    }
    try {
        (void)o::phrase(input, plan, incumbent, limits);
    } catch (const ao::Refused&) {
        second = true;
    }
    check(first && second);
}
void refuse_old(View input, const sp::Plan& plan, std::size_t incumbent, f::Admission limits,
                std::string_view message) {
    bool first = false, second = false;
    try {
        (void)f::encode_phrase(input, plan, incumbent, limits);
    } catch (const ac::Hold&) {
        throw;
    } catch (const dc::Hold&) {
        throw;
#if defined(FLITZ_RAM_CLEAN_PHRASE_PROFILE)
    } catch (const sp::Refusal& e) {
        first = (message == "complete original lane admission" && e.why() == sp::Fault::lane_budget) ||
                (message == "exact phrase source byte" && e.why() == sp::Fault::lane_source);
    }
#else
    } catch (const std::runtime_error& e) {
        first = message == e.what();
    }
#endif
    try {
        (void)o::phrase(input, plan, incumbent, limits);
    } catch (const ao::Refused&) {
        throw;
    } catch (const dco::Refusal&) {
        throw;
#if defined(FLITZ_RAM_CLEAN_PHRASE_PROFILE)
    } catch (const sp::Refusal& e) {
        second = (message == "complete original lane admission" && e.why() == sp::Fault::lane_budget) ||
                 (message == "exact phrase source byte" && e.why() == sp::Fault::lane_source);
    }
#else
    } catch (const std::runtime_error& e) {
        second = message == e.what();
    }
#endif
    check(first && second);
}

[[nodiscard]] sp::Plan large_plan() {
    sp::Plan plan{};
    plan.phrases.reserve(1024U);
    check(plan.phrases.capacity() <= 1024U);
    constexpr std::array<std::uint32_t, 4U> distances{7U, 513U, 1027U, 2049U};
    std::uint32_t state = 0x66371c29U;
    for (std::uint32_t i = 0U; i < 1024U; ++i) {
        state ^= state << 13U;
        state ^= state >> 17U;
        state ^= state << 5U;
        plan.phrases.push_back({4096U + 32U * i, distances[state % 4U], 32U});
    }
    // 2 bytes first control, 1023 zero controls, 3-byte trailing run;
    // 32768 literals and two 2-byte integer lanes per phrase.
    plan.raw_lane_price = 37892U;
    return plan;
}

void fixtures() {
    check(f::kFixed == 108U && f::kRawMaximum == 129027U && f::kNamed == 1274884U);
    const Bytes repeat(128U, std::byte{'A'});
    const sp::Plan phrase{{sp::Phrase{1U, 1U, 127U}}, 7U, 0U, 0U};
    const auto expected = hex("465a4454303030318000000001000000050000000000000002000000020000000000000000000000"
                              "01000000010000000000000000000000000000000000000000000000000000000200000002000000"
                              "0000000000000000010000000100000000000000000000000100047b00413c7e85e4");
    const auto first = require_offer(repeat, phrase, repeat.size());
    check(first.body == expected && first.work == f::Work{5U, 0U, 5U, 6U, 6U, {1U, 0U, 0U}});
    check(require_offer(repeat, phrase, expected.size() + 1U).body == expected);
    check(!compare(repeat, phrase, expected.size()).has_value());
    check(!compare(repeat, phrase, expected.size() - 1U).has_value());
    check(!compare(repeat, phrase, f::kFixed).has_value());

    const Bytes all(256U, std::byte{'A'});
    const sp::Plan mixed_dist{
        {sp::Phrase{4U, 3U, 64U}, sp::Phrase{68U, 3U, 64U}, sp::Phrase{132U, 4U, 64U}, sp::Phrase{196U, 3U, 60U}},
        25U,
        0U,
        0U};
    const auto mixed_offer = require_offer(all, mixed_dist, all.size());
    check(mixed_offer.work.distance == dc::Work{2U, 2U, 2U});
    const Bytes long_zero(1024U, std::byte{0U});
    const sp::Plan no_matches{{}, 1026U, 0U, 0U};
    const auto empty = require_offer(long_zero, no_matches, long_zero.size());
    check(empty.work.distance == dc::Work{} && empty.work.arithmetic == 1U);
    const Bytes large_zero(256U, std::byte{0U});
    const sp::Plan literal{{sp::Phrase{64U, 1U, 192U}}, 70U, 0U, 0U};
    const auto literal_offer = require_offer(large_zero, literal, large_zero.size());
    const sp::Plan triple{{sp::Phrase{2U, 1U, 84U}, sp::Phrase{86U, 1U, 84U}, sp::Phrase{170U, 1U, 86U}}, 18U, 0U, 0U};
    const auto triple_offer = require_offer(all, triple, all.size());
    check(triple_offer.work.distance == dc::Work{1U, 2U, 0U});
    const sp::Plan tail_plan{{sp::Phrase{3U, 3U, 125U}}, 9U, 0U, 0U};
    const auto tail_offer = require_offer(repeat, tail_plan, repeat.size());
    check(tail_offer.work.distance == dc::Work{1U, 0U, 1U});
    const Bytes long_source(65536U, std::byte{'A'});
    const auto lp = large_plan();
    const auto large_offer = require_offer(long_source, lp, long_source.size());
    check(large_offer.work.distance.fresh + large_offer.work.distance.repeated == 1024U);

    // The earlier exact candidate stays valid and is never replaced by a tie
    // or larger new frame. No synthetic improvement is presumed.
    const auto old = af::encode_phrase(repeat, phrase, repeat.size(), old_admitted);
    check(old.has_value() && old->body.size() == 99U &&
          af::decode(old->body, old_admitted.named_bytes).bytes == repeat &&
          !compare(repeat, phrase, old->body.size()).has_value());
    const auto old_large = af::encode_phrase(long_source, lp, long_source.size(), old_admitted);
    check(old_large.has_value());
    const auto strict_large = compare(long_source, lp, old_large->body.size());
    check(!strict_large || strict_large->body.size() < old_large->body.size());
    check(af::decode(old_large->body, old_admitted.named_bytes).bytes == long_source);

    // Closed frame/descriptor refusals before allocation, then canonical
    // entropy and inner distance/old grammar refusals with a repaired CRC.
    using W = FrameWhy;
    auto bad = expected;
    bad[0] = std::byte{0U};
    repair(bad);
    refuse_frame(bad, f::kNamed, W::frame);
    refuse_frame(change(expected, 20U, 1U), f::kNamed, W::frame);
    refuse_frame(change(expected, 16U, 4U), f::kNamed, W::frame);
    refuse_frame(change(expected, 8U, 114U), f::kNamed, W::frame);
    refuse_frame(change(expected, 12U, 33U), f::kNamed, W::frame);
    bad = expected;
    bad.back() ^= std::byte{1U};
    refuse_frame(bad, f::kNamed, W::frame);
    refuse_frame(change(expected, 40U, 2U), f::kNamed, W::frame);
    refuse_frame(change(expected, 28U, 1000U), f::kNamed, W::frame);
    refuse_frame(change(expected, 32U, 1U), f::kNamed, W::frame);
    refuse_frame(change(expected, 36U, 2U), f::kNamed, W::frame);
    bad = expected;
    bad.insert(bad.end() - 4, std::byte{0U});
    repair(bad);
    refuse_frame(bad, f::kNamed, W::frame);
    refuse_frame(expected, f::kNamed - 1U, W::frame);

    const auto literals = locate(literal_offer.body, 4U);
    check(literals.mode == 1U && literals.raw == 64U && literals.size > 0U);
    bad = replace_raw(literal_offer.body, 4U, Bytes(64U, std::byte{0U}));
    check(bad.size() < large_zero.size());
    refuse_frame(bad, f::kNamed, W::canonical);
    bad = literal_offer.body;
    bad[literals.at + literals.size - 1U] |= std::byte{1U};
    repair(bad);
    refuse_frame(bad, f::kNamed, literals.bits % 8U == 0U ? W::suffix : W::padding);

    auto tags = locate(expected, 1U);
    check(tags.mode == 0U && tags.size == 1U);
    bad = expected;
    bad[tags.at] = std::byte{0U};
    repair(bad);
    refuse_frame(bad, f::kNamed, W::history);

    tags = locate(triple_offer.body, 1U);
    check(tags.mode == 0U && tags.size == 3U);
    bad = triple_offer.body;
    bad[tags.at + 1U] = std::byte{4U};
    repair(bad);
    refuse_frame(bad, f::kNamed, W::distance_canonical);
    bad = triple_offer.body;
    bad[tags.at + 2U] = std::byte{1U};
    repair(bad);
    refuse_frame(bad, f::kNamed, W::distance_canonical);

    const auto tail_row = locate(tail_offer.body, 2U);
    check(tail_row.mode == 0U && tail_row.size == 1U);
    bad = tail_offer.body;
    bad[tail_row.at] |= std::byte{1U};
    repair(bad);
    refuse_frame(bad, f::kNamed, W::distance_padding);
    bad = replace_raw(tail_offer.body, 2U, Bytes(2U, std::byte{0U}));
    refuse_frame(bad, f::kNamed, W::distance_tail);
    bad = expected;
    bad[locate(expected, 1U).at] = std::byte{5U};
    repair(bad);
    refuse_frame(bad, f::kNamed, W::old);

    refuse_admission({}, phrase, 1U, admitted);
    refuse_admission(repeat, phrase, 0U, admitted);
    refuse_admission(repeat, phrase, repeat.size() + 1U, admitted);
    refuse_admission(repeat, phrase, repeat.size(), {f::kNamed - 1U, ac::kMaxLogical, ac::kMaxLogical});
    refuse_admission(repeat, phrase, repeat.size(), {f::kNamed, repeat.size() - 1U, ac::kMaxLogical});
    refuse_admission(repeat, phrase, repeat.size(), {f::kNamed, ac::kMaxLogical, ac::kMaxLogical + 1U});
    refuse_old(repeat, phrase, repeat.size(), {f::kNamed, ac::kMaxLogical, 126U}, "complete original lane admission");
    auto different = repeat;
    different.back() = std::byte{'B'};
    refuse_old(different, phrase, repeat.size(), admitted, "exact phrase source byte");
}
}  // namespace

int main() {
    try {
        fixtures();
        std::cout << "FLITZ_T21_D_FRAME_R1 positive=8 strict_refused=3 fallback=2 "
                     "frame_directed=14 distance_directed=6 admission=6 prior_guard=2 "
                     "fixed=108 named=1274884 exact_oracle_cold=YES corpus=NO device=NO\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "FLITZ_T21_D_FRAME_R1 HOLD\n";
        return 78;
    }
}
