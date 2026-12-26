// Private isolated dual-incumbent lane/lag benchmark. Compile against the
// exact derived owner header with one read-only friend declaration; never
// change the original owning header or import a candidate into an owner.
#include "lane_lag_page.hpp"
#include "lane_lag_page_controls.hpp"
#include "lane_lag_page_samples.hpp"
#include "lane_lag_fixture_owner.hpp"
#include "word_page.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <iterator>
#include <limits>
#include <stdexcept>

namespace flitzram::experimental::adaptive_page {

struct PrivateLaneLagFixtureAccess {
    [[nodiscard]] static View current(const OwnedAdaptivePage& owner) noexcept {
        return View{owner.record_};
    }
};

}  // namespace flitzram::experimental::adaptive_page

namespace {

namespace lp = flitzram::experimental::lane_lag_page;
namespace wp = flitzram::experimental::word_page;
namespace ap = flitzram::experimental::adaptive_page;
namespace control = lane_lag_controls;
namespace samples = lane_lag_samples;

using lp::Octet;
using lp::Output;
using lp::Packet;
using lp::Page;
using lp::Spec;
using lp::Status;
using lp::View;
using Owner = ap::OwnedAdaptivePage;
using Charge = Owner::Charge;

constexpr std::size_t owner_exclusive = sizeof(Owner) + 4U * lp::inner_max + 1U;
constexpr std::size_t word_exclusive = wp::frame_bytes + 1U;
constexpr std::size_t full_packet_exclusive = lp::packet_max + 1U;
constexpr std::size_t incumbent_ordinal = lp::choice_count;
constexpr wp::U frame_guard = 0xa5a5a5a5U;
constexpr Octet byte_guard = 0xc3U;
static_assert(lp::page_bytes == wp::page && lp::inner_max == wp::frame_bytes && lp::choice_count == 24U &&
              samples::sample_count == 12U);

void need(bool accepted, const char* message) {
    if (!accepted)
        throw std::runtime_error(message);
}

struct OwnerWork {
    ap::EncodeScratch encode{};
    ap::HistoryExtra history{};
    ap::CompactParseScratch parse{};
};

struct Workspace {
    Page saved_source{};
    std::array<Octet, lp::page_bytes + 2U> source_guard{};
    Page transformed{};
    Page inverse{};
    wp::Page word_input{};
    wp::Work word_work{};
    wp::Frame word_frame{};
    wp::Frame narrow_frame{};
    std::array<Octet, wp::frame_bytes> word_wire{};
    OwnerWork owner_work{};
    lp::DecodeScratch decoder{};
    std::array<Octet, lp::page_bytes + 2U> owner_codec_guard{};
    std::array<Octet, lp::page_bytes + 2U> decoded_guard{};
    Packet w_base{}, c_base{}, w_best{}, c_best{}, w_offer{}, c_offer{}, quota_probe{};
    std::array<char, 2U * lp::packet_max> hex_scratch{};
};

struct Totals {
    std::size_t pages{};
    std::size_t transforms{};
    std::size_t word_baselines{};
    std::size_t tier_owner_baselines{};
    std::size_t compact_baselines{};
    std::size_t word_offers{};
    std::size_t compact_offers{};
    std::size_t owner_cold{};
    std::size_t packet_cold{};
    std::size_t word_cut_replays{};
    std::size_t word_cut_fit{};
    std::size_t word_cut_refuse{};
    std::size_t winner_quota_controls{};
    std::size_t wire_w0{};
    std::size_t wire_c0{};
    std::size_t wire_wplus{};
    std::size_t wire_cplus{};
    std::size_t retained_w_owner{};
    std::size_t retained_c_owner{};
    std::size_t w_wins{};
    std::size_t c_wins{};
    std::size_t wplus_vs_c0_wins{};
    std::size_t wplus_vs_c0_ties{};
    std::size_t wplus_vs_c0_losses{};
    std::size_t max_owner_capacity{};
    std::size_t max_held_baseline_candidate_capacity{};
};

[[nodiscard]] View source_view(const Workspace& work) noexcept {
    return View{work.source_guard}.subspan(1U, lp::page_bytes);
}

void source_unchanged(const Workspace& work) {
    need(work.source_guard.front() == byte_guard && work.source_guard.back() == byte_guard &&
             std::equal(work.saved_source.begin(), work.saved_source.end(), source_view(work).begin()),
         "fixture immutable source/guards");
}

[[nodiscard]] bool equal(View a, View b) noexcept {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}

[[nodiscard]] bool same_charge(const Charge& a, const Charge& b) noexcept {
    return a.object_bytes == b.object_bytes && a.payload_bytes == b.payload_bytes &&
           a.envelope_bytes == b.envelope_bytes && a.stripe_pad == b.stripe_pad && a.spare == b.spare &&
           a.actual_capacity == b.actual_capacity;
}

[[nodiscard]] Charge inspect_charge(const Owner& owner, View wire, Totals& sums) {
    const auto charge = owner.charge();
    need(wire.size() >= 32U && wire.size() <= lp::inner_max && charge.object_bytes == sizeof(Owner) &&
             charge.envelope_bytes == lp::inner_header && charge.payload_bytes > 0U &&
             charge.payload_bytes <= lp::page_bytes && charge.stripe_pad < 16U &&
             wire.size() == charge.envelope_bytes + charge.payload_bytes + charge.stripe_pad,
         "exact owner wire charge");
    need(charge.actual_capacity >= wire.size() && charge.actual_capacity - wire.size() == charge.spare &&
             charge.actual_capacity < owner_exclusive - sizeof(Owner) &&
             charge.retained() == charge.object_bytes + charge.actual_capacity,
         "exact actual owner capacity");
    sums.max_owner_capacity = (std::max)(sums.max_owner_capacity, charge.actual_capacity);
    return charge;
}

void cold_owner(const Owner& owner, View expected, Workspace& work, Totals& sums) {
    work.owner_codec_guard.fill(byte_guard);
    work.decoded_guard.fill(byte_guard);
    auto codec = Output{work.owner_codec_guard}.subspan(1U, lp::page_bytes);
    auto decoded = Output{work.decoded_guard}.subspan(1U, lp::page_bytes);
    need(expected.size() == lp::page_bytes && owner.copy_page_into(codec, decoded) == ap::Result::restored &&
             equal(expected, decoded) && work.owner_codec_guard.front() == byte_guard &&
             work.owner_codec_guard.back() == byte_guard && work.decoded_guard.front() == byte_guard &&
             work.decoded_guard.back() == byte_guard,
         "ordinary owner complete cold page/guards");
    ++sums.owner_cold;
}

void cold_packet(const Packet& packet, View expected, Workspace& work, Totals& sums) {
    work.decoded_guard.fill(byte_guard);
    const auto out = Output{work.decoded_guard}.subspan(1U, lp::page_bytes);
    need(packet.used > 0U && packet.used <= packet.bytes.size() &&
             lp::restore(packet.view(), work.decoder, out) == Status::okay && equal(expected, out) &&
             work.decoded_guard.front() == byte_guard && work.decoded_guard.back() == byte_guard,
         "independent complete packet cold bytes/guards");
    need(std::all_of(packet.bytes.begin() + static_cast<std::ptrdiff_t>(packet.used), packet.bytes.end(),
                     [](Octet value) { return value == 0U; }),
         "canonical private capture tail");
    ++sums.packet_cold;
}

void pack_word(View input, wp::Page& words) {
    need(input.size() == lp::page_bytes, "word exact source extent");
    std::fill(std::begin(words.word), std::end(words.word), wp::U{0});
    for (wp::U i = 0; i < wp::page; ++i)
        wp::or_byte(words.word, i, input[i]);
    for (wp::U i = 0; i < wp::page; ++i) {
        need(wp::get_byte(words.word, i) == input[i], "word source projection");
    }
}

[[nodiscard]] wp::Result word_full(View input, Workspace& work) {
    pack_word(input, work.word_input);
    std::fill(std::begin(work.word_frame.word), std::end(work.word_frame.word), frame_guard);
    const auto result =
        wp::evaluate(work.word_input, 3U, static_cast<wp::U>(word_exclusive), work.word_work, work.word_frame);
    need(result.status == wp::Status::stored && result.wire >= 32U && result.wire <= wp::frame_bytes,
         "restricted word evaluator complete");
    work.word_wire.fill(0U);
    for (wp::U i = 0; i < result.wire; ++i) {
        work.word_wire[i] = static_cast<Octet>(wp::get_byte(work.word_frame.word, i));
    }
    for (wp::U i = result.wire; i < wp::frame_bytes; ++i) {
        need(wp::get_byte(work.word_frame.word, i) == 0U, "word frame tail");
    }
    return result;
}

// This is the actual restricted word evaluator under translated exclusive
// complete-wire room. The compact owner's retained quota is never narrowed.
[[nodiscard]] bool restricted_cut(View full_inner, const Packet& offer, const Packet& incumbent, Workspace& work,
                                  Totals& sums) {
    need(offer.used == lp::wrapper_header + full_inner.size(), "complete cut offer");
    const auto room = lp::word_room(incumbent.used, full_packet_exclusive);
    need(room <= (std::numeric_limits<wp::U>::max)(), "bounded word room");
    const bool expected_fit = lp::strictly_below(offer.used, incumbent.used, full_packet_exclusive);
    std::fill(std::begin(work.narrow_frame.word), std::end(work.narrow_frame.word), frame_guard);
    const auto result = wp::evaluate(work.word_input, 3U, static_cast<wp::U>(room), work.word_work, work.narrow_frame);
    ++sums.word_cut_replays;
    if (!expected_fit) {
        need(result.status == wp::Status::quota &&
                 std::all_of(std::begin(work.narrow_frame.word), std::end(work.narrow_frame.word),
                             [](wp::U value) { return value == frame_guard; }),
             "restricted cut refusal/unchanged frame");
        ++sums.word_cut_refuse;
        return false;
    }
    need(result.status == wp::Status::stored && result.wire == full_inner.size() && result.wire < room,
         "restricted cut stored exact fit");
    for (wp::U i = 0; i < result.wire; ++i) {
        need(wp::get_byte(work.narrow_frame.word, i) == full_inner[i], "restricted cut wire parity");
    }
    for (wp::U i = result.wire; i < wp::frame_bytes; ++i) {
        need(wp::get_byte(work.narrow_frame.word, i) == 0U, "restricted cut tail");
    }
    ++sums.word_cut_fit;
    return true;
}

void print_hex(View data, Workspace& work) {
    need(data.size() <= lp::packet_max, "bounded authored hex");
    constexpr char digits[] = "0123456789abcdef";
    for (std::size_t i = 0; i < data.size(); ++i) {
        const unsigned value = data[i];
        work.hex_scratch[2U * i] = digits[value >> 4U];
        work.hex_scratch[2U * i + 1U] = digits[value & 15U];
    }
    const auto bytes = 2U * data.size();
    need(std::fwrite(work.hex_scratch.data(), 1U, bytes, stdout) == bytes && std::fputc('\n', stdout) != EOF,
         "bounded raw capture");
}

void print_charge(const Charge& charge) {
    std::printf(" object=%zu payload=%zu envelope=%zu pad=%zu spare=%zu capacity=%zu retained=%zu", charge.object_bytes,
                charge.payload_bytes, charge.envelope_bytes, charge.stripe_pad, charge.spare, charge.actual_capacity,
                charge.retained());
}

void print_word_fields(const wp::Result& row) {
    std::printf(" kind=%u transform=%u trial=%u used=%u front=%u side=%u", static_cast<unsigned>(row.kind),
                static_cast<unsigned>(row.transform), static_cast<unsigned>(row.winner),
                static_cast<unsigned>(row.used), static_cast<unsigned>(row.front), static_cast<unsigned>(row.side));
}

void verify_quota(const Packet& selected, View original, Workspace& work, Totals& sums) {
    need(selected.used >= 32U && selected.used <= lp::packet_max, "selected bounded complete wire");
    work.quota_probe = control::sentinel_packet();
    const auto before = work.quota_probe;
    need(lp::admit_capture(selected.view(), work.decoder, work.quota_probe, selected.used) == Status::quota &&
             work.quota_probe == before,
         "selected capture exact-bound refusal");
    ++sums.winner_quota_controls;
    need(lp::admit_capture(selected.view(), work.decoder, work.quota_probe, selected.used + 1U) == Status::okay &&
             work.quota_probe == selected,
         "selected capture one-inside admission");
    ++sums.winner_quota_controls;
    cold_packet(work.quota_probe, original, work, sums);
}

void page_study(unsigned ordinal, Workspace& work, Totals& sums) {
    work.saved_source = samples::make(ordinal);
    work.source_guard.fill(byte_guard);
    std::copy(work.saved_source.begin(), work.saved_source.end(), work.source_guard.begin() + 1U);
    const View raw = source_view(work);
    std::printf("SOURCE page=%u bytes=%zu hex=", ordinal, raw.size());
    print_hex(raw, work);
    const auto w_result = word_full(raw, work);
    const auto w_inner = View{work.word_wire}.first(w_result.wire);
    need(lp::baseline(w_inner, work.decoder, work.w_base, full_packet_exclusive) == Status::okay,
         "restricted baseline capture");
    cold_packet(work.w_base, raw, work, sums);
    ++sums.word_baselines;
    Charge w_charge{};
    {
        Owner tier;
        need(tier.put_tier_below(raw, ap::Quality::deep, work.owner_work.encode, owner_exclusive) == ap::Retain::stored,
             "genuine current restricted tier owner");
        const auto record = ap::PrivateLaneLagFixtureAccess::current(tier);
        w_charge = inspect_charge(tier, record, sums);
        need(equal(w_inner, record), "restricted word vs current tier owner exact complete bytes");
        cold_owner(tier, raw, work, sums);
        need(same_charge(w_charge, tier.charge()) &&
                 equal(ap::PrivateLaneLagFixtureAccess::current(tier), work.w_base.view()),
             "restricted owner unchanged");
        ++sums.tier_owner_baselines;
    }
    std::printf("BASE page=%u arm=W0 wire=%zu owner_record=BASELINE_ACTUAL", ordinal, work.w_base.used);
    print_word_fields(w_result);
    print_charge(w_charge);
    std::printf(" hex=");
    print_hex(work.w_base.view(), work);

    Owner compact;
    need(compact.put_compact_surrogate_deep_below(raw, work.owner_work.encode, work.owner_work.history,
                                                  work.owner_work.parse, owner_exclusive) == ap::Retain::stored,
         "genuine current compact owner");
    const auto c_inner = ap::PrivateLaneLagFixtureAccess::current(compact);
    const auto c_charge = inspect_charge(compact, c_inner, sums);
    need(c_inner.size() <= work.w_base.used, "current compact baseline cannot lose restricted wire");
    cold_owner(compact, raw, work, sums);
    need(lp::baseline(c_inner, work.decoder, work.c_base, full_packet_exclusive) == Status::okay,
         "compact baseline capture");
    cold_packet(work.c_base, raw, work, sums);
    ++sums.compact_baselines;
    std::printf("BASE page=%u arm=C0 wire=%zu owner_record=BASELINE_ACTUAL", ordinal, work.c_base.used);
    print_charge(c_charge);
    std::printf(" hex=");
    print_hex(work.c_base.view(), work);
    work.w_best = work.w_base;
    work.c_best = work.c_base;
    std::size_t w_ordinal = incumbent_ordinal, c_ordinal = incumbent_ordinal;

    for (std::size_t choice = 0; choice < lp::choices.size(); ++choice) {
        const auto spec = lp::choices[choice];
        need(lp::forward(raw, spec, work.transformed) == Status::okay &&
                 lp::inverse(work.transformed, spec, work.inverse) == Status::okay && equal(raw, work.inverse),
             "exact bounded lane forward/inverse");
        source_unchanged(work);
        ++sums.transforms;
        std::printf("TRANSFORM page=%u ordinal=%zu width=%u lag=%u op=%u bytes=%zu hex=", ordinal, choice, spec.width,
                    spec.lag, spec.operation, work.transformed.size());
        print_hex(work.transformed, work);

        const auto w = word_full(work.transformed, work);
        const auto wi = View{work.word_wire}.first(w.wire);
        need(lp::wrap(spec, wi, work.decoder, work.w_offer, full_packet_exclusive) == Status::okay &&
                 work.w_offer == control::wrapper(spec, wi),
             "restricted complete wrapper exact header");
        cold_packet(work.w_offer, raw, work, sums);
        ++sums.word_offers;
        const bool fit = restricted_cut(wi, work.w_offer, work.w_best, work, sums);
        need(fit == lp::strictly_below(work.w_offer.used, work.w_best.used, full_packet_exclusive),
             "exact restricted earliest complete cut");
        if (fit) {
            work.w_best = work.w_offer;
            w_ordinal = choice;
        }
        std::printf("OFFER page=%u arm=W ordinal=%zu width=%u lag=%u op=%u wire=%zu inner=%zu update=%u", ordinal,
                    choice, spec.width, spec.lag, spec.operation, work.w_offer.used, wi.size(), fit ? 1U : 0U);
        print_word_fields(w);
        std::printf(" hex=");
        print_hex(work.w_offer.view(), work);

        // Full genuine compact owner offer, same bounded retained exclusive
        // as C0. Complete wrapper choice is independent of allocator quota.
        Owner candidate;
        need(candidate.put_compact_surrogate_deep_below(work.transformed, work.owner_work.encode,
                                                        work.owner_work.history, work.owner_work.parse,
                                                        owner_exclusive) == ap::Retain::stored,
             "compact transformed owner complete");
        const auto ci = ap::PrivateLaneLagFixtureAccess::current(candidate);
        const auto charge = inspect_charge(candidate, ci, sums);
        need(c_charge.actual_capacity <= (std::numeric_limits<std::size_t>::max)() - charge.actual_capacity,
             "held known capacity arithmetic");
        sums.max_held_baseline_candidate_capacity =
            (std::max)(sums.max_held_baseline_candidate_capacity, c_charge.actual_capacity + charge.actual_capacity);
        cold_owner(candidate, work.transformed, work, sums);
        need(lp::wrap(spec, ci, work.decoder, work.c_offer, full_packet_exclusive) == Status::okay &&
                 work.c_offer == control::wrapper(spec, ci),
             "compact complete wrapper exact header");
        cold_packet(work.c_offer, raw, work, sums);
        need(same_charge(charge, candidate.charge()) && equal(ap::PrivateLaneLagFixtureAccess::current(candidate),
                                                              work.c_offer.view().subspan(lp::wrapper_header)),
             "compact transformed owner unchanged");
        ++sums.compact_offers;
        const bool compact_fit = lp::strictly_below(work.c_offer.used, work.c_best.used, full_packet_exclusive);
        if (compact_fit) {
            work.c_best = work.c_offer;
            c_ordinal = choice;
        }
        std::printf("OFFER page=%u arm=C ordinal=%zu width=%u lag=%u op=%u wire=%zu inner=%zu update=%u "
                    "owner_record=INNER_TEMP",
                    ordinal, choice, spec.width, spec.lag, spec.operation, work.c_offer.used, ci.size(),
                    compact_fit ? 1U : 0U);
        print_charge(charge);
        std::printf(" hex=");
        print_hex(work.c_offer.view(), work);
        source_unchanged(work);
    }

    need(same_charge(c_charge, compact.charge()) &&
             equal(ap::PrivateLaneLagFixtureAccess::current(compact), work.c_base.view()),
         "held compact baseline unchanged");
    need(work.w_best.used <= work.w_base.used && work.c_best.used <= work.c_base.used &&
             ((w_ordinal == incumbent_ordinal) == (work.w_best == work.w_base)) &&
             ((c_ordinal == incumbent_ordinal) == (work.c_best == work.c_base)),
         "strict complete winners");
    verify_quota(work.w_best, raw, work, sums);
    verify_quota(work.c_best, raw, work, sums);
    source_unchanged(work);
    ++sums.pages;
    sums.wire_w0 += work.w_base.used;
    sums.wire_c0 += work.c_base.used;
    sums.wire_wplus += work.w_best.used;
    sums.wire_cplus += work.c_best.used;
    sums.retained_w_owner += w_charge.retained();
    sums.retained_c_owner += c_charge.retained();
    sums.w_wins += work.w_best.used < work.w_base.used ? 1U : 0U;
    sums.c_wins += work.c_best.used < work.c_base.used ? 1U : 0U;
    sums.wplus_vs_c0_wins += work.w_best.used < work.c_base.used ? 1U : 0U;
    sums.wplus_vs_c0_ties += work.w_best.used == work.c_base.used ? 1U : 0U;
    sums.wplus_vs_c0_losses += work.w_best.used > work.c_base.used ? 1U : 0U;
    std::printf("PAGE_SUMMARY page=%u w0=%zu c0=%zu wplus=%zu cplus=%zu w_ordinal=%zu c_ordinal=%zu"
                " w_owner_retained=%zu c_owner_retained=%zu cold=YES source_unchanged=YES\n",
                ordinal, work.w_base.used, work.c_base.used, work.w_best.used, work.c_best.used, w_ordinal, c_ordinal,
                w_charge.retained(), c_charge.retained());
}

}  // namespace

int main() {
    try {
        const auto controls = control::run();
        std::printf("CONTROLS transform_refusals=%zu transform_positives=%zu packet_refusals=%zu"
                    " packet_positives=%zu quota_controls=%zu overlap_refusals=%zu writer_refusals=%zu\n",
                    controls.transform_refusals, controls.transform_positives, controls.packet_refusals,
                    controls.packet_positives, controls.quota_controls, controls.overlap_refusals,
                    controls.writer_refusals);
        Workspace work{};
        Totals sums{};
        for (unsigned ordinal = 1U; ordinal <= samples::sample_count; ++ordinal) {
            page_study(ordinal, work, sums);
        }
        need(sums.pages == samples::sample_count && sums.transforms == 288U && sums.word_baselines == 12U &&
                 sums.tier_owner_baselines == 12U && sums.compact_baselines == 12U && sums.word_offers == 288U &&
                 sums.compact_offers == 288U && sums.owner_cold == 312U && sums.packet_cold == 624U &&
                 sums.word_cut_replays == 288U && sums.word_cut_fit + sums.word_cut_refuse == 288U &&
                 sums.winner_quota_controls == 48U,
             "complete fixed benchmark census");
        need(sums.wplus_vs_c0_wins + sums.wplus_vs_c0_ties + sums.wplus_vs_c0_losses == sums.pages,
             "complete cross-incumbent census");
        std::printf("WORKSPACE fixed_bytes=%zu packet_object=%zu named_packet_local_upper=%zu owner_work=%zu "
                    "encode=%zu history=%zu compact_parse=%zu"
                    " word_work=%zu decoder=%zu owner_object=%zu named_nested_request=%zu"
                    " max_owner_capacity=%zu max_held_two_owner_capacity=%zu physical=NO\n",
                    sizeof(Workspace), sizeof(Packet), sizeof(Packet), sizeof(OwnerWork), sizeof(ap::EncodeScratch),
                    sizeof(ap::HistoryExtra), sizeof(ap::CompactParseScratch), sizeof(wp::Work),
                    sizeof(lp::DecodeScratch), sizeof(Owner),
                    ap::AdaptivePagePool::named_compact_candidate_request_bytes(), sums.max_owner_capacity,
                    sums.max_held_baseline_candidate_capacity);
        std::printf("TOTAL pages=%zu transforms=%zu w0=%zu c0=%zu wplus=%zu cplus=%zu"
                    " w_owner_retained=%zu c_owner_retained=%zu w_wins=%zu c_wins=%zu"
                    " wplus_vs_c0_wins=%zu wplus_vs_c0_ties=%zu wplus_vs_c0_losses=%zu"
                    " w_cut_replays=%zu w_cut_fit=%zu w_cut_refuse=%zu owner_cold=%zu"
                    " packet_cold=%zu quota_controls=%zu c_wire_cut_only=YES c_owner_quota_inferred=NO\n",
                    sums.pages, sums.transforms, sums.wire_w0, sums.wire_c0, sums.wire_wplus, sums.wire_cplus,
                    sums.retained_w_owner, sums.retained_c_owner, sums.w_wins, sums.c_wins, sums.wplus_vs_c0_wins,
                    sums.wplus_vs_c0_ties, sums.wplus_vs_c0_losses, sums.word_cut_replays, sums.word_cut_fit,
                    sums.word_cut_refuse, sums.owner_cold, sums.packet_cold, sums.winner_quota_controls);
        std::printf("FLITZ_RAM_LANE_LAG_R0A pages=12 word_baselines=12 tier_owners=12 compact_baselines=12"
                    " transforms=288 word_offers=288 compact_offers=288 exact_cold=YES strict_wire=YES"
                    " product=NO gpu=NO physical=NO timing=NO\n");
        return std::fflush(stdout) == 0 ? 0 : 1;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "FLITZ_RAM_LANE_LAG_HOLD %s\n", error.what());
        return 1;
    }
}
