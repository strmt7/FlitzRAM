// Original portable fixture; no Windows API or device calls.
#include "native_queue_readback_lifecycle.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <type_traits>

namespace q = flitz::research::native_queue_readback;

namespace {
unsigned checks{};
unsigned refusals{};
unsigned unknowns{};

void require(bool v) {
    ++checks;
    if (!v) {
        std::cerr << "QUEUE_LIFECYCLE_HOLD check=" << checks << '\n';
        std::abort();
    }
}

using q::Completion;
using q::State;
using q::Status;
constexpr q::FenceFacts good(std::uint32_t ordinal) {
    return {0U, ordinal, 0, true, true, true};
}

constexpr Completion prior_compact(std::uint32_t w, std::uint64_t f, std::int32_t r) {
    // Existing expected=1 classifier, independently expressed as a priority
    // table: removed-device sentinel, wait code, exact fence, device reason.
    return f == UINT64_MAX ? Completion::sentinel
           : w != 0U       ? Completion::wait_unknown
           : f != 1U       ? Completion::fence_unknown
           : r != 0        ? Completion::device_unknown
                           : Completion::complete;
}

q::Ticket begin(q::QueueLedger& ledger, std::uint32_t ordinal) {
    require(ledger.state() == State::ready && ledger.release_allowed());
    const auto t = ledger.begin_submission(ordinal);
    require(t.has_value());
    require(t->valid() && t->ordinal() == ordinal && t->expected_fence() == ordinal);
    require(ledger.state() == State::possibly_outstanding && !ledger.release_allowed());
    return *t;
}

q::Ticket retire(q::QueueLedger& ledger, std::uint32_t ordinal) {
    const auto t = begin(ledger, ordinal);
    require(ledger.observe_execute_return(t, true) == Status::ok);
    require(ledger.state() == State::execute_returned && !ledger.release_allowed());
    require(ledger.observe_signal(t, true, 0) == Status::ok);
    require(ledger.state() == State::signal_accepted && !ledger.release_allowed());
    require(ledger.observe_event(t, true, 0) == Status::ok);
    require(ledger.state() == State::event_accepted && !ledger.release_allowed());
    require(ledger.observe_completion(t, good(ordinal)) == Status::ok);
    require(ledger.last_completion() == Completion::complete && ledger.state() == State::known_retired &&
            ledger.release_allowed());
    return t;
}

q::Ticket map(q::QueueLedger& ledger, q::Range r) {
    const auto t = retire(ledger, 1U);
    require(ledger.admit_readback(t, r) == Status::ok);
    require(ledger.state() == State::map_possibly_open && !ledger.release_allowed());
    require(ledger.observe_map(t, {true, 0, true}) == Status::ok);
    require(ledger.state() == State::mapped && !ledger.release_allowed());
    return t;
}

void sticky(q::QueueLedger& ledger, q::Ticket t, State expected) {
    require(ledger.state() == expected && !ledger.release_allowed() && !ledger.success());
    require(!ledger.begin_submission(t.ordinal() + 1U).has_value());
    require(ledger.observe_signal(t, true, 0) != Status::ok);
    require(ledger.observe_completion(t, good(t.ordinal())) != Status::ok);
    require(ledger.observe_map(t, {true, 0, true}) != Status::ok);
    require(ledger.observe_unmap(t, {true, 0U, 0U}) != Status::ok);
    require(!ledger.seal_for_release() && ledger.state() == expected);
    ++unknowns;
}

void close_known_failure(q::QueueLedger& ledger) {
    require(ledger.state() == State::retired_failure && ledger.release_allowed());
    require(!ledger.success() && !ledger.begin_submission(2U).has_value());
    require(ledger.seal_for_release() && ledger.state() == State::sealed);
    require(!ledger.release_allowed() && !ledger.seal_for_release() && !ledger.success());
    ++refusals;
}

constexpr std::array<std::byte, 12> sample{std::byte{1},  std::byte{3},  std::byte{5},  std::byte{7},
                                           std::byte{9},  std::byte{11}, std::byte{13}, std::byte{15},
                                           std::byte{17}, std::byte{19}, std::byte{21}, std::byte{23}};

void positives() {
    q::QueueLedger ledger(5U);
    std::uint64_t compared = 0U;
    for (std::uint32_t i = 1U; i <= 5U; ++i) {
        auto observed = sample;
        auto expected = sample;
        const auto t = retire(ledger, i);
        const auto n = static_cast<std::size_t>(i) + 2U;
        require(ledger.admit_readback(t, {observed.size(), 2U, n}) == Status::ok);
        require(ledger.observe_map(t, {true, 0, true}) == Status::ok);
        require(ledger.observe_bytes(t, std::span{observed}.subspan(2U, n), std::span{expected}.subspan(2U, n)) ==
                Status::ok);
        compared += n;
        require(ledger.compared_bytes() == compared && ledger.last_compare() == q::CompareResult::exact);
        require(ledger.state() == State::compared && !ledger.release_allowed());
        require(ledger.observe_unmap(t, {true, 0U, 0U}) == Status::ok);
        require(ledger.completed() == i && ledger.release_allowed());
        require(ledger.observe_unmap(t, {true, 0U, 0U}) == Status::foreign_ticket);
    }
    require(compared == 25U && ledger.state() == State::complete && ledger.success());
    require(!ledger.begin_submission(6U).has_value());
    require(ledger.seal_for_release() && ledger.success());
    require(!ledger.seal_for_release() && !ledger.release_allowed());

    q::QueueLedger one(1U);
    auto observed = sample;
    auto expected = sample;
    const auto t = map(one, {observed.size(), 0U, observed.size()});
    require(one.observe_bytes(t, observed, expected) == Status::ok);
    require(one.observe_unmap(t, {true, 0U, 0U}) == Status::ok);
    require(one.success() && one.completed() == 1U && one.compared_bytes() == 12U);
    require(one.seal_for_release() && one.success());
}

void classifiers() {
    constexpr std::array<std::uint32_t, 3> waits{0U, 258U, UINT32_MAX};
    constexpr std::array<std::uint64_t, 4> fences{0U, 1U, 2U, UINT64_MAX};
    constexpr std::array<std::int32_t, 3> reasons{0, 1, -2147467259};
    for (auto w : waits) {
        for (auto f : fences) {
            for (auto r : reasons) {
                require(q::classify({w, f, r, true, true, true}, 1U) == prior_compact(w, f, r));
                for (unsigned mask = 0U; mask < 8U; ++mask) {
                    const q::FenceFacts facts{w, f, r, (mask & 1U) != 0U, (mask & 2U) != 0U, (mask & 4U) != 0U};
                    const auto expect = facts.value_known && f == UINT64_MAX ? Completion::sentinel
                                        : mask != 7U                         ? Completion::unobserved
                                                                             : prior_compact(w, f, r);
                    require(q::classify(facts, 1U) == expect);
                }
            }
        }
    }
    for (std::uint32_t ordinal = 1U; ordinal <= 5U; ++ordinal) {
        require(q::classify(good(ordinal), ordinal) == Completion::complete);
        require(q::classify(good(ordinal), 0U) == Completion::invalid_expected);
        require(q::classify(good(ordinal), UINT64_MAX) == Completion::invalid_expected);
    }
    require(q::classify({0U, UINT64_MAX, 0, false, true, false}, 0U) == Completion::sentinel);
}

void ticket_controls() {
    static_assert(!std::is_copy_constructible_v<q::QueueLedger>);
    static_assert(!std::is_move_constructible_v<q::QueueLedger>);
    for (auto n : {0U, 6U, UINT32_MAX}) {
        q::QueueLedger bad(n);
        require(bad.state() == State::invalid && !bad.success() && bad.release_allowed());
        require(!bad.begin_submission(1U).has_value());
        require(bad.seal_for_release() && !bad.success() && !bad.seal_for_release());
        ++refusals;
    }
    q::QueueLedger a(2U), b(1U);
    require(!a.begin_submission(0U).has_value() && !a.begin_submission(2U).has_value());
    const auto ta = begin(a, 1U);
    const auto tb = begin(b, 1U);
    require(!a.begin_submission(1U).has_value());
    require(a.observe_execute_return({}, true) == Status::foreign_ticket);
    require(a.observe_execute_return(tb, true) == Status::foreign_ticket);
    require(a.observe_signal(ta, true, 0) == Status::invalid_state);
    require(a.observe_event(ta, true, 0) == Status::invalid_state);
    require(a.observe_completion(ta, good(1U)) == Status::invalid_state);
    require(a.admit_readback(ta, {12U, 0U, 12U}) == Status::invalid_state);
    require(a.observe_map(ta, {true, 0, true}) == Status::invalid_state);
    require(a.observe_unmap(ta, {true, 0U, 0U}) == Status::invalid_state);
    require(a.observe_execute_return(ta, true) == Status::ok);
    require(a.observe_execute_return(ta, true) == Status::invalid_state);
    require(a.observe_signal(ta, true, 0) == Status::ok);
    require(a.observe_signal(ta, true, 0) == Status::invalid_state);
    require(a.observe_event(ta, true, 0) == Status::ok);
    require(a.observe_event(ta, true, 0) == Status::invalid_state);
    require(a.observe_completion(ta, good(1U)) == Status::ok);
    require(a.observe_completion(ta, good(1U)) == Status::invalid_state);
    require(a.admit_readback(ta, {12U, 0U, 12U}) == Status::ok);
    require(a.admit_readback(ta, {12U, 0U, 12U}) == Status::invalid_state);
    require(a.observe_map(ta, {true, 0, true}) == Status::ok);
    require(a.observe_map(ta, {true, 0, true}) == Status::invalid_state);
    require(a.observe_unmap(ta, {true, 0U, 0U}) == Status::invalid_state);
    auto x = sample;
    auto y = sample;
    require(a.observe_bytes(ta, x, y) == Status::ok);
    require(a.observe_bytes(ta, x, y) == Status::invalid_state);
    require(a.observe_unmap(ta, {true, 0U, 0U}) == Status::ok);
    const auto next = begin(a, 2U);
    require(a.observe_execute_return(ta, true) == Status::foreign_ticket);
    require(a.observe_execute_return(tb, true) == Status::foreign_ticket);
    require(a.report_unknown(next) == Status::outstanding_unknown);
    sticky(a, next, State::outstanding_unknown);
    require(b.report_unknown(tb) == Status::outstanding_unknown);
    sticky(b, tb, State::outstanding_unknown);
}

void unknown_controls() {
    for (unsigned cut = 0U; cut < 4U; ++cut) {
        q::QueueLedger l(2U);
        const auto t = begin(l, 1U);
        if (cut >= 1U)
            require(l.observe_execute_return(t, true) == Status::ok);
        if (cut >= 2U)
            require(l.observe_signal(t, true, 0) == Status::ok);
        if (cut >= 3U)
            require(l.observe_event(t, true, 0) == Status::ok);
        require(l.report_unknown(t) == Status::outstanding_unknown);
        sticky(l, t, State::outstanding_unknown);
    }
    for (unsigned failure = 0U; failure < 5U; ++failure) {
        q::QueueLedger l(2U);
        const auto t = begin(l, 1U);
        if (failure == 0U) {
            require(l.observe_execute_return(t, false) == Status::outstanding_unknown);
        } else {
            require(l.observe_execute_return(t, true) == Status::ok);
            if (failure < 3U) {
                require(l.observe_signal(t, failure == 1U, failure == 1U ? 1 : 0) == Status::outstanding_unknown);
            } else {
                require(l.observe_signal(t, true, 0) == Status::ok);
                require(l.observe_event(t, failure == 3U, failure == 3U ? -1 : 0) == Status::outstanding_unknown);
            }
        }
        sticky(l, t, State::outstanding_unknown);
    }
    constexpr std::array<q::FenceFacts, 8> bad_fences{{{0U, UINT64_MAX, 0, true, true, true},
                                                       {0U, UINT64_MAX, 0, false, true, false},
                                                       {258U, 1U, 0, true, true, true},
                                                       {0U, 2U, 0, true, true, true},
                                                       {0U, 0U, 0, true, true, true},
                                                       {0U, 1U, 1, true, true, true},
                                                       {0U, 1U, -1, true, true, true},
                                                       {0U, 1U, 0, true, false, true}}};
    for (const auto& facts : bad_fences) {
        q::QueueLedger l(2U);
        const auto t = begin(l, 1U);
        require(l.observe_execute_return(t, true) == Status::ok);
        require(l.observe_signal(t, true, 0) == Status::ok);
        require(l.observe_event(t, true, 0) == Status::ok);
        require(l.observe_completion(t, facts) == Status::outstanding_unknown);
        sticky(l, t, State::outstanding_unknown);
    }
    constexpr std::array<q::MapFacts, 4> bad_maps{
        {{false, 0, false}, {true, -1, false}, {true, 1, true}, {true, 0, false}}};
    for (const auto& facts : bad_maps) {
        q::QueueLedger l(2U);
        const auto t = retire(l, 1U);
        require(l.admit_readback(t, {12U, 0U, 12U}) == Status::ok);
        require(l.observe_map(t, facts) == Status::map_unknown);
        sticky(l, t, State::map_unknown);
    }
    for (unsigned mode = 0U; mode < 4U; ++mode) {
        q::QueueLedger l(2U);
        const auto t = retire(l, 1U);
        require(l.admit_readback(t, {12U, 0U, 12U}) == Status::ok);
        if (mode != 0U)
            require(l.observe_map(t, {true, 0, true}) == Status::ok);
        auto x = sample;
        auto y = sample;
        if (mode == 2U)
            require(l.observe_bytes(t, x, y) == Status::ok);
        if (mode == 3U)
            require(l.abandon_mapped(t) == Status::compare_failure);
        require(l.report_unknown(t) == Status::map_unknown);
        sticky(l, t, State::map_unknown);
    }
    constexpr std::array<q::UnmapFacts, 3> bad_unmaps{{{false, 0U, 0U}, {true, 1U, 0U}, {true, 0U, 1U}}};
    for (const auto& facts : bad_unmaps) {
        q::QueueLedger l(2U);
        const auto t = map(l, {12U, 0U, 12U});
        auto x = sample;
        auto y = sample;
        require(l.observe_bytes(t, x, y) == Status::ok);
        require(l.observe_unmap(t, facts) == Status::map_unknown);
        sticky(l, t, State::map_unknown);
    }
}

void known_refusals() {
    constexpr std::array<q::Range, 7> bad_ranges{{{0U, 0U, 1U},
                                                  {q::max_readback_bytes + 1U, 0U, 1U},
                                                  {12U, 13U, 1U},
                                                  {12U, 12U, 1U},
                                                  {12U, 0U, 0U},
                                                  {12U, 4U, 9U},
                                                  {12U, 0U, SIZE_MAX}}};
    require(q::valid_range({q::max_readback_bytes, q::max_readback_bytes - 1U, 1U}));
    require(q::valid_range({q::max_readback_bytes, 0U, q::max_readback_bytes}));
    for (const auto& range : bad_ranges) {
        require(!q::valid_range(range));
        q::QueueLedger l(2U);
        const auto t = retire(l, 1U);
        require(l.admit_readback(t, range) == Status::invalid_extent);
        close_known_failure(l);
    }
    {
        q::QueueLedger l(2U);
        const auto t = retire(l, 1U);
        require(l.report_unknown(t) == Status::readback_failure);
        close_known_failure(l);
    }
    constexpr std::array<q::CompareResult, 6> results{q::CompareResult::extent,   q::CompareResult::extent,
                                                      q::CompareResult::overlap,  q::CompareResult::overlap,
                                                      q::CompareResult::mismatch, q::CompareResult::abandoned};
    for (std::size_t mode = 0U; mode < results.size(); ++mode) {
        q::QueueLedger l(2U);
        const auto t = map(l, {12U, 0U, 6U});
        auto x = sample;
        auto y = sample;
        auto xs = std::span<const std::byte>{x};
        auto ys = std::span<const std::byte>{y};
        Status status = Status::invalid_state;
        switch (mode) {
        case 0U:
            status = l.observe_bytes(t, xs.first(5U), ys.first(6U));
            break;
        case 1U:
            status = l.observe_bytes(t, xs.first(6U), {});
            break;
        case 2U:
            status = l.observe_bytes(t, xs.first(6U), xs.first(6U));
            break;
        case 3U:
            status = l.observe_bytes(t, xs.first(6U), xs.subspan(3U, 6U));
            break;
        case 4U:
            y[0U] = std::byte{99};
            y[5U] = std::byte{97};
            status = l.observe_bytes(t, xs.first(6U), ys.first(6U));
            break;
        case 5U:
            status = l.abandon_mapped(t);
            break;
        default:
            std::abort();
        }
        require(status == Status::compare_failure && l.last_compare() == results[mode]);
        require(l.state() == State::compare_failed && !l.release_allowed());
        require(l.compared_bytes() == (mode == 4U ? 6U : 0U));
        require(l.observe_unmap(t, {true, 0U, 0U}) == Status::readback_failure);
        close_known_failure(l);
    }
    q::QueueLedger no_work(2U);
    require(no_work.seal_for_release() && !no_work.success());
    q::QueueLedger retired(2U);
    const auto t = retire(retired, 1U);
    require(retired.seal_for_release() && !retired.success());
    require(retired.admit_readback(t, {12U, 0U, 12U}) == Status::foreign_ticket);
}
}  // namespace

int main() {
    classifiers();
    positives();
    ticket_controls();
    unknown_controls();
    known_refusals();
    require(q::max_compared_bytes == 335544320U && q::max_submissions == 5U);
    require(refusals == 17U && unknowns == 30U);
    std::cout << "RAM_NATIVE_QUEUE_READBACK_LIFECYCLE_OK compact_classifier=36 mask_rows=288"
              << " expected_fences=5 positive_submissions=6 compared=37"
              << " known_refusals=" << refusals << " unknown_fences=" << unknowns << " checks=" << checks
              << " native=NO device=NO gpu=NO\n";
}
