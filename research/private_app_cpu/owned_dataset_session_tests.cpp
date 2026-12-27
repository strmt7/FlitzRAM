// Standalone selected caller-owned dataset contract. No OS, owner data,
// file, device, timing, persistent storage, Store or driver.
#include "owned_dataset_session.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <memory>
#include <new>
#include <vector>

namespace {
using Session = flitzram::experimental::private_cpu::OwnedDatasetSession;
using Status = Session::Status;
using Octet = Session::Octet;
using View = Session::View;
using Output = Session::Output;
using Limits = Session::Limits;
using Ticket = Session::Ticket;
constexpr auto chunk = Session::chunk_bytes;
constexpr Limits ample{Session::retained_cap, Session::stage_cap, Session::named_write_scratch_bytes()};

struct Failure {
    std::size_t check;
};
struct Checks {
    std::size_t checks{}, positives{}, refusals{}, exports{}, reads{}, compared{}, fixture_rows{}, fixture_logical{},
        fixture_retained{};
    void need(bool value) {
        ++checks;
        if (!value)
            throw Failure{checks};
    }
    void yes(Status got, Status wanted) {
        need(got == wanted);
        ++positives;
    }
    void no(Status got, Status wanted) {
        need(got == wanted);
        ++refusals;
    }
    Ticket open(Session& session, std::uint64_t gen, std::size_t n, Limits limits, const std::atomic<bool>& cancel) {
        const auto result = session.begin(gen, n, limits, cancel);
        yes(result.status, Status::opened);
        need(result.ticket.has_value());
        const auto next = session.observe();
        need(next.valid && next.active && next.generation == gen && next.accepted == 0U);
        return *result.ticket;
    }
    void refuse_begin(Session& session, std::uint64_t gen, std::size_t n, Limits limits,
                      const std::atomic<bool>& cancel, Status status) {
        const auto result = session.begin(gen, n, limits, cancel);
        no(result.status, status);
        need(!result.ticket.has_value());
    }
};

[[nodiscard]] std::vector<Octet> fixture(std::size_t bytes, unsigned pattern) {
    std::vector<Octet> out(bytes);
    std::uint32_t state = 0x417cb48dU;
    for (std::size_t i = 0U; i < bytes; ++i) {
        if (pattern == 0U)
            out[i] = Octet{0x61U};
        else if (pattern == 1U)
            out[i] = static_cast<Octet>((i / 71U + i % 7U) & 0x1fU);
        else if (pattern == 2U) {
            state ^= state << 13U;
            state ^= state >> 17U;
            state ^= state << 5U;
            out[i] = static_cast<Octet>(state & 0xffU);
        } else {
            out[i] = static_cast<Octet>((3U * (i / 257U) + i % 11U + 17U) & 0x3fU);
        }
    }
    return out;
}

void receipt(Checks& c, const Session& ds, std::uint64_t generation, std::size_t logical) {
    const auto info = ds.observe();
    c.need(info.valid && info.ready && !info.active && !info.closed && info.generation == generation &&
           info.logical == logical && info.chunks == 1U + (logical - 1U) / chunk &&
           info.rounded == info.chunks * chunk && info.accepted == 0U &&
           info.object_bytes >= sizeof(Session) + info.chunks * sizeof(Session::Arena) &&
           info.retained_bytes == info.object_bytes + info.record_capacity_bytes &&
           info.retained_bytes < Session::retained_cap);
}

void same_info(Checks& c, const Session& ds, Session::Info old) {
    const auto now = ds.observe();
    c.need(now.valid == old.valid && now.ready == old.ready && now.active == old.active && now.closed == old.closed &&
           now.generation == old.generation && now.logical == old.logical && now.chunks == old.chunks &&
           now.rounded == old.rounded && now.object_bytes == old.object_bytes &&
           now.record_capacity_bytes == old.record_capacity_bytes && now.retained_bytes == old.retained_bytes &&
           now.accepted == old.accepted);
}

void export_exact(Checks& c, const Session& ds, std::uint64_t gen, View expected, Session::ReadWork& work,
                  const std::atomic<bool>& cancel) {
    std::vector<Octet> out(expected.size() + 2U, Octet{0xabU});
    auto span = Output{out}.subspan(1U, expected.size());
    const auto old = ds.observe();
    const auto named_stage = old.retained_bytes + sizeof(std::unique_ptr<Octet[]>) + old.logical;
    c.yes(ds.export_into(gen, span, work, named_stage, Session::named_read_scratch_bytes(), cancel), Status::exported);
    c.need(out.front() == Octet{0xabU} && out.back() == Octet{0xabU} &&
           std::equal(span.begin(), span.end(), expected.begin()));
    ++c.exports;
    c.compared += expected.size();
    same_info(c, ds, old);
}

void read_exact(Checks& c, const Session& ds, std::uint64_t gen, View expected, std::size_t offset, std::size_t bytes,
                Session::ReadWork& work, const std::atomic<bool>& cancel) {
    std::vector<Octet> out(bytes + 2U, Octet{0xe7U});
    auto result = Output{out}.subspan(1U, bytes);
    c.yes(ds.read_into(gen, offset, result, work, Session::named_read_scratch_bytes(), cancel), Status::restored);
    c.need(out.front() == Octet{0xe7U} && out.back() == Octet{0xe7U} &&
           std::equal(result.begin(), result.end(), expected.begin() + static_cast<std::ptrdiff_t>(offset)));
    ++c.reads;
    c.compared += bytes;
}

struct PlacementOwner {
    alignas(Session) std::array<std::byte, sizeof(Session)> storage{};
    Session* live{};
    Session& fresh() {
        live = std::construct_at(reinterpret_cast<Session*>(storage.data()));
        return *live;
    }
    void retire() noexcept {
        if (live != nullptr) {
            std::destroy_at(live);
            live = nullptr;
        }
    }
    ~PlacementOwner() {
        retire();
    }
};

void lifetime(Checks& c, const std::atomic<bool>& cancel) {
    PlacementOwner p;
    auto& first = p.fresh();
    auto old = c.open(first, 0U, 1U, ample, cancel);
    const auto address = static_cast<const void*>(&first);
    p.retire();
    auto& second = p.fresh();
    c.need(static_cast<const void*>(&second) == address);
    const auto fresh = c.open(second, 0U, 1U, ample, cancel);
    c.no(second.abort(old), Status::stale);
    c.need(second.observe().active);
    c.yes(second.abort(fresh), Status::aborted);
    c.yes(second.close(0U), Status::closed);
}

void run(Checks& c) {
    Session ds;
    auto write = std::make_unique<Session::WriteWork>();
    auto read = std::make_unique<Session::ReadWork>();
    std::atomic<bool> cancel{false};
    const auto initial = ds.observe();
    c.need(initial.valid && !initial.ready && !initial.active && !initial.closed && initial.generation == 0U &&
           initial.logical == 0U && initial.object_bytes == sizeof(Session) &&
           initial.retained_bytes == sizeof(Session));
    auto tiny = fixture(1U, 0U);
    std::array<Octet, 8U> canary{};
    canary.fill(Octet{0x93U});
    const auto unchanged = [&] {
        c.need(std::all_of(canary.begin(), canary.end(), [](Octet b) { return b == Octet{0x93U}; }));
    };
    c.no(ds.read_into(0U, 0U, Output{canary}, *read, Session::named_read_scratch_bytes(), cancel), Status::state);
    unchanged();
    c.refuse_begin(ds, 1U, 1U, ample, cancel, Status::stale);
    c.refuse_begin(ds, 0U, 0U, ample, cancel, Status::extent);
    c.refuse_begin(ds, 0U, Session::max_bytes + 1U, ample, cancel, Status::extent);
    c.refuse_begin(ds, 0U, 1U, {Session::retained_cap + 1U, ample.named_stage, ample.named_scratch}, cancel,
                   Status::limits);
    c.refuse_begin(ds, 0U, 1U, {ample.retained_exclusive, Session::stage_cap + 1U, ample.named_scratch}, cancel,
                   Status::limits);
    c.refuse_begin(ds, 0U, 1U, {ample.retained_exclusive, ample.named_stage, Session::scratch_cap + 1U}, cancel,
                   Status::limits);
    c.refuse_begin(ds, 0U, 1U, {ample.retained_exclusive, ample.named_stage, ample.named_scratch - 1U}, cancel,
                   Status::scratch_quota);
    c.refuse_begin(ds, 0U, 1U, {sizeof(Session) + sizeof(Session::Arena), ample.named_stage, ample.named_scratch},
                   cancel, Status::quota);
    const auto minimum = Session::minimum_named_stage_bytes(initial.retained_bytes, 1U);
    c.need(minimum.has_value() && *minimum > initial.retained_bytes);
    c.refuse_begin(ds, 0U, 1U, {ample.retained_exclusive, *minimum - 1U, ample.named_scratch}, cancel,
                   Status::staging_quota);
    c.need(!Session::minimum_named_stage_bytes(initial.retained_bytes, 0U) &&
           !Session::minimum_named_stage_bytes(initial.retained_bytes, Session::max_bytes + 1U) &&
           !Session::minimum_named_stage_bytes(sizeof(Session) - 1U, 1U) &&
           !Session::minimum_named_stage_bytes((std::numeric_limits<std::size_t>::max)(), 1U));
    cancel.store(true, std::memory_order_release);
    c.refuse_begin(ds, 0U, 1U, ample, cancel, Status::cancelled);
    cancel.store(false, std::memory_order_release);
    same_info(c, ds, initial);

    // One begin is possible at the exact inclusive geometry minimum,
    // before any codec call. Abort proves no partial publication.
    const auto stage_ticket = c.open(ds, 0U, 1U, {ample.retained_exclusive, *minimum, ample.named_scratch}, cancel);
    c.refuse_begin(ds, 0U, 1U, ample, cancel, Status::busy);
    c.no(ds.close(0U), Status::busy);
    c.no(ds.read_into(0U, 0U, Output{canary}, *read, Session::named_read_scratch_bytes(), cancel), Status::busy);
    unchanged();
    c.yes(ds.abort(stage_ticket), Status::aborted);
    same_info(c, ds, initial);

    const auto second = c.open(ds, 0U, 1U, ample, cancel);
    c.no(ds.abort(stage_ticket), Status::stale);
    c.no(ds.append(stage_ticket, 0U, View{tiny}, *write, cancel), Status::stale);
    c.no(ds.commit(stage_ticket, cancel), Status::stale);
    Session foreign;
    c.no(foreign.abort(second), Status::stale);
    c.need(ds.observe().active && ds.observe().accepted == 0U);
    c.no(ds.commit(second, cancel), Status::sequence);
    same_info(c, ds, initial);

    const auto wrong_ordinal = c.open(ds, 0U, 1U, ample, cancel);
    c.no(ds.append(wrong_ordinal, 1U, View{tiny}, *write, cancel), Status::sequence);
    same_info(c, ds, initial);
    const auto wrong_extent = c.open(ds, 0U, 1U, ample, cancel);
    c.no(ds.append(wrong_extent, 0U, View{}, *write, cancel), Status::extent);
    same_info(c, ds, initial);
    const auto work_alias = View{reinterpret_cast<const Octet*>(write.get()), 1U};
    const auto session_alias = View{reinterpret_cast<const Octet*>(&ds), 1U};
    const auto cancel_alias = View{reinterpret_cast<const Octet*>(&cancel), 1U};
    c.no(ds.replace(0U, work_alias, ample, *write, cancel), Status::overlap);
    c.no(ds.replace(0U, session_alias, ample, *write, cancel), Status::overlap);
    c.no(ds.replace(0U, cancel_alias, ample, *write, cancel), Status::overlap);
    const auto alias_ticket = c.open(ds, 0U, 1U, ample, cancel);
    c.no(ds.append(alias_ticket, 0U, work_alias, *write, cancel), Status::overlap);
    same_info(c, ds, initial);

    // Arbitrary actual logical lengths and normal old-codec raw fallback.
    constexpr std::array<std::size_t, 4U> lengths{1U, chunk - 1U, chunk, chunk + 1U};
    constexpr std::array<unsigned, 4U> patterns{0U, 0U, 2U, 1U};
    for (std::size_t i = 0U; i < lengths.size(); ++i) {
        const auto data = fixture(lengths[i], patterns[i]);
        c.yes(ds.replace(static_cast<std::uint64_t>(i), View{data}, ample, *write, cancel), Status::published);
        const auto gen = static_cast<std::uint64_t>(i + 1U);
        receipt(c, ds, gen, data.size());
        const auto info = ds.observe();
        if (i == 1U)
            c.need(info.retained_bytes < info.logical);
        ++c.fixture_rows;
        c.fixture_logical += info.logical;
        c.fixture_retained += info.retained_bytes;
        export_exact(c, ds, gen, View{data}, *read, cancel);
        read_exact(c, ds, gen, View{data}, data.size() - 1U, 1U, *read, cancel);
        if (data.size() > chunk)
            read_exact(c, ds, gen, View{data}, chunk - 7U, 8U, *read, cancel);
    }

    // Stream from independent exact portions; old state survives cancellation
    // after first accepted chunk, then after a fully cold-checked candidate.
    auto previous = fixture(chunk + 1U, 1U);
    const auto prior = ds.observe();
    const auto next_data = fixture(2U * chunk + 7U, 3U);
    const auto cancelled = c.open(ds, 4U, next_data.size(), ample, cancel);
    c.yes(ds.append(cancelled, 0U, View{next_data}.first(chunk), *write, cancel), Status::accepted);
    const auto active = ds.observe();
    c.need(active.valid && active.active && active.accepted == 1U && active.logical == prior.logical &&
           active.retained_bytes == prior.retained_bytes && active.generation == prior.generation);
    cancel.store(true, std::memory_order_release);
    c.no(ds.append(cancelled, 1U, View{next_data}.subspan(chunk, chunk), *write, cancel), Status::cancelled);
    cancel.store(false, std::memory_order_release);
    same_info(c, ds, prior);
    export_exact(c, ds, 4U, View{previous}, *read, cancel);

    const auto cancel_commit = c.open(ds, 4U, 1U, ample, cancel);
    c.yes(ds.append(cancel_commit, 0U, View{tiny}, *write, cancel), Status::accepted);
    cancel.store(true, std::memory_order_release);
    c.no(ds.commit(cancel_commit, cancel), Status::cancelled);
    cancel.store(false, std::memory_order_release);
    same_info(c, ds, prior);
    export_exact(c, ds, 4U, View{previous}, *read, cancel);

    const auto small_stage = Session::minimum_named_stage_bytes(prior.retained_bytes, next_data.size());
    c.need(small_stage.has_value());
    c.refuse_begin(ds, 4U, next_data.size(), {ample.retained_exclusive, *small_stage - 1U, ample.named_scratch}, cancel,
                   Status::staging_quota);
    c.refuse_begin(ds, 4U, next_data.size(),
                   {sizeof(Session) + 3U * sizeof(Session::Arena), ample.named_stage, ample.named_scratch}, cancel,
                   Status::quota);
    same_info(c, ds, prior);

    const auto streamed = c.open(ds, 4U, next_data.size(), ample, cancel);
    c.no(ds.abort(cancel_commit), Status::stale);
    c.yes(ds.append(streamed, 0U, View{next_data}.first(chunk), *write, cancel), Status::accepted);
    c.yes(ds.append(streamed, 1U, View{next_data}.subspan(chunk, chunk), *write, cancel), Status::accepted);
    c.yes(ds.append(streamed, 2U, View{next_data}.last(7U), *write, cancel), Status::accepted);
    c.no(ds.export_into(4U, Output{canary}, *read, Session::stage_cap, Session::named_read_scratch_bytes(), cancel),
         Status::busy);
    unchanged();
    c.yes(ds.commit(streamed, cancel), Status::published);
    receipt(c, ds, 5U, next_data.size());
    const auto current = ds.observe();
    ++c.fixture_rows;
    c.fixture_logical += current.logical;
    c.fixture_retained += current.retained_bytes;
    export_exact(c, ds, 5U, View{next_data}, *read, cancel);
    read_exact(c, ds, 5U, View{next_data}, chunk - 9U, chunk, *read, cancel);
    read_exact(c, ds, 5U, View{next_data}, 2U * chunk - 5U, 12U, *read, cancel);

    c.no(ds.read_into(4U, 0U, Output{canary}, *read, Session::named_read_scratch_bytes(), cancel), Status::stale);
    c.no(ds.read_into(5U, current.logical, Output{canary}, *read, Session::named_read_scratch_bytes(), cancel),
         Status::extent);
    c.no(ds.read_into(5U, (std::numeric_limits<std::size_t>::max)(), Output{canary}, *read,
                      Session::named_read_scratch_bytes(), cancel),
         Status::extent);
    c.no(ds.read_into(5U, 0U, Output{}, *read, Session::named_read_scratch_bytes(), cancel), Status::extent);
    c.no(ds.read_into(5U, 0U, Output{canary}, *read, Session::named_read_scratch_bytes() - 1U, cancel),
         Status::scratch_quota);
    c.no(ds.read_into(5U, 0U, Output{canary}, *read, Session::scratch_cap + 1U, cancel), Status::limits);
    auto read_alias = Output{reinterpret_cast<Octet*>(read.get()), 1U};
    c.no(ds.read_into(5U, 0U, read_alias, *read, Session::named_read_scratch_bytes(), cancel), Status::overlap);
    c.no(ds.export_into(5U, Output{canary}, *read, Session::stage_cap, Session::named_read_scratch_bytes(), cancel),
         Status::extent);
    unchanged();
    std::vector<Octet> export_test(current.logical, Octet{0x83U});
    const auto stage_price = current.retained_bytes + sizeof(std::unique_ptr<Octet[]>) + current.logical;
    c.no(ds.export_into(5U, Output{export_test}, *read, stage_price - 1U, Session::named_read_scratch_bytes(), cancel),
         Status::staging_quota);
    c.no(ds.export_into(5U, Output{export_test}, *read, Session::stage_cap + 1U, Session::named_read_scratch_bytes(),
                        cancel),
         Status::limits);
    cancel.store(true, std::memory_order_release);
    c.no(ds.read_into(5U, 0U, Output{canary}, *read, Session::named_read_scratch_bytes(), cancel), Status::cancelled);
    c.no(ds.export_into(5U, Output{export_test}, *read, stage_price, Session::named_read_scratch_bytes(), cancel),
         Status::cancelled);
    cancel.store(false, std::memory_order_release);
    unchanged();
    c.need(std::all_of(export_test.begin(), export_test.end(), [](Octet b) { return b == Octet{0x83U}; }));
    same_info(c, ds, current);
    c.no(ds.close(4U), Status::stale);
    c.yes(ds.close(5U), Status::closed);
    const auto closed = ds.observe();
    c.need(closed.valid && closed.closed && !closed.ready && !closed.active && closed.generation == 5U &&
           closed.logical == 0U && closed.retained_bytes == sizeof(Session));
    c.refuse_begin(ds, 5U, 1U, ample, cancel, Status::state);
    c.no(ds.close(5U), Status::state);
    lifetime(c, cancel);
}
}  // namespace

int main() {
    Checks c{};
    try {
        run(c);
        std::printf("OWNED_DATASET_SESSION_R1_OK positive=%zu refused=%zu checks=%zu fixtures=%zu logical=%zu "
                    "named_retained=%zu exports=%zu reads=%zu compared=%zu object=%zu arena=%zu write_scratch=%zu "
                    "read_scratch=%zu driver=NO system_ram=NO file=NO gpu=NO\n",
                    c.positives, c.refusals, c.checks, c.fixture_rows, c.fixture_logical, c.fixture_retained, c.exports,
                    c.reads, c.compared, sizeof(Session), sizeof(Session::Arena), Session::named_write_scratch_bytes(),
                    Session::named_read_scratch_bytes());
        return 0;
    } catch (Failure failed) {
        std::fprintf(stderr, "OWNED_DATASET_SESSION_R1_FAIL check=%zu\n", failed.check);
        return 1;
    } catch (...) {
        std::fputs("OWNED_DATASET_SESSION_R1_FAIL unexpected\n", stderr);
        return 1;
    }
}
