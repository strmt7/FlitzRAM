// Standalone inert typed file bridge controls. Authored byte vectors only;
// no real filesystem operation, driver, native API, OS RAM, or timing.
#include "owned_dataset_file_bridge.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace {
namespace fb = flitzram::experimental::private_cpu::file_bridge;
using fb::AttemptKey;
using fb::Completion;
using fb::Destination;
using fb::DirectoryStamp;
using fb::Effect;
using fb::FileStamp;
using fb::Handle;
using fb::Identity;
using fb::Inner;
using fb::Name;
using fb::Octet;
using fb::Output;
using fb::OutputCustody;
using fb::Profile;
using fb::SourceChoice;
using fb::SourceCustody;
using fb::State;
using fb::Status;
using fb::TargetChoice;
using fb::View;
using Session = fb::Session;
constexpr auto chunk = fb::chunk;
constexpr Identity source_id{7U, 11U, 13U}, stage_id{7U, 17U, 19U}, parent_id{7U, 23U, 29U}, output_id{7U, 31U, 37U};
constexpr DirectoryStamp parent_stamp{parent_id, true, true, true, true}, stage_stamp{stage_id, true, true, true, true};
enum class Event : std::size_t {
    source_open,
    source_read,
    source_eof,
    source_close,
    output_open,
    output_write,
    output_flush,
    output_read,
    output_eof,
    destination,
    rename,
    published,
    output_close,
    count
};
enum class Fault {
    none,
    refused,
    unknown,
    foreign,
    short_count,
    drift,
    wrong_offset,
    extra,
    cancel,
    bad_flag,
    alias,
    corrupt,
    close_false,
    raced_target,
    possible_move,
    cross_profile
};
struct Injection {
    Event event{Event::count};
    Fault fault{Fault::none};
};
constexpr std::size_t index(Event e) noexcept {
    return static_cast<std::size_t>(e);
}
[[nodiscard]] Name name(std::string_view text) noexcept {
    Name n{};
    n.length = text.size();
    if (text.size() < n.bytes.size())
        std::copy(text.begin(), text.end(), n.bytes.begin());
    return n;
}
constexpr auto limits = Session::Limits{Session::retained_cap, Session::stage_cap, Session::scratch_cap};
[[nodiscard]] FileStamp file(Identity id, std::size_t extent) noexcept {
    return {id, 1U, 2U, 3U, extent, 1U, true, true, true, true, true};
}

struct Mock {
    static constexpr Profile profile = Profile::windows_share;
    View source{};
    Output temp{};
    std::atomic<bool>* cancel{};
    fb::Bridge<Mock>* reenter{};
    std::uint64_t reentry_generation{};
    Inner reentry_result{Inner::state};
    Injection injection{};
    std::array<std::size_t, index(Event::count)> calls{};
    AttemptKey attempt{};
    std::size_t extent{};
    bool source_live{}, output_live{}, published_here{}, existing_target{};
    FileStamp source_stamp{}, output_stamp{};
    [[nodiscard]] std::size_t total() const noexcept {
        std::size_t n = 0;
        for (auto v : calls)
            n += v;
        return n;
    }
    [[nodiscard]] Fault hit(Event ev) noexcept {
        ++calls[index(ev)];
        if (ev != injection.event)
            return Fault::none;
        const auto f = injection.fault;
        if (f == Fault::cancel && cancel)
            cancel->store(true, std::memory_order_release);
        return f;
    }
    [[nodiscard]] Handle h(std::uint64_t token) const noexcept {
        return {attempt, token};
    }
    [[nodiscard]] static Effect effect(Fault f) noexcept {
        return f == Fault::unknown || f == Fault::possible_move  ? Effect::unknown
               : f == Fault::refused || f == Fault::raced_target ? Effect::refused
                                                                 : Effect::complete;
    }
    void test_reentry() noexcept;
    [[nodiscard]] fb::SourceOpen open_source(AttemptKey a, SourceChoice) noexcept {
        attempt = a;
        const auto f = hit(Event::source_open);
        test_reentry();
        if (f == Fault::refused)
            return {Effect::refused};
        source_live = true;
        source_stamp = file(source_id, source.size());
        auto stamp = source_stamp;
        if (f == Fault::bad_flag)
            stamp.no_recall = false;
        if (f == Fault::drift)
            ++stamp.extent;
        if (f == Fault::alias)
            stamp.links = 2U;
        const auto custody = f == Fault::corrupt         ? SourceCustody::none
                             : f == Fault::cross_profile ? SourceCustody::synthetic_held_read_only
                                                         : SourceCustody::windows_read_share_read;
        return {effect(f), f == Fault::foreign ? Handle{{a.profile, a.owner + 1U, a.attempt}, 1U} : h(1U), stamp,
                custody};
    }
    [[nodiscard]] Completion read_source(Handle held, std::size_t at, Output out) noexcept {
        const auto f = hit(at == source.size() ? Event::source_eof : Event::source_read);
        if (!source_live || held != h(1U) || at > source.size())
            return {Effect::unknown, held};
        const auto n = (std::min)(out.size(), source.size() - at);
        std::copy_n(source.begin() + static_cast<std::ptrdiff_t>(at), n, out.begin());
        auto mark = source_stamp;
        if (f == Fault::drift)
            ++mark.change;
        if (f == Fault::bad_flag)
            ++mark.id.low;
        return {effect(f), f == Fault::foreign ? h(4U) : h(1U), mark, f == Fault::wrong_offset ? at + 1U : at,
                f == Fault::short_count && n != 0U ? n - 1U
                : f == Fault::extra                ? n + 1U
                                                   : n};
    }
    [[nodiscard]] fb::Close close_source(Handle held) noexcept {
        const auto f = hit(Event::source_close);
        if (held != h(1U) || !source_live)
            return {};
        if (effect(f) == Effect::complete && f != Fault::close_false)
            source_live = false;
        return {effect(f), f == Fault::foreign ? h(4U) : h(1U), {}, {}, f != Fault::close_false};
    }
    [[nodiscard]] fb::OutputOpen create_output(AttemptKey a, TargetChoice) noexcept {
        attempt = a;
        const auto f = hit(Event::output_open);
        if (f == Fault::refused)
            return {Effect::refused};
        output_live = true;
        published_here = false;
        extent = 0U;
        output_stamp = file(output_id, extent);
        auto parent = parent_stamp;
        if (f == Fault::drift)
            parent.id.high += 1U;
        return {effect(f),
                h(1U),
                f == Fault::alias ? h(1U) : h(2U),
                h(3U),
                output_stamp,
                parent,
                stage_stamp,
                f != Fault::bad_flag,
                true,
                f == Fault::corrupt         ? OutputCustody::none
                : f == Fault::cross_profile ? OutputCustody::synthetic_exclusive_rw
                                            : OutputCustody::windows_rw_delete_share_zero};
    }
    [[nodiscard]] Completion write_output(Handle held, std::size_t at, View in) noexcept {
        const auto f = hit(Event::output_write);
        if (held != h(1U) || !output_live || at != extent || at > temp.size() || in.size() > temp.size() - at)
            return {Effect::unknown, held};
        std::copy(in.begin(), in.end(), temp.begin() + static_cast<std::ptrdiff_t>(at));
        extent += in.size();
        output_stamp.extent = extent;
        ++output_stamp.write;
        ++output_stamp.change;
        auto mark = output_stamp;
        if (f == Fault::drift)
            ++mark.id.low;
        if (f == Fault::extra)
            ++mark.extent;
        return {effect(f), f == Fault::foreign ? h(4U) : held, mark, f == Fault::wrong_offset ? at + 1U : at,
                f == Fault::short_count ? in.size() - 1U : in.size()};
    }
    [[nodiscard]] Completion flush_output(Handle held) noexcept {
        const auto f = hit(Event::output_flush);
        if (held != h(1U) || !output_live)
            return {Effect::unknown, held};
        auto mark = output_stamp;
        if (f == Fault::drift)
            ++mark.extent;
        return {effect(f), f == Fault::foreign ? h(4U) : held, mark, 0U, f == Fault::extra ? 1U : 0U};
    }
    [[nodiscard]] Completion read_output(Handle held, std::size_t at, Output out) noexcept {
        const auto f = hit(at == extent ? Event::output_eof : Event::output_read);
        if (held != h(1U) || !output_live || at > extent)
            return {Effect::unknown, held};
        const auto n = (std::min)(out.size(), extent - at);
        std::copy_n(temp.begin() + static_cast<std::ptrdiff_t>(at), n, out.begin());
        if (f == Fault::corrupt && n != 0U)
            out[0] = static_cast<Octet>(out[0] ^ Octet{1U});
        auto mark = output_stamp;
        if (f == Fault::drift)
            ++mark.change;
        return {effect(f), f == Fault::foreign ? h(4U) : held, mark, f == Fault::wrong_offset ? at + 1U : at,
                f == Fault::short_count && n != 0U ? n - 1U
                : f == Fault::extra                ? n + 1U
                                                   : n};
    }
    [[nodiscard]] Destination destination(Handle held, Handle parent, Handle stage, Name n, Fault f) noexcept {
        auto ps = parent_stamp;
        auto mark = output_stamp;
        if (f == Fault::drift)
            ++mark.change;
        if (f == Fault::bad_flag)
            ps.ordinary = false;
        return {effect(f),
                held,
                f == Fault::foreign ? h(4U) : parent,
                stage,
                mark,
                ps,
                stage_stamp,
                n,
                f != Fault::corrupt,
                !existing_target && !published_here,
                published_here};
    }
    [[nodiscard]] Destination check_destination(Handle held, Handle parent, Handle stage, Name n) noexcept {
        const auto f = hit(Event::destination);
        if (f == Fault::extra)
            existing_target = true;
        return destination(held, parent, stage, n, f);
    }
    [[nodiscard]] Destination rename_no_replace(Handle held, Handle parent, Handle stage, Name n) noexcept {
        const auto f = hit(Event::rename);
        if (f == Fault::raced_target)
            existing_target = true;
        if (existing_target)
            return destination(held, parent, stage, n, Fault::raced_target);
        if (f != Fault::refused && f != Fault::unknown) {
            published_here = true;
            ++output_stamp.change;
        }
        return destination(held, parent, stage, n, f);
    }
    [[nodiscard]] Destination observe_published(Handle held, Handle parent, Handle stage, Name n) noexcept {
        return destination(held, parent, stage, n, hit(Event::published));
    }
    [[nodiscard]] fb::Close close_output(Handle held, Handle parent, Handle stage) noexcept {
        const auto f = hit(Event::output_close);
        if (!output_live || held != h(1U) || parent != h(2U) || stage != h(3U))
            return {};
        if (effect(f) == Effect::complete && f != Fault::close_false)
            output_live = false;
        return {effect(f), held, f == Fault::foreign ? h(4U) : parent, stage, f != Fault::close_false};
    }
};
using Bridge = fb::Bridge<Mock>;
void Mock::test_reentry() noexcept {
    if (reenter)
        reentry_result = reenter->retire(reentry_generation);
}
struct Failure {
    std::size_t n;
};
struct Checks {
    std::size_t count{}, imported{}, exported{}, refused{}, sticky{}, compared{};
    void need(bool value) {
        ++count;
        if (!value)
            throw Failure{count};
    }
};
[[nodiscard]] std::vector<Octet> bytes(std::size_t n, unsigned seed) {
    std::vector<Octet> result(n);
    for (std::size_t i = 0; i < n; ++i)
        result[i] = static_cast<Octet>((i % 11U + i / 257U + seed) & 0x7fU);
    return result;
}
struct Fixture {
    std::atomic<bool> cancel{false};
    Bridge bridge{};
    std::unique_ptr<Bridge::ImportWork> iw{std::make_unique<Bridge::ImportWork>()};
    std::unique_ptr<Bridge::ExportWork> ew{std::make_unique<Bridge::ExportWork>()};
    std::unique_ptr<Session::ReadWork> rw{std::make_unique<Session::ReadWork>()};
    std::vector<Octet> input, out;
    Mock mock{};
    explicit Fixture(std::size_t n, unsigned seed = 0U) : input(bytes(n, seed)), out(n + 1U, Octet{0xa5U}) {
        mock.source = View{input};
        mock.temp = Output{out};
        mock.cancel = &cancel;
    }
    [[nodiscard]] SourceChoice source(std::uint64_t selection) const noexcept {
        return {selection, source_id, input.size()};
    }
    [[nodiscard]] static TargetChoice target(std::uint64_t selection) noexcept {
        return {selection, parent_id, stage_id, name("result.bin")};
    }
    [[nodiscard]] fb::Receipt load(std::uint64_t selection, std::uint64_t gen) noexcept {
        return bridge.import_file(mock, source(selection), gen, limits, *iw, cancel);
    }
    [[nodiscard]] fb::Receipt save(std::uint64_t selection, std::uint64_t gen) noexcept {
        return bridge.export_file(mock, target(selection), gen, limits, *ew, cancel);
    }
    void replace_mock(View new_source, Injection fault = {}) noexcept {
        mock = Mock{};
        mock.source = new_source;
        mock.temp = Output{out};
        mock.cancel = &cancel;
        mock.injection = fault;
        cancel.store(false, std::memory_order_release);
    }
};
void verify_ready(Checks& c, Fixture& f, View expected, std::uint64_t generation, bool read) {
    const auto info = f.bridge.observe();
    c.need(info.valid && info.ready && !info.active && !info.closed && info.generation == generation &&
           info.logical == expected.size());
    if (!read)
        return;
    std::vector<Octet> result(expected.size(), Octet{0});
    for (std::size_t at = 0U; at < result.size();) {
        const auto n = (std::min)(chunk, result.size() - at);
        c.need(f.bridge.read(generation, at, Output{result}.subspan(at, n), *f.rw, f.cancel) == Inner::restored);
        at += n;
    }
    c.need(std::equal(result.begin(), result.end(), expected.begin()));
    c.compared += expected.size();
}
void positive(Checks& c) {
    std::uint64_t previous_owner = 0U;
    for (const auto n : {std::size_t{1U}, chunk, 2U * chunk + 3U}) {
        Fixture f(n, 5U);
        const auto original = f.input;
        f.mock.reenter = &f.bridge;
        const auto in = f.load(1U, 0U);
        c.need(in.status == Status::imported && in.published && in.known_close && in.generation == 1U &&
               in.logical == n && in.state == State::idle && in.profile == Profile::windows_share &&
               in.named_retained >= f.bridge.observe().retained_bytes && in.named_scratch == Bridge::import_scratch() &&
               f.mock.reentry_result == Inner::busy);
        c.need(in.owner > previous_owner);
        previous_owner = in.owner;
        c.need(f.mock.calls[index(Event::source_read)] == 1U + (n - 1U) / chunk &&
               f.mock.calls[index(Event::source_eof)] == 1U && f.mock.calls[index(Event::source_close)] == 1U &&
               !f.mock.source_live && f.input == original);
        ++c.imported;
        verify_ready(c, f, View{original}, 1U, true);
        f.replace_mock(View{original});
        const auto out = f.save(2U, 1U);
        c.need(out.status == Status::exported && out.published && out.known_close && out.generation == 1U &&
               out.logical == n && out.state == State::idle && out.profile == Profile::windows_share &&
               out.named_scratch == Bridge::export_scratch());
        c.need(f.mock.calls[index(Event::output_write)] == 1U + (n - 1U) / chunk &&
               f.mock.calls[index(Event::output_read)] == 1U + (n - 1U) / chunk &&
               f.mock.calls[index(Event::output_flush)] == 1U && f.mock.calls[index(Event::output_eof)] == 1U &&
               f.mock.calls[index(Event::rename)] == 1U && f.mock.calls[index(Event::published)] == 1U &&
               f.mock.calls[index(Event::output_close)] == 1U && !f.mock.output_live && f.mock.published_here);
        c.need(std::equal(original.begin(), original.end(), f.out.begin()) && f.out.back() == Octet{0xa5U});
        c.compared += n;
        ++c.exported;
        // A fresh immutable same-extent user selection replaces exactly once.
        const auto second = bytes(n, 19U);
        f.replace_mock(View{second});
        const auto changed = f.load(3U, 1U);
        c.need(changed.status == Status::imported && changed.generation == 2U && changed.known_close);
        ++c.imported;
        verify_ready(c, f, View{second}, 2U, true);
        c.need(f.bridge.retire(2U) == Inner::closed && f.bridge.observe().closed);
    }
    // A late cancellation after a successful possible rename does not
    // reverse publication; independently reobserve and close once.
    Fixture f(19U);
    c.need(f.load(1U, 0U).status == Status::imported);
    ++c.imported;
    f.replace_mock(View{f.input}, {Event::rename, Fault::cancel});
    const auto r = f.save(2U, 1U);
    c.need(r.status == Status::exported && r.published && r.known_close && f.cancel.load() &&
           f.mock.calls[index(Event::published)] == 1U && f.mock.calls[index(Event::output_close)] == 1U);
    ++c.exported;
    c.need(std::equal(f.input.begin(), f.input.end(), f.out.begin()));
    c.compared += f.input.size();
}

struct ImportCase {
    Event event;
    Fault fault;
    Status expected;
    bool unknown, expect_close;
};
constexpr std::array import_cases{
    ImportCase{Event::source_open, Fault::refused, Status::open_refused, false, false},
    ImportCase{Event::source_open, Fault::unknown, Status::unknown, true, false},
    ImportCase{Event::source_open, Fault::foreign, Status::unknown, true, false},
    ImportCase{Event::source_open, Fault::bad_flag, Status::source_metadata, false, true},
    ImportCase{Event::source_open, Fault::drift, Status::source_metadata, false, true},
    ImportCase{Event::source_open, Fault::alias, Status::source_metadata, false, true},
    ImportCase{Event::source_open, Fault::corrupt, Status::source_metadata, false, true},
    ImportCase{Event::source_open, Fault::cross_profile, Status::source_metadata, false, true},
    ImportCase{Event::source_open, Fault::cancel, Status::cancelled, false, true},
    ImportCase{Event::source_read, Fault::refused, Status::source_read, false, true},
    ImportCase{Event::source_read, Fault::unknown, Status::unknown, true, false},
    ImportCase{Event::source_read, Fault::foreign, Status::unknown, true, false},
    ImportCase{Event::source_read, Fault::short_count, Status::source_read, false, true},
    ImportCase{Event::source_read, Fault::drift, Status::source_read, false, true},
    ImportCase{Event::source_read, Fault::bad_flag, Status::unknown, true, false},
    ImportCase{Event::source_read, Fault::wrong_offset, Status::source_read, false, true},
    ImportCase{Event::source_read, Fault::cancel, Status::cancelled, false, true},
    ImportCase{Event::source_eof, Fault::refused, Status::source_eof, false, true},
    ImportCase{Event::source_eof, Fault::unknown, Status::unknown, true, false},
    ImportCase{Event::source_eof, Fault::extra, Status::source_eof, false, true},
    ImportCase{Event::source_eof, Fault::drift, Status::source_eof, false, true},
    ImportCase{Event::source_eof, Fault::wrong_offset, Status::source_eof, false, true},
    ImportCase{Event::source_eof, Fault::cancel, Status::cancelled, false, true},
    ImportCase{Event::source_close, Fault::unknown, Status::unknown, true, true},
    ImportCase{Event::source_close, Fault::close_false, Status::unknown, true, true},
    ImportCase{Event::source_close, Fault::foreign, Status::unknown, true, true},
    ImportCase{Event::source_close, Fault::cancel, Status::cancelled, false, true}};
void import_failures(Checks& c) {
    for (const auto row : import_cases) {
        Fixture f(23U);
        c.need(f.load(1U, 0U).status == Status::imported);
        const auto replacement = bytes(f.input.size(), 9U);
        const auto preserved = replacement;
        f.replace_mock(View{replacement}, {row.event, row.fault});
        const auto r = f.load(2U, 1U);
        c.need(r.status == row.expected && !r.published && r.known_close == !row.unknown && r.attempt == 2U &&
               r.state == (row.unknown ? State::unknown : State::idle));
        c.need(f.mock.calls[index(row.event)] == 1U &&
               f.mock.calls[index(Event::source_close)] == (row.expect_close ? 1U : 0U) && replacement == preserved);
        f.cancel.store(false, std::memory_order_release);
        verify_ready(c, f, View{f.input}, 1U, !row.unknown);
        if (row.unknown) {
            const auto prior = f.mock.total();
            c.need(f.bridge.unresolved().source && !f.bridge.unresolved().handles_known_closed &&
                   f.load(3U, 1U).status == Status::unknown && f.save(3U, 1U).status == Status::unknown &&
                   f.bridge.retire(1U) == Inner::busy && f.mock.total() == prior);
            ++c.sticky;
        }
        ++c.refused;
    }
}
struct ExportCase {
    Event event;
    Fault fault;
    Status expected;
    State state;
    bool close, possible;
};
constexpr std::array export_cases{
    ExportCase{Event::output_open, Fault::refused, Status::open_refused, State::idle, false, false},
    ExportCase{Event::output_open, Fault::unknown, Status::unknown, State::unknown, false, false},
    ExportCase{Event::output_open, Fault::alias, Status::unknown, State::unknown, false, false},
    ExportCase{Event::output_open, Fault::drift, Status::unknown, State::unknown, false, false},
    ExportCase{Event::output_open, Fault::bad_flag, Status::unknown, State::unknown, false, false},
    ExportCase{Event::output_open, Fault::corrupt, Status::unknown, State::unknown, false, false},
    ExportCase{Event::output_open, Fault::cross_profile, Status::unknown, State::unknown, false, false},
    ExportCase{Event::output_open, Fault::cancel, Status::cancelled, State::recovery, true, false},
    ExportCase{Event::output_write, Fault::unknown, Status::unknown, State::unknown, false, false},
    ExportCase{Event::output_write, Fault::foreign, Status::unknown, State::unknown, false, false},
    ExportCase{Event::output_write, Fault::short_count, Status::output_write, State::recovery, true, false},
    ExportCase{Event::output_write, Fault::drift, Status::unknown, State::unknown, false, false},
    ExportCase{Event::output_write, Fault::extra, Status::output_write, State::recovery, true, false},
    ExportCase{Event::output_write, Fault::wrong_offset, Status::output_write, State::recovery, true, false},
    ExportCase{Event::output_write, Fault::cancel, Status::cancelled, State::recovery, true, false},
    ExportCase{Event::output_flush, Fault::refused, Status::output_flush, State::recovery, true, false},
    ExportCase{Event::output_flush, Fault::unknown, Status::unknown, State::unknown, false, false},
    ExportCase{Event::output_flush, Fault::extra, Status::output_flush, State::recovery, true, false},
    ExportCase{Event::output_read, Fault::corrupt, Status::output_cold, State::recovery, true, false},
    ExportCase{Event::output_read, Fault::short_count, Status::output_cold, State::recovery, true, false},
    ExportCase{Event::output_read, Fault::drift, Status::output_cold, State::recovery, true, false},
    ExportCase{Event::output_read, Fault::unknown, Status::unknown, State::unknown, false, false},
    ExportCase{Event::output_eof, Fault::extra, Status::output_eof, State::recovery, true, false},
    ExportCase{Event::output_eof, Fault::unknown, Status::unknown, State::unknown, false, false},
    ExportCase{Event::destination, Fault::extra, Status::destination, State::recovery, true, false},
    ExportCase{Event::destination, Fault::drift, Status::destination, State::recovery, true, false},
    ExportCase{Event::destination, Fault::foreign, Status::unknown, State::unknown, false, false},
    ExportCase{Event::destination, Fault::cancel, Status::cancelled, State::recovery, true, false},
    ExportCase{Event::rename, Fault::refused, Status::rename_refused, State::recovery, true, false},
    ExportCase{Event::rename, Fault::raced_target, Status::rename_refused, State::recovery, true, false},
    ExportCase{Event::rename, Fault::unknown, Status::unknown, State::unknown, false, true},
    ExportCase{Event::rename, Fault::possible_move, Status::unknown, State::unknown, false, true},
    ExportCase{Event::published, Fault::unknown, Status::unknown, State::unknown, false, true},
    ExportCase{Event::published, Fault::drift, Status::unknown, State::unknown, false, true},
    ExportCase{Event::published, Fault::bad_flag, Status::unknown, State::unknown, false, true},
    ExportCase{Event::output_close, Fault::unknown, Status::unknown, State::unknown, true, true},
    ExportCase{Event::output_close, Fault::close_false, Status::unknown, State::unknown, true, true},
    ExportCase{Event::output_close, Fault::foreign, Status::unknown, State::unknown, true, true}};
void export_failures(Checks& c) {
    for (const auto row : export_cases) {
        Fixture f(23U);
        c.need(f.load(1U, 0U).status == Status::imported);
        const auto original = f.input;
        f.replace_mock(View{f.input}, {row.event, row.fault});
        const auto r = f.save(2U, 1U);
        c.need(r.status == row.expected && !r.published && r.state == row.state &&
               r.known_close == (row.state != State::unknown) && r.generation == 1U && r.logical == original.size());
        c.need(f.mock.calls[index(row.event)] == 1U &&
               f.mock.calls[index(Event::output_close)] == (row.close ? 1U : 0U) && original == f.input &&
               f.out.back() == Octet{0xa5U});
        const auto owned = f.bridge.unresolved();
        c.need(owned.possibly_published == row.possible && !owned.source &&
               owned.handles_known_closed == (row.state == State::recovery));
        if (row.state == State::recovery)
            c.need(owned.identity == output_id && !f.mock.output_live && !f.mock.published_here);
        if (row.fault == Fault::raced_target)
            c.need(f.mock.existing_target && !f.mock.published_here);
        // No guessed cleanup/overwrite/second rename even after an uncertain
        // successful effect. The app-owned volatile original remains intact.
        f.cancel.store(false, std::memory_order_release);
        verify_ready(c, f, View{original}, 1U, row.state == State::idle);
        if (row.state != State::idle) {
            const auto prior = f.mock.total();
            const auto denied = row.state == State::unknown ? Status::unknown : Status::recovery_required;
            c.need(f.save(3U, 1U).status == denied && f.load(3U, 1U).status == denied &&
                   f.bridge.retire(1U) == Inner::busy && f.mock.total() == prior);
            ++c.sticky;
        }
        ++c.refused;
    }
}
void admission(Checks& c) {
    Fixture f(47U);
    const auto reject = [&](fb::Receipt r, Status wanted) {
        c.need(r.status == wanted && !r.published && r.known_close && r.state == State::idle);
        ++c.refused;
    };
    reject(f.save(1U, 0U), Status::state);
    reject(f.load(1U, 1U), Status::stale);
    auto src = f.source(1U);
    src.extent = 0U;
    reject(f.bridge.import_file(f.mock, src, 0U, limits, *f.iw, f.cancel), Status::selection);
    src.extent = Session::max_bytes + 1U;
    reject(f.bridge.import_file(f.mock, src, 0U, limits, *f.iw, f.cancel), Status::selection);
    src = f.source(1U);
    src.expected = {};
    reject(f.bridge.import_file(f.mock, src, 0U, limits, *f.iw, f.cancel), Status::selection);
    src = f.source(0U);
    reject(f.bridge.import_file(f.mock, src, 0U, limits, *f.iw, f.cancel), Status::selection);
    src = f.source(1U);
    reject(f.bridge.import_file(f.mock, src, 0U,
                                {Session::retained_cap, Session::stage_cap, Bridge::import_scratch() - 1U}, *f.iw,
                                f.cancel),
           Status::limits);
    reject(f.bridge.import_file(f.mock, src, 0U, {Bridge::extra_objects(), Session::stage_cap, Session::scratch_cap},
                                *f.iw, f.cancel),
           Status::limits);
    reject(f.bridge.import_file(f.mock, src, 0U, {Session::retained_cap, Bridge::extra_objects(), Session::scratch_cap},
                                *f.iw, f.cancel),
           Status::limits);
    f.cancel.store(true, std::memory_order_release);
    reject(f.load(1U, 0U), Status::cancelled);
    f.cancel.store(false, std::memory_order_release);
    c.need(f.mock.total() == 0U);
    c.need(f.load(1U, 0U).status == Status::imported);
    f.replace_mock(View{f.input});
    reject(f.load(1U, 1U), Status::selection);
    reject(f.save(2U, 0U), Status::stale);
    auto dest = Fixture::target(2U);
    dest.private_directory.volume += 1U;
    reject(f.bridge.export_file(f.mock, dest, 1U, limits, *f.ew, f.cancel), Status::selection);
    dest = Fixture::target(2U);
    dest.private_directory = dest.parent;
    reject(f.bridge.export_file(f.mock, dest, 1U, limits, *f.ew, f.cancel), Status::selection);
    for (std::string_view bad : {"", ".", "..", ".hide", "name.", "CON", "con.ext", "LPT5.bin", "com0", "AUX", "nul",
                                 "PRN", "a/b", "a\\b", "a:b", "a b", "a?b"}) {
        dest = Fixture::target(2U);
        dest.name = name(bad);
        reject(f.bridge.export_file(f.mock, dest, 1U, limits, *f.ew, f.cancel), Status::selection);
    }
    dest = Fixture::target(2U);
    dest.name.bytes[dest.name.length + 1U] = 'x';
    reject(f.bridge.export_file(f.mock, dest, 1U, limits, *f.ew, f.cancel), Status::selection);
    dest = Fixture::target(2U);
    dest.name.length = dest.name.bytes.size();
    reject(f.bridge.export_file(f.mock, dest, 1U, limits, *f.ew, f.cancel), Status::selection);
    dest = Fixture::target(2U);
    reject(f.bridge.export_file(f.mock, dest, 1U,
                                {Session::retained_cap, Session::stage_cap, Bridge::export_scratch() - 1U}, *f.ew,
                                f.cancel),
           Status::limits);
    const auto retained = f.bridge.observe().retained_bytes + Bridge::extra_objects();
    reject(
        f.bridge.export_file(f.mock, dest, 1U, {retained, Session::stage_cap, Session::scratch_cap}, *f.ew, f.cancel),
        Status::limits);
    reject(f.bridge.export_file(f.mock, dest, 1U, {Session::retained_cap, retained - 1U, Session::scratch_cap}, *f.ew,
                                f.cancel),
           Status::limits);
    c.need(f.mock.total() == 0U);
    auto tight = limits;
    tight.retained_exclusive = Bridge::extra_objects() + sizeof(Session) + sizeof(Session::Arena);
    const auto declined = f.bridge.import_file(f.mock, f.source(2U), 1U, tight, *f.iw, f.cancel);
    reject(declined, Status::session_refused);
    c.need(declined.session_status == Inner::quota && f.mock.calls[index(Event::source_read)] == 0U &&
           f.mock.calls[index(Event::source_close)] == 1U);
    verify_ready(c, f, View{f.input}, 1U, true);
    c.need(name("ordinary-file_01.bin").admitted() && name("COMet.bin").admitted());
}
// Separate fixed synthetic profile. These are still inert fixture operations,
// not native fd behavior. Assert both directions refuse a cross-profile proof.
struct SyntheticMock : Mock {
    static constexpr Profile profile = Profile::private_synthetic_fd;
    [[nodiscard]] fb::SourceOpen open_source(AttemptKey a, SourceChoice choice) noexcept {
        auto opened = Mock::open_source(a, choice);
        if (opened.custody == SourceCustody::windows_read_share_read)
            opened.custody = SourceCustody::synthetic_held_read_only;
        else if (opened.custody == SourceCustody::synthetic_held_read_only)
            opened.custody = SourceCustody::windows_read_share_read;
        return opened;
    }
    [[nodiscard]] fb::OutputOpen create_output(AttemptKey a, TargetChoice choice) noexcept {
        auto opened = Mock::create_output(a, choice);
        if (opened.custody == OutputCustody::windows_rw_delete_share_zero)
            opened.custody = OutputCustody::synthetic_exclusive_rw;
        else if (opened.custody == OutputCustody::synthetic_exclusive_rw)
            opened.custody = OutputCustody::windows_rw_delete_share_zero;
        return opened;
    }
};
void profiles(Checks& c) {
    using Controller = fb::Bridge<SyntheticMock>;
    static_assert(Controller::profile == Profile::private_synthetic_fd && Bridge::profile == Profile::windows_share);
    Controller ctrl;
    auto iw = std::make_unique<Controller::ImportWork>();
    auto ew = std::make_unique<Controller::ExportWork>();
    std::atomic<bool> cancel{false};
    const auto source = bytes(31U, 17U);
    std::vector<Octet> output(source.size() + 1U, Octet{0xa5U});
    auto setup = [&](Injection injection) noexcept {
        SyntheticMock op;
        op.source = View{source};
        op.temp = Output{output};
        op.cancel = &cancel;
        op.injection = injection;
        return op;
    };
    auto op = setup({});
    const auto first = ctrl.import_file(op, {1U, source_id, source.size()}, 0U, limits, *iw, cancel);
    c.need(first.status == Status::imported && first.known_close && first.published &&
           first.profile == Profile::private_synthetic_fd && first.generation == 1U);
    ++c.imported;
    op = setup({});
    const auto exported = ctrl.export_file(op, Fixture::target(2U), 1U, limits, *ew, cancel);
    c.need(exported.status == Status::exported && exported.profile == Profile::private_synthetic_fd &&
           exported.owner == first.owner && exported.generation == 1U && exported.known_close);
    c.need(std::equal(source.begin(), source.end(), output.begin()) && output.back() == Octet{0xa5U});
    ++c.exported;
    c.compared += source.size();
    op = setup({Event::source_open, Fault::cross_profile});
    const auto wrong_in = ctrl.import_file(op, {3U, source_id, source.size()}, 1U, limits, *iw, cancel);
    c.need(wrong_in.status == Status::source_metadata && wrong_in.known_close && !wrong_in.published &&
           wrong_in.profile == Profile::private_synthetic_fd && wrong_in.generation == 1U &&
           op.calls[index(Event::source_read)] == 0U && op.calls[index(Event::source_close)] == 1U);
    ++c.refused;
    op = setup({Event::output_open, Fault::cross_profile});
    const auto wrong_out = ctrl.export_file(op, Fixture::target(4U), 1U, limits, *ew, cancel);
    c.need(wrong_out.status == Status::unknown && wrong_out.state == State::unknown && !wrong_out.known_close &&
           !wrong_out.published && wrong_out.profile == Profile::private_synthetic_fd &&
           op.calls[index(Event::output_write)] == 0U && op.calls[index(Event::output_close)] == 0U &&
           ctrl.observe().generation == 1U);
    const auto calls = op.total();
    c.need(ctrl.export_file(op, Fixture::target(5U), 1U, limits, *ew, cancel).status == Status::unknown &&
           op.total() == calls);
    ++c.refused;
    ++c.sticky;
}
}  // namespace

int main() {
    Checks c{};
    try {
        positive(c);
        import_failures(c);
        export_failures(c);
        admission(c);
        profiles(c);
    } catch (const Failure& error) {
        std::fprintf(stderr, "OWNED_DATASET_FILE_BRIDGE_R1a_HOLD check=%zu\n", error.n);
        return 2;
    } catch (...) {
        std::fputs("OWNED_DATASET_FILE_BRIDGE_R1a_HOLD exception\n", stderr);
        return 3;
    }
    std::printf("OWNED_DATASET_FILE_BRIDGE_R1a_OK imports=%zu exports=%zu refused=%zu sticky=%zu checks=%zu "
                "compared=%zu import_faults=%zu export_faults=%zu extra_objects=%zu import_scratch=%zu "
                "export_scratch=%zu profiles=2 actual_file=NO native=NO driver=NO system_ram=NO\n",
                c.imported, c.exported, c.refused, c.sticky, c.count, c.compared, import_cases.size(),
                export_cases.size(), Bridge::extra_objects(), Bridge::import_scratch(), Bridge::export_scratch());
    return 0;
}
