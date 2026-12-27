// Real stock Linux fd fixture for the explicit private synthetic custody
// profile. Creates only fixed authored roles below the exact held empty cwd.
// No cleanup, overwrite, user files, provider, driver or Windows claims.
#include "owned_dataset_file_bridge_linux.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <limits>
#include <memory>
#include <optional>
#include <string_view>
#include <type_traits>
#include <vector>

namespace {
namespace l = flitzram::experimental::private_cpu::linux_file_fixture;
namespace b = flitzram::experimental::private_cpu::file_bridge;
using b::Identity;
using b::Octet;
using b::Output;
using b::View;
using l::Stamp;
constexpr auto chunk = b::chunk;
constexpr auto limits = b::Session::Limits{b::Session::retained_cap, b::Session::stage_cap, b::Session::scratch_cap};
constexpr std::array<Octet, 5U> sentinel{Octet{0x41U}, Octet{0x82U}, Octet{0x33U}, Octet{0x74U}, Octet{0x15U}};
constexpr char target_name[] = "result.bin";
struct Hold {
    unsigned check;
};
struct Checks {
    unsigned checks{};
    std::size_t positive{}, refused{}, logical{}, named_retained{}, named_session{}, imported{}, exported{}, compared{},
        source_reads{}, output_writes{}, cold_reads{}, eof{}, file_flush{}, dir_flush{}, rename{}, rename_eexist{},
        close{};
    void need(bool good) {
        ++checks;
        if (!good)
            throw Hold{checks};
    }
};
[[nodiscard]] std::optional<std::uint64_t> number(const char* raw) noexcept {
    if (!raw)
        return std::nullopt;
    std::size_t n = 0U;
    while (n <= 20U && raw[n] != '\0')
        ++n;
    if (n == 0U || n > 20U || (n > 1U && raw[0] == '0'))
        return std::nullopt;
    for (std::size_t i = 0; i < n; ++i)
        if (raw[i] < '0' || raw[i] > '9')
            return std::nullopt;
    std::uint64_t out{};
    const auto result = std::from_chars(raw, raw + n, out);
    if (result.ec != std::errc{} || result.ptr != raw + n)
        return std::nullopt;
    return out;
}
[[nodiscard]] bool empty_root(int root, const l::Policy& policy, Identity expected) noexcept {
    int scan = ::openat(root, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (scan < 0)
        return false;
    if (!l::folder(scan, policy, expected)) {
        (void)l::close_once(scan);
        return false;
    }
    DIR* stream = ::fdopendir(scan);
    if (!stream) {
        (void)l::close_once(scan);
        return false;
    }
    bool dot = false, dotdot = false, complete = false, valid = true;
    for (unsigned i = 0U; i < 3U; ++i) {
        errno = 0;
        const dirent* row = ::readdir(stream);
        if (!row) {
            complete = errno == 0;
            break;
        }
        if (std::strcmp(row->d_name, ".") == 0 && !dot)
            dot = true;
        else if (std::strcmp(row->d_name, "..") == 0 && !dotdot)
            dotdot = true;
        else {
            valid = false;
            break;
        }
    }
    const bool known = ::closedir(stream) == 0;  // sole owner, no retry
    return dot && dotdot && complete && valid && known && l::folder(root, policy, expected).has_value();
}
struct Dir {
    int fd{-1};
    Stamp stamp{};
};
[[nodiscard]] Dir create_dir(Checks& c, int parent, const char* name, const l::Policy& p) {
    c.need(::mkdirat(parent, name, 0700) == 0);
    const int fd = ::openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    c.need(fd >= 0);
    const auto st = l::fd_stamp(fd, p), named = l::named_stamp(parent, name, p);
    c.need(st && named && st->directory() && *st == *named && l::fd_access(fd, O_RDONLY));
    return {fd, *st};
}
[[nodiscard]] std::optional<Stamp> create_authored(int parent, const char* name, const l::Policy& p,
                                                   View data) noexcept {
    if (data.empty() || data.size() > b::Session::max_bytes)
        return std::nullopt;
    int fd = ::openat(parent, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return std::nullopt;
    const auto before = l::exact_file(fd, parent, name, p, 0600U);
    if (!before || before->extent != 0U || !l::fd_access(fd, O_WRONLY))
        return std::nullopt;
    for (std::size_t at = 0U; at < data.size();) {
        const auto n = (std::min)(chunk, data.size() - at);
        const auto wrote = ::pwrite(fd, data.data() + at, n, static_cast<off_t>(at));
        const auto after = l::exact_file(fd, parent, name, p, 0600U);
        if (wrote != static_cast<ssize_t>(n) || !after || after->id != before->id || after->birth != before->birth ||
            after->extent != at + n)
            return std::nullopt;
        at += n;
    }
    if (::fchmod(fd, 0400) != 0 || ::fsync(fd) != 0)
        return std::nullopt;
    const auto held = l::exact_file(fd, parent, name, p, 0400U);
    if (!held || held->id != before->id || held->birth != before->birth || held->extent != data.size())
        return std::nullopt;
    if (!l::close_once(fd))
        return std::nullopt;
    const auto after = l::named_stamp(parent, name, p);
    if (!after || *after != *held)
        return std::nullopt;
    return held;
}
// Fixture-only deterministic race: create one own existing destination
// between controller's prior absence observation and stock no-replace
// rename. The base transport itself contains no target creation fallback.
class CollisionOps final : public l::Ops {
  public:
    using l::Ops::Ops;
    [[nodiscard]] b::Destination rename_no_replace(b::Handle file, b::Handle parent, b::Handle stage,
                                                   b::Name name) noexcept {
        if (created_ || name.length != sizeof(target_name) - 1U ||
            std::string_view{name.bytes.data(), name.length} != target_name)
            return fixture_unknown(file, parent, stage);
        created_ = true;
        actual_sentinel_ = create_authored(fixture_parent_base(), target_name, fixture_policy(), View{sentinel});
        if (!actual_sentinel_)
            return fixture_unknown(file, parent, stage);
        return l::Ops::rename_no_replace(file, parent, stage, name);
    }
    [[nodiscard]] std::optional<Stamp> sentinel_stamp() const noexcept {
        return actual_sentinel_;
    }

  private:
    bool created_{};
    std::optional<Stamp> actual_sentinel_{};
};
[[nodiscard]] std::vector<Octet> source_bytes(std::size_t n, unsigned seed) {
    std::vector<Octet> out(n);
    for (std::size_t i = 0; i < n; ++i)
        out[i] = static_cast<Octet>((i % 11U + i / 257U + seed) & 0x7fU);
    return out;
}
[[nodiscard]] b::Name name_choice() noexcept {
    b::Name n{};
    n.length = sizeof(target_name) - 1U;
    std::copy_n(target_name, n.length, n.bytes.begin());
    return n;
}
void cold(Checks& c, int parent, const char* name, const l::Policy& policy, Stamp expected, View bytes,
          std::uint32_t mode) {
    const auto named = l::named_stamp(parent, name, policy);
    c.need(named && *named == expected && named->file(mode) && named->extent == bytes.size());
    int fd = ::openat(parent, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    c.need(fd >= 0 && l::fd_access(fd, O_RDONLY));
    const auto before = l::exact_file(fd, parent, name, policy, mode);
    c.need(before && *before == expected);
    auto buffer = std::make_unique<std::array<Octet, chunk>>();
    for (std::size_t at = 0U; at < bytes.size();) {
        const auto n = (std::min)(chunk, bytes.size() - at);
        c.need(::pread(fd, buffer->data(), n, static_cast<off_t>(at)) == static_cast<ssize_t>(n));
        c.need(std::equal(buffer->begin(), buffer->begin() + static_cast<std::ptrdiff_t>(n),
                          bytes.begin() + static_cast<std::ptrdiff_t>(at)));
        const auto after = l::exact_file(fd, parent, name, policy, mode);
        c.need(after && *after == expected);
        c.compared += n;
        at += n;
    }
    c.need(::pread(fd, buffer->data(), 1U, static_cast<off_t>(bytes.size())) == 0);
    const auto end = l::exact_file(fd, parent, name, policy, mode);
    c.need(end && *end == expected && l::close_once(fd));
    const auto final_named = l::named_stamp(parent, name, policy);
    c.need(final_named && *final_named == expected);
}
enum class Case { positive, existing, raced };
template <class Transport>
void run_case(Checks& c, int root, const l::Policy& policy, const char* case_name, std::size_t n, unsigned seed,
              Case kind) {
    auto owner = create_dir(c, root, case_name, policy);
    auto source = create_dir(c, owner.fd, "input", policy);
    auto parent = create_dir(c, owner.fd, "output", policy);
    auto stage = create_dir(c, owner.fd, "vault", policy);
    c.need(owner.stamp.id != source.stamp.id && owner.stamp.id != parent.stamp.id && owner.stamp.id != stage.stamp.id &&
           source.stamp.id != parent.stamp.id && source.stamp.id != stage.stamp.id &&
           parent.stamp.id != stage.stamp.id);
    c.need(l::presence(source.fd, l::source_name) == l::Presence::absent &&
           l::presence(stage.fd, l::temp_name) == l::Presence::absent &&
           l::presence(parent.fd, target_name) == l::Presence::absent);
    const auto data = source_bytes(n, seed);
    const auto source_mark = create_authored(source.fd, l::source_name, policy, View{data});
    c.need(source_mark && source_mark->extent == n);
    std::optional<Stamp> old_target;
    if (kind == Case::existing) {
        old_target = create_authored(parent.fd, target_name, policy, View{sentinel});
        c.need(old_target.has_value());
    }
    Transport ops(policy, {source.fd, parent.fd, stage.fd, source.stamp.id, parent.stamp.id, stage.stamp.id},
                  *source_mark);
    b::Bridge<Transport> controller;
    auto iw = std::make_unique<typename b::Bridge<Transport>::ImportWork>();
    auto ew = std::make_unique<typename b::Bridge<Transport>::ExportWork>();
    auto rw = std::make_unique<b::Session::ReadWork>();
    std::atomic<bool> cancel{false};
    const auto imported = controller.import_file(ops, {1U, source_mark->id, n}, 0U, limits, *iw, cancel);
    c.need(imported.status == b::Status::imported && imported.published && imported.known_close &&
           imported.profile == b::Profile::private_synthetic_fd && imported.generation == 1U && imported.logical == n &&
           imported.state == b::State::idle && !ops.unknown());
    const auto ready = controller.observe();
    c.need(ready.valid && ready.ready && !ready.active && ready.logical == n && ready.generation == 1U &&
           imported.named_retained >= ready.retained_bytes);
    c.logical += n;
    c.named_retained += imported.named_retained;
    c.named_session += ready.retained_bytes;
    c.imported += n;
    std::vector<Octet> restored(n);
    for (std::size_t at = 0; at < n;) {
        const auto take = (std::min)(chunk, n - at);
        c.need(controller.read(1U, at, Output{restored}.subspan(at, take), *rw, cancel) == b::Inner::restored);
        at += take;
    }
    c.need(restored == data);
    c.compared += n;
    cold(c, source.fd, l::source_name, policy, *source_mark, View{data}, 0400U);
    const b::TargetChoice choice{2U, parent.stamp.id, stage.stamp.id, name_choice()};
    const auto exported = controller.export_file(ops, choice, 1U, limits, *ew, cancel);
    c.need(exported.generation == 1U && exported.logical == n && exported.known_close &&
           exported.profile == b::Profile::private_synthetic_fd && !ops.unknown());
    const auto io = ops.counts();
    const auto chunks = 1U + (n - 1U) / chunk;
    c.need(io.source_open == 1U && io.source_reads == chunks && io.source_eof == 1U && io.source_close == 1U &&
           io.source_bytes == n && io.create == 1U && io.writes == chunks && io.written == n && io.flush == 1U &&
           io.cold == chunks && io.cold_eof == 1U && io.cold_bytes == n && io.destination == 1U &&
           io.close_file == 1U && io.close_parent == 1U && io.close_stage == 1U);
    if (kind == Case::positive) {
        c.need(exported.status == b::Status::exported && exported.published && exported.state == b::State::idle &&
               io.rename == 1U && io.rename_eexist == 0U && io.published == 1U && io.dir_flush == 2U);
        c.need(l::presence(stage.fd, l::temp_name) == l::Presence::absent);
        const auto final = l::named_stamp(parent.fd, target_name, policy);
        c.need(final && final->id == ops.output_identity() && final->id != source_mark->id);
        cold(c, parent.fd, target_name, policy, *final, View{data}, 0600U);
        c.need(controller.retire(1U) == b::Inner::closed);
        ++c.positive;
        c.exported += n;
    } else {
        const auto expected = kind == Case::existing ? b::Status::destination : b::Status::rename_refused;
        c.need(exported.status == expected && !exported.published && exported.state == b::State::recovery &&
               io.rename == (kind == Case::raced ? 1U : 0U) && io.rename_eexist == (kind == Case::raced ? 1U : 0U) &&
               io.published == 0U && io.dir_flush == 0U);
        if constexpr (std::is_same_v<Transport, CollisionOps>)
            old_target = ops.sentinel_stamp();
        c.need(old_target.has_value());
        const auto held = controller.unresolved();
        c.need(held.identity == ops.output_identity() && held.handles_known_closed && !held.possibly_published &&
               !held.source && controller.retire(1U) == b::Inner::busy);
        const auto still = l::named_stamp(stage.fd, l::temp_name, policy);
        c.need(still && still->id == held.identity && still->id != old_target->id);
        cold(c, stage.fd, l::temp_name, policy, *still, View{data}, 0600U);
        cold(c, parent.fd, target_name, policy, *old_target, View{sentinel}, 0400U);
        const auto again =
            controller.export_file(ops, {3U, parent.stamp.id, stage.stamp.id, name_choice()}, 1U, limits, *ew, cancel);
        c.need(again.status == b::Status::recovery_required && !again.published && ops.counts().rename == io.rename);
        ++c.refused;
    }
    // Source survived the complete transaction unchanged; no source or
    // target deletion and no attempt to remove the retained recovery stage.
    cold(c, source.fd, l::source_name, policy, *source_mark, View{data}, 0400U);
    c.need(l::close_once(source.fd) && l::close_once(parent.fd) && l::close_once(stage.fd) && l::close_once(owner.fd));
    c.source_reads += io.source_reads;
    c.output_writes += io.writes;
    c.cold_reads += io.cold;
    c.eof += io.source_eof + io.cold_eof;
    c.file_flush += io.flush;
    c.dir_flush += io.dir_flush;
    c.rename += io.rename;
    c.rename_eexist += io.rename_eexist;
    c.close += io.source_close + io.close_file + io.close_parent + io.close_stage;
    std::printf(
        "OWNED_DATASET_LINUX_ROW kind=%u logical=%zu named_session=%zu named_retained=%zu "
        "source_reads=%zu write=%zu cold=%zu rename=%zu rename_eexist=%zu dir_flush=%zu known_close=YES target=%s\n",
        static_cast<unsigned>(kind), n, ready.retained_bytes, imported.named_retained, io.source_reads, io.written,
        io.cold_bytes, io.rename, io.rename_eexist, io.dir_flush,
        kind == Case::positive ? "EXACT" : "SENTINEL_UNCHANGED");
}
}  // namespace

int main(int argc, char** argv) {
    Checks c{};
    try {
        // Exact numeric current held cwd identity supplied by its separate
        // parent; no path argument, no dynamic mount fallback or ambient cwd
        // choice. Parent stages distinct empty cwd per strict/SAN execution.
        c.need(argc == 7);
        std::array<std::uint64_t, 6U> args{};
        for (std::size_t i = 0U; i < args.size(); ++i) {
            const auto v = number(argv[i + 1U]);
            c.need(v.has_value());
            args[i] = *v;
        }
        c.need(args[0] != 0U && args[1] != 0U && l::local_magic(args[2]) && args[3] != 0U &&
               args[4] <= (std::numeric_limits<std::uint32_t>::max)() &&
               args[5] <= (std::numeric_limits<std::uint32_t>::max)() && args[4] == ::geteuid() &&
               args[5] == ::getegid());
        const l::Policy policy{args[0], args[1], args[2], static_cast<std::uint32_t>(args[4]),
                               static_cast<std::uint32_t>(args[5])};
        int root = ::open(".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        c.need(root >= 0 && l::fd_access(root, O_RDONLY) &&
               l::folder(root, policy, Identity{policy.device, 0U, args[3]}));
        c.need(empty_root(root, policy, Identity{policy.device, 0U, args[3]}));
        run_case<l::Ops>(c, root, policy, "positive-one", 1U, 5U, Case::positive);
        run_case<l::Ops>(c, root, policy, "positive-chunk", chunk, 9U, Case::positive);
        run_case<l::Ops>(c, root, policy, "positive-tail", 2U * chunk + 3U, 17U, Case::positive);
        run_case<l::Ops>(c, root, policy, "existing-target", 47U, 21U, Case::existing);
        run_case<CollisionOps>(c, root, policy, "raced-target", 53U, 27U, Case::raced);
        c.need(l::close_once(root));
    } catch (const Hold& e) {
        std::fprintf(stderr, "OWNED_DATASET_LINUX_PRIVATE_R1_HOLD check=%u no_cleanup=YES\n", e.check);
        return 2;
    } catch (...) {
        std::fprintf(stderr, "OWNED_DATASET_LINUX_PRIVATE_R1_HOLD exception no_cleanup=YES\n");
        return 3;
    }
    std::printf(
        "OWNED_DATASET_LINUX_PRIVATE_R1_OK positive=%zu refused=%zu logical=%zu named_session=%zu "
        "named_retained=%zu imported=%zu exported=%zu compared=%zu source_reads=%zu writes=%zu "
        "cold_reads=%zu eof=%zu file_flush=%zu dir_flush=%zu rename=%zu rename_eexist=%zu known_attempt_closes=%zu "
        "checks=%u real_fixture_files=YES windows=NO driver=NO system_ram=NO no_cleanup=YES\n",
        c.positive, c.refused, c.logical, c.named_session, c.named_retained, c.imported, c.exported, c.compared,
        c.source_reads, c.output_writes, c.cold_reads, c.eof, c.file_flush, c.dir_flush, c.rename, c.rename_eexist,
        c.close, c.checks);
    return 0;
}
