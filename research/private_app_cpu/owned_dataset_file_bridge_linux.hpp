#pragma once

// Original Linux-only controlled fixture transport for the synthetic fd
// custody profile. Not a Windows sharing equivalent or production provider.
#ifndef __linux__
#error Linux private fixture only
#endif
#include "owned_dataset_file_bridge.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <fcntl.h>
#include <limits>
#include <optional>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>

namespace flitzram::experimental::private_cpu::linux_file_fixture {
namespace b = file_bridge;
using b::AttemptKey;
using b::Completion;
using b::Destination;
using b::DirectoryStamp;
using b::Effect;
using b::FileStamp;
using b::Handle;
using b::Identity;
using b::Name;
using b::Output;
using b::View;
static_assert(sizeof(off_t) >= 8U && (std::numeric_limits<ssize_t>::max)() >= 65536);
inline constexpr char source_name[] = "source.bin";
inline constexpr char temp_name[] = "stage.new";
inline constexpr auto mask = STATX_BASIC_STATS | STATX_BTIME | STATX_MNT_ID;
struct Policy {
    std::uint64_t device{}, mount{}, magic{};
    std::uint32_t uid{}, gid{};
};
struct Stamp {
    Identity id{};
    std::uint64_t mount{}, birth{}, write{}, change{}, extent{};
    std::uint32_t uid{}, gid{}, mode{}, links{};
    [[nodiscard]] bool file(std::uint32_t permissions) const noexcept {
        return (mode & S_IFMT) == S_IFREG && (mode & 07777U) == permissions && links == 1U &&
               extent <= b::Session::max_bytes;
    }
    [[nodiscard]] bool directory() const noexcept {
        return (mode & S_IFMT) == S_IFDIR && (mode & 07777U) == 0700U && links >= 1U;
    }
    [[nodiscard]] FileStamp file_stamp() const noexcept {
        return {id, birth, write, change, static_cast<std::size_t>(extent), links, true, true, true, true, true};
    }
    [[nodiscard]] DirectoryStamp dir_stamp() const noexcept {
        return {id, true, true, true, true};
    }
    friend bool operator==(const Stamp&, const Stamp&) = default;
};
[[nodiscard]] inline bool local_magic(std::uint64_t n) noexcept {
    // Exact fixture mount must separately match the parent's observed
    // policy. Overlay/tmpfs only prove local namespace/readback, not disk
    // persistence or backing-device type.
    return n == 0xef53U || n == 0x58465342U || n == 0x9123683eU || n == 0x01021994U || n == 0x794c7630U;
}
[[nodiscard]] inline std::optional<std::uint64_t> time_ns(const struct statx_timestamp& t) noexcept {
    if (t.tv_sec < 0 || t.tv_nsec >= 1000000000U)
        return std::nullopt;
    const auto sec = static_cast<std::uint64_t>(t.tv_sec);
    constexpr auto max = (std::numeric_limits<std::uint64_t>::max)();
    if (sec > (max - t.tv_nsec) / 1000000000U)
        return std::nullopt;
    return sec * 1000000000U + t.tv_nsec;
}
[[nodiscard]] inline std::optional<Stamp> stamp(int dir, const char* name, int flags, const Policy& p) noexcept {
    struct statx st{};
    if (::statx(dir, name, flags | AT_NO_AUTOMOUNT | AT_SYMLINK_NOFOLLOW, mask, &st) != 0 ||
        (st.stx_mask & mask) != mask)
        return std::nullopt;
    constexpr auto excluded = STATX_ATTR_AUTOMOUNT | STATX_ATTR_MOUNT_ROOT;
    if ((st.stx_attributes & excluded) != 0U)
        return std::nullopt;
    const auto dev = (static_cast<std::uint64_t>(st.stx_dev_major) << 32U) | st.stx_dev_minor;
    const Identity id{dev, 0U, st.stx_ino};
    const auto birth = time_ns(st.stx_btime), write = time_ns(st.stx_mtime), change = time_ns(st.stx_ctime);
    if (!id.valid() || dev != p.device || st.stx_mnt_id != p.mount || st.stx_uid != p.uid || st.stx_gid != p.gid ||
        !birth || !write || !change)
        return std::nullopt;
    return Stamp{id,          st.stx_mnt_id, *birth,     *write,      *change,
                 st.stx_size, st.stx_uid,    st.stx_gid, st.stx_mode, st.stx_nlink};
}
[[nodiscard]] inline std::optional<Stamp> fd_stamp(int fd, const Policy& p) noexcept {
    if (fd < 0 || !local_magic(p.magic))
        return std::nullopt;
    struct statfs fs{};
    if (::fstatfs(fd, &fs) != 0 || static_cast<std::uint64_t>(fs.f_type) != p.magic)
        return std::nullopt;
    return stamp(fd, "", AT_EMPTY_PATH, p);
}
[[nodiscard]] inline std::optional<Stamp> named_stamp(int dir, const char* name, const Policy& p) noexcept {
    return stamp(dir, name, 0, p);
}
[[nodiscard]] inline std::optional<Stamp> folder(int fd, const Policy& p, Identity expected) noexcept {
    auto st = fd_stamp(fd, p);
    if (!st || !st->directory() || st->id != expected)
        return std::nullopt;
    return st;
}
[[nodiscard]] inline std::optional<Stamp> exact_file(int fd, int dir, const char* name, const Policy& p,
                                                     std::uint32_t permissions) noexcept {
    const auto before = fd_stamp(fd, p), named = named_stamp(dir, name, p), after = fd_stamp(fd, p);
    if (!before || !named || !after || !before->file(permissions) || *before != *named || *before != *after)
        return std::nullopt;
    return before;
}
enum class Presence { absent, present, unknown };
[[nodiscard]] inline Presence presence(int dir, const char* name) noexcept {
    struct statx st{};
    if (::statx(dir, name, AT_NO_AUTOMOUNT | AT_SYMLINK_NOFOLLOW, STATX_TYPE | STATX_INO, &st) == 0)
        return (st.stx_mask & (STATX_TYPE | STATX_INO)) == (STATX_TYPE | STATX_INO) ? Presence::present
                                                                                    : Presence::unknown;
    return errno == ENOENT ? Presence::absent : Presence::unknown;
}
[[nodiscard]] inline bool close_once(int& fd) noexcept {
    if (fd < 0)
        return false;
    const int own = std::exchange(fd, -1);
    // Linux may release the fd even on delayed write/close error. No retry.
    return ::close(own) == 0;
}
[[nodiscard]] inline bool fd_access(int fd, int access) noexcept {
    const int f = ::fcntl(fd, F_GETFL), d = ::fcntl(fd, F_GETFD);
    return f >= 0 && d >= 0 && (f & O_ACCMODE) == access && (f & O_APPEND) == 0 && (d & FD_CLOEXEC) != 0;
}
struct Directories {
    int source{-1}, parent{-1}, stage{-1};  // borrowed, fixture owner outlives Ops
    Identity source_id{}, parent_id{}, stage_id{};
};
struct Counts {
    std::size_t source_open{}, source_reads{}, source_eof{}, source_close{}, source_bytes{};
    std::size_t create{}, writes{}, written{}, flush{}, cold{}, cold_eof{}, cold_bytes{};
    std::size_t destination{}, rename{}, rename_eexist{}, published{}, close_file{}, close_parent{}, close_stage{},
        dir_flush{};
};
class Ops {
  public:
    static constexpr b::Profile profile = b::Profile::private_synthetic_fd;
    Ops(Policy policy, Directories dirs, Stamp source) noexcept
        : policy_(policy), dirs_(dirs), source_initial_(source) {}
    Ops(const Ops&) = delete;
    Ops& operator=(const Ops&) = delete;
    // No implicit close on destruction, especially after unknown. Test parent
    // must keep actual custody until natural process retirement.
    ~Ops() = default;
    [[nodiscard]] Counts counts() const noexcept {
        return counts_;
    }
    [[nodiscard]] Identity output_identity() const noexcept {
        return output_identity_;
    }
    [[nodiscard]] bool unknown() const noexcept {
        return unknown_;
    }

    [[nodiscard]] b::SourceOpen open_source(AttemptKey key, b::SourceChoice choice) noexcept {
        if (unknown_ || source_ >= 0 || file_ >= 0 || parent_ >= 0 || stage_ >= 0 || !key_ok(key))
            return source_unknown();
        key_ = key;
        if (!folder(dirs_.source, policy_, dirs_.source_id) || choice.expected != source_initial_.id ||
            choice.extent != source_initial_.extent || !source_initial_.file(0400U))
            return {Effect::refused};
        const auto before = named_stamp(dirs_.source, source_name, policy_);
        if (!before || *before != source_initial_)
            return {Effect::refused};
        ++counts_.source_open;
        source_ = ::openat(dirs_.source, source_name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        if (source_ < 0) {
            if (errno == ENOENT || errno == ELOOP || errno == EACCES)
                return {Effect::refused};
            return source_unknown();
        }
        const auto held = exact_file(source_, dirs_.source, source_name, policy_, 0400U);
        if (!held || *held != source_initial_ || !fd_access(source_, O_RDONLY))
            return source_unknown();
        return {Effect::complete, source_handle(), held->file_stamp(), b::SourceCustody::synthetic_held_read_only};
    }
    [[nodiscard]] Completion read_source(Handle held, std::size_t at, Output out) noexcept {
        if (unknown_ || source_ < 0 || held != source_handle() || !io_range(at, out.size()) ||
            at > source_initial_.extent || !folder(dirs_.source, policy_, dirs_.source_id) ||
            (at == source_initial_.extent ? out.size() != 1U : out.size() > source_initial_.extent - at))
            return completion_unknown(held);
        const auto before = exact_file(source_, dirs_.source, source_name, policy_, 0400U);
        if (!before || *before != source_initial_)
            return completion_unknown(held);
        if (at == source_initial_.extent)
            ++counts_.source_eof;
        else
            ++counts_.source_reads;
        const auto got = ::pread(source_, out.data(), out.size(), static_cast<off_t>(at));
        const auto after = exact_file(source_, dirs_.source, source_name, policy_, 0400U);
        if (!after || *after != source_initial_)
            return completion_unknown(held);
        if (got < 0)
            return {Effect::refused, held, after->file_stamp(), at, 0U};
        const auto n = static_cast<std::size_t>(got);
        if (n > out.size())
            return completion_unknown(held);
        counts_.source_bytes += n;
        return {Effect::complete, held, after->file_stamp(), at, n};
    }
    [[nodiscard]] b::Close close_source(Handle held) noexcept {
        if (unknown_ || source_ < 0 || held != source_handle()) {
            unknown_ = true;
            return {};
        }
        ++counts_.source_close;
        if (!close_once(source_)) {
            unknown_ = true;
            return {Effect::unknown, held, {}, {}, false};
        }
        return {Effect::complete, held, {}, {}, true};
    }
    [[nodiscard]] b::OutputOpen create_output(AttemptKey key, b::TargetChoice choice) noexcept {
        if (unknown_ || source_ >= 0 || file_ >= 0 || parent_ >= 0 || stage_ >= 0 || !key_ok(key))
            return output_unknown();
        key_ = key;
        if (!choice.name.admitted() || choice.parent != dirs_.parent_id || choice.private_directory != dirs_.stage_id ||
            !base_dirs())
            return {Effect::refused};
        selected_name_ = choice.name;
        renamed_ = false;
        output_identity_ = {};
        parent_ = ::fcntl(dirs_.parent, F_DUPFD_CLOEXEC, 3);
        if (parent_ < 0)
            return {Effect::refused};
        stage_ = ::fcntl(dirs_.stage, F_DUPFD_CLOEXEC, 3);
        if (stage_ < 0) {
            if (!close_once(parent_))
                return output_unknown();
            return {Effect::refused};
        }
        if (!active_dirs())
            return output_unknown();
        ++counts_.create;
        file_ = ::openat(stage_, temp_name, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (file_ < 0) {
            if (errno != EEXIST)
                return output_unknown();
            if (!close_once(parent_) || !close_once(stage_))
                return output_unknown();
            return {Effect::refused};
        }
        const auto file = exact_file(file_, stage_, temp_name, policy_, 0600U);
        const auto par = folder(parent_, policy_, dirs_.parent_id), stage = folder(stage_, policy_, dirs_.stage_id);
        if (!file || !par || !stage || file->extent != 0U || file->id == dirs_.source_id ||
            file->id == dirs_.parent_id || file->id == dirs_.stage_id || file->id == source_initial_.id ||
            !fd_access(file_, O_RDWR))
            return output_unknown();
        output_initial_ = *file;
        output_identity_ = file->id;
        return {Effect::complete,
                output_handle(),
                parent_handle(),
                stage_handle(),
                file->file_stamp(),
                par->dir_stamp(),
                stage->dir_stamp(),
                true,
                true,
                b::OutputCustody::synthetic_exclusive_rw};
    }
    [[nodiscard]] Completion write_output(Handle held, std::size_t at, View in) noexcept {
        if (!usable(held) || renamed_ || !io_range(at, in.size()) || at >= b::Session::max_bytes ||
            in.size() > b::Session::max_bytes - at)
            return completion_unknown(held);
        const auto before = stage_file();
        if (!before || before->extent != at)
            return completion_unknown(held);
        ++counts_.writes;
        const auto got = ::pwrite(file_, in.data(), in.size(), static_cast<off_t>(at));
        const auto after = stage_file();
        if (!after)
            return completion_unknown(held);
        if (got < 0)
            return {Effect::refused, held, after->file_stamp(), at, 0U};
        const auto n = static_cast<std::size_t>(got);
        if (n > in.size())
            return completion_unknown(held);
        counts_.written += n;
        return {Effect::complete, held, after->file_stamp(), at, n};
    }
    [[nodiscard]] Completion flush_output(Handle held) noexcept {
        if (!usable(held) || renamed_)
            return completion_unknown(held);
        const auto before = stage_file();
        if (!before)
            return completion_unknown(held);
        ++counts_.flush;
        const int result = ::fsync(file_);
        const auto after = stage_file();
        if (!after || after->extent != before->extent)
            return completion_unknown(held);
        if (result != 0)
            return {Effect::refused, held, after->file_stamp(), 0U, 0U};
        cold_stamp_ = *after;
        return {Effect::complete, held, after->file_stamp(), 0U, 0U};
    }
    [[nodiscard]] Completion read_output(Handle held, std::size_t at, Output out) noexcept {
        if (!usable(held) || renamed_ || !io_range(at, out.size()) || !cold_stamp_ || at > cold_stamp_->extent ||
            (at == cold_stamp_->extent ? out.size() != 1U : out.size() > cold_stamp_->extent - at))
            return completion_unknown(held);
        const auto before = stage_file();
        if (!before || *before != *cold_stamp_)
            return completion_unknown(held);
        if (at == cold_stamp_->extent)
            ++counts_.cold_eof;
        else
            ++counts_.cold;
        const auto got = ::pread(file_, out.data(), out.size(), static_cast<off_t>(at));
        const auto after = stage_file();
        if (!after || *after != *cold_stamp_)
            return completion_unknown(held);
        if (got < 0)
            return {Effect::refused, held, after->file_stamp(), at, 0U};
        const auto n = static_cast<std::size_t>(got);
        if (n > out.size())
            return completion_unknown(held);
        counts_.cold_bytes += n;
        return {Effect::complete, held, after->file_stamp(), at, n};
    }
    [[nodiscard]] Destination check_destination(Handle file, Handle parent, Handle stage, Name name) noexcept {
        if (!roles(file, parent, stage, name) || renamed_ || !cold_stamp_)
            return destination_unknown(file, parent, stage);
        const auto before = stage_file();
        if (!before || *before != *cold_stamp_)
            return destination_unknown(file, parent, stage);
        ++counts_.destination;
        const auto exists = presence(parent_, name.bytes.data());
        if (exists == Presence::unknown)
            return destination_unknown(file, parent, stage);
        return destination(Effect::complete, *before, name, exists == Presence::absent, false);
    }
    [[nodiscard]] Destination rename_no_replace(Handle file, Handle parent, Handle stage, Name name) noexcept {
        if (!roles(file, parent, stage, name) || renamed_ || !cold_stamp_)
            return destination_unknown(file, parent, stage);
        const auto before = stage_file();
        if (!before || *before != *cold_stamp_)
            return destination_unknown(file, parent, stage);
        ++counts_.rename;
        // The source is a *name* relative to the exact held private stage.
        // No hostile concurrent same-uid rename/restore guarantee asserted.
        const int moved = ::renameat2(stage_, temp_name, parent_, name.bytes.data(), RENAME_NOREPLACE);
        const int why = moved == 0 ? 0 : errno;
        if (moved != 0) {
            if (why != EEXIST && why != EXDEV && why != EINVAL && why != ENOSYS && why != EOPNOTSUPP)
                return destination_unknown(file, parent, stage);
            const auto still = stage_file();
            const auto target = presence(parent_, name.bytes.data());
            if (!still || *still != *cold_stamp_ || target == Presence::unknown ||
                (why == EEXIST && target != Presence::present))
                return destination_unknown(file, parent, stage);
            if (why == EEXIST)
                ++counts_.rename_eexist;
            return destination(Effect::refused, *still, name, target == Presence::absent, false);
        }
        renamed_ = true;  // after-effect; never revert or retry
        const auto placed = target_file(name);
        if (!placed || placed->extent != cold_stamp_->extent || placed->write != cold_stamp_->write ||
            presence(stage_, temp_name) != Presence::absent)
            return destination_unknown(file, parent, stage);
        post_rename_ = *placed;
        return destination(Effect::complete, *placed, name, false, true);
    }
    [[nodiscard]] Destination observe_published(Handle file, Handle parent, Handle stage, Name name) noexcept {
        if (!roles(file, parent, stage, name) || !renamed_ || !post_rename_)
            return destination_unknown(file, parent, stage);
        const auto before = target_file(name);
        if (!before || *before != *post_rename_ || presence(stage_, temp_name) != Presence::absent)
            return destination_unknown(file, parent, stage);
        ++counts_.dir_flush;
        if (::fsync(parent_) != 0)
            return destination_unknown(file, parent, stage);
        ++counts_.dir_flush;
        if (::fsync(stage_) != 0)
            return destination_unknown(file, parent, stage);
        const auto after = target_file(name);
        if (!after || *after != *post_rename_ || presence(stage_, temp_name) != Presence::absent || !active_dirs())
            return destination_unknown(file, parent, stage);
        ++counts_.published;
        return destination(Effect::complete, *after, name, false, true);
    }
    [[nodiscard]] b::Close close_output(Handle file, Handle parent, Handle stage) noexcept {
        if (unknown_ || file_ < 0 || parent_ < 0 || stage_ < 0 || file != output_handle() ||
            parent != parent_handle() || stage != stage_handle()) {
            unknown_ = true;
            return {};
        }
        ++counts_.close_file;
        if (!close_once(file_)) {
            unknown_ = true;
            return {Effect::unknown, file, parent, stage, false};
        }
        ++counts_.close_parent;
        if (!close_once(parent_)) {
            unknown_ = true;
            return {Effect::unknown, file, parent, stage, false};
        }
        ++counts_.close_stage;
        if (!close_once(stage_)) {
            unknown_ = true;
            return {Effect::unknown, file, parent, stage, false};
        }
        cold_stamp_.reset();
        post_rename_.reset();
        return {Effect::complete, file, parent, stage, true};
    }

  protected:
    [[nodiscard]] int fixture_parent_base() const noexcept {
        return dirs_.parent;
    }
    [[nodiscard]] const Policy& fixture_policy() const noexcept {
        return policy_;
    }
    [[nodiscard]] Destination fixture_unknown(Handle file, Handle parent, Handle stage) noexcept {
        return destination_unknown(file, parent, stage);
    }

  private:
    Policy policy_{};
    Directories dirs_{};
    Stamp source_initial_{}, output_initial_{};
    Identity output_identity_{};
    Name selected_name_{};
    AttemptKey key_{};
    int source_{-1}, file_{-1}, parent_{-1}, stage_{-1};
    std::optional<Stamp> cold_stamp_{}, post_rename_{};
    bool unknown_{}, renamed_{};
    Counts counts_{};

    [[nodiscard]] bool key_ok(AttemptKey k) const noexcept {
        return k.profile == profile && k.owner != 0U && k.attempt != 0U &&
               (key_.owner == 0U || (key_.owner == k.owner && k.attempt > key_.attempt));
    }
    [[nodiscard]] Handle source_handle() const noexcept {
        return {key_, 1U};
    }
    [[nodiscard]] Handle output_handle() const noexcept {
        return {key_, 2U};
    }
    [[nodiscard]] Handle parent_handle() const noexcept {
        return {key_, 3U};
    }
    [[nodiscard]] Handle stage_handle() const noexcept {
        return {key_, 4U};
    }
    [[nodiscard]] static bool io_range(std::size_t at, std::size_t n) noexcept {
        return at <= b::Session::max_bytes && n != 0U && n <= b::chunk && n <= b::Session::max_bytes + 1U - at;
    }
    [[nodiscard]] bool base_dirs() const noexcept {
        return dirs_.source_id != dirs_.parent_id && dirs_.source_id != dirs_.stage_id &&
               dirs_.parent_id != dirs_.stage_id && folder(dirs_.source, policy_, dirs_.source_id) &&
               folder(dirs_.parent, policy_, dirs_.parent_id) && folder(dirs_.stage, policy_, dirs_.stage_id);
    }
    [[nodiscard]] bool active_dirs() const noexcept {
        return base_dirs() && folder(parent_, policy_, dirs_.parent_id) && folder(stage_, policy_, dirs_.stage_id);
    }
    [[nodiscard]] bool usable(Handle h) const noexcept {
        return !unknown_ && file_ >= 0 && h == output_handle() && active_dirs();
    }
    [[nodiscard]] bool roles(Handle f, Handle parent, Handle stage, const Name& n) const noexcept {
        return usable(f) && parent == parent_handle() && stage == stage_handle() && n.admitted() && n == selected_name_;
    }
    [[nodiscard]] bool same_output(const Stamp& s) const noexcept {
        return s.id == output_identity_ && s.birth == output_initial_.birth;
    }
    [[nodiscard]] std::optional<Stamp> stage_file() const noexcept {
        const auto s = exact_file(file_, stage_, temp_name, policy_, 0600U);
        return s && same_output(*s) && active_dirs() ? s : std::nullopt;
    }
    [[nodiscard]] std::optional<Stamp> target_file(const Name& n) const noexcept {
        const auto s = exact_file(file_, parent_, n.bytes.data(), policy_, 0600U);
        return s && same_output(*s) && active_dirs() ? s : std::nullopt;
    }
    [[nodiscard]] b::SourceOpen source_unknown() noexcept {
        unknown_ = true;
        return {Effect::unknown, source_ >= 0 ? source_handle() : Handle{}, {}, b::SourceCustody::none};
    }
    [[nodiscard]] b::OutputOpen output_unknown() noexcept {
        unknown_ = true;
        return {Effect::unknown, file_ >= 0 ? output_handle() : Handle{}, parent_ >= 0 ? parent_handle() : Handle{},
                stage_ >= 0 ? stage_handle() : Handle{}};
    }
    [[nodiscard]] Completion completion_unknown(Handle h) noexcept {
        unknown_ = true;
        return {Effect::unknown, h};
    }
    [[nodiscard]] Destination destination_unknown(Handle f, Handle parent, Handle stage) noexcept {
        unknown_ = true;
        return {Effect::unknown, f, parent, stage};
    }
    [[nodiscard]] Destination destination(Effect effect, const Stamp& s, Name n, bool absent,
                                          bool placed) const noexcept {
        const DirectoryStamp par{dirs_.parent_id, true, true, true, true};
        const DirectoryStamp stg{dirs_.stage_id, true, true, true, true};
        return {effect, output_handle(), parent_handle(), stage_handle(), s.file_stamp(), par, stg, n,
                true,   absent,          placed};
    }
};
}  // namespace flitzram::experimental::private_cpu::linux_file_fixture
