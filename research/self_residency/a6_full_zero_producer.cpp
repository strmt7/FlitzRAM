// Original private fixed 16 MiB zero producer artifact witness.
// Linux managed research only. No retention, product, native Windows,
// device, user data or full encoder allocation-cap claim.
#if !defined(__linux__)
#error This fixed producer CLI requires Linux resource ceilings.
#endif

#include "a6_private_producer_reference.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <span>
#include <stdexcept>
#include <string_view>
#include <sys/resource.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

namespace p = flitz::research::self_residency::producer;
namespace w = flitz::research::self_residency::wire;

namespace {
using w::Byte;
using w::Choice;
using w::Digest;
using w::Price;
using w::View;
constexpr std::size_t manifest_cap = 65536U;
constexpr rlim_t address_cap = 512ULL * 1024ULL * 1024ULL;
constexpr rlim_t cpu_soft = 300U, cpu_hard = 301U;
constexpr rlim_t file_cap = static_cast<rlim_t>(w::kRegionMax);
static_assert(w::kMaxSlots == 256U && w::kBlock == 65536U && w::kPage == 4096U && w::kRegionMax == 16797696U);

void require(bool ok) {
    if (!ok) {
        throw std::runtime_error("fixed A6 zero producer refuses");
    }
}
template <class Resource> void limit(Resource resource, rlim_t soft, rlim_t hard) {
    const rlimit expected{soft, hard};
    rlimit seen{};
    require(::setrlimit(resource, &expected) == 0 && ::getrlimit(resource, &seen) == 0 && seen.rlim_cur == soft &&
            seen.rlim_max == hard);
}
void limits() {
    // All producer and artifact allocations are after these exact process
    // ceilings. RLIMIT_AS measures virtual address space, not RSS.
    limit(RLIMIT_AS, address_cap, address_cap);
    limit(RLIMIT_CPU, cpu_soft, cpu_hard);
    limit(RLIMIT_FSIZE, file_cap, file_cap);
    limit(RLIMIT_CORE, 0U, 0U);
}

class Fd {
  public:
    Fd() noexcept = default;
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() {
        // Failure only: no success receipt. Linux close is never retried.
        if (fd_ >= 0) {
            const int old = fd_;
            fd_ = -1;
            (void)::close(old);
        }
    }
    void own(int value) {
        require(fd_ < 0 && !close_attempted_);
        require(value >= 0);
        fd_ = value;
    }
    [[nodiscard]] int get() const {
        require(fd_ >= 0 && !close_attempted_);
        return fd_;
    }
    void close_known() {
        const int old = get();
        fd_ = -1;
        close_attempted_ = true;
        require(::close(old) == 0);
        known_ = true;
    }
    [[nodiscard]] bool known() const noexcept {
        return known_ && close_attempted_ && fd_ < 0;
    }

  private:
    int fd_ = -1;
    bool close_attempted_ = false, known_ = false;
};

struct stat observed(int fd) {
    struct stat value{};
    require(::fstat(fd, &value) == 0);
    return value;
}
struct stat named(int dir, const char* role) {
    struct stat value{};
    require(::fstatat(dir, role, &value, AT_SYMLINK_NOFOLLOW) == 0);
    return value;
}
bool same_identity(const struct stat& a, const struct stat& b) noexcept {
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_mode == b.st_mode && a.st_uid == b.st_uid &&
           a.st_gid == b.st_gid && a.st_nlink == b.st_nlink;
}
bool same_mark(const struct stat& a, const struct stat& b) noexcept {
    return same_identity(a, b) && a.st_size == b.st_size && a.st_mtim.tv_sec == b.st_mtim.tv_sec &&
           a.st_mtim.tv_nsec == b.st_mtim.tv_nsec && a.st_ctim.tv_sec == b.st_ctim.tv_sec &&
           a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}
bool fixed_role(const char* role) noexcept {
    const std::string_view s{role};
    return s == "old.fltrsr" || s == "selected.fltrsr" || s == "manifest.txt";
}
void absent(int dir, const char* role) {
    require(fixed_role(role));
    struct stat value{};
    const int status = ::fstatat(dir, role, &value, AT_SYMLINK_NOFOLLOW);
    require(status == -1 && errno == ENOENT);
}
bool valid_file(const struct stat& m, const struct stat& root, std::size_t extent) noexcept {
    return S_ISREG(m.st_mode) && (m.st_mode & 07777U) == 0400U && m.st_dev == root.st_dev && m.st_uid == ::getuid() &&
           m.st_gid == ::getgid() && m.st_nlink == 1U && m.st_size >= 0 &&
           static_cast<std::uint64_t>(m.st_size) == extent;
}
struct stat write_role(int dir, const struct stat& root, const char* role, View bytes) {
    require(fixed_role(role) && !bytes.empty() && bytes.size() <= w::kRegionMax);
    absent(dir, role);
    Fd file;
    file.own(::openat(dir, role, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0400U));
    const auto fresh = observed(file.get());
    require(valid_file(fresh, root, 0U) && same_mark(fresh, named(dir, role)));
    std::size_t done = 0U;
    while (done < bytes.size()) {
        const auto count = (std::min)(bytes.size() - done, w::kBlock);
        const auto n = ::write(file.get(), bytes.data() + done, count);
        require(n > 0 && static_cast<std::size_t>(n) <= count);
        done += static_cast<std::size_t>(n);
    }
    require(::fsync(file.get()) == 0);
    const auto written = observed(file.get());
    require(valid_file(written, root, bytes.size()) && same_identity(fresh, written) &&
            same_mark(written, named(dir, role)));
    std::array<Byte, w::kBlock> check{};
    done = 0U;
    while (done < bytes.size()) {
        const auto count = (std::min)(bytes.size() - done, check.size());
        const auto n = ::pread(file.get(), check.data(), count, static_cast<off_t>(done));
        require(n > 0 && static_cast<std::size_t>(n) <= count);
        const auto got = static_cast<std::size_t>(n);
        require(std::memcmp(check.data(), bytes.data() + done, got) == 0);
        done += got;
    }
    Byte eof{};
    require(::pread(file.get(), &eof, 1U, static_cast<off_t>(bytes.size())) == 0 &&
            same_mark(written, observed(file.get())) && same_mark(written, named(dir, role)));
    file.close_known();
    require(file.known() && same_mark(written, named(dir, role)));
    return written;
}

class Manifest {
  public:
    void add(std::string_view x) {
        require(x.size() <= data_.size() - used_);
        if (!x.empty())
            std::memcpy(data_.data() + used_, x.data(), x.size());
        used_ += x.size();
    }
    void number(std::size_t v) {
        std::array<char, 32U> buf{};
        const auto result = std::to_chars(buf.data(), buf.data() + buf.size(), v);
        require(result.ec == std::errc{});
        add(std::string_view(buf.data(), static_cast<std::size_t>(result.ptr - buf.data())));
    }
    void field(std::string_view name, std::size_t value) {
        add(" ");
        add(name);
        add("=");
        number(value);
    }
    void field(std::string_view name, std::string_view value) {
        add(" ");
        add(name);
        add("=");
        add(value);
    }
    void end() {
        add("\n");
    }
    [[nodiscard]] View bytes() const noexcept {
        return std::as_bytes(std::span<const char>{data_.data(), used_});
    }

  private:
    std::array<char, manifest_cap> data_{};
    std::size_t used_ = 0U;
};

std::string_view choice(Choice c) {
    switch (c) {
    case Choice::raw:
        return "RAW";
    case Choice::old:
        return "OLD";
    case Choice::lc:
        return "LC";
    }
    throw std::runtime_error("fixed A6 choice");
}
std::size_t page_charge(std::size_t extent) {
    require(extent <= w::kRegionMax);
    const auto charged = ((extent + w::kPage - 1U) / w::kPage) * w::kPage;
    require(charged >= extent && charged <= w::kRegionMax);
    return charged;
}
void exact_geometry(const p::Prepared& value) {
    require(!value.allCold && value.ordinals == w::kMaxSlots && value.compareCalls == 1U &&
            p::hex(value.wholeSource) == p::zero_sha && p::digest(value.priorRegion) == value.oldRegion &&
            p::digest(value.selectedRegion) == value.newRegion && value.priorRegion.capacity() == w::kRegionMax &&
            value.selectedRegion.capacity() == w::kRegionMax);
    std::size_t oldComplete = 0U, newComplete = 0U;
    for (std::size_t i = 0U; i < w::kMaxSlots; ++i) {
        require(value.oldBody[i] >= 1U && value.oldBody[i] <= w::kBlock && value.selectedBody[i] >= 1U &&
                value.selectedBody[i] <= value.oldBody[i] && value.oldArm[i] <= 17U && value.selectedArm[i] <= 17U &&
                (value.oldArm[i] == 0U) == (value.oldBody[i] == w::kBlock) &&
                (value.selectedArm[i] == 0U) == (value.selectedBody[i] == w::kBlock));
        require(value.logical[i] == value.logical[0U] && value.oldBody[i] == value.oldBody[0U] &&
                value.selectedBody[i] == value.selectedBody[0U] && value.oldArm[i] == value.oldArm[0U] &&
                value.selectedArm[i] == value.selectedArm[0U]);
        oldComplete += w::kHeader + value.oldBody[i];
        newComplete += w::kHeader + value.selectedBody[i];
    }
    const auto dir = w::kMaxSlots * w::kEntry;
    const auto oldPacked = page_charge(dir + oldComplete);
    const auto newPacked = page_charge(dir + newComplete);
    const auto raw = w::kMaxSlots * w::kBlock;
    const auto oldChoice = oldPacked < raw ? Choice::old : Choice::raw;
    const auto oldSelected = (std::min)(oldPacked, raw);
    const auto selectedChoice = newPacked < oldSelected ? Choice::lc : oldChoice;
    const auto selected = selectedChoice == Choice::lc ? newPacked : oldSelected;
    const auto& price = value.price;
    require(price.raw == raw && price.old_complete == oldComplete && price.new_complete == newComplete &&
            price.old_packed == oldPacked && price.new_packed == newPacked && price.old_choice == oldChoice &&
            price.old_selected == oldSelected && price.choice == selectedChoice && price.selected == selected &&
            value.priorRegion.size() == oldPacked && value.selectedRegion.size() == newPacked);
    // Exact every frame and whole compressed/raw payload equality before any equivalence callback.
    for (const bool newer : {false, true}) {
        const View region = newer ? View{value.selectedRegion} : View{value.priorRegion};
        w::Geometry g{};
        require(w::inspect_region(region, w::kMaxSlots, g) == w::Status::ok &&
                g.used == dir + (newer ? newComplete : oldComplete) && g.charged == region.size());
        std::size_t cursor = dir;
        View firstPayload{};
        for (std::size_t i = 0U; i < w::kMaxSlots; ++i) {
            const auto body = newer ? value.selectedBody[i] : value.oldBody[i];
            const auto arm = newer ? value.selectedArm[i] : value.oldArm[i];
            const auto frame = w::kHeader + body;
            require(cursor <= region.size() && frame <= region.size() - cursor);
            w::FrameMeta meta{};
            require(w::inspect_frame(region.subspan(cursor, frame), static_cast<std::uint32_t>(i), meta) ==
                        w::Status::ok &&
                    meta.ordinal == i && meta.body == body && meta.arm == arm && meta.digest == value.logical[i]);
            const auto payload = region.subspan(cursor + w::kHeader, body);
            if (i == 0U)
                firstPayload = payload;
            else
                require(std::ranges::equal(payload, firstPayload));
            cursor += frame;
        }
        require(cursor == g.used);
    }
}
// This private, fixed-zero CLI alone may reuse a real decoded 64 KiB
// byte array. A callback accepts only the entire identical payload and
// exact arm; the ordinary Reader still inspects, hashes and reads each
// ordinal independently. No variable input, general codec cache or full
// per-slot fresh-decoder claim. The active stack object is serialized.
struct ZeroCache {
    View payload;
    std::uint32_t arm{};
    std::array<Byte, w::kBlock> decoded{};
    std::size_t uses{};
};
thread_local ZeroCache* zero_cache = nullptr;
class ActiveZeroCache {
  public:
    explicit ActiveZeroCache(ZeroCache& cache) {
        require(zero_cache == nullptr);
        zero_cache = &cache;
    }
    ActiveZeroCache(const ActiveZeroCache&) = delete;
    ActiveZeroCache& operator=(const ActiveZeroCache&) = delete;
    ~ActiveZeroCache() {
        zero_cache = nullptr;
    }
};
bool cached_zero(std::uint32_t arm, View body, std::span<Byte, w::kBlock> output) noexcept {
    if (zero_cache == nullptr)
        return false;
    auto& cache = *zero_cache;
    if (arm == 0U || arm != cache.arm || cache.uses >= 2U * w::kMaxSlots || body.size() != cache.payload.size() ||
        body.empty() || w::detail::overlap(body, View{output}) || w::detail::overlap(cache.payload, View{output}) ||
        w::detail::overlap(View{cache.decoded}, View{output}) || !std::ranges::equal(body, cache.payload))
        return false;
    std::ranges::copy(cache.decoded, output.begin());
    ++cache.uses;
    return true;
}
void cache_controls() {
    const std::array<Byte, 2U> body{Byte{1U}, Byte{2U}}, wrong{Byte{1U}, Byte{3U}};
    ZeroCache cache{body, 1U};
    std::array<Byte, w::kBlock> output{};
    std::ranges::fill(output, Byte{0x7fU});
    const auto untouched = output;
    require(!cached_zero(1U, body, output) && output == untouched);
    {
        const ActiveZeroCache active{cache};
        bool nestedRefused = false;
        try {
            const ActiveZeroCache nested{cache};
        } catch (const std::runtime_error&) {
            nestedRefused = true;
        }
        require(nestedRefused && zero_cache == &cache);
        require(!cached_zero(0U, body, output) && !cached_zero(2U, body, output) && !cached_zero(1U, wrong, output) &&
                !cached_zero(1U, View{body}.first(1U), output) && !cached_zero(1U, body, cache.decoded) &&
                output == untouched && cache.uses == 0U);
        require(cached_zero(1U, body, output) && output == cache.decoded && cached_zero(1U, body, output) &&
                cache.uses == 2U);
        cache.uses = 2U * w::kMaxSlots;
        require(!cached_zero(1U, body, output) && cache.uses == 2U * w::kMaxSlots);
    }
    require(zero_cache == nullptr && !cached_zero(1U, body, output) && output == cache.decoded);
}
void phase(const char* label) {
    require(std::printf("RAM_A6_ZERO_PHASE phase=%s\n", label) > 0 && std::fflush(stdout) == 0);
}
struct ColdCounts {
    std::size_t real{}, rawFirst{}, cached{}, raw{};
};
void verify_fixed_zero(View region, std::uint32_t arm, std::uint32_t body, std::span<const Digest> logical,
                       w::DecodeFn real, ColdCounts& counts) {
    require(zero_cache == nullptr && logical.size() == w::kMaxSlots && real != nullptr && arm <= 17U && body >= 1U &&
            body <= w::kBlock && (arm == 0U) == (body == w::kBlock));
    const auto directory = w::kMaxSlots * w::kEntry;
    require(directory <= region.size() && w::kHeader + body <= region.size() - directory);
    const View payload = region.subspan(directory + w::kHeader, body);
    ZeroCache cache{payload, arm};
    std::array<Byte, w::kBlock> expected{};
    p::generate(p::Fixture::zero, 0U, expected);
    if (arm == 0U) {
        require(std::ranges::equal(payload, expected));
        std::ranges::copy(payload, cache.decoded.begin());
        ++counts.rawFirst;
    } else {
        require(real(arm, payload, cache.decoded));
        ++counts.real;
    }
    require(cache.decoded == expected && p::digest(cache.decoded) == logical[0U]);
    {
        const ActiveZeroCache active{cache};
        p::verify_region(region, p::Fixture::zero, logical, cached_zero, nullptr);
        const auto expectedUses = arm == 0U ? 0U : 2U * w::kMaxSlots;
        require(cache.uses == expectedUses);
        counts.cached += cache.uses;
        counts.raw += 2U * w::kMaxSlots - cache.uses;
    }
    require(zero_cache == nullptr && cache.decoded == expected);
}
ColdCounts exact_zero_cold(const p::Prepared& value) {
    require(!value.allCold);
    ColdCounts result{};
    phase("OLD_PRIMARY");
    verify_fixed_zero(value.priorRegion, value.oldArm[0U], value.oldBody[0U], value.logical, p::decode_primary, result);
    phase("OLD_INDEPENDENT");
    verify_fixed_zero(value.priorRegion, value.oldArm[0U], value.oldBody[0U], value.logical, p::decode_independent,
                      result);
    phase("SELECTED_PRIMARY");
    verify_fixed_zero(value.selectedRegion, value.selectedArm[0U], value.selectedBody[0U], value.logical,
                      p::decode_primary, result);
    phase("SELECTED_INDEPENDENT");
    verify_fixed_zero(value.selectedRegion, value.selectedArm[0U], value.selectedBody[0U], value.logical,
                      p::decode_independent, result);
    require(result.real + result.rawFirst == 4U && result.cached == result.real * 2U * w::kMaxSlots &&
            result.raw == result.rawFirst * 2U * w::kMaxSlots && result.cached + result.raw == 8U * w::kMaxSlots &&
            p::digest(value.priorRegion) == value.oldRegion && p::digest(value.selectedRegion) == value.newRegion);
    return result;
}
void build_manifest(const p::Prepared& value, const ColdCounts& cold, Manifest& manifest) {
    manifest.add("A6FULL2 fixture=zero");
    manifest.field("logical", value.price.raw);
    manifest.field("source_sha256", p::hex(value.wholeSource));
    manifest.field("slots", w::kMaxSlots);
    manifest.field("block", w::kBlock);
    manifest.field("page", w::kPage);
    manifest.field("compare_calls", value.compareCalls);
    manifest.end();
    manifest.add("REGION role=old");
    manifest.field("extent", value.priorRegion.size());
    manifest.field("capacity", value.priorRegion.capacity());
    manifest.field("sha256", p::hex(value.oldRegion));
    manifest.end();
    manifest.add("REGION role=selected");
    manifest.field("extent", value.selectedRegion.size());
    manifest.field("capacity", value.selectedRegion.capacity());
    manifest.field("sha256", p::hex(value.newRegion));
    manifest.end();
    manifest.add("PRICE");
    manifest.field("raw", value.price.raw);
    manifest.field("old_complete", value.price.old_complete);
    manifest.field("new_complete", value.price.new_complete);
    manifest.field("old_packed", value.price.old_packed);
    manifest.field("new_packed", value.price.new_packed);
    manifest.field("old_selected", value.price.old_selected);
    manifest.field("selected", value.price.selected);
    manifest.field("old_choice", choice(value.price.old_choice));
    manifest.field("choice", choice(value.price.choice));
    manifest.end();
    for (std::size_t i = 0U; i < w::kMaxSlots; ++i) {
        manifest.add("SLOT");
        manifest.field("ordinal", i);
        manifest.field("logical_sha256", p::hex(value.logical[i]));
        manifest.field("old_arm", value.oldArm[i]);
        manifest.field("old_body", value.oldBody[i]);
        manifest.field("selected_arm", value.selectedArm[i]);
        manifest.field("selected_body", value.selectedBody[i]);
        manifest.end();
    }
    manifest.add("END cold_regions=4 frames=512");
    manifest.field("real_decoder_paths", cold.real);
    manifest.field("raw_first_checks", cold.rawFirst);
    manifest.field("cached_uses", cold.cached);
    manifest.field("raw_reader_uses", cold.raw);
    manifest.add(" verified_slots=2048 fresh_each=NO cache_controls=PASS old_selected_known_close=1 retention=NO "
                 "native=NO device=NO\n");
}
}  // namespace

int main(int argc, char**) {
    try {
        require(argc == 1 && ::getuid() == ::geteuid() && ::getgid() == ::getegid());
        limits();
        Fd dir;
        dir.own(::open(".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        const auto root = observed(dir.get());
        require(S_ISDIR(root.st_mode) && (root.st_mode & 07777U) == 0700U && root.st_uid == ::getuid() &&
                root.st_gid == ::getgid());
        absent(dir.get(), "old.fltrsr");
        absent(dir.get(), "selected.fltrsr");
        absent(dir.get(), "manifest.txt");
        cache_controls();
        phase("PREPARE_START");
        const auto value = p::prepare_unverified_full(p::Fixture::zero);
        phase("PREPARED");
        exact_geometry(value);
        phase("GEOMETRY_EQUAL");
        const auto cold = exact_zero_cold(value);
        phase("READBACK_COMPLETE");
        Manifest manifest;
        build_manifest(value, cold, manifest);
        require(!manifest.bytes().empty() && manifest.bytes().size() <= manifest_cap);
        const auto manifestDigest = p::hex(p::digest(manifest.bytes()));
        const auto oldFile = write_role(dir.get(), root, "old.fltrsr", value.priorRegion);
        const auto newFile = write_role(dir.get(), root, "selected.fltrsr", value.selectedRegion);
        require(oldFile.st_ino != newFile.st_ino && same_mark(oldFile, named(dir.get(), "old.fltrsr")) &&
                same_mark(newFile, named(dir.get(), "selected.fltrsr")));
        const auto manifestFile = write_role(dir.get(), root, "manifest.txt", manifest.bytes());
        require(manifestFile.st_ino != oldFile.st_ino && manifestFile.st_ino != newFile.st_ino &&
                same_mark(oldFile, named(dir.get(), "old.fltrsr")) &&
                same_mark(newFile, named(dir.get(), "selected.fltrsr")) &&
                same_mark(manifestFile, named(dir.get(), "manifest.txt")) && ::fsync(dir.get()) == 0 &&
                same_identity(root, observed(dir.get())));
        dir.close_known();
        require(dir.known());
        require(
            std::printf(
                "RAM_A6_ZERO_FULL PASS logical=%zu slots=256 compare_calls=1 "
                "old_complete=%zu selected_complete=%zu old_packed=%zu selected_packed=%zu "
                "old_choice=%.*s choice=%.*s old_selected=%zu selected=%zu capacity_old=%zu "
                "capacity_new=%zu manifest_bytes=%zu manifest_sha256=%s "
                "cold_regions=4 frames=512 real_decoder_paths=%zu raw_first_checks=%zu cached_uses=%zu "
                "raw_reader_uses=%zu "
                "verified_slots=2048 fresh_each=NO cache_controls=PASS role_close=3 dir_close=1 as_virtual=536870912 "
                "cpu_soft=300 cpu_hard=301 retention=NO native=NO device=NO\n",
                value.price.raw, value.price.old_complete, value.price.new_complete, value.price.old_packed,
                value.price.new_packed, static_cast<int>(choice(value.price.old_choice).size()),
                choice(value.price.old_choice).data(), static_cast<int>(choice(value.price.choice).size()),
                choice(value.price.choice).data(), value.price.old_selected, value.price.selected,
                value.priorRegion.capacity(), value.selectedRegion.capacity(), manifest.bytes().size(),
                manifestDigest.c_str(), cold.real, cold.rawFirst, cold.cached, cold.raw) > 0 &&
            std::fflush(stdout) == 0);
        return 0;
    } catch (...) {
        std::fprintf(stderr, "RAM_A6_ZERO_FULL HOLD\n");
        return 2;
    }
}
