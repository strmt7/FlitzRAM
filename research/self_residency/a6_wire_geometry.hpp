// Original A6a research-only outer wire geometry. No codec or OS ownership.
// Borrowed immutable views require caller lifetime/serialization. An admitted
// reader retains no packet copy or per-slot heap index. The caller must retire
// this reader before releasing the corresponding private Region.
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>

namespace flitz::research::self_residency::wire {

using Byte = std::byte;
using View = std::span<const Byte>;
using Mutable = std::span<Byte>;
using Digest = std::array<Byte, 32U>;
constexpr std::size_t kBlock = 65536U;
constexpr std::size_t kHeader = 64U;
constexpr std::size_t kEntry = 16U;
constexpr std::size_t kPage = 4096U;
constexpr std::size_t kMaxSlots = 256U;
constexpr std::size_t kRawMax = kBlock * kMaxSlots;
constexpr std::size_t kRegionMax = kMaxSlots * (kEntry + kHeader + kBlock);
static_assert(kRegionMax == 16797696U && kRegionMax % kPage == 0U);
constexpr std::array<Byte, 8U> kMagic{Byte{'F'}, Byte{'L'}, Byte{'T'}, Byte{'R'},
                                      Byte{'S'}, Byte{'R'}, Byte{'0'}, Byte{'1'}};

enum class Status : std::uint8_t {
    ok,
    alias,
    range,
    geometry,
    frame_extent,
    magic,
    header_crc,
    identity,
    arm,
    body_extent,
    strict_arm,
    body_crc,
    source_digest,
    directory_identity,
    directory_contiguous,
    directory_range,
    final_extent,
    final_padding,
    decoder_missing,
    decoder_failed,
    hash_failed,
    cancelled,
    dirty,
    not_admitted,
    old_unadmitted,
    price_roster,
    price_body
};
enum class Choice : std::uint8_t { raw, old, lc };
struct FrameMeta {
    std::uint32_t ordinal = 0U;
    std::uint32_t arm = 0U;
    std::size_t body = 0U;
    Digest digest{};
    bool operator==(const FrameMeta&) const = default;
};
struct Geometry {
    std::size_t slots = 0U;
    std::size_t used = 0U;
    std::size_t charged = 0U;
    bool operator==(const Geometry&) const = default;
};
struct Price {
    std::size_t raw = 0U, old_complete = 0U, new_complete = 0U;
    std::size_t old_packed = 0U, new_packed = 0U;
    std::size_t old_selected = 0U, selected = 0U;
    Choice old_choice = Choice::raw, choice = Choice::raw;
    bool operator==(const Price&) const = default;
};
// The callbacks are qualified original research functions, not external
// executable/bytecode input. A decoder receives private fixed-size scratch,
// never destination, and must write all 65536 bytes before returning true.
// It must itself enforce the exact canonical underlying frame and own bounded
// lifetime. This geometry does not establish that decoder's allocation cap.
using HashFn = bool (*)(View, Digest&) noexcept;
using DecodeFn = bool (*)(std::uint32_t, View, std::span<Byte, kBlock>) noexcept;
using CancelFn = bool (*)() noexcept;
struct Workspace {
    std::array<Byte, kBlock> cold{};
    std::array<Byte, kBlock> stage{};
};
static_assert(sizeof(Workspace) == 2U * kBlock);

namespace detail {
template <class A, std::size_t X, class B, std::size_t Y> bool overlap(std::span<A, X> a, std::span<B, Y> b) noexcept {
    if (a.empty() || b.empty())
        return false;
    const auto less = std::less<const void*>{};
    return less(a.data(), b.data() + b.size()) && less(b.data(), a.data() + a.size());
}
template <class T> View object(const T& t) noexcept {
    return std::as_bytes(std::span<const T, 1U>{std::addressof(t), 1U});
}
inline bool slots_ok(std::size_t n) noexcept {
    return n == 1U || n == 2U || n == 8U || n == kMaxSlots;
}
inline bool cancelled(CancelFn fn) noexcept {
    return fn != nullptr && fn();
}
inline std::size_t rounded(std::size_t n) noexcept {
    return ((n + kPage - 1U) / kPage) * kPage;
}
// Only called after fixed header/directory extent checks.
inline std::uint32_t get(View b, std::size_t p) noexcept {
    std::uint32_t value = 0U;
    for (unsigned j = 0U; j < 4U; ++j)
        value |= std::to_integer<std::uint32_t>(b[p + j]) << (8U * j);
    return value;
}
inline void put(Mutable b, std::size_t p, std::uint32_t v) noexcept {
    for (unsigned j = 0U; j < 4U; ++j)
        b[p + j] = static_cast<Byte>((v >> (8U * j)) & 255U);
}
inline std::uint32_t crc(View b) noexcept {
    std::uint32_t c = 0xffffffffU;
    for (auto v : b) {
        c ^= std::to_integer<std::uint32_t>(v);
        for (unsigned bit = 0U; bit < 8U; ++bit)
            c = (c >> 1U) ^ ((c & 1U) ? 0x82f63b78U : 0U);
    }
    return c ^ 0xffffffffU;
}
inline Status frame(View b, std::uint32_t slot, FrameMeta& out) noexcept {
    if (b.size() < kHeader + 1U || b.size() > kHeader + kBlock)
        return Status::frame_extent;
    if (!std::ranges::equal(b.first(kMagic.size()), kMagic))
        return Status::magic;
    if (get(b, 60U) != crc(b.first(60U)))
        return Status::header_crc;
    if (get(b, 8U) != kBlock || slot >= kMaxSlots || get(b, 20U) != slot)
        return Status::identity;
    const auto arm = get(b, 16U);
    if (arm > 17U)
        return Status::arm;
    const std::size_t body = get(b, 12U);
    if (body == 0U || body > kBlock || b.size() - kHeader != body)
        return Status::body_extent;
    if ((arm == 0U) != (body == kBlock))
        return Status::strict_arm;
    if (get(b, 56U) != crc(b.subspan(kHeader)))
        return Status::body_crc;
    FrameMeta found{};
    found.ordinal = slot;
    found.arm = arm;
    found.body = body;
    std::ranges::copy(b.subspan(24U, found.digest.size()), found.digest.begin());
    out = found;
    return Status::ok;
}
struct Range {
    std::size_t offset = 0U, extent = 0U;
};
struct Directory {
    std::array<Range, kMaxSlots> rows{};
    Geometry shape{};
};
inline Status directory(View region, std::size_t slots, Directory& out, bool frame_metadata = false) noexcept {
    if (!slots_ok(slots))
        return Status::range;
    const auto minimal = slots * (kEntry + kHeader + 1U);
    const auto maximal = slots * (kEntry + kHeader + kBlock);
    if (region.size() < minimal || region.size() > rounded(maximal) || region.size() % kPage != 0U)
        return Status::geometry;
    Directory found{};
    std::size_t p = slots * kEntry;
    for (std::size_t i = 0U; i < slots; ++i) {
        const auto at = i * kEntry;
        const std::size_t offset = get(region, at), extent = get(region, at + 4U);
        if (get(region, at + 8U) != i || get(region, at + 12U) != 1U)
            return Status::directory_identity;
        if (offset != p)
            return Status::directory_contiguous;
        if (extent < kHeader + 1U || extent > kHeader + kBlock || offset > region.size() ||
            extent > region.size() - offset)
            return Status::directory_range;
        if (frame_metadata) {
            FrameMeta meta{};
            const auto status = frame(region.subspan(offset, extent), static_cast<std::uint32_t>(i), meta);
            if (status != Status::ok)
                return status;
        }
        found.rows[i] = {offset, extent};
        p += extent;
    }
    if (region.size() != rounded(p))
        return Status::final_extent;
    for (auto b : region.subspan(p))
        if (b != Byte{0})
            return Status::final_padding;
    found.shape = {slots, p, region.size()};
    out = found;
    return Status::ok;
}
inline View row(View region, Range r) noexcept {
    return region.subspan(r.offset, r.extent);
}
inline Status cold(View packet, std::uint32_t slot, const Digest& expected, HashFn hash, DecodeFn decode,
                   CancelFn cancel, Workspace& workspace) noexcept {
    if (cancelled(cancel))
        return Status::cancelled;
    FrameMeta meta{};
    auto status = frame(packet, slot, meta);
    if (status != Status::ok)
        return status;
    if (meta.digest != expected)
        return Status::source_digest;
    const auto body = packet.subspan(kHeader);
    if (meta.arm == 0U) {
        std::ranges::copy(body, workspace.cold.begin());
    } else {
        if (decode == nullptr)
            return Status::decoder_missing;
        // A failing or partially writing decoder never sees the caller output.
        workspace.cold.fill(Byte{0});
        if (!decode(meta.arm, body, workspace.cold))
            return Status::decoder_failed;
    }
    Digest actual{};
    if (hash == nullptr || !hash(workspace.cold, actual))
        return Status::hash_failed;
    if (actual != meta.digest)
        return Status::source_digest;
    return cancelled(cancel) ? Status::cancelled : Status::ok;
}
}  // namespace detail

inline std::uint32_t crc32c(View data) noexcept {
    return detail::crc(data);
}

// Metadata-only. A compressed arm is not cold-admitted by this operation.
inline Status inspect_frame(View packet, std::uint32_t slot, FrameMeta& result) noexcept {
    if (detail::overlap(packet, detail::object(result)))
        return Status::alias;
    return detail::frame(packet, slot, result);
}
// Metadata-only full directory/frame/CRC validation. Source digests are not
// decoded here; an inert compressed arm may pass only this method.
inline Status inspect_region(View region, std::size_t slots, Geometry& result) noexcept {
    if (detail::overlap(region, detail::object(result)))
        return Status::alias;
    detail::Directory dir{};
    const auto status = detail::directory(region, slots, dir, true);
    if (status != Status::ok)
        return status;
    result = dir.shape;
    return Status::ok;
}
// Exact raw frame writer into already allocated independent storage. This is
// the only body-producing routine in this geometry-only source.
inline Status raw_frame(View source, std::uint32_t slot, HashFn hash, Mutable output,
                        CancelFn cancel = nullptr) noexcept {
    if (source.size() != kBlock || output.size() != kBlock + kHeader || slot >= kMaxSlots)
        return Status::range;
    if (detail::overlap(source, output))
        return Status::alias;
    if (detail::cancelled(cancel))
        return Status::cancelled;
    Digest digest{};
    if (hash == nullptr || !hash(source, digest))
        return Status::hash_failed;
    std::array<Byte, kHeader> hdr{};
    std::ranges::copy(kMagic, hdr.begin());
    detail::put(hdr, 8U, static_cast<std::uint32_t>(kBlock));
    detail::put(hdr, 12U, static_cast<std::uint32_t>(kBlock));
    detail::put(hdr, 16U, 0U);
    detail::put(hdr, 20U, slot);
    std::ranges::copy(digest, hdr.begin() + 24);
    detail::put(hdr, 56U, detail::crc(source));
    detail::put(hdr, 60U, detail::crc(View{hdr}.first(60U)));
    if (detail::cancelled(cancel))
        return Status::cancelled;
    std::ranges::copy(hdr, output.begin());
    std::ranges::copy(source, output.subspan(kHeader).begin());
    return Status::ok;
}
// Count-only geometry; old_verified is a caller prerequisite, not proof of
// an old codec. Ties keep the exact predecessor choice, never rescue an old
// failure. No emitted compressed body or native counter is inferred.
inline Status strict_price(std::size_t slots, std::span<const std::uint32_t> old, std::span<const std::uint32_t> next,
                           bool old_verified, Price& result) noexcept {
    if (!old_verified)
        return Status::old_unadmitted;
    if (!detail::slots_ok(slots) || old.size() != slots || next.size() != slots)
        return Status::price_roster;
    if (detail::overlap(old, detail::object(result)) || detail::overlap(next, detail::object(result)))
        return Status::alias;
    Price p{};
    p.raw = slots * kBlock;
    for (std::size_t i = 0U; i < slots; ++i) {
        if (old[i] == 0U || old[i] > kBlock || next[i] == 0U || next[i] > old[i])
            return Status::price_body;
        p.old_complete += kHeader + old[i];
        p.new_complete += kHeader + next[i];
    }
    p.old_packed = detail::rounded(slots * kEntry + p.old_complete);
    p.new_packed = detail::rounded(slots * kEntry + p.new_complete);
    p.old_choice = p.old_packed < p.raw ? Choice::old : Choice::raw;
    p.old_selected = std::min(p.raw, p.old_packed);
    p.choice = p.new_packed < p.old_selected ? Choice::lc : p.old_choice;
    p.selected = p.choice == Choice::lc ? p.new_packed : p.old_selected;
    result = p;
    return Status::ok;
}

// Single owner, borrowed immutable Region and expected source digest roster.
// Admission verifies ALL slots cold. Reads still recheck the complete
// directory geometry and cold-decode each touched slot. The caller must keep
// both borrowed spans immutable and alive; no arbitrary concurrent mutation,
// source alias, native handle, process-memory or authentication claim.
class Reader {
  public:
    Reader() noexcept = default;
    Reader(const Reader&) = delete;
    Reader& operator=(const Reader&) = delete;
    Reader(Reader&&) = delete;
    Reader& operator=(Reader&&) = delete;

    [[nodiscard]] bool admitted() const noexcept {
        return !region_.empty();
    }
    void retire() noexcept {
        region_ = {};
        expected_ = {};
        hash_ = nullptr;
        decode_ = nullptr;
    }

    Status admit(View region, std::size_t slots, std::span<const Digest> expected, HashFn hash, DecodeFn decode,
                 Workspace& work, CancelFn cancel = nullptr) noexcept {
        if (admitted())
            return Status::dirty;
        if (!detail::slots_ok(slots) || expected.size() != slots || hash == nullptr)
            return Status::range;
        if (detail::overlap(region, expected) || detail::overlap(region, detail::object(work)) ||
            detail::overlap(region, detail::object(*this)) || detail::overlap(expected, detail::object(work)) ||
            detail::overlap(expected, detail::object(*this)) ||
            detail::overlap(detail::object(work), detail::object(*this)))
            return Status::alias;
        if (detail::cancelled(cancel))
            return Status::cancelled;
        detail::Directory dir{};
        auto status = detail::directory(region, slots, dir);
        if (status != Status::ok)
            return status;
        for (std::size_t i = 0U; i < slots; ++i) {
            status = detail::cold(detail::row(region, dir.rows[i]), static_cast<std::uint32_t>(i), expected[i], hash,
                                  decode, cancel, work);
            if (status != Status::ok)
                return status;
        }
        if (detail::cancelled(cancel))
            return Status::cancelled;
        region_ = region;
        expected_ = expected;
        hash_ = hash;
        decode_ = decode;
        return Status::ok;
    }

    Status read(std::size_t offset, Mutable destination, Workspace& work, CancelFn cancel = nullptr) const noexcept {
        if (!admitted())
            return Status::not_admitted;
        const auto logical = expected_.size() * kBlock;
        if (destination.empty() || destination.size() > kBlock || offset > logical ||
            destination.size() > logical - offset)
            return Status::range;
        if (detail::overlap(destination, region_) || detail::overlap(destination, expected_) ||
            detail::overlap(destination, detail::object(work)) || detail::overlap(destination, detail::object(*this)) ||
            detail::overlap(region_, detail::object(work)) || detail::overlap(expected_, detail::object(work)) ||
            detail::overlap(detail::object(work), detail::object(*this)))
            return Status::alias;
        if (detail::cancelled(cancel))
            return Status::cancelled;
        detail::Directory dir{};
        auto status = detail::directory(region_, expected_.size(), dir);
        if (status != Status::ok)
            return status;
        std::size_t done = 0U;
        while (done != destination.size()) {
            const auto x = offset + done, slot = x / kBlock, inside = x % kBlock;
            const auto count = std::min(destination.size() - done, kBlock - inside);
            status = detail::cold(detail::row(region_, dir.rows[slot]), static_cast<std::uint32_t>(slot),
                                  expected_[slot], hash_, decode_, cancel, work);
            if (status != Status::ok)
                return status;
            std::ranges::copy(View{work.cold}.subspan(inside, count), Mutable{work.stage}.subspan(done, count).begin());
            done += count;
        }
        if (detail::cancelled(cancel))
            return Status::cancelled;
        std::ranges::copy(View{work.stage}.first(done), destination.begin());
        return Status::ok;
    }

  private:
    View region_{};
    std::span<const Digest> expected_{};
    HashFn hash_ = nullptr;
    DecodeFn decode_ = nullptr;
};

}  // namespace flitz::research::self_residency::wire
