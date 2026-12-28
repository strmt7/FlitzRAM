// Original allocation-free inert PE certificate-table and digest-range declaration plan.
// Strict contiguous x64 profile only. No provider, DER, signature, digest or loader.
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace flitz::research::r7c::pe_embedded_range {
using View = std::span<const std::byte>;
inline constexpr std::uint32_t input_cap = 33554432U;
inline constexpr std::uint32_t certificate_cap = 1048576U;
inline constexpr std::uint32_t max_sections = 96U;

enum class Status : std::uint8_t {
    Ok, InputExtent, DosMagic, PeOffset, PeHeader, CoffShape, OptionalShape,
    HeaderGeometry, CertDirectory, SectionRaw, SectionCoff, SectionPartition,
    CertDeclaration, PlanInvariant
};
struct Range {
    std::uint32_t offset{}, extent{};
    friend constexpr bool operator==(const Range&, const Range&) = default;
};
struct Plan {
    std::uint32_t peOffset{}, fileAlignment{}, sizeOfHeaders{}, sectionRows{}, rawRows{};
    std::uint32_t checksumOffset{}, securityDirectoryOffset{}, certificateOffset{}, certificateBytes{}, hashedBytes{};
    std::array<Range, 3U> ranges{};
    friend constexpr bool operator==(const Plan&, const Plan&) = default;
};
struct Work {
    std::uint32_t sectionRows{}, comparisons{}, shifts{}, placements{}, partitionChecks{};
    friend constexpr bool operator==(const Work&, const Work&) = default;
};
struct Result {
    Status status{Status::InputExtent};
    Plan plan{};
    Work work{};
    friend constexpr bool operator==(const Result&, const Result&) = default;
};
namespace detail {
struct Interval {
    std::uint32_t begin{}, end{};
};
[[nodiscard]] constexpr bool contains(std::uint32_t n, std::uint32_t at, std::uint32_t extent) noexcept {
    return at <= n && extent <= n-at;
}
[[nodiscard]] inline std::uint32_t u16(View image, std::uint32_t at) noexcept {
    return std::to_integer<std::uint32_t>(image[at]) |
           (std::to_integer<std::uint32_t>(image[at+1U]) << 8U);
}
[[nodiscard]] inline std::uint32_t u32(View image, std::uint32_t at) noexcept {
    std::uint32_t value{};
    for (std::uint32_t i=0U; i<4U; ++i)
        value |= std::to_integer<std::uint32_t>(image[at+i]) << (8U*i);
    return value;
}
[[nodiscard]] constexpr bool aligned(std::uint32_t value, std::uint32_t alignment) noexcept {
    return alignment != 0U && (value % alignment) == 0U;
}
[[nodiscard]] constexpr Result refuse(Status status) noexcept { return {status, {}, {}}; }
}  // namespace detail

// Caller supplies a valid stable immutable span; no concurrent mutation and no I/O.
// No interpretation of virtual section layout, executable instructions, signature payload or trust.
// An admitted plan is an inert range declaration, not a valid or loadable PE assertion.
[[nodiscard]] inline Result inspect(View image) noexcept {
    using detail::contains;
    using detail::u16;
    using detail::u32;
    using detail::aligned;
    using detail::refuse;
    if (image.size()<64U || image.size()>input_cap)
        return refuse(Status::InputExtent);
    const auto n=static_cast<std::uint32_t>(image.size());
    if (u16(image,0U)!=0x5a4dU)
        return refuse(Status::DosMagic);
    const auto pe=u32(image,60U);
    if (pe<64U || pe>4096U || !aligned(pe,8U))
        return refuse(Status::PeOffset);
    if (!contains(n,pe,24U) || u32(image,pe)!=0x4550U)
        return refuse(Status::PeHeader);
    const auto section_count=u16(image,pe+6U);
    if (u16(image,pe+4U)!=0x8664U || section_count<1U || section_count>max_sections ||
        u16(image,pe+20U)!=240U || (u16(image,pe+22U)&2U)==0U ||
        u32(image,pe+12U)!=0U || u32(image,pe+16U)!=0U)
        return refuse(Status::CoffShape);
    const auto opt=pe+24U;
    if (!contains(n,opt,240U) || u16(image,opt)!=0x20bU || u32(image,opt+108U)!=16U)
        return refuse(Status::OptionalShape);
    const auto alignment=u32(image,opt+36U);
    const auto headers=u32(image,opt+60U);
    const auto table=opt+240U;
    // pe<=4096, fixed headers264, <=96*40 section table; this addition cannot overflow.
    const auto table_bytes=40U*section_count;
    if (alignment<512U || alignment>65536U || (alignment&(alignment-1U))!=0U)
        return refuse(Status::HeaderGeometry);
    const auto end=table+table_bytes;
    const auto rounded=((end+alignment-1U)/alignment)*alignment;
    if (!contains(n,table,table_bytes) || headers!=rounded || headers>1048576U || headers>n)
        return refuse(Status::HeaderGeometry);
    const auto checksum=opt+64U;
    const auto directory=opt+144U;
    const auto certificate=u32(image,directory);
    const auto cert_size=u32(image,directory+4U);
    if (certificate<headers || certificate>n || !aligned(certificate,8U) ||
        cert_size<16U || cert_size>certificate_cap || !aligned(cert_size,8U) ||
        cert_size!=n-certificate)
        return refuse(Status::CertDirectory);

    std::array<detail::Interval,max_sections> sorted{};
    std::uint32_t count=0U;
    Work work{};
    for (std::uint32_t i=0U;i<section_count;++i) {
        const auto row=table+40U*i;
        const auto size=u32(image,row+16U);
        const auto start=u32(image,row+20U);
        ++work.sectionRows;
        if (size==0U) {
            if (start!=0U)
                return refuse(Status::SectionRaw);
        } else if (start<headers || start>certificate || !aligned(start,alignment) ||
                   !aligned(size,alignment) || size>certificate-start) {
            return refuse(Status::SectionRaw);
        }
        if (u32(image,row+24U)!=0U || u32(image,row+28U)!=0U ||
            u16(image,row+32U)!=0U || u16(image,row+34U)!=0U)
            return refuse(Status::SectionCoff);
        if (size==0U)
            continue;
        // At this point raw count cannot exceed already admitted section rows (<96).
        if (count>=max_sections)
            return refuse(Status::PlanInvariant);
        std::uint32_t pos=count;
        while (pos>0U) {
            ++work.comparisons;
            if (sorted[pos-1U].begin<=start)
                break;
            sorted[pos]=sorted[pos-1U];
            --pos;
            ++work.shifts;
        }
        sorted[pos]={start,start+size};
        ++count;
        ++work.placements;
    }
    if (count==0U)
        return refuse(Status::SectionPartition);
    auto cursor=headers;
    for (std::uint32_t i=0U;i<count;++i) {
        ++work.partitionChecks;
        if (sorted[i].begin!=cursor)
            return refuse(Status::SectionPartition);
        cursor=sorted[i].end;
    }
    if (cursor!=certificate)
        return refuse(Status::SectionPartition);
    // Exactly one terminal, quadword-aligned declared entry. Payload remains opaque.
    if (u32(image,certificate)!=cert_size || u16(image,certificate+4U)!=0x200U ||
        u16(image,certificate+6U)!=2U)
        return refuse(Status::CertDeclaration);

    if (checksum==0U || checksum+4U>=directory || directory+8U>=certificate)
        return refuse(Status::PlanInvariant);
    const std::array<Range,3U> ranges{{
        {0U,checksum},
        {checksum+4U,directory-checksum-4U},
        {directory+8U,certificate-directory-8U}
    }};
    std::uint32_t covered=0U;
    for (const auto& range : ranges) {
        if (range.extent==0U || !contains(certificate,range.offset,range.extent) ||
            range.extent>certificate-covered)
            return refuse(Status::PlanInvariant);
        covered+=range.extent;
    }
    if (certificate<12U || covered!=certificate-12U ||
        ranges[0].offset+ranges[0].extent+4U!=ranges[1].offset ||
        ranges[1].offset+ranges[1].extent+8U!=ranges[2].offset ||
        ranges[2].offset+ranges[2].extent!=certificate ||
        work.comparisons>4560U || work.shifts>4560U ||
        work.placements!=count || work.partitionChecks!=count)
        return refuse(Status::PlanInvariant);
    return {Status::Ok, {pe,alignment,headers,section_count,count,checksum,directory,
                        certificate,cert_size,covered,ranges},work};
}
}  // namespace flitz::research::r7c::pe_embedded_range
