// Original conservative fixed-three PE export declaration metadata only.
// No loaded module, function pointer, signature, provider or code validation.
#pragma once
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace flitz::research::wintrust_export_decl {
using View = std::span<const std::byte>;
inline constexpr std::size_t maximum_image = 4U * 1024U * 1024U;
inline constexpr std::size_t maximum_sections = 32U;
inline constexpr std::uint32_t maximum_entries = 4096U;
inline constexpr std::size_t maximum_name_bytes = 128U;
inline constexpr std::size_t named_workspace = 8192U;
enum class Status : std::uint8_t {
    extent, dos, pe, coff, optional, alignment, section_table, section_raw,
    section_virtual, section_alias, export_extent, export_header, counts,
    table_extent, table_alias, module_name, name_shape, name_order,
    name_ordinal, named_hole, missing, selected_forwarder, selected_target,
    selected_alias, selected_name_alias, ok
};
struct Role {
    std::uint32_t index{}, ordinal{}, rva{};
    bool operator==(const Role&) const noexcept = default;
};
struct Result {
    Status status{Status::extent};
    std::uint32_t functions{}, names{}, base{};
    std::array<Role, 3U> selected{};
    bool operator==(const Result&) const noexcept = default;
};
namespace detail {
inline constexpr std::array<std::string_view, 3U> fixed_names{
    "WinVerifyTrustEx", "WTHelperProvDataFromStateData",
    "WTHelperGetProvSignerFromChain"};
struct Range {
    std::size_t first{}, last{};
};
struct Section {
    std::uint64_t first{}, backed_end{}, mapped_end{};
    std::size_t raw{}, raw_size{};
    std::uint32_t flags{};
};
struct Mapping {
    bool found{};
    std::size_t offset{}, available{};
    std::uint32_t flags{};
};
struct Name {
    bool valid{};
    Range range{};
};
struct Pick {
    bool present{};
    std::size_t name_index{};
    std::uint32_t index{}, rva{};
    Range spelling{};
};
using Sections = std::array<Section, maximum_sections>;
static_assert(sizeof(Sections) + sizeof(std::array<Pick, 3U>) +
              sizeof(std::array<Range, 5U>) + sizeof(Result) + 4096U <= named_workspace);
static_assert(maximum_sections * (maximum_sections - 1U) / 2U == 496U);
static_assert(2U * maximum_entries * maximum_name_bytes == 1048576U);
static_assert(3U * maximum_entries == 12288U);

// These reads occur only after a containing fixed or mapped extent was admitted.
[[nodiscard]] inline std::uint32_t octet(View bytes, std::size_t at) noexcept {
    return std::to_integer<std::uint32_t>(bytes[at]);
}
[[nodiscard]] inline std::uint32_t le16(View bytes, std::size_t at) noexcept {
    return octet(bytes, at) | (octet(bytes, at + 1U) << 8U);
}
[[nodiscard]] inline std::uint32_t le32(View bytes, std::size_t at) noexcept {
    return le16(bytes, at) | (le16(bytes, at + 2U) << 16U);
}
[[nodiscard]] inline bool power_two(std::uint32_t n) noexcept {
    return n != 0U && (n & (n - 1U)) == 0U;
}
[[nodiscard]] inline std::uint64_t round_up(std::uint64_t n, std::uint32_t a) noexcept {
    return (n + a - 1U) / a * a;
}
[[nodiscard]] inline bool overlaps(Range a, Range b) noexcept {
    return a.first < b.last && b.first < a.last;
}
[[nodiscard]] inline bool virtual_overlap(const Section& a, const Section& b) noexcept {
    return a.first < b.mapped_end && b.first < a.mapped_end;
}
[[nodiscard]] inline Mapping map(std::span<const Section> sections, std::uint64_t rva,
                                 std::size_t extent) noexcept {
    Mapping result{};
    if (extent == 0U) return result;
    for (const auto& s : sections) {
        if (rva < s.first || rva >= s.backed_end ||
            extent > s.backed_end - rva) continue;
        if (result.found) return {};
        result = {true, s.raw + static_cast<std::size_t>(rva - s.first),
                  static_cast<std::size_t>(s.backed_end - rva), s.flags};
    }
    return result;
}
[[nodiscard]] inline Name name(View bytes, std::span<const Section> sections,
                               std::uint32_t rva, std::span<const Range> excluded) noexcept {
    const auto m = map(sections, rva, 1U);
    if (!m.found) return {};
    const auto extent = (std::min)(maximum_name_bytes, m.available);
    for (std::size_t i = 0U; i < extent; ++i) {
        const auto value = octet(bytes, m.offset + i);
        if (value == 0U) {
            if (i == 0U) return {};
            const Range text{m.offset, m.offset + i + 1U};
            for (const auto r : excluded)
                if (overlaps(text, r)) return {};
            return {true, text};
        }
        if (value < 0x20U || value > 0x7eU) return {};
    }
    return {};
}
[[nodiscard]] inline bool lexical_less(View bytes, Range a, Range b) noexcept {
    const auto n = a.last - a.first - 1U;
    const auto m = b.last - b.first - 1U;
    for (std::size_t i = 0U; i < (std::min)(n, m); ++i) {
        const auto x = octet(bytes, a.first + i);
        const auto y = octet(bytes, b.first + i);
        if (x != y) return x < y;
    }
    return n < m;
}
[[nodiscard]] inline bool equal_name(View bytes, Range range, std::string_view expected) noexcept {
    if (range.last - range.first - 1U != expected.size()) return false;
    for (std::size_t i = 0U; i < expected.size(); ++i)
        if (octet(bytes, range.first + i) != static_cast<unsigned char>(expected[i])) return false;
    return true;
}
} // namespace detail

// Stable complete borrowed image only; no allocation or external action.
// Every refusal has zero public fields except the closed status.
[[nodiscard]] inline Result inspect(View bytes) noexcept {
    using namespace detail;
    if (bytes.size() < 512U || bytes.size() > maximum_image) return {Status::extent};
    if (le16(bytes, 0U) != 0x5a4dU) return {Status::dos};
    const auto pe = static_cast<std::size_t>(le32(bytes, 60U));
    if (pe < 64U || pe > 1048576U || pe > bytes.size() - 24U) return {Status::dos};
    if (le32(bytes, pe) != 0x4550U) return {Status::pe};
    const auto count = static_cast<std::size_t>(le16(bytes, pe + 6U));
    const auto optional_extent = static_cast<std::size_t>(le16(bytes, pe + 20U));
    if (le16(bytes, pe + 4U) != 0x8664U || count == 0U || count > maximum_sections ||
        (le16(bytes, pe + 22U) & 0x2002U) != 0x2002U) return {Status::coff};
    const auto optional = pe + 24U;
    if (optional_extent < 120U || optional_extent > 4096U ||
        optional_extent > bytes.size() - optional || le16(bytes, optional) != 0x20bU)
        return {Status::optional};
    const auto directories = le32(bytes, optional + 108U);
    if (directories == 0U || directories > 16U || 112U + 8U * directories > optional_extent)
        return {Status::optional};
    const auto section_alignment = le32(bytes, optional + 32U);
    const auto file_alignment = le32(bytes, optional + 36U);
    const auto image_extent = le32(bytes, optional + 56U);
    const auto header_extent = static_cast<std::size_t>(le32(bytes, optional + 60U));
    if (!power_two(file_alignment) || file_alignment < 512U || file_alignment > 65536U ||
        !power_two(section_alignment) || section_alignment < 4096U ||
        section_alignment > 1048576U || section_alignment < file_alignment ||
        image_extent < section_alignment || image_extent % section_alignment != 0U ||
        header_extent < file_alignment || header_extent % file_alignment != 0U)
        return {Status::alignment};
    const auto section_table = optional + optional_extent;
    if (header_extent > bytes.size() || header_extent > image_extent ||
        section_table > header_extent || 40U * count > header_extent - section_table)
        return {Status::section_table};
    Sections all{};
    const auto first_section = round_up(header_extent, section_alignment);
    for (std::size_t i = 0U; i < count; ++i) {
        const auto at = section_table + i * 40U;
        const auto vsize = le32(bytes, at + 8U);
        const auto rva = le32(bytes, at + 12U);
        const auto raw_size = static_cast<std::size_t>(le32(bytes, at + 16U));
        const auto raw = static_cast<std::size_t>(le32(bytes, at + 20U));
        if (raw_size == 0U) {
            if (raw != 0U) return {Status::section_raw};
        } else if (raw < header_extent || raw % file_alignment != 0U ||
                   raw_size % file_alignment != 0U || raw > bytes.size() ||
                   raw_size > bytes.size() - raw) return {Status::section_raw};
        if (vsize == 0U || rva < first_section || rva % section_alignment != 0U)
            return {Status::section_virtual};
        const auto mapped_end = static_cast<std::uint64_t>(rva) +
            round_up((std::max)(static_cast<std::uint64_t>(vsize),
                                static_cast<std::uint64_t>(raw_size)), section_alignment);
        if (mapped_end > image_extent) return {Status::section_virtual};
        const auto backed_end = static_cast<std::uint64_t>(rva) +
            (std::min)(static_cast<std::uint64_t>(vsize), static_cast<std::uint64_t>(raw_size));
        all[i] = {rva, backed_end, mapped_end, raw, raw_size, le32(bytes, at + 36U)};
    }
    const auto sections = std::span<const Section>{all}.first(count);
    for (std::size_t i = 0U; i < count; ++i)
        for (std::size_t j = 0U; j < i; ++j) {
            const auto& a = all[i];
            const auto& b = all[j];
            if (virtual_overlap(a, b) ||
                (a.raw_size != 0U && b.raw_size != 0U &&
                 overlaps({a.raw, a.raw + a.raw_size}, {b.raw, b.raw + b.raw_size})))
                return {Status::section_alias};
        }
    const auto export_rva = le32(bytes, optional + 112U);
    const auto export_size = static_cast<std::size_t>(le32(bytes, optional + 116U));
    if (export_rva == 0U || export_rva % 4U != 0U || export_size < 40U ||
        export_size > 1048576U) return {Status::export_extent};
    const auto directory = map(sections, export_rva, export_size);
    if (!directory.found) return {Status::export_extent};
    const auto at = directory.offset;
    const auto module_rva = le32(bytes, at + 12U);
    if (le32(bytes, at) != 0U || module_rva == 0U) return {Status::export_header};
    const auto base = le32(bytes, at + 16U);
    const auto functions = le32(bytes, at + 20U);
    const auto names = le32(bytes, at + 24U);
    if (functions == 0U || functions > maximum_entries || names < 3U ||
        names > maximum_entries || static_cast<std::uint64_t>(base) + functions - 1U > 0xffffffffULL)
        return {Status::counts};
    const auto eat_rva = le32(bytes, at + 28U);
    const auto pointers_rva = le32(bytes, at + 32U);
    const auto ordinals_rva = le32(bytes, at + 36U);
    if (eat_rva % 4U != 0U || pointers_rva % 4U != 0U || ordinals_rva % 2U != 0U)
        return {Status::table_extent};
    const auto eat = map(sections, eat_rva, 4U * functions);
    const auto pointers = map(sections, pointers_rva, 4U * names);
    const auto ordinals = map(sections, ordinals_rva, 2U * names);
    if (!eat.found || !pointers.found || !ordinals.found) return {Status::table_extent};
    std::array<Range, 5U> structural{{
        {at, at + 40U}, {eat.offset, eat.offset + 4U * functions},
        {pointers.offset, pointers.offset + 4U * names},
        {ordinals.offset, ordinals.offset + 2U * names}, {}}};
    for (std::size_t i = 0U; i < 4U; ++i)
        for (std::size_t j = 0U; j < i; ++j)
            if (overlaps(structural[i], structural[j])) return {Status::table_alias};
    const auto dll = name(bytes, sections, module_rva,
                          std::span<const Range>{structural}.first(4U));
    if (!dll.valid) return {Status::module_name};
    structural[4U] = dll.range;
    std::array<Pick, 3U> selected{};
    Range prior{};
    for (std::size_t i = 0U; i < names; ++i) {
        const auto text = name(bytes, sections, le32(bytes, pointers.offset + 4U * i), structural);
        if (!text.valid) return {Status::name_shape};
        if (i != 0U && !lexical_less(bytes, prior, text.range)) return {Status::name_order};
        prior = text.range;
        const auto index = le16(bytes, ordinals.offset + 2U * i);
        if (index >= functions) return {Status::name_ordinal};
        const auto target = le32(bytes, eat.offset + 4U * index);
        if (target == 0U) return {Status::named_hole};
        for (std::size_t j = 0U; j < fixed_names.size(); ++j)
            if (equal_name(bytes, text.range, fixed_names[j]))
                selected[j] = {true, i, index, target, text.range};
    }
    for (const auto& item : selected)
        if (!item.present) return {Status::missing};
    const auto export_end = static_cast<std::uint64_t>(export_rva) + export_size;
    for (const auto& item : selected) {
        if (item.rva >= export_rva && item.rva < export_end) return {Status::selected_forwarder};
        const auto declared = map(sections, item.rva, 1U);
        if (!declared.found || (declared.flags & 0x20000020U) != 0x20000020U)
            return {Status::selected_target};
    }
    for (std::size_t i = 0U; i < selected.size(); ++i)
        for (std::size_t j = 0U; j < i; ++j)
            if (selected[i].index == selected[j].index || selected[i].rva == selected[j].rva)
                return {Status::selected_alias};
    for (const auto& item : selected) {
        std::size_t rva_count = 0U, ordinal_count = 0U;
        for (std::size_t i = 0U; i < functions; ++i)
            if (le32(bytes, eat.offset + 4U * i) == item.rva) ++rva_count;
        if (rva_count != 1U) return {Status::selected_alias};
        for (std::size_t i = 0U; i < names; ++i)
            if (le16(bytes, ordinals.offset + 2U * i) == item.index) ++ordinal_count;
        if (ordinal_count != 1U) return {Status::selected_alias};
    }
    for (std::size_t i = 0U; i < names; ++i) {
        const auto text = name(bytes, sections, le32(bytes, pointers.offset + 4U * i), structural);
        if (!text.valid) return {Status::name_shape};
        for (const auto& item : selected)
            if (item.name_index != i && overlaps(item.spelling, text.range))
                return {Status::selected_name_alias};
    }
    Result result{Status::ok, functions, names, base, {}};
    for (std::size_t i = 0U; i < result.selected.size(); ++i)
        result.selected[i] = {selected[i].index, base + selected[i].index, selected[i].rva};
    return result;
}
} // namespace flitz::research::wintrust_export_decl
