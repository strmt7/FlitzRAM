// Optional owning encoder witness. This file is separate from the restore-only
// Windows qualification and requires an independently approved compiler/run scope.
#include "owned_adaptive_page.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <memory>
#include <new>
#include <string_view>
#include <type_traits>
#include <utility>

namespace {
namespace ap = flitzram::experimental::adaptive_page;
using ap::Octet;
using Page = std::array<Octet, ap::page_bytes>;
using Limits = std::numeric_limits<std::size_t>;

constexpr std::array<Octet, 268> golden_identity_pooled{142, 6, 169, 1, 87, 53, 128, 5, 252, 0, 47, 224, 135, 107, 11, 91, 88, 114, 90, 196, 78, 214, 40, 86, 177, 113, 181, 141, 5, 172, 115, 237, 99, 253, 107, 34, 219, 89, 46, 90, 202, 46, 214, 87, 86, 178, 233, 181, 152, 197, 172, 209, 237, 102, 237, 107, 58, 91, 89, 234, 90, 208, 14, 214, 134, 86, 180, 97, 181, 164, 133, 173, 47, 237, 105, 221, 107, 81, 219, 90, 166, 90, 213, 238, 214, 181, 86, 181, 217, 181, 176, 69, 173, 141, 237, 108, 205, 107, 105, 91, 91, 98, 90, 219, 206, 214, 228, 86, 183, 81, 181, 188, 5, 173, 235, 237, 111, 189, 107, 128, 219, 92, 30, 90, 225, 174, 215, 19, 86, 184, 201, 181, 199, 197, 174, 73, 237, 114, 173, 107, 152, 91, 92, 218, 90, 231, 142, 215, 66, 86, 186, 65, 181, 211, 133, 174, 167, 237, 117, 157, 107, 175, 219, 93, 150, 90, 237, 110, 215, 113, 86, 187, 185, 181, 223, 69, 175, 5, 237, 120, 141, 107, 199, 91, 94, 82, 90, 243, 78, 215, 160, 86, 189, 49, 181, 235, 5, 175, 99, 235, 251, 125, 191, 173, 239, 235, 123, 242, 223, 255, 255, 255, 255, 96, 144, 178, 57, 13, 6, 80, 63, 241, 95, 79, 10, 230, 213, 197, 16, 41, 183, 105, 59, 11, 252, 132, 82, 160, 97, 104, 102, 174, 82, 189, 145, 129, 164, 62, 31, 152, 237, 37, 113, 195, 121, 203, 234, 61, 91, 200, 97, 219, 206, 153, 0, 0, 0, 0};
constexpr std::array<Octet, 589> golden_second_delta_causal{64, 17, 6, 1, 58, 0, 12, 40, 128, 9, 16, 10, 152, 8, 141, 16, 7, 36, 1, 113, 2, 169, 129, 108, 64, 218, 32, 115, 48, 64, 181, 129, 21, 252, 8, 162, 21, 17, 11, 200, 134, 28, 67, 26, 97, 155, 127, 8, 8, 136, 52, 68, 106, 34, 67, 17, 36, 152, 149, 223, 195, 122, 34, 201, 17, 120, 136, 191, 196, 96, 166, 49, 55, 241, 60, 136, 225, 68, 117, 162, 59, 177, 30, 9, 143, 61, 252, 102, 162, 68, 17, 35, 72, 145, 220, 72, 250, 100, 139, 127, 31, 136, 147, 244, 74, 74, 37, 51, 18, 156, 153, 81, 223, 201, 90, 37, 185, 18, 240, 137, 123, 196, 190, 166, 96, 55, 242, 180, 137, 157, 68, 211, 162, 106, 177, 53, 137, 154, 253, 64, 208, 67, 236, 7, 255, 130, 0, 0, 12, 205, 166, 180, 108, 209, 64, 248, 161, 28, 80, 170, 40, 91, 52, 52, 181, 160, 181, 253, 5, 162, 147, 145, 75, 8, 165, 188, 82, 234, 105, 131, 127, 71, 72, 167, 212, 84, 58, 42, 43, 21, 24, 154, 143, 223, 211, 74, 42, 177, 21, 108, 138, 185, 197, 93, 166, 175, 183, 245, 48, 138, 219, 69, 114, 162, 186, 49, 93, 73, 174, 221, 253, 99, 162, 194, 145, 98, 136, 177, 124, 88, 202, 108, 115, 127, 94, 200, 179, 148, 90, 26, 45, 27, 22, 144, 155, 75, 223, 217, 42, 45, 161, 22, 228, 139, 117, 197, 187, 166, 222, 183, 246, 168, 139, 151, 69, 208, 162, 233, 49, 116, 201, 186, 157, 113, 205, 67, 236, 127, 157, 182, 24, 36, 238, 240, 120, 11, 251, 155, 128, 225, 18, 48, 155, 24, 80, 156, 43, 223, 224, 42, 49, 33, 24, 164, 140, 85, 198, 43, 167, 22, 183, 248, 104, 140, 119, 70, 64, 163, 33, 49, 144, 201, 200, 157, 254, 49, 163, 41, 145, 150, 8, 203, 60, 101, 170, 114, 227, 127, 146, 72, 205, 84, 102, 250, 51, 139, 25, 200, 156, 231, 223, 230, 10, 52, 17, 26, 28, 141, 17, 198, 137, 167, 69, 183, 249, 224, 141, 51, 70, 158, 163, 80, 49, 168, 73, 212, 93, 254, 143, 163, 88, 145, 173, 136, 214, 252, 107, 138, 117, 211, 127, 169, 200, 217, 20, 108, 218, 54, 123, 27, 64, 157, 163, 218, 44, 164, 62, 199, 251, 219, 97, 130, 22, 243, 27, 116, 141, 184, 206, 221, 35, 129, 113, 193, 40, 224, 172, 240, 114, 255, 101, 49, 197, 88, 227, 76, 113, 194, 56, 231, 60, 122, 191, 225, 108, 114, 206, 57, 143, 28, 206, 142, 104, 207, 54, 47, 249, 23, 29, 17, 142, 146, 199, 75, 35, 165, 243, 211, 107, 254, 116, 199, 91, 227, 176, 113, 216, 168, 236, 108, 246, 82, 255, 168, 241, 220, 216, 239, 12, 119, 162, 59, 215, 61, 242, 191, 237, 44, 120, 174, 60, 127, 30, 70, 143, 36, 207, 148, 47, 252, 7, 30, 137, 143, 78, 199, 169, 35, 212, 243, 234, 235, 255, 48, 199, 185, 227, 223, 113, 240, 40, 248, 44, 252, 50, 255, 215, 241, 244, 88, 250, 204, 125, 130, 62, 199, 63, 106, 162, 250, 96, 125, 143, 251, 182, 195, 144, 88, 206, 253, 18, 253, 110, 183, 152, 17, 119, 205, 95, 114, 29, 227, 13, 88, 198, 1, 212, 167, 65, 29, 224, 84, 60, 164, 8, 197, 0, 0, 0};
constexpr std::size_t unlimited = (Limits::max)();
constexpr std::array<ap::Transform, 5> transforms{ap::Transform::identity, ap::Transform::lanes4,
    ap::Transform::delta4, ap::Transform::delta4_lanes, ap::Transform::delta2_4_lanes};
constexpr std::array<std::array<std::size_t, 2>, 5> used{{
    {268, 267}, {249, 249}, {248, 248}, {639, 639}, {589, 589}
}};
constexpr std::array<ap::Mode, 2> modes{ap::Mode::pooled, ap::Mode::causal};

Page pattern() noexcept {
    Page out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        const auto j = i % 47;
        out[i] = static_cast<Octet>(i < 3600 ? (j * 61 + 17 + (j / 7) * 11) & 255U :
                                                                   i < 3800 ? 91U : 0U);
    }
    return out;
}
Page noise() noexcept {
    Page out{};
    std::uint32_t x = 0x65a90c19U;
    for (auto& v : out) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        v = static_cast<Octet>(x >> 24);
    }
    return out;
}
bool intact(const ap::OwnedAdaptivePage& record, const Page& expected) noexcept {
    Page work{};
    std::array<Octet, ap::page_bytes + 2> protected_out{};
    protected_out.front() = 0x91; protected_out.back() = 0x37;
    const auto out = ap::Output{protected_out}.subspan(1, ap::page_bytes);
    for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<Octet>(expected[i] ^ 255U);
    return record.copy_page_into(work, out) == ap::Result::restored && protected_out.front() == 0x91 &&
        protected_out.back() == 0x37 && std::equal(out.begin(),out.end(),expected.begin(),expected.end());
}

bool exact_body(const Page& input, ap::EncodeScratch& workspace, ap::Mode mode,
                 ap::Transform transform, ap::View expected) noexcept {
    namespace wr = ap::writer_detail;
    const auto trial = wr::trial(input, mode, ap::detail::shape(transform), ap::page_bytes, workspace);
    if (trial.used != expected.size() || trial.used == 0) return false;
    const auto front = ap::detail::ceil_octets(trial.front_bits), side = ap::detail::ceil_octets(trial.side_bits);
    if (4 + front + side != expected.size() || wr::get16(expected, 0) != trial.front_bits ||
        wr::get16(expected, 2) != trial.side_bits) return false;
    return std::equal(workspace.front.begin(), workspace.front.begin() + static_cast<std::ptrdiff_t>(front),
        expected.begin() + 4, expected.begin() + static_cast<std::ptrdiff_t>(4 + front)) &&
        std::equal(workspace.side.begin(), workspace.side.begin() + static_cast<std::ptrdiff_t>(side),
        expected.begin() + static_cast<std::ptrdiff_t>(4 + front), expected.end());
}

bool charge(const ap::OwnedAdaptivePage& record, std::size_t payload) noexcept {
    const auto k = record.charge();
    return k.payload_bytes == payload && k.object_bytes == sizeof(record) && k.envelope_bytes == 16 &&
        k.stripe_pad == ap::writer_detail::round16(payload) - payload &&
        k.actual_capacity == k.payload_bytes + k.envelope_bytes + k.stripe_pad + k.spare &&
        k.retained() == k.object_bytes + k.actual_capacity;
}

bool positives(ap::EncodeScratch& workspace) noexcept {
    const auto p = pattern();
    if (!exact_body(p, workspace, ap::Mode::pooled, ap::Transform::identity, golden_identity_pooled) ||
        !exact_body(p, workspace, ap::Mode::causal, ap::Transform::delta2_4_lanes,
                    golden_second_delta_causal)) return false;
    ap::OwnedAdaptivePage owner;
    for (std::size_t t = 0; t < transforms.size(); ++t) for (std::size_t m = 0; m < modes.size(); ++m) {
        if (owner.put_below(p, modes[m], transforms[t], workspace, unlimited) != ap::Retain::stored ||
            owner.kind() != (m == 0 ? ap::RecordKind::adaptive_pooled : ap::RecordKind::adaptive_causal) ||
            !charge(owner, used[t][m]) || !intact(owner, p)) return false;
    }
    const auto n = noise();
    if (owner.put_below(n, ap::Mode::pooled, ap::Transform::identity, workspace, unlimited) != ap::Retain::stored ||
        owner.kind() != ap::RecordKind::raw || !charge(owner, 4096) || !intact(owner, n)) return false;
    Page solid{}; solid.fill(182);
    if (owner.put_below(solid, ap::Mode::pooled, ap::Transform::identity, workspace, unlimited) != ap::Retain::stored ||
        owner.kind() != ap::RecordKind::runs || !charge(owner, 34) || !intact(owner, solid)) return false;
    return true;
}

bool owner_holds(ap::EncodeScratch& workspace) noexcept {
    using M = ap::Mode;
    using T = ap::Transform;
    const auto p = pattern(), n = noise();
    ap::OwnedAdaptivePage o;
    if (o.put_below(p, M::pooled, T::identity, workspace, unlimited) != ap::Retain::stored) return false;
    // A dense RAW block would use exactly 16 + 4096 logical bytes. Equality
    // refuses even before actual spare capacity could add more to the charge.
    if (o.put_below(n, M::pooled, T::identity, workspace, sizeof(o) + 16 + 4096) != ap::Retain::quota ||
        o.put_below(n, M::pooled, T::identity, workspace, sizeof(o) + 16) != ap::Retain::quota ||
        o.put_below(ap::View{p}.first(4095), M::pooled, T::identity, workspace, unlimited) != ap::Retain::extent ||
        o.put_below(workspace.transformed, M::pooled, T::identity, workspace, unlimited) != ap::Retain::overlap ||
        o.put_below(n, static_cast<M>(17), T::identity, workspace, unlimited) != ap::Retain::profile ||
        o.put_below(n, M::pooled, static_cast<T>(1), workspace, unlimited) != ap::Retain::profile ||
        !charge(o, 268) || !intact(o, p)) return false;
    ap::OwnedAdaptivePage a{std::move(o)}, b;
    if (o.kind() != ap::RecordKind::empty || !intact(a, p)) return false;
    // The original live source owns no record and can receive another one.
    if (o.put_below(n, M::pooled, T::identity, workspace, unlimited) != ap::Retain::stored ||
        o.kind() != ap::RecordKind::raw || !charge(o, 4096) || !intact(o, n) || !intact(a, p)) return false;
    if (b.put_below(n, M::pooled, T::identity, workspace, unlimited) != ap::Retain::stored) return false;
    b = std::move(a);
    if (a.kind() != ap::RecordKind::empty || b.kind() != ap::RecordKind::adaptive_pooled ||
        !charge(b, 268) || !intact(b, p)) return false;
    // Reuse the distinct live source after move assignment as well.
    return a.put_below(n, M::pooled, T::identity, workspace, unlimited) == ap::Retain::stored &&
        a.kind() == ap::RecordKind::raw && charge(a, 4096) && intact(a, n) && intact(o, n) &&
        charge(b, 268) && intact(b, p);
}

bool restore_holds(ap::EncodeScratch& workspace) noexcept {
    const auto p = pattern();
    ap::OwnedAdaptivePage owner;
    if (owner.put_below(p, ap::Mode::pooled, ap::Transform::identity, workspace, unlimited) !=
        ap::Retain::stored || owner.kind() != ap::RecordKind::adaptive_pooled) return false;

    Page decoder_scratch{};
    std::array<Octet, ap::page_bytes + 2> guarded{};
    guarded.front() = 0x8b;
    guarded.back() = 0x72;
    const auto output = ap::Output{guarded}.subspan(1, ap::page_bytes);
    for (std::size_t i = 0; i < p.size(); ++i) output[i] = static_cast<Octet>(p[i] ^ 255U);
    const auto before = guarded;
    if (owner.copy_page_into(decoder_scratch, output.first(ap::page_bytes - 1)) != ap::Result::extent ||
        guarded != before) return false;
    if (owner.copy_page_into(output, output) != ap::Result::overlap || guarded != before) return false;
    if (owner.copy_base_page_into(output) != ap::Result::profile || guarded != before) return false;
    return charge(owner, 268) && intact(owner, p);
}

// Maintained public RAW/RLE-only endpoint, without a scratch argument.
// This helper shares the existing owner and logical equality controls; no
// private friend, new format, or allocator-capacity/general memory claim.
bool base_only() noexcept {
    ap::OwnedAdaptivePage owner;
    const auto one = [&](const Page& page, ap::RecordKind kind, std::size_t payload) noexcept {
        if (owner.put_base_below(page, unlimited) != ap::Retain::stored ||
            owner.kind() != kind || !charge(owner, payload)) return false;
        const auto before = owner.charge();
        const auto equality = before.object_bytes + before.envelope_bytes +
            before.payload_bytes + before.stripe_pad;
        if (owner.put_base_below(page, equality) != ap::Retain::quota ||
            owner.kind() != kind || !charge(owner, payload) ||
            owner.charge().actual_capacity != before.actual_capacity) return false;
        std::array<Octet, ap::page_bytes + 2> guarded{};
        guarded.front() = 0x91; guarded.back() = 0x37;
        const auto out = ap::Output{guarded}.subspan(1, ap::page_bytes);
        for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<Octet>(page[i] ^ 255U);
        return owner.copy_base_page_into(out) == ap::Result::restored && guarded.front() == 0x91 &&
            guarded.back() == 0x37 && std::equal(out.begin(),out.end(),page.begin(),page.end());
    };
    Page solid{}; solid.fill(182);
    return one(solid, ap::RecordKind::runs, 34) && one(noise(), ap::RecordKind::raw, 4096);
}
// Maintained public opt-in four-history profile. The authored target was
// independently exercised through the complete-wire qualification fixture.
// This canonical contract uses only public ownership and restore endpoints.
bool expanded_deep(ap::EncodeScratch& workspace) noexcept {
    Page target{};
    constexpr std::array<Octet, 11> phrase{'f','o','r','m','a','t',' ','v','1',';','\n'};
    for (std::size_t i = 0; i < target.size(); ++i)
        target[i] = phrase[(i + i / 47U) % phrase.size()];
    Page solid{}; solid.fill(182);
    ap::HistoryExtra history{};
    ap::OwnedAdaptivePage baseline, owner;
    const auto same_charge = [](const ap::OwnedAdaptivePage::Charge& a,
                                const ap::OwnedAdaptivePage::Charge& b) noexcept {
        return a.object_bytes == b.object_bytes && a.payload_bytes == b.payload_bytes &&
            a.envelope_bytes == b.envelope_bytes && a.stripe_pad == b.stripe_pad &&
            a.spare == b.spare && a.actual_capacity == b.actual_capacity;
    };
    if (baseline.put_tier_below(target, ap::Quality::deep, workspace, unlimited) !=
            ap::Retain::stored || baseline.kind() != ap::RecordKind::adaptive_pooled ||
        !charge(baseline, 467) || !intact(baseline, target)) return false;
    const auto before_h2 = baseline.charge();
    const auto baseline_logical = before_h2.object_bytes + before_h2.envelope_bytes +
        before_h2.payload_bytes + before_h2.stripe_pad;
    if (owner.put_base_below(solid, unlimited) != ap::Retain::stored ||
        owner.kind() != ap::RecordKind::runs || !charge(owner, 34)) return false;
    const auto prior = owner.charge();
    // H4 must not rescue a baseline that could not be admitted. Equality
    // refuses on the original baseline wire, despite a smaller later offer.
    if (owner.put_expanded_deep_below(target, workspace, history, baseline_logical) !=
            ap::Retain::quota || owner.kind() != ap::RecordKind::runs ||
        !same_charge(owner.charge(), prior) || !intact(owner, solid)) return false;
    if (before_h2.retained() >= unlimited ||
        owner.put_expanded_deep_below(target, workspace, history, before_h2.retained() + 1U) !=
            ap::Retain::stored || owner.kind() != ap::RecordKind::adaptive_pooled ||
        !charge(owner, 329) || !intact(owner, target)) return false;
    const auto after_h4 = owner.charge();
    if (after_h4.payload_bytes + after_h4.envelope_bytes + after_h4.stripe_pad >=
            before_h2.payload_bytes + before_h2.envelope_bytes + before_h2.stripe_pad ||
        after_h4.actual_capacity >= before_h2.actual_capacity ||
        after_h4.retained() >= before_h2.retained() ||
        !same_charge(baseline.charge(), before_h2) || !intact(baseline, target)) return false;

    // A solid page already has a strong base incumbent; expansion must
    // retain that original kind, named charge and guarded restored data.
    if (baseline.put_tier_below(solid, ap::Quality::deep, workspace, unlimited) !=
            ap::Retain::stored || baseline.kind() != ap::RecordKind::runs ||
        !charge(baseline, 34) || !intact(baseline, solid)) return false;
    const auto tie = baseline.charge();
    return tie.retained() < unlimited &&
        owner.put_expanded_deep_below(solid, workspace, history, tie.retained() + 1U) ==
            ap::Retain::stored && owner.kind() == ap::RecordKind::runs &&
        same_charge(owner.charge(), tie) && intact(owner, solid);
}
// Public, candidate-only self-representation alias contract. Pair this test
// with the self-alias-guarded owning header. Never invoke these directed
// spans on an unpatched historical owner. The backing array is a live
// unsigned-char storage provider; the nested owner's bytes are addressed
// for overlap detection only, never read or overwritten through a test span.
constexpr auto alias_page=ap::page_bytes;
constexpr auto alias_owner_at=alias_page;
constexpr Octet alias_canary=0xa5;
static_assert(std::is_same_v<Octet,unsigned char>);
static_assert(alias_owner_at%alignof(ap::OwnedAdaptivePage)==0);
static_assert(sizeof(ap::OwnedAdaptivePage)<alias_page);
struct PublicAliasBacking {
    alignas(ap::OwnedAdaptivePage) Octet storage[3U*alias_page]{};
    ap::OwnedAdaptivePage* owner;
    PublicAliasBacking() noexcept {
        std::fill_n(storage,3U*alias_page,alias_canary);
        owner=::new (static_cast<void*>(storage+alias_owner_at)) ap::OwnedAdaptivePage;
    }
    PublicAliasBacking(const PublicAliasBacking&)=delete;
    PublicAliasBacking& operator=(const PublicAliasBacking&)=delete;
    ~PublicAliasBacking(){std::destroy_at(owner);}
    ap::Output span_at(std::size_t first) noexcept {
        return ap::Output{storage}.subspan(first,alias_page);
    }
    void reset_outside() noexcept {
        std::fill(storage,storage+alias_owner_at,alias_canary);
        std::fill(storage+alias_owner_at+sizeof(ap::OwnedAdaptivePage),
                  storage+3U*alias_page,alias_canary);
    }
    bool outside_except(std::size_t first,std::size_t count) const noexcept {
        if(first>3U*alias_page||count>3U*alias_page-first)return false;
        for(std::size_t i=0;i<3U*alias_page;++i) {
            if(i>=alias_owner_at&&i-alias_owner_at<sizeof(ap::OwnedAdaptivePage))continue;
            if(i>=first&&i-first<count)continue;
            if(storage[i]!=alias_canary)return false;
        }
        return true;
    }
};
bool public_self_alias(ap::EncodeScratch& workspace) noexcept {
    Page target{};
    constexpr std::array<Octet,11> phrase{'f','o','r','m','a','t',' ','v','1',';','\n'};
    for(std::size_t i=0;i<target.size();++i)target[i]=phrase[(i+i/47U)%phrase.size()];
    const auto raw=noise();
    const auto same_charge=[](const ap::OwnedAdaptivePage::Charge& a,
                              const ap::OwnedAdaptivePage::Charge& b) noexcept {
        return a.object_bytes==b.object_bytes&&a.payload_bytes==b.payload_bytes&&
            a.envelope_bytes==b.envelope_bytes&&a.stripe_pad==b.stripe_pad&&
            a.spare==b.spare&&a.actual_capacity==b.actual_capacity;
    };
    for(unsigned subject=0;subject<2U;++subject) {
        PublicAliasBacking backing;
        auto& owner=*backing.owner;
        ap::HistoryExtra history{};
        const auto& original=subject==0U?raw:target;
        const auto kind=subject==0U?ap::RecordKind::raw:ap::RecordKind::adaptive_pooled;
        const std::size_t payload=subject==0U?4096U:329U;
        const auto put=[&](ap::View source) noexcept {
            return subject==0U?owner.put_base_below(source,unlimited):
                owner.put_expanded_deep_below(source,workspace,history,unlimited);
        };
        if(put(original)!=ap::Retain::stored||owner.kind()!=kind||
            !charge(owner,payload)||!intact(owner,original))return false;
        const auto before=owner.charge();
        workspace.transformed.fill(0x55);workspace.front.fill(0x63);
        workspace.side.fill(0x71);workspace.recent.fill(17);history.older.fill(29);
        const auto work_before=workspace;
        const auto history_before=history;
        Page decoder{},output{};decoder.fill(0x3c);output.fill(0xf0);
        const auto decoder_before=decoder,output_before=output;
        const auto unchanged=[&]() noexcept {
            return owner.kind()==kind&&same_charge(owner.charge(),before)&&
                backing.outside_except(0,0)&&decoder==decoder_before&&output==output_before&&
                workspace.transformed==work_before.transformed&&workspace.front==work_before.front&&
                workspace.side==work_before.side&&workspace.recent==work_before.recent&&
                history.older==history_before.older&&intact(owner,original);
        };
        // Full owner, exact one-byte left overlap, exact one-byte right
        // overlap. Each source span is valid storage and must be refused
        // before any read, even at impossible retained quota zero.
        const std::array<std::size_t,3> overlap{
            alias_owner_at,alias_owner_at-alias_page+1U,
            alias_owner_at+sizeof(ap::OwnedAdaptivePage)-1U};
        for(auto first:overlap) {
            auto alias=backing.span_at(first);
            if(owner.put_base_below(alias,0)!=ap::Retain::overlap||!unchanged())return false;
            if(owner.put_expanded_deep_below(alias,workspace,history,0)!=ap::Retain::overlap||
                !unchanged())return false;
            if(owner.copy_base_page_into(alias)!=ap::Result::overlap||!unchanged())return false;
            if(owner.copy_page_into(decoder,alias)!=ap::Result::overlap||!unchanged())return false;
            if(owner.copy_page_into(alias,output)!=ap::Result::overlap||!unchanged())return false;
        }
        // Exactly adjacent left/right ranges are not owner overlap. Both
        // actual output and input roles must remain legal, with every other
        // non-owner byte unchanged. No allocator capacity equality is
        // required after a successful new put; the named charge is checked.
        const std::array<std::size_t,2> adjacent{
            alias_owner_at-alias_page,alias_owner_at+sizeof(ap::OwnedAdaptivePage)};
        for(auto first:adjacent) {
            backing.reset_outside();
            auto out=backing.span_at(first);
            const auto restored=subject==0U?owner.copy_base_page_into(out):
                owner.copy_page_into(decoder,out);
            if(restored!=ap::Result::restored||owner.kind()!=kind||
                !same_charge(owner.charge(),before)||
                !std::equal(out.begin(),out.end(),original.begin(),original.end())||
                !backing.outside_except(first,alias_page)||!intact(owner,original))return false;
        }
        for(auto first:adjacent) {
            backing.reset_outside();
            auto input=backing.span_at(first);
            std::copy(original.begin(),original.end(),input.begin());
            if(put(input)!=ap::Retain::stored||owner.kind()!=kind||!charge(owner,payload)||
                !std::equal(input.begin(),input.end(),original.begin(),original.end())||
                !backing.outside_except(first,alias_page)||!intact(owner,original))return false;
        }
    }
    return true;
}
// Explicit D1 candidate-only owning contract. Fixed authored subjects from
// the earlier complete known panel: first binary and first tied 16-symbol
// page, plus the original known RAW/RLE controls. No private owner access.
bool surrogate_deep(ap::EncodeScratch& workspace) noexcept {
    Page target{}, tie{}, raw{}, solid{};
    std::uint32_t a=0x92d68ca1U,b=0xc001d00dU,c=0x7f4a7c15U;
    const auto step=[](std::uint32_t& x) noexcept {
        x^=x<<13U;x^=x>>17U;x^=x<<5U;return x;
    };
    for(std::size_t i=0;i<target.size();++i) {
        target[i]=static_cast<Octet>((step(a)%2U)!=0U?0U:65U);
        tie[i]=static_cast<Octet>(step(b)%16U);
        raw[i]=static_cast<Octet>(step(c)&255U);
    }
    solid.fill(18);
    ap::HistoryExtra history{};
    ap::ParseScratch parse{};
    parse.matches.fill(0xa555a555U);parse.decisions.fill(0x6d);
    for(auto& tree:parse.trees)tree.fill(0x76543210U);
    const auto original_parse=parse;
    const auto equal_parse=[&]() noexcept {
        return parse.matches==original_parse.matches&&parse.decisions==original_parse.decisions&&
            parse.trees==original_parse.trees;
    };
    const auto same_charge=[](const ap::OwnedAdaptivePage::Charge& x,
                             const ap::OwnedAdaptivePage::Charge& y) noexcept {
        return x.object_bytes==y.object_bytes&&x.payload_bytes==y.payload_bytes&&
            x.envelope_bytes==y.envelope_bytes&&x.stripe_pad==y.stripe_pad&&
            x.spare==y.spare&&x.actual_capacity==y.actual_capacity;
    };
    const auto logical=[](const ap::OwnedAdaptivePage::Charge& x) noexcept {
        return x.object_bytes+x.payload_bytes+x.envelope_bytes+x.stripe_pad;
    };
    ap::OwnedAdaptivePage h2,h4,owner;
    using K=ap::RecordKind;
    using R=ap::Retain;
    if(h2.put_tier_below(target,ap::Quality::deep,workspace,unlimited)!=R::stored||
        h2.kind()!=K::adaptive_pooled||!charge(h2,1758U)||!intact(h2,target)||
        h4.put_expanded_deep_below(target,workspace,history,unlimited)!=R::stored||
        h4.kind()!=K::adaptive_pooled||!charge(h4,1601U)||!intact(h4,target)||
        owner.put_base_below(solid,unlimited)!=R::stored||owner.kind()!=K::runs||
        !charge(owner,34U)||!intact(owner,solid))return false;
    const auto two=h2.charge(),four=h4.charge(),before=owner.charge();
    // The genuine H4 (and its ordinary deep prerequisite) must be admitted
    // first. A smaller later parse is not allowed to rescue quota refusal.
    if(owner.put_surrogate_deep_below(target,workspace,history,parse,logical(two))!=R::quota||
        owner.kind()!=K::runs||!same_charge(owner.charge(),before)||
        !intact(owner,solid)||!equal_parse())return false;
    if(two.retained()>=unlimited||
        owner.put_surrogate_deep_below(target,workspace,history,parse,two.retained()+1U)!=R::stored||
        owner.kind()!=K::adaptive_pooled||!charge(owner,1466U)||!intact(owner,target))return false;
    const auto improved=owner.charge();
    if(logical(improved)>=logical(four)||improved.actual_capacity>=four.actual_capacity||
        improved.retained()>=four.retained()||!same_charge(h2.charge(),two)||
        !same_charge(h4.charge(),four)||!intact(h2,target)||!intact(h4,target))return false;

    // The exact known adaptive equal-stripe opportunity retains H4, not
    // the smaller unaligned trial body. Public API checks named charge
    // and complete guarded restore; the private whole-wire cohort checks
    // byte identity (no test friend in this public owner).
    if(h4.put_expanded_deep_below(tie,workspace,history,unlimited)!=R::stored||
        h4.kind()!=K::adaptive_pooled||!charge(h4,2205U)||!intact(h4,tie))return false;
    const auto tied=h4.charge();
    if(owner.put_surrogate_deep_below(tie,workspace,history,parse,unlimited)!=R::stored||
        owner.kind()!=K::adaptive_pooled||!same_charge(owner.charge(),tied)||
        !intact(owner,tie)||!same_charge(h4.charge(),tied)||!intact(h4,tie))return false;

    // Both genuine base-only incumbents skip any parse state writes.
    parse=original_parse;
    for(unsigned base=0;base<2U;++base) {
        const auto& page=base==0U?solid:raw;
        const auto kind=base==0U?K::runs:K::raw;
        const std::size_t payload=base==0U?34U:4096U;
        if(h4.put_expanded_deep_below(page,workspace,history,unlimited)!=R::stored||
            h4.kind()!=kind||!charge(h4,payload)||!intact(h4,page))return false;
        const auto old=h4.charge();
        if(owner.put_surrogate_deep_below(page,workspace,history,parse,unlimited)!=R::stored||
            owner.kind()!=kind||!same_charge(owner.charge(),old)||
            !intact(owner,page)||!equal_parse())return false;
    }

    // Valid subspan of the live ParseScratch decision array. Never
    // form overlapping typed objects or run this against old source.
    const auto old=owner.charge();
    workspace.transformed.fill(0x63);workspace.front.fill(0x55);
    workspace.side.fill(0xaa);workspace.recent.fill(17);history.older.fill(29);
    const auto work_before=workspace;
    const auto hist_before=history;
    const auto untouched=[&]() noexcept {
        return equal_parse()&&workspace.transformed==work_before.transformed&&
            workspace.front==work_before.front&&workspace.side==work_before.side&&
            workspace.recent==work_before.recent&&history.older==hist_before.older&&
            owner.kind()==K::raw&&same_charge(owner.charge(),old)&&intact(owner,raw);
    };
    const auto overlap=ap::View{parse.decisions}.first(ap::page_bytes);
    if(owner.put_surrogate_deep_below(overlap.first(ap::page_bytes-1U),workspace,history,parse,0)!=R::extent||
        !untouched()||owner.put_surrogate_deep_below(overlap,workspace,history,parse,0)!=R::overlap||
        !untouched())return false;
    return true;
}
// Separate explicit compact public API. Same authored disjoint/alias controls,
// no private owner access and no assertion about allocator peak or OS memory.
bool compact_surrogate_deep(ap::EncodeScratch& workspace) noexcept {
    Page target{}, tie{}, raw{}, solid{};
    std::uint32_t a=0x92d68ca1U,b=0xc001d00dU,c=0x7f4a7c15U;
    const auto step=[](std::uint32_t& x) noexcept {
        x^=x<<13U;x^=x>>17U;x^=x<<5U;return x;
    };
    for(std::size_t i=0;i<target.size();++i) {
        target[i]=static_cast<Octet>((step(a)%2U)!=0U?0U:65U);
        tie[i]=static_cast<Octet>(step(b)%16U);
        raw[i]=static_cast<Octet>(step(c)&255U);
    }
    solid.fill(18);
    ap::HistoryExtra history{};
    ap::CompactParseScratch parse{};
    if(parse.predecessors.size()*sizeof(Octet)!=6144U||parse.decisions.size()*sizeof(Octet)!=16384U||
       parse.trees.size()*parse.trees.front().size()*sizeof(std::uint32_t)!=4096U)return false;
    parse.predecessors.fill(0xa5U);parse.decisions.fill(0x6d);
    for(auto& tree:parse.trees)tree.fill(0x76543210U);
    const auto original_parse=parse;
    const auto equal_parse=[&]() noexcept {
        return parse.predecessors==original_parse.predecessors&&parse.decisions==original_parse.decisions&&
            parse.trees==original_parse.trees;
    };
    const auto same_charge=[](const ap::OwnedAdaptivePage::Charge& x,
                             const ap::OwnedAdaptivePage::Charge& y) noexcept {
        return x.object_bytes==y.object_bytes&&x.payload_bytes==y.payload_bytes&&
            x.envelope_bytes==y.envelope_bytes&&x.stripe_pad==y.stripe_pad&&
            x.spare==y.spare&&x.actual_capacity==y.actual_capacity;
    };
    const auto logical=[](const ap::OwnedAdaptivePage::Charge& x) noexcept {
        return x.object_bytes+x.payload_bytes+x.envelope_bytes+x.stripe_pad;
    };
    ap::OwnedAdaptivePage h2,h4,owner;
    using K=ap::RecordKind;
    using R=ap::Retain;
    if(h2.put_tier_below(target,ap::Quality::deep,workspace,unlimited)!=R::stored||
        h2.kind()!=K::adaptive_pooled||!charge(h2,1758U)||!intact(h2,target)||
        h4.put_expanded_deep_below(target,workspace,history,unlimited)!=R::stored||
        h4.kind()!=K::adaptive_pooled||!charge(h4,1601U)||!intact(h4,target)||
        owner.put_base_below(solid,unlimited)!=R::stored||owner.kind()!=K::runs||
        !charge(owner,34U)||!intact(owner,solid))return false;
    const auto two=h2.charge(),four=h4.charge(),before=owner.charge();
    // The genuine H4 (and its ordinary deep prerequisite) must be admitted
    // first. A smaller later parse is not allowed to rescue quota refusal.
    if(owner.put_compact_surrogate_deep_below(target,workspace,history,parse,logical(two))!=R::quota||
        owner.kind()!=K::runs||!same_charge(owner.charge(),before)||
        !intact(owner,solid)||!equal_parse())return false;
    if(two.retained()>=unlimited||
        owner.put_compact_surrogate_deep_below(target,workspace,history,parse,two.retained()+1U)!=R::stored||
        owner.kind()!=K::adaptive_pooled||!charge(owner,1466U)||!intact(owner,target))return false;
    const auto improved=owner.charge();
    if(logical(improved)>=logical(four)||improved.actual_capacity>=four.actual_capacity||
        improved.retained()>=four.retained()||!same_charge(h2.charge(),two)||
        !same_charge(h4.charge(),four)||!intact(h2,target)||!intact(h4,target))return false;

    // The exact known adaptive equal-stripe opportunity retains H4, not
    // the smaller unaligned trial body. Public API checks named charge
    // and complete guarded restore; the private whole-wire cohort checks
    // byte identity (no test friend in this public owner).
    if(h4.put_expanded_deep_below(tie,workspace,history,unlimited)!=R::stored||
        h4.kind()!=K::adaptive_pooled||!charge(h4,2205U)||!intact(h4,tie))return false;
    const auto tied=h4.charge();
    if(owner.put_compact_surrogate_deep_below(tie,workspace,history,parse,unlimited)!=R::stored||
        owner.kind()!=K::adaptive_pooled||!same_charge(owner.charge(),tied)||
        !intact(owner,tie)||!same_charge(h4.charge(),tied)||!intact(h4,tie))return false;

    // Both genuine base-only incumbents skip any parse state writes.
    parse=original_parse;
    for(unsigned base=0;base<2U;++base) {
        const auto& page=base==0U?solid:raw;
        const auto kind=base==0U?K::runs:K::raw;
        const std::size_t payload=base==0U?34U:4096U;
        if(h4.put_expanded_deep_below(page,workspace,history,unlimited)!=R::stored||
            h4.kind()!=kind||!charge(h4,payload)||!intact(h4,page))return false;
        const auto old=h4.charge();
        if(owner.put_compact_surrogate_deep_below(page,workspace,history,parse,unlimited)!=R::stored||
            owner.kind()!=kind||!same_charge(owner.charge(),old)||
            !intact(owner,page)||!equal_parse())return false;
    }

    // Valid subspan of the live CompactParseScratch decision array. Never
    // form overlapping typed objects or run this against old source.
    const auto old=owner.charge();
    workspace.transformed.fill(0x63);workspace.front.fill(0x55);
    workspace.side.fill(0xaa);workspace.recent.fill(17);history.older.fill(29);
    const auto work_before=workspace;
    const auto hist_before=history;
    const auto untouched=[&]() noexcept {
        return equal_parse()&&workspace.transformed==work_before.transformed&&
            workspace.front==work_before.front&&workspace.side==work_before.side&&
            workspace.recent==work_before.recent&&history.older==hist_before.older&&
            owner.kind()==K::raw&&same_charge(owner.charge(),old)&&intact(owner,raw);
    };
    const auto overlap=ap::View{parse.decisions}.first(ap::page_bytes);
    if(owner.put_compact_surrogate_deep_below(overlap.first(ap::page_bytes-1U),workspace,history,parse,0)!=R::extent||
        !untouched()||owner.put_compact_surrogate_deep_below(overlap,workspace,history,parse,0)!=R::overlap||
        !untouched())return false;
    return true;
}
// Public compact caller storage remains unchanged. Directed legal plans
// exercise the complete checker and ordered copy witnesses; these are not
// claims that the deliberately forced routes win the selected optimization.
bool compact_checked_copy_order(ap::EncodeScratch& workspace) noexcept {
    namespace wd = ap::writer_detail;
    Page zeros{};
    ap::HistoryExtra history{};
    ap::CompactParseScratch parse{};
    const auto dirty=[&]() noexcept {
        workspace.transformed.fill(0x63);workspace.front.fill(0x55);
        workspace.side.fill(0xaa);workspace.recent.fill(17);history.older.fill(29);
        parse.predecessors.fill(0xa5U);parse.decisions.fill(0x6dU);
        for(auto& tree:parse.trees)tree.fill(0x76543210U);
    };
    const auto bank=[&]() noexcept {
        for(auto& tree:parse.trees)tree.fill(0x65a55a65U);
    };
    const auto word=[](const ap::CompactParseScratch& v,std::size_t i) noexcept {
        return v.trees[i/256U][i%256U];
    };
    const auto unchanged_tail=[&](const ap::CompactParseScratch& before,std::size_t count) noexcept {
        if(count>1023U||parse.predecessors!=before.predecessors||parse.decisions!=before.decisions)return false;
        for(std::size_t i=count;i<1024U;++i)if(word(parse,i)!=word(before,i))return false;
        return true;
    };
    dirty();
    if(!wd::surrogate_matches(zeros,workspace,history,parse))return false;
    parse.decisions.fill(0x6dU);
    for(std::size_t at=4U;at<ap::page_bytes;at+=4U)
        parse.decisions[4U*at+(at==4U?0U:1U)]=192U;
    bank();
    const auto max_before=parse;
    // Root literal4, then 1023 nonoverlapping copy4 actions.
    const wd::SurrogatePlan max_plan{true,3U,34816U};
    std::size_t count=8192U,used=0;
    unsigned prior=4;
    if(!wd::check_compact_surrogate_escrow(zeros,parse,max_plan,count)||count!=1023U||
       !unchanged_tail(max_before,count))return false;
    for(std::size_t at=0;at<ap::page_bytes;at+=4U) {
        wd::SurrogateStep step{};
        if(!wd::compact_escrow_step(zeros,parse,at,prior,max_plan.root,count,used,step)||
           step.act!=(at==0U?0U:1U)||step.len!=4U||step.source!=(at==0U?0U:at-4U))return false;
        if(at!=0U) {
            const auto expected=(static_cast<std::uint32_t>(at)*4096U+
                static_cast<std::uint32_t>(at-4U))*256U+prior;
            if(word(parse,at/4U-1U)!=expected)return false;
        }
        prior=step.act;
    }
    if(used!=count||word(parse,1023U)!=word(max_before,1023U))return false;

    // A selected short copy must retain the source of the longest admitted
    // match, not a nearer source that happens to cover only that short copy.
    Page longest{};longest.fill(231U);
    constexpr std::array<Octet,8> pattern{17U,18U,19U,20U,21U,22U,23U,24U};
    constexpr std::array<Octet,8> nearer{17U,18U,19U,20U,153U,155U,156U,157U};
    std::copy(pattern.begin(),pattern.end(),longest.begin());
    std::copy(nearer.begin(),nearer.end(),longest.begin()+16);
    std::copy(pattern.begin(),pattern.end(),longest.begin()+32);
    dirty();
    if(!wd::surrogate_matches(longest,workspace,history,parse))return false;
    wd::SurrogateMatch match{};
    if(!wd::surrogate_match_at(longest,parse,32U,match)||match.source!=0U||match.copy!=16U)return false;
    parse.decisions.fill(0x6dU);parse.decisions[4U*32U]=192U;
    for(std::size_t at=36U;at<ap::page_bytes;) {
        const auto len=(std::min)(std::size_t{128},ap::page_bytes-at);
        parse.decisions[4U*at+(at==36U?1U:0U)]=static_cast<Octet>(len-1U);
        at+=len;
    }
    bank();
    const auto before=parse;
    const wd::SurrogatePlan plan{true,31U,90646U};
    count=8192U;
    if(!wd::check_compact_surrogate_escrow(longest,parse,plan,count)||count!=1U||
       word(parse,0U)!=33554432U||!unchanged_tail(before,count))return false;
    used=0;prior=4;std::size_t steps=0;
    for(std::size_t at=0;at<ap::page_bytes;) {
        wd::SurrogateStep step{};
        const auto len=at==0U?32U:at==32U?4U:(std::min)(std::size_t{128},ap::page_bytes-at);
        if(!wd::compact_escrow_step(longest,parse,at,prior,plan.root,count,used,step)||
           step.act!=(at==32U?1U:0U)||step.len!=len||step.source!=0U)return false;
        at+=step.len;prior=step.act;++steps;
    }
    if(used!=1U||steps!=34U)return false;
    // A malformed ordered word must not consume the witness cursor.
    parse.trees[0][0]=33554433U;
    used=0;wd::SurrogateStep step{};
    if(wd::compact_escrow_step(longest,parse,32U,0U,plan.root,1U,used,step)||used!=0U)return false;
    // The full checker cannot publish a partial count on a wrong price.
    parse=before;count=8192U;
    if(wd::check_compact_surrogate_escrow(longest,parse,{true,plan.root,plan.cost+1U},count)||count!=0U)return false;
    return true;
}
// Every later predecessor must still be validated after a nearest full
// limit match. A shorter nearest match must not screen an older longer one.
bool compact_copy_screening(ap::EncodeScratch& workspace) noexcept {
    namespace wd = ap::writer_detail;
    Page page{}; page.fill(167U);
    constexpr std::array<std::size_t,5> starts{64U,256U,448U,640U,832U};
    for (const auto start : starts) {
        page[start]=33U; page[start+1U]=66U; page[start+2U]=99U;
        for (std::size_t j=3U;j<wd::match_limit;++j) page[start+j]=214U;
    }
    ap::HistoryExtra history{};
    ap::CompactParseScratch compact{};
    ap::ParseScratch dense{};
    const auto at=starts.back();
    const auto exact=[&](std::size_t selected) noexcept {
        compact.predecessors.fill(0xa5U);
        if (!wd::surrogate_matches(page,workspace,history,compact)) return false;
        auto cursor=at;
        for (std::size_t i=starts.size()-1U;i!=0U;--i) {
            cursor=wd::compact_predecessor(compact,cursor);
            if (cursor!=starts[i-1U] || at-cursor<wd::match_limit) return false;
        }
        if (wd::compact_predecessor(compact,cursor)!=wd::compact_no_predecessor ||
            !wd::surrogate_matches(page,workspace,history,dense)) return false;
        wd::SurrogateMatch a{},b{};
        return wd::surrogate_match_at(page,compact,at,a) &&
            wd::surrogate_match_at(page,dense,at,b) && a.source==selected &&
            a.copy==wd::match_limit && a.repeat==0U &&
            a.source==b.source && a.copy==b.copy && a.repeat==b.repeat;
    };
    if (!exact(640U)) return false;
    const auto refused=[&](std::size_t where,std::size_t value) noexcept {
        // All fixed edited sites are even. Preserve the adjacent odd link.
        if (where%2U!=0U || value>=ap::page_bytes) return false;
        auto damaged=compact;
        const auto i=3U*(where/2U);
        damaged.predecessors[i]=static_cast<Octet>(value&255U);
        damaged.predecessors[i+1U]=static_cast<Octet>(
            (damaged.predecessors[i+1U]&0xf0U)|(value>>8U));
        wd::SurrogateMatch untouched{5U,6U,7U};
        return !wd::surrogate_match_at(page,damaged,at,untouched) &&
            untouched.source==5U && untouched.copy==6U && untouched.repeat==7U;
    };
    // These are reached after the nearest full-length candidate, including
    // both skipped comparison slots and the fourth chronological link.
    if (!refused(640U,wd::compact_invalid_predecessor) ||
        !refused(448U,448U) || !refused(256U,255U)) return false;
    page[645U]=215U; // The nearest candidate now matches exactly five bytes.
    return exact(448U);
}

// Real opt-in multi-page ownership: exact restoration, aggregate strict
// retained charge, explicit scratch, and process-local generation tickets.
bool adaptive_page_pool() noexcept {
    using Pool = ap::AdaptivePagePool;
    using S = Pool::Status;
    static_assert(Pool::slot_count == 16U && !std::is_copy_constructible_v<Pool> &&
                  !std::is_move_constructible_v<Pool>);
    constexpr auto named = Pool::named_writer_scratch_bytes();
    static_assert(named == sizeof(Pool::WriterScratch) &&
                  Pool::named_restore_scratch_bytes == ap::scratch_bytes);
    Pool pool, foreign;
    Pool::WriterScratch work{};
    Page solid{}; solid.fill(18U);
    const auto adaptive=pattern();
    Page raw{};
    std::uint32_t random_state=0x7f4a7c15U;
    for (auto& octet : raw) {
        random_state^=random_state<<13U;random_state^=random_state>>17U;random_state^=random_state<<5U;
        octet=static_cast<Octet>(random_state&255U);
    }
    const auto total=[&](std::size_t live,std::size_t cap) noexcept {
        const auto c=pool.charge();
        return c.valid && c.object_bytes==sizeof(Pool) && c.live_slots==live &&
            c.record_capacity_bytes==cap && c.retained_bytes==sizeof(Pool)+cap;
    };
    const auto exact=[&](const Pool& p,Pool::Ticket ticket,const Page& page) noexcept {
        std::array<Octet,ap::scratch_bytes+2U> scratch{};
        std::array<Octet,ap::page_bytes+2U> out{};
        scratch.fill(0x71U); out.fill(0x29U);
        return p.copy_page_into(ticket,ap::Output{scratch}.subspan(1,ap::scratch_bytes),
                                ap::Output{out}.subspan(1,ap::page_bytes))==S::restored &&
            scratch.front()==0x71U && scratch.back()==0x71U &&
            out.front()==0x29U && out.back()==0x29U &&
            std::ranges::equal(ap::View{out}.subspan(1,ap::page_bytes),page);
    };
    const auto stale=[&](const Pool& p,Pool::Ticket ticket) noexcept {
        Page scratch{},out{};
        scratch.fill(0x71U);out.fill(0x29U);
        return p.copy_page_into(ticket,scratch,out)==S::ticket && !p.charge(ticket) &&
            std::ranges::all_of(scratch,[](Octet b){return b==0x71U;}) &&
            std::ranges::all_of(out,[](Octet b){return b==0x29U;});
    };
    work.encode.transformed.fill(0x63U);work.encode.front.fill(0x55U);
    work.encode.side.fill(0xaaU);work.encode.recent.fill(17);
    work.history.older.fill(29);work.parse.predecessors.fill(0xa5U);
    work.parse.decisions.fill(0x6dU);for (auto& tree : work.parse.trees) tree.fill(0x76543210U);
    const auto before=work;
    const auto untouched=[&]() noexcept {
        return work.encode.transformed==before.encode.transformed && work.encode.front==before.encode.front &&
            work.encode.side==before.encode.side && work.encode.recent==before.encode.recent &&
            work.history.older==before.history.older && work.parse.predecessors==before.parse.predecessors &&
            work.parse.decisions==before.parse.decisions && work.parse.trees==before.parse.trees;
    };
    if (!total(0,0) || !stale(pool,{}) || pool.erase({})!=S::ticket ||
        pool.put_compact_below(16U,solid,work,unlimited,named).status!=S::index ||
        pool.put_compact_below(0U,ap::View{solid}.first(ap::page_bytes-1U),work,unlimited,named).status!=S::extent ||
        pool.put_compact_below(0U,solid,work,unlimited,named-1U).status!=S::scratch_quota ||
        pool.put_compact_below(0U,work.encode.transformed,work,unlimited,named).status!=S::overlap ||
        pool.put_compact_below(0U,solid,work,sizeof(Pool),named).status!=S::quota ||
        !untouched() || !total(0,0)) return false;

    // Live placement-backed pool alias. Inspect only canaries outside the
    // constructed object's bytes, never its private representation.
    struct Placement {
        enum : std::size_t { offset = alignof(Pool) };
        alignas(Pool) Octet storage[ap::page_bytes+sizeof(Pool)+offset]{};
        Pool* object;
        Placement() noexcept {
            std::fill_n(storage,sizeof(storage),static_cast<Octet>(0x91U));
            object=::new (static_cast<void*>(storage+offset)) Pool;
        }
        ~Placement(){std::destroy_at(object);}
        Placement(const Placement&)=delete;
        Placement& operator=(const Placement&)=delete;
    } placement;
    const auto alias=ap::Output{placement.storage}.first(ap::page_bytes);
    Page decode{};decode.fill(0x71U);
    if (placement.object->put_compact_below(0U,alias,work,unlimited,named).status!=S::overlap ||
        placement.object->copy_page_into({},decode,alias)!=S::overlap ||
        placement.object->charge().live_slots!=0U || !untouched() ||
        !std::ranges::all_of(decode,[](Octet b){return b==0x71U;})) return false;
    for (std::size_t i=0;i<sizeof(placement.storage);++i) {
        if (i>=Placement::offset && i-Placement::offset<sizeof(Pool)) continue;
        if (placement.storage[i]!=0x91U) return false;
    }

    const auto a=pool.put_compact_below(0U,solid,work,unlimited,named);
    const auto b=pool.put_compact_below(15U,adaptive,work,unlimited,named);
    const auto c=pool.put_compact_below(7U,raw,work,unlimited,named);
    if (a.status!=S::stored || b.status!=S::stored || c.status!=S::stored) return false;
    const auto ca=pool.charge(a.ticket),cb=pool.charge(b.ticket),cc=pool.charge(c.ticket);
    if (!ca || !cb || !cc || ca->kind!=ap::RecordKind::runs ||
        (cb->kind!=ap::RecordKind::adaptive_pooled && cb->kind!=ap::RecordKind::adaptive_causal) ||
        cc->kind!=ap::RecordKind::raw) return false;
    const auto ac=ca->record.actual_capacity,bc=cb->record.actual_capacity,rc=cc->record.actual_capacity;
    if (!total(3,ac+bc+rc) || !exact(pool,a.ticket,solid) || !exact(pool,b.ticket,adaptive) ||
        !exact(pool,c.ticket,raw)) return false;

    // Exactly equal retained charge must refuse. At one byte more, the
    // unchanged solid base record fits; only its replaced ticket goes stale.
    const auto old=pool.charge().retained_bytes;
    const auto refused=pool.put_compact_below(0U,solid,work,old,named);
    if (refused.status!=S::quota || !stale(pool,refused.ticket) || !total(3,ac+bc+rc) ||
        !exact(pool,a.ticket,solid) || !exact(pool,b.ticket,adaptive) || !exact(pool,c.ticket,raw)) return false;
    const auto a2=pool.put_compact_below(0U,solid,work,old+1U,named);
    if (a2.status!=S::stored || !stale(pool,a.ticket) || pool.erase(a.ticket)!=S::ticket ||
        !total(3,ac+bc+rc) || !exact(pool,a2.ticket,solid) || !exact(pool,b.ticket,adaptive) ||
        !exact(pool,c.ticket,raw)) return false;

    // Independent live pool tickets cannot be used in either other pool.
    const auto f=foreign.put_compact_below(0U,solid,work,unlimited,named);
    if (f.status!=S::stored || !stale(pool,f.ticket) || !stale(foreign,a2.ticket) ||
        foreign.erase(a2.ticket)!=S::ticket || !exact(foreign,f.ticket,solid)) return false;
    Page output{}; output.fill(0x55U);
    if (pool.copy_page_into(a2.ticket,output,output)!=S::overlap ||
        !std::ranges::all_of(output,[](Octet x){return x==0x55U;}) ||
        pool.copy_page_into(a2.ticket,ap::Output{output}.first(ap::scratch_bytes-1U),output)!=S::extent) return false;

    // Erase returns storage, and reusing that index never revives a ticket.
    if (pool.erase(c.ticket)!=S::erased || !stale(pool,c.ticket) || pool.erase(c.ticket)!=S::ticket ||
        !total(2,ac+bc) || !exact(pool,a2.ticket,solid) || !exact(pool,b.ticket,adaptive)) return false;
    const auto c2=pool.put_compact_below(7U,solid,work,unlimited,named);
    const auto c2charge=pool.charge(c2.ticket);
    if (c2.status!=S::stored || !c2charge || c2charge->kind!=ap::RecordKind::runs ||
        !stale(pool,c.ticket) || !exact(pool,c2.ticket,solid) ||
        !total(3,ac+bc+c2charge->record.actual_capacity)) return false;
    if (pool.erase(a2.ticket)!=S::erased || pool.erase(b.ticket)!=S::erased ||
        pool.erase(c2.ticket)!=S::erased || !total(0,0) ||
        !stale(pool,a2.ticket) || !stale(pool,b.ticket) || !stale(pool,c2.ticket)) return false;
    return exact(foreign,f.ticket,solid);
}

// Two complete lifetimes reuse the same aligned owner storage, index and
// first slot generation. Old scalar ticket must not access the new record.
bool adaptive_pool_incarnation() noexcept {
    using Pool = ap::AdaptivePagePool;
    using S = Pool::Status;
    constexpr auto named = Pool::named_writer_scratch_bytes();
    constexpr auto max = (std::numeric_limits<std::uint64_t>::max)();
    // Independent local counter exercises the exact production helper,
    // without modifying the actual global owner-incarnation authority.
    std::atomic<std::uint64_t> counter{max-1U};
    if (ap::writer_detail::take_pool_incarnation(counter)!=max-1U ||
        ap::writer_detail::take_pool_incarnation(counter)!=max ||
        ap::writer_detail::take_pool_incarnation(counter)!=0U ||
        ap::writer_detail::take_pool_incarnation(counter)!=0U ||
        counter.load(std::memory_order_relaxed)!=0U) return false;
    alignas(Pool) std::array<std::byte,sizeof(Pool)> memory{};
    Pool::WriterScratch work{};
    Page old_page{},new_page{};
    old_page.fill(17U);new_page.fill(93U);
    auto* a=std::construct_at(reinterpret_cast<Pool*>(memory.data()));
    const auto first=a->put_compact_below(3U,old_page,work,unlimited,named);
    const auto first_charge=a->charge(first.ticket);
    Page scratch{},out{};
    const auto first_ok=first.status==S::stored && first_charge &&
        a->copy_page_into(first.ticket,scratch,out)==S::restored && out==old_page;
    std::destroy_at(a);
    if (!first_ok) return false;

    auto* b=std::construct_at(reinterpret_cast<Pool*>(memory.data()));
    const auto second=b->put_compact_below(3U,new_page,work,unlimited,named);
    const auto before=b->charge();
    scratch.fill(0x71U);out.fill(0x29U);
    const auto refused=b->copy_page_into(first.ticket,scratch,out)==S::ticket &&
        !b->charge(first.ticket) && b->erase(first.ticket)==S::ticket &&
        std::ranges::all_of(scratch,[](Octet x){return x==0x71U;}) &&
        std::ranges::all_of(out,[](Octet x){return x==0x29U;});
    const auto after=b->charge();
    const auto second_ok=second.status==S::stored && b->charge(second.ticket) &&
        before.valid && after.valid && before.live_slots==1U && after.live_slots==1U &&
        before.retained_bytes==after.retained_bytes && before.record_capacity_bytes==after.record_capacity_bytes &&
        b->copy_page_into(second.ticket,scratch,out)==S::restored && out==new_page;
    std::destroy_at(b);
    return refused && second_ok;
}

// Real fixed multi-slot transaction. Deliberately include a late quota
// failure after a first valid staged candidate; all old tickets and bytes
// must remain valid. No allocator fault injection or persistent-power claim.
bool adaptive_pool_batch() noexcept {
    using Pool = ap::AdaptivePagePool;
    using S = Pool::Status;
    constexpr auto named = Pool::named_writer_scratch_bytes();
    constexpr auto stage2 = Pool::named_batch_stage_request_bytes(2U);
    constexpr auto stage16 = Pool::named_batch_stage_request_bytes(Pool::slot_count);
    static_assert(stage2 && stage16 && !Pool::named_batch_stage_request_bytes(0U) &&
                  !Pool::named_batch_stage_request_bytes(17U));
    constexpr auto candidate_request = Pool::named_compact_candidate_request_bytes();
    constexpr auto outer_objects = sizeof(std::array<ap::OwnedAdaptivePage,16U>);
    constexpr auto max_record_request = ap::writer_detail::header+ap::page_bytes;
    static_assert(candidate_request == 3U*sizeof(ap::OwnedAdaptivePage)+2U*max_record_request);
    static_assert(*stage2 == outer_objects+max_record_request+candidate_request &&
                  *stage16 == outer_objects+15U*max_record_request+candidate_request);
    // Exact staged-capacity arithmetic is shared with the production gate:
    // equality, one less, already-overdrawn and maximum size never wrap.
    namespace wd = ap::writer_detail;
    static_assert(wd::can_stage_compact_candidate(*stage2,outer_objects+max_record_request,candidate_request));
    static_assert(!wd::can_stage_compact_candidate(*stage2-1U,outer_objects+max_record_request,candidate_request));
    static_assert(!wd::can_stage_compact_candidate(1U,2U,0U));
    static_assert(wd::can_stage_compact_candidate(unlimited,unlimited-candidate_request,candidate_request));
    static_assert(!wd::can_stage_compact_candidate(unlimited,unlimited-candidate_request+1U,candidate_request));
    Pool pool, foreign;
    Pool::WriterScratch work{};
    Page solid{}, replacement{}, neighbor{}, raw{};
    solid.fill(18U); replacement.fill(93U); neighbor.fill(59U);
    std::uint32_t random_state=0x7f4a7c15U;
    for (auto& octet : raw) {
        random_state^=random_state<<13U;random_state^=random_state>>17U;random_state^=random_state<<5U;
        octet=static_cast<Octet>(random_state&255U);
    }
    const auto exact=[&](const Pool& p,Pool::Ticket ticket,const Page& page) noexcept {
        std::array<Octet,ap::scratch_bytes+2U> scratch{};
        std::array<Octet,ap::page_bytes+2U> out{};
        scratch.fill(0x71U);out.fill(0x29U);
        return p.copy_page_into(ticket,ap::Output{scratch}.subspan(1,ap::scratch_bytes),
                                ap::Output{out}.subspan(1,ap::page_bytes))==S::restored &&
            scratch.front()==0x71U && scratch.back()==0x71U &&
            out.front()==0x29U && out.back()==0x29U &&
            std::ranges::equal(ap::View{out}.subspan(1,ap::page_bytes),page);
    };
    const auto refused=[&](const Pool::BatchResult& r,S reason) noexcept {
        if (r.status!=reason || r.count!=0U) return false;
        for (const auto& t : r.tickets) if (pool.charge(t) || foreign.charge(t)) return false;
        return true;
    };
    const auto n=pool.put_compact_below(7U,neighbor,work,unlimited,named);
    const auto e0=pool.expect_slot(0U),e15=pool.expect_slot(15U),ef=foreign.expect_slot(0U);
    if (n.status!=S::stored || !e0 || !e15 || !ef || pool.expect_slot(16U)) return false;
    const auto initial=pool.charge();
    std::array<Pool::BatchEntry,2U> request{{{*e0,solid},{*e15,solid}}};
    work.parse.decisions.fill(0x6dU);const auto canary=work.parse.decisions;
    const auto unchanged=[&]() noexcept {
        const auto c=pool.charge();
        return c.valid && c.retained_bytes==initial.retained_bytes && c.live_slots==initial.live_slots &&
            exact(pool,n.ticket,neighbor) && work.parse.decisions==canary;
    };
    auto duplicate=request;duplicate[1].expected=*e0;
    auto wrong=request;wrong[1].expected=*ef;
    auto absent=request;absent[1].expected={};
    auto short_input=request;short_input[1].source=ap::View{solid}.first(ap::page_bytes-1U);
    auto scratch_alias=request;scratch_alias[1].source=work.encode.transformed;
    if (!refused(pool.put_compact_batch_below({},work,unlimited,named,*stage2),S::extent) ||
        !refused(pool.put_compact_batch_below(request,work,unlimited,named-1U,*stage2),S::scratch_quota) ||
        !refused(pool.put_compact_batch_below(request,work,unlimited,named,*stage2-1U),S::staging_quota) ||
        !refused(pool.put_compact_batch_below(duplicate,work,unlimited,named,*stage2),S::duplicate) ||
        !refused(pool.put_compact_batch_below(wrong,work,unlimited,named,*stage2),S::ticket) ||
        !refused(pool.put_compact_batch_below(absent,work,unlimited,named,*stage2),S::ticket) ||
        !refused(pool.put_compact_batch_below(short_input,work,unlimited,named,*stage2),S::extent) ||
        !refused(pool.put_compact_batch_below(scratch_alias,work,unlimited,named,*stage2),S::overlap) ||
        !unchanged()) return false;
    const auto first=pool.put_compact_batch_below(request,work,unlimited,named,*stage2);
    if (first.status!=S::stored || first.count!=2U ||
        !exact(pool,first.tickets[0],solid) || !exact(pool,first.tickets[1],solid) ||
        !exact(pool,n.ticket,neighbor)) return false;
    for (std::size_t i=2U;i<first.tickets.size();++i)
        if (pool.charge(first.tickets[i])) return false;
    const auto c0=pool.charge(first.tickets[0]),c15=pool.charge(first.tickets[1]);
    const auto e0a=pool.expect_slot(0U),e15a=pool.expect_slot(15U);
    if (!c0 || !c15 || !e0a || !e15a ||
        c0->kind!=ap::RecordKind::runs || c15->kind!=ap::RecordKind::runs ||
        pool.charge().retained_bytes!=initial.retained_bytes+c0->record.actual_capacity+c15->record.actual_capacity ||
        !refused(pool.put_compact_batch_below(request,work,unlimited,named,*stage2),S::ticket)) return false;
    request={{{*e0a,replacement},{*e15a,raw}}};
    const auto old=pool.charge();
    const auto live_old=[&]() noexcept {
        const auto c=pool.charge();
        return c.valid && c.retained_bytes==old.retained_bytes && c.live_slots==old.live_slots &&
            exact(pool,first.tickets[0],solid) && exact(pool,first.tickets[1],solid) &&
            exact(pool,n.ticket,neighbor);
    };
    // First staged replacement has the same solid-run capacity; the
    // incompressible second fixture cannot fit within the remaining charge.
    if (!refused(pool.put_compact_batch_below(request,work,old.retained_bytes+1U,named,*stage2),S::quota) ||
        !live_old()) return false;
    request[1].source=replacement;
    if (!refused(pool.put_compact_batch_below(request,work,old.retained_bytes,named,*stage2),S::quota) ||
        !live_old()) return false;
    const auto good=pool.put_compact_batch_below(request,work,old.retained_bytes+1U,named,*stage2);
    if (good.status!=S::stored || good.count!=2U || pool.charge(first.tickets[0]) ||
        pool.charge(first.tickets[1]) || pool.charge().retained_bytes!=old.retained_bytes ||
        !exact(pool,good.tickets[0],replacement) || !exact(pool,good.tickets[1],replacement) ||
        !exact(pool,n.ticket,neighbor)) return false;

    // Empty expectations also carry generation: put/erase cannot revive an
    // old empty expectation. Fresh expectations admit a later transaction.
    const auto empty=pool.expect_slot(2U);
    const auto transient=pool.put_compact_below(2U,solid,work,unlimited,named);
    if (!empty || transient.status!=S::stored || pool.erase(transient.ticket)!=S::erased) return false;
    constexpr auto stage1=Pool::named_batch_stage_request_bytes(1U);
    static_assert(stage1.has_value());
    std::array<Pool::BatchEntry,1U> one{{{*empty,solid}}};
    if (!refused(pool.put_compact_batch_below(one,work,unlimited,named,*stage1),S::ticket) ||
        !exact(pool,good.tickets[0],replacement) || !exact(pool,good.tickets[1],replacement) ||
        !exact(pool,n.ticket,neighbor)) return false;
    const auto fresh=pool.expect_slot(2U);if(!fresh)return false;
    one[0].expected=*fresh;
    const auto fresh_result=pool.put_compact_batch_below(one,work,unlimited,named,*stage1);
    if (fresh_result.status!=S::stored || fresh_result.count!=1U ||
        !exact(pool,fresh_result.tickets[0],solid)) return false;

    // Maximum admitted transaction, reverse slot order and identical
    // immutable input spans, with every returned ticket checked.
    std::array<Pool::BatchEntry,Pool::slot_count> all{};
    for (std::size_t i=0;i<all.size();++i) {
        const auto expectation=foreign.expect_slot(all.size()-1U-i);
        if (!expectation) return false;
        all[i]={*expectation,solid};
    }
    const auto full=foreign.put_compact_batch_below(all,work,unlimited,named,*stage16);
    if (full.status!=S::stored || full.count!=all.size() ||
        foreign.charge().live_slots!=all.size()) return false;
    std::size_t capacity=0U;
    for (std::size_t i=0;i<all.size();++i) {
        const auto charge=foreign.charge(full.tickets[i]);
        if (!charge || !exact(foreign,full.tickets[i],solid) ||
            charge->record.actual_capacity>unlimited-capacity) return false;
        capacity+=charge->record.actual_capacity;
    }
    if (foreign.charge().record_capacity_bytes!=capacity ||
        foreign.charge().retained_bytes!=sizeof(Pool)+capacity) return false;
    for (const auto& t : full.tickets)
        if (foreign.erase(t)!=S::erased || foreign.charge(t)) return false;
    return foreign.charge().live_slots==0U && foreign.charge().record_capacity_bytes==0U &&
        exact(pool,good.tickets[0],replacement) && exact(pool,good.tickets[1],replacement) &&
        exact(pool,n.ticket,neighbor) && exact(pool,fresh_result.tickets[0],solid);
}

// Separate fixed two-page test. The first page is the previous authored
// incompressible xorshift fixture, then an exact copy, a one-byte mutation,
// an unrelated solid target, and a zero-anchor direct tie. Only named
// retained charge is compared; no physical allocation or timing metric.
bool anchored_pair(bool report) noexcept {
    using Pair = ap::AnchoredAdaptivePagePair;
    using S = Pair::Status;
    static_assert(!std::is_copy_constructible_v<Pair> && !std::is_move_constructible_v<Pair>);
    constexpr auto writer = Pair::named_writer_scratch_bytes();
    constexpr auto restore = Pair::named_restore_scratch_bytes();
    constexpr auto stage = Pair::named_stage_request_bytes();
    static_assert(writer == sizeof(Pair::WriterScratch) && restore == sizeof(Pair::RestoreScratch));
    static_assert(stage == 3U*sizeof(ap::OwnedAdaptivePage) +
                  2U*(ap::writer_detail::header+ap::page_bytes) +
                  ap::AdaptivePagePool::named_compact_candidate_request_bytes());
    Pair pair;
    Pair::WriterScratch work{};
    Pair::RestoreScratch read{};
    Page raw{}, changed{}, zero{}, solid{};
    solid.fill(0x55U);
    std::uint32_t random_state=0x7f4a7c15U;
    for(auto& octet : raw) {
        random_state^=random_state<<13U;random_state^=random_state>>17U;random_state^=random_state<<5U;
        octet=static_cast<Octet>(random_state&255U);
    }
    changed=raw;changed[2017]^=0x5aU;
    const auto saved_raw=raw,saved_changed=changed;
    std::array<Octet,ap::page_bytes+2U> out{};
    const auto untouched_output=[&]() noexcept {
        return std::ranges::all_of(out,[](Octet value){return value==0x39U;});
    };
    const auto exact=[&](const Page& a,const Page& b) noexcept {
        out.fill(0x39U);
        const auto dst=ap::Output{out}.subspan(1,ap::page_bytes);
        if(pair.copy_anchor_into(read,dst,restore)!=S::restored ||
            !std::ranges::equal(dst,a) || out.front()!=0x39U || out.back()!=0x39U) return false;
        out.fill(0x39U);
        return pair.copy_target_into(read,dst,restore)==S::restored &&
            std::ranges::equal(dst,b) && out.front()==0x39U && out.back()==0x39U;
    };
    const auto refusal=[](const Pair::PutResult& r,S reason) noexcept {
        return r.status==reason && !r.relative && r.direct_retained==0U &&
            r.relative_retained==0U && r.selected_retained==0U && r.staged_record_capacity==0U;
    };
    const auto charged=[&](const Pair::PutResult& r) noexcept {
        const auto c=pair.charge();
        if(r.status!=S::stored || !c.valid || !c.ready || c.relative!=r.relative ||
            c.object_bytes!=sizeof(Pair) || c.retained_bytes!=r.selected_retained ||
            c.retained_bytes!=sizeof(Pair)+c.anchor_capacity+c.target_capacity ||
            r.direct_retained<sizeof(Pair)+c.anchor_capacity ||
            r.relative_retained<sizeof(Pair)+c.anchor_capacity ||
            r.selected_retained!=(std::min)(r.direct_retained,r.relative_retained)) return false;
        const auto d=r.direct_retained-sizeof(Pair)-c.anchor_capacity;
        const auto rel=r.relative_retained-sizeof(Pair)-c.anchor_capacity;
        return d>0U && rel>0U && r.staged_record_capacity==c.anchor_capacity+d+rel &&
            c.target_capacity==(r.relative?rel:d) &&
            r.relative==(r.relative_retained<r.direct_retained);
    };
    const auto empty=pair.charge();
    out.fill(0x39U);work.residual.fill(0x6dU);const auto canary=work.residual;
    if(!empty.valid || empty.ready || empty.relative || empty.retained_bytes!=sizeof(Pair) ||
        pair.copy_target_into(read,ap::Output{out}.subspan(1,ap::page_bytes),restore)!=S::empty ||
        !untouched_output() ||
        !refusal(pair.put_below(raw,ap::View{changed}.first(ap::page_bytes-1U),work,unlimited,writer,stage),S::extent) ||
        !refusal(pair.put_below(raw,changed,work,unlimited,writer-1U,stage),S::scratch_quota) ||
        !refusal(pair.put_below(raw,changed,work,unlimited,writer,stage-1U),S::staging_quota) ||
        !refusal(pair.put_below(work.residual,changed,work,unlimited,writer,stage),S::overlap) ||
        !refusal(pair.put_below(raw,changed,work,sizeof(Pair),writer,stage),S::quota) ||
        work.residual!=canary || pair.charge().ready) return false;

    const auto near=pair.put_below(raw,changed,work,unlimited,writer,stage);
    const auto near_charge=pair.charge();
    if(!charged(near) || !near.relative || near.relative_retained>=near.direct_retained ||
        !exact(raw,changed) || raw!=saved_raw || changed!=saved_changed) return false;
    // The full candidate charge is exclusive. Refuse after all three
    // candidates have been staged, then verify every byte of the old pair.
    if(!refusal(pair.put_below(raw,changed,work,near.selected_retained,writer,stage),S::quota) ||
        pair.charge().retained_bytes!=near.selected_retained || !exact(raw,changed) ||
        !refusal(pair.put_below(raw,changed,work,unlimited,writer,stage-1U),S::staging_quota) ||
        !exact(raw,changed)) return false;
    const auto plus=pair.put_below(raw,changed,work,near.selected_retained+1U,writer,stage);
    if(!charged(plus) || !plus.relative || plus.selected_retained!=near.selected_retained ||
        !exact(raw,changed)) return false;

    out.fill(0x39U);read.anchor.fill(0x71U);
    const auto scratch_canary=read.anchor;
    if(pair.copy_target_into(read,ap::Output{out}.subspan(1,ap::page_bytes),restore-1U)!=S::scratch_quota ||
        !untouched_output() ||
        pair.copy_target_into(read,read.anchor,restore)!=S::overlap ||
        read.anchor!=scratch_canary || !exact(raw,changed) ||
        pair.copy_anchor_into(read,ap::Output{out}.first(ap::page_bytes-1U),restore)!=S::extent) return false;

    // Same immutable input span twice is legal; no pointer identity or
    // default codec change is assumed.
    const auto identical=pair.put_below(raw,raw,work,unlimited,writer,stage);
    const auto identical_charge=pair.charge();
    if(!charged(identical) || !identical.relative || !exact(raw,raw)) return false;
    // A zero anchor leaves the target bytes unchanged by XOR: equal exact
    // candidate charge must choose the direct arm.
    const auto tie=pair.put_below(zero,raw,work,unlimited,writer,stage);
    if(!charged(tie) || tie.relative || tie.direct_retained!=tie.relative_retained || !exact(zero,raw)) return false;
    // A solid target is cheap directly while its XOR residual resembles
    // the authored incompressible anchor: strict direct win.
    const auto direct=pair.put_below(raw,solid,work,unlimited,writer,stage);
    if(!charged(direct) || direct.relative || direct.direct_retained>=direct.relative_retained ||
        !exact(raw,solid) || raw!=saved_raw || changed!=saved_changed) return false;

    if(report) {
        if(std::printf("FLITZ_RAM_ANCHOR_PAIR_R1 cases=4 wins=2 ties=1 direct=1 object=%zu "
            "near_anchor=%zu near_direct=%zu near_relative=%zu near_selected=%zu near_staged=%zu "
            "identical_anchor=%zu identical_direct=%zu identical_relative=%zu identical_selected=%zu identical_staged=%zu "
            "tie_direct=%zu tie_relative=%zu direct_direct=%zu direct_relative=%zu "
            "stage_request=%zu writer_scratch=%zu restore_scratch=%zu exact=YES timing=NO physical=NO\n",
            sizeof(Pair),near_charge.anchor_capacity,near.direct_retained,near.relative_retained,
            near.selected_retained,near.staged_record_capacity,identical_charge.anchor_capacity,
            identical.direct_retained,identical.relative_retained,identical.selected_retained,
            identical.staged_record_capacity,tie.direct_retained,tie.relative_retained,
            direct.direct_retained,direct.relative_retained,stage,writer,restore)<0 || std::fflush(stdout)!=0)
            return false;
    }
    return true;
}

bool anchored_pool(bool report) noexcept {
    using Pool = ap::AnchoredAdaptivePagePool;
    using Pair = Pool::Pair;
    using S = Pool::Status;
    static_assert(Pool::pair_count==8U && Pool::logical_page_count==16U);
    static_assert(!std::is_copy_constructible_v<Pool> && !std::is_move_constructible_v<Pool>);
    constexpr auto writer=Pool::named_writer_scratch_bytes();
    constexpr auto restore=Pool::named_restore_scratch_bytes();
    constexpr auto stage=Pool::named_stage_request_bytes();
    static_assert(writer==sizeof(Pool::WriterScratch) && restore==sizeof(Pool::RestoreScratch));
    static_assert(stage==Pair::named_stage_request_bytes());
    Pool pool,foreign;
    Pool::WriterScratch work{};
    Pool::RestoreScratch read{};
    Page raw{},changed{},solid{};
    solid.fill(0x55U);
    std::uint32_t random_state=0x7f4a7c15U;
    for(auto& octet : raw) {
        random_state^=random_state<<13U;random_state^=random_state>>17U;random_state^=random_state<<5U;
        octet=static_cast<Octet>(random_state&255U);
    }
    changed=raw;changed[2017]^=0x5aU;
    const auto saved_raw=raw,saved_changed=changed;
    std::array<Octet,ap::page_bytes+2U> out{};
    const auto untouched=[&]() noexcept {
        return std::ranges::all_of(out,[](Octet value){return value==0x39U;});
    };
    const auto exact=[&](const Pool& p,Pool::Ticket t,const Page& a,const Page& b) noexcept {
        out.fill(0x39U);
        const auto dst=ap::Output{out}.subspan(1,ap::page_bytes);
        if(p.copy_anchor_into(t,read,dst,restore)!=S::restored ||
            !std::ranges::equal(dst,a) || out.front()!=0x39U || out.back()!=0x39U) return false;
        out.fill(0x39U);
        return p.copy_target_into(t,read,dst,restore)==S::restored &&
            std::ranges::equal(dst,b) && out.front()==0x39U && out.back()==0x39U;
    };
    const auto refusal=[&](Pool::PutResult result,S reason) noexcept {
        return result.status==reason && !pool.charge(result.ticket) && !foreign.charge(result.ticket);
    };
    const auto e0=pool.expect_slot(0U),e7=pool.expect_slot(7U),ef=foreign.expect_slot(0U);
    if(!e0 || !e7 || !ef || pool.expect_slot(Pool::pair_count)) return false;
    const auto empty=pool.charge();
    out.fill(0x39U);work.residual.fill(0x6dU);const auto canary=work.residual;
    if(!empty.valid || empty.live_pairs!=0U || empty.object_bytes!=sizeof(Pool) ||
        empty.retained_bytes!=sizeof(Pool) || empty.record_capacity_bytes!=0U ||
        pool.copy_target_into({},read,ap::Output{out}.subspan(1,ap::page_bytes),restore)!=S::ticket ||
        !untouched() ||
        !refusal(pool.put_pair_below({},raw,changed,work,unlimited,writer,stage),S::ticket) ||
        !refusal(pool.put_pair_below(*ef,raw,changed,work,unlimited,writer,stage),S::ticket) ||
        !refusal(pool.put_pair_below(*e0,raw,ap::View{changed}.first(ap::page_bytes-1U),
                                     work,unlimited,writer,stage),S::extent) ||
        !refusal(pool.put_pair_below(*e0,raw,changed,work,unlimited,writer-1U,stage),S::scratch_quota) ||
        !refusal(pool.put_pair_below(*e0,raw,changed,work,unlimited,writer,stage-1U),S::staging_quota) ||
        !refusal(pool.put_pair_below(*e0,raw,work.residual,work,unlimited,writer,stage),S::overlap) ||
        !refusal(pool.put_pair_below(*e0,raw,changed,work,sizeof(Pool),writer,stage),S::quota) ||
        work.residual!=canary || pool.charge().retained_bytes!=sizeof(Pool)) return false;

    const auto n=pool.put_pair_below(*e7,raw,solid,work,unlimited,writer,stage);
    const auto first=pool.put_pair_below(*e0,raw,changed,work,unlimited,writer,stage);
    const auto nc=pool.charge(n.ticket),fc=pool.charge(first.ticket);
    const auto old=pool.charge();
    if(n.status!=S::stored || first.status!=S::stored || !nc || !fc ||
        !nc->ready || !fc->ready || nc->relative || !fc->relative ||
        nc->object_bytes!=sizeof(Pair) || fc->object_bytes!=sizeof(Pair) ||
        old.live_pairs!=2U || !old.valid ||
        old.record_capacity_bytes!=nc->anchor_capacity+nc->target_capacity+
                                   fc->anchor_capacity+fc->target_capacity ||
        old.retained_bytes!=sizeof(Pool)+old.record_capacity_bytes ||
        !exact(pool,first.ticket,raw,changed) || !exact(pool,n.ticket,raw,solid) ||
        foreign.charge(n.ticket) || foreign.erase(n.ticket)!=S::ticket ||
        !refusal(pool.put_pair_below(*e0,raw,changed,work,unlimited,writer,stage),S::ticket)) return false;

    out.fill(0x39U);read.anchor.fill(0x71U);const auto read_canary=read.anchor;
    if(pool.copy_target_into(first.ticket,read,ap::Output{out}.subspan(1,ap::page_bytes),restore-1U)!=S::scratch_quota ||
        !untouched() || pool.copy_target_into(first.ticket,read,read.anchor,restore)!=S::overlap ||
        read.anchor!=read_canary ||
        pool.copy_anchor_into(first.ticket,read,ap::Output{out}.first(ap::page_bytes-1U),restore)!=S::extent ||
        foreign.copy_target_into(first.ticket,read,ap::Output{out}.subspan(1,ap::page_bytes),restore)!=S::ticket ||
        !untouched()) return false;
    const auto current=pool.expect_slot(0U);
    if(!current) return false;
    // The prospective identical-pair representation has the same selected
    // charge as the one-byte mutation. At exact full-pool charge it refuses
    // after encoding; old and neighbor tickets remain valid.
    if(!refusal(pool.put_pair_below(*current,raw,raw,work,old.retained_bytes,writer,stage),S::quota) ||
        pool.charge().retained_bytes!=old.retained_bytes ||
        !exact(pool,first.ticket,raw,changed) || !exact(pool,n.ticket,raw,solid)) return false;
    const auto replacement=pool.put_pair_below(*current,raw,raw,work,old.retained_bytes+1U,writer,stage);
    const auto new_charge=pool.charge(replacement.ticket);
    if(replacement.status!=S::stored || !new_charge || !new_charge->relative ||
        pool.charge(first.ticket) || pool.erase(first.ticket)!=S::ticket ||
        pool.charge().retained_bytes!=old.retained_bytes ||
        !refusal(pool.put_pair_below(*current,raw,changed,work,unlimited,writer,stage),S::ticket) ||
        !exact(pool,replacement.ticket,raw,raw) || !exact(pool,n.ticket,raw,solid)) return false;

    const auto old_empty=pool.expect_slot(2U);
    if(!old_empty) return false;
    const auto transient=pool.put_pair_below(*old_empty,raw,changed,work,unlimited,writer,stage);
    if(transient.status!=S::stored || pool.erase(transient.ticket)!=S::erased ||
        pool.charge(transient.ticket) || pool.charge().retained_bytes!=old.retained_bytes ||
        !refusal(pool.put_pair_below(*old_empty,raw,changed,work,unlimited,writer,stage),S::ticket)) return false;
    const auto fresh=pool.expect_slot(2U);
    if(!fresh) return false;
    const auto next=pool.put_pair_below(*fresh,raw,changed,work,unlimited,writer,stage);
    if(next.status!=S::stored || !exact(pool,next.ticket,raw,changed) ||
        pool.charge(transient.ticket) || !exact(pool,replacement.ticket,raw,raw) ||
        !exact(pool,n.ticket,raw,solid)) return false;

    // Fill all eight pair slots in reverse order with the same immutable
    // anchor and target input spans. Restore all sixteen pages, then verify
    // every erase releases only that pair's capacity and invalidates tickets.
    std::array<Pool::Ticket,Pool::pair_count> tickets{};
    std::array<std::size_t,Pool::pair_count> capacities{};
    std::size_t aggregate=0U;
    for(std::size_t i=0U;i<tickets.size();++i) {
        const auto expected=foreign.expect_slot(tickets.size()-1U-i);
        if(!expected) return false;
        const auto inserted=foreign.put_pair_below(*expected,raw,raw,work,unlimited,writer,stage);
        const auto charged=foreign.charge(inserted.ticket);
        if(inserted.status!=S::stored || !charged || !charged->relative ||
            charged->anchor_capacity!=new_charge->anchor_capacity ||
            charged->target_capacity!=new_charge->target_capacity ||
            !exact(foreign,inserted.ticket,raw,raw)) return false;
        tickets[i]=inserted.ticket;
        capacities[i]=charged->anchor_capacity+charged->target_capacity;
        aggregate+=capacities[i];
        if(foreign.charge().live_pairs!=i+1U ||
            foreign.charge().retained_bytes!=sizeof(Pool)+aggregate) return false;
    }
    const auto full=foreign.charge();
    if(!full.valid || full.live_pairs!=Pool::pair_count || full.record_capacity_bytes!=aggregate ||
        full.retained_bytes!=sizeof(Pool)+aggregate) return false;
    for(std::size_t i=0U;i<tickets.size();++i)
        if(!exact(foreign,tickets[i],raw,raw)) return false;
    for(std::size_t i=0U;i<tickets.size();++i) {
        if(foreign.erase(tickets[i])!=S::erased || foreign.charge(tickets[i])) return false;
        aggregate-=capacities[i];
        if(foreign.charge().retained_bytes!=sizeof(Pool)+aggregate ||
            foreign.charge().live_pairs!=tickets.size()-1U-i) return false;
    }
    if(aggregate!=0U || foreign.charge().record_capacity_bytes!=0U) return false;

    // A live placement-owned pool cannot overlap input or output. Then
    // reconstruct at exactly the same address: an old ticket or expectation
    // must not regain access even at the same slot/generation.
    static_assert(sizeof(Pool)<ap::page_bytes);
    alignas(Pool) std::array<Octet,ap::page_bytes> backing{};
    backing.fill(0x91U);
    auto* a=std::construct_at(reinterpret_cast<Pool*>(backing.data()));
    const auto ae=a->expect_slot(0U);
    const auto ar=ae?a->put_pair_below(*ae,raw,changed,work,unlimited,writer,stage):
        Pool::PutResult{S::record,{}};
    const auto a_current=a->expect_slot(0U);
    const bool placement_ok=ae && a_current && ar.status==S::stored &&
        a->put_pair_below(*a_current,ap::View{backing},raw,work,unlimited,writer,stage).status==S::overlap &&
        a->copy_target_into(ar.ticket,read,ap::Output{backing},restore)==S::overlap &&
        exact(*a,ar.ticket,raw,changed);
    std::destroy_at(a);
    if(!placement_ok || !std::ranges::all_of(ap::View{backing}.subspan(sizeof(Pool)),
          [](Octet value){return value==0x91U;})) return false;
    auto* b=std::construct_at(reinterpret_cast<Pool*>(backing.data()));
    const auto be=b->expect_slot(0U);
    const auto br=be?b->put_pair_below(*be,raw,changed,work,unlimited,writer,stage):
        Pool::PutResult{S::record,{}};
    out.fill(0x39U);
    const bool new_ok=be && br.status==S::stored && !b->charge(ar.ticket) &&
        b->erase(ar.ticket)==S::ticket &&
        b->copy_target_into(ar.ticket,read,ap::Output{out}.subspan(1,ap::page_bytes),restore)==S::ticket &&
        untouched() && b->put_pair_below(*a_current,raw,changed,work,unlimited,writer,stage).status==S::ticket &&
        exact(*b,br.ticket,raw,changed);
    std::destroy_at(b);
    if(!new_ok || !std::ranges::all_of(ap::View{backing}.subspan(sizeof(Pool)),
          [](Octet value){return value==0x91U;}) || raw!=saved_raw || changed!=saved_changed ||
        !exact(pool,next.ticket,raw,changed) || !exact(pool,replacement.ticket,raw,raw) ||
        !exact(pool,n.ticket,raw,solid)) return false;
    if(report) {
        if(std::printf("FLITZ_RAM_ANCHOR_POOL_R1 pairs=8 logical_pages=16 filled=8 erased=8 preflight=7 "
            "foreign_stale=YES aba=YES same_address=YES neighbor=YES rollback=YES exact=YES "
            "object=%zu pair_object=%zu neighbor_capacity=%zu relative_capacity=%zu two_pairs=%zu "
            "full_capacity=%zu full_retained=%zu stage_request=%zu writer_scratch=%zu restore_scratch=%zu "
            "timing=NO physical=NO\n",
            sizeof(Pool),sizeof(Pair),nc->anchor_capacity+nc->target_capacity,
            fc->anchor_capacity+fc->target_capacity,old.retained_bytes,
            full.record_capacity_bytes,full.retained_bytes,stage,writer,restore)<0 || std::fflush(stdout)!=0)
            return false;
    }
    return true;
}
} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--anchor-pair") return anchored_pair(true) ? 0 : 13;
    if (argc == 2 && std::string_view(argv[1]) == "--anchor-pool") return anchored_pool(true) ? 0 : 15;
    if (argc != 1) return 14;
    ap::EncodeScratch workspace;
    if (!positives(workspace)) return 1;
    if (!owner_holds(workspace)) return 2;
    if (!restore_holds(workspace)) return 3;
    if (!base_only()) return 4;
    if (!expanded_deep(workspace)) return 5;
    if (!public_self_alias(workspace)) return 6;
    if (!surrogate_deep(workspace)) return 7;
    if (!compact_surrogate_deep(workspace)||!compact_checked_copy_order(workspace)) return 8;
    if (!compact_copy_screening(workspace)) return 9;
    if (!adaptive_page_pool()) return 10;
    if (!adaptive_pool_incarnation()) return 11;
    if (!adaptive_pool_batch()) return 12;
    if (!anchored_pair(false)) return 13;
    if (!anchored_pool(false)) return 15;
    std::puts("adaptive_page_owner cases=12 holds=6 writer_golden=2 restore_holds=2 base_only=2 base_holds=2 base_profile_hold=1 expanded_win=1 expanded_tie=1 expanded_no_rescue=1 expanded_plus=1 self_alias_holds=30 self_alias_adjacent_restore=4 self_alias_adjacent_put=4 surrogate_win=1 surrogate_tie=1 surrogate_no_rescue=1 surrogate_plus=1 surrogate_base_skip=2 surrogate_alias=1 surrogate_extent=1 compact_win=1 compact_tie=1 compact_no_rescue=1 compact_plus=1 compact_base_skip=2 compact_alias=1 compact_extent=1 compact_named=26624");
    return 0;
}
