// Original bounded exact-equivalence screen for existing lane/lag research.
// No codec trial, new wire, owner, corpus, timing or default.
#pragma once
#include "lane_lag_page.hpp"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>

namespace flitzram::experimental::lane_lag_equivalence {
namespace lp=flitzram::experimental::lane_lag_page;
using Octet=lp::Octet;using View=lp::View;
inline constexpr std::size_t n=lp::page_bytes,count=lp::choice_count;
inline constexpr std::size_t max_pairs=count*(count-1U)/2U;
static_assert(n==4096U&&count==24U&&max_pairs==276U);
struct Work {
    std::size_t fingerprints{},fingerprint_bytes{},comparisons{},comparison_bytes{},
        recomputed{},total_transforms{},unequal_hash_matches{},equal{};
    constexpr bool operator==(const Work&) const noexcept=default;
};
struct Plan {
    std::array<std::uint8_t,count> representative{},unique{};
    std::array<std::uint64_t,count> fingerprints{};
    std::size_t unique_count{};
    Work work{};
    constexpr bool operator==(const Plan&) const noexcept=default;
};
enum class Status : std::uint8_t { okay,extent,alias,cancelled,geometry };
namespace detail {
template<class T> [[nodiscard]] inline std::span<const std::byte> bytes(const T& v) noexcept {
    return std::as_bytes(std::span<const T>{&v,1U});
}
[[nodiscard]] inline bool intersects(std::span<const std::byte> a,std::span<const std::byte> b) noexcept {
    if(a.empty()||b.empty())return false;
    const std::less<const std::byte*> less{};
    return less(a.data(),b.data()+b.size())&&less(b.data(),a.data()+a.size());
}
[[nodiscard]] inline std::uint64_t fingerprint(View v) noexcept {
    std::uint64_t value=0U;
    for(Octet octet:v)value=value*257U+static_cast<std::uint64_t>(octet)+1U;
    return value;
}
[[nodiscard]] inline bool full_equal(View a,View b) noexcept {
    if(a.size()!=n||b.size()!=n)return false;
    unsigned different=0U;
    for(std::size_t i=0U;i<n;++i)different|=static_cast<unsigned>(a[i])^static_cast<unsigned>(b[i]);
    return different==0U;
}
struct Stop {
    const std::atomic_bool* flag{};
    [[nodiscard]] bool operator()() const noexcept {
        return flag!=nullptr&&flag->load(std::memory_order_seq_cst);
    }
};
template<bool ForceCollision,class Check>
[[nodiscard]] inline Status build(View raw,Plan& out,const std::atomic_bool* stop,Check check) noexcept {
    if(raw.size()!=n)return Status::extent;
    const auto source=std::as_bytes(raw),target=bytes(out);
    if(intersects(source,target)||(stop!=nullptr&&(intersects(source,bytes(*stop))||
        intersects(target,bytes(*stop)))))return Status::alias;
    Plan v{};v.unique.fill(255U);
    std::array<Octet,n> current{},prior{};
    for(std::size_t i=0U;i<count;++i){
        if(check())return Status::cancelled;
        if(lp::forward(raw,lp::choices[i],current)!=lp::Status::okay)return Status::geometry;
        ++v.work.total_transforms;
        const auto h=fingerprint(current);
        ++v.work.fingerprints;v.work.fingerprint_bytes+=n;
        v.fingerprints[i]=h;
        std::size_t found=i;
        for(std::size_t q=0U;q<v.unique_count;++q){
            const auto j=static_cast<std::size_t>(v.unique[q]);
            if(j>=i)return Status::geometry;
            if(!ForceCollision&&h!=v.fingerprints[j])continue;
            if(check())return Status::cancelled;
            if(lp::forward(raw,lp::choices[j],prior)!=lp::Status::okay)return Status::geometry;
            ++v.work.total_transforms;++v.work.recomputed;++v.work.comparisons;v.work.comparison_bytes+=n;
            if(full_equal(current,prior)){found=j;++v.work.equal;break;}
            ++v.work.unequal_hash_matches;
        }
        if(found==i){if(v.unique_count>=count)return Status::geometry;v.unique[v.unique_count++]=static_cast<std::uint8_t>(i);}
        v.representative[i]=static_cast<std::uint8_t>(found);
    }
    if(v.work.fingerprints!=count||v.work.fingerprint_bytes!=count*n||
        v.work.comparisons>max_pairs||v.work.comparison_bytes!=v.work.comparisons*n||
        v.work.recomputed!=v.work.comparisons||v.work.total_transforms!=count+v.work.recomputed||
        v.work.equal+v.work.unequal_hash_matches!=v.work.comparisons||v.unique_count+v.work.equal!=count)
        return Status::geometry;
    if(check())return Status::cancelled;
    out=v;return Status::okay;
}
}
[[nodiscard]] inline Status plan(View raw,Plan& out,const std::atomic_bool* stop=nullptr) noexcept {
    return detail::build<false>(raw,out,stop,detail::Stop{stop});
}
#if defined(FLITZ_RAM_LANE_LAG_EQUIVALENCE_TEST_PROBE)
namespace fixture {
struct Counter {
    std::size_t before{},seen{};
    [[nodiscard]] bool operator()() noexcept {return seen++==before;}
};
[[nodiscard]] inline Status plan_forced(View raw,Plan& out) noexcept {
    return detail::build<true>(raw,out,nullptr,detail::Stop{});
}
[[nodiscard]] inline Status stop_at(View raw,Plan& out,bool forced,std::size_t before) noexcept {
    if(forced)return detail::build<true>(raw,out,nullptr,Counter{before,0U});
    return detail::build<false>(raw,out,nullptr,Counter{before,0U});
}
}
#endif
} // namespace flitzram::experimental::lane_lag_equivalence
