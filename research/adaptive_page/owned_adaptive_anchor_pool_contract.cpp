// Original maintained anchored application-owned pool controls.
// Exact same A2 assertions, now in a separate translation unit.
#include "owned_adaptive_page.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <memory>
#include <new>
#include <type_traits>

namespace flitzram::experimental::adaptive_page::contract {
namespace {
namespace ap = flitzram::experimental::adaptive_page;
using ap::Octet;
using Page = std::array<Octet, ap::page_bytes>;
constexpr std::size_t unlimited = (std::numeric_limits<std::size_t>::max)();
} // namespace

bool anchored_pool_contract(bool report) noexcept {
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

// Transaction test executes the real pair selector for every candidate.
// Initial and replacement solids have equal complete retained capacities;
// the late incompressible anchor cannot fit after the first staged pair.
bool anchored_batch_contract(bool report) noexcept {
    using Pool = ap::AnchoredAdaptivePagePool;
    using Pair = Pool::Pair;
    using S = Pool::Status;
    constexpr auto writer=Pool::named_writer_scratch_bytes();
    constexpr auto restore=Pool::named_restore_scratch_bytes();
    constexpr auto stage=Pool::named_stage_request_bytes();
    constexpr auto stage1=Pool::named_batch_stage_request_bytes(1U);
    constexpr auto stage2=Pool::named_batch_stage_request_bytes(2U);
    constexpr auto stage8=Pool::named_batch_stage_request_bytes(8U);
    constexpr auto outer=sizeof(std::array<Pair,Pool::pair_count>);
    constexpr auto max_records=2U*(ap::writer_detail::header+ap::page_bytes);
    static_assert(stage1 && stage2 && stage8 &&
                  !Pool::named_batch_stage_request_bytes(0U) &&
                  !Pool::named_batch_stage_request_bytes(9U));
    static_assert(*stage1==outer+stage && *stage2==outer+max_records+stage &&
                  *stage8==outer+7U*max_records+stage);
    namespace wd = ap::writer_detail;
    static_assert(wd::can_stage_compact_candidate(*stage2,outer+max_records,stage));
    static_assert(!wd::can_stage_compact_candidate(*stage2-1U,outer+max_records,stage));
    static_assert(wd::can_stage_compact_candidate(unlimited,unlimited-stage,stage));
    static_assert(!wd::can_stage_compact_candidate(unlimited,unlimited-stage+1U,stage));

    Pool pool,foreign;
    Pool::WriterScratch work{};
    Pool::RestoreScratch read{};
    Page solid{},replacement{},neighbor{},raw{};
    solid.fill(18U);replacement.fill(93U);neighbor.fill(59U);
    std::uint32_t random_state=0x7f4a7c15U;
    for(auto& octet : raw) {
        random_state^=random_state<<13U;random_state^=random_state>>17U;random_state^=random_state<<5U;
        octet=static_cast<Octet>(random_state&255U);
    }
    const auto saved_solid=solid,saved_replacement=replacement,saved_neighbor=neighbor,saved_raw=raw;
    std::array<Octet,ap::page_bytes+2U> out{};
    const auto exact=[&](const Pool& p,Pool::Ticket t,const Page& a,const Page& b) noexcept {
        out.fill(0x39U);
        const auto dst=ap::Output{out}.subspan(1,ap::page_bytes);
        if(p.copy_anchor_into(t,read,dst,restore)!=S::restored ||
            !std::ranges::equal(dst,a) || out.front()!=0x39U || out.back()!=0x39U) return false;
        out.fill(0x39U);
        return p.copy_target_into(t,read,dst,restore)==S::restored &&
            std::ranges::equal(dst,b) && out.front()==0x39U && out.back()==0x39U;
    };
    const auto refused=[&](const Pool::BatchResult& r,S reason) noexcept {
        if(r.status!=reason || r.count!=0U) return false;
        for(const auto& t : r.tickets) if(pool.charge(t) || foreign.charge(t)) return false;
        return true;
    };
    const auto en=pool.expect_slot(4U),e6=pool.expect_slot(6U),e1=pool.expect_slot(1U),
        ef=foreign.expect_slot(1U);
    if(!en || !e6 || !e1 || !ef) return false;
    const auto n=pool.put_pair_below(*en,raw,neighbor,work,unlimited,writer,stage);
    if(n.status!=S::stored || !exact(pool,n.ticket,raw,neighbor)) return false;
    const auto initial=pool.charge();
    std::array<Pool::BatchEntry,2U> request{{{*e6,solid,solid},{*e1,neighbor,neighbor}}};
    work.residual.fill(0x6dU);const auto canary=work.residual;
    auto duplicate=request;duplicate[1].expected=*e6;
    auto wrong=request;wrong[1].expected=*ef;
    auto absent=request;absent[1].expected={};
    auto short_input=request;short_input[1].target=ap::View{solid}.first(ap::page_bytes-1U);
    auto scratch_alias=request;scratch_alias[1].anchor=work.residual;
    const std::array<Pool::BatchEntry,9U> too_many{};
    alignas(Pool::BatchEntry) std::array<Octet,ap::page_bytes> descriptors{};
    auto* aliased=std::construct_at(reinterpret_cast<Pool::BatchEntry*>(descriptors.data()),
                                   Pool::BatchEntry{*e6,ap::View{descriptors},solid});
    const auto alias_result=pool.put_pair_batch_below(
        std::span<const Pool::BatchEntry>{aliased,1U},work,unlimited,writer,*stage1);
    std::destroy_at(aliased);
    if(!refused(alias_result,S::overlap) ||
        !refused(pool.put_pair_batch_below({},work,unlimited,writer,*stage2),S::extent) ||
        !refused(pool.put_pair_batch_below(too_many,work,unlimited,writer,*stage2),S::extent) ||
        !refused(pool.put_pair_batch_below(request,work,unlimited,writer-1U,*stage2),S::scratch_quota) ||
        !refused(pool.put_pair_batch_below(request,work,unlimited,writer,*stage2-1U),S::staging_quota) ||
        !refused(pool.put_pair_batch_below(duplicate,work,unlimited,writer,*stage2),S::duplicate) ||
        !refused(pool.put_pair_batch_below(wrong,work,unlimited,writer,*stage2),S::ticket) ||
        !refused(pool.put_pair_batch_below(absent,work,unlimited,writer,*stage2),S::ticket) ||
        !refused(pool.put_pair_batch_below(short_input,work,unlimited,writer,*stage2),S::extent) ||
        !refused(pool.put_pair_batch_below(scratch_alias,work,unlimited,writer,*stage2),S::overlap) ||
        work.residual!=canary || pool.charge().retained_bytes!=initial.retained_bytes ||
        !exact(pool,n.ticket,raw,neighbor)) return false;

    const auto first=pool.put_pair_batch_below(request,work,unlimited,writer,*stage2);
    if(first.status!=S::stored || first.count!=2U ||
        !exact(pool,first.tickets[0],solid,solid) || !exact(pool,first.tickets[1],neighbor,neighbor) ||
        !exact(pool,n.ticket,raw,neighbor)) return false;
    for(std::size_t i=2U;i<first.tickets.size();++i)
        if(pool.charge(first.tickets[i]) || foreign.charge(first.tickets[i])) return false;
    const auto c6=pool.charge(first.tickets[0]),c1=pool.charge(first.tickets[1]);
    const auto e6a=pool.expect_slot(6U),e1a=pool.expect_slot(1U);
    if(!c6 || !c1 || !e6a || !e1a ||
        pool.charge().retained_bytes!=initial.retained_bytes+c6->anchor_capacity+c6->target_capacity+
            c1->anchor_capacity+c1->target_capacity ||
        !refused(pool.put_pair_batch_below(request,work,unlimited,writer,*stage2),S::ticket)) return false;
    request={{{*e6a,replacement,replacement},{*e1a,raw,raw}}};
    const auto old=pool.charge();
    const auto live_old=[&]() noexcept {
        const auto c=pool.charge();
        return c.valid && c.retained_bytes==old.retained_bytes && c.live_pairs==old.live_pairs &&
            exact(pool,first.tickets[0],solid,solid) && exact(pool,first.tickets[1],neighbor,neighbor) &&
            exact(pool,n.ticket,raw,neighbor);
    };
    // Prove the first replacement can independently fit and has the
    // old pair's exact charge, while the second cannot. No loan of old
    // storage or fallible work after a batch publishes.
    Pair trial;
    const auto one_charge=trial.put_below(replacement,replacement,work,unlimited,writer,stage);
    const auto more_charge=trial.put_below(raw,raw,work,unlimited,writer,stage);
    if(one_charge.status!=Pair::Status::stored || one_charge.selected_retained!=c6->retained_bytes ||
        more_charge.status!=Pair::Status::stored || more_charge.selected_retained<=c1->retained_bytes ||
        !refused(pool.put_pair_batch_below(request,work,old.retained_bytes+1U,writer,*stage2),S::quota) ||
        !live_old()) return false;
    request[1].anchor=solid;request[1].target=solid;
    if(!refused(pool.put_pair_batch_below(request,work,old.retained_bytes,writer,*stage2),S::quota) ||
        !live_old()) return false;
    const auto good=pool.put_pair_batch_below(request,work,old.retained_bytes+1U,writer,*stage2);
    if(good.status!=S::stored || good.count!=2U || pool.charge(first.tickets[0]) ||
        pool.charge(first.tickets[1]) || pool.charge().retained_bytes!=old.retained_bytes ||
        !exact(pool,good.tickets[0],replacement,replacement) ||
        !exact(pool,good.tickets[1],solid,solid) ||
        !exact(pool,n.ticket,raw,neighbor)) return false;

    const auto empty=pool.expect_slot(2U);
    if(!empty) return false;
    const auto transient=pool.put_pair_below(*empty,solid,solid,work,unlimited,writer,stage);
    if(transient.status!=S::stored || pool.erase(transient.ticket)!=S::erased) return false;
    std::array<Pool::BatchEntry,1U> one{{{*empty,solid,solid}}};
    if(!refused(pool.put_pair_batch_below(one,work,unlimited,writer,*stage1),S::ticket)) return false;
    const auto fresh=pool.expect_slot(2U);
    if(!fresh) return false;
    one[0].expected=*fresh;
    const auto fresh_result=pool.put_pair_batch_below(one,work,unlimited,writer,*stage1);
    if(fresh_result.status!=S::stored || fresh_result.count!=1U ||
        !exact(pool,fresh_result.tickets[0],solid,solid)) return false;

    std::array<Pool::BatchEntry,Pool::pair_count> all{};
    for(std::size_t i=0U;i<all.size();++i) {
        const auto expectation=foreign.expect_slot(all.size()-1U-i);
        if(!expectation) return false;
        all[i]={*expectation,solid,solid};
    }
    const auto full=foreign.put_pair_batch_below(all,work,unlimited,writer,*stage8);
    if(full.status!=S::stored || full.count!=all.size() ||
        foreign.charge().live_pairs!=all.size()) return false;
    std::size_t capacity=0U;
    for(std::size_t i=0U;i<all.size();++i) {
        const auto charge=foreign.charge(full.tickets[i]);
        if(!charge || !exact(foreign,full.tickets[i],solid,solid) ||
            charge->anchor_capacity>unlimited-capacity ||
            charge->target_capacity>unlimited-capacity-charge->anchor_capacity) return false;
        capacity+=charge->anchor_capacity+charge->target_capacity;
    }
    if(foreign.charge().record_capacity_bytes!=capacity ||
        foreign.charge().retained_bytes!=sizeof(Pool)+capacity) return false;
    for(const auto& t : full.tickets)
        if(foreign.erase(t)!=S::erased || foreign.charge(t)) return false;
    if(foreign.charge().live_pairs!=0U || foreign.charge().record_capacity_bytes!=0U ||
        !exact(pool,good.tickets[0],replacement,replacement) ||
        !exact(pool,good.tickets[1],solid,solid) ||
        !exact(pool,n.ticket,raw,neighbor) || !exact(pool,fresh_result.tickets[0],solid,solid) ||
        solid!=saved_solid || replacement!=saved_replacement || neighbor!=saved_neighbor ||
        raw!=saved_raw) return false;
    if(report && (std::puts("FLITZ_RAM_ANCHOR_BATCH_R1 max_pairs=8 preflight=10 late_quota=YES equality_plus_one=YES "
        "request_order=YES neighbor=YES stale_aba=YES exact=YES timing=NO physical=NO")<0 ||
        std::fflush(stdout)!=0)) return false;
    return true;
}
} // namespace flitzram::experimental::adaptive_page::contract
