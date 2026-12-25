#pragma once

// Original shared contract fixture for portable and native test entry points.
// Only the native entry exercises stock CNG SHA-256. No supplier code or
// portable substitute cryptographic primitive is implemented here.
#include "arena_ingest_fixture.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <memory>
#include <stdexcept>
#include <type_traits>

namespace flitzram::experimental::adaptive_page::ingest_test {
inline void require(bool ok,const char* label) {
    if (!ok) throw std::runtime_error(label);
}

struct Work {
    Arena::WriteScratch writer{};
    Arena::ReadScratch reader{};
    std::array<Octet,chunk_bytes> input{};
    std::array<Octet,chunk_bytes+2U> guard{};
};

inline constexpr std::size_t generous_retained = Arena::max_bytes*2U;
inline constexpr std::size_t generous_stage = Arena::max_bytes*3U;

[[nodiscard]] inline ArenaIngestDigest pin(Fixture fixture,std::size_t count) {
    const auto value = expected(fixture,count);
    require(value.has_value(),"fixture-pin");
    return *value;
}
inline void empty(const Arena& owner) {
    const auto charge = owner.charge();
    require(charge.valid && !charge.ready && charge.chunks == 0U &&
        charge.logical_size == 0U && charge.record_capacity_bytes == 0U &&
        charge.object_bytes == sizeof(Arena) &&
        charge.retained_bytes == sizeof(Arena),"empty-owner");
}
inline void cold(const Arena& owner,Work& work,Fixture fixture,std::size_t count) {
    const auto read_budget = Arena::named_read_scratch_bytes();
    for (std::size_t i = count; i != 0U; --i) {
        work.guard.fill(0xa7U);
        const auto out = Output{work.guard}.subspan(1U,chunk_bytes);
        require(owner.read_into((i-1U)*chunk_bytes,out,work.reader,read_budget) ==
            Arena::Status::restored && matches(fixture,i-1U,View{out}) &&
            work.guard.front() == 0xa7U && work.guard.back() == 0xa7U,"cold-full");
    }
    for (std::size_t i = 1U; i < count; ++i) {
        std::array<Octet,16U> bytes{};
        require(fill(fixture,i-1U,Output{work.input}),"cross-source-left");
        std::copy_n(work.input.end()-8,8,bytes.begin());
        require(fill(fixture,i,Output{work.input}),"cross-source-right");
        std::copy_n(work.input.begin(),8,bytes.begin()+8);
        work.guard.fill(0xa7U);
        const auto out = Output{work.guard}.subspan(1U,bytes.size());
        require(owner.read_into(i*chunk_bytes-8U,out,work.reader,read_budget) ==
            Arena::Status::restored && std::equal(bytes.begin(),bytes.end(),out.begin()) &&
            work.guard.front() == 0xa7U && work.guard[bytes.size()+1U] == 0xa7U &&
            work.guard.back() == 0xa7U,"cold-cross");
    }
    work.guard.fill(0xa7U);
    require(owner.read_into(count*chunk_bytes-1U,Output{work.guard}.subspan(1U,2U),
        work.reader,read_budget) == Arena::Status::extent &&
        std::all_of(work.guard.begin(),work.guard.end(),[](Octet byte) {return byte == 0xa7U;}),
        "cold-bounds");
}

template<class Builder>
void append_one(Builder& transaction,Work& work,Fixture fixture,std::size_t ordinal) {
    using S = typename Builder::Status;
    require(fill(fixture,ordinal,Output{work.input}),"append-source");
    require(transaction.append(ordinal,View{work.input},work.writer)==S::accepted,"append");
    work.input.fill(0xe7U); // no retained source view
}

template<class Builder>
[[nodiscard]] Arena::Charge success(Arena& owner,Work& work,Fixture fixture,
    std::size_t n,std::size_t retained=generous_retained,
    std::size_t stage=generous_stage) {
    using S = typename Builder::Status;
    using State = typename Builder::State;
    static_assert(!std::is_copy_constructible_v<Builder> && !std::is_move_constructible_v<Builder>);
    auto transaction = std::make_unique<Builder>();
    empty(owner);
    require(transaction->begin(n*chunk_bytes,pin(fixture,n),retained,
        Builder::named_write_scratch_bytes(),stage)==S::opened,"begin");
    const auto opened = transaction->observe();
    require(opened.state==State::open && opened.first_failure==S::none &&
        !opened.provider_retirement_known && opened.expected_chunks==n &&
        opened.accepted_chunks==0U && opened.accepted_record_capacity==0U &&
        opened.provider_declared_bytes<=Builder::provider_named_cap,"opened-state");
    std::size_t previous{};
    for (std::size_t ordinal=0U; ordinal<n; ++ordinal) {
        append_one(*transaction,work,fixture,ordinal);
        const auto accepted=transaction->observe();
        require(accepted.state==State::open && accepted.first_failure==S::none &&
            accepted.accepted_chunks==ordinal+1U && accepted.accepted_record_capacity>previous &&
            accepted.named_stage_base+accepted.accepted_record_capacity<=stage,"progress");
        previous=accepted.accepted_record_capacity;
        empty(owner);
    }
    require(transaction->finish(owner)==S::published,"publish");
    const auto published=transaction->observe();
    const auto charge=owner.charge();
    require(published.state==State::published && published.first_failure==S::none &&
        published.provider_retirement_known && published.accepted_chunks==n &&
        charge.valid && charge.ready && charge.chunks==n &&
        charge.logical_size==n*chunk_bytes && charge.object_bytes==sizeof(Arena)+n*sizeof(Arena::Chunk) &&
        charge.record_capacity_bytes==previous &&
        published.accepted_record_capacity==charge.record_capacity_bytes &&
        charge.retained_bytes==charge.object_bytes+charge.record_capacity_bytes &&
        charge.retained_bytes<retained,"published-state");
    require(transaction->append(n,View{work.input},work.writer)==S::state &&
        transaction->finish(owner)==S::state && transaction->abort()==S::state &&
        transaction->begin(n*chunk_bytes,pin(fixture,n),retained,
            Builder::named_write_scratch_bytes(),stage)==S::state,"published-one-shot");
    transaction.reset();
    cold(owner,work,fixture,n);
    return charge;
}

template<class Builder>
void failed(Builder& transaction,Arena& owner,Work& work,typename Builder::Status first,
            bool retired=true) {
    using S = typename Builder::Status;
    using State = typename Builder::State;
    const auto observed=transaction.observe();
    require(observed.state==State::failed && observed.first_failure==first &&
        observed.accepted_chunks==0U && observed.accepted_record_capacity==0U &&
        observed.provider_retirement_known==retired,"sticky-failure");
    require(transaction.append(0U,View{work.input},work.writer)==S::state &&
        transaction.finish(owner)==S::state && transaction.abort()==S::state &&
        transaction.begin(chunk_bytes,pin(Fixture::zero,1U),generous_retained,
            Builder::named_write_scratch_bytes(),generous_stage)==S::state &&
        transaction.observe().first_failure==first &&
        transaction.observe().provider_retirement_known==retired,"failed-one-shot");
    empty(owner);
}

template<class Builder>
void ordinary_refusals(Work& work) {
    using S = typename Builder::Status;
    const auto scratch=Builder::named_write_scratch_bytes();
    const auto min1=Builder::minimum_named_stage_bytes(chunk_bytes);
    const auto min2=Builder::minimum_named_stage_bytes(2U*chunk_bytes);
    require(min1 && min2 && *min2>*min1 &&
        !Builder::minimum_named_stage_bytes(0U) &&
        !Builder::minimum_named_stage_bytes(chunk_bytes-1U) &&
        !Builder::minimum_named_stage_bytes(Arena::max_bytes+chunk_bytes),"stage-geometry");
    Arena target;
    {
        const auto early=[&](std::size_t logical,std::size_t quota,std::size_t work_limit,
                            std::size_t stage, S status) {
            Builder b;
            require(b.begin(logical,pin(Fixture::zero,1U),quota,work_limit,stage)==status,"early-refusal");
            failed(b,target,work,status);
        };
        early(0U,generous_retained,scratch,generous_stage,S::extent);
        early(chunk_bytes-1U,generous_retained,scratch,generous_stage,S::extent);
        early(Arena::max_bytes+chunk_bytes,generous_retained,scratch,generous_stage,S::extent);
        early(chunk_bytes,generous_retained,scratch-1U,generous_stage,S::scratch_quota);
        early(chunk_bytes,sizeof(Arena)+sizeof(Arena::Chunk),scratch,generous_stage,S::quota);
        early(chunk_bytes,generous_retained,scratch,*min1-1U,S::staging_quota);
    }
    const auto started=[&](Builder& b,std::size_t n=1U,std::size_t quota=generous_retained,
                            std::size_t stage=generous_stage) {
        require(b.begin(n*chunk_bytes,pin(Fixture::zero,n),quota,scratch,stage)==S::opened,"trial-open");
    };
    {
        Builder b; started(b);
        require(b.append(1U,View{work.input},work.writer)==S::sequence,"ordinal");
        failed(b,target,work,S::sequence);
    }
    {
        Builder b; started(b,2U); append_one(b,work,Fixture::zero,0U);
        require(b.append(0U,View{work.input},work.writer)==S::sequence,"duplicate");
        failed(b,target,work,S::sequence);
    }
    {
        Builder b; started(b); append_one(b,work,Fixture::zero,0U);
        require(b.append(1U,View{work.input},work.writer)==S::sequence,"excess");
        failed(b,target,work,S::sequence);
    }
    {
        Builder b; started(b);
        require(b.append(0U,View{work.input}.first(chunk_bytes-1U),work.writer)==S::extent,"short");
        failed(b,target,work,S::extent);
    }
    {
        Builder b; started(b);
        require(b.append(0U,View{work.writer.staged},work.writer)==S::overlap,"scratch-alias");
        failed(b,target,work,S::overlap);
    }
    {
        Builder b; started(b,2U); append_one(b,work,Fixture::zero,0U);
        require(b.finish(target)==S::sequence,"incomplete");
        failed(b,target,work,S::sequence);
    }
    {
        Builder b; started(b);
        require(b.begin(chunk_bytes,pin(Fixture::zero,1U),generous_retained,scratch,generous_stage)==S::state,
            "second-begin");
        failed(b,target,work,S::state);
    }
    {
        Builder b; started(b,2U); append_one(b,work,Fixture::zero,0U);
        require(b.abort()==S::aborted,"abort");
        failed(b,target,work,S::aborted);
    }
    {
        Builder b;
        auto digest=pin(Fixture::zero,1U); digest[0]^=Octet{1U};
        require(b.begin(chunk_bytes,digest,generous_retained,scratch,generous_stage)==S::opened,"bad-pin-open");
        append_one(b,work,Fixture::zero,0U);
        require(b.finish(target)==S::digest_mismatch,"bad-pin");
        failed(b,target,work,S::digest_mismatch);
    }
    std::size_t actual1{};
    {
        Arena exact;
        actual1=success<Builder>(exact,work,Fixture::zero,1U,generous_retained,*min1).retained_bytes;
    }
    {
        Builder b; started(b,1U,actual1);
        require(fill(Fixture::zero,0U,Output{work.input}),"quota-source");
        require(b.append(0U,View{work.input},work.writer)==S::quota,"strict-equal");
        failed(b,target,work,S::quota);
    }
    {
        Arena exact;
        require(success<Builder>(exact,work,Fixture::zero,1U,actual1+1U,*min1).retained_bytes==actual1,
            "strict-plus-one");
    }
    {
        Builder b; started(b,2U,generous_retained,*min2);
        append_one(b,work,Fixture::zero,0U);
        require(fill(Fixture::zero,1U,Output{work.input}),"late-stage-source");
        require(b.append(1U,View{work.input},work.writer)==S::staging_quota,"late-stage");
        failed(b,target,work,S::staging_quota);
    }
    {
        Arena occupied;
        require(fill(Fixture::zero,0U,Output{work.input}),"occupied-source");
        const auto old_stage=Arena::minimum_named_stage_bytes(sizeof(Arena),1U);
        require(old_stage.has_value() &&
            occupied.put_all_below(View{work.input},work.writer,generous_retained,scratch,*old_stage)==
            Arena::Status::stored,"existing-owner");
        const auto old=occupied.charge();
        Builder b; started(b); append_one(b,work,Fixture::zero,0U);
        require(b.finish(occupied)==S::target_not_empty,"occupied-target");
        failed(b,target,work,S::target_not_empty);
        require(occupied.charge().retained_bytes==old.retained_bytes,"old-charge");
        cold(occupied,work,Fixture::zero,1U);
    }
}
} // namespace flitzram::experimental::adaptive_page::ingest_test
