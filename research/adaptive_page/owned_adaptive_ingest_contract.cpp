// Original portable fresh-owner contract test. Its closed fixture checker
// is deliberately not SHA-256, authentication or a production provider.
#include "arena_ingest_contract_tests.hpp"

#include <cstdio>

namespace t = flitzram::experimental::adaptive_page::ingest_test;
namespace a = flitzram::experimental::adaptive_page;
namespace {
enum class Fault { none, begin, over_cap, update, finish, retire };
struct Calls { std::size_t begin{}, update{}, finish{}, retire{}; };

// One test-only provider type avoids multiplying the large owner template.
// A serialized fixture choice is copied privately before the first byte.
class FixtureDigest final {
public:
    static constexpr std::size_t maximum_named_extra_bytes=64U;
    inline static Calls calls{};
    static void choose(t::Fixture fixture,Fault fault=Fault::none) noexcept {
        selected_fixture_=fixture; selected_fault_=fault; calls={};
    }
    [[nodiscard]] bool begin(std::size_t length) noexcept {
        ++calls.begin;
        if (begun_ || retired_ || length==0U || length%t::chunk_bytes!=0U) return false;
        begun_=true;
        fixture_=selected_fixture_; fault_=selected_fault_;
        count_=length/t::chunk_bytes;
        return fault_!=Fault::begin && t::expected(fixture_,count_).has_value();
    }
    [[nodiscard]] std::size_t named_extra_bytes() const noexcept {
        return fault_==Fault::over_cap ? maximum_named_extra_bytes+1U : 0U;
    }
    [[nodiscard]] bool update(a::View bytes) noexcept {
        ++calls.update;
        if (!begun_ || retired_ || finished_ || accepted_>=count_ || fault_==Fault::update ||
            !t::matches(fixture_,accepted_,bytes)) return false;
        ++accepted_;
        return true;
    }
    [[nodiscard]] bool finish(a::ArenaIngestDigest& digest) noexcept {
        ++calls.finish;
        if (!begun_ || retired_ || finished_ || accepted_!=count_ || fault_==Fault::finish) return false;
        const auto value=t::expected(fixture_,count_);
        if (!value) return false;
        finished_=true;
        digest=*value;
        return true;
    }
    [[nodiscard]] bool retire() noexcept {
        ++calls.retire;
        if (retired_) return false;
        retired_=true;
        return fault_!=Fault::retire;
    }
private:
    inline static t::Fixture selected_fixture_=t::Fixture::zero;
    inline static Fault selected_fault_=Fault::none;
    t::Fixture fixture_{t::Fixture::zero};
    Fault fault_{Fault::none};
    std::size_t count_{}, accepted_{};
    bool begun_{}, finished_{}, retired_{};
};

void provider_failure(t::Work& work,Fault mode) {
    using P=FixtureDigest;
    using B=a::BasicFreshArenaIngest<P>;
    using S=typename B::Status;
    const auto fail_status=mode==Fault::retire ? S::digest_retirement : S::digest_provider;
    P::choose(t::Fixture::zero,mode);
    t::Arena target;
    {
        B b;
        const auto initial=b.begin(t::chunk_bytes,t::pin(t::Fixture::zero,1U),
            t::generous_retained,B::named_write_scratch_bytes(),t::generous_stage);
        if (mode==Fault::begin || mode==Fault::over_cap) {
            t::require(initial==fail_status,"provider-begin");
        } else {
            t::require(initial==S::opened,"provider-open");
            t::require(t::fill(t::Fixture::zero,0U,a::Output{work.input}),"provider-source");
            const auto update=b.append(0U,a::View{work.input},work.writer);
            if (mode==Fault::update) {
                t::require(update==fail_status,"provider-update");
            } else {
                t::require(update==S::accepted && b.finish(target)==fail_status,"provider-finish-retire");
            }
        }
        t::failed(b,target,work,fail_status,mode!=Fault::retire);
    }
    const bool early=mode==Fault::begin || mode==Fault::over_cap;
    t::require(P::calls.begin==1U && P::calls.update==(early?0U:1U) &&
        P::calls.finish==((early || mode==Fault::update)?0U:1U) && P::calls.retire==1U,
        "provider-one-retirement");
}

void checker_and_destructor(t::Work& work) {
    using P=FixtureDigest;
    using B=a::BasicFreshArenaIngest<P>;
    using S=B::Status;
    t::Arena target;
    P::choose(t::Fixture::zero);
    {
        B b;
        t::require(b.begin(t::chunk_bytes,t::pin(t::Fixture::zero,1U),
            t::generous_retained,B::named_write_scratch_bytes(),t::generous_stage)==S::opened,
            "checker-begin");
        work.input.fill(0U); work.input[123U]=1U;
        t::require(b.append(0U,a::View{work.input},work.writer)==S::digest_provider,"checker-mismatch");
        t::failed(b,target,work,S::digest_provider);
    }
    t::require(P::calls.begin==1U && P::calls.update==1U && P::calls.finish==0U &&
        P::calls.retire==1U,"checker-retirement");
    P::calls={};
    {
        B b;
        t::require(b.begin(2U*t::chunk_bytes,t::pin(t::Fixture::zero,2U),
            t::generous_retained,B::named_write_scratch_bytes(),t::generous_stage)==S::opened,
            "destructor-begin");
        t::append_one(b,work,t::Fixture::zero,0U);
    }
    t::empty(target);
    t::require(P::calls.begin==1U && P::calls.update==1U && P::calls.finish==0U && P::calls.retire==1U,
        "destructor-retirement");
}
}

int main() {
    try {
        using B=a::BasicFreshArenaIngest<FixtureDigest>;
        FixtureDigest::choose(t::Fixture::zero);
        auto work=std::make_unique<t::Work>();
        t::ordinary_refusals<B>(*work);
        provider_failure(*work,Fault::begin);
        provider_failure(*work,Fault::over_cap);
        provider_failure(*work,Fault::update);
        provider_failure(*work,Fault::finish);
        provider_failure(*work,Fault::retire);
        checker_and_destructor(*work);
        std::size_t z{},p{},s{};
        FixtureDigest::choose(t::Fixture::zero);
        {
            t::Arena owner;
            z=t::success<B>(owner,*work,t::Fixture::zero,256U).retained_bytes;
        }
        FixtureDigest::choose(t::Fixture::paired_near);
        {
            t::Arena owner;
            p=t::success<B>(owner,*work,t::Fixture::paired_near,256U).retained_bytes;
        }
        {
            t::Arena owner;
            s=t::success<B>(owner,*work,t::Fixture::paired_near,3U).retained_bytes;
        }
        std::printf("fresh_arena_ingest portable_fixture=YES native_sha256=NO chunks_each=256 logical_each=16777216 arena_object=%zu chunk_object=%zu zero_retained=%zu paired_retained=%zu short_retained=%zu ordinary_refusals=18 provider_refusals=6 destructor_retirement=YES cold_reverse_cross=YES\n",
            sizeof(t::Arena),sizeof(t::Arena::Chunk),z,p,s);
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr,"fresh_arena_ingest HOLD %s\n",e.what());
        return 1;
    } catch (...) {
        std::fputs("fresh_arena_ingest HOLD unknown\n",stderr);
        return 1;
    }
}
