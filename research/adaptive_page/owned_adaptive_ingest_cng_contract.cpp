// Original Windows x64 stock CNG incremental SHA-256 and fresh-owner test.
// No imported crypto implementation, FIPS validation, authentication,
// system-wide memory claim, non-owner process or product admission.
#if !defined(_WIN32) || !defined(_WIN64) || !defined(_M_X64) || defined(_M_ARM64) || defined(_M_ARM64EC)
#error This witness requires the qualified native Windows x64 process.
#endif
#include "ingest_cng_sha256.hpp"
#include "arena_ingest_contract_tests.hpp"

#include <cstdio>
#include <string_view>

namespace t=flitzram::experimental::adaptive_page::ingest_test;
namespace a=flitzram::experimental::adaptive_page;
namespace {
[[nodiscard]] a::View bytes(std::string_view value) noexcept {
    return {reinterpret_cast<const a::Octet*>(value.data()),value.size()};
}
void known_answer(std::string_view left,std::string_view right,const a::ArenaIngestDigest& expected) {
    a::CngArenaSha256 provider;
    t::require(provider.begin(left.size()+right.size()),"cng-known-begin");
    t::require(provider.named_extra_bytes()!=0U &&
        provider.named_extra_bytes()<=a::CngArenaSha256::maximum_named_extra_bytes,"cng-named-cap");
    t::require(provider.update(bytes(left)) && provider.update(bytes(right)),"cng-known-update");
    a::ArenaIngestDigest observed{};
    const bool finished=provider.finish(observed);
    const bool retired=provider.retire();
    t::require(finished && retired && observed==expected,"cng-known-answer");
    t::require(!provider.finish(observed) && !provider.begin(0U) && provider.retire(),"cng-one-shot");
}
}

int main() {
    try {
        using B=a::FreshArenaIngest;
        known_answer("","",t::hex_digest("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        known_answer("a","bc",t::hex_digest("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        known_answer("abcdbcdecdefdefgefghfghighijh","ijkijkljklmklmnlmnomnopnopq",
            t::hex_digest("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
        auto work=std::make_unique<t::Work>();
        t::ordinary_refusals<B>(*work);
        std::size_t z{},p{},s{};
        {
            t::Arena owner;
            z=t::success<B>(owner,*work,t::Fixture::zero,256U).retained_bytes;
        }
        {
            t::Arena owner;
            p=t::success<B>(owner,*work,t::Fixture::paired_near,256U).retained_bytes;
        }
        {
            t::Arena owner;
            s=t::success<B>(owner,*work,t::Fixture::paired_near,3U).retained_bytes;
        }
        std::printf("fresh_arena_ingest portable_fixture=NO native_sha256=YES known_answers=3 chunks_each=256 logical_each=16777216 arena_object=%zu chunk_object=%zu zero_retained=%zu paired_retained=%zu short_retained=%zu ordinary_refusals=18 cold_reverse_cross=YES\n",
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
