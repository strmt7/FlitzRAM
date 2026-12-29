// Original fixed invented split16 handoff. No native calls or actual handles.
// Caller keeps this nonmoving object, external receipt and any outer owner
// graph alive until known retirement. A destructor is not native retirement.
#pragma once
#include "../hardware_r7c/tile_r7c_fixture.hpp"
#include "../split16_predecessor_bridge.hpp"
#include "../../common_cpu_block/owned_stable_radix_predecessor.hpp"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>

namespace flitz::research::split16_tiny_handoff {
namespace tr=flitz::research::tile_r7c;
namespace rb=flitz::research::split16_rank_bridge;
namespace prior=flitz::research::stable_radix_predecessor;
using U32=std::uint32_t;
using Bytes=rb::Bytes;
using Words=rb::Words;
using Identity=rb::FrameIdentity;
inline constexpr std::size_t logical=260U,keys=257U,passes=8U;
inline constexpr U32 stage_owners=6U,resource_owners=16U,host_owners=7U;
inline constexpr std::size_t named=52524U;
static_assert(prior::named(logical)==8208U&&named==32768U+2056U+260U+1040U+8192U+8208U);
static_assert(named<=65536U&&tr::role_count==rb::role_count);
enum class Phase:std::uint8_t {idle,resource_ready,stage_ready,submitted,fenced,map_ready,
    awaiting_unmap,stage_retire,resource_retire,final,host,refused,held,complete};
enum class Reason:std::uint8_t {none,width,extent,source,pass,half,shift,offset,alias,layout,
    cancel,data,stage_receipt,fence,map,unmap,stage_retire,resource_retire,native_known,previous,
    capture_shape,host_retire,identity,protocol};
enum class Compared:std::uint8_t {equal,mismatch,held};

struct Facts {
    U32 acquired{},retired{};
    bool known{},stage_empty{},resources_empty{},unmapped{},pending{},host_empty{};
};
struct Counters {
    U32 accepted{},attempts{},fences{},stages_retired{},equal_stages{},resources_started{},resources_retired{};
    U32 compared_bytes{},groups{},threads{};
    constexpr bool operator==(const Counters&) const noexcept=default;
};
struct Receipt {
    U32 width{};
    Counters counts{};
    std::array<Identity,passes> frames{};
    Identity previous{};
    constexpr bool operator==(const Receipt&) const noexcept=default;
};
struct Request {
    U32 width{};
    std::size_t number{};
    rb::Half half{};
    U32 shift{},offset{};
    Bytes source{};
    tr::Layout layout{};
    bool cancelled{};
};

[[nodiscard]] constexpr std::array<std::byte,logical> fixed_source() noexcept {
    constexpr std::array<unsigned,32> motif{
        16,32,170,187,48,64,170,187,16,32,204,221,16,32,170,187,
        0,0,255,255,255,255,0,0,16,32,170,187,49,64,204,221};
    std::array<std::byte,logical> result{};
    for(std::size_t i=0;i<result.size();++i)result[i]=static_cast<std::byte>(motif[i%motif.size()]);
    return result;
}
[[nodiscard]] constexpr unsigned nibble(char c) noexcept {
    return c>='0'&&c<='9'?static_cast<unsigned>(c-'0'):
        c>='a'&&c<='f'?10U+static_cast<unsigned>(c-'a'):16U;
}
[[nodiscard]] constexpr bool hash_matches(const rb::digest::Digest& value,std::string_view text) noexcept {
    if(text.size()!=64U)return false;
    for(std::size_t i=0;i<value.size();++i){
        const auto a=nibble(text[2U*i]),b=nibble(text[2U*i+1U]);
        if(a>15U||b>15U||std::to_integer<unsigned>(value[i])!=16U*a+b)return false;
    }
    return true;
}
inline constexpr std::string_view source_pin="125ae39cb1961a01cadaa7c6f291261b449ce1ac7438f638b1a416ced8c725ad";
inline constexpr std::string_view previous_pin="0501be229e6a8f85777325c162cb339223f2df9d7c6ba8b1ab0581570727b8ce";
inline constexpr std::array<std::array<std::string_view,passes>,2> frame_pins{{
    {{"6cf6b31c5cdbf12a365fd21314d915f0f5fe587eec28a666eace6a2aedb00a36",
      "e5b54ff8047e7c1a4306dc4ede56a49f8307234099ed812109e4e61c6907044b",
      "49e0414be1d78df1986cfc0f25a278addc1d2df9e97d73da9209611744b0cfc8",
      "133ab43b0fcad86b70c6ecaa4836c0fd6d05bc64c944c23a9feb92a11b861117",
      "227a22ba658c6ec22ed5adbbc77e47559c7401a5657f11d6c1487d943d472f40",
      "c6e368d967be575e49e918461e8616bc50f602970c945b31118efac09904c2f1",
      "02dade76947b032edc97ef87f54c4e43bb0654c7fb57bc59b5a3c70281dad62a",
      "1b23f58b064ff0df22a014f5bcc6acc60db6fa47f84e06ed1ccb4ade1c8dc31a"}},
    {{"521c0e74dc8cb7b05949a725f15827b8d1a7aa3588ba68b5423b763e2f375207",
      "e5f7842235a08e6f8a1914b54ae55f91edefb3a488fc2f51b39d964e69c9b97b",
      "610627753240962b146bf04b402b420f82a99c05a349e57cbfb2b5d4a5ff6f87",
      "5a0bfc287c8e19f0798b1246b14dbffc36f4c726a8a3b32bd4deab8489481940",
      "e4cb0a8a498ecb85496eef529172f5fcad198a0291d5abd1ec5cd8b5e117f317",
      "dd93db8d95639760aa1ee98aac92394654c250251a36c9f1afcfa06ad2faa4ea",
      "8ac2fb66369b77fdda8fb653a7f9a93ea5d2ff612716b62751cc6cbe29abad34",
      "a2483e556e1b989aa77ef5d40c43e85e37c94c6863817cc6b99978d5e0daaf3b"}}
}};
inline constexpr std::array<std::array<std::array<std::string_view,4>,passes>,2> stage_pins{{
    {{
        {{"e28adfc6a1cf8ef517a8a3919f0a95595c0c30705fee634d3527980dc07c60dd",
          "d96aa2f9ec1c9028eaec4c994e9c08658b103ca8fed9a0b9bfee6ea02ee4de39",
          "5235d0ed73654d75d2fe0da4873e9f80db6b84983a71602ab3aaa4f8d1de232f",
          "11def6f29a8819a1778dfcb8c605bde0fcbcf41c3ca643a9862b936791c257ce"}},
        {{"fbca5f190267f54d64f13995f97b1b1e54b7013ff5663ff12cb30faa76554410",
          "5a7f1f7061f58a11f00877ad7b0a060697ccbd59ea8a28dbd728563c47ef3ec2",
          "54d31607fe9b000d91c6dc065f7b60bc9e7b6aca8cf37020c572a2466fabbfe9",
          "778e7cf0698fc30f4a26d406fa7d9e70898f021e733ec44c3fe2494935713968"}},
        {{"575f7d959110f2dc692be4e20100496efa4c68d49ce66d991361e3615a19b948",
          "bcc3fdbdb3093fcaaf71bd9cae5379151a903c0cc949ae1aaae2b2656d7f3631",
          "5e53ee0caeef4202d6d0754633fab826b790bc86b15782d95b52a6740195699f",
          "75802a3f514de56c1c49382bc8e7c25a7c78dc0b680d220baedba7b7a0952ae4"}},
        {{"6fd90abb06d4d6391c9a258ed995b8b2605d34db119ca1971abf081edceeb178",
          "34b186c0063c6ac7abf148d67683172f912b2642698a73f7d23d6c3f01ea90a2",
          "b4144c29d9d88a3ad2d855c2950468f332e0214109c450fc2ab94afff90b2070",
          "534ebe16ad84f0f66fa419cdd926bc730728edeb0c9f9ae4b606b39b4dc4a32a"}},
        {{"16ec27303ca80524a439c26e0b6905af7365023fb62775c686d7895d36b2772c",
          "88ab5d6e1a41a89e4198d9c30a7f4e4543f3d93d69436f60d4a64ce0d270c574",
          "f050411cfe4c9655e91c73f0eef3876e06cc3c537e39504d606b76aa09d286ce",
          "0783149c50a7ec2ee1aa9f0c649b46dfe46189d662f3d7fe544dbb67581bb3b6"}},
        {{"c2a565675edc0e11ef630552db2ed41bd8412d44b231b0df643882e8d3b865d6",
          "a79428475cdf69e6cb634a953d391bfbe60b8e8354d11c0d899b9b643d5f89ad",
          "247eb8c2e6a370e639b4b7bc15282548444ed47ea56d302378c01d9607d352ee",
          "843a389c30a40991585e32caae541be67eb510817bd10ff3fd2685a109cfe1df"}},
        {{"ca2cf5ce986ceb98274abccaf41051ae438a6687e2a23560c44d93d0eee36851",
          "4f38847fcab31a51bbbf323ac9f6cb0d1783e8f75cee34940109428870c17d7e",
          "f050411cfe4c9655e91c73f0eef3876e06cc3c537e39504d606b76aa09d286ce",
          "6e39b666660b9bfbb551b90e424223ac0906b1cb3a8927cd3b068e2891e67d2f"}},
        {{"42cc283a941966feab0ab1e772ad70a75afc68393bd1a90053eabc21ce927df8",
          "b8336763ff6bed9dc735c9de32ef57a23fa8568ddc265d92829b2d0f29717869",
          "f254263e2ff0122df62855f882eb9266bf0a8ae244c53f8e8122925e3d112130",
          "7e17fa5ed5ac24966c01880e80be4823aa1628374e35b262a995e4637e2f536c"}}
    }},
    {{
        {{"1080875e5151ed74c10f5e04107ff3ad1d29bf7adeeb2621647ed348533a10c2",
          "3fe47db5aad716157bb90ba4fa87bab7ff1bc6cd077f7943cc7edcd2fdd1e39b",
          "5235d0ed73654d75d2fe0da4873e9f80db6b84983a71602ab3aaa4f8d1de232f",
          "0e39f111ca39253f7376c17622efd48eb19280fd4b1f25f78c920a1d6d1da287"}},
        {{"4e1bbe61b48aa9cfdc016dd1464f6a3ff45a844826ac17caa3cadcdc92faa125",
          "8505eeb4b30b65e56aa5cfd8f39d4d5fd9fabfabab17ef84b0f7c6dc671918aa",
          "54d31607fe9b000d91c6dc065f7b60bc9e7b6aca8cf37020c572a2466fabbfe9",
          "36b5a3f9db95fbb90072cb9fafe5f53db2137e98a9d107f8619060d2184991eb"}},
        {{"5b0b39449f90e5973a955923f6dc7516783681f29be4f5def2565371036ed63c",
          "e49e9f12e81eb4ea342381c93073b247124564022219a44b23a9278ddca170de",
          "5e53ee0caeef4202d6d0754633fab826b790bc86b15782d95b52a6740195699f",
          "54be87f04a1eb07f41011e884ee8bab0e782eb1a26e19b57320e32f93b2c7c1b"}},
        {{"161bef0290f4298b9408f4ffc863c4a0cd8e6e3528f3b4846d592cf3cff311d2",
          "f6b7f95e3f2b178abfdd9e6c78712c139c80b13636be2410565979537c69b202",
          "b4144c29d9d88a3ad2d855c2950468f332e0214109c450fc2ab94afff90b2070",
          "6559c33c2cc51e58fd44655374b057e74ee6a3bfdc5ec03d48030c3551c8cacc"}},
        {{"ba8a40c624cf6696da56d292567e5532386eda6123db68d45bfc45f831d03e9c",
          "c39c0c86ebf708da20ef3f0ef921b317f4ab9db9264b1ec31201f2cdc7920241",
          "f050411cfe4c9655e91c73f0eef3876e06cc3c537e39504d606b76aa09d286ce",
          "d8fff7b4e894a466694ae35858bb14157d1470fadfbc1f8096b681641c6f8e02"}},
        {{"d1d9e03b36a1f9fe3022c66b8b30802feb94567beff86f5c459931ac03ab95bf",
          "8044037249cd90800e26f557960e18122ce6bea7530fc4b579bf2c87588f20b0",
          "247eb8c2e6a370e639b4b7bc15282548444ed47ea56d302378c01d9607d352ee",
          "d94173ed9a6fafb47adfd44a60b86a0ce3ad469829c066c9dcd94db8bf15ab26"}},
        {{"cc7f60c441599a176c08e2848a91223c88f9ff1aaa941ba1533e90c682115e0c",
          "c39c0c86ebf708da20ef3f0ef921b317f4ab9db9264b1ec31201f2cdc7920241",
          "f050411cfe4c9655e91c73f0eef3876e06cc3c537e39504d606b76aa09d286ce",
          "4ea65eb1aad9cf0a9b749d7c5f74e50efb53ef88765038cff464629349ca5787"}},
        {{"9483862114413f17415e8f450c7b7bb7cc2241daae517eb0374fa6f94a457248",
          "70c23bf199392bad650fa019d5e893f30027f326397e0098a34c8766d55c587a",
          "f254263e2ff0122df62855f882eb9266bf0a8ae244c53f8e8122925e3d112130",
          "0586910bb27951b1375f2d82df8ce05c6205fc821448fd1275221022e5346bdc"}}
    }}
}};

[[nodiscard]] inline rb::PassView view(const tr::Fixture& f) noexcept {
    rb::PassView v{};
    for(std::size_t i=0;i<tr::role_count;++i)v.roles[i]=f.roles[i].view();
    v.constants=f.control;
    return v;
}
inline void clear(tr::Fixture& f) noexcept {
    f.control.fill(0U);
    for(auto& role:f.roles){role.words.fill(0U);role.used=0U;}
}
[[nodiscard]] constexpr tr::Layout layout_for(U32 width) noexcept {
    tr::Layout l{};
    if(width!=128U&&width!=256U)return l;
    const auto t=(static_cast<U32>(keys)+width-1U)/width;
    constexpr auto n=static_cast<U32>(keys);
    const std::array<U32,tr::role_count> counts{n,n,n,n,t*16U,t,t*16U,16U,16U,16U,1U,n,n,t};
    for(std::size_t i=0;i<counts.size();++i){l.offset[i]=l.total;l.bytes[i]=4U*counts[i];l.total+=l.bytes[i];}
    return l;
}
[[nodiscard]] constexpr bool same_layout(const tr::Layout& a,const tr::Layout& b) noexcept {
    return a.total==b.total&&a.offset==b.offset&&a.bytes==b.bytes;
}
[[nodiscard]] inline U32 little(Bytes b,std::size_t off) noexcept {
    U32 value=0U;
    for(unsigned i=0;i<4U;++i)value|=std::to_integer<U32>(b[off+i])<<(8U*i);
    return value;
}
[[nodiscard]] inline bool clean(const Facts& f,bool resources,bool host=false) noexcept {
    return f.known&&f.stage_empty&&f.resources_empty==resources&&f.unmapped&&!f.pending&&f.host_empty==host&&
        f.acquired>=f.retired;
}
[[nodiscard]] constexpr bool plus(U32 a,U32 b,U32 delta) noexcept {
    return b>=a&&b-a==delta;
}

template<U32 Width> class Bridge final {
    static_assert(Width==128U||Width==256U);
    static constexpr std::size_t profile=Width==128U?0U:1U;
  public:
    Bridge() noexcept {
        for(std::size_t i=0;i<keys;++i)current_[i]=static_cast<U32>(i);
        previous_.fill(rb::unavailable);
    }
    Bridge(const Bridge&)=delete;
    Bridge& operator=(const Bridge&)=delete;
    Bridge(Bridge&&)=delete;
    Bridge& operator=(Bridge&&)=delete;

    [[nodiscard]] Phase phase() const noexcept {return phase_;}
    [[nodiscard]] Reason reason() const noexcept {return reason_;}
    [[nodiscard]] Counters counts() const noexcept {return count_;}
    [[nodiscard]] Identity order_identity() const {
        rb::detail::FrameHash sha;
        sha.role(current_,nullptr);
        return sha.finish();
    }
    [[nodiscard]] bool has_publication() const noexcept {return phase_==Phase::complete;}
    // Borrowed expected data only for this known pass's upload and comparisons.
    // No observed slot, output order, or mutable child data escapes.
    [[nodiscard]] const tr::Fixture* expected() const noexcept {
        return phase_>=Phase::resource_ready&&phase_<=Phase::resource_retire?&expected_:nullptr;
    }
    // Caller owns the fixed receipt until graph retirement. Only known host
    // retirement can publish it; the same receiver is required on every pass.
    bool begin(const Request& req,Receipt& receipt,const Facts& base) {
        if(phase_!=Phase::idle)return false;
        if(req.width!=Width)return refuse(Reason::width);
        if(req.source.size()!=logical)return refuse(Reason::extent);
        if(req.number!=count_.accepted||req.number>=passes)return refuse(Reason::pass);
        if(req.half!=rb::half_for(req.number))return refuse(Reason::half);
        if(req.shift!=rb::shift_for(req.number))return refuse(Reason::shift);
        if(req.offset!=0U)return refuse(Reason::offset);
        const auto owner_bytes=std::as_bytes(std::span<const Bridge>(this,1U));
        const auto receipt_bytes=std::as_bytes(std::span<const Receipt>(&receipt,1U));
        if(rb::detail::overlap(req.source,owner_bytes)||rb::detail::overlap(receipt_bytes,owner_bytes)||
            rb::detail::overlap(req.source,receipt_bytes)||(receiver_!=nullptr&&receiver_!=&receipt))
            return refuse(Reason::alias);
        if(!std::ranges::equal(req.source,source_))return refuse(Reason::source);
        if(!same_layout(req.layout,layout_for(Width)))return refuse(Reason::layout);
        if(req.cancelled)return refuse(Reason::cancel);
        if(!clean(base,true)||base.acquired-base.retired!=host_owners||
            (count_.accepted!=0U&&(base.acquired!=owner_.acquired||base.retired!=owner_.retired)))
            return hold(Reason::resource_retire);
        try{
            plan_=rb::admit(logical,Width);
            source_hash_=rb::detail::source_hash(source_);
            if(!hash_matches(source_hash_,source_pin)||!build(req.number))return refuse(Reason::identity);
            rb::verify_pass(source_,plan_,req.number,req.half,req.shift,req.offset,current_,view(expected_),source_hash_);
            const auto f=rb::frame(view(expected_));
            if(!hash_matches(f.sha,frame_pins[profile][req.number])||f.bytes!=layout_for(Width).total+92U)
                return refuse(Reason::identity);
        }catch(const rb::Hold&){return refuse(Reason::identity);}
        receiver_=&receipt;owner_=base;layout_=req.layout;stage_=1U;
        compared_equal_=false;captured_=false;pending_failure_=Reason::none;
        ++count_.resources_started;phase_=Phase::resource_ready;
        return true;
    }
    bool resources_ready(const Facts& now) noexcept {
        if(terminal())return false;
        if(phase_!=Phase::resource_ready||!clean(now,false)||
            !plus(owner_.acquired,now.acquired,resource_owners)||now.retired!=owner_.retired)
            return hold(Reason::resource_retire);
        owner_=now;phase_=Phase::stage_ready;return true;
    }
    bool submitted(U32 stage) noexcept {
        if(terminal())return false;
        if(phase_!=Phase::stage_ready||stage!=stage_||count_.attempts>=32U)
            return hold(Reason::stage_receipt);
        ++count_.attempts;phase_=Phase::submitted;return true;
    }
    bool fence(U32 ordinal,bool known) noexcept {
        if(terminal())return false;
        if(phase_!=Phase::submitted||!known||ordinal!=count_.attempts)
            return hold(Reason::fence);
        ++count_.fences;phase_=Phase::fenced;return true;
    }
    bool missing_stage() noexcept {
        if(terminal())return false;
        return hold(phase_==Phase::submitted?Reason::stage_receipt:Reason::protocol);
    }
    // Pre-Map extent/slot gate only. No pointer to a private mutable slot is
    // returned. Actual mapped storage is checked again after the fake/real Map.
    bool map_ready(U32 stage,std::size_t first_extent,std::size_t second_extent) noexcept {
        if(terminal())return false;
        const auto a=std::as_bytes(std::span<const tr::Fixture>(&expected_,1U));
        const auto b=std::as_bytes(std::span<const tr::Fixture>(&observed_,1U));
        if(phase_!=Phase::fenced||stage!=stage_||!same_layout(layout_,layout_for(Width))||
            first_extent!=layout_.total||second_extent!=(stage==4U?layout_.total:0U)||
            &expected_==&observed_||rb::detail::overlap(a,b))
            return hold(Reason::capture_shape);
        phase_=Phase::map_ready;return true;
    }
    bool map_unknown() noexcept {
        if(terminal())return false;
        return hold(phase_==Phase::map_ready?Reason::map:Reason::protocol);
    }
    Compared compare_mapped(Bytes first,Bytes second={}) {
        if(terminal())return Compared::held;
        const auto owner_bytes=std::as_bytes(std::span<const Bridge>(this,1U));
        const auto receiver_bytes=std::as_bytes(std::span<const Receipt>(receiver_,receiver_?1U:0U));
        if(phase_!=Phase::map_ready||first.data()==nullptr||first.size()!=layout_.total||
            rb::detail::overlap(first,owner_bytes)||rb::detail::overlap(first,receiver_bytes)||
            (stage_==4U?(second.data()==nullptr||second.size()!=layout_.total||
                first.data()+first.size()!=second.data()||rb::detail::overlap(first,second)||
                rb::detail::overlap(second,owner_bytes)||rb::detail::overlap(second,receiver_bytes)):
                (second.data()!=nullptr||!second.empty()))){
            (void)hold(Reason::capture_shape);return Compared::held;
        }
        const auto binding=tr::bind(static_cast<tr::Stage>(stage_),expected_.control[1]);
        if(!tr::disjoint(binding)){(void)hold(Reason::layout);return Compared::held;}
        bool equal=true;U32 compared=0U;
        const auto check=[&](Bytes bytes,std::size_t role){
            for(std::size_t i=0;i<expected_.roles[role].used;++i)
                equal=(little(bytes,layout_.offset[role]+4U*i)==expected_.roles[role].words[i])&&equal;
            compared+=layout_.bytes[role];
        };
        try{
            rb::detail::FrameHash stage_sha;
            stage_sha.word(stage_);stage_sha.word(binding.write_count);
            for(std::size_t j=0;j<binding.write_count;++j){
                const auto role=static_cast<std::size_t>(binding.writes[j]);
                check(first,role);
                stage_sha.word(static_cast<U32>(role));stage_sha.word(expected_.roles[role].used);
                for(std::size_t i=0;i<expected_.roles[role].used;++i)
                    stage_sha.word(little(first,layout_.offset[role]+4U*i));
            }
            const auto stage_id=stage_sha.finish();
            equal=equal&&hash_matches(stage_id.sha,stage_pins[profile][count_.accepted][stage_-1U]);
            if(stage_==4U){
                for(std::size_t role=0;role<tr::role_count;++role)check(second,role);
                if(equal){
                    // Copy actual final second-region bytes while borrowed.
                    // Root constants are command metadata, not GPU readback.
                    observed_.control=expected_.control;
                    for(std::size_t role=0;role<tr::role_count;++role){
                        auto& dest=observed_.roles[role];
                        dest.used=expected_.roles[role].used;
                        for(std::size_t i=0;i<dest.used;++i)
                            dest.words[i]=little(second,layout_.offset[role]+4U*i);
                    }
                    captured_=true;
                }
            }
        }catch(const rb::Hold&){(void)hold(Reason::identity);return Compared::held;}
        compared_equal_=equal;compared_bytes_=compared;phase_=Phase::awaiting_unmap;
        return equal?Compared::equal:Compared::mismatch;
    }
    bool unmapped(bool known) noexcept {
        if(terminal())return false;
        if(phase_!=Phase::awaiting_unmap||!known)return hold(Reason::unmap);
        if(compared_equal_){
            ++count_.equal_stages;count_.compared_bytes+=compared_bytes_;
        }else pending_failure_=Reason::data;
        phase_=Phase::stage_retire;return true;
    }
    bool retire_stage(const Facts& now) noexcept {
        if(terminal())return false;
        if(phase_!=Phase::stage_retire||!clean(now,false)||
            !plus(owner_.acquired,now.acquired,stage_owners)||!plus(owner_.retired,now.retired,stage_owners))
            return hold(Reason::stage_retire);
        owner_=now;++count_.stages_retired;
        if(compared_equal_){
            const auto binding=tr::bind(static_cast<tr::Stage>(stage_),expected_.control[1]);
            count_.groups+=binding.groups;count_.threads+=binding.groups*Width;
        }
        if(pending_failure_!=Reason::none||stage_==4U)phase_=Phase::resource_retire;
        else{++stage_;phase_=Phase::stage_ready;}
        return true;
    }
    // Known failure before any submit; partial stage objects must already
    // be retired, exact bounded equal acquisition/retirement deltas.
    bool known_no_submit(const Facts& now) noexcept {
        if(terminal())return false;
        if(phase_!=Phase::stage_ready||!clean(now,false)||now.acquired<owner_.acquired||
            now.acquired-owner_.acquired>stage_owners||
            !plus(owner_.retired,now.retired,now.acquired-owner_.acquired))
            return hold(Reason::stage_retire);
        owner_=now;pending_failure_=Reason::native_known;phase_=Phase::resource_retire;return true;
    }
    bool retire_resources(const Facts& now,bool cancelled=false) {
        if(terminal())return false;
        if(phase_!=Phase::resource_retire||!clean(now,true)||now.acquired!=owner_.acquired||
            !plus(owner_.retired,now.retired,resource_owners)||now.acquired-now.retired!=host_owners)
            return hold(Reason::resource_retire);
        owner_=now;++count_.resources_retired;
        if(pending_failure_!=Reason::none)return refuse(pending_failure_);
        if(cancelled)return refuse(Reason::cancel);
        if(!captured_||stage_!=4U||count_.attempts!=4U*(count_.accepted+1U)||
            count_.fences!=count_.attempts||count_.stages_retired!=count_.attempts||count_.equal_stages!=count_.attempts)
            return refuse(Reason::protocol);
        try{
            const auto pass=count_.accepted;
            rb::verify_pass(source_,plan_,pass,rb::half_for(pass),rb::shift_for(pass),0U,current_,
                view(observed_),source_hash_);
            const auto actual=rb::frame(view(observed_));
            if(actual.bytes!=layout_.total+92U||!hash_matches(actual.sha,frame_pins[profile][pass]))
                return refuse(Reason::identity);
            exact_frames_[pass]=actual;
            std::ranges::copy(observed_.role(tr::Role::output_order).view(),next_.begin());
            current_.swap(next_);
        }catch(const rb::Hold&){return refuse(Reason::identity);}
        ++count_.accepted;captured_=false;
        phase_=count_.accepted==passes?Phase::final:Phase::idle;
        return true;
    }
    // Optional fixed invented cross-check can only reject; it never becomes
    // previous data or source authority. Independent actual first-party byte
    // radix comparison and the fixed full previous identity are mandatory.
    bool prepare_final(Words crosscheck={}) {
        if(terminal())return false;
        if(phase_!=Phase::final)return false;
        if(!crosscheck.empty()){
            if(crosscheck.size()!=logical)return refuse(Reason::previous);
            const auto words=std::as_bytes(crosscheck);
            const auto owner_bytes=std::as_bytes(std::span<const Bridge>(this,1U));
            const auto receiver_bytes=std::as_bytes(std::span<const Receipt>(receiver_,receiver_?1U:0U));
            if(rb::detail::overlap(words,owner_bytes)||rb::detail::overlap(words,receiver_bytes))
                return refuse(Reason::alias);
        }
        try{
            previous_.fill(rb::unavailable);
            rb::detail::strict_order(source_,current_,rb::unavailable,nullptr,rb::Fault::previous);
            for(std::size_t i=1;i<keys;++i){
                const auto earlier=current_[i-1U],now=current_[i];
                if(rb::key_at(source_,earlier)==rb::key_at(source_,now))previous_[now]=earlier;
            }
            rb::verify_previous(source_,current_,previous_,source_hash_);
            if(!crosscheck.empty()&&!std::ranges::equal(crosscheck,previous_))return refuse(Reason::previous);
            const auto reference=prior::chain(source_,{prior::named(logical),4U*keys,4U*keys,8U*keys,prior::prefix_steps});
            if(!std::ranges::equal(reference.previous,previous_)||reference.work.duplicates!=229U||
                reference.work.named_bytes!=8208U||reference.work.passes!=4U)
                return refuse(Reason::previous);
            previous_identity_=rb::previous_frame(previous_);
            if(previous_identity_.bytes!=1044U||!hash_matches(previous_identity_.sha,previous_pin)||
                count_.compared_bytes!=(Width==128U?91904U:89728U)||
                count_.groups!=(Width==128U?184U:168U)||count_.threads!=(Width==128U?23552U:43008U)||
                count_.resources_retired!=passes||count_.resources_started!=passes)
                return refuse(Reason::identity);
        }catch(const rb::Hold&){return refuse(Reason::previous);}
        catch(const prior::Hold&){return refuse(Reason::previous);}
        phase_=Phase::host;return true;
    }
    bool retire_host(const Facts& now) noexcept {
        if(terminal())return false;
        if(phase_!=Phase::host||!clean(now,true,true)||now.acquired!=owner_.acquired||
            !plus(owner_.retired,now.retired,host_owners)||now.acquired!=now.retired||receiver_==nullptr)
            return hold(Reason::host_retire);
        // All verified native-shaped facts have joined. Only now publish.
        *receiver_=Receipt{Width,count_,exact_frames_,previous_identity_};
        owner_=now;phase_=Phase::complete;return true;
    }

  private:
    const std::array<std::byte,logical> source_=fixed_source();
    std::array<U32,keys> current_{},next_{};
    std::array<U32,logical> previous_{};
    tr::Fixture expected_{},observed_{};
    rb::Plan plan_{};
    rb::digest::Digest source_hash_{};
    tr::Layout layout_{};
    std::array<Identity,passes> exact_frames_{};
    Identity previous_identity_{};
    Receipt* receiver_{};
    Facts owner_{};
    Counters count_{};
    U32 stage_{},compared_bytes_{};
    Phase phase_=Phase::idle;
    Reason reason_=Reason::none,pending_failure_=Reason::none;
    bool compared_equal_{},captured_{};

    [[nodiscard]] bool terminal() const noexcept {
        return phase_==Phase::refused||phase_==Phase::held||phase_==Phase::complete;
    }
    bool refuse(Reason why) noexcept {phase_=Phase::refused;reason_=why;return false;}
    bool hold(Reason why) noexcept {phase_=Phase::held;reason_=why;return false;}
    bool build(std::size_t pass) noexcept {
        clear(expected_);clear(observed_);
        const auto l=layout_for(Width);
        constexpr auto k=static_cast<U32>(keys),t=(k+Width-1U)/Width;
        const auto half=rb::half_for(pass);
        const auto shift=rb::shift_for(pass);
        expected_.control={k,t,0U,shift,16U*t,Width,0U,0U};
        for(std::size_t role=0;role<tr::role_count;++role)expected_.roles[role].used=l.bytes[role]/4U;
        auto& input=expected_.role(tr::Role::input_order).words;
        auto& rank=expected_.role(tr::Role::rank_values).words;
        auto& digits=expected_.role(tr::Role::lane_digit).words;
        auto& local=expected_.role(tr::Role::lane_before).words;
        auto& hist=expected_.role(tr::Role::tile_histogram).words;
        auto& preceding=expected_.role(tr::Role::tile_before).words;
        auto& totals=expected_.role(tr::Role::bin_total).words;
        auto& base=expected_.role(tr::Role::bin_base).words;
        auto& output=expected_.role(tr::Role::output_order).words;
        auto& inverse=expected_.role(tr::Role::destination_by_input).words;
        for(std::size_t i=0;i<keys;++i){
            if(current_[i]>=keys)return false;
            input[i]=current_[i];rank[i]=rb::half_key(rb::key_at(source_,i),half);
        }
        for(std::size_t i=0;i<keys;++i)digits[i]=(rank[input[i]]>>shift)&15U;
        std::array<bool,keys> assigned{};
        for(std::size_t i=0;i<keys;++i){
            const auto tile=i/Width;
            const auto digit=digits[i];
            ++hist[tile*16U+digit];++totals[digit];
            U32 dest=0U;
            for(std::size_t j=0;j<keys;++j){
                if(j<i&&j/Width==tile&&digits[j]==digit)++local[i];
                if(digits[j]<digit||(digits[j]==digit&&j<i))++dest;
            }
            if(dest>=keys||assigned[dest])return false;
            assigned[dest]=true;inverse[i]=dest;output[dest]=input[i];
        }
        for(std::size_t tile=0;tile<t;++tile)
            for(std::size_t d=0;d<16U;++d)
                for(std::size_t older=0;older<tile;++older)preceding[tile*16U+d]+=hist[older*16U+d];
        for(std::size_t d=0;d<16U;++d)for(std::size_t older=0;older<d;++older)base[d]+=totals[older];
        tr::Layout check{};
        return tr::layout(expected_,check)&&same_layout(check,l);
    }
};
static_assert(sizeof(Bridge<128U>)<=32768U+2056U+260U+1040U+4096U&&
              sizeof(Bridge<256U>)<=32768U+2056U+260U+1040U+4096U);
static_assert(layout_for(128U).total==6772U&&layout_for(256U).total==6636U);
} // namespace flitz::research::split16_tiny_handoff
