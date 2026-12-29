// Original invented fixed7 exact declaration/ACL/read/owner fixture.
// No Windows headers, files, modules, system loader, stock or device.
#include "fixed7_fake_ops.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace f7 = flitz::research::fixed7_bridge;
namespace fixture = f7::fixture;
namespace {
std::size_t checks = 0U;
[[noreturn]] void fail(const int line) {
    std::fprintf(stderr,"FIXED7_R1_FAIL line=%d check=%zu\n",line,checks);
    std::exit(1);
}
#define CHECK(expr) do { ++checks; if (!(expr)) fail(__LINE__); } while(false)

[[nodiscard]] std::string hex_digest(const f7::digest::Digest& value) {
    constexpr std::string_view digits="0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for(const auto item:value) {
        const auto b=std::to_integer<unsigned>(item);
        out.push_back(digits[b>>4U]); out.push_back(digits[b&15U]);
    }
    return out;
}
[[nodiscard]] std::string_view fault_label(fixture::FaultKind value) {
    switch(value) {
    case fixture::FaultKind::none: return "none";
    case fixture::FaultKind::known: return "known";
    case fixture::FaultKind::unknown: return "unknown";
    case fixture::FaultKind::invalid: return "invalid";
    case fixture::FaultKind::zero: return "zero";
    case fixture::FaultKind::alias: return "alias";
    case fixture::FaultKind::shape: return "shape";
    case fixture::FaultKind::volume: return "volume";
    case fixture::FaultKind::wrong: return "wrong";
    case fixture::FaultKind::false_value: return "false";
    case fixture::FaultKind::error_null: return "error_null";
    case fixture::FaultKind::error_pointer: return "error_pointer";
    case fixture::FaultKind::success_null: return "success_null";
    case fixture::FaultKind::short_read: return "short";
    case fixture::FaultKind::large: return "large";
    case fixture::FaultKind::nonzero: return "nonzero";
    case fixture::FaultKind::changed: return "changed";
    case fixture::FaultKind::identity: return "identity";
    }
    return "UNKNOWN";
}
void quoted(std::string& out,std::string_view value) {
    // All values are finite invented identifiers/ASCII frozen event labels.
    out.push_back('"'); out.append(value); out.push_back('"');
}
void key(std::string& out,std::string_view value) { quoted(out,value); out.push_back(':'); }
void field(std::string& out,std::string_view title,std::string_view value) {
    key(out,title); quoted(out,value);
}
void flag(std::string& out,std::string_view title,bool value) {
    key(out,title); out.append(value?"true":"false");
}
void number(std::string& out,std::string_view title,std::uint64_t value) {
    key(out,title); out.append(std::to_string(value));
}
void comma(std::string& out) { out.push_back(','); }
[[nodiscard]] std::string role_text(f7::Role role) {
    std::string out;
    out.push_back(fixture::phase_letter(role.phase));
    out.push_back(static_cast<char>('0'+role.ordinal));
    return out;
}
[[nodiscard]] std::string serialize(const fixture::Case& c,const f7::Receipt& rec,
                                    std::span<const fixture::Event> trace,
                                    std::size_t reentry_calls) {
    std::string out; out.reserve(2200U); out.push_back('{');
    field(out,"name",c.name); comma(out);
    field(out,"disposition",rec.held?"HOLD":(rec.published?"METADATA":"REFUSED")); comma(out);
    field(out,"reason",f7::label(rec.reason)); comma(out);
    field(out,"firstCause",f7::label(rec.first)); comma(out);
    flag(out,"held",rec.held); comma(out);
    flag(out,"published",rec.published); comma(out);
    field(out,"scratch",f7::fo::name(rec.scratch)); comma(out);
    field(out,"descriptor",f7::fo::name(rec.descriptor)); comma(out);
    field(out,"descriptorRole",rec.descriptor_role_valid?role_text(rec.descriptor_role):"-"); comma(out);
    key(out,"slots"); out.push_back('[');
    for(std::size_t i=0U;i<rec.slot_count;++i) {
        if(i!=0U) comma(out);
        const auto& slot=rec.slots[i];
        out.push_back('[');
        quoted(out,role_text(slot.role)); comma(out);
        quoted(out,f7::fo::name(slot.raw)); comma(out);
        quoted(out,f7::fo::name(slot.safe)); comma(out);
        quoted(out,f7::fo::name(slot.ref)); out.push_back(']');
    }
    out.push_back(']'); comma(out);
    key(out,"counts"); out.push_back('{');
    number(out,"openAttempts",rec.counts.open_attempts); comma(out);
    number(out,"opened",rec.counts.opened); comma(out);
    number(out,"safeAttempts",rec.counts.safe_attempts); comma(out);
    number(out,"streamAttempts",rec.counts.stream_attempts); comma(out);
    number(out,"addrefAttempts",rec.counts.addref_attempts); comma(out);
    number(out,"borrowAttempts",rec.counts.borrow_attempts); comma(out);
    number(out,"queryAttempts",rec.counts.query_attempts); comma(out);
    number(out,"queries",rec.counts.queries); comma(out);
    number(out,"typedSets",rec.counts.typed_sets); comma(out);
    number(out,"aclCalls",rec.counts.acl_calls); comma(out);
    number(out,"aclCopied",rec.counts.acl_copied); comma(out);
    number(out,"aclFreeAttempts",rec.counts.acl_free_attempts); comma(out);
    number(out,"aclKnownFree",rec.counts.acl_known_free); comma(out);
    number(out,"aclParsed",rec.counts.acl_parsed); comma(out);
    number(out,"readAttempts",rec.counts.read_attempts); comma(out);
    number(out,"readPasses",rec.counts.read_passes); comma(out);
    number(out,"readAccepted",rec.counts.read_accepted); comma(out);
    number(out,"readBytes",rec.counts.read_bytes); comma(out);
    number(out,"rawCloseAttempts",rec.counts.raw_close_attempts); comma(out);
    number(out,"rawKnownClose",rec.counts.raw_known_close); comma(out);
    number(out,"refReleaseAttempts",rec.counts.ref_release_attempts); comma(out);
    number(out,"managedDisposeAttempts",rec.counts.managed_dispose_attempts); comma(out);
    number(out,"managedKnownDispose",rec.counts.managed_known_dispose); comma(out);
    number(out,"scratchFreeAttempts",rec.counts.scratch_free_attempts); comma(out);
    number(out,"scratchKnownFree",rec.counts.scratch_known_free);
    out.push_back('}'); comma(out);
    key(out,"trace"); out.push_back('[');
    for(std::size_t i=0U;i<trace.size();++i) {
        if(i!=0U) comma(out);
        quoted(out,trace[i].view());
    }
    out.push_back(']'); comma(out);
    number(out,"terminalReentryCalls",reentry_calls); comma(out);
    key(out,"faults"); out.push_back('{');
    for(std::size_t i=0U;i<c.count;++i) {
        if(i!=0U) comma(out);
        field(out,c.faults[i].event,fault_label(c.faults[i].value));
    }
    out.append("}}\n"); return out;
}

void hex_into(std::vector<std::uint8_t>& target,std::size_t at,std::string_view hex) {
    CHECK(hex.size()%2U==0U && at<=target.size() && hex.size()/2U<=target.size()-at);
    for(std::size_t i=0U;i<hex.size()/2U;++i)
        target[at+i]=fixture::byte_of(hex,i);
}
[[nodiscard]] std::vector<std::uint8_t> acl_bytes(const fixture::AclCase& c) {
    if(c.recipe==0U) {
        CHECK(c.hex.size()/2U==c.extent);
        std::vector<std::uint8_t> result(c.extent); hex_into(result,0U,c.hex);
        return result;
    }
    CHECK(c.recipe>=1U && c.recipe<=3U);
    const auto normal=c.recipe==1U?5176U:65536U;
    const auto count=c.recipe==1U?256U:1U;
    const auto expected_extent=normal+(c.recipe==3U?1U:0U);
    CHECK(c.extent==expected_extent);
    std::vector<std::uint8_t> result(c.extent,0U);
    result[0U]=1U;
    fixture::put(result,2U,32772U,2U);
    fixture::put(result,4U,20U,4U); fixture::put(result,8U,32U,4U);
    fixture::put(result,16U,48U,4U);
    hex_into(result,20U,"010100000000000512000000");
    hex_into(result,32U,"01020000000000052000000020020000");
    result[48U]=2U;
    fixture::put(result,50U,normal-48U,2U);
    fixture::put(result,52U,count,2U);
    constexpr std::string_view ace="00001400ff011f00010100000000000512000000";
    for(std::size_t i=0U;i<count;++i) hex_into(result,56U+i*20U,ace);
    return result;
}
struct DigestCase { std::size_t extent; unsigned role; bool accepted; std::string_view expected; };
inline constexpr std::array<DigestCase,76U> digest_cases{{
    {0U,0U,true,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {1U,0U,true,"084fed08b978af4d7d196a7446a86b58009e636b611db16211b65a9aadff29c5"},
    {55U,0U,true,"c40dbcd18dfdb34a5c52a791f09286986b5e9d61f867278c03adda227684e897"},
    {56U,0U,true,"ca6c4804e2170c368f94d2da606adf4552eb0b1d35bc2ad1dc12887627a028eb"},
    {63U,0U,true,"7f963102afccacb03458e0e3ee8f51a234359aed99cb7ebfd33d5e47a095fcba"},
    {64U,0U,true,"30a1b375b49e0f1d5e00b6868bbfd471cbe5387806456cc11fd153c689bfe747"},
    {65U,0U,true,"ce4c5c9097270aaca5630ec6ca4b48c145a1bb24462589a0ec3f69cd5c9b2a5c"},
    {65599U,0U,true,"6c921b0bce97d7ee05b0b893fc9109d62e1543398dd32a7aec720e8ff31b186d"},
    {65600U,0U,true,"38fc4e81e150c6aaae8a41db8d96e4e8a41b664f6c09fa3003ebefb0476d9c64"},
    {65601U,0U,true,"725657621b8af84d3858c019f88a656707162f72de1f42e92b97112603d8dd84"},
    {65602U,0U,true,"d54666a4fa9ed8bd29b47e6da4b23c3cd9a604fb141a02d3dc887593fbe74614"},
    {65603U,0U,true,"633c0b6dee2cf2e3b8c3ec38b4092a6a9c206347d12ab792577bd83d090c93c8"},
    {65604U,0U,true,"5a21c8c5e257b976ad4eb99c03b99d0b32bd064c29a3b3a0510a8159bd561f74"},
    {65605U,0U,true,"433100d3be756c7991ab3e3625aa92d271598a2b4342f1a6a22c3995306caeb3"},
    {65606U,0U,true,"3eabe02a6c55ea49cdc802b9b38ccbd7ba3d94444c9c9b45e72ae2ad8d6c0ade"},
    {65607U,0U,true,"ab708d8123896e8422214648d2dbdc391efc2b11754d621e335208a699ba6d5c"},
    {65608U,0U,true,"fdad2b04641e0d59de193ef03f4d946a61ebb4bf70a51badef20f64314791cf9"},
    {65609U,0U,true,"41f5449fcc327098b162587f3c80f21a3439178a480311f4496015bf77fcde41"},
    {65610U,0U,true,"df347b34054eeeae50f36fec873a4f6d6d34b7737da31923f2c49f68824a6961"},
    {65611U,0U,true,"3f0a43393e5b1c5b8dc5713eb0d6f23775c0b742e3fbfdb1c48122f19b588a3d"},
    {65612U,0U,true,"a395eac13849c00a062fc62f26f0e52ed2eaf4064bcad8d7c8c1c3f09e0db462"},
    {65613U,0U,true,"2331c70bff04a6bf6d01ed1498827d1a42daeb9ce30ecee4e46a490c7722caa6"},
    {65614U,0U,true,"daeec4cc433f0daccd54f69b73ba7f093886376c74866470ac68794358610866"},
    {65615U,0U,true,"8eecab21fa50d948a18a9d544fde1862804d436898e1eb91777763594aa23187"},
    {65616U,0U,true,"eb7ca80e63679bbc868325f9c57e6ab9c0593bed4d5a18c3ddbc66eabec1ffdd"},
    {65617U,0U,true,"fc22e21ec8297f6f5bb8505854641b80c346c6408b9c1054c63a1be3e173b65e"},
    {65618U,0U,true,"2ea009c0202555ab2d9f8b501b77032d4de31eda90078e5edab6a78934e2ffb8"},
    {65619U,0U,true,"bbb7745e1c793cc42e472e326b98d10d1dd7dd9ca5d3adb13eeb85e14b721588"},
    {65620U,0U,true,"d60f2cec80fbda4c20d387ed1b29f2ed85a85241f5bafcc6f20d6009ff60a6db"},
    {65621U,0U,true,"112f09e2cde14c934f5c6d8fea54378c221d69c5aa4be678df0f9add8144f074"},
    {65622U,0U,true,"ae0e1626ac2ae2ba8077170cb9e9f47bf58fecae4ab9a99b82cd0ba80cbe8f50"},
    {65623U,0U,true,"97c030599d2c65658680f91bf3559291ffcab609971b6e4ab30d57a6d45242e2"},
    {65624U,0U,true,"c17a135e066a94140a0fb476251033ef2e830e3308b31d6d1eab90473df59ca8"},
    {65625U,0U,true,"77d61f62a661d903502ed8e079b7b242c42367aaaca51ff6a46dd56510be5a3d"},
    {65626U,0U,true,"8eaaf469b07be234dd9c115d18e0c4882f8ac588a327a2698bc2b67c60f51b6a"},
    {65627U,0U,true,"c6ec8b3394d06fddccc4972f8e347f715113b3ec8d0d9d36751209d34409af1d"},
    {65628U,0U,true,"0f844e6af90cde67e722a9006f8633e5386b30d403ca4dec1a7849fa9da17cf1"},
    {65629U,0U,true,"658a553ad74f0f802cd716cc2225d17a89ed95bbb6f067b879ed4bd462780b0c"},
    {65630U,0U,true,"b91a61392334346ed1705ca02db9586404fad4ca09ff4facf7928150df8da9a4"},
    {65631U,0U,true,"87d1e160cd5da6f08f66c301cf23f85bc648251bdc201118511b0ab947338bd0"},
    {65632U,0U,true,"3c88ed2713ed26c3165565720a21e1640777d82fd7de4fe8a6343939af47188c"},
    {65633U,0U,true,"da2382838fa1adf2f1c1c654d3fa5096c69cb00a69f413acdc37fc5071dc529e"},
    {65634U,0U,true,"12ab5939e9e4685025585c0623f74e46b0c01220caf6b68967b94ccf8005a5fe"},
    {65635U,0U,true,"afd099e32c48a42f037686761efe24e1aa65b22612f3b2f1053f370490912d90"},
    {65636U,0U,true,"7be2c1f00a50fde6cde493ae10ae1849ad2427a135b04add7d5bdd8a300a327e"},
    {65637U,0U,true,"da88f66b5e54f39b6fa144f991823912ddeb443ada8d310331c887a699c28c39"},
    {65638U,0U,true,"545b3c269b74431e7f7b2e18ca6dc611ac438dee59a97efa9c8ee03031817b7c"},
    {65639U,0U,true,"5fa42473a3b65cebbfe73d503e386aeebb9de1d697429eb8f33a7581f4465963"},
    {65640U,0U,true,"8afc978a99c41fb693dc56e3659ca2791aaac0b67c5aaba7a963ead27945103f"},
    {65641U,0U,true,"f33f6f185dbec511e69748a0e30c376a3a3713f24ef47bbe66608494bd7dda10"},
    {65642U,0U,true,"79435cce52005fceb63352b41081a23560d8d70feea3858beda6693841da4d2b"},
    {65643U,0U,true,"bd80df2de43d756fe227e2295c1c43b259b8037f8b4dd941e4454396091d5829"},
    {65644U,0U,true,"d7835542c9e78f79c28f1d3c9239145e87929e4f1f7e7ca7337fd332b328a3fe"},
    {65645U,0U,true,"241b1395b7aa16c03f6d3917c77e91eecb7c1366d90a017cf048b0452a66c93c"},
    {65646U,0U,true,"bc109b1bd546f69137d39c08292f17a8c20e53a965e4a118f4360fc3638ce735"},
    {65647U,0U,true,"180d95e0f778c86a05c9e2595b40172082cb9ffff8ebb950b463270f54dbd26e"},
    {65648U,0U,true,"20a35627a7e888407378402a7ed18516e5b87b74bd4583647c78c02c67c3e800"},
    {65649U,0U,true,"1c9313e97192311386ea21ff865777662f4507b4cd17b43c3884831e29365d0e"},
    {65650U,0U,true,"4f11098dcf0cade4c005c8e6768b79517aa8552b1112aa9c6ccfbc00e7330d29"},
    {65651U,0U,true,"8e6571e1250854f7aa47cb219ae01efa5ded5b844fce2d395c3955a5f93349d0"},
    {65652U,0U,true,"01c678f2028a0dd94c7deabd28c6ae9a8d0e5cf14484e1d28e2a84e1e5e1460d"},
    {65653U,0U,true,"22b186c8ef68f00deb68337c957c7e88e477d0e4f2261f6c1a3d11dcc3be3a55"},
    {65654U,0U,true,"fbf6b5c64c59c785fe6391c64cb87f523b2dc9886864d199ab03bae400355329"},
    {65655U,0U,true,"f39d33bd7b5740d353285eaa5307831783acfb69db84507556f7f41fcb9b0e26"},
    {65656U,0U,true,"b163c0954025200c224b4752d6cc99bc86990cca9213a33e4a1c8ba6e277afd5"},
    {65657U,0U,true,"6ca26f9b499e8e8a5f6f323a299569bec6fffade8bafcd1198fa79ec02bb6eb8"},
    {65658U,0U,true,"2975532da912eaa37b34db0cb23b6ab0ac04de7f85e5ae1b0301a72449c8d853"},
    {65659U,0U,true,"d50d73fa57a3869e90765017cc277d41802b47598e0c9458caa22571316f5076"},
    {65660U,0U,true,"34ef937d6e7f23f319fbcbc6b277f4338c3e4f2448e5d1c437d3a7d080859d41"},
    {65661U,0U,true,"1541a5792a012b59f493bd8a4c435713683ed2f8b1bcf23930d0344b929ca39e"},
    {65662U,0U,true,"a86abdfe608256d63c387316c85e7ae1a0d677eb546991971662060b0b0b4348"},
    {65663U,0U,true,"0a30221e72ed013f9f21fd3af286e94956ed6c7df97d59a3f064d12e9d748331"},
    {8388608U,0U,true,"2609b14d7d97d26d7e631563648c8e55ea4bf818f1dae7aff46655cc736cd93a"},
    {8388609U,0U,false,""},
    {1024U,3U,true,"eeb46d0da338ade9886a7914d62e4acf1d49269b4e4c67d6178eca5cac57266e"},
    {2048U,4U,true,"d7d4ccb618d95b06aaaf85f814b89d2fd76f813d97ecfed5229a93c5bbd03f5c"},
}};
[[nodiscard]] std::size_t digest_controls() {
    std::size_t positive=0U;
    for(const auto& row:digest_cases) {
        std::vector<std::uint8_t> input(row.extent);
        for(std::size_t i=0U;i<input.size();++i)
            input[i]=static_cast<std::uint8_t>((row.role*31U+i*17U+3U)&255U);
        const auto actual=f7::bounded_bytes_sha(std::as_bytes(
            std::span<const std::uint8_t>{input}));
        CHECK(actual.has_value()==row.accepted);
        if(actual) {
            CHECK(hex_digest(*actual)==row.expected);
            ++positive;
        }
    }
    CHECK(positive==75U);
    return positive;
}
} // namespace

int main() {
    std::size_t declaration_positive=0U,acl_positive=0U,acl_extent=0U;
    std::size_t read_positive=0U,read_held=0U,read_refused=0U;
    for(const auto& c:fixture::decl_cases) {
        const auto result=f7::check_declarations({c.rows.data(),c.count});
        CHECK(f7::label(result)==c.expected);
        if(result==f7::DeclShape::ok) ++declaration_positive;
    }
    for(const auto& c:fixture::acl_cases) {
        const auto raw=acl_bytes(c);
        CHECK(raw.size()==c.extent);
        const auto digest=f7::bounded_bytes_sha(std::as_bytes(std::span<const std::uint8_t>{raw}));
        CHECK(digest.has_value());
        CHECK(hex_digest(*digest)==c.digest);
        const auto result=f7::classify_acl(raw,c.root);
        CHECK(f7::label(result.shape)==c.status);
        if(result.valid()) { CHECK(result.value==c.projection); ++acl_positive; }
        acl_extent+=raw.size();
    }
    for(const auto& c:fixture::read_cases) {
        const auto result=f7::read_shape(c.size,c.start,{c.data.data(),c.count},c.position,c.eof);
        CHECK(f7::label(result.shape)==c.status && result.attempts==c.attempts &&
              result.known_data_calls==c.known && result.eof_attempts==c.eof_attempts &&
              result.budget==c.budget && result.bytes==c.bytes &&
              result.complete==c.complete && result.held==c.held);
        if(result.complete) ++read_positive;
        else if(result.held) ++read_held;
        else ++read_refused;
    }
    std::size_t comp_positive=0U,comp_held=0U,comp_refused=0U,events=0U;
    std::string canonical; canonical.reserve(88834U);
    for(const auto& c:fixture::composition) {
        fixture::Fake transport(c);
        const auto graph=std::make_unique<f7::Graph>();
        const auto result=graph->run(transport);
        const auto size=transport.trace().size();
        CHECK(transport.exact());
        const auto second=graph->run(transport);
        CHECK(second==result);
        CHECK(transport.trace().size()==size);
        CHECK(transport.exact());
        const auto row=serialize(c,result,transport.trace(),transport.trace().size()-size);
        CHECK(row==c.expected);
        canonical.append(row); events+=size;
        if(result.published) {
            ++comp_positive;
            const auto one=graph->leaf_digest(3U),two=graph->leaf_digest(4U);
            CHECK(one.has_value() && two.has_value());
            CHECK(hex_digest(*one)=="eeb46d0da338ade9886a7914d62e4acf1d49269b4e4c67d6178eca5cac57266e");
            CHECK(hex_digest(*two)=="d7d4ccb618d95b06aaaf85f814b89d2fd76f813d97ecfed5229a93c5bbd03f5c");
            for(std::size_t i=0U;i<5U;++i) {
                const auto p=graph->acl_projection(i);
                CHECK(p.has_value() && *p==fixture::acl_cases[0U].projection);
            }
        } else {
            if(result.held) ++comp_held; else ++comp_refused;
            CHECK(!graph->leaf_digest(3U).has_value() && !graph->leaf_digest(4U).has_value());
            for(std::size_t i=0U;i<5U;++i) CHECK(!graph->acl_projection(i).has_value());
        }
        // Invented tokens have no external lifetime. Real HOLD would require
        // caller-retaining the nonmoving graph and external transport.
    }
    CHECK(canonical.size()==88834U);
    const auto canonical_sha=f7::bounded_bytes_sha(std::as_bytes(
        std::span<const char>{canonical.data(),canonical.size()}));
    CHECK(canonical_sha.has_value());
    const auto aggregate=hex_digest(*canonical_sha);
    CHECK(aggregate=="6fb1d389e7738ad2599e249a945e4ee555d9e831ecaaca7b373122cc53f04fc4");
    const auto digest_positive=digest_controls();
    CHECK(declaration_positive==1U && acl_positive==22U && acl_extent==142236U);
    CHECK(read_positive==6U && read_refused==9U && read_held==7U);
    CHECK(comp_positive==1U && comp_refused==22U && comp_held==34U && events==4849U);
    std::printf("RAM_FIXED7_PORTABLE_R1_OK decl=%zu/%zu acl=%zu/%zu/%zu read=%zu/%zu/%zu "
        "composition=%zu/%zu/%zu events=%zu row=%zu sha=%s digest=%zu/%zu checks=%zu "
        "native=NO stock=NO loader=NO trust=NO device=NO\n",
        declaration_positive,fixture::decl_cases.size(),acl_positive,
        fixture::acl_cases.size(),acl_extent,read_positive,read_refused,read_held,
        comp_positive,comp_refused,comp_held,events,canonical.size(),aggregate.c_str(),
        digest_positive,digest_cases.size(),checks);
    return 0;
}
