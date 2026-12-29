// Original independent pressure wrapper checks; invented fixture data only.
#include "pressure_store_v1.hpp"
#include "../owned_clean_phrase/owned_v2_sha256.hpp"
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
#include "block_store_v1_test_probe.hpp"
#endif
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {
namespace p=flitz::research::private_v1_pressure;
namespace st=flitz::research::private_v1_store;
namespace codec=flitz::codec::v1;
namespace sha=flitz::research::app_owned_v2::digest;
using Byte=codec::Byte;
using Bytes=std::vector<Byte>;
using View=codec::View;
using Mutable=codec::Mutable;
using Status=p::Status;
std::size_t checks=0U,refusals=0U,commits=0U,full=0U,slices=0U,exports=0U,faults=0U;
void check(bool value,std::string_view message){
    ++checks;
    if(!value)throw std::runtime_error(std::string(message));
}
[[nodiscard]] codec::Digest hash(View b){
    const auto value=sha::sha256(b);
    check(value.has_value(),"bounded hash");
    return *value;
}
[[nodiscard]] std::string hex(const codec::Digest& digest){
    constexpr std::string_view alphabet="0123456789abcdef";
    std::string s;s.reserve(64U);
    for(const auto b:digest){const auto x=std::to_integer<unsigned int>(b);s.push_back(alphabet[x>>4U]);s.push_back(alphabet[x&15U]);}
    return s;
}
[[nodiscard]] View as_view(std::string_view s) noexcept {
    return std::as_bytes(std::span<const char>{s.data(),s.size()});
}
[[nodiscard]] std::string_view label(Status s){
    switch(s){
    case Status::sample_invalid:return "sample_invalid";
    case Status::sample_stale:return "sample_stale";
    case Status::pressure:return "pressure";
    case Status::charge_cap:return "charge_cap";
    case Status::physical:return "physical";
    case Status::commit:return "commit";
    case Status::admitted:return "admitted";
    default:throw std::runtime_error("grid closed status");
    }
}
void geometry(){
    std::array<p::Plan,53U> plans{};
    plans[0U]=p::plan_create(1U,65536U);
    check(plans[0U]==p::Plan{Status::planned,65536U,131072U,0U,false},"create-min");
    plans[1U]=p::plan_create(256U,16859136U);
    check(plans[1U]==p::Plan{Status::planned,65536U,131072U,0U,false},"create-max");
    plans[2U]=p::plan_create(0U,65536U);
    check(plans[2U]==p::Plan{},"create-slots0");
    plans[3U]=p::plan_create(257U,16859136U);
    check(plans[3U]==p::Plan{},"create-slots257");
    plans[4U]=p::plan_create(1U,65535U);
    check(plans[4U]==p::Plan{},"create-quota-small");
    plans[5U]=p::plan_create(256U,16859137U);
    check(plans[5U]==p::Plan{},"create-quota-large");
    plans[6U]=p::plan_mutate(65536U,1U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,st::Change::put,1U,0U,0U,0U}},false);
    check(plans[6U]==p::Plan{Status::planned,31338235U,31403772U,1U,false},"apply-one");
    plans[7U]=p::plan_mutate(65536U,1U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,st::Change::put,65536U,0U,0U,0U}},false);
    check(plans[7U]==p::Plan{Status::planned,31534840U,31665912U,65536U,false},"apply-one-max");
    plans[8U]=p::plan_mutate(16859136U,256U,std::array<p::ShapeEdit,8U>{p::ShapeEdit{0U,st::Change::put,65536U,0U,0U,0U},p::ShapeEdit{32U,st::Change::put,65536U,0U,0U,0U},p::ShapeEdit{64U,st::Change::put,65536U,0U,0U,0U},p::ShapeEdit{96U,st::Change::put,65536U,0U,0U,0U},p::ShapeEdit{128U,st::Change::put,65536U,0U,0U,0U},p::ShapeEdit{160U,st::Change::put,65536U,0U,0U,0U},p::ShapeEdit{192U,st::Change::put,65536U,0U,0U,0U},p::ShapeEdit{224U,st::Change::put,65536U,0U,0U,0U}},false);
    check(plans[8U]==p::Plan{Status::planned,48787640U,49377464U,524288U,false},"apply-eight-max");
    plans[9U]=p::plan_mutate(131201U,8U,std::array<p::ShapeEdit,3U>{p::ShapeEdit{0U,st::Change::erase,0U,0U,0U,0U},p::ShapeEdit{1U,st::Change::put,7U,0U,0U,0U},p::ShapeEdit{7U,st::Change::put,65536U,0U,0U,0U}},false);
    check(plans[9U]==p::Plan{Status::planned,31600576U,31731655U,65543U,false},"apply-mixed");
    plans[10U]=p::plan_mutate(131136U,8U,std::array<p::ShapeEdit,2U>{p::ShapeEdit{2U,st::Change::put,8192U,0U,0U,0U},p::ShapeEdit{5U,st::Change::put,8192U,0U,0U,0U}},false);
    check(plans[10U]==p::Plan{Status::planned,31436664U,31518584U,16384U,false},"apply-equalmax");
    plans[11U]=p::plan_mutate(65536U,1U,std::array<p::ShapeEdit,0U>{},false);
    check(plans[11U]==p::Plan{},"apply-zero");
    plans[12U]=p::plan_mutate(65536U,16U,std::array<p::ShapeEdit,9U>{p::ShapeEdit{0U,st::Change::put,1U,0U,0U,0U},p::ShapeEdit{1U,st::Change::put,1U,0U,0U,0U},p::ShapeEdit{2U,st::Change::put,1U,0U,0U,0U},p::ShapeEdit{3U,st::Change::put,1U,0U,0U,0U},p::ShapeEdit{4U,st::Change::put,1U,0U,0U,0U},p::ShapeEdit{5U,st::Change::put,1U,0U,0U,0U},p::ShapeEdit{6U,st::Change::put,1U,0U,0U,0U},p::ShapeEdit{7U,st::Change::put,1U,0U,0U,0U},p::ShapeEdit{8U,st::Change::put,1U,0U,0U,0U}},false);
    check(plans[12U]==p::Plan{},"apply-nine");
    plans[13U]=p::plan_mutate(65536U,1U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,st::Change::erase,0U,0U,0U,0U}},false);
    check(plans[13U]==p::Plan{},"apply-all-erase");
    plans[14U]=p::plan_mutate(65536U,1U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,st::Change::put,0U,0U,0U,0U}},false);
    check(plans[14U]==p::Plan{},"apply-n0");
    plans[15U]=p::plan_mutate(65536U,1U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,st::Change::put,65537U,0U,0U,0U}},false);
    check(plans[15U]==p::Plan{},"apply-n65537");
    plans[16U]=p::plan_mutate(65536U,1U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{1U,st::Change::put,1U,0U,0U,0U}},false);
    check(plans[16U]==p::Plan{},"apply-oob");
    plans[17U]=p::plan_mutate(65536U,2U,std::array<p::ShapeEdit,2U>{p::ShapeEdit{0U,st::Change::put,1U,0U,0U,0U},p::ShapeEdit{0U,st::Change::put,2U,0U,0U,0U}},false);
    check(plans[17U]==p::Plan{},"apply-dup");
    plans[18U]=p::plan_mutate(65536U,2U,std::array<p::ShapeEdit,2U>{p::ShapeEdit{1U,st::Change::put,1U,0U,0U,0U},p::ShapeEdit{0U,st::Change::put,1U,0U,0U,0U}},false);
    check(plans[18U]==p::Plan{},"apply-reverse");
    plans[19U]=p::plan_mutate(65536U,1U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,static_cast<st::Change>(2U),1U,0U,0U,0U}},false);
    check(plans[19U]==p::Plan{},"apply-other");
    plans[20U]=p::plan_mutate(65536U,2U,std::array<p::ShapeEdit,2U>{p::ShapeEdit{0U,st::Change::erase,1U,0U,0U,0U},p::ShapeEdit{1U,st::Change::put,1U,0U,0U,0U}},false);
    check(plans[20U]==p::Plan{},"apply-erase-bytes");
    plans[21U]=p::plan_mutate(65536U,1U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,st::Change::put,1U,1U,65U,0U}},true);
    check(plans[21U]==p::Plan{Status::planned,10196862U,10262463U,65U,false},"recover-one");
    plans[22U]=p::plan_mutate(16859136U,256U,std::array<p::ShapeEdit,8U>{p::ShapeEdit{0U,st::Change::put,65536U,65536U,65600U,0U},p::ShapeEdit{32U,st::Change::put,65536U,65536U,65600U,0U},p::ShapeEdit{64U,st::Change::put,65536U,65536U,65600U,0U},p::ShapeEdit{96U,st::Change::put,65536U,65536U,65600U,0U},p::ShapeEdit{128U,st::Change::put,65536U,65536U,65600U,0U},p::ShapeEdit{160U,st::Change::put,65536U,65536U,65600U,0U},p::ShapeEdit{192U,st::Change::put,65536U,65536U,65600U,0U},p::ShapeEdit{224U,st::Change::put,65536U,65536U,65600U,0U}},true);
    check(plans[22U]==p::Plan{Status::planned,27580732U,28171068U,524800U,false},"recover-eight-max");
    plans[23U]=p::plan_mutate(131201U,8U,std::array<p::ShapeEdit,3U>{p::ShapeEdit{0U,st::Change::erase,0U,0U,0U,0U},p::ShapeEdit{1U,st::Change::put,7U,2U,66U,1U},p::ShapeEdit{7U,st::Change::put,65536U,832U,896U,4U}},true);
    check(plans[23U]==p::Plan{Status::planned,10328959U,10395457U,962U,false},"recover-mixed");
    plans[24U]=p::plan_mutate(65536U,1U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,st::Change::put,65536U,65536U,65600U,0U}},true);
    check(plans[24U]==p::Plan{Status::planned,10327932U,10459068U,65600U,false},"recover-max-one");
    plans[25U]=p::plan_mutate(65536U,2U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,st::Change::put,10U,5U,68U,0U}},true);
    check(plans[25U]==p::Plan{},"recover-wire-short");
    plans[26U]=p::plan_mutate(65536U,2U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,st::Change::put,10U,0U,64U,0U}},true);
    check(plans[26U]==p::Plan{},"recover-body0");
    plans[27U]=p::plan_mutate(65536U,2U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,st::Change::put,10U,11U,75U,0U}},true);
    check(plans[27U]==p::Plan{},"recover-body-over");
    plans[28U]=p::plan_mutate(65536U,2U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,st::Change::put,0U,1U,65U,0U}},true);
    check(plans[28U]==p::Plan{},"recover-logical0");
    plans[29U]=p::plan_mutate(65536U,2U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,st::Change::put,65537U,1U,65U,0U}},true);
    check(plans[29U]==p::Plan{},"recover-logical-over");
    plans[30U]=p::plan_mutate(65536U,2U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,st::Change::put,10U,5U,69U,6U}},true);
    check(plans[30U]==p::Plan{},"recover-codec-over");
    plans[31U]=p::plan_mutate(65536U,2U,std::array<p::ShapeEdit,1U>{p::ShapeEdit{0U,st::Change::erase,0U,0U,0U,0U}},true);
    check(plans[31U]==p::Plan{},"recover-all-erase");
    plans[32U]=p::plan_mutate(65536U,2U,std::array<p::ShapeEdit,2U>{p::ShapeEdit{0U,st::Change::erase,0U,0U,0U,1U},p::ShapeEdit{1U,st::Change::put,2U,1U,65U,0U}},true);
    check(plans[32U]==p::Plan{},"recover-erase-meta");
    plans[33U]=p::plan_mutate(65536U,2U,std::array<p::ShapeEdit,2U>{p::ShapeEdit{0U,st::Change::put,1U,1U,65U,0U},p::ShapeEdit{0U,st::Change::put,2U,1U,65U,0U}},true);
    check(plans[33U]==p::Plan{},"recover-duplicate");
    plans[34U]=p::plan_read(65601U,1U,0U,1U);
    check(plans[34U]==p::Plan{Status::planned,10196862U,10262399U,1U,false},"read-one");
    plans[35U]=p::plan_read(16859136U,65536U,0U,65536U);
    check(plans[35U]==p::Plan{Status::planned,27055932U,27187004U,65536U,false},"read-max");
    plans[36U]=p::plan_read(131136U,8192U,8191U,1U);
    check(plans[36U]==p::Plan{Status::planned,10270588U,10336125U,1U,false},"read-tail");
    plans[37U]=p::plan_read(131136U,8192U,127U,99U);
    check(plans[37U]==p::Plan{Status::planned,10270588U,10336223U,99U,false},"read-slice");
    plans[38U]=p::plan_read(65601U,1U,0U,0U);
    check(plans[38U]==p::Plan{},"read-empty");
    plans[39U]=p::plan_read(65601U,1U,1U,1U);
    check(plans[39U]==p::Plan{},"read-end");
    plans[40U]=p::plan_read(65601U,10U,8U,3U);
    check(plans[40U]==p::Plan{},"read-over");
    plans[41U]=p::plan_read(65601U,10U,11U,1U);
    check(plans[41U]==p::Plan{},"read-offset-over");
    plans[42U]=p::plan_export(65601U,65U,65U);
    check(plans[42U]==p::Plan{Status::planned,65601U,131202U,65U,false},"export-one");
    plans[43U]=p::plan_export(16859136U,65600U,65600U);
    check(plans[43U]==p::Plan{Status::planned,16859136U,16990272U,65600U,false},"export-max");
    plans[44U]=p::plan_export(65601U,65U,64U);
    check(plans[44U]==p::Plan{},"export-wrong");
    plans[45U]=p::plan_erase(16859136U,1U,std::array<std::size_t,1U>{0U});
    check(plans[45U]==p::Plan{Status::planned,16859136U,0U,0U,true},"erase-one");
    plans[46U]=p::plan_erase(16859136U,256U,std::array<std::size_t,8U>{0U,1U,2U,3U,4U,5U,6U,255U});
    check(plans[46U]==p::Plan{Status::planned,16859136U,0U,0U,true},"erase-eight");
    plans[47U]=p::plan_erase(16859136U,1U,std::array<std::size_t,0U>{});
    check(plans[47U]==p::Plan{},"erase-empty");
    plans[48U]=p::plan_erase(16859136U,2U,std::array<std::size_t,1U>{2U});
    check(plans[48U]==p::Plan{},"erase-oob");
    plans[49U]=p::plan_erase(16859136U,2U,std::array<std::size_t,2U>{0U,0U});
    check(plans[49U]==p::Plan{},"erase-dup");
    plans[50U]=p::plan_erase(16859136U,2U,std::array<std::size_t,2U>{1U,0U});
    check(plans[50U]==p::Plan{},"erase-reverse");
    plans[51U]=p::plan_erase(16859136U,16U,std::array<std::size_t,9U>{0U,1U,2U,3U,4U,5U,6U,7U,8U});
    check(plans[51U]==p::Plan{},"erase-nine");
    plans[52U]=p::plan_close();
    check(plans[52U]==p::Plan{Status::planned,0U,0U,0U,true},"close");
    check(p::check_ceiling(plans[6U],31338234U)==Status::stage,"stage boundary apply-one");
    check(p::check_ceiling(plans[6U],31338235U)==Status::planned,"stage boundary apply-one");
    check(p::check_ceiling(plans[6U],31338236U)==Status::planned,"stage boundary apply-one");
    check(p::check_ceiling(plans[7U],31534839U)==Status::stage,"stage boundary apply-one-max");
    check(p::check_ceiling(plans[7U],31534840U)==Status::planned,"stage boundary apply-one-max");
    check(p::check_ceiling(plans[7U],31534841U)==Status::planned,"stage boundary apply-one-max");
    check(p::check_ceiling(plans[8U],48787639U)==Status::stage,"stage boundary apply-eight-max");
    check(p::check_ceiling(plans[8U],48787640U)==Status::planned,"stage boundary apply-eight-max");
    check(p::check_ceiling(plans[8U],48787641U)==Status::planned,"stage boundary apply-eight-max");
    check(p::check_ceiling(plans[9U],31600575U)==Status::stage,"stage boundary apply-mixed");
    check(p::check_ceiling(plans[9U],31600576U)==Status::planned,"stage boundary apply-mixed");
    check(p::check_ceiling(plans[9U],31600577U)==Status::planned,"stage boundary apply-mixed");
    check(p::check_ceiling(plans[10U],31436663U)==Status::stage,"stage boundary apply-equalmax");
    check(p::check_ceiling(plans[10U],31436664U)==Status::planned,"stage boundary apply-equalmax");
    check(p::check_ceiling(plans[10U],31436665U)==Status::planned,"stage boundary apply-equalmax");
    check(p::check_ceiling(plans[21U],10196861U)==Status::stage,"stage boundary recover-one");
    check(p::check_ceiling(plans[21U],10196862U)==Status::planned,"stage boundary recover-one");
    check(p::check_ceiling(plans[21U],10196863U)==Status::planned,"stage boundary recover-one");
    check(p::check_ceiling(plans[22U],27580731U)==Status::stage,"stage boundary recover-eight-max");
    check(p::check_ceiling(plans[22U],27580732U)==Status::planned,"stage boundary recover-eight-max");
    check(p::check_ceiling(plans[22U],27580733U)==Status::planned,"stage boundary recover-eight-max");
    check(p::check_ceiling(plans[23U],10328958U)==Status::stage,"stage boundary recover-mixed");
    check(p::check_ceiling(plans[23U],10328959U)==Status::planned,"stage boundary recover-mixed");
    check(p::check_ceiling(plans[23U],10328960U)==Status::planned,"stage boundary recover-mixed");
    check(p::check_ceiling(plans[24U],10327931U)==Status::stage,"stage boundary recover-max-one");
    check(p::check_ceiling(plans[24U],10327932U)==Status::planned,"stage boundary recover-max-one");
    check(p::check_ceiling(plans[24U],10327933U)==Status::planned,"stage boundary recover-max-one");
    check(p::check_ceiling(plans[34U],10196861U)==Status::stage,"stage boundary read-one");
    check(p::check_ceiling(plans[34U],10196862U)==Status::planned,"stage boundary read-one");
    check(p::check_ceiling(plans[34U],10196863U)==Status::planned,"stage boundary read-one");
    check(p::check_ceiling(plans[35U],27055931U)==Status::stage,"stage boundary read-max");
    check(p::check_ceiling(plans[35U],27055932U)==Status::planned,"stage boundary read-max");
    check(p::check_ceiling(plans[35U],27055933U)==Status::planned,"stage boundary read-max");
    check(p::check_ceiling(plans[36U],10270587U)==Status::stage,"stage boundary read-tail");
    check(p::check_ceiling(plans[36U],10270588U)==Status::planned,"stage boundary read-tail");
    check(p::check_ceiling(plans[36U],10270589U)==Status::planned,"stage boundary read-tail");
    check(p::check_ceiling(plans[37U],10270587U)==Status::stage,"stage boundary read-slice");
    check(p::check_ceiling(plans[37U],10270588U)==Status::planned,"stage boundary read-slice");
    check(p::check_ceiling(plans[37U],10270589U)==Status::planned,"stage boundary read-slice");
    check(p::check_ceiling(plans[42U],65600U)==Status::stage,"stage boundary export-one");
    check(p::check_ceiling(plans[42U],65601U)==Status::planned,"stage boundary export-one");
    check(p::check_ceiling(plans[42U],65602U)==Status::planned,"stage boundary export-one");
    check(p::check_ceiling(plans[43U],16859135U)==Status::stage,"stage boundary export-max");
    check(p::check_ceiling(plans[43U],16859136U)==Status::planned,"stage boundary export-max");
    check(p::check_ceiling(plans[43U],16859137U)==Status::planned,"stage boundary export-max");
    check(p::check_ceiling(plans[45U],16859135U)==Status::stage,"stage boundary erase-one");
    check(p::check_ceiling(plans[45U],16859136U)==Status::planned,"stage boundary erase-one");
    check(p::check_ceiling(plans[45U],16859137U)==Status::planned,"stage boundary erase-one");
    check(p::check_ceiling(plans[46U],16859135U)==Status::stage,"stage boundary erase-eight");
    check(p::check_ceiling(plans[46U],16859136U)==Status::planned,"stage boundary erase-eight");
    check(p::check_ceiling(plans[46U],16859137U)==Status::planned,"stage boundary erase-eight");
    check(p::valid_policy(p::Policy{1048575ULL,131072ULL,1ULL})==false,"reserve-min-1");
    check(p::valid_policy(p::Policy{1048576ULL,131072ULL,1ULL})==true,"reserve-min");
    check(p::valid_policy(p::Policy{17179869184ULL,49377464ULL,1000ULL})==true,"reserve-max");
    check(p::valid_policy(p::Policy{17179869185ULL,131072ULL,1ULL})==false,"reserve-max+1");
    check(p::valid_policy(p::Policy{1048576ULL,131071ULL,1ULL})==false,"charge-min-1");
    check(p::valid_policy(p::Policy{1048576ULL,49377465ULL,1ULL})==false,"charge-max+1");
    check(p::valid_policy(p::Policy{1048576ULL,131072ULL,0ULL})==false,"age0");
    check(p::valid_policy(p::Policy{1048576ULL,131072ULL,1001ULL})==false,"age1001");
    std::size_t planned=0U;
    for(const auto plan:plans)if(plan.status==Status::planned)++planned;
    check(planned==20U&&plans.size()-planned==33U,"geometry totals");
}
void grid(){
    constexpr p::Policy policy{1048576ULL,49377464ULL,100ULL};
    constexpr p::Cursor prior{7ULL,1000ULL,1030ULL};
    constexpr std::size_t charge=10262399U;
    constexpr std::array<std::uint64_t,4U> seqs{0ULL,7ULL,8ULL,18446744073709551615ULL};
    constexpr std::array<std::array<std::uint64_t,2U>,6U> clocks{{{999ULL,1031ULL},{1000ULL,1029ULL},{1032ULL,1031ULL},{1000ULL,1100ULL},{1000ULL,1101ULL},{1030ULL,1031ULL}}};
    constexpr std::array<std::uint64_t,5U> physical{0ULL,11310974ULL,11310975ULL,11310976ULL,18446744073709551615ULL};
    constexpr std::array<std::uint64_t,5U> commit{0ULL,11310974ULL,11310975ULL,11310976ULL,18446744073709551615ULL};
    std::array<std::size_t,19U> histogram{};
    std::size_t consumed=0U,rows=0U;std::string stream;stream.reserve(129902U);
    for(unsigned level=0U;level<4U;++level){
        for(const auto seq:seqs){
            for(const auto clock:clocks){
                for(const auto ph:physical){
                    for(const auto cm:commit){
                        const auto d=p::evaluate(policy,prior,{static_cast<p::Level>(level),seq,clock[0],ph,cm},clock[1],charge);
                        const auto code=static_cast<std::size_t>(d.status);
                        check(code<histogram.size(),"typed finite status");
                        ++histogram[code];++rows;
                        if(d.consumed){
                            ++consumed;
                            check(d.cursor==p::Cursor{seq,clock[0],clock[1]},"fresh cursor");
                        }else check(d.cursor==prior,"unchanged cursor");
                        stream+=std::to_string(level)+"|"+std::to_string(seq)+"|"+std::to_string(clock[0])+"|"+
                                std::to_string(clock[1])+"|"+std::to_string(ph)+"|"+std::to_string(cm)+"|"+
                                std::string(label(d.status))+"|"+(d.consumed?"1\n":"0\n");
                    }
                }
            }
        }
    }
    const auto count=[&](Status s){return histogram[static_cast<std::size_t>(s)];};
    check(rows==2400U&&consumed==300U&&stream.size()==129902U,"frozen grid size");
    check(count(Status::sample_invalid)==1275U&&count(Status::sample_stale)==825U&&
          count(Status::physical)==40U&&count(Status::commit)==24U&&count(Status::admitted)==36U&&
          count(Status::pressure)==200U,"frozen reason census");
    check(hex(hash(as_view(std::string_view{stream}.substr(0U,32768U))))=="a5ec6ed84b35a76c4046be072939f45df2fb9c2995ffc639bc221748b9243188","frozen grid chunk");
    check(hex(hash(as_view(std::string_view{stream}.substr(32768U,32768U))))=="5de50f044a5455dabeb52927385dbab1175806c3914f10b3d6a0e5f03dfc9708","frozen grid chunk");
    check(hex(hash(as_view(std::string_view{stream}.substr(65536U,32768U))))=="2126b988698b308ab0b0b2a397f183f4127ee1df73e2ca4e647366da96f5db42","frozen grid chunk");
    check(hex(hash(as_view(std::string_view{stream}.substr(98304U,31598U))))=="55472654d9595661983263ef61f99a1359c3e9933096b460be44983a7f351643","frozen grid chunk");
    {const auto d=p::evaluate({1048576ULL,10262398ULL,100ULL},prior,{static_cast<p::Level>(0U),8ULL,1030ULL,18446744073709551615ULL,18446744073709551615ULL},1031ULL,10262399U);check(d.status==Status::charge_cap&&d.consumed,"cap_minus");}
    {const auto d=p::evaluate({1048576ULL,10262399ULL,100ULL},prior,{static_cast<p::Level>(0U),8ULL,1030ULL,18446744073709551615ULL,18446744073709551615ULL},1031ULL,10262399U);check(d.status==Status::admitted&&d.consumed,"cap_exact");}
    {const auto d=p::evaluate({1048576ULL,10262400ULL,100ULL},prior,{static_cast<p::Level>(0U),8ULL,1030ULL,18446744073709551615ULL,18446744073709551615ULL},1031ULL,10262399U);check(d.status==Status::admitted&&d.consumed,"cap_plus");}
    {const auto d=p::evaluate({1048576ULL,10262399ULL,100ULL},prior,{static_cast<p::Level>(0U),8ULL,1030ULL,1048575ULL,18446744073709551615ULL},1031ULL,10262399U);check(d.status==Status::physical&&d.consumed,"physical_reserve_minus");}
    {const auto d=p::evaluate({1048576ULL,10262399ULL,100ULL},prior,{static_cast<p::Level>(0U),8ULL,1030ULL,1048576ULL,18446744073709551615ULL},1031ULL,10262399U);check(d.status==Status::physical&&d.consumed,"physical_reserve_exact");}
    {const auto d=p::evaluate({1048576ULL,10262399ULL,100ULL},prior,{static_cast<p::Level>(0U),8ULL,1030ULL,18446744073709551615ULL,1048575ULL},1031ULL,10262399U);check(d.status==Status::commit&&d.consumed,"commit_reserve_minus");}
    {const auto d=p::evaluate({1048576ULL,10262399ULL,100ULL},prior,{static_cast<p::Level>(0U),8ULL,1030ULL,18446744073709551615ULL,1048576ULL},1031ULL,10262399U);check(d.status==Status::commit&&d.consumed,"commit_reserve_exact");}
}
[[nodiscard]] std::array<Bytes,6U> fixed_inputs(){
    std::array<Bytes,6U> data{};
    constexpr std::array<std::size_t,6U> sizes{1U,257U,4096U,8192U,65536U,33U};
    constexpr std::array<unsigned,13U> motif{17U,0U,36U,17U,17U,0U,128U,23U,36U,0U,0U,17U,255U};
    for(std::size_t k=0U;k<data.size();++k){
        data[k].resize(sizes[k]);
        for(std::size_t i=0U;i<sizes[k];++i){
            std::size_t v=0U;
            switch(k){
            case 0U:v=125U;break;
            case 1U:v=17U*i+(i/7U)%11U;break;
            case 2U:v=motif[i%13U]^(i%127U==0U?67U:0U);break;
            case 3U:v=(i*71U)^(i/5U)^((i/113U)*19U);break;
            case 4U:v=((i/64U)%2U==0U?85U:170U)^(i%257U==0U?(i&15U):0U);break;
            case 5U:v=i*i*3U+i*11U+93U;break;
            default:throw std::runtime_error("fixed fixture");
            }
            data[k][i]=static_cast<Byte>(v&255U);
        }
    }
    check(hex(hash(data[0U]))=="d10b36aa74a59bcf4a88185837f658afaf3646eff2bb16c3928d0e9335e945d2","fixed single bytes");
    check(hex(hash(data[1U]))=="7325c4a3ad49a0d05fbc09f87c9bd71bb2ce4e2a34ed55ed469db2b76e63ce23","fixed structured257 bytes");
    check(hex(hash(data[2U]))=="77c154af1d0e88d6db007c18be9172f59315f7b11ef0dc882f89d56ff5ff0ab7","fixed motif4096 bytes");
    check(hex(hash(data[3U]))=="fdfe6a44762a405c635a3e6fd550dc32d88ace3ed42affce97dc2c85cf9a98a1","fixed arithmetic8192 bytes");
    check(hex(hash(data[4U]))=="7ef9899403b8c8ae46b57a002c9cd3d81820afaffe3c98ed3fbfc38c74ae8a96","fixed runs65536 bytes");
    check(hex(hash(data[5U]))=="e9f7934b70016518bec555ae5a279f73d9f89f07d95460a7ed07434ab48d3dea","fixed replacement33 bytes");
    return data;
}
constexpr p::Policy policy{1048576ULL,49377464ULL,100ULL};
[[nodiscard]] p::Sample sample(std::uint64_t seq,std::size_t charge,p::Level level=p::Level::clear) noexcept {
    return {level,seq,99U+seq,policy.reserve+charge,policy.reserve+charge};
}
[[nodiscard]] std::uint64_t now(std::uint64_t seq) noexcept{return 99U+seq;}
[[nodiscard]] st::Info same(p::PressureStoreV1& owner,st::StoreV1& reference){
    const auto a=owner.observe();const auto b=reference.observe();
    check(a.status==Status::child_result&&b.status==st::Status::observed&&a.info==b,"exact paired owner info");
    return b;
}
void rejected(const p::Receipt& r,Status expected,bool consumed,bool child=false){
    ++refusals;
    check(r.status==expected&&r.consumed==consumed&&r.child_invoked==child,"typed pressure refusal");
}
[[nodiscard]] st::SlotInfo slot(p::PressureStoreV1& owner,st::StoreV1& ref,std::uint64_t gen,std::size_t index){
    const auto a=owner.slot_info(gen,index);const auto b=ref.slot_info(gen,index);
    check(a.status==Status::child_result&&a.slot==b,"exact paired slot");
    return b;
}
[[nodiscard]] Bytes reference_wire(st::StoreV1& ref,const st::Info& info,std::size_t index,const std::atomic_bool& stop){
    const auto s=ref.slot_info(info.generation,index);
    check(s.status==st::Status::observed,"reference wire slot");
    Bytes out(s.wire_bytes);
    check(ref.export_wire(info.generation,index,out,info.named_retained,stop)==st::Status::exported,"reference wire");
    return out;
}
void verify(p::PressureStoreV1& owner,st::StoreV1& ref,std::uint64_t& serial,std::size_t index,View data,
            const std::atomic_bool& stop){
    const auto info=same(owner,ref);const auto s=slot(owner,ref,info.generation,index);
    check(s.status==st::Status::observed&&s.meta.logical==data.size(),"verify logical");
    auto wire=reference_wire(ref,info,index,stop);Bytes actual(wire.size(),Byte{0xa5});
    auto stage=info.named_retained;auto charge=stage+wire.size()+p::wrapper_named;
    ++serial;
    auto r=owner.export_wire(info.generation,index,actual,stage,sample(serial,charge),now(serial),stop);
    check(r.status==Status::child_result&&r.child==st::Status::exported&&r.stage==stage&&r.charge==charge&&
          r.consumed&&r.sequence==serial&&actual==wire,"exact paired exported wire");++exports;
    stage=info.named_retained+data.size()+codec::decode_named;
    charge=stage+data.size()+p::wrapper_named;
    Bytes restored(data.size(),Byte{0x5a}),other(data.size(),Byte{0x6a});
    ++serial;
    check(ref.read_into(info.generation,index,0U,other,stage,stop)==st::Status::restored,"reference complete cold");
    r=owner.read_into(info.generation,index,0U,restored,stage,sample(serial,charge),now(serial),stop);
    check(r.status==Status::child_result&&r.child==st::Status::restored&&r.stage==stage&&r.charge==charge&&
          r.consumed&&r.sequence==serial&&restored==other&&std::equal(restored.begin(),restored.end(),data.begin(),data.end()),"exact complete cold");++full;
    const auto offset=data.size()/2U,extent=(std::min)(std::size_t{17U},data.size()-offset);
    Bytes sub(extent,Byte{0xa5}),sub_other(extent,Byte{0x5a});
    charge=stage+extent+p::wrapper_named;++serial;
    check(ref.read_into(info.generation,index,offset,sub_other,stage,stop)==st::Status::restored,"reference slice");
    r=owner.read_into(info.generation,index,offset,sub,stage+1U,sample(serial,charge+1U),now(serial),stop);
    check(r.status==Status::child_result&&r.child==st::Status::restored&&r.stage==stage&&r.charge==charge&&
          r.consumed&&r.sequence==serial&&sub==sub_other&&std::equal(sub.begin(),sub.end(),data.begin()+static_cast<std::ptrdiff_t>(offset)),"exact cold slice");++slices;
    check(owner.observe().cursor.sequence==serial,"slot read sequence");
}
void actual(){
    auto data=fixed_inputs();
    std::atomic_bool stop{false};const std::atomic_bool already_stopped{true};
    auto create_low=sample(1U,p::minimum_charge);--create_low.physical_available;
    auto create_refusal=p::PressureStoreV1::create(8U,1048576U,policy,create_low,now(1U),stop);
    rejected(create_refusal.receipt,Status::physical,true);check(!create_refusal.owner,"create physical refusal no owner");
    create_low=sample(1U,p::minimum_charge);--create_low.commit_available;
    create_refusal=p::PressureStoreV1::create(8U,1048576U,policy,create_low,now(1U),stop);
    rejected(create_refusal.receipt,Status::commit,true);check(!create_refusal.owner,"create commit refusal no owner");
    create_refusal=p::PressureStoreV1::create(8U,1048576U,policy,sample(1U,p::minimum_charge,p::Level::pressure),now(1U),stop);
    rejected(create_refusal.receipt,Status::pressure,true);check(!create_refusal.owner,"create pressure refusal no owner");
    create_refusal=p::PressureStoreV1::create(8U,1048576U,policy,sample(1U,p::minimum_charge),now(1U),already_stopped);
    rejected(create_refusal.receipt,Status::cancelled,false);check(!create_refusal.owner,"create cancel no owner");
    auto start=sample(1U,p::minimum_charge);
    auto created=p::PressureStoreV1::create(8U,1048576U,policy,start,now(1U),stop);
    auto base=st::StoreV1::create(8U,1048576U);
    check(created.owner&&base.owner&&created.receipt.status==Status::child_result&&
          created.receipt.child==st::Status::created&&created.receipt.stage==65536U&&
          created.receipt.charge==131072U&&created.receipt.consumed&&created.receipt.sequence==1U&&
          base.status==st::Status::created,"separate fresh owner creation");
    auto& owner=*created.owner;auto& ref=*base.owner;
    std::uint64_t serial=1U;
    const auto empty=same(owner,ref);
    check(empty.generation==0U&&empty.occupied==0U&&empty.named_retained==65536U,"fresh empty");
    check(slot(owner,ref,0U,0U).status==st::Status::empty,"fresh typed empty slot");
    check(owner.slot_info(1U,0U).status==Status::stale_generation&&owner.slot_info(0U,8U).status==Status::request&&owner.observe().cursor.sequence==1U,"metadata no sample");
    const std::array<st::Edit,4U> initial{{{0U,st::Change::put,data[0]},{1U,st::Change::put,data[1]},
                                         {4U,st::Change::put,data[2]},{7U,st::Change::put,data[3]}}};
    constexpr std::size_t initial_stage=31367354U,initial_charge=initial_stage+12546U+p::wrapper_named;
    const std::array<st::Edit,2U> alias{{{0U,st::Change::put,data[0]},{1U,st::Change::put,data[0]}}};
    rejected(owner.apply(0U,alias,initial_stage,sample(2U,initial_charge),now(2U),stop).receipt,Status::alias,false);
    rejected(owner.apply(0U,initial,initial_stage-1U,sample(2U,initial_charge),now(2U),stop).receipt,Status::stage,false);
    check(owner.observe().cursor.sequence==1U&&same(owner,ref)==empty,"preflight unchanged");
    auto low=sample(2U,initial_charge);--low.physical_available;
    auto r=owner.apply(0U,initial,initial_stage,low,now(2U),stop);
    rejected(r.receipt,Status::physical,true);check(r.receipt.stage==initial_stage&&r.receipt.charge==initial_charge&&r.receipt.sequence==2U,"actual boundary");serial=2U;
    rejected(owner.apply(0U,initial,initial_stage,sample(2U,initial_charge),now(2U),stop).receipt,Status::sample_stale,false);
    low=sample(3U,initial_charge);--low.commit_available;
    rejected(owner.apply(0U,initial,initial_stage,low,now(3U),stop).receipt,Status::commit,true);serial=3U;
    rejected(owner.apply(0U,initial,initial_stage,sample(4U,initial_charge,p::Level::pressure),now(4U),stop).receipt,Status::pressure,true);serial=4U;
    auto future=sample(5U,initial_charge);++future.measured_ms;
    rejected(owner.apply(0U,initial,initial_stage,future,now(5U),stop).receipt,Status::sample_invalid,false);
    rejected(owner.apply(0U,initial,initial_stage,sample(5U,initial_charge),now(5U),already_stopped).receipt,Status::cancelled,false);
    check(owner.observe().cursor.sequence==serial&&same(owner,ref)==empty,"all resource refusals unchanged");
    ++serial;
    r=owner.apply(0U,initial,initial_stage,sample(serial,initial_charge),now(serial),stop);
    auto b=ref.apply(0U,initial,initial_stage,stop);
    check(r.receipt.status==Status::child_result&&r.receipt.child==st::Status::committed&&r.receipt.consumed&&
          r.result==b&&b.required_stage==initial_stage,"matched initial commit");++commits;
    auto info=same(owner,ref);
    check(info.generation==1U&&info.occupied==4U,"initial indexed");
    const auto one_stage=info.named_retained+1U+codec::decode_named,one_charge=one_stage+1U+p::wrapper_named;
    Bytes canary(1U,Byte{0x6c});const auto sentinel=canary;
    rejected(owner.read_into(info.generation,0U,0U,canary,one_stage-1U,sample(serial+1U,one_charge),now(serial+1U),stop),Status::stage,false);
    low=sample(serial+1U,one_charge);--low.physical_available;++serial;
    rejected(owner.read_into(info.generation,0U,0U,canary,one_stage,low,now(serial),stop),Status::physical,true);
    rejected(owner.read_into(info.generation,0U,0U,canary,one_stage,sample(serial+1U,one_charge),now(serial+1U),already_stopped),Status::cancelled,false);
    Mutable alias_out{reinterpret_cast<Byte*>(&owner),1U};
    rejected(owner.read_into(info.generation,0U,0U,alias_out,one_stage,sample(serial+1U,one_charge),now(serial+1U),stop),Status::alias,false);
    check(canary==sentinel&&same(owner,ref)==info&&owner.observe().cursor.sequence==serial,"read ordinary refusal unchanged");
    auto wire0=reference_wire(ref,info,0U,stop);Bytes wire_canary(wire0.size(),Byte{0xe7});const auto wire_sentinel=wire_canary;
    const auto exp_charge=info.named_retained+wire0.size()+p::wrapper_named;
    ++serial;low=sample(serial,exp_charge);--low.commit_available;
    rejected(owner.export_wire(info.generation,0U,wire_canary,info.named_retained,low,now(serial),stop),Status::commit,true);
    check(wire_canary==wire_sentinel&&same(owner,ref)==info,"export ordinary refusal unchanged");
    verify(owner,ref,serial,0U,data[0],stop);verify(owner,ref,serial,1U,data[1],stop);
    verify(owner,ref,serial,4U,data[2],stop);verify(owner,ref,serial,7U,data[3],stop);
    const std::array<st::Edit,1U> large{{{2U,st::Change::put,data[4]}}};
    info=same(owner,ref);
    auto stage=info.named_retained+codec::maximum_wire+codec::maximum+codec::maximum_wire+codec::encode_named+codec::decode_named;
    auto charge=stage+codec::maximum+p::wrapper_named;
    ++serial;r=owner.apply(info.generation,large,stage,sample(serial,charge),now(serial),stop);
    b=ref.apply(info.generation,large,stage,stop);
    check(r.receipt.status==Status::child_result&&r.result==b&&b.status==st::Status::committed&&b.required_stage==stage,"matched max commit");++commits;
    verify(owner,ref,serial,2U,data[4],stop);
    info=same(owner,ref);
    const std::array<st::Edit,1U> replacement{{{1U,st::Change::put,data[5]}}};
    stage=info.named_retained+2U*(codec::fixed+data[5].size())+data[5].size()+codec::encode_named+codec::decode_named;
    charge=stage+data[5].size()+p::wrapper_named;
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
    st::fixture::arm(0U,nullptr,false);
    ++serial;low=sample(serial,charge);--low.physical_available;
    rejected(owner.apply(info.generation,replacement,stage,low,now(serial),stop).receipt,Status::physical,true);
    check(st::fixture::observe().allocations==0U,"pre-child pressure no owner allocation");st::fixture::clear();
    ++serial;st::fixture::arm(1U,nullptr,false);
    r=owner.apply(info.generation,replacement,stage,sample(serial,charge),now(serial),stop);
    rejected(r.receipt,Status::child_result,true,true);check(r.receipt.child==st::Status::allocation&&st::fixture::observe().allocations==1U,"allocation fault");st::fixture::clear();++faults;
    std::atomic_bool late{false};
    ++serial;st::fixture::arm(0U,&late,true);
    r=owner.apply(info.generation,replacement,stage,sample(serial,charge),now(serial),late);
    rejected(r.receipt,Status::child_result,true,true);
    const auto observed=st::fixture::observe();
    check(r.receipt.child==st::Status::cancelled&&observed.stop_injected&&observed.busy_seen&&late.load(),"late mutation stop");st::fixture::clear();++faults;
    std::atomic_bool late_read{false};Bytes read_hold(1U,Byte{0x8a});
    const auto read_stage=info.named_retained+1U+codec::decode_named,read_charge=read_stage+1U+p::wrapper_named;
    ++serial;st::fixture::arm(0U,&late_read,false);
    const auto rr=owner.read_into(info.generation,0U,0U,read_hold,read_stage,sample(serial,read_charge),now(serial),late_read);
    rejected(rr,Status::child_result,true,true);
    check(rr.child==st::Status::cancelled&&st::fixture::observe().stop_injected&&read_hold[0]==Byte{0x8a},"late read stop output");st::fixture::clear();++faults;
    check(same(owner,ref)==info&&owner.observe().cursor.sequence==serial,"faults unchanged private owner");
#else
    (void)replacement;
#endif
    const std::array<st::Edit,2U> update{{{1U,st::Change::put,data[5]},{4U,st::Change::erase,{}}}};
    ++serial;r=owner.apply(info.generation,update,stage,sample(serial,charge),now(serial),stop);
    b=ref.apply(info.generation,update,stage,stop);
    check(r.receipt.status==Status::child_result&&r.result==b&&b.status==st::Status::committed,"matched mixed update");++commits;
    auto after=same(owner,ref);
    check(owner.slot_info(info.generation,1U).status==Status::stale_generation&&
          slot(owner,ref,after.generation,4U).status==st::Status::empty,"stale and explicitly erased");
    verify(owner,ref,serial,1U,data[5],stop);
    info=same(owner,ref);
    const auto wslot=slot(owner,ref,info.generation,7U);
    const auto recovery_wire=reference_wire(ref,info,7U,stop);
    const std::array<st::RecoveryEdit,2U> recovery{{{0U,st::Change::erase,{},{}},{3U,st::Change::put,recovery_wire,wslot.meta}}};
    stage=info.named_retained+recovery_wire.size()+wslot.meta.logical+codec::decode_named;
    charge=stage+recovery_wire.size()+p::wrapper_named;
    ++serial;r=owner.recover(info.generation,recovery,stage,sample(serial,charge),now(serial),stop);
    b=ref.recover(info.generation,recovery,stage,stop);
    check(r.receipt.status==Status::child_result&&r.result==b&&b.status==st::Status::committed,"matched exact recovery");++commits;
    verify(owner,ref,serial,3U,data[3],stop);
    info=same(owner,ref);check(reference_wire(ref,info,3U,stop)==recovery_wire&&slot(owner,ref,info.generation,0U).status==st::Status::empty,"exact unchanged imported frame");
    const std::array<std::size_t,2U> indices{3U,7U};
    const std::array<std::size_t,2U> dup{3U,3U},reverse{7U,3U};
    const std::array<std::size_t,1U> invalid{8U};
    rejected(owner.erase(info.generation,dup,info.named_retained,stop).receipt,Status::request,false);
    rejected(owner.erase(info.generation,reverse,info.named_retained,stop).receipt,Status::request,false);
    rejected(owner.erase(info.generation,invalid,info.named_retained,stop).receipt,Status::request,false);
    rejected(owner.erase(info.generation,{},info.named_retained,stop).receipt,Status::request,false);
    rejected(owner.erase(info.generation,indices,info.named_retained-1U,stop).receipt,Status::stage,false);
    rejected(owner.erase(info.generation,indices,info.named_retained,already_stopped).receipt,Status::cancelled,false);
    const std::array<st::Edit,2U> deleting{{{3U,st::Change::erase,{}},{7U,st::Change::erase,{}}}};
    r=owner.erase(info.generation,indices,info.named_retained,stop);
    b=ref.apply(info.generation,deleting,info.named_retained,stop);
    check(r.receipt.status==Status::child_result&&r.receipt.retiring&&!r.receipt.consumed&&r.receipt.charge==0U&&
          r.result==b&&b.status==st::Status::committed&&owner.observe().cursor.sequence==serial,"matched explicit erase only");++commits;
    info=same(owner,ref);check(info.occupied==2U,"retained explicit only");
    verify(owner,ref,serial,1U,data[5],stop);verify(owner,ref,serial,2U,data[4],stop);
    info=same(owner,ref);
    rejected(owner.close(info.generation,already_stopped),Status::cancelled,false);
    const auto ended=owner.close(info.generation,stop);
    check(ended.status==Status::child_result&&ended.child==st::Status::closed&&ended.retiring&&!ended.consumed&&
          ref.close(info.generation)==st::Status::closed,"explicit close no sample");
    info=same(owner,ref);check(info.closed&&!info.ready&&info.occupied==0U&&owner.observe().cursor.sequence==serial,"closed exact");
    rejected(owner.read_into(info.generation,1U,0U,canary,st::maximum_stage,sample(serial+1U,one_charge),now(serial+1U),stop),Status::state,false);
    check(owner.slot_info(info.generation,1U).status==Status::state&&owner.observe().cursor.sequence==serial,"closed no successor");
}
} // namespace
int main(){
    try{
        geometry();grid();actual();
        std::cout<<"RAM_PRESSURE_STORE_V1_PASS geometry=53 planned=20 refused=33 stage=51 config=8 grid=2400 consumed=300 admits=36 direct=7 fixed=6 logical=78115 commits="<<commits
                 <<" complete="<<full<<" slices="<<slices<<" exports="<<exports<<" refusals="<<refusals<<" faults="<<faults<<" checks="<<checks
                 <<" paired=YES cold=YES pressure=ADVISORY owner=PRIVATE os=NO physical=UNASSESSED product=NO\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
