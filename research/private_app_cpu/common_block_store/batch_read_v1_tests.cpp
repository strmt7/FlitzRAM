// Original independent predeclared batch logical read controls; invented bytes only.
#include "pressure_store_v1.hpp"
#include "../owned_clean_phrase/owned_v2_sha256.hpp"
#if defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE)
#include "block_store_v1_test_probe.hpp"
#include "batch_read_v1_test_probe.hpp"
#endif
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {
namespace st=flitz::research::private_v1_store;
namespace p=flitz::research::private_v1_pressure;
namespace codec=flitz::codec::v1;
namespace sha=flitz::research::app_owned_v2::digest;
using Byte=std::byte;
using Bytes=std::vector<Byte>;
using Mutable=codec::Mutable;
using View=codec::View;
constexpr auto sentinel=Byte{0xa5U};
std::size_t checks{},geometry_cases{},geometry_planned{},geometry_stage{},geometry_refused{};
std::size_t admission_cases{},admission_consumed{},admission_admitted{};
std::size_t fixture_bytes{},joins{},requested_bytes{},cold_logical{},old_single_reads{},wire_compares{};
std::size_t refusals{},faults{};
void check(bool value,std::string_view message){
    ++checks;
    if(!value)throw std::runtime_error(std::string{message});
}
bool unchanged(View bytes) noexcept {
    return std::all_of(bytes.begin(),bytes.end(),[](Byte b){return b==sentinel;});
}
std::string hash(View bytes){
    const auto sum=sha::sha256(bytes);
    check(sum.has_value(),"bounded hash");
    constexpr std::string_view digits="0123456789abcdef";
    std::string text;
    text.reserve(64U);
    for(const auto b:*sum){
        const auto n=std::to_integer<unsigned>(b);
        text.push_back(digits[n>>4U]);text.push_back(digits[n&15U]);
    }
    return text;
}
void pins(View bytes,std::string_view strong,std::string_view native){
    check(hash(bytes)==strong,"raw fixture digest");
    const auto header=std::string{"blob "}+std::to_string(bytes.size());
    Bytes framed{};
    framed.reserve(header.size()+1U+bytes.size());
    for(const auto c:header)framed.push_back(static_cast<Byte>(static_cast<unsigned char>(c)));
    framed.push_back(Byte{});
    framed.insert(framed.end(),bytes.begin(),bytes.end());
    check(hash(framed)==native,"native fixture digest");
}
void shape_case(std::string_view label,std::size_t old_named,std::size_t slots,
    std::span<const st::ReadShape> rows,std::size_t output,std::size_t ceiling,
    p::BatchGeometry expected){
    const auto result=p::plan_batch_read_declared(old_named,slots,rows,output,ceiling);
    check(result==expected,label);
    ++geometry_cases;
    if(result.state==p::BatchGeometryState::planned)++geometry_planned;
    else if(result.state==p::BatchGeometryState::stage)++geometry_stage;
    else if(result.state==p::BatchGeometryState::geometry)++geometry_refused;
    else check(false,"unexpected global shape control");
}
void geometry_controls(){
    shape_case("single-0-0-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,0U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-0-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,0U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-0-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,0U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-0-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,0U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-0-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,0U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-0-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,0U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-0-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,0U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-0-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,0U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-0-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,0U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-0-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,0U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-0-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,0U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-0-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,0U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-1-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-1-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196798U,10262367U,1U,1U,1U,1U,33U});
    shape_case("single-0-1-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-1-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-1-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-1-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-1-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-1-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-1-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-1-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-1-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-1-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-2-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,2U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-2-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,2U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196799U,10262368U,1U,2U,2U,1U,33U});
    shape_case("single-0-2-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,2U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196800U,10262370U,2U,2U,2U,1U,34U});
    shape_case("single-0-2-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,2U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-2-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,2U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-2-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,2U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196799U,10262368U,1U,2U,2U,1U,33U});
    shape_case("single-0-2-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,2U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-2-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,2U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-2-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,2U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-2-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,2U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-2-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,2U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-2-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,2U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65536-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65536-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10262333U,10327902U,1U,65536U,65536U,1U,33U});
    shape_case("single-0-65536-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10262334U,10327904U,2U,65536U,65536U,1U,34U});
    shape_case("single-0-65536-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10327868U,10458972U,65536U,65536U,65536U,1U,65568U});
    shape_case("single-0-65536-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65536-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10262333U,10327902U,1U,65536U,65536U,1U,33U});
    shape_case("single-0-65536-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10262334U,10327904U,2U,65536U,65536U,1U,34U});
    shape_case("single-0-65536-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65536-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65536-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65536-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65536-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65537-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65537U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65537-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65537U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65537-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65537U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65537-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65537U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65537-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65537U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65537-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65537U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65537-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65537U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65537-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65537U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65537-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65537U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65537-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65537U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65537-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65537U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-0-65537-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65537U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-0-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,0U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-0-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,0U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-0-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,0U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-0-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,0U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-0-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,0U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-0-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,0U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-0-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,0U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-0-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,0U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-0-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,0U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-0-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,0U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-0-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,0U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-0-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,0U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-1-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,1U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-1-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196798U,10262367U,1U,1U,1U,1U,33U});
    shape_case("single-1-1-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,1U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-1-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,1U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-1-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,1U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-1-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,1U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-1-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,1U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-1-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,1U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-1-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,1U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-1-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,1U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-1-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,1U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-1-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,1U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-2-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,2U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-2-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,2U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196799U,10262368U,1U,2U,2U,1U,33U});
    shape_case("single-1-2-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,2U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196800U,10262370U,2U,2U,2U,1U,34U});
    shape_case("single-1-2-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,2U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-2-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,2U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-2-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,2U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196799U,10262368U,1U,2U,2U,1U,33U});
    shape_case("single-1-2-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,2U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-2-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,2U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-2-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,2U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-2-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,2U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-2-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,2U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-2-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,2U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65536-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65536U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65536-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65536U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10262333U,10327902U,1U,65536U,65536U,1U,33U});
    shape_case("single-1-65536-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65536U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10262334U,10327904U,2U,65536U,65536U,1U,34U});
    shape_case("single-1-65536-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65536U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10327868U,10458972U,65536U,65536U,65536U,1U,65568U});
    shape_case("single-1-65536-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65536U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65536-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65536U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10262333U,10327902U,1U,65536U,65536U,1U,33U});
    shape_case("single-1-65536-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65536U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10262334U,10327904U,2U,65536U,65536U,1U,34U});
    shape_case("single-1-65536-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65536U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65536-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65536U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65536-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65536U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65536-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65536U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65536-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65536U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65537-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65537U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65537-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65537U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65537-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65537U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65537-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65537U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65537-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65537U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65537-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65537U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65537-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65537U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65537-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65537U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65537-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65537U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65537-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65537U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65537-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65537U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-1-65537-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{1U,65537U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-0-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,0U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-0-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,0U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-0-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,0U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-0-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,0U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-0-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,0U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-0-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,0U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-0-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,0U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-0-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,0U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-0-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,0U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-0-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,0U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-0-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,0U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-0-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,0U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-1-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,1U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-1-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196798U,10262367U,1U,1U,1U,1U,33U});
    shape_case("single-2-1-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,1U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-1-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,1U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-1-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,1U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-1-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,1U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-1-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,1U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-1-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,1U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-1-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,1U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-1-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,1U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-1-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,1U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-1-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,1U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-2-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,2U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-2-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,2U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196799U,10262368U,1U,2U,2U,1U,33U});
    shape_case("single-2-2-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,2U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196800U,10262370U,2U,2U,2U,1U,34U});
    shape_case("single-2-2-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,2U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-2-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,2U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-2-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,2U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196799U,10262368U,1U,2U,2U,1U,33U});
    shape_case("single-2-2-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,2U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-2-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,2U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-2-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,2U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-2-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,2U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-2-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,2U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-2-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,2U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65536-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65536U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65536-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65536U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10262333U,10327902U,1U,65536U,65536U,1U,33U});
    shape_case("single-2-65536-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65536U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10262334U,10327904U,2U,65536U,65536U,1U,34U});
    shape_case("single-2-65536-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65536U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10327868U,10458972U,65536U,65536U,65536U,1U,65568U});
    shape_case("single-2-65536-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65536U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65536-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65536U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10262333U,10327902U,1U,65536U,65536U,1U,33U});
    shape_case("single-2-65536-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65536U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10262334U,10327904U,2U,65536U,65536U,1U,34U});
    shape_case("single-2-65536-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65536U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65536-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65536U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65536-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65536U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65536-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65536U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65536-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65536U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65537-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65537U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65537-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65537U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65537-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65537U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65537-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65537U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65537-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65537U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65537-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65537U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65537-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65537U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65537-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65537U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65537-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65537U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65537-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65537U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65537-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65537U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-2-65537-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{2U,65537U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-0-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,0U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-0-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,0U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-0-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,0U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-0-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,0U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-0-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,0U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-0-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,0U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-0-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,0U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-0-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,0U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-0-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,0U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-0-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,0U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-0-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,0U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-0-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,0U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-1-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,1U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-1-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-1-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,1U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-1-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,1U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-1-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,1U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-1-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,1U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-1-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,1U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-1-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,1U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-1-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,1U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-1-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,1U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-1-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,1U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-1-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,1U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-2-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,2U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-2-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,2U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-2-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,2U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-2-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,2U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-2-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,2U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-2-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,2U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-2-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,2U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-2-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,2U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-2-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,2U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-2-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,2U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-2-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,2U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-2-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,2U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65536-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65536U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65536-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65536U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65536-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65536U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65536-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65536U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65536-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65536U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65536-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65536U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65536-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65536U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65536-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65536U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65536-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65536U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65536-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65536U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65536-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65536U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65536-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65536U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65537-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65537U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65537-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65537U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65537-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65537U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65537-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65537U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65537-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65537U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65537-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65537U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65537-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65537U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65537-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65537U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65537-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65537U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65537-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65537U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65537-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65537U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-3-65537-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{3U,65537U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-0-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,0U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-0-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,0U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-0-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,0U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-0-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,0U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-0-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,0U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-0-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,0U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-0-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,0U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-0-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,0U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-0-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,0U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-0-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,0U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-0-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,0U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-0-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,0U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-1-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,1U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-1-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-1-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,1U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-1-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,1U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-1-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,1U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-1-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,1U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-1-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,1U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-1-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,1U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-1-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,1U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-1-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,1U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-1-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,1U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-1-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,1U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-2-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,2U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-2-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,2U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-2-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,2U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-2-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,2U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-2-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,2U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-2-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,2U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-2-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,2U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-2-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,2U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-2-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,2U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-2-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,2U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-2-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,2U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-2-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,2U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65536-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65536U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65536-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65536U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65536-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65536U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65536-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65536U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65536-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65536U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65536-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65536U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65536-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65536U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65536-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65536U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65536-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65536U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65536-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65536U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65536-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65536U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65536-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65536U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65537-0-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65537U,0U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65537-0-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65537U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65537-0-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65537U,0U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65537-0-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65537U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65537-1-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65537U,1U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65537-1-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65537U,1U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65537-1-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65537U,1U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65537-1-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65537U,1U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65537-65536-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65537U,65536U,0U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65537-65536-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65537U,65536U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65537-65536-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65537U,65536U,2U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("single-255-65537-65536-65536",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{255U,65537U,65536U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-0-0--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{0U,17U,3U,5U},st::ReadShape{0U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-0-0-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{0U,17U,3U,5U},st::ReadShape{0U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-0-0-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{0U,17U,3U,5U},st::ReadShape{0U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-0-1--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{0U,17U,3U,5U},st::ReadShape{1U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-0-1-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{0U,17U,3U,5U},st::ReadShape{1U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196840U,10262451U,11U,50U,33U,2U,75U});
    shape_case("pair-0-1-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{0U,17U,3U,5U},st::ReadShape{1U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-0-2--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{0U,17U,3U,5U},st::ReadShape{2U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-0-2-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{0U,17U,3U,5U},st::ReadShape{2U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196840U,10262451U,11U,50U,33U,2U,75U});
    shape_case("pair-0-2-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{0U,17U,3U,5U},st::ReadShape{2U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-0-3--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{0U,17U,3U,5U},st::ReadShape{3U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-0-3-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{0U,17U,3U,5U},st::ReadShape{3U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-0-3-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{0U,17U,3U,5U},st::ReadShape{3U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-1-0--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{1U,17U,3U,5U},st::ReadShape{0U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-1-0-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{1U,17U,3U,5U},st::ReadShape{0U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-1-0-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{1U,17U,3U,5U},st::ReadShape{0U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-1-1--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{1U,17U,3U,5U},st::ReadShape{1U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-1-1-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{1U,17U,3U,5U},st::ReadShape{1U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-1-1-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{1U,17U,3U,5U},st::ReadShape{1U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-1-2--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{1U,17U,3U,5U},st::ReadShape{2U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-1-2-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{1U,17U,3U,5U},st::ReadShape{2U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196840U,10262451U,11U,50U,33U,2U,75U});
    shape_case("pair-1-2-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{1U,17U,3U,5U},st::ReadShape{2U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-1-3--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{1U,17U,3U,5U},st::ReadShape{3U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-1-3-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{1U,17U,3U,5U},st::ReadShape{3U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-1-3-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{1U,17U,3U,5U},st::ReadShape{3U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-2-0--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{2U,17U,3U,5U},st::ReadShape{0U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-2-0-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{2U,17U,3U,5U},st::ReadShape{0U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-2-0-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{2U,17U,3U,5U},st::ReadShape{0U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-2-1--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{2U,17U,3U,5U},st::ReadShape{1U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-2-1-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{2U,17U,3U,5U},st::ReadShape{1U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-2-1-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{2U,17U,3U,5U},st::ReadShape{1U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-2-2--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{2U,17U,3U,5U},st::ReadShape{2U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-2-2-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{2U,17U,3U,5U},st::ReadShape{2U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-2-2-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{2U,17U,3U,5U},st::ReadShape{2U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-2-3--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{2U,17U,3U,5U},st::ReadShape{3U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-2-3-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{2U,17U,3U,5U},st::ReadShape{3U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-2-3-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{2U,17U,3U,5U},st::ReadShape{3U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-3-0--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{3U,17U,3U,5U},st::ReadShape{0U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-3-0-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{3U,17U,3U,5U},st::ReadShape{0U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-3-0-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{3U,17U,3U,5U},st::ReadShape{0U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-3-1--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{3U,17U,3U,5U},st::ReadShape{1U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-3-1-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{3U,17U,3U,5U},st::ReadShape{1U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-3-1-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{3U,17U,3U,5U},st::ReadShape{1U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-3-2--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{3U,17U,3U,5U},st::ReadShape{2U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-3-2-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{3U,17U,3U,5U},st::ReadShape{2U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-3-2-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{3U,17U,3U,5U},st::ReadShape{2U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-3-3--1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{3U,17U,3U,5U},st::ReadShape{3U,33U,27U,6U}},10U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-3-3-0",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{3U,17U,3U,5U},st::ReadShape{3U,33U,27U,6U}},11U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("pair-3-3-1",65536U,3U,std::array<st::ReadShape,2U>{st::ReadShape{3U,17U,3U,5U},st::ReadShape{3U,33U,27U,6U}},12U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("max-0",16859136U,256U,std::array<st::ReadShape,0U>{},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("max-1",16859136U,256U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,0U,65536U}},65536U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,27121468U,27252572U,65536U,65536U,65536U,1U,65568U});
    shape_case("stage-edge-1--1",16859136U,256U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,0U,65536U}},65536U,27121467U,
        p::BatchGeometry{p::BatchGeometryState::stage,27121468U,27252572U,65536U,65536U,65536U,1U,65568U});
    shape_case("stage-edge-1-0",16859136U,256U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,0U,65536U}},65536U,27121468U,
        p::BatchGeometry{p::BatchGeometryState::planned,27121468U,27252572U,65536U,65536U,65536U,1U,65568U});
    shape_case("stage-edge-1-1",16859136U,256U,std::array<st::ReadShape,1U>{st::ReadShape{0U,65536U,0U,65536U}},65536U,27121469U,
        p::BatchGeometry{p::BatchGeometryState::planned,27121468U,27252572U,65536U,65536U,65536U,1U,65568U});
    shape_case("max-2",16859136U,256U,std::array<st::ReadShape,2U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U}},131072U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,27187004U,27383676U,131072U,131072U,65536U,2U,131136U});
    shape_case("stage-edge-2--1",16859136U,256U,std::array<st::ReadShape,2U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U}},131072U,27187003U,
        p::BatchGeometry{p::BatchGeometryState::stage,27187004U,27383676U,131072U,131072U,65536U,2U,131136U});
    shape_case("stage-edge-2-0",16859136U,256U,std::array<st::ReadShape,2U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U}},131072U,27187004U,
        p::BatchGeometry{p::BatchGeometryState::planned,27187004U,27383676U,131072U,131072U,65536U,2U,131136U});
    shape_case("stage-edge-2-1",16859136U,256U,std::array<st::ReadShape,2U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U}},131072U,27187005U,
        p::BatchGeometry{p::BatchGeometryState::planned,27187004U,27383676U,131072U,131072U,65536U,2U,131136U});
    shape_case("max-3",16859136U,256U,std::array<st::ReadShape,3U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U}},196608U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,27252540U,27514780U,196608U,196608U,65536U,3U,196704U});
    shape_case("stage-edge-3--1",16859136U,256U,std::array<st::ReadShape,3U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U}},196608U,27252539U,
        p::BatchGeometry{p::BatchGeometryState::stage,27252540U,27514780U,196608U,196608U,65536U,3U,196704U});
    shape_case("stage-edge-3-0",16859136U,256U,std::array<st::ReadShape,3U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U}},196608U,27252540U,
        p::BatchGeometry{p::BatchGeometryState::planned,27252540U,27514780U,196608U,196608U,65536U,3U,196704U});
    shape_case("stage-edge-3-1",16859136U,256U,std::array<st::ReadShape,3U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U}},196608U,27252541U,
        p::BatchGeometry{p::BatchGeometryState::planned,27252540U,27514780U,196608U,196608U,65536U,3U,196704U});
    shape_case("max-4",16859136U,256U,std::array<st::ReadShape,4U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U}},262144U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,27318076U,27645884U,262144U,262144U,65536U,4U,262272U});
    shape_case("stage-edge-4--1",16859136U,256U,std::array<st::ReadShape,4U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U}},262144U,27318075U,
        p::BatchGeometry{p::BatchGeometryState::stage,27318076U,27645884U,262144U,262144U,65536U,4U,262272U});
    shape_case("stage-edge-4-0",16859136U,256U,std::array<st::ReadShape,4U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U}},262144U,27318076U,
        p::BatchGeometry{p::BatchGeometryState::planned,27318076U,27645884U,262144U,262144U,65536U,4U,262272U});
    shape_case("stage-edge-4-1",16859136U,256U,std::array<st::ReadShape,4U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U}},262144U,27318077U,
        p::BatchGeometry{p::BatchGeometryState::planned,27318076U,27645884U,262144U,262144U,65536U,4U,262272U});
    shape_case("max-5",16859136U,256U,std::array<st::ReadShape,5U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U}},327680U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,27383612U,27776988U,327680U,327680U,65536U,5U,327840U});
    shape_case("stage-edge-5--1",16859136U,256U,std::array<st::ReadShape,5U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U}},327680U,27383611U,
        p::BatchGeometry{p::BatchGeometryState::stage,27383612U,27776988U,327680U,327680U,65536U,5U,327840U});
    shape_case("stage-edge-5-0",16859136U,256U,std::array<st::ReadShape,5U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U}},327680U,27383612U,
        p::BatchGeometry{p::BatchGeometryState::planned,27383612U,27776988U,327680U,327680U,65536U,5U,327840U});
    shape_case("stage-edge-5-1",16859136U,256U,std::array<st::ReadShape,5U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U}},327680U,27383613U,
        p::BatchGeometry{p::BatchGeometryState::planned,27383612U,27776988U,327680U,327680U,65536U,5U,327840U});
    shape_case("max-6",16859136U,256U,std::array<st::ReadShape,6U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U},st::ReadShape{5U,65536U,0U,65536U}},393216U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,27449148U,27908092U,393216U,393216U,65536U,6U,393408U});
    shape_case("stage-edge-6--1",16859136U,256U,std::array<st::ReadShape,6U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U},st::ReadShape{5U,65536U,0U,65536U}},393216U,27449147U,
        p::BatchGeometry{p::BatchGeometryState::stage,27449148U,27908092U,393216U,393216U,65536U,6U,393408U});
    shape_case("stage-edge-6-0",16859136U,256U,std::array<st::ReadShape,6U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U},st::ReadShape{5U,65536U,0U,65536U}},393216U,27449148U,
        p::BatchGeometry{p::BatchGeometryState::planned,27449148U,27908092U,393216U,393216U,65536U,6U,393408U});
    shape_case("stage-edge-6-1",16859136U,256U,std::array<st::ReadShape,6U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U},st::ReadShape{5U,65536U,0U,65536U}},393216U,27449149U,
        p::BatchGeometry{p::BatchGeometryState::planned,27449148U,27908092U,393216U,393216U,65536U,6U,393408U});
    shape_case("max-7",16859136U,256U,std::array<st::ReadShape,7U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U},st::ReadShape{5U,65536U,0U,65536U},st::ReadShape{6U,65536U,0U,65536U}},458752U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,27514684U,28039196U,458752U,458752U,65536U,7U,458976U});
    shape_case("stage-edge-7--1",16859136U,256U,std::array<st::ReadShape,7U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U},st::ReadShape{5U,65536U,0U,65536U},st::ReadShape{6U,65536U,0U,65536U}},458752U,27514683U,
        p::BatchGeometry{p::BatchGeometryState::stage,27514684U,28039196U,458752U,458752U,65536U,7U,458976U});
    shape_case("stage-edge-7-0",16859136U,256U,std::array<st::ReadShape,7U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U},st::ReadShape{5U,65536U,0U,65536U},st::ReadShape{6U,65536U,0U,65536U}},458752U,27514684U,
        p::BatchGeometry{p::BatchGeometryState::planned,27514684U,28039196U,458752U,458752U,65536U,7U,458976U});
    shape_case("stage-edge-7-1",16859136U,256U,std::array<st::ReadShape,7U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U},st::ReadShape{5U,65536U,0U,65536U},st::ReadShape{6U,65536U,0U,65536U}},458752U,27514685U,
        p::BatchGeometry{p::BatchGeometryState::planned,27514684U,28039196U,458752U,458752U,65536U,7U,458976U});
    shape_case("max-8",16859136U,256U,std::array<st::ReadShape,8U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U},st::ReadShape{5U,65536U,0U,65536U},st::ReadShape{6U,65536U,0U,65536U},st::ReadShape{7U,65536U,0U,65536U}},524288U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,27580220U,28170300U,524288U,524288U,65536U,8U,524544U});
    shape_case("stage-edge-8--1",16859136U,256U,std::array<st::ReadShape,8U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U},st::ReadShape{5U,65536U,0U,65536U},st::ReadShape{6U,65536U,0U,65536U},st::ReadShape{7U,65536U,0U,65536U}},524288U,27580219U,
        p::BatchGeometry{p::BatchGeometryState::stage,27580220U,28170300U,524288U,524288U,65536U,8U,524544U});
    shape_case("stage-edge-8-0",16859136U,256U,std::array<st::ReadShape,8U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U},st::ReadShape{5U,65536U,0U,65536U},st::ReadShape{6U,65536U,0U,65536U},st::ReadShape{7U,65536U,0U,65536U}},524288U,27580220U,
        p::BatchGeometry{p::BatchGeometryState::planned,27580220U,28170300U,524288U,524288U,65536U,8U,524544U});
    shape_case("stage-edge-8-1",16859136U,256U,std::array<st::ReadShape,8U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U},st::ReadShape{5U,65536U,0U,65536U},st::ReadShape{6U,65536U,0U,65536U},st::ReadShape{7U,65536U,0U,65536U}},524288U,27580221U,
        p::BatchGeometry{p::BatchGeometryState::planned,27580220U,28170300U,524288U,524288U,65536U,8U,524544U});
    shape_case("max-9",16859136U,256U,std::array<st::ReadShape,9U>{st::ReadShape{0U,65536U,0U,65536U},st::ReadShape{1U,65536U,0U,65536U},st::ReadShape{2U,65536U,0U,65536U},st::ReadShape{3U,65536U,0U,65536U},st::ReadShape{4U,65536U,0U,65536U},st::ReadShape{5U,65536U,0U,65536U},st::ReadShape{6U,65536U,0U,65536U},st::ReadShape{7U,65536U,0U,65536U},st::ReadShape{8U,65536U,0U,65536U}},589824U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-0-0",0U,0U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-0-1",0U,1U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-0-256",0U,256U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-0-257",0U,257U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-65535-0",65535U,0U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-65535-1",65535U,1U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-65535-256",65535U,256U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-65535-257",65535U,257U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-65536-0",65536U,0U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-65536-1",65536U,1U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196798U,10262367U,1U,1U,1U,1U,33U});
    shape_case("owner-65536-256",65536U,256U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196798U,10262367U,1U,1U,1U,1U,33U});
    shape_case("owner-65536-257",65536U,257U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-16859135-0",16859135U,0U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-16859135-1",16859135U,1U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,26990397U,27055966U,1U,1U,1U,1U,33U});
    shape_case("owner-16859135-256",16859135U,256U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,26990397U,27055966U,1U,1U,1U,1U,33U});
    shape_case("owner-16859135-257",16859135U,257U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-16859136-0",16859136U,0U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-16859136-1",16859136U,1U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,26990398U,27055967U,1U,1U,1U,1U,33U});
    shape_case("owner-16859136-256",16859136U,256U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,26990398U,27055967U,1U,1U,1U,1U,33U});
    shape_case("owner-16859136-257",16859136U,257U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-16859137-0",16859137U,0U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-16859137-1",16859137U,1U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-16859137-256",16859137U,256U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-16859137-257",16859137U,257U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-4294967295-0",4294967295U,0U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-4294967295-1",4294967295U,1U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-4294967295-256",4294967295U,256U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("owner-4294967295-257",4294967295U,257U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("output-0",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},0U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("output-1",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::planned,10196798U,10262367U,1U,1U,1U,1U,33U});
    shape_case("output-2",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},2U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("output-524288",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},524288U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("output-524289",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},524289U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("output-4294967295",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},4294967295U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("ceiling-plus-one",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,1U,0U,1U}},1U,67108865U,
        p::BatchGeometry{p::BatchGeometryState::stage,10196798U,10262367U,1U,1U,1U,1U,33U});
    shape_case("negative-equivalent-wide-index",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{4294967295U,1U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
    shape_case("size-t-wide-logical",65536U,3U,std::array<st::ReadShape,1U>{st::ReadShape{0U,4294967295U,0U,1U}},1U,67108864U,
        p::BatchGeometry{p::BatchGeometryState::geometry,0U,0U,0U,0U,0U,0U,0U});
}
void admission_case(std::string_view label,p::Policy policy,p::Cursor prior,p::Sample sample,
    std::uint64_t now,std::size_t charge,p::Decision expected){
    const auto actual=p::evaluate(policy,prior,sample,now,charge);
    check(actual.status==expected.status&&actual.cursor==expected.cursor&&actual.consumed==expected.consumed,label);
    ++admission_cases;
    if(actual.consumed)++admission_consumed;
    if(actual.status==p::Status::admitted)++admission_admitted;
}
void admission_controls(){
    admission_case("grid-0-0-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,0ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::physical,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-0-0-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,0ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::physical,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-0-1048575-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,1048575ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::physical,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-0-1048575-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,1048575ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::physical,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-0-29218875-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218875ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::physical,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-0-29218875-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218875ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::physical,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-0-29218876-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::commit,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-0-29218876-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::admitted,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-0-29218877-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218877ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::commit,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-0-29218877-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218877ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::admitted,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-1-0-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(1U),6ULL,130ULL,0ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-1-0-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(1U),6ULL,130ULL,0ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-1-1048575-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(1U),6ULL,130ULL,1048575ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-1-1048575-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(1U),6ULL,130ULL,1048575ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-1-29218875-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(1U),6ULL,130ULL,29218875ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-1-29218875-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(1U),6ULL,130ULL,29218875ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-1-29218876-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(1U),6ULL,130ULL,29218876ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-1-29218876-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(1U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-1-29218877-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(1U),6ULL,130ULL,29218877ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-1-29218877-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(1U),6ULL,130ULL,29218877ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-2-0-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(2U),6ULL,130ULL,0ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-2-0-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(2U),6ULL,130ULL,0ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-2-1048575-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(2U),6ULL,130ULL,1048575ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-2-1048575-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(2U),6ULL,130ULL,1048575ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-2-29218875-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(2U),6ULL,130ULL,29218875ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-2-29218875-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(2U),6ULL,130ULL,29218875ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-2-29218876-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(2U),6ULL,130ULL,29218876ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-2-29218876-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(2U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-2-29218877-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(2U),6ULL,130ULL,29218877ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-2-29218877-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(2U),6ULL,130ULL,29218877ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::pressure,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("grid-3-0-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(3U),6ULL,130ULL,0ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_invalid,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("grid-3-0-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(3U),6ULL,130ULL,0ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_invalid,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("grid-3-1048575-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(3U),6ULL,130ULL,1048575ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_invalid,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("grid-3-1048575-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(3U),6ULL,130ULL,1048575ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_invalid,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("grid-3-29218875-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(3U),6ULL,130ULL,29218875ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_invalid,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("grid-3-29218875-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(3U),6ULL,130ULL,29218875ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_invalid,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("grid-3-29218876-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(3U),6ULL,130ULL,29218876ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_invalid,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("grid-3-29218876-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(3U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_invalid,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("grid-3-29218877-29218875",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(3U),6ULL,130ULL,29218877ULL,29218875ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_invalid,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("grid-3-29218877-29218876",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(3U),6ULL,130ULL,29218877ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_invalid,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("reserve-small",p::Policy{1048575ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::configuration,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("reserve-big",p::Policy{17179869185ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::configuration,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("maxcharge-small",p::Policy{1048576ULL,131071ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::configuration,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("maxcharge-big",p::Policy{1048576ULL,49377465ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::configuration,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("age-zero",p::Policy{1048576ULL,49377464ULL,0ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::configuration,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("age-big",p::Policy{1048576ULL,49377464ULL,1001ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::configuration,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("charge-small",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,131071U,
        p::Decision{p::Status::configuration,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("charge-big",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,49377465U,
        p::Decision{p::Status::configuration,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("prior-zero-invalid",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{0ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_invalid,p::Cursor{0ULL,100ULL,110ULL},false});
    admission_case("prior-order-invalid",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,111ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_invalid,p::Cursor{5ULL,111ULL,110ULL},false});
    admission_case("sample-zero",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),0ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_invalid,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("sample-future",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,131ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_invalid,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("sequence-reuse",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),5ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_stale,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("older-measure",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,99ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::sample_stale,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("older-now",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,108ULL,29218876ULL,29218876ULL},109ULL,28170300U,
        p::Decision{p::Status::sample_stale,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("age-exact",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},1130ULL,28170300U,
        p::Decision{p::Status::admitted,p::Cursor{6ULL,130ULL,1130ULL},true});
    admission_case("age-plus-one",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},1131ULL,28170300U,
        p::Decision{p::Status::sample_stale,p::Cursor{5ULL,100ULL,110ULL},false});
    admission_case("policy-cap-below",p::Policy{1048576ULL,28170299ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::charge_cap,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("policy-cap-exact",p::Policy{1048576ULL,28170300ULL,1000ULL},p::Cursor{5ULL,100ULL,110ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::admitted,p::Cursor{6ULL,130ULL,130ULL},true});
    admission_case("fresh-zero-prior",p::Policy{1048576ULL,49377464ULL,1000ULL},p::Cursor{0ULL,0ULL,0ULL},
        p::Sample{static_cast<p::Level>(0U),6ULL,130ULL,29218876ULL,29218876ULL},130ULL,28170300U,
        p::Decision{p::Status::admitted,p::Cursor{6ULL,130ULL,130ULL},true});
}
struct FixtureSpec {
    std::size_t slot{},bytes{};
    std::uint32_t seed{},mode{};
    std::string_view strong{},native{};
};
constexpr std::array<FixtureSpec,8U> fixtures{{
    {0U,1U,691870785U,0U,
     "559aead08264d5795d3909718cdd05abd49572e84fe55590eef31a88a08fdffd","c8c8c134138d356e5412fe143a62ccff706e787a5179ee26100ba1d571001a2a"},
    {2U,9U,406709666U,1U,
     "2fb3ca8423e8d68deb7594b4cfc12a2829889a87efac61e233beeeffab8ef284","8e4e930bd25184769f81b23b0433a8409dad1942b33814e5a70113e05f019de5"},
    {3U,65U,1919199475U,3U,
     "602c9e830ef2f072e57a4a7d4d050e6989ed58e5712cec3c3d8b8edf7873a450","17667717bfa5fef681db67d3d963e6bad17078f3c24645b4d0dafaf211b2a64b"},
    {7U,257U,2739629091U,2U,
     "43329a97aee604acc20ec808ca5ba83c7045b8eaec78298a2636327db19a2383","b04f9eadc3cd37b727cdf85656390d9be0d21fba4c0a93e878c4fd0b0b1a2bf9"},
    {9U,1024U,2309842865U,1U,
     "6e4cea50301a234afffdfa495a3a8e0dc21df11f431dc89bebabf07b6db79f83","dcf6e9f695b2b9a8397eda220d97a21f90864622340471367b51540327ef251f"},
    {13U,4096U,3294501365U,3U,
     "5d843b110f9e1229220d60a6cf791acc33c5bd1b934fa8433d45aacec266946b","72a8f9e4885215ef8971608ef6e672718b9d66aad1c289bc4149ea0f023389ca"},
    {31U,32769U,2527310449U,3U,
     "1ef7c2884aa17d5966317ff22f6224199502523ec3ca67a3f1eb9c3b54d334c0","82126bdfec5c8aa8c6d16447327aad66d7ac5d9ef4232342ab3b0cfbfb0a9de6"},
    {255U,65536U,1372891619U,3U,
     "5cf3add59779d4e1bd223134b3d2e199f7a671d9c1e516f82a8944dfa812c8c0","5ea70a5841fa120798cc4719a05ce2537fc4404dfe2380dbb4ad8d8945618afb"}
}};
struct ChunkPin {std::size_t bytes{};std::string_view strong{},native{};};
struct Join {
    std::string_view id{};
    std::size_t count{},output{},cold{},chunks{};
    std::array<st::ReadRange,8U> ranges{};
    std::array<ChunkPin,2U> pins{};
};
constexpr std::array<Join,10U> join_cases{{
    {"small-one",1U,1U,1U,1U,
     {st::ReadRange{0U,0U,1U}},
     {ChunkPin{1U,"559aead08264d5795d3909718cdd05abd49572e84fe55590eef31a88a08fdffd","c8c8c134138d356e5412fe143a62ccff706e787a5179ee26100ba1d571001a2a"}}},
    {"two-slice",2U,40U,266U,1U,
     {st::ReadRange{2U,1U,7U},st::ReadRange{7U,17U,33U}},
     {ChunkPin{40U,"aedd6bfeffb42cf2781becd6b64361cbd42c7fdb3c09f314f64c0a8903f1325c","bf5de411e87ba623d0e05481ae751e08ecd5da3ae8666b4d035acc1c868f5e2c"}}},
    {"all-eight-tiny",8U,8U,103757U,1U,
     {st::ReadRange{0U,0U,1U},st::ReadRange{2U,8U,1U},st::ReadRange{3U,64U,1U},st::ReadRange{7U,256U,1U},st::ReadRange{9U,1023U,1U},st::ReadRange{13U,4095U,1U},st::ReadRange{31U,32768U,1U},st::ReadRange{255U,65535U,1U}},
     {ChunkPin{8U,"3b9faaf9a5b1fea6180fbd4a9affd7bbb8e39f9b662e018b75ee17ad5071422a","25ee1adbf3ad36df962ec81faa1d7e6c1ebee33e1935a5180f7130d04d5e25aa"}}},
    {"all-eight-full",8U,103757U,103757U,2U,
     {st::ReadRange{0U,0U,1U},st::ReadRange{2U,0U,9U},st::ReadRange{3U,0U,65U},st::ReadRange{7U,0U,257U},st::ReadRange{9U,0U,1024U},st::ReadRange{13U,0U,4096U},st::ReadRange{31U,0U,32769U},st::ReadRange{255U,0U,65536U}},
     {ChunkPin{65536U,"400602a79aeb1c1dd65e70854e26af7c32e154aaee32260f053562b3dd112717","0294613389902a6b85013af87c323953172136389a2c2067a201c74dc10ecb04"},ChunkPin{38221U,"682cc64409b4118add3dcc9b9485f522a2327104643657d2f4e22c128326e91b","15666f7849fb9d0b1b40b2763fe8c15e52b4b146f24c6b457afbe8e2f1b7d6d3"}}},
    {"one-maximum",1U,65536U,65536U,1U,
     {st::ReadRange{255U,0U,65536U}},
     {ChunkPin{65536U,"5cf3add59779d4e1bd223134b3d2e199f7a671d9c1e516f82a8944dfa812c8c0","5ea70a5841fa120798cc4719a05ce2537fc4404dfe2380dbb4ad8d8945618afb"}}},
    {"max-tail",1U,1U,65536U,1U,
     {st::ReadRange{255U,65535U,1U}},
     {ChunkPin{1U,"bbf3f11cb5b43e700273a78d12de55e4a7eab741ed2abf13787a4d2dc832b8ec","27b24627b57c11f0ab6ab846c070d1902946057063c669f56513847f9aead6d6"}}},
    {"both-wide",2U,98005U,98305U,2U,
     {st::ReadRange{31U,100U,32669U},st::ReadRange{255U,200U,65336U}},
     {ChunkPin{65536U,"ca68562d9dd119757367790af218d000d368ef95c46042ddb2091bb660327090","b59be1e21cb78207939ed72025dc52a771dd26e79d6dea67f2a96084eb983231"},ChunkPin{32469U,"5ba866933151dec8a8ad73c341124f8ed7800b353fa0c2f6dda157753890ede0","d024966a7b8898610035e72043e4125d48d2e193ac6a72eb52d030228f02def7"}}},
    {"mixed",5U,1574U,99395U,1U,
     {st::ReadRange{0U,0U,1U},st::ReadRange{3U,1U,63U},st::ReadRange{9U,100U,800U},st::ReadRange{31U,32760U,9U},st::ReadRange{255U,127U,701U}},
     {ChunkPin{1574U,"a04b92f27a68119b9acebecfd09f67b0a5a9a4f32d79715bb76da13e5edbdf94","7faf7631fb543071176412f74249514879882093f6c458b6819bd6e46f7b25d0"}}},
    {"mid-sorted",3U,5624U,37122U,1U,
     {st::ReadRange{7U,0U,257U},st::ReadRange{13U,9U,4087U},st::ReadRange{31U,511U,1280U}},
     {ChunkPin{5624U,"c7a73f669338cc41651bae201f93e7b12d79a987d26ae4df6676bd8b9139f5af","8fa77f8b7642921db16c9ac2bac1bf5ad88a6607e34612c41e0f6e4f00fa9a23"}}},
    {"sparse-tail",2U,137U,65545U,1U,
     {st::ReadRange{2U,8U,1U},st::ReadRange{255U,65400U,136U}},
     {ChunkPin{137U,"4d35b62d818bb49967eed583c3b25f6065609390453aa905121c21c1bdb7a98f","3f09b646daee7bb7e0c3107ec7433c51931f464b51a00385dd3979ef2233592a"}}}
}};
using Originals=std::array<Bytes,fixtures.size()>;
Bytes invented(FixtureSpec spec){
    Bytes raw(spec.bytes);
    auto state=spec.seed;
    for(std::size_t i=0U;i<raw.size();++i){
        state^=state<<13U;state^=state>>17U;state^=state<<5U;
        std::uint32_t value=state;
        if(spec.mode==0U)value=spec.seed+static_cast<std::uint32_t>(i)*19U;
        else if(spec.mode==1U)value=static_cast<std::uint32_t>(i%11U)*17U+(spec.seed&255U);
        else if(spec.mode==2U)value=static_cast<std::uint32_t>(i/32U)+(spec.seed&255U);
        raw[i]=static_cast<Byte>(value&255U);
    }
    return raw;
}
Originals build_originals(){
    Originals all{};
    for(std::size_t i=0U;i<fixtures.size();++i){
        all[i]=invented(fixtures[i]);
        pins(all[i],fixtures[i].strong,fixtures[i].native);
        fixture_bytes+=all[i].size();
    }
    return all;
}
View original(const Originals& all,std::size_t slot){
    for(std::size_t i=0U;i<fixtures.size();++i)
        if(fixtures[i].slot==slot)return all[i];
    throw std::runtime_error("invented absent slot");
}
Bytes concatenate(const Originals& all,std::span<const st::ReadRange> ranges){
    Bytes result{};
    for(const auto r:ranges){
        const auto source=original(all,r.index);
        check(r.offset<source.size()&&r.size!=0U&&r.size<=source.size()-r.offset,"join request");
        const auto slice=source.subspan(r.offset,r.size);
        result.insert(result.end(),slice.begin(),slice.end());
    }
    return result;
}
void check_join_pins(View bytes,const Join& j){
    std::size_t offset=0U;
    for(std::size_t i=0U;i<j.chunks;++i){
        const auto& pin=j.pins[i];
        check(pin.bytes!=0U&&pin.bytes<=bytes.size()-offset,"chunk extent");
        pins(bytes.subspan(offset,pin.bytes),pin.strong,pin.native);
        offset+=pin.bytes;
    }
    check(offset==bytes.size(),"full chunks");
}
constexpr std::uint64_t reserve=1048576ULL;
constexpr p::Policy policy{reserve,p::maximum_charge,1000U};
p::Sample sample(std::uint64_t seq,p::Level level=p::Level::clear) noexcept {
    return {level,seq,seq*10U,reserve+p::maximum_charge+1U,reserve+p::maximum_charge+1U};
}
p::Sample fresh(std::uint64_t& serial,p::Level level=p::Level::clear) noexcept {
    return sample(++serial,level);
}
std::array<st::Edit,fixtures.size()> edits(const Originals& originals){
    std::array<st::Edit,fixtures.size()> result{};
    for(std::size_t i=0U;i<fixtures.size();++i)
        result[i]={fixtures[i].slot,st::Change::put,originals[i]};
    return result;
}
using Wires=std::array<Bytes,fixtures.size()>;
Wires capture(st::StoreV1& direct,p::PressureStoreV1& pressure,std::uint64_t& serial,
              const std::atomic_bool& stop){
    Wires values{};
    for(std::size_t i=0U;i<fixtures.size();++i){
        const auto slot=fixtures[i].slot;
        const auto a=direct.slot_info(1U,slot);
        const auto b=pressure.slot_info(1U,slot);
        check(a.status==st::Status::observed&&b.status==p::Status::child_result&&b.slot==a,"wire slot");
        values[i].resize(a.wire_bytes);
        Bytes observed(a.wire_bytes,sentinel);
        check(direct.export_wire(1U,slot,values[i],st::maximum_stage,stop)==st::Status::exported,"direct wire");
        const auto s=fresh(serial);
        const auto r=pressure.export_wire(1U,slot,observed,st::maximum_stage,s,s.measured_ms,stop);
        check(r.status==p::Status::child_result&&r.child==st::Status::exported&&r.consumed&&
              r.sequence==serial&&observed==values[i],"pressure wire");
        ++wire_compares;
    }
    return values;
}
void joins_actual(const Originals& all,st::StoreV1& direct,p::PressureStoreV1& pressure,
    const st::Info& initial,std::uint64_t& serial,const std::atomic_bool& stop){
    for(const auto& j:join_cases){
        const auto ranges=std::span<const st::ReadRange>{j.ranges}.first(j.count);
        const auto expected=concatenate(all,ranges);
        check(expected.size()==j.output,"join declared bytes");
        Bytes a(j.output,sentinel),b(j.output,sentinel);
        const auto plan=direct.measure_read_batch(1U,ranges,a,stop);
        check(plan.status==st::Status::observed&&plan.owner==initial&&plan.count==j.count&&
              plan.output==j.output&&plan.logical==j.cold&&unchanged(a),"direct exact plan");
        check(direct.measure_read_batch(1U,ranges,a,stop)==plan,"repeat direct plan");
        const auto read=direct.read_batch_into(1U,ranges,a,plan,plan.required_stage,stop);
        check(read.status==st::Status::restored&&read.plan==plan&&read.verified==j.count&&
              read.written==j.output&&a==expected,"direct batch complete");
        const auto s=fresh(serial);
        const auto result=pressure.read_batch_into(1U,ranges,b,plan.required_stage,s,s.measured_ms,stop);
        check(result.receipt.status==p::Status::child_result&&result.receipt.child==st::Status::restored&&
              result.receipt.consumed&&result.receipt.child_invoked&&result.receipt.sequence==serial&&
              result.receipt.stage==plan.required_stage&&
              result.receipt.charge==plan.required_stage+j.output+j.count*st::batch_range_named+p::wrapper_named&&
              result.result==read&&b==expected,"pressure batch complete");
        check_join_pins(b,j);
        for(const auto r:ranges){
            Bytes old(r.size,sentinel);
            check(direct.read_into(1U,r.index,r.offset,old,st::maximum_stage,stop)==st::Status::restored&&
                  std::ranges::equal(old,original(all,r.index).subspan(r.offset,r.size)),"prior single read");
            ++old_single_reads;
        }
        check(direct.observe()==initial&&pressure.observe().info==initial,"owner unchanged");
        ++joins;requested_bytes+=j.output;cold_logical+=j.cold;
    }
}

void refused(p::PressureStoreV1& owner,std::uint64_t generation,
    std::span<const st::ReadRange> ranges,Bytes& output,std::size_t ceiling,
    p::Sample s,std::uint64_t now,const std::atomic_bool& stop,p::Status expected,
    bool consumed,bool invoked,st::Status child=st::Status::record){
    const auto before=owner.observe();
    check(before.status==p::Status::child_result&&unchanged(output),"refusal prestate");
    const auto result=owner.read_batch_into(generation,ranges,output,ceiling,s,now,stop);
    const auto after=owner.observe();
    check(result.receipt.status==expected&&result.receipt.consumed==consumed&&
          result.receipt.child_invoked==invoked&&(!invoked||result.receipt.child==child)&&
          result.result.plan==st::BatchReadPlan{}&&result.result.verified==0U&&
          result.result.written==0U&&unchanged(output),"refusal unchanged");
    check(after.status==p::Status::child_result&&after.info==before.info,"refused owner unchanged");
    const auto cursor=consumed?p::Cursor{s.sequence,s.measured_ms,now}:before.cursor;
    check(after.cursor==cursor&&result.receipt.sequence==(consumed?s.sequence:0U),"refusal cursor");
    ++refusals;
}
void direct_refusals(st::StoreV1& owner,const st::Info& initial,const std::atomic_bool& stop){
    std::array<st::ReadRange,1U> one{{{255U,0U,1U}}};
    Bytes value(1U,sentinel);
    const auto plan=owner.measure_read_batch(1U,one,value,stop);
    check(plan.status==st::Status::observed,"direct plan");
    auto changed=one;changed[0U].offset=1U;
    const auto other=owner.measure_read_batch(1U,changed,value,stop);
    check(other.status==st::Status::observed&&other.required_stage==plan.required_stage&&
          other.output==plan.output&&other.logical==plan.logical&&other!=plan,"same-price plan identity");
    auto result=owner.read_batch_into(1U,changed,value,plan,plan.required_stage,stop);
    check(result.status==st::Status::sequence&&result.plan==st::BatchReadPlan{}&&
          result.written==0U&&unchanged(value),"same-price request refusal");
    ++refusals;
    auto wrong=plan;wrong.metadata[0U].revision+=1U;
    result=owner.read_batch_into(1U,one,value,wrong,plan.required_stage,stop);
    check(result.status==st::Status::sequence&&unchanged(value),"metadata plan refusal");++refusals;
    result=owner.read_batch_into(1U,one,value,plan,plan.required_stage-1U,stop);
    check(result.status==st::Status::staging_quota&&unchanged(value),"direct stage");++refusals;
    result=owner.read_batch_into(1U,one,value,plan,st::maximum_stage+1U,stop);
    check(result.status==st::Status::limits&&unchanged(value),"direct ceiling");++refusals;
    check(owner.measure_read_batch(0U,one,value,stop).status==st::Status::stale,"direct stale");++refusals;
    std::array<st::ReadRange,1U> descriptor{{{255U,0U,sizeof(st::ReadRange)}}};
    const auto original_descriptor=descriptor;
    const auto overlap=std::as_writable_bytes(std::span{descriptor});
    check(owner.measure_read_batch(1U,descriptor,overlap,stop).status==st::Status::overlap&&
          descriptor==original_descriptor,"direct descriptor/output alias");++refusals;
    std::atomic_bool atomic{false};
    const auto atomic_bytes=std::as_writable_bytes(std::span<std::atomic_bool>{&atomic,1U});
    check(owner.measure_read_batch(1U,one,atomic_bytes,atomic).status==st::Status::overlap&&
          !atomic.load(std::memory_order_seq_cst),"direct cancel/output alias");++refusals;
    const auto self=std::as_writable_bytes(std::span<st::StoreV1>{&owner,1U});
    check(owner.measure_read_batch(1U,one,self,stop).status==st::Status::overlap&&
          owner.observe()==initial,"direct owner/output alias");++refusals;
}
void wrapper_refusals(p::PressureStoreV1& owner,st::StoreV1& direct,
    const st::Info& initial,std::uint64_t& serial,const std::atomic_bool& stop){
    const auto& full=join_cases[3U];
    const auto ranges=std::span<const st::ReadRange>{full.ranges}.first(full.count);
    Bytes value(full.output,sentinel);
    const auto plan=direct.measure_read_batch(1U,ranges,value,stop);
    check(plan.status==st::Status::observed,"wrapper reject plan");
    const auto before=owner.observe();
    auto s=fresh(serial);
    auto r=owner.read_batch_into(1U,{},value,st::maximum_stage,s,s.measured_ms,stop);
    check(r.receipt.status==p::Status::request&&!r.receipt.consumed&&!r.receipt.child_invoked&&
          unchanged(value)&&owner.observe().cursor==before.cursor,"zero request");++refusals;
    std::array<st::ReadRange,2U> duplicate{{{2U,0U,1U},{2U,1U,1U}}};
    Bytes small(2U,sentinel);
    s=fresh(serial);refused(owner,1U,duplicate,small,st::maximum_stage,s,s.measured_ms,stop,
                            p::Status::request,false,false);
    std::array<st::ReadRange,2U> reverse{{{7U,0U,1U},{2U,0U,1U}}};
    s=fresh(serial);refused(owner,1U,reverse,small,st::maximum_stage,s,s.measured_ms,stop,
                            p::Status::request,false,false);
    std::array<st::ReadRange,1U> empty{{{1U,0U,1U}}};
    Bytes one(1U,sentinel);
    s=fresh(serial);refused(owner,1U,empty,one,st::maximum_stage,s,s.measured_ms,stop,
                            p::Status::request,false,false);
    std::array<st::ReadRange,1U> over{{{255U,65535U,2U}}};
    s=fresh(serial);refused(owner,1U,over,small,st::maximum_stage,s,s.measured_ms,stop,
                            p::Status::request,false,false);
    s=fresh(serial);refused(owner,0U,ranges,value,st::maximum_stage,s,s.measured_ms,stop,
                            p::Status::stale_generation,false,false);
    s=fresh(serial);refused(owner,1U,ranges,value,plan.required_stage-1U,s,s.measured_ms,stop,
                            p::Status::stage,false,false);
    s=fresh(serial);refused(owner,1U,ranges,value,st::maximum_stage+1U,s,s.measured_ms,stop,
                            p::Status::stage,false,false);
    const std::atomic_bool cancelled{true};
    s=fresh(serial);refused(owner,1U,ranges,value,st::maximum_stage,s,s.measured_ms,cancelled,
                            p::Status::cancelled,false,false);
    s=fresh(serial);s.sequence=0U;refused(owner,1U,ranges,value,st::maximum_stage,s,s.measured_ms,stop,
                                        p::Status::sample_invalid,false,false);
    const auto cursor=owner.observe().cursor;
    s={p::Level::clear,cursor.sequence,cursor.measured_ms,reserve+p::maximum_charge+1U,
                                      reserve+p::maximum_charge+1U};
    refused(owner,1U,ranges,value,st::maximum_stage,s,cursor.now_ms,stop,p::Status::sample_stale,false,false);
    s=fresh(serial,p::Level::pressure);refused(owner,1U,ranges,value,st::maximum_stage,s,s.measured_ms,stop,
                          p::Status::pressure,true,false);
    const auto charge=plan.required_stage+plan.output+plan.count*st::batch_range_named+p::wrapper_named;
    s=fresh(serial);s.physical_available=reserve+charge-1U;
    refused(owner,1U,ranges,value,st::maximum_stage,s,s.measured_ms,stop,p::Status::physical,true,false);
    s=fresh(serial);s.commit_available=reserve+charge-1U;
    refused(owner,1U,ranges,value,st::maximum_stage,s,s.measured_ms,stop,p::Status::commit,true,false);
    std::array<st::ReadRange,1U> descriptor{{{255U,0U,sizeof(st::ReadRange)}}};
    const auto original_descriptor=descriptor;
    const auto alias_cursor=owner.observe().cursor;
    s=fresh(serial);
    r=owner.read_batch_into(1U,descriptor,std::as_writable_bytes(std::span{descriptor}),
                           st::maximum_stage,s,s.measured_ms,stop);
    check(r.receipt.status==p::Status::alias&&!r.receipt.consumed&&!r.receipt.child_invoked&&
          descriptor==original_descriptor&&owner.observe().cursor==alias_cursor,"wrapper descriptor alias");++refusals;
    const auto self=std::as_writable_bytes(std::span<p::PressureStoreV1>{&owner,1U});
    s=fresh(serial);
    r=owner.read_batch_into(1U,descriptor,self,st::maximum_stage,s,s.measured_ms,stop);
    check(r.receipt.status==p::Status::alias&&!r.receipt.consumed&&owner.observe().info==initial&&
          owner.observe().cursor==alias_cursor,"wrapper owner alias");++refusals;
    std::atomic_bool atomic{false};
    const auto cancel_bytes=std::as_writable_bytes(std::span<std::atomic_bool>{&atomic,1U});
    s=fresh(serial);
    r=owner.read_batch_into(1U,descriptor,cancel_bytes,st::maximum_stage,s,s.measured_ms,atomic);
    check(r.receipt.status==p::Status::alias&&!r.receipt.consumed&&!atomic.load(std::memory_order_seq_cst)&&
          owner.observe().cursor==alias_cursor,"wrapper cancel alias");++refusals;
    check(direct.observe()==initial&&owner.observe().info==initial,"refusals final owner");
}
void cap_refusal(st::StoreV1& direct,const Wires& wires,const std::atomic_bool& stop){
    constexpr std::size_t at=4U;
    const auto slot=fixtures[at].slot;
    const auto info=direct.slot_info(1U,slot);
    check(info.status==st::Status::observed,"cap direct record");
    const std::array<p::ShapeEdit,1U> shape{{{slot,st::Change::put,info.meta.logical,info.meta.body,
        info.wire_bytes,static_cast<std::uint32_t>(info.meta.codec)}}};
    const auto recover_plan=p::plan_mutate(st::fixed_named,st::maximum_slots,shape,true);
    check(recover_plan.status==p::Status::planned,"cap recovery plan");
    const p::Policy capped{reserve,recover_plan.charge,1000U};
    auto s=sample(1U);
    auto made=p::PressureStoreV1::create(st::maximum_slots,st::maximum_retained,capped,s,s.measured_ms,stop);
    check(made.receipt.status==p::Status::child_result&&made.owner!=nullptr,"cap owner");
    const std::array<st::RecoveryEdit,1U> recovery{{{slot,st::Change::put,wires[at],info.meta}}};
    s=sample(2U);
    const auto recovered=made.owner->recover(0U,recovery,st::maximum_stage,s,s.measured_ms,stop);
    check(recovered.receipt.status==p::Status::child_result&&recovered.receipt.child==st::Status::committed&&
          recovered.result.generation==1U,"cap recovery");
    const std::array<st::ReadShape,1U> declared{{{slot,info.meta.logical,0U,info.meta.logical}}};
    const auto plan=p::plan_batch_read_declared(made.owner->observe().info.named_retained,st::maximum_slots,
                                              declared,info.meta.logical,st::maximum_stage);
    check(plan.state==p::BatchGeometryState::planned&&plan.charge>capped.max_charge,"cap separation");
    const std::array<st::ReadRange,1U> req{{{slot,0U,info.meta.logical}}};
    Bytes out(info.meta.logical,sentinel);
    s=sample(3U);
    refused(*made.owner,1U,req,out,st::maximum_stage,s,s.measured_ms,stop,p::Status::charge_cap,true,false);
}
#if defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE)
void probe_controls(p::PressureStoreV1& owner,const Originals& all,std::uint64_t& serial,
                    const st::Info& initial){
    const auto& full=join_cases[3U];
    const auto ranges=std::span<const st::ReadRange>{full.ranges}.first(full.count);
    Bytes out(full.output,sentinel);
    std::atomic_bool stop{false};
    auto s=fresh(serial);
    auto before=owner.observe();
    const auto busy=owner.busy_read_batch_for_test(1U,ranges,out,st::maximum_stage,s,s.measured_ms,stop);
    check(busy.outer_acquired&&busy.result.receipt.status==p::Status::busy&&
          !busy.result.receipt.consumed&&!busy.result.receipt.child_invoked&&unchanged(out)&&
          owner.observe().cursor==before.cursor&&owner.observe().info==initial,"wrapper busy");
    ++faults;++refusals;
    {
        std::atomic_bool late{false};
        p::batch_fixture::arm_after_admission(&late);
        s=fresh(serial);
        refused(owner,1U,ranges,out,st::maximum_stage,s,s.measured_ms,late,p::Status::cancelled,true,false);
        check(late.load(std::memory_order_seq_cst),"stop after admission");
        p::batch_fixture::clear_admission();++faults;
    }
    for(const auto ordinal:std::array<std::size_t,3U>{1U,2U,4U}){
        st::fixture::arm(ordinal,nullptr,false);st::batch_fixture::arm_decode_failure(0U);
        s=fresh(serial);
        refused(owner,1U,ranges,out,st::maximum_stage,s,s.measured_ms,stop,
                p::Status::child_result,true,true,st::Status::allocation);
        const auto observed=st::batch_fixture::observe();
        check(st::fixture::observe().allocations==ordinal&&observed.completed==(ordinal==4U?2U:0U)&&
              observed.attempts==observed.completed,"bounded allocation failure");
        st::fixture::clear();st::batch_fixture::clear_decode();++faults;
    }
    st::fixture::arm(0U,nullptr,false);st::batch_fixture::arm_decode_failure(4U);
    s=fresh(serial);refused(owner,1U,ranges,out,st::maximum_stage,s,s.measured_ms,stop,
                           p::Status::child_result,true,true,st::Status::codec_failed);
    check(st::batch_fixture::observe().attempts==4U&&st::batch_fixture::observe().completed==3U,
          "late child failure after prior private slices");
    st::fixture::clear();st::batch_fixture::clear_decode();++faults;
    {
        std::atomic_bool late{false};
        st::fixture::arm(0U,&late,false);st::batch_fixture::arm_decode_failure(0U);
        s=fresh(serial);refused(owner,1U,ranges,out,st::maximum_stage,s,s.measured_ms,late,
                               p::Status::child_result,true,true,st::Status::cancelled);
        check(late.load(std::memory_order_seq_cst)&&st::fixture::observe().stop_injected&&
              st::batch_fixture::observe().completed==8U,"final cancellation after all private slices");
        st::fixture::clear();st::batch_fixture::clear_decode();++faults;
    }
    // Existing child probe attempts deterministic re-entry while the child holds
    // its actual lock. It must observe busy, not permit reentrant ownership.
    st::fixture::arm(0U,nullptr,true);st::batch_fixture::arm_decode_failure(0U);
    s=fresh(serial);
    const auto result=owner.read_batch_into(1U,ranges,out,st::maximum_stage,s,s.measured_ms,stop);
    check(result.receipt.status==p::Status::child_result&&result.receipt.child==st::Status::restored&&
          result.receipt.consumed&&result.result.verified==full.count&&out==concatenate(all,ranges)&&
          st::fixture::observe().busy_seen&&st::batch_fixture::observe().completed==8U&&
          owner.observe().info==initial,"known child busy and complete result");
    st::fixture::clear();st::batch_fixture::clear_decode();
}
#endif
void actual(){
    const auto all=build_originals();
    const auto requests=edits(all);
    const std::atomic_bool stop{false};
    auto direct=st::StoreV1::create(st::maximum_slots,st::maximum_retained);
    check(direct.status==st::Status::created&&direct.owner!=nullptr,"direct create");
    const auto committed=direct.owner->apply(0U,requests,st::maximum_stage,stop);
    check(committed.status==st::Status::committed&&committed.generation==1U,"direct commit");
    std::uint64_t serial=0U;
    auto s=fresh(serial);
    auto pressure=p::PressureStoreV1::create(st::maximum_slots,st::maximum_retained,policy,s,s.measured_ms,stop);
    check(pressure.receipt.status==p::Status::child_result&&pressure.owner!=nullptr,"pressure create");
    s=fresh(serial);
    const auto mutation=pressure.owner->apply(0U,requests,st::maximum_stage,s,s.measured_ms,stop);
    check(mutation.receipt.status==p::Status::child_result&&mutation.receipt.child==st::Status::committed&&
          mutation.result==committed,"pressure commit");
    const auto initial=direct.owner->observe();
    check(initial.status==st::Status::observed&&initial.ready&&!initial.closed&&initial.generation==1U&&
          initial.occupied==fixtures.size()&&initial.logical==103757U&&
          pressure.owner->observe().info==initial,"both owners exact");
    const auto prior_wires=capture(*direct.owner,*pressure.owner,serial,stop);
    joins_actual(all,*direct.owner,*pressure.owner,initial,serial,stop);
    direct_refusals(*direct.owner,initial,stop);
    wrapper_refusals(*pressure.owner,*direct.owner,initial,serial,stop);
    cap_refusal(*direct.owner,prior_wires,stop);
#if defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE)
    probe_controls(*pressure.owner,all,serial,initial);
#endif
    const auto final_wires=capture(*direct.owner,*pressure.owner,serial,stop);
    check(final_wires==prior_wires&&direct.owner->observe()==initial&&
          pressure.owner->observe().info==initial,"old wire and owner unchanged");
}
} // namespace
int main(){
    try{
        geometry_controls();admission_controls();actual();
        check(geometry_cases==419U&&geometry_planned==61U&&geometry_stage==9U&&geometry_refused==349U&&
              admission_cases==60U&&admission_consumed==34U&&admission_admitted==5U&&
              fixture_bytes==103757U&&joins==10U&&requested_bytes==274683U&&cold_logical==639220U&&
              wire_compares==16U,"frozen summary");
        std::printf("PRIVATE_V1_BATCH_READ geometry=%zu planned=%zu stage=%zu shape_refuse=%zu admission=%zu consumed=%zu admitted=%zu fixtures=%zu logical=%zu joins=%zu output=%zu cold=%zu old_reads=%zu wires=%zu refusals=%zu faults=%zu checks=%zu unchanged=YES os=NO persistence=NO\n",
            geometry_cases,geometry_planned,geometry_stage,geometry_refused,admission_cases,
            admission_consumed,admission_admitted,fixtures.size(),fixture_bytes,joins,requested_bytes,
            cold_logical,old_single_reads,wire_compares,refusals,faults,checks);
        return 0;
    }catch(const std::exception& e){std::fprintf(stderr,"batch invented control failure: %s\n",e.what());return 1;}
}
