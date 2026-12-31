#pragma once

// Independent private exact-frame reference. Shared authored old raw lane
// semantics and public value types, but no adaptive scalar frame/bit coder
// is invoked here. Complete bytes are compared by a separate test/driver.
#include "adaptive_context_frame.hpp"
#include "adaptive_context_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::adaptive_frame_oracle {
namespace f=flitz::research::adaptive_frame;
namespace o=flitz::research::adaptive_oracle;
namespace sp=flitz::research::selected_phrase_dependencies::phrase;
using f::Bytes;
using f::View;
using o::ensure;
inline constexpr std::array<unsigned,8U> kind{70U,90U,65U,67U,48U,48U,48U,49U};
inline constexpr std::size_t maximum=65536U, lane_max=114691U, named=1016830U;
namespace detail {
[[nodiscard]] inline std::uint32_t checksum(View data){
  std::uint32_t crc=0xffffffffU;
  for(auto b:data){
    crc^=std::to_integer<std::uint32_t>(b);
    for(unsigned i=0U;i<8U;++i){
      const auto feedback=std::uint32_t{0U}-(crc&1U);
      crc=(crc>>1U)^(feedback&0x82f63b78U);
    }
  }
  return crc^0xffffffffU;
}
inline void put(Bytes& packet,std::size_t value){
  ensure(value<=0xffffffffULL);
  for(unsigned i=0U;i<4U;++i){packet.push_back(static_cast<std::byte>(value%256U));value/=256U;}
}
[[nodiscard]] inline std::uint32_t get(View packet,std::size_t at){
  ensure(at<=packet.size()&&4U<=packet.size()-at);
  std::uint32_t v=0U;
  for(unsigned i=4U;i>0U;--i)v=(v<<8U)|std::to_integer<std::uint32_t>(packet[at+i-1U]);
  return v;
}
inline void geometry(std::size_t n,std::size_t phrases,std::size_t rows,const std::array<std::size_t,4U>& count){
  ensure(n>0U&&n<=maximum&&(rows==1U||rows==4U));
  if(rows==1U){ensure(phrases==0U&&count[0]==n&&count[1]==0U&&count[2]==0U&&count[3]==0U);return;}
  ensure(phrases<=n/4U&&count[0]>=phrases+1U&&count[0]<=3U*(phrases+1U)&&
         count[1]==2U*phrases&&count[2]==2U*phrases&&count[3]<=n-4U*phrases);
  std::size_t sum=0U;
  for(auto x:count){ensure(x<=maximum&&x<=lane_max-sum);sum+=x;}
  ensure(sum<=n+3U*phrases+3U);
}
struct Row{std::size_t logical;std::uint32_t bits;unsigned mode;Bytes bytes;};
[[nodiscard]] inline Row choose(Bytes source){
  const auto logical=source.size();ensure(logical<=maximum);
  if(logical!=0U){
    auto compressed=o::encode(source,logical-1U);
    if(compressed){ensure(compressed->bytes.size()<logical);return {logical,compressed->bits,1U,std::move(compressed->bytes)};}
  }
  return {logical,0U,0U,std::move(source)};
}
[[nodiscard]] inline std::optional<f::Candidate> generate(sp::Lanes lanes,std::size_t n,std::size_t phrases,
                                                           std::size_t rows,std::size_t incumbent){
  geometry(n,phrases,rows,{lanes[0].size(),lanes[1].size(),lanes[2].size(),lanes[3].size()});
  auto length=28U+16U*rows;
  if(length>=incumbent)return std::nullopt;
  std::array<std::optional<Row>,4U> chosen{};f::Work work{};
  work.lane_count=rows;
  for(std::size_t j=0U;j<rows;++j){
    chosen[j]=choose(std::move(lanes[j]));const auto& r=*chosen[j];
    ensure(r.bytes.size()<=r.logical);
    if(r.bytes.size()>=incumbent-length)return std::nullopt;
    length+=r.bytes.size();work.logical+=r.logical;work.stored+=r.bytes.size();
    if(r.mode==1U)++work.arithmetic;else ++work.raw;
  }
  ensure(length<incumbent&&length<n);
  Bytes packet;packet.reserve(length);ensure(packet.capacity()<=length);
  for(auto c:kind)packet.push_back(static_cast<std::byte>(c));
  put(packet,n);put(packet,phrases);put(packet,rows);put(packet,0U);
  for(std::size_t j=0U;j<rows;++j){
    const auto& r=*chosen[j];put(packet,r.logical);put(packet,r.bytes.size());put(packet,r.bits);put(packet,r.mode);
  }
  for(std::size_t j=0U;j<rows;++j)
    packet.insert(packet.end(),chosen[j]->bytes.begin(),chosen[j]->bytes.end());
  put(packet,checksum(packet));ensure(packet.size()==length);
  return f::Candidate{std::move(packet),work};
}
struct Spec{std::size_t raw,size;std::uint32_t bits,mode;std::size_t offset;};
inline void admission(View input,std::size_t incumbent,f::Admission admitted){
  ensure(input.size()>0U&&input.size()<=maximum&&incumbent>0U&&incumbent<=input.size()&&
         admitted.named_bytes>=named&&admitted.body_cap>=incumbent&&admitted.body_cap<=maximum&&admitted.verify_bytes<=maximum);
}
} // namespace detail
[[nodiscard]] inline f::Restored decode(View packet,std::size_t budget){
  ensure(budget>=named&&packet.size()>=44U&&packet.size()<maximum);
  for(std::size_t i=0U;i<kind.size();++i)ensure(std::to_integer<unsigned>(packet[i])==kind[i]);
  const auto n=static_cast<std::size_t>(detail::get(packet,8U));
  const auto count=static_cast<std::size_t>(detail::get(packet,12U));
  const auto rows=static_cast<std::size_t>(detail::get(packet,16U));
  ensure(n>0U&&n<=maximum&&packet.size()<n&&(rows==1U||rows==4U)&&detail::get(packet,20U)==0U);
  auto next=24U+16U*rows;const auto tail=packet.size()-4U;
  ensure(next<=tail&&detail::checksum(packet.first(tail))==detail::get(packet,tail));
  std::array<detail::Spec,4U> spec{};std::array<std::size_t,4U> sizes{};
  for(std::size_t j=0U;j<rows;++j){
    const auto at=24U+16U*j;
    const auto raw=static_cast<std::size_t>(detail::get(packet,at));
    const auto size=static_cast<std::size_t>(detail::get(packet,at+4U));
    const auto bits=detail::get(packet,at+8U),mode=detail::get(packet,at+12U);
    ensure(raw<=maximum&&next<=tail&&size<=tail-next);
    if(mode==0U)ensure(size==raw&&bits==0U);
    else ensure(mode==1U&&raw>0U&&size>0U&&size<raw&&bits>=34U&&bits<=112U*raw+34U&&size==(bits+7U)/8U);
    sizes[j]=raw;spec[j]={raw,size,bits,mode,next};next+=size;
  }
  ensure(next==tail);detail::geometry(n,count,rows,sizes);
  sp::Lanes restore{};f::Work work{};work.lane_count=rows;
  for(std::size_t j=0U;j<rows;++j){
    const auto& x=spec[j];const auto payload=packet.subspan(x.offset,x.size);
    if(x.mode==0U){
      ensure(x.raw==0U||!o::encode(payload,x.raw-1U).has_value());
      restore[j].assign(payload.begin(),payload.end());++work.raw;
    }else{
      restore[j]=o::decode(payload,x.bits,x.raw).bytes;++work.arithmetic;
    }
    ensure(restore[j].size()==x.raw&&restore[j].capacity()<=x.raw);work.logical+=x.raw;work.stored+=x.size;
  }
  if(rows==1U)return {std::move(restore[0]),work};
  auto output=sp::decode_raw_lanes(n,count,restore,n);
  ensure(output.size()==n&&output.capacity()<=n);
  return {std::move(output),work};
}
[[nodiscard]] inline std::optional<f::Candidate> direct(View input,std::size_t incumbent,f::Admission admitted){
  detail::admission(input,incumbent,admitted);
  if(44U>=incumbent)return std::nullopt;
  auto result=[&](){
    sp::Lanes original{};original[0].assign(input.begin(),input.end());ensure(original[0].capacity()<=input.size());
    return detail::generate(std::move(original),input.size(),0U,1U,incumbent);
  }();
  if(result){const auto restored=decode(result->body,admitted.named_bytes);
    ensure(restored.work==result->work&&std::ranges::equal(restored.bytes,input));}
  return result;
}
[[nodiscard]] inline std::optional<f::Candidate> phrase(View input,const sp::Plan& plan,std::size_t incumbent,f::Admission admitted){
  detail::admission(input,incumbent,admitted);
  if(92U>=incumbent)return std::nullopt;
  auto result=[&](){
    auto original=sp::pack_raw_lanes(input,plan,sp::LaneAdmission{lane_max+sizeof(sp::Lanes),admitted.verify_bytes});
    for(const auto& row:original)ensure(row.capacity()<=row.size());
    return detail::generate(std::move(original),input.size(),plan.phrases.size(),4U,incumbent);
  }();
  if(result){const auto restored=decode(result->body,admitted.named_bytes);
    ensure(restored.work==result->work&&std::ranges::equal(restored.bytes,input));}
  return result;
}
} // namespace flitz::research::adaptive_frame_oracle
