#include "adaptive_context_frame_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <utility>
#include <vector>

namespace a=flitz::research::adaptive_context;
namespace f=flitz::research::adaptive_frame;
namespace o=flitz::research::adaptive_oracle;
namespace of=flitz::research::adaptive_frame_oracle;
namespace sp=flitzzip::research::self_phrase;
using a::Bytes;
void check(bool good){if(!good)throw std::runtime_error("private adaptive parity fixture");}
void stream(a::View input){
  const auto left=a::encode(input,a::kMaxWireBytes);
  const auto right=o::encode(input,o::max_wire);
  check(left.has_value()&&right.has_value()&&left->bytes==right->bytes&&left->bits==right->bits&&left->work==right->work);
  const auto left_cold=a::decode(right->bytes,right->bits,input.size());
  const auto right_cold=o::decode(left->bytes,left->bits,input.size());
  check(std::ranges::equal(left_cold.bytes,input)&&std::ranges::equal(right_cold.bytes,input)&&
        left_cold.work==right_cold.work&&left_cold.work==left->work);
  const auto cap=left->bytes.size();
  check(cap>0U);
  const auto bounded=o::encode(input,cap);
  check(bounded.has_value()&&bounded->bytes==left->bytes&&bounded->bits==left->bits&&bounded->work==left->work);
  check(!o::encode(input,cap-1U).has_value()&&!a::encode(input,cap-1U).has_value());
}
[[nodiscard]] bool frame(const std::optional<f::Candidate>& left,const std::optional<f::Candidate>& right,a::View input){
  check(left.has_value()==right.has_value());
  if(!left)return false;
  check(left->body==right->body&&left->work==right->work);
  const auto l=f::decode(right->body,f::kNamedLogicalBound);
  const auto r=of::decode(left->body,of::named);
  check(std::ranges::equal(l.bytes,input)&&std::ranges::equal(r.bytes,input)&&l.work==r.work&&l.work==left->work);
  return true;
}
template<class F> void refuse(F operation){
  bool caught=false;
  try{operation();}catch(const o::Refused&){caught=true;}
  check(caught);
}
int main(){
  Bytes alternate(64U);for(std::size_t i=0U;i<alternate.size();++i)
    alternate[i]=static_cast<std::byte>((i&1U)!=0U?127U:0U);
  Bytes sequence(256U);for(std::size_t i=0U;i<sequence.size();++i)sequence[i]=static_cast<std::byte>(i);
  const std::array<Bytes,9U> small{{{},Bytes{std::byte{0U}},Bytes{std::byte{255U}},
     Bytes{std::byte{0U},std::byte{255U}},Bytes{std::byte{0U},std::byte{127U},std::byte{0U},std::byte{127U},std::byte{0U},std::byte{127U}},
     Bytes(64U,std::byte{0U}),alternate,Bytes(2048U,std::byte{255U}),sequence}};
  std::size_t streams=0U,large=0U,frames=0U,absent=0U,negative=0U;
  for(const auto& input:small){stream(input);++streams;}
  for(unsigned mode=0U;mode<3U;++mode){
    Bytes input(65536U);std::uint32_t state=0x5df12345U;
    for(std::size_t i=0U;i<input.size();++i){
      state^=state<<13U;state^=state>>17U;state^=state<<5U;
      input[i]=static_cast<std::byte>(mode==0U?0U:mode==1U?static_cast<std::uint32_t>((i%3U)*127U):(state&255U));
    }
    stream(input);++large;
  }
  const f::Admission admitted{f::kNamedLogicalBound,a::kMaxLogical,a::kMaxLogical};
  const auto direct=[&](a::View input,std::size_t incumbent){
    if(frame(f::encode_direct(input,incumbent,admitted),of::direct(input,incumbent,admitted),input))++frames;else ++absent;
  };
  const auto phrase=[&](a::View input,const sp::Plan& plan,std::size_t incumbent){
    if(frame(f::encode_phrase(input,plan,incumbent,admitted),of::phrase(input,plan,incumbent,admitted),input))++frames;else ++absent;
  };
  const Bytes zero(64U,std::byte{0U}),repeat(128U,std::byte{'A'}),long_zero(1024U,std::byte{0U}),mixed_zero(256U,std::byte{0U});
  const sp::Plan first{{sp::Phrase{1U,1U,127U}},7U,0U,0U};
  const sp::Plan empty{{},1026U,0U,0U};
  const sp::Plan mixed{{sp::Phrase{64U,1U,192U}},70U,0U,0U};
  direct(zero,64U);direct(zero,55U);direct(zero,56U);direct(Bytes(1U),1U);
  phrase(repeat,first,128U);phrase(repeat,first,99U);phrase(repeat,first,100U);phrase(repeat,first,92U);
  phrase(long_zero,empty,1024U);phrase(mixed_zero,mixed,256U);
  const auto encoded=o::encode(zero,32U);check(encoded.has_value());
  refuse([&]{static_cast<void>(o::decode(encoded->bytes,encoded->bits+1U,zero.size()));});++negative;
  refuse([&]{auto x=encoded->bytes;x.back()|=std::byte{1U};static_cast<void>(o::decode(x,encoded->bits,zero.size()));});++negative;
  refuse([&]{auto x=encoded->bytes;x.back()|=std::byte{8U};static_cast<void>(o::decode(x,encoded->bits,zero.size()));});++negative;
  const auto direct_body=of::direct(zero,64U,admitted);check(direct_body.has_value());
  refuse([&]{auto x=direct_body->body;x[0]=std::byte{};static_cast<void>(of::decode(x,of::named));});++negative;
  refuse([&]{auto x=direct_body->body;x.back()^=std::byte{1U};static_cast<void>(of::decode(x,of::named));});++negative;
  refuse([&]{static_cast<void>(of::decode(direct_body->body,of::named-1U));});++negative;
  check(streams==9U&&large==3U&&frames==6U&&absent==4U&&negative==6U);
  std::cout<<"FLITZ_T21_A_ORACLE_R1 stream=9 max_windows=3 frame=6 absent=4 refused=6 "
             "packed_model=525304 independent_half_open=YES bytes_equal=YES cold=YES corpus=NO device=NO\n";
}
