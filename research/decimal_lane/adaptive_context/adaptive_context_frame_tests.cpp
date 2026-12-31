#include "adaptive_context_frame.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace f=flitz::research::adaptive_frame;
namespace a=flitz::research::adaptive_context;
namespace sp=flitz::research::selected_phrase_dependencies::phrase;
namespace atom=flitz::research::selected_phrase_dependencies::wire;
using f::Bytes;
void check(bool good) {
  if(!good) throw std::runtime_error("private adaptive frame fixture");
}
[[nodiscard]] Bytes hex(std::string_view text) {
  check(text.size()%2U==0U);
  auto digit=[](char ch)->unsigned {
    check((ch>='0'&&ch<='9')||(ch>='a'&&ch<='f'));
    return ch<='9'?static_cast<unsigned>(ch-'0'):10U+static_cast<unsigned>(ch-'a');
  };
  Bytes out(text.size()/2U);
  for(std::size_t i=0U;i<out.size();++i)
    out[i]=static_cast<std::byte>((digit(text[2U*i])<<4U)|digit(text[2U*i+1U]));
  return out;
}
void set32(Bytes& data,std::size_t at,std::uint32_t x) {
  check(at<=data.size()&&4U<=data.size()-at);
  for(unsigned i=0U;i<4U;++i) data[at+i]=static_cast<std::byte>((x>>(8U*i))&255U);
}
void repair(Bytes& data) {
  check(data.size()>=4U);
  const auto at=data.size()-4U;
  set32(data,at,atom::crc(f::View{data}.first(at)));
}
template<class F> void refuse(F operation,a::Fault first) {
  bool caught=false;
  try {operation();}
  catch(const a::Hold& error){caught=true;check(error.why()==first);}
  check(caught);
}
#if defined(FLITZ_RAM_CLEAN_PHRASE_PROFILE)
template<class F> void prior_refuse(F operation,sp::Fault first) {
  bool caught=false;
  try {operation();}
  catch(const a::Hold&){throw;}
  catch(const sp::Refusal& error){caught=true;check(first==error.why());}
  check(caught);
}
#else
template<class F> void prior_refuse(F operation,std::string_view message) {
  bool caught=false;
  try {operation();}
  catch(const a::Hold&){throw;}
  catch(const std::runtime_error& error){caught=true;check(message==error.what());}
  check(caught);
}
#endif
int main() {
  check(f::kNamedLogicalBound==1016830U&&f::kDirectFixed==44U&&f::kPhraseFixed==92U);
  const f::Admission admitted{f::kNamedLogicalBound,a::kMaxLogical,a::kMaxLogical};
  const Bytes zero(64U,std::byte{0U}), repeat(128U,std::byte{'A'});
  const auto direct_expected=hex("465a41433030303140000000000000000100000000000000400000000b00000055000000010000000000000000000800000000d908c9ae");
  const auto phrase_expected=hex("465a4143303030318000000001000000040000000000000002000000020000000000000000000000020000000200000000000000000000000200000002000000000000000000000001000000010000000000000000000000010000007b004111803da7");
  const sp::Plan phrase{{sp::Phrase{1U,1U,127U}},7U,0U,0U}; // authored synthetic valid plan, not real selector
  const auto direct=f::encode_direct(zero,zero.size(),admitted);
  const auto four=f::encode_phrase(repeat,phrase,repeat.size(),admitted);
  check(direct.has_value()&&direct->body==direct_expected&&direct->work==f::Work{1U,1U,0U,64U,11U});
  check(four.has_value()&&four->body==phrase_expected&&four->work==f::Work{4U,0U,4U,7U,7U});
  const auto direct_cold=f::decode(direct_expected,admitted.named_bytes);
  const auto phrase_cold=f::decode(phrase_expected,admitted.named_bytes);
  check(direct_cold.bytes==zero&&direct_cold.work==direct->work&&phrase_cold.bytes==repeat&&phrase_cold.work==four->work);
  std::size_t positive=2U,offers=0U,directed=0U,old=0U;
  check(!f::encode_direct(zero,direct_expected.size(),admitted).has_value());++offers;
  check(!f::encode_phrase(repeat,phrase,phrase_expected.size(),admitted).has_value());++offers;
  check(f::encode_direct(zero,direct_expected.size()+1U,admitted)->body==direct_expected);++positive;
  check(f::encode_phrase(repeat,phrase,phrase_expected.size()+1U,admitted)->body==phrase_expected);++positive;
  check(!f::encode_direct(Bytes(1U,std::byte{0}),1U,admitted).has_value());++offers;
  check(!f::encode_phrase(repeat,phrase,f::kPhraseFixed,admitted).has_value());++offers;
  const Bytes long_zero(1024U,std::byte{0U});
  const sp::Plan empty_matches{{},1026U,0U,0U}; // control ULEB1024, two empty planes, literal lane
  const auto empty=f::encode_phrase(long_zero,empty_matches,long_zero.size(),admitted);
  check(empty.has_value()&&empty->work.lane_count==4U&&empty->work.raw==3U&&empty->work.arithmetic==1U&&
        empty->work.logical==1026U&&f::decode(empty->body,admitted.named_bytes).bytes==long_zero);++positive;
  const Bytes large_zero(256U,std::byte{0U});
  const sp::Plan mixed{{sp::Phrase{64U,1U,192U}},70U,0U,0U};
  const auto mixed_offer=f::encode_phrase(large_zero,mixed,large_zero.size(),admitted);
  check(mixed_offer.has_value()&&mixed_offer->work==f::Work{4U,1U,3U,70U,17U}&&
        f::decode(mixed_offer->body,admitted.named_bytes).bytes==large_zero);++positive;
  const auto rejected=[&](auto op,a::Fault first){refuse(op,first);++directed;};
  const auto change=[&](Bytes data,std::size_t at,std::uint32_t value){
    set32(data,at,value);repair(data);return data;
  };
  rejected([&]{auto x=direct_expected;x[0]=std::byte{0U};repair(x);static_cast<void>(f::decode(x,admitted.named_bytes));},a::Fault::frame);
  rejected([&]{auto x=change(direct_expected,20U,1U);static_cast<void>(f::decode(x,admitted.named_bytes));},a::Fault::frame);
  rejected([&]{auto x=change(direct_expected,8U,55U);static_cast<void>(f::decode(x,admitted.named_bytes));},a::Fault::frame);
  rejected([&]{auto x=change(direct_expected,16U,2U);static_cast<void>(f::decode(x,admitted.named_bytes));},a::Fault::frame);
  rejected([&]{auto x=change(direct_expected,12U,1U);static_cast<void>(f::decode(x,admitted.named_bytes));},a::Fault::frame);
  rejected([&]{auto x=direct_expected;x.back()^=std::byte{1U};static_cast<void>(f::decode(x,admitted.named_bytes));},a::Fault::frame);
  rejected([&]{auto x=change(direct_expected,36U,2U);static_cast<void>(f::decode(x,admitted.named_bytes));},a::Fault::frame);
  rejected([&]{auto x=change(direct_expected,36U,0U);static_cast<void>(f::decode(x,admitted.named_bytes));},a::Fault::frame);
  rejected([&]{auto x=change(direct_expected,28U,12U);static_cast<void>(f::decode(x,admitted.named_bytes));},a::Fault::frame);
  rejected([&]{auto x=direct_expected;x.insert(x.end()-4,std::byte{0U});repair(x);static_cast<void>(f::decode(x,admitted.named_bytes));},a::Fault::frame);
  rejected([&]{auto x=direct_expected;x[50U]|=std::byte{8U};repair(x);static_cast<void>(f::decode(x,admitted.named_bytes));},a::Fault::suffix);
  rejected([&]{auto x=direct_expected;x[50U]|=std::byte{1U};repair(x);static_cast<void>(f::decode(x,admitted.named_bytes));},a::Fault::padding);
  rejected([&]{auto x=mixed_offer->body;const auto tail=x.end()-4;
               x.erase(x.begin()+94,tail);x.insert(x.end()-4,64U,std::byte{0U});
               set32(x,76U,64U);set32(x,80U,0U);set32(x,84U,0U);repair(x);
               static_cast<void>(f::decode(x,admitted.named_bytes));},a::Fault::canonical);
  rejected([&]{auto x=change(phrase_expected,12U,33U);static_cast<void>(f::decode(x,admitted.named_bytes));},a::Fault::frame);
  rejected([&]{static_cast<void>(f::decode(direct_expected,f::kNamedLogicalBound-1U));},a::Fault::frame);
  rejected([&]{static_cast<void>(f::encode_direct(zero,zero.size(),{f::kNamedLogicalBound-1U,a::kMaxLogical,a::kMaxLogical}));},a::Fault::extent);
  rejected([&]{static_cast<void>(f::encode_direct(zero,zero.size(),{f::kNamedLogicalBound,63U,a::kMaxLogical}));},a::Fault::extent);
  rejected([&]{static_cast<void>(f::encode_direct(zero,zero.size(),{f::kNamedLogicalBound,a::kMaxLogical,a::kMaxLogical+1U}));},a::Fault::extent);
  rejected([&]{static_cast<void>(f::encode_direct({},1U,admitted));},a::Fault::extent);
  rejected([&]{static_cast<void>(f::encode_direct(zero,0U,admitted));},a::Fault::extent);
  rejected([&]{static_cast<void>(f::encode_direct(zero,zero.size()+1U,admitted));},a::Fault::extent);
#if defined(FLITZ_RAM_CLEAN_PHRASE_PROFILE)
  prior_refuse([&]{auto x=phrase_expected;x[90U]=std::byte{1U};repair(x);static_cast<void>(f::decode(x,admitted.named_bytes));},
               sp::Fault::lane_match);++old;
  prior_refuse([&]{const auto bad=f::Admission{f::kNamedLogicalBound,a::kMaxLogical,126U};
                   static_cast<void>(f::encode_phrase(repeat,phrase,repeat.size(),bad));},sp::Fault::lane_budget);++old;
  prior_refuse([&]{auto source=repeat;source.back()=std::byte{'B'};
                   static_cast<void>(f::encode_phrase(source,phrase,source.size(),admitted));},sp::Fault::lane_source);++old;
#else
  prior_refuse([&]{auto x=phrase_expected;x[90U]=std::byte{1U};repair(x);static_cast<void>(f::decode(x,admitted.named_bytes));},
               "invalid same-window match extent");++old;
  prior_refuse([&]{const auto bad=f::Admission{f::kNamedLogicalBound,a::kMaxLogical,126U};
                   static_cast<void>(f::encode_phrase(repeat,phrase,repeat.size(),bad));},"complete original lane admission");++old;
  prior_refuse([&]{auto source=repeat;source.back()=std::byte{'B'};
                   static_cast<void>(f::encode_phrase(source,phrase,source.size(),admitted));},"exact phrase source byte");++old;
#endif
  check(positive==6U&&offers==4U&&directed==21U&&old==3U);
  std::cout<<"FLITZ_T21_A_FRAME_R1 positive=6 strict_refused=4 directed=21 prior_guard=3 "
              "fixed=44/92 named=1016830 canonical_rows=YES cold=YES corpus=NO device=NO\n";
}
