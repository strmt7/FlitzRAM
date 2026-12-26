#include "adaptive_context_reference.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace a = flitz::research::adaptive_context;
using a::Bytes;
void check(bool good) {
  if (!good) throw std::runtime_error("adaptive context private fixture");
}
[[nodiscard]] Bytes hex(std::string_view text) {
  check(text.size() % 2U == 0U);
  auto digit = [](char ch) -> unsigned {
    check((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'));
    return ch <= '9' ? static_cast<unsigned>(ch - '0') : 10U + static_cast<unsigned>(ch - 'a');
  };
  Bytes out(text.size() / 2U);
  for (std::size_t i = 0U; i < out.size(); ++i)
    out[i] = static_cast<std::byte>((digit(text[2U*i]) << 4U) | digit(text[2U*i+1U]));
  return out;
}
template<class F> void refuse(F operation, a::Fault reason) {
  bool caught = false;
  try { operation(); }
  catch (const a::Hold& error) { caught = true; check(error.why() == reason); }
  check(caught);
}
struct Golden {
  Bytes input;
  std::uint32_t bits;
  std::string_view wire;
};
int main() {
  check(a::kModelBytes == 525304U && a::kMaxR == 7340032U && a::kMaxBits == 7340066U);
  Bytes alternate(64U);
  for (std::size_t i = 0U; i < alternate.size(); ++i)
    alternate[i] = std::byte{static_cast<unsigned char>(i % 2U == 0U ? 0U : 127U)};
  const std::array<Golden,8U> gold{{
    {{}, 34U, "4000000000"},
    {{std::byte{0}},42U,"004000000000"},
    {{std::byte{255}},42U,"ff4000000000"},
    {hex("00ff"),50U,"00ff8000000000"},
    {hex("007f007f007f"),67U,"00a9c20d2000000000"},
    {Bytes(64U,std::byte{0}),85U,"0000000000000800000000"},
    {alternate,128U,"00a9c20d1c492e4f1621291100000000"},
    {Bytes(2048U,std::byte{255}),129U,"ffffffffffffffffffffffff0000000000"}
  }};
  std::size_t golden = 0U, cap_refused = 0U, directed = 0U, large = 0U;
  for (const auto& test : gold) {
    const auto expected = hex(test.wire);
    const auto coded = a::encode(test.input, expected.size());
    check(coded.has_value() && coded->bits == test.bits && coded->bytes == expected &&
          coded->work.renorm + 34U == coded->bits &&
          coded->work.decisions == test.input.size() * 8U);
    const auto restored = a::decode(coded->bytes,coded->bits,test.input.size());
    check(restored.bytes == test.input && restored.work == coded->work);
    const auto second = a::encode(test.input,expected.size());
    check(second.has_value() && second->bits == coded->bits && second->bytes == coded->bytes &&
          second->work == coded->work);
    ++golden;
    check(!a::encode(test.input,expected.size()-1U).has_value());
    ++cap_refused;
  }
  check(a::encode(gold.back().input,32U)->work.rescales > 0U);
  check(a::encode(gold[6].input,32U)->work.deferred > 0U);
  const auto small = *a::encode(gold[5].input,32U);
  const auto zero = *a::encode(gold[0].input,32U);
  const auto rejected = [&](auto operation, a::Fault reason) {
    refuse(operation,reason); ++directed;
  };
  rejected([&]{static_cast<void>(a::decode(small.bytes,33U,64U));},a::Fault::extent);
  rejected([&]{static_cast<void>(a::decode(a::View(small.bytes).first(small.bytes.size()-1U),small.bits,64U));},a::Fault::extent);
  rejected([&]{auto extra=small.bytes;extra.push_back(std::byte{0U});static_cast<void>(a::decode(extra,small.bits,64U));},a::Fault::extent);
  rejected([&]{auto changed=small.bytes;changed[(small.bits-1U)/8U]|=static_cast<std::byte>(1U<<(7U-(small.bits-1U)%8U));
                static_cast<void>(a::decode(changed,small.bits,64U));},a::Fault::suffix);
  rejected([&]{auto changed=small.bytes;changed.back()|=std::byte{1U};
                static_cast<void>(a::decode(changed,small.bits,64U));},a::Fault::padding);
  rejected([&]{auto changed=zero.bytes;changed[0]|=std::byte{128U};
                static_cast<void>(a::decode(changed,zero.bits,0U));},a::Fault::canonical);
  rejected([&]{static_cast<void>(a::decode(small.bytes,small.bits+1U,64U));},a::Fault::bits);
  rejected([&]{static_cast<void>(a::decode(small.bytes,small.bits,a::kMaxLogical+1U));},a::Fault::extent);
  rejected([&]{static_cast<void>(a::encode(gold[0].input,a::kMaxWireBytes+1U));},a::Fault::extent);
  rejected([&]{static_cast<void>(a::encode(Bytes(a::kMaxLogical+1U),1U));},a::Fault::extent);
  rejected([&]{static_cast<void>(a::detail::indices({257U,0U},1U));},a::Fault::model);
  rejected([&]{static_cast<void>(a::detail::indices({},0U));},a::Fault::model);
  rejected([&]{static_cast<void>(a::detail::indices({},256U));},a::Fault::model);
  rejected([&]{a::detail::Interval i{};static_cast<void>(i.cut(0U));},a::Fault::interval);
  rejected([&]{a::detail::Interval i{};static_cast<void>(i.cut(a::kTotal));},a::Fault::interval);
  rejected([&]{a::detail::Interval i{a::kQuarter,a::kQuarter-1U};static_cast<void>(i.span());},a::Fault::interval);
  rejected([&]{a::detail::Interval i{};i.select(i.high,true);},a::Fault::interval);
  rejected([&]{a::detail::Interval i{};i.double_interval(a::detail::Interval::Step::zero);},a::Fault::interval);
  rejected([&]{a::detail::Counts c{0U,1U};static_cast<void>(c.probability());},a::Fault::model);
  rejected([&]{a::detail::Counts c{512U,512U};static_cast<void>(c.probability());},a::Fault::model);
  rejected([&]{a::detail::Counts c{1U,1023U};a::Work w{};c.observe(true,w);},a::Fault::model);
  rejected([&]{a::Work w{};unsigned steps=14U;a::detail::advance_renorm(w,steps);},a::Fault::renorm);
  {
    const auto idx = a::detail::indices({},255U);
    check(idx.zero == 254U && idx.one == 65534U && idx.two < 65536U);
    a::detail::Interval i{a::kQuarter-1U,a::kHalf};
    check(i.span() == static_cast<std::uint64_t>(a::kQuarter)+2U);
    const auto cut1 = i.cut(1U), cut2 = i.cut(4095U);
    check(cut1 > i.low && cut2 < i.high && cut2 > cut1);
    i.select(cut1,false);
    unsigned steps=0U;a::Work work{};
    for(auto kind=i.step();kind!=a::detail::Interval::Step::done;kind=i.step()){
      a::detail::advance_renorm(work,steps);i.double_interval(kind);
    }
    check(steps<=14U && i.span()>=a::kQuarter);
    a::detail::Counts rescale{1U,1022U};
    rescale.observe(true,work);
    check(rescale.zero==1U && rescale.one==512U && work.rescales==1U);
  }
  for (unsigned mode=0U;mode<3U;++mode) {
    Bytes input(a::kMaxLogical);
    std::uint32_t state=0x5df12345U;
    for (std::size_t i=0U;i<input.size();++i) {
      state^=state<<13U;state^=state>>17U;state^=state<<5U;
      const auto byte=mode==0U?0U:mode==1U?static_cast<std::uint32_t>((i%3U)*127U):(state&255U);
      input[i]=static_cast<std::byte>(byte);
    }
    const auto full=a::encode(input,a::kMaxWireBytes);
    check(full.has_value() && full->work.decisions==8U*input.size() &&
          full->work.renorm<=a::kMaxR && full->bits==full->work.renorm+34U);
    check(a::decode(full->bytes,full->bits,input.size()).bytes==input);
    const auto strict=a::encode(input,input.size()-1U);
    check(strict.has_value()==(full->bytes.size()<input.size()));
    if(strict) check(strict->bytes==full->bytes && strict->bits==full->bits && strict->work==full->work);
    ++large;
  }
  check(golden==8U && cap_refused==8U && directed==22U && large==3U);
  std::cout<<"FLITZ_T21_A_CORE_R1 golden=8 cap_refused=8 directed=22 max_windows=3 model=525304 "
              "terminal=R+34 exact_two_zero=YES canonical=YES source=NO device=NO\n";
}
