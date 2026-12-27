// Original synthetic path-invariant surrogate DP and old plan parity.
// No corpus, product default, new match graph or provider action.
#include "adaptive_surrogate_plan.hpp"
#include "adaptive_surrogate_plan_oracle.hpp"
#include "adaptive_surrogate_plan_large_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
namespace r = flitz::research::adaptive_surrogate_plan;
namespace o = flitz::research::adaptive_surrogate_plan_oracle;
namespace large = flitz::research::adaptive_surrogate_plan_large_oracle;
namespace ac = flitz::research::adaptive_context;
namespace sp = flitzzip::research::self_phrase;
using ac::Bytes;
void require(bool ok) {
    if (!ok)
        throw std::runtime_error("private surrogate planner control failed");
}
struct Kat {
    std::string_view label;
    std::vector<std::uint32_t> source;
    std::vector<sp::Match> rows;
    std::vector<std::uint32_t> costs, predictor;
    std::uint32_t rescales;
    bool override_cost;
    std::uint32_t score;
    std::size_t raw;
    std::vector<sp::Phrase> phrases;
    std::size_t old_raw;
    std::vector<sp::Phrase> old_phrases;
};
const std::array<Kat, 14U> kKats{
    {Kat{"literal-only",
         {1U, 2U, 3U},
         {sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}},
         {128U, 109U, 91U},
         {128U, 109U, 91U},
         0U,
         false,
         456U,
         4U,
         {},
         4U,
         {}},
     Kat{"alternating-overlap",
         {97U, 98U, 97U, 98U, 97U, 98U, 97U, 98U, 97U, 98U, 97U, 98U},
         {sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{2U, 10U, 0U, 0U}, sp::Match{2U, 9U, 0U, 0U},
          sp::Match{2U, 8U, 0U, 0U}, sp::Match{2U, 7U, 0U, 0U}, sp::Match{2U, 6U, 0U, 0U}, sp::Match{2U, 5U, 0U, 0U},
          sp::Match{2U, 4U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}},
         {128U, 109U, 75U, 74U, 66U, 61U, 57U, 51U, 48U, 49U, 44U, 40U},
         {128U, 109U, 75U, 74U, 66U, 61U, 57U, 51U, 48U, 49U, 44U, 40U},
         0U,
         false,
         797U,
         8U,
         {sp::Phrase{2U, 2U, 10U}},
         8U,
         {sp::Phrase{2U, 2U, 10U}}},
     Kat{"triple-overlap",
         {97U, 98U, 99U, 97U, 98U, 99U, 97U, 98U, 99U, 97U, 98U, 99U, 97U, 98U, 99U},
         {sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{3U, 12U, 0U, 0U},
          sp::Match{3U, 11U, 0U, 0U}, sp::Match{3U, 10U, 0U, 0U}, sp::Match{3U, 9U, 0U, 0U}, sp::Match{3U, 8U, 0U, 0U},
          sp::Match{3U, 7U, 0U, 0U}, sp::Match{3U, 6U, 0U, 0U}, sp::Match{3U, 5U, 0U, 0U}, sp::Match{3U, 4U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}},
         {128U, 109U, 91U, 76U, 68U, 69U, 66U, 64U, 57U, 54U, 54U, 53U, 51U, 46U, 45U},
         {128U, 109U, 91U, 76U, 68U, 69U, 66U, 64U, 57U, 54U, 54U, 53U, 51U, 46U, 45U},
         0U,
         false,
         920U,
         9U,
         {sp::Phrase{3U, 3U, 12U}},
         9U,
         {sp::Phrase{3U, 3U, 12U}}},
     Kat{"single-run",
         {97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U,
          97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U,
          97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U},
         {sp::Match{0U, 0U, 0U, 0U},  sp::Match{1U, 63U, 0U, 0U}, sp::Match{1U, 62U, 0U, 0U},
          sp::Match{1U, 61U, 0U, 0U}, sp::Match{1U, 60U, 0U, 0U}, sp::Match{1U, 59U, 0U, 0U},
          sp::Match{1U, 58U, 0U, 0U}, sp::Match{1U, 57U, 0U, 0U}, sp::Match{1U, 56U, 0U, 0U},
          sp::Match{1U, 55U, 0U, 0U}, sp::Match{1U, 54U, 0U, 0U}, sp::Match{1U, 53U, 0U, 0U},
          sp::Match{1U, 52U, 0U, 0U}, sp::Match{1U, 51U, 0U, 0U}, sp::Match{1U, 50U, 0U, 0U},
          sp::Match{1U, 49U, 0U, 0U}, sp::Match{1U, 48U, 0U, 0U}, sp::Match{1U, 47U, 0U, 0U},
          sp::Match{1U, 46U, 0U, 0U}, sp::Match{1U, 45U, 0U, 0U}, sp::Match{1U, 44U, 0U, 0U},
          sp::Match{1U, 43U, 0U, 0U}, sp::Match{1U, 42U, 0U, 0U}, sp::Match{1U, 41U, 0U, 0U},
          sp::Match{1U, 40U, 0U, 0U}, sp::Match{1U, 39U, 0U, 0U}, sp::Match{1U, 38U, 0U, 0U},
          sp::Match{1U, 37U, 0U, 0U}, sp::Match{1U, 36U, 0U, 0U}, sp::Match{1U, 35U, 0U, 0U},
          sp::Match{1U, 34U, 0U, 0U}, sp::Match{1U, 33U, 0U, 0U}, sp::Match{1U, 32U, 0U, 0U},
          sp::Match{1U, 31U, 0U, 0U}, sp::Match{1U, 30U, 0U, 0U}, sp::Match{1U, 29U, 0U, 0U},
          sp::Match{1U, 28U, 0U, 0U}, sp::Match{1U, 27U, 0U, 0U}, sp::Match{1U, 26U, 0U, 0U},
          sp::Match{1U, 25U, 0U, 0U}, sp::Match{1U, 24U, 0U, 0U}, sp::Match{1U, 23U, 0U, 0U},
          sp::Match{1U, 22U, 0U, 0U}, sp::Match{1U, 21U, 0U, 0U}, sp::Match{1U, 20U, 0U, 0U},
          sp::Match{1U, 19U, 0U, 0U}, sp::Match{1U, 18U, 0U, 0U}, sp::Match{1U, 17U, 0U, 0U},
          sp::Match{1U, 16U, 0U, 0U}, sp::Match{1U, 15U, 0U, 0U}, sp::Match{1U, 14U, 0U, 0U},
          sp::Match{1U, 13U, 0U, 0U}, sp::Match{1U, 12U, 0U, 0U}, sp::Match{1U, 11U, 0U, 0U},
          sp::Match{1U, 10U, 0U, 0U}, sp::Match{1U, 9U, 0U, 0U},  sp::Match{1U, 8U, 0U, 0U},
          sp::Match{1U, 7U, 0U, 0U},  sp::Match{1U, 6U, 0U, 0U},  sp::Match{1U, 5U, 0U, 0U},
          sp::Match{1U, 4U, 0U, 0U},  sp::Match{0U, 0U, 0U, 0U},  sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}},
         {128U, 88U, 72U, 64U, 48U, 48U, 40U, 32U, 32U, 32U, 24U, 24U, 24U, 24U, 24U, 24U, 16U, 16U, 16U, 16U, 16U, 16U,
          16U,  16U, 16U, 16U, 16U, 16U, 16U, 16U, 16U, 16U, 8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,
          8U,   8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U},
         {128U, 88U, 72U, 64U, 48U, 48U, 40U, 32U, 32U, 32U, 24U, 24U, 24U, 24U, 24U, 24U, 16U, 16U, 16U, 16U, 16U, 16U,
          16U,  16U, 16U, 16U, 16U, 16U, 16U, 16U, 16U, 16U, 8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,
          8U,   8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U,  8U},
         0U,
         false,
         736U,
         7U,
         {sp::Phrase{1U, 1U, 63U}},
         7U,
         {sp::Phrase{1U, 1U, 63U}}},
     Kat{"mixed-synthetic",
         {70U, 79U, 79U, 95U, 66U, 65U, 82U, 124U, 70U, 79U, 79U, 95U, 66U, 65U, 90U, 124U,
          70U, 79U, 79U, 95U, 66U, 65U, 82U, 124U, 70U, 79U, 79U, 95U, 66U, 65U, 90U, 124U},
         {sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{8U, 6U, 0U, 0U},
          sp::Match{8U, 5U, 0U, 0U},   sp::Match{8U, 4U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{8U, 7U, 0U, 0U},   sp::Match{16U, 16U, 0U, 0U}, sp::Match{16U, 15U, 0U, 0U},
          sp::Match{16U, 14U, 0U, 0U}, sp::Match{16U, 13U, 0U, 0U}, sp::Match{16U, 12U, 0U, 0U},
          sp::Match{16U, 11U, 0U, 0U}, sp::Match{16U, 10U, 0U, 0U}, sp::Match{16U, 9U, 0U, 0U},
          sp::Match{16U, 8U, 0U, 0U},  sp::Match{16U, 7U, 0U, 0U},  sp::Match{16U, 6U, 0U, 0U},
          sp::Match{16U, 5U, 0U, 0U},  sp::Match{16U, 4U, 0U, 0U},  sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U}},
         {128U, 119U, 81U, 122U, 111U, 100U, 119U, 140U, 85U, 74U, 69U, 92U, 81U, 82U, 119U, 109U,
          77U,  64U,  58U, 76U,  72U,  70U,  94U,  88U,  73U, 56U, 53U, 65U, 64U, 63U, 92U,  81U},
         {128U, 119U, 81U, 122U, 111U, 100U, 119U, 140U, 85U, 74U, 69U, 92U, 81U, 82U, 119U, 109U,
          77U,  64U,  58U, 76U,  72U,  70U,  94U,  88U,  73U, 56U, 53U, 65U, 64U, 63U, 92U,  81U},
         0U,
         false,
         2220U,
         21U,
         {sp::Phrase{8U, 8U, 6U}, sp::Phrase{16U, 16U, 16U}},
         21U,
         {sp::Phrase{8U, 8U, 6U}, sp::Phrase{16U, 16U, 16U}}},
     Kat{"byte-widths",
         {3U, 40U, 77U, 114U, 151U, 188U, 225U, 6U, 3U, 40U, 77U, 114U, 151U, 188U, 225U, 6U,
          3U, 40U, 77U, 114U, 151U, 188U, 225U, 6U, 3U, 40U, 77U, 114U, 151U, 188U, 225U, 6U,
          3U, 40U, 77U, 114U, 151U, 188U, 225U, 6U, 3U, 40U, 77U, 114U, 151U, 188U, 225U, 6U,
          3U, 40U, 77U, 114U, 151U, 188U, 225U, 6U, 3U, 40U, 77U, 114U, 151U, 188U, 225U, 6U,
          3U, 40U, 77U, 114U, 151U, 188U, 225U, 6U, 3U, 40U, 77U, 114U, 151U, 188U, 225U, 6U,
          3U, 40U, 77U, 114U, 151U, 188U, 225U, 6U, 3U, 40U, 77U, 114U, 151U, 188U, 225U, 6U},
         {sp::Match{0U, 0U, 0U, 0U},  sp::Match{0U, 0U, 0U, 0U},  sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},  sp::Match{0U, 0U, 0U, 0U},  sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},  sp::Match{0U, 0U, 0U, 0U},  sp::Match{8U, 88U, 0U, 0U},
          sp::Match{8U, 87U, 0U, 0U}, sp::Match{8U, 86U, 0U, 0U}, sp::Match{8U, 85U, 0U, 0U},
          sp::Match{8U, 84U, 0U, 0U}, sp::Match{8U, 83U, 0U, 0U}, sp::Match{8U, 82U, 0U, 0U},
          sp::Match{8U, 81U, 0U, 0U}, sp::Match{8U, 80U, 0U, 0U}, sp::Match{8U, 79U, 0U, 0U},
          sp::Match{8U, 78U, 0U, 0U}, sp::Match{8U, 77U, 0U, 0U}, sp::Match{8U, 76U, 0U, 0U},
          sp::Match{8U, 75U, 0U, 0U}, sp::Match{8U, 74U, 0U, 0U}, sp::Match{8U, 73U, 0U, 0U},
          sp::Match{8U, 72U, 0U, 0U}, sp::Match{8U, 71U, 0U, 0U}, sp::Match{8U, 70U, 0U, 0U},
          sp::Match{8U, 69U, 0U, 0U}, sp::Match{8U, 68U, 0U, 0U}, sp::Match{8U, 67U, 0U, 0U},
          sp::Match{8U, 66U, 0U, 0U}, sp::Match{8U, 65U, 0U, 0U}, sp::Match{8U, 64U, 0U, 0U},
          sp::Match{8U, 63U, 0U, 0U}, sp::Match{8U, 62U, 0U, 0U}, sp::Match{8U, 61U, 0U, 0U},
          sp::Match{8U, 60U, 0U, 0U}, sp::Match{8U, 59U, 0U, 0U}, sp::Match{8U, 58U, 0U, 0U},
          sp::Match{8U, 57U, 0U, 0U}, sp::Match{8U, 56U, 0U, 0U}, sp::Match{8U, 55U, 0U, 0U},
          sp::Match{8U, 54U, 0U, 0U}, sp::Match{8U, 53U, 0U, 0U}, sp::Match{8U, 52U, 0U, 0U},
          sp::Match{8U, 51U, 0U, 0U}, sp::Match{8U, 50U, 0U, 0U}, sp::Match{8U, 49U, 0U, 0U},
          sp::Match{8U, 48U, 0U, 0U}, sp::Match{8U, 47U, 0U, 0U}, sp::Match{8U, 46U, 0U, 0U},
          sp::Match{8U, 45U, 0U, 0U}, sp::Match{8U, 44U, 0U, 0U}, sp::Match{8U, 43U, 0U, 0U},
          sp::Match{8U, 42U, 0U, 0U}, sp::Match{8U, 41U, 0U, 0U}, sp::Match{8U, 40U, 0U, 0U},
          sp::Match{8U, 39U, 0U, 0U}, sp::Match{8U, 38U, 0U, 0U}, sp::Match{8U, 37U, 0U, 0U},
          sp::Match{8U, 36U, 0U, 0U}, sp::Match{8U, 35U, 0U, 0U}, sp::Match{8U, 34U, 0U, 0U},
          sp::Match{8U, 33U, 0U, 0U}, sp::Match{8U, 32U, 0U, 0U}, sp::Match{8U, 31U, 0U, 0U},
          sp::Match{8U, 30U, 0U, 0U}, sp::Match{8U, 29U, 0U, 0U}, sp::Match{8U, 28U, 0U, 0U},
          sp::Match{8U, 27U, 0U, 0U}, sp::Match{8U, 26U, 0U, 0U}, sp::Match{8U, 25U, 0U, 0U},
          sp::Match{8U, 24U, 0U, 0U}, sp::Match{8U, 23U, 0U, 0U}, sp::Match{8U, 22U, 0U, 0U},
          sp::Match{8U, 21U, 0U, 0U}, sp::Match{8U, 20U, 0U, 0U}, sp::Match{8U, 19U, 0U, 0U},
          sp::Match{8U, 18U, 0U, 0U}, sp::Match{8U, 17U, 0U, 0U}, sp::Match{8U, 16U, 0U, 0U},
          sp::Match{8U, 15U, 0U, 0U}, sp::Match{8U, 14U, 0U, 0U}, sp::Match{8U, 13U, 0U, 0U},
          sp::Match{8U, 12U, 0U, 0U}, sp::Match{8U, 11U, 0U, 0U}, sp::Match{8U, 10U, 0U, 0U},
          sp::Match{8U, 9U, 0U, 0U},  sp::Match{8U, 8U, 0U, 0U},  sp::Match{8U, 7U, 0U, 0U},
          sp::Match{8U, 6U, 0U, 0U},  sp::Match{8U, 5U, 0U, 0U},  sp::Match{8U, 4U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},  sp::Match{0U, 0U, 0U, 0U},  sp::Match{0U, 0U, 0U, 0U}},
         {128U, 129U, 136U, 137U, 155U, 148U, 152U, 128U, 94U, 104U, 104U, 104U, 108U, 108U, 112U, 98U,
          85U,  89U,  82U,  81U,  84U,  83U,  84U,  79U,  74U, 73U,  72U,  72U,  72U,  72U,  73U,  68U,
          65U,  65U,  63U,  64U,  64U,  64U,  63U,  62U,  59U, 56U,  55U,  56U,  55U,  56U,  55U,  55U,
          53U,  53U,  48U,  48U,  47U,  48U,  47U,  50U,  48U, 46U,  46U,  46U,  46U,  46U,  45U,  45U,
          44U,  44U,  44U,  44U,  43U,  43U,  43U,  42U,  42U, 41U,  37U,  37U,  37U,  38U,  36U,  39U,
          37U,  36U,  36U,  36U,  36U,  35U,  35U,  37U,  37U, 35U,  35U,  34U,  35U,  35U,  34U,  36U},
         {128U, 129U, 136U, 137U, 155U, 148U, 152U, 128U, 94U, 104U, 104U, 104U, 108U, 108U, 112U, 98U,
          85U,  89U,  82U,  81U,  84U,  83U,  84U,  79U,  74U, 73U,  72U,  72U,  72U,  72U,  73U,  68U,
          65U,  65U,  63U,  64U,  64U,  64U,  63U,  62U,  59U, 56U,  55U,  56U,  55U,  56U,  55U,  55U,
          53U,  53U,  48U,  48U,  47U,  48U,  47U,  50U,  48U, 46U,  46U,  46U,  46U,  46U,  45U,  45U,
          44U,  44U,  44U,  44U,  43U,  43U,  43U,  42U,  42U, 41U,  37U,  37U,  37U,  38U,  36U,  39U,
          37U,  36U,  36U,  36U,  36U,  35U,  35U,  37U,  37U, 35U,  35U,  34U,  35U,  35U,  34U,  36U},
         0U,
         false,
         1769U,
         14U,
         {sp::Phrase{8U, 8U, 88U}},
         14U,
         {sp::Phrase{8U, 8U, 88U}}},
     Kat{"mixed-prefixes",
         {9U,   26U,  43U,  60U,  77U,  94U,  111U, 128U, 145U, 162U, 179U, 196U, 213U, 230U, 247U, 8U,   25U,
          42U,  59U,  76U,  93U,  110U, 127U, 144U, 161U, 178U, 195U, 212U, 229U, 246U, 7U,   24U,  41U,  58U,
          75U,  92U,  109U, 126U, 143U, 160U, 177U, 194U, 211U, 228U, 245U, 6U,   23U,  40U,  57U,  74U,  91U,
          108U, 125U, 142U, 159U, 176U, 193U, 210U, 227U, 244U, 5U,   22U,  39U,  56U,  171U, 190U, 0U,   19U,
          38U,  57U,  76U,  95U,  114U, 133U, 152U, 171U, 190U, 0U,   19U,  38U,  57U,  76U,  95U,  114U, 133U,
          152U, 171U, 190U, 0U,   19U,  38U,  57U,  76U,  95U,  114U, 133U, 152U, 171U, 190U, 0U,   19U,  38U,
          57U,  76U,  95U,  114U, 133U, 152U, 171U, 190U, 0U,   19U,  38U,  57U,  76U,  95U,  114U, 133U, 152U,
          171U, 190U, 0U,   19U,  38U,  57U,  76U,  95U,  114U, 133U},
         {sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},
          sp::Match{11U, 54U, 0U, 0U}, sp::Match{11U, 53U, 0U, 0U}, sp::Match{11U, 52U, 0U, 0U},
          sp::Match{11U, 51U, 0U, 0U}, sp::Match{11U, 50U, 0U, 0U}, sp::Match{11U, 49U, 0U, 0U},
          sp::Match{11U, 48U, 0U, 0U}, sp::Match{11U, 47U, 0U, 0U}, sp::Match{11U, 46U, 0U, 0U},
          sp::Match{11U, 45U, 0U, 0U}, sp::Match{11U, 44U, 0U, 0U}, sp::Match{11U, 43U, 0U, 0U},
          sp::Match{11U, 42U, 0U, 0U}, sp::Match{11U, 41U, 0U, 0U}, sp::Match{11U, 40U, 0U, 0U},
          sp::Match{11U, 39U, 0U, 0U}, sp::Match{11U, 38U, 0U, 0U}, sp::Match{11U, 37U, 0U, 0U},
          sp::Match{11U, 36U, 0U, 0U}, sp::Match{11U, 35U, 0U, 0U}, sp::Match{11U, 34U, 0U, 0U},
          sp::Match{11U, 33U, 0U, 0U}, sp::Match{11U, 32U, 0U, 0U}, sp::Match{11U, 31U, 0U, 0U},
          sp::Match{11U, 30U, 0U, 0U}, sp::Match{11U, 29U, 0U, 0U}, sp::Match{11U, 28U, 0U, 0U},
          sp::Match{11U, 27U, 0U, 0U}, sp::Match{11U, 26U, 0U, 0U}, sp::Match{11U, 25U, 0U, 0U},
          sp::Match{11U, 24U, 0U, 0U}, sp::Match{11U, 23U, 0U, 0U}, sp::Match{11U, 22U, 0U, 0U},
          sp::Match{11U, 21U, 0U, 0U}, sp::Match{11U, 20U, 0U, 0U}, sp::Match{11U, 19U, 0U, 0U},
          sp::Match{11U, 18U, 0U, 0U}, sp::Match{11U, 17U, 0U, 0U}, sp::Match{11U, 16U, 0U, 0U},
          sp::Match{11U, 15U, 0U, 0U}, sp::Match{11U, 14U, 0U, 0U}, sp::Match{11U, 13U, 0U, 0U},
          sp::Match{11U, 12U, 0U, 0U}, sp::Match{11U, 11U, 0U, 0U}, sp::Match{11U, 10U, 0U, 0U},
          sp::Match{11U, 9U, 0U, 0U},  sp::Match{11U, 8U, 0U, 0U},  sp::Match{11U, 7U, 0U, 0U},
          sp::Match{11U, 6U, 0U, 0U},  sp::Match{11U, 5U, 0U, 0U},  sp::Match{11U, 4U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U}},
         {128U, 124U, 128U, 128U, 145U, 137U, 140U, 164U, 152U, 151U, 148U, 163U, 153U, 155U, 150U, 125U, 131U,
          128U, 139U, 132U, 139U, 137U, 152U, 133U, 141U, 135U, 147U, 138U, 143U, 137U, 144U, 126U, 132U, 130U,
          142U, 129U, 137U, 142U, 159U, 129U, 137U, 134U, 145U, 132U, 138U, 136U, 153U, 131U, 135U, 136U, 148U,
          135U, 140U, 144U, 159U, 132U, 138U, 138U, 149U, 135U, 136U, 143U, 157U, 134U, 161U, 158U, 147U, 149U,
          143U, 112U, 115U, 134U, 165U, 158U, 159U, 131U, 123U, 115U, 114U, 112U, 101U, 99U,  105U, 121U, 118U,
          118U, 108U, 103U, 94U,  95U,  93U,  87U,  87U,  91U,  96U,  97U,  98U,  90U,  85U,  81U,  83U,  80U,
          77U,  74U,  77U,  83U,  82U,  83U,  78U,  75U,  72U,  73U,  71U,  69U,  67U,  69U,  72U,  74U,  74U,
          70U,  66U,  64U,  64U,  64U,  60U,  60U,  61U,  64U,  65U},
         {128U, 124U, 128U, 128U, 145U, 137U, 140U, 164U, 152U, 151U, 148U, 163U, 153U, 155U, 150U, 125U, 131U,
          128U, 139U, 132U, 139U, 137U, 152U, 133U, 141U, 135U, 147U, 138U, 143U, 137U, 144U, 126U, 132U, 130U,
          142U, 129U, 137U, 142U, 159U, 129U, 137U, 134U, 145U, 132U, 138U, 136U, 153U, 131U, 135U, 136U, 148U,
          135U, 140U, 144U, 159U, 132U, 138U, 138U, 149U, 135U, 136U, 143U, 157U, 134U, 161U, 158U, 147U, 149U,
          143U, 112U, 115U, 134U, 165U, 158U, 159U, 131U, 123U, 115U, 114U, 112U, 101U, 99U,  105U, 121U, 118U,
          118U, 108U, 103U, 94U,  95U,  93U,  87U,  87U,  91U,  96U,  97U,  98U,  90U,  85U,  81U,  83U,  80U,
          77U,  74U,  77U,  83U,  82U,  83U,  78U,  75U,  72U,  73U,  71U,  69U,  67U,  69U,  72U,  74U,  74U,
          70U,  66U,  64U,  64U,  64U,  60U,  60U,  61U,  64U,  65U},
         0U,
         false,
         11215U,
         81U,
         {sp::Phrase{75U, 11U, 54U}},
         81U,
         {sp::Phrase{75U, 11U, 54U}}},
     Kat{"literal-varint-boundary",
         {0U,   1U,   2U,   3U,   4U,   5U,   6U,   7U,   8U,   9U,   10U,  11U,  12U,  13U,  14U,  15U,  16U,
          17U,  18U,  19U,  20U,  21U,  22U,  23U,  24U,  25U,  26U,  27U,  28U,  29U,  30U,  31U,  32U,  33U,
          34U,  35U,  36U,  37U,  38U,  39U,  40U,  41U,  42U,  43U,  44U,  45U,  46U,  47U,  48U,  49U,  50U,
          51U,  52U,  53U,  54U,  55U,  56U,  57U,  58U,  59U,  60U,  61U,  62U,  63U,  64U,  65U,  66U,  67U,
          68U,  69U,  70U,  71U,  72U,  73U,  74U,  75U,  76U,  77U,  78U,  79U,  80U,  81U,  82U,  83U,  84U,
          85U,  86U,  87U,  88U,  89U,  90U,  91U,  92U,  93U,  94U,  95U,  96U,  97U,  98U,  99U,  100U, 101U,
          102U, 103U, 104U, 105U, 106U, 107U, 108U, 109U, 110U, 111U, 112U, 113U, 114U, 115U, 116U, 117U, 118U,
          119U, 120U, 121U, 122U, 123U, 124U, 125U, 126U, 127U, 128U, 129U},
         {sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}},
         {128U, 104U, 96U,  92U,  105U, 93U,  92U,  90U,  119U, 102U, 100U, 98U,  113U, 103U, 100U, 96U,  138U,
          119U, 115U, 110U, 122U, 111U, 112U, 108U, 135U, 121U, 117U, 114U, 128U, 117U, 113U, 108U, 164U, 140U,
          133U, 126U, 137U, 125U, 124U, 119U, 146U, 130U, 125U, 122U, 136U, 125U, 124U, 120U, 161U, 141U, 136U,
          130U, 142U, 130U, 130U, 126U, 152U, 137U, 133U, 129U, 143U, 131U, 129U, 124U, 194U, 165U, 155U, 146U,
          156U, 143U, 141U, 135U, 161U, 144U, 141U, 138U, 151U, 140U, 137U, 132U, 173U, 153U, 149U, 141U, 152U,
          140U, 142U, 137U, 163U, 148U, 144U, 140U, 154U, 142U, 141U, 134U, 190U, 166U, 158U, 151U, 161U, 149U,
          147U, 142U, 162U, 152U, 147U, 144U, 157U, 146U, 145U, 141U, 181U, 161U, 155U, 149U, 161U, 148U, 148U,
          144U, 170U, 154U, 150U, 146U, 160U, 147U, 145U, 140U, 224U, 190U},
         {128U, 104U, 96U,  92U,  105U, 93U,  92U,  90U,  119U, 102U, 100U, 98U,  113U, 103U, 100U, 96U,  138U,
          119U, 115U, 110U, 122U, 111U, 112U, 108U, 135U, 121U, 117U, 114U, 128U, 117U, 113U, 108U, 164U, 140U,
          133U, 126U, 137U, 125U, 124U, 119U, 146U, 130U, 125U, 122U, 136U, 125U, 124U, 120U, 161U, 141U, 136U,
          130U, 142U, 130U, 130U, 126U, 152U, 137U, 133U, 129U, 143U, 131U, 129U, 124U, 194U, 165U, 155U, 146U,
          156U, 143U, 141U, 135U, 161U, 144U, 141U, 138U, 151U, 140U, 137U, 132U, 173U, 153U, 149U, 141U, 152U,
          140U, 142U, 137U, 163U, 148U, 144U, 140U, 154U, 142U, 141U, 134U, 190U, 166U, 158U, 151U, 161U, 149U,
          147U, 142U, 162U, 152U, 147U, 144U, 157U, 146U, 145U, 141U, 181U, 161U, 155U, 149U, 161U, 148U, 148U,
          144U, 170U, 154U, 150U, 146U, 160U, 147U, 145U, 140U, 224U, 190U},
         0U,
         false,
         18108U,
         132U,
         {},
         132U,
         {}},
     Kat{"alternating-129",
         {65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U,
          65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U,
          65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U,
          65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U,
          65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U,
          65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U, 66U, 65U},
         {sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{2U, 127U, 0U, 0U},
          sp::Match{2U, 126U, 0U, 0U}, sp::Match{2U, 125U, 0U, 0U}, sp::Match{2U, 124U, 0U, 0U},
          sp::Match{2U, 123U, 0U, 0U}, sp::Match{2U, 122U, 0U, 0U}, sp::Match{2U, 121U, 0U, 0U},
          sp::Match{2U, 120U, 0U, 0U}, sp::Match{2U, 119U, 0U, 0U}, sp::Match{2U, 118U, 0U, 0U},
          sp::Match{2U, 117U, 0U, 0U}, sp::Match{2U, 116U, 0U, 0U}, sp::Match{2U, 115U, 0U, 0U},
          sp::Match{2U, 114U, 0U, 0U}, sp::Match{2U, 113U, 0U, 0U}, sp::Match{2U, 112U, 0U, 0U},
          sp::Match{2U, 111U, 0U, 0U}, sp::Match{2U, 110U, 0U, 0U}, sp::Match{2U, 109U, 0U, 0U},
          sp::Match{2U, 108U, 0U, 0U}, sp::Match{2U, 107U, 0U, 0U}, sp::Match{2U, 106U, 0U, 0U},
          sp::Match{2U, 105U, 0U, 0U}, sp::Match{2U, 104U, 0U, 0U}, sp::Match{2U, 103U, 0U, 0U},
          sp::Match{2U, 102U, 0U, 0U}, sp::Match{2U, 101U, 0U, 0U}, sp::Match{2U, 100U, 0U, 0U},
          sp::Match{2U, 99U, 0U, 0U},  sp::Match{2U, 98U, 0U, 0U},  sp::Match{2U, 97U, 0U, 0U},
          sp::Match{2U, 96U, 0U, 0U},  sp::Match{2U, 95U, 0U, 0U},  sp::Match{2U, 94U, 0U, 0U},
          sp::Match{2U, 93U, 0U, 0U},  sp::Match{2U, 92U, 0U, 0U},  sp::Match{2U, 91U, 0U, 0U},
          sp::Match{2U, 90U, 0U, 0U},  sp::Match{2U, 89U, 0U, 0U},  sp::Match{2U, 88U, 0U, 0U},
          sp::Match{2U, 87U, 0U, 0U},  sp::Match{2U, 86U, 0U, 0U},  sp::Match{2U, 85U, 0U, 0U},
          sp::Match{2U, 84U, 0U, 0U},  sp::Match{2U, 83U, 0U, 0U},  sp::Match{2U, 82U, 0U, 0U},
          sp::Match{2U, 81U, 0U, 0U},  sp::Match{2U, 80U, 0U, 0U},  sp::Match{2U, 79U, 0U, 0U},
          sp::Match{2U, 78U, 0U, 0U},  sp::Match{2U, 77U, 0U, 0U},  sp::Match{2U, 76U, 0U, 0U},
          sp::Match{2U, 75U, 0U, 0U},  sp::Match{2U, 74U, 0U, 0U},  sp::Match{2U, 73U, 0U, 0U},
          sp::Match{2U, 72U, 0U, 0U},  sp::Match{2U, 71U, 0U, 0U},  sp::Match{2U, 70U, 0U, 0U},
          sp::Match{2U, 69U, 0U, 0U},  sp::Match{2U, 68U, 0U, 0U},  sp::Match{2U, 67U, 0U, 0U},
          sp::Match{2U, 66U, 0U, 0U},  sp::Match{2U, 65U, 0U, 0U},  sp::Match{2U, 64U, 0U, 0U},
          sp::Match{2U, 63U, 0U, 0U},  sp::Match{2U, 62U, 0U, 0U},  sp::Match{2U, 61U, 0U, 0U},
          sp::Match{2U, 60U, 0U, 0U},  sp::Match{2U, 59U, 0U, 0U},  sp::Match{2U, 58U, 0U, 0U},
          sp::Match{2U, 57U, 0U, 0U},  sp::Match{2U, 56U, 0U, 0U},  sp::Match{2U, 55U, 0U, 0U},
          sp::Match{2U, 54U, 0U, 0U},  sp::Match{2U, 53U, 0U, 0U},  sp::Match{2U, 52U, 0U, 0U},
          sp::Match{2U, 51U, 0U, 0U},  sp::Match{2U, 50U, 0U, 0U},  sp::Match{2U, 49U, 0U, 0U},
          sp::Match{2U, 48U, 0U, 0U},  sp::Match{2U, 47U, 0U, 0U},  sp::Match{2U, 46U, 0U, 0U},
          sp::Match{2U, 45U, 0U, 0U},  sp::Match{2U, 44U, 0U, 0U},  sp::Match{2U, 43U, 0U, 0U},
          sp::Match{2U, 42U, 0U, 0U},  sp::Match{2U, 41U, 0U, 0U},  sp::Match{2U, 40U, 0U, 0U},
          sp::Match{2U, 39U, 0U, 0U},  sp::Match{2U, 38U, 0U, 0U},  sp::Match{2U, 37U, 0U, 0U},
          sp::Match{2U, 36U, 0U, 0U},  sp::Match{2U, 35U, 0U, 0U},  sp::Match{2U, 34U, 0U, 0U},
          sp::Match{2U, 33U, 0U, 0U},  sp::Match{2U, 32U, 0U, 0U},  sp::Match{2U, 31U, 0U, 0U},
          sp::Match{2U, 30U, 0U, 0U},  sp::Match{2U, 29U, 0U, 0U},  sp::Match{2U, 28U, 0U, 0U},
          sp::Match{2U, 27U, 0U, 0U},  sp::Match{2U, 26U, 0U, 0U},  sp::Match{2U, 25U, 0U, 0U},
          sp::Match{2U, 24U, 0U, 0U},  sp::Match{2U, 23U, 0U, 0U},  sp::Match{2U, 22U, 0U, 0U},
          sp::Match{2U, 21U, 0U, 0U},  sp::Match{2U, 20U, 0U, 0U},  sp::Match{2U, 19U, 0U, 0U},
          sp::Match{2U, 18U, 0U, 0U},  sp::Match{2U, 17U, 0U, 0U},  sp::Match{2U, 16U, 0U, 0U},
          sp::Match{2U, 15U, 0U, 0U},  sp::Match{2U, 14U, 0U, 0U},  sp::Match{2U, 13U, 0U, 0U},
          sp::Match{2U, 12U, 0U, 0U},  sp::Match{2U, 11U, 0U, 0U},  sp::Match{2U, 10U, 0U, 0U},
          sp::Match{2U, 9U, 0U, 0U},   sp::Match{2U, 8U, 0U, 0U},   sp::Match{2U, 7U, 0U, 0U},
          sp::Match{2U, 6U, 0U, 0U},   sp::Match{2U, 5U, 0U, 0U},   sp::Match{2U, 4U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U},   sp::Match{0U, 0U, 0U, 0U}},
         {128U, 109U, 75U, 74U, 66U, 61U, 57U, 51U, 48U, 49U, 45U, 40U, 39U, 39U, 37U, 37U, 31U, 31U, 30U,
          30U,  28U,  28U, 28U, 28U, 28U, 28U, 26U, 21U, 21U, 21U, 20U, 20U, 19U, 19U, 19U, 19U, 19U, 19U,
          19U,  19U,  19U, 19U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U,
          18U,  16U,  11U, 11U, 11U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U,
          10U,  10U,  10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U,
          10U,  10U,  10U, 10U, 10U, 10U, 10U, 9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,
          9U,   9U,   9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U},
         {128U, 109U, 75U, 74U, 66U, 61U, 57U, 51U, 48U, 49U, 45U, 40U, 39U, 39U, 37U, 37U, 31U, 31U, 30U,
          30U,  28U,  28U, 28U, 28U, 28U, 28U, 26U, 21U, 21U, 21U, 20U, 20U, 19U, 19U, 19U, 19U, 19U, 19U,
          19U,  19U,  19U, 19U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U, 18U,
          18U,  16U,  11U, 11U, 11U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U,
          10U,  10U,  10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U, 10U,
          10U,  10U,  10U, 10U, 10U, 10U, 10U, 9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,
          9U,   9U,   9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U,  9U},
         0U,
         false,
         861U,
         8U,
         {sp::Phrase{2U, 2U, 127U}},
         8U,
         {sp::Phrase{2U, 2U, 127U}}},
     Kat{"terminal-tie",
         {97U, 97U, 97U, 97U, 97U},
         {sp::Match{0U, 0U, 0U, 0U}, sp::Match{1U, 4U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}},
         {7U, 96U, 96U, 96U, 96U},
         {128U, 88U, 72U, 64U, 48U},
         0U,
         true,
         519U,
         6U,
         {},
         6U,
         {}},
     Kat{"earliest-start-tie",
         {97U, 97U, 97U, 97U, 97U, 97U},
         {sp::Match{0U, 0U, 0U, 0U}, sp::Match{1U, 4U, 0U, 0U}, sp::Match{1U, 4U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}},
         {200U, 200U, 200U, 200U, 200U, 200U},
         {128U, 88U, 72U, 64U, 48U, 48U},
         0U,
         true,
         912U,
         8U,
         {sp::Phrase{1U, 1U, 4U}},
         7U,
         {}},
     Kat{"longest-cross-class-tie",
         {97U, 97U, 97U, 97U, 97U, 97U},
         {sp::Match{0U, 0U, 0U, 0U}, sp::Match{1U, 5U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}},
         {100U, 200U, 200U, 200U, 200U, 16U},
         {128U, 88U, 72U, 64U, 48U, 48U},
         0U,
         true,
         628U,
         7U,
         {sp::Phrase{1U, 1U, 5U}},
         7U,
         {}},
     Kat{"fixed-polynomial-n7-mod1",
         {97U, 97U, 97U, 97U, 97U, 97U, 97U},
         {sp::Match{0U, 0U, 0U, 0U}, sp::Match{1U, 6U, 0U, 0U}, sp::Match{1U, 5U, 0U, 0U}, sp::Match{1U, 4U, 0U, 0U},
          sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}},
         {128U, 88U, 72U, 64U, 48U, 48U, 40U},
         {128U, 88U, 72U, 64U, 48U, 48U, 40U},
         0U,
         false,
         616U,
         8U,
         {},
         7U,
         {sp::Phrase{1U, 1U, 6U}}},
     Kat{"fixed-polynomial-n8-mod1",
         {97U, 97U, 97U, 97U, 97U, 97U, 97U, 97U},
         {sp::Match{0U, 0U, 0U, 0U}, sp::Match{1U, 7U, 0U, 0U}, sp::Match{1U, 6U, 0U, 0U}, sp::Match{1U, 5U, 0U, 0U},
          sp::Match{1U, 4U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}, sp::Match{0U, 0U, 0U, 0U}},
         {128U, 88U, 72U, 64U, 48U, 48U, 40U, 32U},
         {128U, 88U, 72U, 64U, 48U, 48U, 40U, 32U},
         0U,
         false,
         648U,
         9U,
         {},
         7U,
         {sp::Phrase{1U, 1U, 7U}}}}};
r::Prefix prefix(const std::vector<std::uint32_t>& c) {
    r::Prefix p(c.size() + 1U);
    for (std::size_t i = 0U; i < c.size(); ++i)
        p[i + 1U] = p[i] + c[i];
    return p;
}
Bytes bytes(const std::vector<std::uint32_t>& v) {
    Bytes b;
    b.reserve(v.size());
    for (auto x : v) {
        require(x <= 255U);
        b.push_back(static_cast<std::byte>(x));
    }
    return b;
}
void controls() {
    std::size_t overrides = 0U, differences = 0U;
    for (const auto& k : kKats) {
        const auto src = bytes(k.source);
        const auto expected = prefix(k.predictor);
        ac::Work w{};
        const auto p = r::detail::predict(src, w);
        const auto op = o::price(src);
        require(p == expected && op.prefix == p && op.work == w && w.rescales == k.rescales);
        const r::Admission admission{8U * 1024U * 1024U, r::kMaxVerified};
        const auto old =
            sp::minimum_raw_lane_plan(src, k.rows, sp::ParseAdmission{admission.named_bytes, admission.verify_bytes});
        require(old.raw_lane_price == k.old_raw && old.phrases == k.old_phrases);
        const auto costs = prefix(k.costs);
        const auto g = r::detail::geometry(src.size(), admission);
        const auto verified = r::detail::verify(src, k.rows, admission);
        const auto plan =
            k.override_cost ? r::detail::solve(k.rows, costs, g, verified, w) : r::minimum(src, k.rows, admission);
        const auto independent = o::brute(src, k.rows, costs);
        require(plan.score == k.score && plan.plan.raw_lane_price == k.raw && plan.plan.phrases == k.phrases &&
                plan.plan.graph_verified_bytes == verified && plan.predictor == w);
        require(independent.score == plan.score && independent.raw == plan.plan.raw_lane_price &&
                independent.phrases == plan.plan.phrases);
        require(plan.tree.queries <= g.queries && plan.tree.query_nodes <= g.query_nodes &&
                plan.tree.updates <= g.updates && plan.tree.update_nodes <= g.update_nodes);
        const auto large_geometry = large::detail::geometry(src.size(), admission);
        const auto large_verified = large::detail::verify(src, k.rows, admission);
        const auto full = k.override_cost ? large::detail::solve(k.rows, costs, large_geometry, large_verified, op.work)
                                          : large::minimum(src, k.rows, admission);
        require(full.score == plan.score && full.raw == plan.plan.raw_lane_price && full.phrases == plan.plan.phrases &&
                full.predictor == op.work && full.verified == large_verified);
        if (k.override_cost)
            ++overrides;
        else if (plan.plan.phrases != old.phrases)
            ++differences;
    }
    require(overrides == 3U && differences == 2U);
}
template <class F> void held(F&& fn) {
    bool yes = false;
    try {
        fn();
    } catch (const r::Hold&) {
        yes = true;
    }
    require(yes);
}
void directed() {
    std::uint32_t prior = 193U;
    for (std::uint32_t f = 1U; f <= 4095U; ++f) {
        const auto a = r::detail::unit(f), b = o::unit(f);
        require(a == b && a >= 1U && a <= 192U && a <= prior);
        prior = a;
    }
    require(prior == 1U && r::detail::unit(1U) == 192U);
    const r::Admission ad{8U * 1024U * 1024U, r::kMaxVerified};
    const auto g = r::detail::geometry(65536U, ad);
    require(g.base == 131072U && g.height == 18U && g.queries == 1310721U && g.query_nodes == 47185956U &&
            g.updates == 131073U && g.update_nodes == 2359314U && g.named >= r::kMaxArrayBytes);
    require(r::detail::distance_price(65535U) == 368U && r::detail::length_price(65535U) == 384U);
    held([&] { (void)r::detail::unit(0U); });
    held([&] { (void)r::detail::unit(4096U); });
    held([&] { (void)r::detail::geometry(0U, ad); });
    held([&] { (void)r::detail::geometry(65537U, ad); });
    held([&] { (void)r::detail::geometry(65536U, r::Admission{g.named - 1U, ad.verify_bytes}); });
    held([&] { (void)r::detail::geometry(1U, r::Admission{ad.named_bytes, ad.verify_bytes + 1U}); });
    const auto src = bytes(std::vector<std::uint32_t>{1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U});
    std::vector<sp::Match> rows(src.size());
    held([&] { (void)r::minimum(src, std::span<const sp::Match>{rows}.first(7U), ad); });
    rows[0U] = {1U, 4U, 0U, 0U};
    held([&] { (void)r::minimum(src, rows, ad); });
    rows[0U] = {};
    rows[1U] = {1U, 0U, 0U, 0U};
    held([&] { (void)r::minimum(src, rows, ad); });
    rows[1U] = {1U, 3U, 0U, 0U};
    held([&] { (void)r::minimum(src, rows, ad); });
    rows[1U] = {1U, 8U, 0U, 0U};
    held([&] { (void)r::minimum(src, rows, ad); });
    rows[1U] = {1U, 4U, 0U, 0U};
    held([&] { (void)r::minimum(src, rows, ad); });
    held([&] { (void)r::minimum(src, rows, r::Admission{ad.named_bytes, 3U}); });
    rows[1U] = {};
    const auto good = r::minimum(src, rows, ad);
    require(good.plan.phrases.empty() && good.plan.raw_lane_price == 9U);
    auto bad = r::Prefix(src.size() + 1U);
    bad[1U] = 1537U;
    held([&] { (void)r::detail::solve(rows, bad, r::detail::geometry(src.size(), ad), 0U, {}); });
}

// Exact independent maximum-size synthetic controls; not discovered corpus.
struct MaxExpected {
    std::uint32_t prefix, rescales, score;
    std::size_t raw, count, old_raw;
    std::uint64_t verified;
    large::Work work;
    std::array<sp::Phrase, 3U> first, last;
    std::size_t shown;
};
void large_case(unsigned id) {
    constexpr std::size_t n = 65536U;
    const r::Admission ad{large::max_named, large::max_verify};
    Bytes source(n, static_cast<std::byte>(id == 4U ? 0U : 97U));
    std::vector<sp::Match> rows(n);
    if (id == 2U) {
        rows[1U] = {1U, 65535U, 0U, 0U};
    } else if (id == 3U) {
        for (std::size_t j = 0U; j < n; ++j)
            source[j] = static_cast<std::byte>((j % 257U) % 256U);
        for (std::size_t j = 257U; j + 4U <= n; j += 17U)
            rows[j] = {257U, static_cast<std::uint16_t>((std::min)(std::size_t{64U}, n - j)), 0U, 0U};
    } else if (id == 4U) {
        constexpr std::array<std::size_t, 15U> places{1U,     4U,     126U,   127U,   128U,   255U,   256U,  16383U,
                                                      16384U, 16385U, 32767U, 32768U, 32769U, 65531U, 65532U};
        constexpr std::array<std::size_t, 15U> lengths{4U,   5U,   7U,    8U,    19U,    20U, 131U, 132U,
                                                       260U, 261U, 4099U, 4100U, 32767U, 5U,  4U};
        for (std::size_t j = 0U; j < places.size(); ++j)
            rows[places[j]] = {1U, static_cast<std::uint16_t>((std::min)(lengths[j], n - places[j])), 0U, 0U};
    }
    const std::array<MaxExpected, 4U> expected{
        {{525016U, 3048U, 525400U, 65539U, 0U, 65539U, 0U, {180097U, 1636368U, 65537U, 1179666U}, {}, {}, 0U},
         {525016U,
          3048U,
          896U,
          7U,
          1U,
          7U,
          65535U,
          {180114U, 1636504U, 65538U, 1179684U},
          {{{1U, 1U, 65535U}}},
          {{{1U, 1U, 65535U}}},
          1U},
         {1448970U,
          649U,
          700784U,
          8800U,
          974U,
          6659U,
          245667U,
          {206974U, 1704753U, 69377U, 1248786U},
          {{{257U, 257U, 51U}, {308U, 257U, 51U}, {359U, 257U, 51U}}},
          {{{65333U, 257U, 64U}, {65401U, 257U, 64U}, {65469U, 257U, 64U}}},
          3U},
         {525016U,
          3048U,
          261904U,
          32398U,
          3U,
          32381U,
          41822U,
          {180201U, 1636770U, 65552U, 1179936U},
          {{{256U, 1U, 131U}, {16384U, 1U, 259U}, {32769U, 1U, 32767U}}},
          {{{256U, 1U, 131U}, {16384U, 1U, 259U}, {32769U, 1U, 32767U}}},
          3U}}};
    require(id >= 1U && id <= 4U);
    const auto& want = expected[id - 1U];
    const auto pricing = o::price(source);
    require(pricing.prefix.back() == want.prefix && pricing.work.rescales == want.rescales &&
            pricing.work.decisions == 8U * n);
    const auto first = r::minimum(source, rows, ad);
    const auto second = large::minimum(source, rows, ad);
    require(second.score == want.score && second.raw == want.raw && second.phrases.size() == want.count &&
            second.verified == want.verified && second.predictor == pricing.work && second.tree == want.work &&
            second.score == first.score && second.raw == first.plan.raw_lane_price &&
            second.phrases == first.plan.phrases && second.verified == first.plan.graph_verified_bytes &&
            second.predictor == first.predictor);
    for (std::size_t j = 0U; j < want.shown; ++j) {
        require(second.phrases[j] == want.first[j] &&
                second.phrases[second.phrases.size() - want.shown + j] == want.last[j]);
    }
    const auto raw = sp::minimum_raw_lane_plan(source, rows, sp::ParseAdmission{ad.named_bytes, ad.verify_bytes});
    require(raw.raw_lane_price == want.old_raw);
}

void large_generated() {
    constexpr std::array<std::size_t, 12U> sizes{1U, 2U, 3U, 4U, 5U, 7U, 8U, 15U, 16U, 63U, 128U, 255U};
    const r::Admission ad{large::max_named, large::max_verify};
    for (const auto n : sizes) {
        Bytes source(n);
        std::vector<sp::Match> rows(n);
        for (std::size_t i = 0U; i < n; ++i) {
            source[i] = static_cast<std::byte>(i % 2U);
            if (i >= 2U && n - i >= 4U && i % 3U != 0U)
                rows[i] = {2U, static_cast<std::uint16_t>((std::min)(n - i, 4U + i % 17U)), 0U, 0U};
        }
        const auto p = o::price(source);
        const auto brute = o::brute(source, rows, p.prefix);
        const auto solved = large::minimum(source, rows, ad);
        require(brute.score == solved.score && brute.raw == solved.raw && brute.phrases == solved.phrases &&
                p.work == solved.predictor);
    }
}
template <class F> void large_held(F&& f, std::size_t& refusals) {
    bool refused = false;
    try {
        f();
    } catch (const o::a::Refused&) {
        refused = true;
    }
    require(refused);
    ++refusals;
}
void large_directed() {
    const r::Admission ad{large::max_named, large::max_verify};
    const auto g = large::detail::geometry(65536U, ad);
    require(g.base == 131072U && g.height == 18U && g.named <= large::max_named && g.queries == 1310721U &&
            g.query_nodes == 47185956U && g.updates == 131073U && g.update_nodes == 2359314U);
    const auto key = large::detail::key(large::max_price, 65536U, 65536U, false);
    require(key == 26388428029952ULL && key != large::absent);
    const auto value = large::detail::unpack(key, 65536U, false);
    require(value.price == large::max_price && value.ordinal == 65536U);
    const auto tiny = large::detail::geometry(8U, ad);
    large::Work w{};
    large::detail::PackedTree earlier(tiny, false, w), later(tiny, true, w);
    require(earlier.query(0U, 8U) == large::absent && later.query(0U, 8U) == large::absent);
    earlier.put(3U, 7U);
    earlier.put(6U, 7U);
    later.put(3U, 7U);
    later.put(6U, 7U);
    require(large::detail::unpack(earlier.query(1U, 8U), 8U, false).ordinal == 3U &&
            large::detail::unpack(later.query(1U, 8U), 8U, true).ordinal == 6U);
    std::size_t refusals = 0U;
    large_held([&] { (void)large::detail::geometry(0U, ad); }, refusals);
    large_held([&] { (void)large::detail::geometry(65537U, ad); }, refusals);
    large_held([&] { (void)large::detail::geometry(65536U, r::Admission{g.named - 1U, ad.verify_bytes}); }, refusals);
    large_held([&] { (void)large::detail::geometry(8U, r::Admission{ad.named_bytes, ad.verify_bytes + 1U}); },
               refusals);
    const Bytes source{std::byte{1U}, std::byte{2U}, std::byte{3U}, std::byte{4U},
                       std::byte{5U}, std::byte{6U}, std::byte{7U}, std::byte{8U}};
    std::vector<sp::Match> rows(source.size());
    large_held([&] { (void)large::minimum(source, std::span<const sp::Match>{rows}.first(7U), ad); }, refusals);
    rows[0U] = {1U, 4U, 0U, 0U};
    large_held([&] { (void)large::minimum(source, rows, ad); }, refusals);
    rows[0U] = {};
    rows[1U] = {1U, 0U, 0U, 0U};
    large_held([&] { (void)large::minimum(source, rows, ad); }, refusals);
    rows[1U] = {1U, 3U, 0U, 0U};
    large_held([&] { (void)large::minimum(source, rows, ad); }, refusals);
    rows[1U] = {1U, 8U, 0U, 0U};
    large_held([&] { (void)large::minimum(source, rows, ad); }, refusals);
    rows[1U] = {1U, 4U, 0U, 0U};
    large_held([&] { (void)large::minimum(source, rows, r::Admission{ad.named_bytes, 3U}); }, refusals);
    large_held([&] { (void)large::minimum(source, rows, ad); }, refusals);
    large_held([&] { (void)large::detail::key(large::max_price + 1U, 1U, 8U, false); }, refusals);
    large_held([&] { (void)large::detail::key(1U, 9U, 8U, false); }, refusals);
    large_held([&] { (void)large::detail::unpack(large::absent, 8U, false); }, refusals);
    large_held([&] { (void)large::detail::unpack(9U, 8U, false); }, refusals);
    large_held([&] { (void)earlier.query(5U, 4U); }, refusals);
    large_held([&] { (void)later.query(0U, 9U); }, refusals);
    require(refusals == 17U);
}
void large_controls() {
    for (unsigned id = 1U; id <= 4U; ++id)
        large_case(id);
    large_generated();
    large_directed();
}
}  // namespace
int main() {
    try {
        controls();
        directed();
        large_controls();
        std::cout
            << "FLITZ_T21_R_SURROGATE_PLAN_LARGE_R1 kats=14 predictor=14 override=3 changed=2 proxy=4095 "
               "prior_directed=14 full_max=4 generated=12 large_directed=17 maxarrays=5177348 corpus=NO device=NO\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "private surrogate plan control failure\n";
        return 1;
    }
}
