#pragma once

// Preregistered authored pages only; no model, held-out source, user data,
// external corpus or result-dependent fixture selection.
#include "lane_lag_page.hpp"

#include <cstddef>
#include <cstdint>
#include <stdexcept>

namespace lane_lag_samples {

namespace lp = flitzram::experimental::lane_lag_page;
using lp::Octet;
using lp::Page;

inline constexpr unsigned sample_count = 12U;

[[nodiscard]] constexpr Octet octet(std::uint64_t value) noexcept {
    return static_cast<Octet>(value & 255U);
}

[[nodiscard]] constexpr std::uint32_t step(std::uint32_t state) noexcept {
    state ^= state << 13U;
    state ^= state >> 17U;
    state ^= state << 5U;
    return state;
}

[[nodiscard]] inline Page make(unsigned ordinal) {
    Page page{};
    if (ordinal == 1U)
        return page;
    if (ordinal == 2U) {
        page.fill(255U);
        return page;
    }
    if (ordinal == 3U) {
        std::uint32_t state = 0x6e624eb7U;
        for (auto& value : page) {
            state = step(state);
            value = octet(state);
        }
        return page;
    }
    if (ordinal == 4U) {
        for (std::size_t i = 0; i < page.size(); ++i)
            page[i] = octet(i);
        return page;
    }
    if (ordinal == 5U || ordinal == 6U) {
        for (std::size_t r = 0; r < page.size() / 2U; ++r) {
            const auto row = static_cast<std::uint64_t>(r);
            const auto value = (ordinal == 5U ? 257U * row + 0xffU : 29U * row * row + 7U * row + 0xff80U) & 65535U;
            page[r * 2U] = octet(value);
            page[r * 2U + 1U] = octet(value >> 8U);
        }
        return page;
    }
    if (ordinal == 7U) {
        for (std::size_t r = 0; r < page.size() / 4U; ++r) {
            page[4U * r] = octet(r);
            page[4U * r + 1U] = octet(r / 4U);
            page[4U * r + 2U] = octet(255U - (r & 255U));
            page[4U * r + 3U] = 0x5aU;
        }
        return page;
    }
    if (ordinal == 8U) {
        for (std::size_t r = 0; r < page.size() / 4U; ++r) {
            for (std::size_t j = 0; j < 4U; ++j) {
                unsigned value = 0U;
                if (r < 4U) {
                    value = static_cast<unsigned>(17U * j + 13U * r + 53U);
                } else if (j % 2U == 0U) {
                    value = page[(r - 2U) * 4U + j] ^ static_cast<unsigned>(r % 3U);
                } else {
                    value = page[(r - 4U) * 4U + j] + static_cast<unsigned>(r % 3U);
                }
                page[4U * r + j] = octet(value);
            }
        }
        return page;
    }
    if (ordinal == 9U) {
        for (std::size_t r = 0; r < page.size() / 8U; ++r) {
            for (std::size_t j = 0; j < 8U; ++j) {
                std::size_t value = 0U;
                if (r < 8U)
                    value = 11U * j + 19U * r;
                else if (r % 32U == 0U)
                    value = r + j;
                else
                    value = page[(r - 8U) * 8U + j] + j;
                page[8U * r + j] = octet(value);
            }
        }
        return page;
    }
    if (ordinal == 10U) {
        for (std::size_t r = 0; r < page.size() / 8U; ++r) {
            for (std::size_t j = 0; j < 8U; ++j) {
                auto value = octet(r * j + 23U * j + (r >> 3U));
                if (j % 2U == 1U && r % 16U == 7U)
                    value = octet(value ^ 0x80U);
                page[8U * r + j] = value;
            }
        }
        return page;
    }
    if (ordinal == 11U) {
        for (std::size_t i = 0; i < page.size(); ++i)
            page[i] = octet(19U * (i % 17U) + 5U);
        return page;
    }
    if (ordinal == 12U) {
        std::uint32_t state = 0xa8c93f27U;
        for (std::size_t i = 0; i < page.size(); ++i) {
            if (i % 512U < 384U) {
                page[i] = (i / 512U) % 2U == 0U ? 0U : 255U;
            } else {
                state = step(state);
                page[i] = octet(state);
            }
        }
        return page;
    }
    throw std::invalid_argument("bounded authored fixture ordinal");
}

}  // namespace lane_lag_samples
