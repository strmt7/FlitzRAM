#pragma once

// Original Windows stock CNG incremental SHA-256 provider binding. Existing
// A6 engineering already uses stock BCrypt SHA-256; this incremental path
// still requires its own separate genuine native known-answer qualification.
// No imported crypto implementation, FIPS validation, authentication or
// platform/commercial-rights assertion. Link stock bcrypt explicitly.
#if !defined(_WIN32)
#error The CNG ingest provider requires stock Windows user-mode CNG.
#endif
#include "owned_adaptive_ingest.hpp"
#include <windows.h>
#include <bcrypt.h>

#include <atomic>
#include <cstddef>
#include <limits>

namespace flitzram::experimental::adaptive_page {
class CngArenaSha256 final {
public:
    // The provider-reported object request is capped before creation.
    // CNG allocates its hash object internally (NULL, zero); the caller
    // provides no backing buffer whose lifetime could end on an uncertain
    // destruction. Hidden provider allocation/overhead is not a named or
    // physical peak guarantee. The enclosing builder charges this cap.
    static constexpr std::size_t maximum_named_extra_bytes = 4096U;

    CngArenaSha256() = default;
    CngArenaSha256(const CngArenaSha256&) = delete;
    CngArenaSha256& operator=(const CngArenaSha256&) = delete;
    CngArenaSha256(CngArenaSha256&&) = delete;
    CngArenaSha256& operator=(CngArenaSha256&&) = delete;
    ~CngArenaSha256() noexcept {
        if (!retire_attempted_ && begun_) (void)retire();
    }

    [[nodiscard]] bool begin(std::size_t expected) noexcept {
        if (begun_ || retire_attempted_ || expected > AnchoredAdaptiveArena::max_bytes ||
            retirement_hold_.load(std::memory_order_acquire))
            return false;
        begun_ = true;
        expected_ = expected;
        ULONG object{}, hash_length{}, returned{};
        // Exact algorithm pseudo handle; no provider search, external
        // dynamic loader or user-supplied algorithm identifier.
        if (::BCryptGetProperty(BCRYPT_SHA256_ALG_HANDLE,BCRYPT_OBJECT_LENGTH,
                reinterpret_cast<PUCHAR>(&object),static_cast<ULONG>(sizeof(object)),
                &returned,0U) != 0 || returned != sizeof(object) ||
            object == 0U || object > maximum_named_extra_bytes)
            return false;
        returned = 0U;
        if (::BCryptGetProperty(BCRYPT_SHA256_ALG_HANDLE,BCRYPT_HASH_LENGTH,
                reinterpret_cast<PUCHAR>(&hash_length),static_cast<ULONG>(sizeof(hash_length)),
                &returned,0U) != 0 || returned != sizeof(hash_length) ||
            hash_length != ArenaIngestDigest{}.size())
            return false;
        declared_bytes_ = static_cast<std::size_t>(object);
        BCRYPT_HASH_HANDLE fresh{};
        const auto status = ::BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE,&fresh,
            nullptr,0U,nullptr,0U,0U);
        if (status != 0 || fresh == nullptr) {
            // An output on a failed acquisition is not a confirmed own
            // handle. A malformed successful null output is equally
            // uncertain. Never attempt destruction of such an output;
            // block later serialized admissions and report unknown
            // retirement to the enclosing one-shot transaction.
            if (fresh != nullptr || status == 0) {
                retire_attempted_ = true;
                retired_ = false;
                retirement_hold_.store(true,std::memory_order_release);
            }
            return false;
        }
        hash_ = fresh;
        ready_ = true;
        return true;
    }

    [[nodiscard]] std::size_t named_extra_bytes() const noexcept { return declared_bytes_; }

    [[nodiscard]] bool update(View source) noexcept {
        if (!begun_ || !ready_ || finished_ || retire_attempted_ || hash_ == nullptr ||
            processed_ > expected_ || source.size() > expected_ - processed_ ||
            source.size() > (std::numeric_limits<ULONG>::max)())
            return false;
        if (source.empty()) return true;
        // BCryptHashData's documented input buffer is read-only despite
        // the historical non-const PUCHAR API parameter.
        if (::BCryptHashData(hash_,const_cast<Octet*>(source.data()),
                            static_cast<ULONG>(source.size()),0U) != 0) {
            ready_ = false; // no retry on a provider failure
            return false;
        }
        processed_ += source.size();
        return true;
    }

    [[nodiscard]] bool finish(ArenaIngestDigest& result) noexcept {
        if (!begun_ || !ready_ || finished_ || retire_attempted_ || hash_ == nullptr ||
            processed_ != expected_) return false;
        finished_ = true; // one finish attempt, never reuse the hash object
        ready_ = false;
        ArenaIngestDigest observed{};
        if (::BCryptFinishHash(hash_,observed.data(),static_cast<ULONG>(observed.size()),0U) != 0)
            return false;
        result = observed;
        return true;
    }

    // Only the ordinary destroy of this exact own handle. An uncertain
    // result is sticky: no repeat destroy and no subsequent provider begin
    // in this linked image. No external caller-owned hash-object buffer can
    // be released early; CNG's own resource retirement is not claimed.
    [[nodiscard]] bool retire() noexcept {
        if (retire_attempted_) return retired_;
        retire_attempted_ = true;
        ready_ = false;
        if (hash_ == nullptr) return retired_ = true;
        const auto current = hash_;
        hash_ = nullptr;
        retired_ = ::BCryptDestroyHash(current) == 0;
        if (!retired_) retirement_hold_.store(true,std::memory_order_release);
        return retired_;
    }

private:
    inline static std::atomic<bool> retirement_hold_{false};
    BCRYPT_HASH_HANDLE hash_{};
    std::size_t expected_{}, processed_{}, declared_bytes_{};
    bool begun_{}, ready_{}, finished_{}, retire_attempted_{}, retired_{};
};

// All native admissions must obey the serialized linked-image contract;
// the shared hold is not a concurrent begin/destroy synchronization primitive.
// The exact Windows production-candidate provider is fixed by this alias.
// No input or runtime callback can choose another provider. Native linkage,
// CNG known-answer behavior and product deployment rights remain separate.
using FreshArenaIngest = BasicFreshArenaIngest<CngArenaSha256>;
} // namespace flitzram::experimental::adaptive_page
