// Original research-only Windows CNG known-answer witness. No product key
// handling or nonce-generation interface, encryption default, file I/O, or
// user data. The fixed public vectors intentionally exercise the provider.
#ifndef _WIN32
#error This witness requires Windows CNG.
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using Bytes = std::vector<UCHAR>;
using KeyBytes = std::array<UCHAR, 32U>;
using Nonce = std::array<UCHAR, 12U>;
using Tag = std::array<UCHAR, 16U>;
constexpr auto kAuthMismatch = std::uint32_t{0xC000A002U};
constexpr auto kMaxFixture = std::size_t{64U * 1024U};

void require(bool ok) {
    if (!ok)
        throw std::runtime_error("CNG AES-GCM known-answer witness refused");
}
void require_success(NTSTATUS status) {
    require(status == 0);
}

class Algorithm final {
  public:
    Algorithm() = default;
    Algorithm(const Algorithm&) = delete;
    Algorithm& operator=(const Algorithm&) = delete;
    ~Algorithm() {
        if (handle_ != nullptr)
            (void)BCryptCloseAlgorithmProvider(handle_, 0U);
    }
    void open() {
        require(handle_ == nullptr);
        const auto status = BCryptOpenAlgorithmProvider(&handle_, BCRYPT_AES_ALGORITHM, MS_PRIMITIVE_PROVIDER, 0U);
        if (status != 0)
            handle_ = nullptr;  // never use an unconfirmed acquisition output
        require_success(status);
        require(handle_ != nullptr);
        wchar_t chain[] = BCRYPT_CHAIN_MODE_GCM;
        require_success(BCryptSetProperty(handle_, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(chain),
                                          static_cast<ULONG>(sizeof(chain)), 0U));
        BCRYPT_AUTH_TAG_LENGTHS_STRUCT lengths{};
        ULONG received = 0;
        require_success(BCryptGetProperty(handle_, BCRYPT_AUTH_TAG_LENGTH, reinterpret_cast<PUCHAR>(&lengths),
                                          static_cast<ULONG>(sizeof(lengths)), &received, 0U));
        require(received == sizeof(lengths) && lengths.dwMinLength <= 16U && lengths.dwMaxLength == 16U);
        require(lengths.dwIncrement != 0U ? (16U - lengths.dwMinLength) % lengths.dwIncrement == 0U
                                         : lengths.dwMinLength == 16U);
        ULONG object_request = 0U;
        received = 0U;
        require_success(BCryptGetProperty(handle_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_request),
                                          static_cast<ULONG>(sizeof(object_request)), &received, 0U));
        require(received == sizeof(object_request) && object_request > 0U && object_request <= kMaxFixture);
        BCRYPT_KEY_LENGTHS_STRUCT keys{};
        received = 0U;
        require_success(BCryptGetProperty(handle_, BCRYPT_KEY_LENGTHS, reinterpret_cast<PUCHAR>(&keys),
                                          static_cast<ULONG>(sizeof(keys)), &received, 0U));
        require(received == sizeof(keys) && keys.dwMinLength <= 256U && keys.dwMaxLength >= 256U);
        require(keys.dwIncrement != 0U ? (256U - keys.dwMinLength) % keys.dwIncrement == 0U
                                      : keys.dwMinLength == 256U);
    }
    [[nodiscard]] BCRYPT_ALG_HANDLE get() const noexcept { return handle_; }
    void retire() {
        require(handle_ != nullptr);
        const auto held = handle_;
        handle_ = nullptr;  // never retry an uncertain explicit retirement
        require_success(BCryptCloseAlgorithmProvider(held, 0U));
    }
    void abandon() noexcept { handle_ = nullptr; }
  private:
    BCRYPT_ALG_HANDLE handle_{};
};

class Key final {
  public:
    Key() = default;
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
    ~Key() {
        if (handle_ != nullptr && BCryptDestroyKey(handle_) != 0 && owner_ != nullptr)
            owner_->abandon();  // no provider close after uncertain key retirement
    }
    void open(Algorithm& algorithm, const KeyBytes& input) {
        require(handle_ == nullptr && owner_ == nullptr && algorithm.get() != nullptr);
        owner_ = &algorithm;
        auto secret = input;
        const auto status = BCryptGenerateSymmetricKey(algorithm.get(), &handle_, nullptr, 0U, secret.data(),
                                                        static_cast<ULONG>(secret.size()), 0U);
        SecureZeroMemory(secret.data(), secret.size());
        if (status != 0 && handle_ != nullptr) {
            // A non-null output on failed acquisition has unknown provenance.
            // Do not retry or use it, and do not close its provider.
            handle_ = nullptr;
            owner_->abandon();
        }
        require_success(status);
        require(handle_ != nullptr);
        ULONG bits = 0U, received = 0U;
        require_success(BCryptGetProperty(handle_, BCRYPT_KEY_LENGTH, reinterpret_cast<PUCHAR>(&bits),
                                          static_cast<ULONG>(sizeof(bits)), &received, 0U));
        require(received == sizeof(bits) && bits == 256U);
    }
    [[nodiscard]] BCRYPT_KEY_HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] bool retire() {
        require(handle_ != nullptr && owner_ != nullptr);
        const auto held = handle_;
        handle_ = nullptr;  // do not retry an uncertain explicit retirement
        const bool ok = BCryptDestroyKey(held) == 0;
        if (!ok)
            owner_->abandon();
        owner_ = nullptr;
        return ok;
    }
  private:
    Algorithm* owner_{};
    BCRYPT_KEY_HANDLE handle_{};
};

class PrivateBytes final {
  public:
    explicit PrivateBytes(std::size_t length) : value(length) {}
    explicit PrivateBytes(std::span<const UCHAR> input) : value(input.size()) {
        if (!input.empty())
            std::copy(input.begin(), input.end(), value.begin());
    }
    PrivateBytes(const PrivateBytes&) = delete;
    PrivateBytes& operator=(const PrivateBytes&) = delete;
    ~PrivateBytes() {
        if (!value.empty())
            SecureZeroMemory(value.data(), value.size());
    }
    PUCHAR pointer() noexcept { return value.empty() ? nullptr : value.data(); }
    Bytes value;
};

ULONG size32(std::size_t size) {
    require(size <= kMaxFixture);
    return static_cast<ULONG>(size);
}

UCHAR nibble(char c) {
    if (c >= '0' && c <= '9')
        return static_cast<UCHAR>(c - '0');
    if (c >= 'a' && c <= 'f')
        return static_cast<UCHAR>(c - 'a' + 10);
    throw std::runtime_error("invalid public vector encoding");
}

Bytes hex(std::string_view text) {
    require(text.size() % 2U == 0U && text.size() <= 2U * kMaxFixture);
    Bytes out;
    out.reserve(text.size() / 2U);
    for (std::size_t i = 0; i < text.size(); i += 2U)
        out.push_back(static_cast<UCHAR>((static_cast<unsigned>(nibble(text[i])) << 4U) | nibble(text[i + 1U])));
    return out;
}

template <std::size_t N> std::array<UCHAR, N> fixed(std::string_view value) {
    const auto decoded = hex(value);
    require(decoded.size() == N);
    std::array<UCHAR, N> result{};
    std::copy(decoded.begin(), decoded.end(), result.begin());
    return result;
}

struct Vector {
    KeyBytes key;
    Nonce nonce;
    Bytes plaintext;
    Bytes aad;
    Bytes ciphertext;
    Tag tag;
};

// Returns only exact authenticated outputs on success. A tampered or failed
// result does not copy any bytes into the caller's independent output. No
// attempt to decrypt in-place. The private candidate is zeroed on every exit.
// This is a fixed public-vector test function, not a shipping API.
enum class Outcome { accepted, auth_mismatch, other_failure };
Outcome exercise(const Vector& vector, bool encrypt, std::span<UCHAR> out, Tag& observed) {
    const auto& input = encrypt ? vector.plaintext : vector.ciphertext;
    require(input.size() == out.size() && input.size() <= kMaxFixture && vector.aad.size() <= kMaxFixture);
    PrivateBytes in{std::span<const UCHAR>(input)};
    PrivateBytes aad{std::span<const UCHAR>(vector.aad)};
    PrivateBytes candidate(input.size());
    auto nonce = vector.nonce;
    Tag tag = encrypt ? Tag{} : vector.tag;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth{};
    BCRYPT_INIT_AUTH_MODE_INFO(auth);
    auth.pbNonce = nonce.data();
    auth.cbNonce = static_cast<ULONG>(nonce.size());
    auth.pbAuthData = aad.pointer();
    auth.cbAuthData = size32(aad.value.size());
    auth.pbTag = tag.data();
    auth.cbTag = static_cast<ULONG>(tag.size());
    ULONG result = 0U;
    Algorithm algorithm;
    algorithm.open();
    Key key;
    key.open(algorithm, vector.key);
    const auto operation = encrypt ? BCryptEncrypt : BCryptDecrypt;
    const auto status = operation(key.get(), in.pointer(), size32(in.value.size()), &auth, nullptr, 0U,
                                  candidate.pointer(), size32(candidate.value.size()), &result, 0U);
    if (!key.retire()) {
        // Unknown key retirement: do not touch the provider again or publish
        // output. This isolated witness process will exit on the refusal.
        require(false);
    }
    algorithm.retire();
    if (status != 0) {
        return !encrypt && static_cast<std::uint32_t>(status) == kAuthMismatch ? Outcome::auth_mismatch
                                                                              : Outcome::other_failure;
    }
    require(result == input.size());
    std::copy(candidate.value.begin(), candidate.value.end(), out.begin());
    if (encrypt)
        observed = tag;
    return Outcome::accepted;
}

void control(const Vector& vector) {
    Tag observed{};
    Bytes encrypted(vector.plaintext.size(), 0xA5U);
    require(exercise(vector, true, encrypted, observed) == Outcome::accepted && encrypted == vector.ciphertext &&
            observed == vector.tag);
    Bytes decoded(vector.ciphertext.size(), 0x5AU);
    require(exercise(vector, false, decoded, observed) == Outcome::accepted && decoded == vector.plaintext);
}

void negative(const Vector& altered) {
    Bytes output(altered.ciphertext.size(), 0x5AU);
    const auto before = output;
    Tag untouched{};
    untouched.fill(0xB7U);
    const auto tag_before = untouched;
    require(exercise(altered, false, output, untouched) == Outcome::auth_mismatch && output == before &&
            untouched == tag_before);
}
}  // namespace

int main() {
    try {
        // Original GCM submission to NIST, Appendix B AES-256 cases 13, 14,
        // 16. These are public mathematical test values, not secret keys or a
        // nonce policy. Verified from the original author document, not copied
        // implementation code. Known-answer reuse is confined to this witness.
        const Vector empty{{}, {}, {}, {}, {}, fixed<16U>("530f8afbc74536b9a963b4f1c4cb738b")};
        const Vector zero{{}, {}, Bytes(16U, 0U), {}, hex("cea7403d4d606b6e074ec5d3baf39d18"),
                          fixed<16U>("d0d1c8a799996bf0265b98b5d48ab919")};
        const Vector aad{
            fixed<32U>("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"),
            fixed<12U>("cafebabefacedbaddecaf888"),
            hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"),
            hex("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
            hex("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"),
            fixed<16U>("76fc6ece0f4e1768cddf8853bb2d551b")};
        control(empty);
        control(zero);
        control(aad);
        std::size_t rejected = 0U;
        auto altered = empty;
        altered.tag[0] ^= 1U;
        negative(altered);
        ++rejected;
        altered = aad;
        altered.tag[0] ^= 1U;
        negative(altered);
        ++rejected;
        altered = aad;
        altered.ciphertext.back() ^= 1U;
        negative(altered);
        ++rejected;
        altered = aad;
        altered.aad.front() ^= 1U;
        negative(altered);
        ++rejected;
        altered = aad;
        altered.nonce.back() ^= 1U;
        negative(altered);
        ++rejected;
        altered = aad;
        altered.key[0] ^= 1U;
        negative(altered);
        ++rejected;
        require(rejected == 6U);
        std::printf("FLITZ_CNG_AES256_GCM_KAT vectors=3 exact_encrypt=3 exact_decrypt=3 refusals=6 "
                    "unpublished_on_failure=YES user_data=NO FIPS_VALIDATION=NO shipping=NO\n");
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }
    return 0;
}
