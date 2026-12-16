// passphrase.hpp - recovery passphrase identity.
//
// The owner's identity secret (the 32-byte "attestation" a) is derived from a
// memorized recovery passphrase with Argon2id, so an owner who loses every
// device can still prove they are the enrolled owner:
//
//   a = Argon2id(password = "zk-guardian:passphrase:v1" || 0x00 || normalize(P),
//                salt = kdf_salt[16], opslimit, memlimit, 32 bytes)
//
// The identity scalar, commitment and proofs then work exactly as before
// (zk_dleq.hpp), with a and the 32-byte user salt.
//
// Guardians store and serve the public KDF parameters (kdf_salt, opslimit,
// memlimit, user salt) so a brand-new device needs only the account id and the
// passphrase. A guardian, or anyone who steals a guardian's data, can try
// passphrase guesses offline against the commitment, so the passphrase must be
// strong: the generator below gives 6 BIP-39 words (66 bits), and each guess
// costs a 64 MiB Argon2id evaluation.
#pragma once

#include "zkg/secure_bytes.hpp"

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace zkg::passphrase {

inline constexpr std::size_t kKdfSaltSize = 16;
inline constexpr std::uint32_t kDefaultOpsLimit = 3;
inline constexpr std::uint32_t kDefaultMemLimitKiB = 64U * 1024U;  // 64 MiB
inline constexpr std::uint32_t kMinOpsLimit = 3;
inline constexpr std::uint32_t kMaxOpsLimit = 10;
inline constexpr std::uint32_t kMinMemLimitKiB = 64U * 1024U;
inline constexpr std::uint32_t kMaxMemLimitKiB = 1024U * 1024U;  // 1 GiB
inline constexpr std::size_t kGeneratedWords = 6;

// Public per-account parameters, stored by every guardian.
struct IdentityParams {
    std::array<std::uint8_t, kKdfSaltSize> kdf_salt{};
    std::uint32_t ops_limit = kDefaultOpsLimit;
    std::uint32_t mem_limit_kib = kDefaultMemLimitKiB;
    std::array<std::uint8_t, 32> user_salt{};

    bool operator==(const IdentityParams&) const = default;
};

class PassphraseError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Fresh random parameters for a new enrollment.
IdentityParams new_params();

// Trim, lowercase ASCII letters, collapse runs of whitespace to one space.
// Rejects anything but printable ASCII, and an empty result.
std::string normalize(std::string_view passphrase);

// 6 random words from the BIP-39 English list, space-separated (66 bits).
std::string generate(std::size_t words = kGeneratedWords);

// Rough strength gate for passphrases a person chooses themselves: at least 6
// words that are all on the BIP-39 list, or at least 24 characters with 4+ words.
bool strong_enough(std::string_view normalized);

// a = Argon2id(...) as above. Refuses parameters outside the allowed bounds
// (so a guardian cannot talk a device into a cheap or an absurd KDF).
SecureBytes derive_attestation(std::string_view passphrase, const IdentityParams& params);

}  // namespace zkg::passphrase
