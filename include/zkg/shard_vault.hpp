// shard_vault.hpp - Authenticated sealing of 33-byte Shamir shares.
//
// Cipher : XChaCha20-Poly1305 (IETF), 24-byte random nonce, 16-byte tag.
// Key    : 32-byte guardian-specific storage key or session transport key.
// AAD    : canonical, length-prefixed encoding of
//          ("zk-guardian:shard:v1", account_id, guardian_id, share_index, epoch)
//          so a ciphertext cannot be replayed under another account, guardian,
//          share slot, or epoch without failing authentication.
#pragma once

#include "zkg/secure_bytes.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace zkg::vault {

inline constexpr std::size_t kKeySize = 32;     // crypto_aead_xchacha20poly1305_ietf_KEYBYTES
inline constexpr std::size_t kNonceSize = 24;   // crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
inline constexpr std::size_t kTagSize = 16;     // crypto_aead_xchacha20poly1305_ietf_ABYTES
inline constexpr std::size_t kMaxIdLength = 255;

class VaultError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct ShardMetadata {
    std::string account_id;
    std::string guardian_id;
    std::uint8_t share_index = 0;  // must equal the share's x-coordinate (1..255)
    std::uint64_t epoch = 0;       // bump on every re-sharing / rotation
};

struct SealedShard {
    ShardMetadata meta;
    std::array<std::uint8_t, kNonceSize> nonce{};
    std::vector<std::uint8_t> ciphertext;  // 33-byte share + 16-byte tag = 49 bytes
};

// Canonical AAD bytes for the metadata (exposed for tests / wire protocol).
std::vector<std::uint8_t> encode_aad(const ShardMetadata& meta);

// Generates a fresh random 32-byte key.
SecureBytes generate_key();

// Encrypts a 33-byte share. Throws VaultError on bad input.
SealedShard seal(std::span<const std::uint8_t> share, std::span<const std::uint8_t> key,
                 const ShardMetadata& meta);

// Decrypts and authenticates. Returns std::nullopt on ANY authentication
// failure (tampered ciphertext, nonce, tag, or metadata; wrong key) or if the
// decrypted x-coordinate does not match meta.share_index.
std::optional<SecureBytes> unseal(const SealedShard& sealed, std::span<const std::uint8_t> key);

}  // namespace zkg::vault
