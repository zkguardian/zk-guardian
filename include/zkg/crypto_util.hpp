// crypto_util.hpp - Hash and encoding primitives shared by the chain adapters.
//
// SHA-256, HMAC-SHA512 and PBKDF2 are built on libsodium. Keccak-256 (the
// original Keccak padding used by Ethereum, NOT NIST SHA3-256), Base58 and
// Bech32/Bech32m are implemented here because libsodium does not ship them.
#pragma once

#include "zkg/secure_bytes.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace zkg::cu {

using Bytes = std::vector<std::uint8_t>;

class EncodingError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// --- hashes -----------------------------------------------------------------
Bytes32 sha256(std::span<const std::uint8_t> data);
Bytes32 sha256d(std::span<const std::uint8_t> data);
// BIP-340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || data).
Bytes32 tagged_hash(std::string_view tag, std::span<const std::uint8_t> data);
// Ethereum Keccak-256.
Bytes32 keccak256(std::span<const std::uint8_t> data);

std::array<std::uint8_t, 64> hmac_sha512(std::span<const std::uint8_t> key,
                                         std::span<const std::uint8_t> data);
// PBKDF2-HMAC-SHA512 (RFC 8018), output length = out.size().
void pbkdf2_hmac_sha512(std::span<const std::uint8_t> password, std::span<const std::uint8_t> salt,
                        std::uint32_t iterations, std::span<std::uint8_t> out);

// --- hex ----------------------------------------------------------------------
Bytes from_hex(std::string_view hex);  // throws EncodingError
std::string hex(std::span<const std::uint8_t> data);  // public data only

// --- Base58 (Bitcoin alphabet, used by Solana) -----------------------------------
std::string base58_encode(std::span<const std::uint8_t> data);
Bytes base58_decode(std::string_view text);  // throws EncodingError

// --- Bech32 / Bech32m segwit addresses (BIP-173 / BIP-350) ------------------------
std::string segwit_address_encode(std::string_view hrp, int witness_version,
                                  std::span<const std::uint8_t> program);
struct SegwitAddress {
    int witness_version = -1;
    Bytes program;
};
// Decodes and validates checksum variant (bech32 for v0, bech32m for v1+).
std::optional<SegwitAddress> segwit_address_decode(std::string_view expected_hrp, std::string_view addr);

// --- little helpers ------------------------------------------------------------------
inline std::span<const std::uint8_t> as_bytes(std::string_view s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}
void put_le32(Bytes& out, std::uint32_t v);
void put_le64(Bytes& out, std::uint64_t v);
void put_varint(Bytes& out, std::uint64_t v);  // Bitcoin CompactSize

}  // namespace zkg::cu
