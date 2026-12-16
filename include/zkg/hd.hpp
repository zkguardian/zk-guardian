// hd.hpp - Hierarchical deterministic key derivation from a BIP-39 seed.
//
//   BIP-32  (secp256k1): Bitcoin (BIP-86 taproot), Ethereum (BIP-44), and any
//                        other secp256k1 chain.
//   SLIP-10 (ed25519):   Solana and other ed25519 chains (hardened steps only).
#pragma once

#include "zkg/secure_bytes.hpp"

#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace zkg::hd {

inline constexpr std::uint32_t kHardened = 0x80000000U;

class HdError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct ExtendedKey {
    SecureBytes key;       // 32-byte private key (secp256k1 scalar or ed25519 seed)
    Bytes32 chain_code{};  // public-ish, but kept with the key
};

// "m/86'/1'/0'/0/5" -> {86|H, 1|H, 0|H, 0, 5}. Accepts ' or h for hardened.
std::vector<std::uint32_t> parse_path(std::string_view path);

// BIP-32 over secp256k1.
ExtendedKey bip32_master(std::span<const std::uint8_t> seed);
ExtendedKey bip32_derive(const ExtendedKey& parent, std::uint32_t index);
ExtendedKey bip32_derive_path(std::span<const std::uint8_t> seed, std::string_view path);
// 33-byte compressed public key for a secp256k1 private key.
std::array<std::uint8_t, 33> secp_pubkey_compressed(std::span<const std::uint8_t> seckey32);
// 65-byte uncompressed public key (0x04 || X || Y).
std::array<std::uint8_t, 65> secp_pubkey_uncompressed(std::span<const std::uint8_t> seckey32);

// SLIP-10 over ed25519 (every index must be hardened).
ExtendedKey slip10_ed25519_derive_path(std::span<const std::uint8_t> seed, std::string_view path);

}  // namespace zkg::hd
