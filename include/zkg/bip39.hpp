// bip39.hpp - The chain-agnostic master secret.
//
// ZK-Guardian protects 32 bytes of BIP-39 entropy, i.e. a standard 24-word
// recovery phrase. Every chain then derives its keys from the BIP-39 seed with
// its usual, standard path, so a recovered secret works in ANY BIP-39 wallet
// (Bitcoin, Ethereum, Solana and most others).
//
//   entropy (32 B, what guardians protect)
//     -> 24-word mnemonic (checksum = first 8 bits of SHA-256(entropy))
//     -> seed (64 B) = PBKDF2-HMAC-SHA512(mnemonic, "mnemonic" || passphrase, 2048)
//     -> per-chain derivation (BIP-32 secp256k1 / SLIP-10 ed25519)
#pragma once

#include "zkg/secure_bytes.hpp"

#include <span>
#include <stdexcept>
#include <string_view>

namespace zkg::bip39 {

class Bip39Error : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// 32 bytes of entropy -> 24 space-separated English words (UTF-8, in SecureBytes).
SecureBytes entropy_to_mnemonic(std::span<const std::uint8_t> entropy32);

// 24 words -> 32 bytes of entropy. Throws Bip39Error on an unknown word,
// wrong word count, or bad checksum.
SecureBytes mnemonic_to_entropy(std::span<const std::uint8_t> mnemonic_utf8);

// Mnemonic (+ optional passphrase) -> 64-byte BIP-39 seed.
// The mnemonic must already be normalized (lowercase ASCII words, single spaces);
// the passphrase is used as given (ASCII passphrases are NFKD-invariant).
SecureBytes mnemonic_to_seed(std::span<const std::uint8_t> mnemonic_utf8, std::string_view passphrase = "");

// Convenience: entropy -> seed, never materializing the phrase outside SecureBytes.
SecureBytes entropy_to_seed(std::span<const std::uint8_t> entropy32, std::string_view passphrase = "");

// Index of a word in the English list, or -1.
int word_index(std::string_view word);

// The English word at index 0..2047. Throws Bip39Error out of range.
std::string_view word_at(int index);

}  // namespace zkg::bip39
