// shamir.hpp - Shamir's Secret Sharing over GF(2^8), byte-wise.
//
// Field: GF(2^8) with the AES reduction polynomial 0x11B
//        (x^8 + x^4 + x^3 + x + 1). Addition is XOR.
// Share encoding (33 bytes): [x (1..255)] [y_0 .. y_31]
//
// Each of the 32 secret bytes gets its own random polynomial of degree t-1
// whose constant term is the secret byte. Share i holds f(x_i) for every
// byte. Reconstruction runs Lagrange interpolation at x = 0, which is fully
// deterministic: the same t shares always give the same 32 bytes.
//
// All field arithmetic is branch-free with respect to secret data (no lookup
// tables indexed by secrets) to limit cache-timing leakage.
#pragma once

#include "zkg/secure_bytes.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

namespace zkg::shamir {

inline constexpr std::size_t kSecretSize = 32;
inline constexpr std::size_t kShareSize = 1 + kSecretSize;  // 33

class ShamirError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// GF(2^8) primitives (exposed for testing).
std::uint8_t gf_add(std::uint8_t a, std::uint8_t b) noexcept;
std::uint8_t gf_mul(std::uint8_t a, std::uint8_t b) noexcept;
std::uint8_t gf_inv(std::uint8_t a);  // throws on a == 0

// Splits a 32-byte secret into n shares (x = 1..n), any t of which recover it.
// Requirements: 2 <= t <= n <= 255, secret.size() == 32.
std::vector<SecureBytes> split(std::span<const std::uint8_t> secret,
                               std::uint8_t threshold, std::uint8_t share_count);

// Reconstructs the secret from at least `threshold` shares.
// Throws ShamirError if fewer than `threshold` shares are given, if any share
// is malformed, has x == 0, or repeats an x-coordinate.
// Note: Shamir by itself cannot detect a corrupted/malicious share; it will
// just produce a different value. Pair with a commitment to the secret
// (see Part 3) when that matters.
SecureBytes combine(const std::vector<SecureBytes>& shares, std::uint8_t threshold);

// Raw Lagrange interpolation over whatever shares are supplied, with no
// threshold check. Exists so tests can show that t-1 shares give a wrong
// value. Production code should call combine().
SecureBytes interpolate_unchecked(const std::vector<SecureBytes>& shares);

}  // namespace zkg::shamir
