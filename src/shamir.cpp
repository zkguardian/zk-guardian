#include "zkg/shamir.hpp"

#include <sodium.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace zkg::shamir {

std::uint8_t gf_add(std::uint8_t a, std::uint8_t b) noexcept {
    return static_cast<std::uint8_t>(a ^ b);
}

// Russian-peasant multiplication, reduced by 0x11B, constant-time.
std::uint8_t gf_mul(std::uint8_t a, std::uint8_t b) noexcept {
    std::uint8_t result = 0;
    std::uint8_t aa = a;
    std::uint8_t bb = b;
    for (int i = 0; i < 8; ++i) {
        // mask = 0xFF if lowest bit of bb is set, else 0x00
        const auto mask = static_cast<std::uint8_t>(-(bb & 1U));
        result = static_cast<std::uint8_t>(result ^ (aa & mask));
        // reduce if high bit of aa is set before shifting
        const auto carry = static_cast<std::uint8_t>(-((aa >> 7) & 1U));
        aa = static_cast<std::uint8_t>((aa << 1) ^ (0x1B & carry));
        bb = static_cast<std::uint8_t>(bb >> 1);
    }
    return result;
}

// a^254 == a^-1 in GF(2^8) (multiplicative group has order 255).
std::uint8_t gf_inv(std::uint8_t a) {
    if (a == 0) throw ShamirError("gf_inv: zero has no inverse");
    std::uint8_t result = 1;
    std::uint8_t base = a;
    unsigned exp = 254;
    while (exp != 0) {
        if (exp & 1U) result = gf_mul(result, base);  // exp is public, branch is fine
        base = gf_mul(base, base);
        exp >>= 1U;
    }
    return result;
}

namespace {

// Evaluates the polynomial with coefficients coeffs[0..t-1] at x (Horner).
std::uint8_t eval_poly(const std::uint8_t* coeffs, std::size_t t, std::uint8_t x) noexcept {
    std::uint8_t acc = 0;
    for (std::size_t k = t; k-- > 0;) {
        acc = gf_add(gf_mul(acc, x), coeffs[k]);
    }
    return acc;
}

void validate_shares(const std::vector<SecureBytes>& shares) {
    std::array<bool, 256> seen{};
    for (const auto& s : shares) {
        if (s.size() != kShareSize) {
            throw ShamirError("share has wrong length (expected 33 bytes)");
        }
        const std::uint8_t x = s[0];
        if (x == 0) throw ShamirError("share has x-coordinate 0");
        if (seen[x]) throw ShamirError("duplicate share x-coordinate " + std::to_string(x));
        seen[x] = true;
    }
}

}  // namespace

std::vector<SecureBytes> split(std::span<const std::uint8_t> secret,
                               std::uint8_t threshold, std::uint8_t share_count) {
    ensure_sodium();
    if (secret.size() != kSecretSize) throw ShamirError("secret must be exactly 32 bytes");
    if (threshold < 2) throw ShamirError("threshold must be at least 2");
    if (share_count < threshold) throw ShamirError("share_count must be >= threshold");
    // share_count <= 255 is guaranteed by the uint8_t type.

    std::vector<SecureBytes> shares;
    shares.reserve(share_count);
    for (unsigned i = 1; i <= share_count; ++i) {
        SecureBytes share(kShareSize);
        share[0] = static_cast<std::uint8_t>(i);
        shares.push_back(std::move(share));
    }

    // One polynomial per secret byte. coeffs[0] = secret byte, rest random.
    SecureBytes coeffs(threshold);
    for (std::size_t b = 0; b < kSecretSize; ++b) {
        coeffs[0] = secret[b];
        randombytes_buf(coeffs.data() + 1, static_cast<std::size_t>(threshold) - 1);
        for (auto& share : shares) {
            share[1 + b] = eval_poly(coeffs.data(), threshold, share[0]);
        }
    }
    coeffs.wipe();
    return shares;
}

SecureBytes interpolate_unchecked(const std::vector<SecureBytes>& shares) {
    validate_shares(shares);
    if (shares.empty()) throw ShamirError("no shares supplied");

    const std::size_t k = shares.size();

    // Lagrange basis at x = 0: L_i = prod_{j != i} x_j / (x_j - x_i).
    // In characteristic 2, subtraction is XOR.
    std::vector<std::uint8_t> basis(k);
    for (std::size_t i = 0; i < k; ++i) {
        std::uint8_t num = 1;
        std::uint8_t den = 1;
        const std::uint8_t xi = shares[i][0];
        for (std::size_t j = 0; j < k; ++j) {
            if (j == i) continue;
            const std::uint8_t xj = shares[j][0];
            num = gf_mul(num, xj);
            den = gf_mul(den, gf_add(xj, xi));
        }
        basis[i] = gf_mul(num, gf_inv(den));
    }

    SecureBytes secret(kSecretSize);
    for (std::size_t b = 0; b < kSecretSize; ++b) {
        std::uint8_t acc = 0;
        for (std::size_t i = 0; i < k; ++i) {
            acc = gf_add(acc, gf_mul(basis[i], shares[i][1 + b]));
        }
        secret[b] = acc;
    }
    return secret;
}

SecureBytes combine(const std::vector<SecureBytes>& shares, std::uint8_t threshold) {
    if (threshold < 2) throw ShamirError("threshold must be at least 2");
    if (shares.size() < threshold) {
        throw ShamirError("insufficient shares: have " + std::to_string(shares.size()) +
                          ", need " + std::to_string(threshold));
    }
    // Using exactly `threshold` shares is sufficient; extra shares are
    // validated but not needed for interpolation.
    validate_shares(shares);
    std::vector<SecureBytes> subset(shares.begin(), shares.begin() + threshold);
    return interpolate_unchecked(subset);
}

}  // namespace zkg::shamir
