#include "zkg/shard_vault.hpp"

#include "zkg/shamir.hpp"

#include <sodium.h>

#include <cstdint>
#include <string_view>

namespace zkg::vault {

static_assert(kKeySize == crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
static_assert(kNonceSize == crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
static_assert(kTagSize == crypto_aead_xchacha20poly1305_ietf_ABYTES);

namespace {

constexpr std::string_view kAadDomain = "zk-guardian:shard:v1";

void put_u32_be(std::vector<std::uint8_t>& out, std::uint32_t v) {
    for (int shift = 24; shift >= 0; shift -= 8) {
        out.push_back(static_cast<std::uint8_t>((v >> shift) & 0xFFU));
    }
}

void put_u64_be(std::vector<std::uint8_t>& out, std::uint64_t v) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<std::uint8_t>((v >> shift) & 0xFFU));
    }
}

void put_lp_string(std::vector<std::uint8_t>& out, std::string_view s) {
    put_u32_be(out, static_cast<std::uint32_t>(s.size()));
    out.insert(out.end(), s.begin(), s.end());
}

void validate_meta(const ShardMetadata& meta) {
    if (meta.account_id.empty() || meta.account_id.size() > kMaxIdLength) {
        throw VaultError("account_id must be 1..255 bytes");
    }
    if (meta.guardian_id.empty() || meta.guardian_id.size() > kMaxIdLength) {
        throw VaultError("guardian_id must be 1..255 bytes");
    }
    if (meta.share_index == 0) throw VaultError("share_index must be 1..255");
}

}  // namespace

std::vector<std::uint8_t> encode_aad(const ShardMetadata& meta) {
    validate_meta(meta);
    std::vector<std::uint8_t> aad;
    aad.reserve(4 + kAadDomain.size() + 8 + meta.account_id.size() + meta.guardian_id.size() + 1 + 8);
    put_lp_string(aad, kAadDomain);
    put_lp_string(aad, meta.account_id);
    put_lp_string(aad, meta.guardian_id);
    aad.push_back(meta.share_index);
    put_u64_be(aad, meta.epoch);
    return aad;
}

SecureBytes generate_key() {
    ensure_sodium();
    SecureBytes key(kKeySize);
    crypto_aead_xchacha20poly1305_ietf_keygen(key.data());
    return key;
}

SealedShard seal(std::span<const std::uint8_t> share, std::span<const std::uint8_t> key,
                 const ShardMetadata& meta) {
    ensure_sodium();
    if (share.size() != shamir::kShareSize) throw VaultError("share must be 33 bytes");
    if (key.size() != kKeySize) throw VaultError("key must be 32 bytes");
    if (share[0] != meta.share_index) {
        throw VaultError("share x-coordinate does not match metadata share_index");
    }
    const auto aad = encode_aad(meta);

    SealedShard out;
    out.meta = meta;
    randombytes_buf(out.nonce.data(), out.nonce.size());
    out.ciphertext.resize(share.size() + kTagSize);

    unsigned long long clen = 0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            out.ciphertext.data(), &clen, share.data(), share.size(), aad.data(), aad.size(),
            nullptr, out.nonce.data(), key.data()) != 0) {
        throw VaultError("encryption failed");
    }
    out.ciphertext.resize(static_cast<std::size_t>(clen));
    return out;
}

std::optional<SecureBytes> unseal(const SealedShard& sealed, std::span<const std::uint8_t> key) {
    ensure_sodium();
    if (key.size() != kKeySize) return std::nullopt;
    if (sealed.ciphertext.size() != shamir::kShareSize + kTagSize) return std::nullopt;

    std::vector<std::uint8_t> aad;
    try {
        aad = encode_aad(sealed.meta);
    } catch (const VaultError&) {
        return std::nullopt;
    }

    SecureBytes plain(shamir::kShareSize);
    unsigned long long mlen = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            plain.data(), &mlen, nullptr, sealed.ciphertext.data(), sealed.ciphertext.size(),
            aad.data(), aad.size(), sealed.nonce.data(), key.data()) != 0) {
        return std::nullopt;  // plain is wiped by its destructor
    }
    if (mlen != shamir::kShareSize || plain[0] != sealed.meta.share_index) {
        return std::nullopt;
    }
    return plain;
}

}  // namespace zkg::vault
