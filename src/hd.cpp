#include "zkg/hd.hpp"

#include "secp_ctx.hpp"
#include "zkg/crypto_util.hpp"

#include <cstring>
#include <string>

namespace zkg::hd {

std::vector<std::uint32_t> parse_path(std::string_view path) {
    if (path.empty() || path[0] != 'm') throw HdError("path must start with m");
    std::vector<std::uint32_t> out;
    std::size_t pos = 1;
    while (pos < path.size()) {
        if (path[pos] != '/') throw HdError("bad path separator");
        ++pos;
        std::uint64_t v = 0;
        std::size_t digits = 0;
        while (pos < path.size() && path[pos] >= '0' && path[pos] <= '9') {
            v = v * 10 + static_cast<std::uint64_t>(path[pos] - '0');
            if (v >= kHardened) throw HdError("path index too large");
            ++pos;
            ++digits;
        }
        if (digits == 0) throw HdError("empty path index");
        bool hardened = false;
        if (pos < path.size() && (path[pos] == '\'' || path[pos] == 'h' || path[pos] == 'H')) {
            hardened = true;
            ++pos;
        }
        out.push_back(static_cast<std::uint32_t>(v) | (hardened ? kHardened : 0U));
    }
    return out;
}

ExtendedKey bip32_master(std::span<const std::uint8_t> seed) {
    if (seed.size() < 16 || seed.size() > 64) throw HdError("seed must be 16..64 bytes");
    auto i = cu::hmac_sha512(cu::as_bytes("Bitcoin seed"), seed);
    ExtendedKey k;
    k.key = SecureBytes(std::span<const std::uint8_t>(i.data(), 32));
    std::memcpy(k.chain_code.data(), i.data() + 32, 32);
    sodium_memzero(i.data(), i.size());
    if (secp256k1_ec_seckey_verify(detail::secp(), k.key.data()) != 1) throw HdError("invalid master key");
    return k;
}

std::array<std::uint8_t, 33> secp_pubkey_compressed(std::span<const std::uint8_t> seckey32) {
    if (seckey32.size() != 32) throw HdError("secret key must be 32 bytes");
    secp256k1_pubkey pk;
    if (secp256k1_ec_pubkey_create(detail::secp(), &pk, seckey32.data()) != 1) throw HdError("invalid secret key");
    std::array<std::uint8_t, 33> out{};
    std::size_t len = out.size();
    secp256k1_ec_pubkey_serialize(detail::secp(), out.data(), &len, &pk, SECP256K1_EC_COMPRESSED);
    return out;
}

std::array<std::uint8_t, 65> secp_pubkey_uncompressed(std::span<const std::uint8_t> seckey32) {
    if (seckey32.size() != 32) throw HdError("secret key must be 32 bytes");
    secp256k1_pubkey pk;
    if (secp256k1_ec_pubkey_create(detail::secp(), &pk, seckey32.data()) != 1) throw HdError("invalid secret key");
    std::array<std::uint8_t, 65> out{};
    std::size_t len = out.size();
    secp256k1_ec_pubkey_serialize(detail::secp(), out.data(), &len, &pk, SECP256K1_EC_UNCOMPRESSED);
    return out;
}

ExtendedKey bip32_derive(const ExtendedKey& parent, std::uint32_t index) {
    SecureBytes data(37);
    if (index & kHardened) {
        data[0] = 0x00;
        std::memcpy(data.data() + 1, parent.key.data(), 32);
    } else {
        const auto pub = secp_pubkey_compressed(parent.key.view());
        std::memcpy(data.data(), pub.data(), 33);
    }
    data[33] = static_cast<std::uint8_t>(index >> 24);
    data[34] = static_cast<std::uint8_t>(index >> 16);
    data[35] = static_cast<std::uint8_t>(index >> 8);
    data[36] = static_cast<std::uint8_t>(index);

    auto i = cu::hmac_sha512(parent.chain_code, data.view());
    ExtendedKey child;
    child.key = parent.key;  // copy, then tweak: k_child = k_parent + IL (mod n)
    if (secp256k1_ec_seckey_tweak_add(detail::secp(), child.key.data(), i.data()) != 1) {
        sodium_memzero(i.data(), i.size());
        throw HdError("BIP-32: invalid child key (probability < 2^-127); use the next index");
    }
    std::memcpy(child.chain_code.data(), i.data() + 32, 32);
    sodium_memzero(i.data(), i.size());
    return child;
}

ExtendedKey bip32_derive_path(std::span<const std::uint8_t> seed, std::string_view path) {
    ExtendedKey k = bip32_master(seed);
    for (std::uint32_t idx : parse_path(path)) k = bip32_derive(k, idx);
    return k;
}

ExtendedKey slip10_ed25519_derive_path(std::span<const std::uint8_t> seed, std::string_view path) {
    auto i = cu::hmac_sha512(cu::as_bytes("ed25519 seed"), seed);
    ExtendedKey k;
    k.key = SecureBytes(std::span<const std::uint8_t>(i.data(), 32));
    std::memcpy(k.chain_code.data(), i.data() + 32, 32);
    for (std::uint32_t idx : parse_path(path)) {
        if ((idx & kHardened) == 0) throw HdError("SLIP-10 ed25519 supports hardened indices only");
        SecureBytes data(37);
        data[0] = 0x00;
        std::memcpy(data.data() + 1, k.key.data(), 32);
        data[33] = static_cast<std::uint8_t>(idx >> 24);
        data[34] = static_cast<std::uint8_t>(idx >> 16);
        data[35] = static_cast<std::uint8_t>(idx >> 8);
        data[36] = static_cast<std::uint8_t>(idx);
        i = cu::hmac_sha512(k.chain_code, data.view());
        std::memcpy(k.key.data(), i.data(), 32);
        std::memcpy(k.chain_code.data(), i.data() + 32, 32);
    }
    sodium_memzero(i.data(), i.size());
    return k;
}

}  // namespace zkg::hd
