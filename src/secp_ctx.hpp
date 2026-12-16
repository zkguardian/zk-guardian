// secp_ctx.hpp - private: one randomized libsecp256k1 context for the process.
#pragma once

#include <secp256k1.h>
#include <sodium.h>

#include <array>
#include <stdexcept>

namespace zkg::detail {

inline const secp256k1_context* secp() {
    static secp256k1_context* ctx = [] {
        secp256k1_context* c = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
        if (c == nullptr) throw std::runtime_error("secp256k1_context_create failed");
        std::array<unsigned char, 32> seed{};
        randombytes_buf(seed.data(), seed.size());
        // Side-channel blinding.
        const int ok = secp256k1_context_randomize(c, seed.data());
        sodium_memzero(seed.data(), seed.size());
        if (ok != 1) throw std::runtime_error("secp256k1_context_randomize failed");
        return c;
    }();
    return ctx;
}

}  // namespace zkg::detail
