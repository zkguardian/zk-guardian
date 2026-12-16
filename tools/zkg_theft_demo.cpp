// zkg_theft_demo.cpp - "What does a thief actually get?"
//
// A self-contained demonstration with a throwaway secret: an attacker steals
// sealed shards from guardians' storage, then also bribes guardians, and tries
// to rebuild the secret. Prints only fingerprints and public data, never the
// secret or plaintext shares.
#include "zkg/secure_bytes.hpp"
#include "zkg/shamir.hpp"
#include "zkg/shard_vault.hpp"
#include "zkg/regtest_wallet.hpp"

#include <sodium.h>

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <string>
#include <vector>

namespace {

using namespace zkg;

std::string fp(std::span<const std::uint8_t> d) {
    Bytes32 h{};
    crypto_generichash(h.data(), h.size(), d.data(), d.size(), nullptr, 0);
    return to_hex(std::span<const std::uint8_t>(h.data(), 6));
}

std::string fp_secret(const SecureBytes& s) { return fp(wallet::master_secret_commitment(s.view())); }

}  // namespace

int main() {
    try {
        ensure_sodium();
        const SecureBytes secret = SecureBytes::random(32);
        const std::string real = fp_secret(secret);
        auto shares = shamir::split(secret.view(), 3, 5);
        std::vector<SecureBytes> keys;
        std::vector<vault::SealedShard> sealed;
        for (std::uint8_t i = 0; i < 5; ++i) {
            keys.push_back(vault::generate_key());
            sealed.push_back(vault::seal(shares[i].view(), keys[i].view(),
                                         {"demo-acct", "guardian-" + std::to_string(i + 1),
                                          static_cast<std::uint8_t>(i + 1), 1}));
        }
        std::cout << "wallet secret fingerprint: " << real << "\n\n";

        // 1. Steal sealed shards from storage (no guardian keys).
        std::cout << "[1] thief steals 2 sealed shards from storage\n";
        const SecureBytes wrong_key = SecureBytes::random(32);
        int opened = 0;
        for (int i = 0; i < 2; ++i) {
            std::cout << "    shard " << i + 1 << ": " << to_hex(sealed[static_cast<std::size_t>(i)].ciphertext).substr(0, 24)
                      << "... (encrypted)\n";
            opened += vault::unseal(sealed[static_cast<std::size_t>(i)], wrong_key.view()).has_value();
        }
        std::cout << "    decrypt without guardian keys: " << opened << "/2 opened\n\n";

        // 2. Bribe 2 guardians: 2 real plaintext shares.
        std::cout << "[2] thief bribes 2 guardians, gets 2 real shares\n";
        std::vector<SecureBytes> two{*vault::unseal(sealed[0], keys[0].view()), *vault::unseal(sealed[1], keys[1].view())};
        try {
            (void)shamir::combine(two, 3);
            std::cout << "    rebuild: UNEXPECTED SUCCESS\n";
        } catch (const std::exception&) {
            std::cout << "    rebuild with 2 of 3 needed: REFUSED\n";
        }
        const SecureBytes forced = shamir::interpolate_unchecked(two);
        std::cout << "    forced guess fingerprint: " << fp_secret(forced) << (fp_secret(forced) == real ? "  MATCH" : "  WRONG") << "\n";

        // Every possible third share gives a different, equally valid-looking secret.
        int distinct = 0;
        std::string first;
        for (int x = 3; x <= 7; ++x) {
            auto fake = SecureBytes::random(33);
            fake[0] = static_cast<std::uint8_t>(x);
            std::vector<SecureBytes> trio{two[0], two[1], fake};
            const auto g = fp_secret(shamir::combine(trio, 3));
            distinct += g != real;
        }
        std::cout << "    5 guessed 3rd shares -> " << distinct << "/5 wrong secrets\n";
        std::cout << "    possible 3rd shares: 2^256 (about 1e77), every one equally likely\n\n";

        // 3. Owner recovers with 3 honest guardians.
        std::cout << "[3] owner proves identity, 3 guardians release shares\n";
        std::vector<SecureBytes> three{*vault::unseal(sealed[2], keys[2].view()), *vault::unseal(sealed[3], keys[3].view()),
                                       *vault::unseal(sealed[4], keys[4].view())};
        const SecureBytes rebuilt = shamir::combine(three, 3);
        std::cout << "    rebuilt fingerprint: " << fp_secret(rebuilt) << (fp_secret(rebuilt) == real ? "  MATCH" : "  WRONG")
                  << "\n";
        return fp_secret(rebuilt) == real && opened == 0 && distinct == 5 ? EXIT_SUCCESS : EXIT_FAILURE;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return EXIT_FAILURE;
    }
}
