// test_part1.cpp - Shamir over GF(2^8) + authenticated shard sealing.
#include "zkg/secure_bytes.hpp"
#include "zkg/shamir.hpp"
#include "zkg/shard_vault.hpp"

#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <string>
#include <vector>

namespace {

int g_failures = 0;
int g_checks = 0;

void check(bool cond, const std::string& what) {
    ++g_checks;
    if (cond) {
        std::cout << "  [PASS] " << what << '\n';
    } else {
        ++g_failures;
        std::cout << "  [FAIL] " << what << '\n';
    }
}

template <typename F>
bool throws(F&& fn) {
    try {
        fn();
    } catch (const std::exception&) {
        return true;
    }
    return false;
}

std::vector<zkg::SecureBytes> pick(const std::vector<zkg::SecureBytes>& all,
                                   std::initializer_list<std::size_t> idx) {
    std::vector<zkg::SecureBytes> out;
    for (auto i : idx) out.push_back(all.at(i));
    return out;
}

void test_secure_bytes() {
    std::cout << "SecureBytes\n";
    zkg::SecureBytes a = zkg::SecureBytes::random(32);
    check(a.size() == 32 && !a.is_all_zero(), "random() fills 32 non-zero bytes");

    zkg::SecureBytes copy = a;
    check(copy.ct_equals(a.view()), "copy is a deep, equal copy");

    zkg::SecureBytes moved = std::move(a);
    check(a.empty() && a.data() == nullptr, "moved-from object is empty");  // NOLINT(bugprone-use-after-move)
    check(moved.ct_equals(copy.view()), "move target holds the original bytes");

    moved.wipe();
    check(moved.size() == 32 && moved.is_all_zero(), "wipe() zeroes in place");
}

void test_gf256() {
    std::cout << "GF(2^8) arithmetic (poly 0x11B)\n";
    using namespace zkg::shamir;
    check(gf_mul(0x57, 0x83) == 0xC1, "FIPS-197 example: 0x57 * 0x83 = 0xC1");
    check(gf_mul(0x57, 0x13) == 0xFE, "FIPS-197 example: 0x57 * 0x13 = 0xFE");

    bool all_inverses_ok = true;
    for (int a = 1; a < 256; ++a) {
        const auto x = static_cast<std::uint8_t>(a);
        if (gf_mul(x, gf_inv(x)) != 1) all_inverses_ok = false;
    }
    check(all_inverses_ok, "a * inv(a) == 1 for all 255 non-zero elements");
    check(throws([] { (void)gf_inv(0); }), "inv(0) throws");
}

void test_shamir() {
    std::cout << "Shamir 3-of-5\n";
    using namespace zkg::shamir;
    const zkg::SecureBytes secret = zkg::SecureBytes::random(kSecretSize);
    const auto shares = split(secret.view(), 3, 5);

    bool layout_ok = shares.size() == 5;
    for (std::size_t i = 0; i < shares.size(); ++i) {
        layout_ok = layout_ok && shares[i].size() == kShareSize &&
                    shares[i][0] == static_cast<std::uint8_t>(i + 1);
    }
    check(layout_ok, "5 shares, each 33 bytes, x-coordinates 1..5");

    // Every one of the C(5,3) = 10 subsets must recover the exact secret.
    int ok_subsets = 0;
    for (std::size_t a = 0; a < 5; ++a)
        for (std::size_t b = a + 1; b < 5; ++b)
            for (std::size_t c = b + 1; c < 5; ++c) {
                auto rec = combine(pick(shares, {a, b, c}), 3);
                if (rec.size() == kSecretSize && rec.ct_equals(secret.view())) ++ok_subsets;
            }
    check(ok_subsets == 10, "all 10 three-share subsets recover the exact 32-byte secret");

    check(combine(pick(shares, {4, 0, 2}), 3).ct_equals(secret.view()),
          "share order does not matter");
    check(combine(pick(shares, {0, 1, 2, 3}), 3).ct_equals(secret.view()), "4 shares also work");
    check(combine(shares, 3).ct_equals(secret.view()), "all 5 shares also work");

    // Determinism: repeated reconstruction gives identical bytes.
    auto r1 = combine(pick(shares, {1, 3, 4}), 3);
    auto r2 = combine(pick(shares, {1, 3, 4}), 3);
    check(r1.ct_equals(r2.view()), "reconstruction is deterministic");

    // Below threshold.
    check(throws([&] { (void)combine(pick(shares, {0, 1}), 3); }),
          "combine() rejects 2 of 5 shares (below threshold)");
    auto wrong = interpolate_unchecked(pick(shares, {0, 1}));
    check(!wrong.ct_equals(secret.view()),
          "forcing interpolation with 2 shares yields a wrong secret");

    // Malformed input.
    check(throws([&] { (void)combine(pick(shares, {0, 0, 1}), 3); }),
          "duplicate x-coordinate rejected");
    auto bad = pick(shares, {0, 1, 2});
    bad[1][0] = 0;
    check(throws([&] { (void)combine(bad, 3); }), "x-coordinate 0 rejected");
    check(throws([&] { (void)split(secret.view(), 1, 5); }), "threshold 1 rejected");
    check(throws([&] { (void)split(secret.view(), 6, 5); }), "threshold > n rejected");
    zkg::SecureBytes short_secret(31);
    check(throws([&] { (void)split(short_secret.view(), 3, 5); }), "31-byte secret rejected");
}

void test_vault() {
    std::cout << "Authenticated shard sealing (XChaCha20-Poly1305)\n";
    using namespace zkg;
    const SecureBytes secret = SecureBytes::random(shamir::kSecretSize);
    const auto shares = shamir::split(secret.view(), 3, 5);

    std::vector<SecureBytes> keys;
    std::vector<vault::SealedShard> sealed;
    for (std::uint8_t i = 0; i < 5; ++i) {
        keys.push_back(vault::generate_key());
        vault::ShardMetadata meta{"acct-alice-001", "guardian-" + std::to_string(i + 1),
                                  static_cast<std::uint8_t>(i + 1), 7};
        sealed.push_back(vault::seal(shares[i].view(), keys[i].view(), meta));
    }

    check(sealed[0].ciphertext.size() == 49, "ciphertext is 33 + 16 = 49 bytes");
    check(sealed[0].nonce != sealed[1].nonce, "nonces are random per seal");

    // Round trip: unseal shards 1, 3, 5 and reconstruct.
    std::vector<SecureBytes> recovered;
    bool all_unsealed = true;
    for (std::size_t i : {0U, 2U, 4U}) {
        auto s = vault::unseal(sealed[i], keys[i].view());
        all_unsealed = all_unsealed && s.has_value();
        if (s) recovered.push_back(std::move(*s));
    }
    check(all_unsealed, "3 shards unseal with their guardian keys");
    check(all_unsealed && shamir::combine(recovered, 3).ct_equals(secret.view()),
          "unsealed shards reconstruct the exact secret");

    auto tampered = [&](auto mutate) {
        vault::SealedShard copy = sealed[0];
        mutate(copy);
        return !vault::unseal(copy, keys[0].view()).has_value();
    };
    check(tampered([](auto& s) { s.ciphertext[0] ^= 0x01; }), "flipped ciphertext bit rejected");
    check(tampered([](auto& s) { s.ciphertext.back() ^= 0x80; }), "flipped tag bit rejected");
    check(tampered([](auto& s) { s.nonce[5] ^= 0x01; }), "modified nonce rejected");
    check(tampered([](auto& s) { s.meta.account_id = "acct-mallory-666"; }),
          "modified account_id (AAD) rejected");
    check(tampered([](auto& s) { s.meta.guardian_id = "guardian-2"; }),
          "modified guardian_id (AAD) rejected");
    check(tampered([](auto& s) { s.meta.share_index = 2; }), "modified share_index (AAD) rejected");
    check(tampered([](auto& s) { s.meta.epoch = 8; }), "modified epoch (AAD) rejected");
    check(tampered([](auto& s) { s.ciphertext.pop_back(); }), "truncated ciphertext rejected");
    check(!vault::unseal(sealed[0], keys[1].view()).has_value(), "wrong guardian key rejected");

    vault::ShardMetadata mismatch{"acct", "g", 4, 1};
    check(throws([&] { (void)vault::seal(shares[0].view(), keys[0].view(), mismatch); }),
          "seal() refuses metadata whose share_index != share x-coordinate");
}

}  // namespace

int main() {
    try {
        zkg::ensure_sodium();
        std::cout << "=== ZK-Guardian Part 1 tests ===\n";
        test_secure_bytes();
        test_gf256();
        test_shamir();
        test_vault();
    } catch (const std::exception& e) {
        std::cout << "Unexpected exception: " << e.what() << '\n';
        return EXIT_FAILURE;
    }
    std::cout << "\n" << (g_checks - g_failures) << "/" << g_checks << " checks passed\n";
    return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
