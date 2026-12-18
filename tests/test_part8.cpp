// test_part8.cpp - recovery passphrase identity: normalization, generator,
// Argon2id derivation, guardian-served parameters (with fake answers for
// unknown accounts), and an end-to-end recovery by a brand-new device that
// knows only the account id and the passphrase.
#include "zkg/bip39.hpp"
#include "zkg/guardian_node.hpp"
#include "zkg/passphrase.hpp"
#include "zkg/protocol.hpp"
#include "zkg/regtest_wallet.hpp"
#include "zkg/secure_bytes.hpp"
#include "zkg/shamir.hpp"
#include "zkg/shard_vault.hpp"
#include "zkg/zk_dleq.hpp"
#include "zkg/zk_identity.hpp"

#include <sodium.h>

#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace {

int g_failures = 0;
int g_checks = 0;

void check(bool cond, const std::string& what) {
    ++g_checks;
    std::cout << (cond ? "  [PASS] " : "  [FAIL] ") << what << '\n';
    if (!cond) ++g_failures;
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

using namespace zkg;
namespace pp = zkg::passphrase;

std::span<const std::uint8_t, 32> f32(const SecureBytes& b) { return std::span<const std::uint8_t, 32>(b.data(), 32); }

proto::ParamsResponse to_wire(const pp::IdentityParams& p) {
    return {p.kdf_salt, p.ops_limit, p.mem_limit_kib, p.user_salt};
}
pp::IdentityParams from_wire(const proto::ParamsResponse& r) {
    pp::IdentityParams p;
    p.kdf_salt = r.kdf_salt;
    p.ops_limit = r.ops_limit;
    p.mem_limit_kib = r.mem_limit_kib;
    p.user_salt = r.user_salt;
    return p;
}

void test_normalize_and_generate() {
    std::cout << "Normalization and generator\n";
    check(pp::normalize("  Abandon \t ABILITY\nable ") == "abandon ability able", "trim, lowercase, single spaces");
    check(throws([] { (void)pp::normalize("caf\xc3\xa9 au lait"); }), "non-ASCII rejected (no Unicode ambiguity)");
    check(throws([] { (void)pp::normalize("   "); }), "empty passphrase rejected");
    const std::string g1 = pp::generate();
    const std::string g2 = pp::generate();
    std::istringstream in(g1);
    std::string w;
    int n = 0, listed = 0;
    while (in >> w) {
        ++n;
        listed += bip39::word_index(w) >= 0 ? 1 : 0;
    }
    check(n == 6 && listed == 6, "generator gives 6 BIP-39 words (66 bits)");
    check(g1 != g2, "two generated passphrases differ");
    check(pp::strong_enough(pp::normalize(g1)), "generated passphrase passes the strength gate");
    check(!pp::strong_enough("password123") && !pp::strong_enough("my dog rex"), "weak passphrases fail the gate");
    check(!pp::strong_enough("correct horse battery staple on mondays"), "human-made passphrase is refused (generated only)");
    check(!pp::strong_enough("abandon ability able about above"), "5 listed words are not enough");
    check(!pp::strong_enough("abandon ability able about above zzzz"), "a word outside the list is refused");
}

void test_derivation() {
    std::cout << "Argon2id derivation\n";
    const auto params = pp::new_params();
    const auto t0 = std::chrono::steady_clock::now();
    const SecureBytes a1 = pp::derive_attestation("Velvet  orbit TRUMPET canal mixture wonder", params);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    const SecureBytes a2 = pp::derive_attestation("velvet orbit trumpet canal mixture wonder", params);
    check(a1.size() == 32 && a1.ct_equals(a2.view()), "same passphrase (any spacing or case) gives the same secret");
    auto other = params;
    other.kdf_salt[0] ^= 1;
    check(!pp::derive_attestation("velvet orbit trumpet canal mixture wonder", other).ct_equals(a1.view()),
          "different salt gives a different secret");
    check(!pp::derive_attestation("velvet orbit trumpet canal mixture wander", params).ct_equals(a1.view()),
          "one wrong word gives a different secret");
    auto cheap = params;
    cheap.ops_limit = 1;
    auto tiny = params;
    tiny.mem_limit_kib = 1024;
    auto huge = params;
    huge.mem_limit_kib = 4U * 1024U * 1024U;
    check(throws([&] { (void)pp::derive_attestation("x y z w", cheap); }) &&
              throws([&] { (void)pp::derive_attestation("x y z w", tiny); }) &&
              throws([&] { (void)pp::derive_attestation("x y z w", huge); }),
          "KDF parameters outside the allowed bounds are refused");
    std::cout << "    (one derivation took " << ms << " ms)\n";
    check(ms >= 20, "each guess costs a real 64 MiB Argon2id evaluation");
}

void test_end_to_end() {
    std::cout << "End to end: a new device knows only the account and the passphrase\n";
    constexpr const char* kAccount = "acct-passphrase-001";
    constexpr std::uint64_t kEpoch = 1;

    // Enrollment on the owner's original device.
    const std::string phrase = pp::generate();
    const auto params = pp::new_params();
    const SecureBytes secret = SecureBytes::random(32);
    const Bytes32 secret_commitment = wallet::master_secret_commitment(secret.view());
    Bytes32 commitment{};
    {
        const SecureBytes a = pp::derive_attestation(phrase, params);
        const SecureBytes salt(std::span<const std::uint8_t>(params.user_salt));
        commitment = zk::dleq::identity_commitment(f32(a), f32(salt));
    }
    auto shares = shamir::split(secret.view(), 3, 5);
    std::vector<std::unique_ptr<node::GuardianNode>> gs;
    for (int i = 0; i < 5; ++i) {
        node::GuardianConfig cfg;
        cfg.guardian_id = "guardian-" + std::to_string(i + 1);
        cfg.account_id = kAccount;
        cfg.enrolled_commitment = commitment;
        cfg.storage_key = vault::generate_key();
        cfg.sealed_shard = vault::seal(shares[i].view(), cfg.storage_key.view(),
                                       {kAccount, cfg.guardian_id, static_cast<std::uint8_t>(i + 1), kEpoch});
        cfg.identity_params = to_wire(params);
        gs.push_back(std::make_unique<node::GuardianNode>(std::move(cfg)));
        gs.back()->start();
    }

    // Every device is lost. A new phone asks three guardians for the parameters.
    std::vector<proto::ParamsResponse> got;
    for (int i : {0, 2, 4}) got.push_back(node::client::request_params(gs[i]->port(), {kAccount}));
    const bool agree = got[0].kdf_salt == got[1].kdf_salt && got[1].kdf_salt == got[2].kdf_salt &&
                       got[0].user_salt == got[2].user_salt;
    check(agree && from_wire(got[0]) == params, "guardians serve the same public parameters");

    auto recover_with = [&](const std::string& typed) -> std::pair<int, bool> {
        const auto p = from_wire(got[0]);
        const SecureBytes a = pp::derive_attestation(typed, p);
        const SecureBytes salt(std::span<const std::uint8_t>(p.user_salt));
        Bytes32 kx_pk{};
        SecureBytes kx_sk(crypto_kx_SECRETKEYBYTES);
        crypto_kx_keypair(kx_pk.data(), kx_sk.data());
        std::vector<wallet::CollectedShard> collected;
        int released = 0;
        for (int i : {0, 2, 4}) {
            const auto ch = node::client::request_challenge(gs[i]->port(), {kAccount});
            proto::ShardRecoveryRequest req;
            req.account_id = kAccount;
            req.guardian_id = gs[i]->guardian_id();
            req.requester_kx_public_key = kx_pk;
            req.proof = zk::dleq::make_proof(f32(a), f32(salt), zk::recovery_domain(kAccount, kEpoch), ch.nonce,
                                             node::system_unix_now(), kx_pk);
            auto resp = node::client::request_shard(gs[i]->port(), req);
            if (resp.error == proto::ErrorCode::Ok) ++released;
            collected.push_back({gs[i]->guardian_id(), resp});
        }
        bool match = false;
        if (released >= 3) {
            wallet::RecoveryParams rp;
            rp.account_id = kAccount;
            rp.master_secret_commitment = secret_commitment;
            match = wallet::recover_master_secret(collected, kx_pk, kx_sk, rp).ct_equals(secret.view());
        }
        return {released, match};
    };

    const auto wrong = recover_with(pp::generate());
    check(wrong.first == 0, "a wrong passphrase gets nothing from any guardian (uniform Denied)");
    std::string sloppy = phrase;
    for (auto& c : sloppy) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    sloppy = "  " + sloppy + "  ";
    const auto right = recover_with(sloppy);
    check(right.first == 3 && right.second, "the right passphrase, typed in capitals with extra spaces, recovers the exact secret");

    // Probing: unknown accounts get stable, plausible fake parameters.
    const auto f1 = node::client::request_params(gs[1]->port(), {"acct-does-not-exist"});
    const auto f2 = node::client::request_params(gs[1]->port(), {"acct-does-not-exist"});
    const auto f3 = node::client::request_params(gs[1]->port(), {"acct-also-missing"});
    check(f1.kdf_salt == f2.kdf_salt && f1.user_salt == f2.user_salt, "fake parameters for an unknown account are stable");
    check(f1.kdf_salt != f3.kdf_salt && f1.ops_limit == params.ops_limit && f1.mem_limit_kib == params.mem_limit_kib,
          "fake parameters differ per account and look like a real enrollment");
    for (auto& g : gs) g->stop();
}

void test_wire() {
    std::cout << "Wire format\n";
    proto::ParamsResponse r{{1, 2, 3}, 4, 65536, {9}};
    const auto back = proto::decode_params_response(proto::encode(r));
    check(back.kdf_salt == r.kdf_salt && back.ops_limit == 4 && back.mem_limit_kib == 65536 && back.user_salt == r.user_salt,
          "params response round-trips");
    auto bytes = proto::encode(r);
    bytes[0] = 2;
    check(throws([&] { (void)proto::decode_params_response(bytes); }), "unknown params version rejected");
}

}  // namespace

int main() {
    if (sodium_init() < 0) return 1;
    try {
        test_normalize_and_generate();
        test_derivation();
        test_end_to_end();
        test_wire();
    } catch (const std::exception& e) {
        std::cout << "Unexpected exception: " << e.what() << '\n';
        return 1;
    }
    std::cout << '\n' << (g_checks - g_failures) << '/' << g_checks << " checks passed\n";
    return g_failures == 0 ? 0 : 1;
}
