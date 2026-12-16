// test_part4.cpp - real Chaum-Pedersen (DLEQ) zero-knowledge proof over ristretto255.
#include "zkg/secure_bytes.hpp"
#include "zkg/zk_dleq.hpp"
#include "zkg/zk_identity.hpp"

#include <sodium.h>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_failures = 0;
int g_checks = 0;

void check(bool cond, const std::string& what) {
    ++g_checks;
    std::cout << (cond ? "  [PASS] " : "  [FAIL] ") << what << '\n';
    if (!cond) ++g_failures;
}

using namespace zkg;
using namespace zkg::zk;

std::span<const std::uint8_t, 32> fixed32(const SecureBytes& b) {
    return std::span<const std::uint8_t, 32>(b.data(), 32);
}

Bytes32 random32() {
    Bytes32 b{};
    randombytes_buf(b.data(), b.size());
    return b;
}

constexpr std::int64_t kNow = 1'765'000'000;
const std::string kDomain = recovery_domain("acct-alice-001", 1);

struct Human {
    SecureBytes attestation = SecureBytes::random(32);
    SecureBytes salt = SecureBytes::random(32);
};

void test_public_values() {
    std::cout << "Commitment, nullifier, domain generator\n";
    Human h;
    const auto c1 = dleq::identity_commitment(fixed32(h.attestation), fixed32(h.salt));
    const auto c2 = dleq::identity_commitment(fixed32(h.attestation), fixed32(h.salt));
    check(c1 == c2, "commitment C = x*G is deterministic");
    check(crypto_core_ristretto255_is_valid_point(c1.data()) == 1, "commitment is a valid ristretto255 point");

    const auto other_salt = SecureBytes::random(32);
    check(dleq::identity_commitment(fixed32(h.attestation), fixed32(other_salt)) != c1,
          "new salt -> unlinkable commitment");

    const auto hd1 = dleq::domain_generator(kDomain);
    check(hd1 == dleq::domain_generator(kDomain) && crypto_core_ristretto255_is_valid_point(hd1.data()) == 1,
          "domain generator Hd is deterministic and valid");
    check(hd1 != dleq::domain_generator(recovery_domain("acct-alice-001", 2)), "each epoch has its own Hd");

    const auto n1 = dleq::nullifier(kDomain, fixed32(h.attestation), fixed32(h.salt));
    const auto n2 = dleq::nullifier(recovery_domain("acct-alice-001", 2), fixed32(h.attestation), fixed32(h.salt));
    check(n1 != n2, "nullifier differs per domain");

    const auto p = dleq::make_proof(fixed32(h.attestation), fixed32(h.salt), kDomain, random32(), kNow, random32());
    check(p.identity_commitment == c1 && p.nullifier == n1, "make_proof() uses the same C and N");
    check(p.proof_bytes.size() == 65 && p.proof_bytes[0] == dleq::kProofVersion, "proof is 65 bytes, version 0x02");
}

void test_soundness() {
    std::cout << "Proof verification and soundness\n";
    Human h;
    const auto nonce = random32();
    const auto ctx = random32();
    const auto good = dleq::make_proof(fixed32(h.attestation), fixed32(h.salt), kDomain, nonce, kNow, ctx);
    check(dleq::check_proof(good, kDomain) == VerifyStatus::Ok, "honest proof verifies");

    const auto again = dleq::make_proof(fixed32(h.attestation), fixed32(h.salt), kDomain, nonce, kNow, ctx);
    check(again.proof_bytes != good.proof_bytes && dleq::check_proof(again, kDomain) == VerifyStatus::Ok,
          "proofs are randomized (same statement, different bytes, both valid)");

    auto expect_invalid = [&](auto mutate, const std::string& what) {
        auto p = good;
        mutate(p);
        check(dleq::check_proof(p, kDomain) == VerifyStatus::InvalidProof, what);
    };
    expect_invalid([](auto& p) { p.proof_bytes[1] ^= 0x01; }, "tampered challenge c -> InvalidProof");
    expect_invalid([](auto& p) { p.proof_bytes[40] ^= 0x01; }, "tampered response s -> InvalidProof");
    expect_invalid([](auto& p) { p.challenge_nonce[0] ^= 0x01; }, "different challenge nonce -> InvalidProof");
    expect_invalid([](auto& p) { p.timestamp_unix += 1; }, "different timestamp -> InvalidProof");
    expect_invalid([](auto& p) { p.context_binding[31] ^= 0x01; }, "different requester key -> InvalidProof");

    Human other;
    expect_invalid([&](auto& p) {
        p.nullifier = dleq::nullifier(kDomain, fixed32(other.attestation), fixed32(other.salt));
    }, "nullifier from another human -> InvalidProof");
    expect_invalid([&](auto& p) {
        p.identity_commitment = dleq::identity_commitment(fixed32(other.attestation), fixed32(other.salt));
    }, "commitment from another human -> InvalidProof");

    check(dleq::check_proof(good, recovery_domain("acct-alice-001", 2)) == VerifyStatus::InvalidProof,
          "proof for epoch 1 does not verify under epoch 2 domain");
    check(dleq::check_proof(good, recovery_domain("acct-bob-002", 1)) == VerifyStatus::InvalidProof,
          "proof for one account does not verify for another");

    // An attacker who knows only the PUBLIC C and N tries to prove with their own secret.
    auto forged = dleq::make_proof(fixed32(other.attestation), fixed32(other.salt), kDomain, nonce, kNow, ctx);
    forged.identity_commitment = good.identity_commitment;
    forged.nullifier = good.nullifier;
    check(dleq::check_proof(forged, kDomain) == VerifyStatus::InvalidProof,
          "attacker without x cannot prove for the victim's C and N");

    auto zero_point = good;
    zero_point.nullifier.fill(0);  // identity element
    check(dleq::check_proof(zero_point, kDomain) == VerifyStatus::MalformedProof, "identity-point nullifier rejected");
    auto bad_point = good;
    bad_point.identity_commitment.fill(0xFF);  // non-canonical encoding
    check(dleq::check_proof(bad_point, kDomain) == VerifyStatus::MalformedProof, "non-canonical point rejected");
    auto short_proof = good;
    short_proof.proof_bytes.pop_back();
    check(dleq::check_proof(short_proof, kDomain) == VerifyStatus::MalformedProof, "truncated proof rejected");

    const auto mock = make_mock_proof(fixed32(h.attestation), fixed32(h.salt), kDomain, nonce, kNow);
    check(dleq::check_proof(mock, kDomain) == VerifyStatus::MalformedProof, "Part-2 mock proof rejected");
}

void test_verifier() {
    std::cout << "DleqZKVerifier (full pipeline)\n";
    auto reg = std::make_shared<NullifierRegistry>();
    dleq::DleqZKVerifier v(reg, kDomain);
    Human h;
    const auto ctx = random32();

    const auto n1 = random32();
    const auto ok = dleq::make_proof(fixed32(h.attestation), fixed32(h.salt), kDomain, n1, kNow - 5, ctx);
    check(v.verify(ok, n1, kNow).ok(), "valid proof accepted");
    check(v.verify(ok, n1, kNow).status == VerifyStatus::NullifierReplayed, "replay rejected");

    Human h2;
    const auto n2 = random32();
    auto stale = dleq::make_proof(fixed32(h2.attestation), fixed32(h2.salt), kDomain, n2, kNow - 121, ctx);
    check(v.verify(stale, n2, kNow).status == VerifyStatus::StaleTimestamp, "stale timestamp rejected");
    auto wrong_nonce = dleq::make_proof(fixed32(h2.attestation), fixed32(h2.salt), kDomain, random32(), kNow, ctx);
    check(v.verify(wrong_nonce, n2, kNow).status == VerifyStatus::NonceMismatch, "wrong nonce rejected");
    auto other_domain = dleq::make_proof(fixed32(h2.attestation), fixed32(h2.salt), "zk-guardian:other", n2, kNow, ctx);
    check(v.verify(other_domain, n2, kNow).status == VerifyStatus::InvalidProof, "proof for another domain rejected");
    check(!reg->contains(dleq::nullifier(kDomain, fixed32(h2.attestation), fixed32(h2.salt))),
          "failed attempts did not consume the nullifier");

    // Concurrency: 16 racing copies of one valid proof.
    Human h3;
    const auto n3 = random32();
    const auto race = dleq::make_proof(fixed32(h3.attestation), fixed32(h3.salt), kDomain, n3, kNow, ctx);
    std::atomic<int> accepted{0};
    std::vector<std::thread> ts;
    for (int i = 0; i < 16; ++i) ts.emplace_back([&] { if (v.verify(race, n3, kNow).ok()) ++accepted; });
    for (auto& t : ts) t.join();
    check(accepted == 1, "16 racing submissions: exactly 1 accepted");
}

}  // namespace

int main() {
    try {
        ensure_sodium();
        std::cout << "=== ZK-Guardian Part 4 tests (real DLEQ proof) ===\n";
        test_public_values();
        test_soundness();
        test_verifier();
    } catch (const std::exception& e) {
        std::cout << "Unexpected exception: " << e.what() << '\n';
        return EXIT_FAILURE;
    }
    std::cout << "\n" << (g_checks - g_failures) << "/" << g_checks << " checks passed\n";
    return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
