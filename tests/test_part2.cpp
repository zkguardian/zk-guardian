// test_part2.cpp - commitment, nullifier, and LocalMockZKVerifier.
#include "zkg/secure_bytes.hpp"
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

std::span<const std::uint8_t, 32> fixed32(const zkg::SecureBytes& b) {
    if (b.size() != 32) throw std::runtime_error("expected 32 bytes");
    return std::span<const std::uint8_t, 32>(b.data(), 32);
}

zkg::Bytes32 random32() {
    zkg::Bytes32 b{};
    randombytes_buf(b.data(), b.size());
    return b;
}

constexpr std::int64_t kNow = 1'765'000'000;  // fixed clock for deterministic tests

void test_commitment_and_nullifier() {
    std::cout << "Commitment & nullifier\n";
    using namespace zkg::zk;
    const auto att = zkg::SecureBytes::random(32);
    const auto salt = zkg::SecureBytes::random(32);
    const auto salt2 = zkg::SecureBytes::random(32);

    const auto c1 = compute_identity_commitment(fixed32(att), fixed32(salt));
    const auto c2 = compute_identity_commitment(fixed32(att), fixed32(salt));
    const auto c3 = compute_identity_commitment(fixed32(att), fixed32(salt2));
    check(c1 == c2, "commitment is deterministic");
    check(c1 != c3, "different salt -> different commitment (unlinkable)");

    const auto n1 = compute_nullifier("zk-guardian:recovery:v1", fixed32(att));
    const auto n2 = compute_nullifier("zk-guardian:recovery:v1", fixed32(att));
    const auto n3 = compute_nullifier("zk-guardian:recovery:v2", fixed32(att));
    check(n1 == n2, "nullifier is deterministic for (domain, secret)");
    check(n1 != n3, "different domain -> different nullifier");
    check(n1 != c1, "nullifier and commitment are domain-separated");
    check(recovery_domain("acct-1", 3) == "zk-guardian:recovery:v1:acct-1:3",
          "recovery_domain() format");
}

void test_verifier() {
    std::cout << "LocalMockZKVerifier\n";
    using namespace zkg::zk;
    const auto att = zkg::SecureBytes::random(32);
    const auto salt = zkg::SecureBytes::random(32);
    const std::string domain = recovery_domain("acct-alice-001", 1);

    auto registry = std::make_shared<NullifierRegistry>();
    LocalMockZKVerifier verifier(registry);

    // Valid proof.
    const auto nonce = random32();
    auto good = make_mock_proof(fixed32(att), fixed32(salt), domain, nonce, kNow - 10);
    auto r = verifier.verify(good, nonce, kNow);
    check(r.ok(), std::string("valid proof accepted (") + to_string(r.status) + ")");
    check(registry->contains(good.nullifier), "nullifier recorded after success");

    // Duplicate nullifier replay: identical payload.
    r = verifier.verify(good, nonce, kNow);
    check(r.status == VerifyStatus::NullifierReplayed, "exact replay rejected: NullifierReplayed");

    // Replay with a fresh nonce/timestamp but the same human + domain.
    const auto nonce_b = random32();
    auto again = make_mock_proof(fixed32(att), fixed32(salt), domain, nonce_b, kNow);
    r = verifier.verify(again, nonce_b, kNow);
    check(r.status == VerifyStatus::NullifierReplayed,
          "same human, new session, same domain rejected: NullifierReplayed");

    // A new epoch gives a new nullifier, so a legitimate re-recovery works.
    const auto nonce_c = random32();
    auto next_epoch = make_mock_proof(fixed32(att), fixed32(salt),
                                      recovery_domain("acct-alice-001", 2), nonce_c, kNow);
    check(verifier.verify(next_epoch, nonce_c, kNow).ok(), "new epoch domain accepted");

    // Use a separate human for the rejection tests so nullifiers are fresh.
    const auto att2 = zkg::SecureBytes::random(32);
    const auto nonce2 = random32();

    // Expired timestamp.
    auto expired = make_mock_proof(fixed32(att2), fixed32(salt), domain, nonce2, kNow - 121);
    r = verifier.verify(expired, nonce2, kNow);
    check(r.status == VerifyStatus::StaleTimestamp, "timestamp 121 s old rejected: StaleTimestamp");

    auto future = make_mock_proof(fixed32(att2), fixed32(salt), domain, nonce2, kNow + 121);
    r = verifier.verify(future, nonce2, kNow);
    check(r.status == VerifyStatus::StaleTimestamp, "timestamp 121 s ahead rejected: StaleTimestamp");

    // Wrong nonce.
    auto wrong_nonce = make_mock_proof(fixed32(att2), fixed32(salt), domain, random32(), kNow);
    r = verifier.verify(wrong_nonce, nonce2, kNow);
    check(r.status == VerifyStatus::NonceMismatch, "wrong challenge nonce rejected: NonceMismatch");

    // Tampered public input (proof no longer binds it).
    auto tampered = make_mock_proof(fixed32(att2), fixed32(salt), domain, nonce2, kNow);
    tampered.timestamp_unix += 1;
    r = verifier.verify(tampered, nonce2, kNow);
    check(r.status == VerifyStatus::InvalidProof, "tampered timestamp rejected: InvalidProof");

    // Malformed proof bytes.
    auto malformed = make_mock_proof(fixed32(att2), fixed32(salt), domain, nonce2, kNow);
    malformed.proof_bytes.pop_back();
    r = verifier.verify(malformed, nonce2, kNow);
    check(r.status == VerifyStatus::MalformedProof, "truncated proof rejected: MalformedProof");

    // None of the failures above may burn human #2's nullifier.
    check(!registry->contains(compute_nullifier(domain, fixed32(att2))),
          "rejected requests did not consume the nullifier");

    // Boundary: exactly 120 s old is still fresh.
    auto boundary = make_mock_proof(fixed32(att2), fixed32(salt), domain, nonce2, kNow - 120);
    check(verifier.verify(boundary, nonce2, kNow).ok(), "timestamp exactly 120 s old accepted");
}

void test_concurrent_replay() {
    std::cout << "Thread-safe nullifier registry\n";
    using namespace zkg::zk;
    auto registry = std::make_shared<NullifierRegistry>();
    LocalMockZKVerifier verifier(registry);
    const auto att = zkg::SecureBytes::random(32);
    const auto salt = zkg::SecureBytes::random(32);
    const auto nonce = random32();
    const auto proof = make_mock_proof(fixed32(att), fixed32(salt), "zk-guardian:race:v1", nonce, kNow);

    std::atomic<int> accepted{0};
    std::atomic<int> replayed{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 16; ++i) {
        threads.emplace_back([&] {
            const auto res = verifier.verify(proof, nonce, kNow);
            if (res.ok()) ++accepted;
            if (res.status == VerifyStatus::NullifierReplayed) ++replayed;
        });
    }
    for (auto& t : threads) t.join();
    check(accepted == 1 && replayed == 15, "16 racing submissions: exactly 1 accepted, 15 replays");
}

}  // namespace

int main() {
    try {
        zkg::ensure_sodium();
        std::cout << "=== ZK-Guardian Part 2 tests ===\n";
        test_commitment_and_nullifier();
        test_verifier();
        test_concurrent_replay();
    } catch (const std::exception& e) {
        std::cout << "Unexpected exception: " << e.what() << '\n';
        return EXIT_FAILURE;
    }
    std::cout << "\n" << (g_checks - g_failures) << "/" << g_checks << " checks passed\n";
    return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
