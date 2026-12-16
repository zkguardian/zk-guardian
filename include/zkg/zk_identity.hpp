// zk_identity.hpp - Human-uniqueness commitment, nullifier, and the
// zero-knowledge verification boundary.
//
// ============================================================================
// WHAT IS REAL HERE AND WHAT IS MOCKED
// ============================================================================
// Real:
//   * identity_commitment = BLAKE2b-256( LP(attestation_secret) || LP(user_salt) )
//   * nullifier           = BLAKE2b-256( LP(domain_separator) || LP(attestation_secret) )
//     where LP(x) = u64_be(len(x)) || x. The length prefixes make the encoding
//     injective, so no two different (field, field) inputs hash the same
//     byte stream. (BLAKE2b is not vulnerable to classic length extension;
//     the prefixes guard against concatenation ambiguity.)
//   * Freshness window, challenge-nonce binding, and thread-safe nullifier
//     replay protection in LocalMockZKVerifier.
//
// Mocked:
//   * proof_bytes. The mock "proof" is a BLAKE2b digest over the public
//     inputs. It proves NOTHING about knowledge of attestation_secret:
//     anyone who knows the public inputs can produce it. It exists only so
//     the surrounding protocol (challenge, freshness, replay) can be built
//     and tested end to end.
//
// ============================================================================
// REPLACING THE MOCK WITH A REAL ZK VERIFIER
// ============================================================================
// The circuit (Circom / Noir / arkworks / Halo2) should prove, for PRIVATE
// witness (attestation_secret, user_salt) and PUBLIC inputs
// (identity_commitment, nullifier, challenge_nonce, timestamp, domain_hash):
//     identity_commitment == H(attestation_secret, user_salt)
//     nullifier           == H(domain, attestation_secret)
//     attestation_secret was issued by a trusted attester
//         (e.g. a Merkle-membership proof against an attester's registry root)
// and bind challenge_nonce/timestamp as public inputs so a proof cannot be
// replayed in another session.
//
// Use a SNARK-friendly hash (Poseidon) inside the circuit. BLAKE2b is cheap
// natively but very expensive to prove; the native commitment/nullifier
// functions below must then switch to the same Poseidon parameters.
//
// Integration steps:
//   1. Implement `class Groth16Verifier final : public IZKVerifier` (or
//      Halo2Verifier / PlonkVerifier). Load the verifying key once at startup.
//   2. In verify(): run the SAME checks LocalMockZKVerifier runs (structure,
//      nonce, freshness), then call the proving system's verify function on
//      proof_bytes with the public inputs serialized in circuit order, and
//      only then consume the nullifier.
//        - arkworks (Rust):  expose `extern "C" int zkg_groth16_verify(...)`
//                            via cbindgen and link the static library.
//        - Circom/snarkjs:   generate a native verifier (e.g. rapidsnark) or
//                            port the BN254 pairing check; never shell out
//                            to node in a security path.
//        - Noir (Barretenberg): link bb's C++ verifier directly.
//        - Halo2:            same FFI pattern as arkworks.
//   3. Pin the verifying-key hash in config and refuse to start on mismatch.
//   4. Keep NullifierRegistry semantics identical; persist it to disk with
//      fsync before replying, so a crash cannot reset replay protection.
//
// ============================================================================
// REMAINING REAL-WORLD RISKS (a real ZK proof does not remove these)
// ============================================================================
// Sybil:
//   * Uniqueness is only as strong as the attester. If the attester issues
//     multiple attestation secrets to one human (or to bots), every one of
//     them yields a distinct, valid nullifier.
//   * Attestation markets: people can sell their attestation secret.
//   * Biometric attesters have false-match / false-non-match rates and can be
//     spoofed (presentation attacks).
// Coercion / social:
//   * Someone forced (or tricked) into proving can be made to recover an
//     account for an attacker. Mitigate with recovery time-locks, notifying
//     the account's existing devices, and an owner veto window.
//   * Colluding guardians (>= t) can reconstruct without the user. Pick
//     independent guardians and keep t high enough.
// Privacy:
//   * The nullifier is constant for a given (domain, human). Using the same
//     domain string across accounts or epochs links them. Use
//     recovery_domain(account_id, epoch) so each recovery epoch has its own
//     nullifier, and so a legitimate user can recover again after rotating.
#pragma once

#include "zkg/secure_bytes.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace zkg::zk {

inline constexpr std::size_t kHashSize = 32;
inline constexpr std::int64_t kDefaultFreshnessWindowSec = 120;
inline constexpr std::uint8_t kMockProofVersion = 0x01;
inline constexpr std::size_t kMockProofSize = 1 + kHashSize;  // version || digest

// ---------------------------------------------------------------------------
// Commitment & nullifier
// ---------------------------------------------------------------------------
Bytes32 compute_identity_commitment(std::span<const std::uint8_t, 32> attestation_secret,
                                    std::span<const std::uint8_t, 32> user_salt);

Bytes32 compute_nullifier(std::string_view domain_separator,
                          std::span<const std::uint8_t, 32> attestation_secret);

// "zk-guardian:recovery:v1:<account_id>:<epoch>"
std::string recovery_domain(std::string_view account_id, std::uint64_t epoch);

// ---------------------------------------------------------------------------
// Proof payload and verifier interface
// ---------------------------------------------------------------------------
struct ZKProofPayload {
    Bytes32 identity_commitment{};
    Bytes32 nullifier{};
    Bytes32 challenge_nonce{};
    std::int64_t timestamp_unix = 0;
    std::vector<std::uint8_t> proof_bytes;
    // Session context the proof is bound to (the requester's X25519 public
    // key in the guardian protocol). Not sent on the wire: the guardian fills
    // it from the request before verifying, so swapping the requester key in
    // transit invalidates a real proof. The mock verifier ignores it.
    Bytes32 context_binding{};
};

enum class VerifyStatus : std::uint8_t {
    Ok = 0,
    MalformedProof = 1,
    InvalidProof = 2,
    StaleTimestamp = 3,
    NonceMismatch = 4,
    NullifierReplayed = 5,
};

const char* to_string(VerifyStatus s) noexcept;

struct VerificationResult {
    VerifyStatus status = VerifyStatus::MalformedProof;
    std::string detail;
    [[nodiscard]] bool ok() const noexcept { return status == VerifyStatus::Ok; }
};

class IZKVerifier {
public:
    virtual ~IZKVerifier() = default;
    // On success the payload's nullifier is consumed (one-time use).
    virtual VerificationResult verify(const ZKProofPayload& payload,
                                      std::span<const std::uint8_t, 32> expected_nonce,
                                      std::int64_t now_unix) = 0;
};

// ---------------------------------------------------------------------------
// Thread-safe nullifier registry (in-memory)
// ---------------------------------------------------------------------------
class NullifierRegistry {
public:
    // Atomically inserts; returns false if the nullifier was already present.
    bool try_consume(const Bytes32& nullifier);
    [[nodiscard]] bool contains(const Bytes32& nullifier) const;
    [[nodiscard]] std::size_t size() const;

private:
    mutable std::mutex mu_;
    std::set<Bytes32> seen_;
};

// ---------------------------------------------------------------------------
// Mock verifier (see header notes: proof_bytes are NOT a real ZK proof)
// ---------------------------------------------------------------------------
class LocalMockZKVerifier final : public IZKVerifier {
public:
    explicit LocalMockZKVerifier(std::shared_ptr<NullifierRegistry> registry,
                                 std::int64_t freshness_window_sec = kDefaultFreshnessWindowSec);

    VerificationResult verify(const ZKProofPayload& payload,
                              std::span<const std::uint8_t, 32> expected_nonce,
                              std::int64_t now_unix) override;

private:
    std::shared_ptr<NullifierRegistry> registry_;
    std::int64_t window_;
};

// Digest the mock proof commits to (public inputs only).
Bytes32 mock_proof_digest(const Bytes32& identity_commitment, const Bytes32& nullifier,
                          const Bytes32& challenge_nonce, std::int64_t timestamp_unix);

// Prover side (runs on the user's device). Builds a payload whose commitment
// and nullifier are derived from the local attestation secret.
ZKProofPayload make_mock_proof(std::span<const std::uint8_t, 32> attestation_secret,
                               std::span<const std::uint8_t, 32> user_salt,
                               std::string_view domain_separator,
                               std::span<const std::uint8_t, 32> challenge_nonce,
                               std::int64_t timestamp_unix);

}  // namespace zkg::zk
