// zk_dleq.hpp - A REAL, verifiable zero-knowledge proof behind IZKVerifier.
//
// ============================================================================
// WHAT THIS PROVES
// ============================================================================
// Group: ristretto255 (prime order L ~ 2^252), built into libsodium >= 1.0.18,
// so this needs no new dependency on Linux, macOS, or Windows/vcpkg.
//
//   x  = scalar_reduce( BLAKE2b-512( LP(tag) || LP(attestation_secret) || LP(user_salt) ) )
//   G  = ristretto255 base point
//   Hd = ristretto255_from_hash( BLAKE2b-512( LP(tag) || LP(domain) ) )   (nobody knows log_G(Hd))
//   identity_commitment C = x*G      (enrolled with every guardian)
//   nullifier           N = x*Hd     (one per (human, domain); domain = account + epoch)
//
// Non-interactive Chaum-Pedersen proof of discrete-log equality (Fiat-Shamir):
//   Prover:   k <- random,  A = k*G,  B = k*Hd
//             c = H( tag, domain, Hd, C, N, A, B, challenge_nonce, timestamp, context )
//             s = k + c*x                      proof_bytes = 0x02 || c || s   (65 bytes)
//   Verifier: A' = s*G - c*C,  B' = s*Hd - c*N,  accept iff H(..., A', B', ...) == c
//
// The proof shows: "I know the x behind the ENROLLED commitment C, and N was
// computed from that same x for THIS domain, in THIS challenge session, for
// THIS requester key". It reveals nothing about x (honest-verifier ZK; the
// Fiat-Shamir transform is secure in the random-oracle model). Without x,
// forging a proof means solving discrete log in ristretto255.
//
// Compared with the mock: forging is now infeasible, the domain is enforced
// by the verifier (the mock could not check it), and the requester's session
// key is bound into the proof, so a man-in-the-middle cannot swap it.
//
// ============================================================================
// WHAT IT DOES NOT PROVE (still needs a SNARK or ring signature)
// ============================================================================
// * That attestation_secret was issued to a unique human by a trusted
//   attester. That needs a set-membership proof against the attester's
//   registry (Semaphore-style Merkle proof in Groth16/PLONK, or a ring
//   signature over registered commitments). Today, uniqueness rests on the
//   guardians having enrolled C for this account.
// * Sybil resistance across accounts: a person with a fresh salt gets a fresh
//   C and N. Per account, guardians only accept the enrolled C, so this does
//   not help an attacker take over someone else's account.
#pragma once

#include "zkg/secure_bytes.hpp"
#include "zkg/zk_identity.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>

namespace zkg::zk::dleq {

inline constexpr std::uint8_t kProofVersion = 0x02;
inline constexpr std::size_t kProofSize = 1 + 32 + 32;  // version || c || s

// Secret identity scalar x (32 bytes, reduced mod L). Keep it in SecureBytes.
SecureBytes derive_identity_scalar(std::span<const std::uint8_t, 32> attestation_secret,
                                   std::span<const std::uint8_t, 32> user_salt);

// C = x*G. This is what guardians store at enrollment.
Bytes32 identity_commitment(std::span<const std::uint8_t, 32> attestation_secret,
                            std::span<const std::uint8_t, 32> user_salt);

// Hd: per-domain generator with unknown discrete log.
Bytes32 domain_generator(std::string_view domain);

// N = x*Hd.
Bytes32 nullifier(std::string_view domain, std::span<const std::uint8_t, 32> attestation_secret,
                  std::span<const std::uint8_t, 32> user_salt);

// Prover (user's device). context_binding = requester's kx public key.
ZKProofPayload make_proof(std::span<const std::uint8_t, 32> attestation_secret,
                          std::span<const std::uint8_t, 32> user_salt, std::string_view domain,
                          std::span<const std::uint8_t, 32> challenge_nonce,
                          std::int64_t timestamp_unix, const Bytes32& context_binding);

// Pure cryptographic check of proof_bytes against the payload's public
// inputs and the domain. No freshness, nonce, or replay checks.
VerifyStatus check_proof(const ZKProofPayload& payload, std::string_view domain);

// Full verifier: structure -> proof -> nonce -> freshness -> nullifier.
class DleqZKVerifier final : public IZKVerifier {
public:
    DleqZKVerifier(std::shared_ptr<NullifierRegistry> registry, std::string domain,
                   std::int64_t freshness_window_sec = kDefaultFreshnessWindowSec);

    VerificationResult verify(const ZKProofPayload& payload,
                              std::span<const std::uint8_t, 32> expected_nonce,
                              std::int64_t now_unix) override;

    [[nodiscard]] const std::string& domain() const noexcept { return domain_; }

private:
    std::shared_ptr<NullifierRegistry> registry_;
    std::string domain_;
    std::int64_t window_;
};

}  // namespace zkg::zk::dleq
