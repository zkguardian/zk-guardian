#include "zkg/zk_identity.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <utility>

namespace zkg::zk {

namespace {

constexpr std::string_view kCommitTag = "zk-guardian:commitment:v1";
constexpr std::string_view kNullifierTag = "zk-guardian:nullifier:v1";
constexpr std::string_view kMockProofTag = "zk-guardian:mock-proof:v1";

// Streaming BLAKE2b-256 with u64 big-endian length prefixes on every field.
class LpHasher {
public:
    LpHasher() {
        ensure_sodium();
        if (crypto_generichash_init(&st_, nullptr, 0, kHashSize) != 0) {
            throw std::runtime_error("crypto_generichash_init failed");
        }
    }
    ~LpHasher() { sodium_memzero(&st_, sizeof st_); }
    LpHasher(const LpHasher&) = delete;
    LpHasher& operator=(const LpHasher&) = delete;

    void field(std::span<const std::uint8_t> data) {
        std::array<std::uint8_t, 8> len{};
        const auto n = static_cast<std::uint64_t>(data.size());
        for (std::size_t i = 0; i < 8; ++i) {
            len[i] = static_cast<std::uint8_t>((n >> (56 - 8 * i)) & 0xFFU);
        }
        crypto_generichash_update(&st_, len.data(), len.size());
        if (!data.empty()) crypto_generichash_update(&st_, data.data(), data.size());
    }
    void field(std::string_view s) {
        field(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(s.data()), s.size()));
    }
    void field_i64(std::int64_t v) {
        std::array<std::uint8_t, 8> b{};
        const auto u = static_cast<std::uint64_t>(v);
        for (std::size_t i = 0; i < 8; ++i) b[i] = static_cast<std::uint8_t>((u >> (56 - 8 * i)) & 0xFFU);
        field(b);
    }
    Bytes32 finish() {
        Bytes32 out{};
        crypto_generichash_final(&st_, out.data(), out.size());
        return out;
    }

private:
    crypto_generichash_state st_{};
};

}  // namespace

Bytes32 compute_identity_commitment(std::span<const std::uint8_t, 32> attestation_secret,
                                    std::span<const std::uint8_t, 32> user_salt) {
    LpHasher h;
    h.field(kCommitTag);
    h.field(attestation_secret);
    h.field(user_salt);
    return h.finish();
}

Bytes32 compute_nullifier(std::string_view domain_separator,
                          std::span<const std::uint8_t, 32> attestation_secret) {
    if (domain_separator.empty()) throw std::invalid_argument("domain_separator must not be empty");
    LpHasher h;
    h.field(kNullifierTag);
    h.field(domain_separator);
    h.field(attestation_secret);
    return h.finish();
}

std::string recovery_domain(std::string_view account_id, std::uint64_t epoch) {
    std::string d = "zk-guardian:recovery:v1:";
    d.append(account_id);
    d.push_back(':');
    d.append(std::to_string(epoch));
    return d;
}

const char* to_string(VerifyStatus s) noexcept {
    switch (s) {
        case VerifyStatus::Ok: return "Ok";
        case VerifyStatus::MalformedProof: return "MalformedProof";
        case VerifyStatus::InvalidProof: return "InvalidProof";
        case VerifyStatus::StaleTimestamp: return "StaleTimestamp";
        case VerifyStatus::NonceMismatch: return "NonceMismatch";
        case VerifyStatus::NullifierReplayed: return "NullifierReplayed";
    }
    return "Unknown";
}

bool NullifierRegistry::try_consume(const Bytes32& nullifier) {
    std::lock_guard<std::mutex> lock(mu_);
    return seen_.insert(nullifier).second;
}

bool NullifierRegistry::contains(const Bytes32& nullifier) const {
    std::lock_guard<std::mutex> lock(mu_);
    return seen_.count(nullifier) != 0;
}

std::size_t NullifierRegistry::size() const {
    std::lock_guard<std::mutex> lock(mu_);
    return seen_.size();
}

Bytes32 mock_proof_digest(const Bytes32& identity_commitment, const Bytes32& nullifier,
                          const Bytes32& challenge_nonce, std::int64_t timestamp_unix) {
    LpHasher h;
    h.field(kMockProofTag);
    h.field(identity_commitment);
    h.field(nullifier);
    h.field(challenge_nonce);
    h.field_i64(timestamp_unix);
    return h.finish();
}

LocalMockZKVerifier::LocalMockZKVerifier(std::shared_ptr<NullifierRegistry> registry,
                                         std::int64_t freshness_window_sec)
    : registry_(std::move(registry)), window_(freshness_window_sec) {
    if (!registry_) throw std::invalid_argument("NullifierRegistry must not be null");
    if (window_ <= 0) throw std::invalid_argument("freshness window must be positive");
}

VerificationResult LocalMockZKVerifier::verify(const ZKProofPayload& payload,
                                               std::span<const std::uint8_t, 32> expected_nonce,
                                               std::int64_t now_unix) {
    ensure_sodium();

    // 1. Structural integrity.
    if (payload.proof_bytes.size() != kMockProofSize || payload.proof_bytes[0] != kMockProofVersion) {
        return {VerifyStatus::MalformedProof, "proof_bytes has unexpected size or version"};
    }
    if (sodium_is_zero(payload.nullifier.data(), payload.nullifier.size()) == 1 ||
        sodium_is_zero(payload.identity_commitment.data(), payload.identity_commitment.size()) == 1) {
        return {VerifyStatus::MalformedProof, "all-zero commitment or nullifier"};
    }

    // 2. Proof binds the public inputs (stand-in for a real SNARK check).
    const Bytes32 expected = mock_proof_digest(payload.identity_commitment, payload.nullifier,
                                               payload.challenge_nonce, payload.timestamp_unix);
    if (sodium_memcmp(expected.data(), payload.proof_bytes.data() + 1, kHashSize) != 0) {
        return {VerifyStatus::InvalidProof, "proof does not bind the supplied public inputs"};
    }

    // 3. Challenge nonce issued by this verifier's owner.
    if (sodium_memcmp(payload.challenge_nonce.data(), expected_nonce.data(), kHashSize) != 0) {
        return {VerifyStatus::NonceMismatch, "challenge nonce does not match"};
    }

    // 4. Freshness (computed without overflow for any int64 inputs).
    const std::int64_t ts = payload.timestamp_unix;
    const bool too_old = ts < now_unix && (now_unix - ts) > window_;
    const bool too_new = ts > now_unix && (ts - now_unix) > window_;
    if (too_old || too_new) {
        return {VerifyStatus::StaleTimestamp, "timestamp outside +/- freshness window"};
    }

    // 5. Replay protection: consume the nullifier LAST, only when everything
    //    else passed, so a bad request cannot burn a legitimate nullifier.
    if (!registry_->try_consume(payload.nullifier)) {
        return {VerifyStatus::NullifierReplayed, "nullifier already used"};
    }
    return {VerifyStatus::Ok, "verified"};
}

ZKProofPayload make_mock_proof(std::span<const std::uint8_t, 32> attestation_secret,
                               std::span<const std::uint8_t, 32> user_salt,
                               std::string_view domain_separator,
                               std::span<const std::uint8_t, 32> challenge_nonce,
                               std::int64_t timestamp_unix) {
    ZKProofPayload p;
    p.identity_commitment = compute_identity_commitment(attestation_secret, user_salt);
    p.nullifier = compute_nullifier(domain_separator, attestation_secret);
    std::copy(challenge_nonce.begin(), challenge_nonce.end(), p.challenge_nonce.begin());
    p.timestamp_unix = timestamp_unix;
    const Bytes32 digest =
        mock_proof_digest(p.identity_commitment, p.nullifier, p.challenge_nonce, timestamp_unix);
    p.proof_bytes.reserve(kMockProofSize);
    p.proof_bytes.push_back(kMockProofVersion);
    p.proof_bytes.insert(p.proof_bytes.end(), digest.begin(), digest.end());
    return p;
}

}  // namespace zkg::zk
