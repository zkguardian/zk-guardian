#include "zkg/zk_dleq.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>
#include <utility>

namespace zkg::zk::dleq {

static_assert(crypto_core_ristretto255_BYTES == 32);
static_assert(crypto_core_ristretto255_SCALARBYTES == 32);
static_assert(crypto_core_ristretto255_HASHBYTES == 64);
static_assert(crypto_core_ristretto255_NONREDUCEDSCALARBYTES == 64);

namespace {

constexpr std::string_view kScalarTag = "zk-guardian:dleq:identity-scalar:v1";
constexpr std::string_view kDomainTag = "zk-guardian:dleq:domain-generator:v1";
constexpr std::string_view kChallengeTag = "zk-guardian:dleq:challenge:v1";

using Wide = std::array<std::uint8_t, 64>;

// BLAKE2b-512 over u64-BE length-prefixed fields.
class Transcript {
public:
    Transcript() {
        ensure_sodium();
        if (crypto_generichash_init(&st_, nullptr, 0, 64) != 0) {
            throw std::runtime_error("crypto_generichash_init failed");
        }
    }
    ~Transcript() { sodium_memzero(&st_, sizeof st_); }
    Transcript(const Transcript&) = delete;
    Transcript& operator=(const Transcript&) = delete;

    Transcript& field(std::span<const std::uint8_t> d) {
        std::array<std::uint8_t, 8> len{};
        const auto n = static_cast<std::uint64_t>(d.size());
        for (std::size_t i = 0; i < 8; ++i) len[i] = static_cast<std::uint8_t>((n >> (56 - 8 * i)) & 0xFFU);
        crypto_generichash_update(&st_, len.data(), len.size());
        if (!d.empty()) crypto_generichash_update(&st_, d.data(), d.size());
        return *this;
    }
    Transcript& field(std::string_view s) {
        return field(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(s.data()), s.size()));
    }
    Transcript& field_i64(std::int64_t v) {
        std::array<std::uint8_t, 8> b{};
        const auto u = static_cast<std::uint64_t>(v);
        for (std::size_t i = 0; i < 8; ++i) b[i] = static_cast<std::uint8_t>((u >> (56 - 8 * i)) & 0xFFU);
        return field(b);
    }
    void finish(std::span<std::uint8_t, 64> out) { crypto_generichash_final(&st_, out.data(), 64); }

private:
    crypto_generichash_state st_{};
};

Bytes32 challenge_scalar(std::string_view domain, const Bytes32& hd, const Bytes32& c_point,
                         const Bytes32& n_point, const Bytes32& a, const Bytes32& b,
                         const Bytes32& nonce, std::int64_t ts, const Bytes32& context) {
    Wide wide{};
    Transcript t;
    t.field(kChallengeTag).field(domain).field(hd).field(c_point).field(n_point).field(a).field(b)
        .field(nonce).field_i64(ts).field(context);
    t.finish(wide);
    Bytes32 c{};
    crypto_core_ristretto255_scalar_reduce(c.data(), wide.data());
    return c;
}

// Canonical encoding AND not the identity element (all-zero encoding), which
// libsodium's is_valid_point accepts but which would make C or N meaningless.
bool valid_point(const Bytes32& p) {
    return sodium_is_zero(p.data(), p.size()) == 0 &&
           crypto_core_ristretto255_is_valid_point(p.data()) == 1;
}

// out = s*P - c*Q. Returns false if any step yields the identity or fails.
bool lin_comb(Bytes32& out, const Bytes32& s, const Bytes32* p_or_base, const Bytes32& c, const Bytes32& q) {
    Bytes32 sp{};
    Bytes32 cq{};
    const int rc1 = p_or_base == nullptr ? crypto_scalarmult_ristretto255_base(sp.data(), s.data())
                                         : crypto_scalarmult_ristretto255(sp.data(), s.data(), p_or_base->data());
    if (rc1 != 0) return false;
    if (crypto_scalarmult_ristretto255(cq.data(), c.data(), q.data()) != 0) return false;
    return crypto_core_ristretto255_sub(out.data(), sp.data(), cq.data()) == 0;
}

}  // namespace

SecureBytes derive_identity_scalar(std::span<const std::uint8_t, 32> attestation_secret,
                                   std::span<const std::uint8_t, 32> user_salt) {
    SecureBytes wide(64);
    {
        Transcript t;
        t.field(kScalarTag).field(attestation_secret).field(user_salt);
        t.finish(std::span<std::uint8_t, 64>(wide.data(), 64));
    }
    SecureBytes x(32);
    crypto_core_ristretto255_scalar_reduce(x.data(), wide.data());
    if (x.is_all_zero()) throw std::runtime_error("identity scalar reduced to zero");  // ~2^-252
    return x;
}

Bytes32 identity_commitment(std::span<const std::uint8_t, 32> attestation_secret,
                            std::span<const std::uint8_t, 32> user_salt) {
    const SecureBytes x = derive_identity_scalar(attestation_secret, user_salt);
    Bytes32 c{};
    if (crypto_scalarmult_ristretto255_base(c.data(), x.data()) != 0) {
        throw std::runtime_error("commitment computation failed");
    }
    return c;
}

Bytes32 domain_generator(std::string_view domain) {
    if (domain.empty()) throw std::invalid_argument("domain must not be empty");
    Wide wide{};
    Transcript t;
    t.field(kDomainTag).field(domain);
    t.finish(wide);
    Bytes32 hd{};
    crypto_core_ristretto255_from_hash(hd.data(), wide.data());
    return hd;
}

Bytes32 nullifier(std::string_view domain, std::span<const std::uint8_t, 32> attestation_secret,
                  std::span<const std::uint8_t, 32> user_salt) {
    const SecureBytes x = derive_identity_scalar(attestation_secret, user_salt);
    const Bytes32 hd = domain_generator(domain);
    Bytes32 n{};
    if (crypto_scalarmult_ristretto255(n.data(), x.data(), hd.data()) != 0) {
        throw std::runtime_error("nullifier computation failed");
    }
    return n;
}

ZKProofPayload make_proof(std::span<const std::uint8_t, 32> attestation_secret,
                          std::span<const std::uint8_t, 32> user_salt, std::string_view domain,
                          std::span<const std::uint8_t, 32> challenge_nonce,
                          std::int64_t timestamp_unix, const Bytes32& context_binding) {
    const SecureBytes x = derive_identity_scalar(attestation_secret, user_salt);
    const Bytes32 hd = domain_generator(domain);

    ZKProofPayload p;
    if (crypto_scalarmult_ristretto255_base(p.identity_commitment.data(), x.data()) != 0 ||
        crypto_scalarmult_ristretto255(p.nullifier.data(), x.data(), hd.data()) != 0) {
        throw std::runtime_error("public input computation failed");
    }
    std::copy(challenge_nonce.begin(), challenge_nonce.end(), p.challenge_nonce.begin());
    p.timestamp_unix = timestamp_unix;
    p.context_binding = context_binding;

    SecureBytes k(32);
    Bytes32 a{};
    Bytes32 b{};
    do {
        crypto_core_ristretto255_scalar_random(k.data());
    } while (crypto_scalarmult_ristretto255_base(a.data(), k.data()) != 0 ||
             crypto_scalarmult_ristretto255(b.data(), k.data(), hd.data()) != 0);

    const Bytes32 c = challenge_scalar(domain, hd, p.identity_commitment, p.nullifier, a, b,
                                       p.challenge_nonce, timestamp_unix, context_binding);
    SecureBytes cx(32);
    Bytes32 s{};
    crypto_core_ristretto255_scalar_mul(cx.data(), c.data(), x.data());
    crypto_core_ristretto255_scalar_add(s.data(), k.data(), cx.data());

    p.proof_bytes.reserve(kProofSize);
    p.proof_bytes.push_back(kProofVersion);
    p.proof_bytes.insert(p.proof_bytes.end(), c.begin(), c.end());
    p.proof_bytes.insert(p.proof_bytes.end(), s.begin(), s.end());
    return p;  // x, k, cx wiped by SecureBytes destructors
}

VerifyStatus check_proof(const ZKProofPayload& payload, std::string_view domain) {
    ensure_sodium();
    if (domain.empty()) return VerifyStatus::MalformedProof;
    if (payload.proof_bytes.size() != kProofSize || payload.proof_bytes[0] != kProofVersion) {
        return VerifyStatus::MalformedProof;
    }
    if (!valid_point(payload.identity_commitment) || !valid_point(payload.nullifier)) {
        return VerifyStatus::MalformedProof;  // rejects identity and non-canonical encodings
    }
    Bytes32 c{};
    Bytes32 s{};
    std::copy_n(payload.proof_bytes.begin() + 1, 32, c.begin());
    std::copy_n(payload.proof_bytes.begin() + 33, 32, s.begin());

    const Bytes32 hd = domain_generator(domain);
    Bytes32 a{};
    Bytes32 b{};
    if (!lin_comb(a, s, nullptr, c, payload.identity_commitment) ||
        !lin_comb(b, s, &hd, c, payload.nullifier)) {
        return VerifyStatus::InvalidProof;
    }
    const Bytes32 expected = challenge_scalar(domain, hd, payload.identity_commitment, payload.nullifier,
                                              a, b, payload.challenge_nonce, payload.timestamp_unix,
                                              payload.context_binding);
    return sodium_memcmp(expected.data(), c.data(), 32) == 0 ? VerifyStatus::Ok : VerifyStatus::InvalidProof;
}

DleqZKVerifier::DleqZKVerifier(std::shared_ptr<NullifierRegistry> registry, std::string domain,
                               std::int64_t freshness_window_sec)
    : registry_(std::move(registry)), domain_(std::move(domain)), window_(freshness_window_sec) {
    if (!registry_) throw std::invalid_argument("NullifierRegistry must not be null");
    if (domain_.empty()) throw std::invalid_argument("domain must not be empty");
    if (window_ <= 0) throw std::invalid_argument("freshness window must be positive");
}

VerificationResult DleqZKVerifier::verify(const ZKProofPayload& payload,
                                          std::span<const std::uint8_t, 32> expected_nonce,
                                          std::int64_t now_unix) {
    const VerifyStatus proof = check_proof(payload, domain_);
    if (proof == VerifyStatus::MalformedProof) return {proof, "malformed DLEQ proof or public inputs"};
    if (proof != VerifyStatus::Ok) return {proof, "DLEQ proof does not verify"};

    if (sodium_memcmp(payload.challenge_nonce.data(), expected_nonce.data(), 32) != 0) {
        return {VerifyStatus::NonceMismatch, "challenge nonce does not match"};
    }
    const std::int64_t ts = payload.timestamp_unix;
    const bool too_old = ts < now_unix && (now_unix - ts) > window_;
    const bool too_new = ts > now_unix && (ts - now_unix) > window_;
    if (too_old || too_new) return {VerifyStatus::StaleTimestamp, "timestamp outside +/- freshness window"};

    if (!registry_->try_consume(payload.nullifier)) {
        return {VerifyStatus::NullifierReplayed, "nullifier already used"};
    }
    return {VerifyStatus::Ok, "verified (DLEQ)"};
}

}  // namespace zkg::zk::dleq
