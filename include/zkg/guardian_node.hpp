// guardian_node.hpp - A guardian peer that holds one sealed shard and
// releases it (re-sealed to the requester) only after a valid, fresh,
// non-replayed ZK proof bound to a challenge it issued.
//
// Transport: blocking TCP on 127.0.0.1 with an OS-assigned (ephemeral) port.
// One request per connection, handled sequentially on the node's own accept
// thread. Each connection gets I/O timeouts so a stalled peer cannot pin the
// node, and frames above 64 KiB are refused from the header alone.
#pragma once

#include "zkg/protocol.hpp"
#include "zkg/secure_bytes.hpp"
#include "zkg/shard_vault.hpp"
#include "zkg/zk_dleq.hpp"
#include "zkg/zk_identity.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace zkg::node {

// Wall-clock seconds since the Unix epoch.
std::int64_t system_unix_now();

enum class VerifierKind : std::uint8_t {
    Dleq,  // real Chaum-Pedersen zero-knowledge proof (default; see zk_dleq.hpp)
    Mock,  // Part 2 LocalMockZKVerifier, kept for comparison/tests only
};

struct GuardianConfig {
    std::string guardian_id;
    std::string account_id;
    Bytes32 enrolled_commitment{};      // identity_commitment registered at enrollment
    VerifierKind verifier = VerifierKind::Dleq;
    SecureBytes storage_key;            // guardian-local key the shard is sealed under
    vault::SealedShard sealed_shard;    // the one shard this guardian holds
    std::function<std::int64_t()> clock = system_unix_now;
    std::int64_t challenge_ttl_sec = zk::kDefaultFreshnessWindowSec;
    std::size_t max_pending_challenges = 1024;
    int io_timeout_ms = 3000;

    // Time-lock and veto (Dleq verifier only). With a delay, a valid proof starts
    // a pending release instead of releasing at once; the owner's other devices
    // can cancel it with the enrolled Ed25519 veto key.
    std::int64_t release_delay_sec = 0;
    std::optional<Bytes32> veto_public_key;  // Ed25519 public key
    std::size_t max_pending_per_owner = 3;

    // Spent nullifiers are appended here (fsync before any shard leaves) and
    // reloaded on start, so a restart does not reset replay protection.
    std::string spent_store_path;

    // Challenge rate limits. Global: all callers together. Per source: each
    // network address on its own, so one flooder cannot use up the global budget
    // (0 disables it). Addresses tracked at once are capped.
    std::size_t max_challenges_per_window = 120;
    std::size_t max_challenges_per_source_window = 20;
    std::size_t max_tracked_sources = 4096;
    std::int64_t rate_window_sec = 60;

    // Open challenges for the enrolled account are evicted last, so a flood of
    // challenge requests for other account ids cannot push out the real owner's
    // challenge before the proof arrives. At most this many are kept protected.
    std::size_t max_protected_challenges = 16;

    // One uniform `Denied` for every failure before a proof is checked, so a
    // probe cannot learn whether an account or commitment is enrolled here.
    bool uniform_errors = true;

    // Public recovery-passphrase parameters for the enrolled account, served on
    // PARAMS_REQ. Unknown accounts (or none set) get stable fake values derived
    // from a per-guardian random key, so the answer reveals nothing.
    std::optional<proto::ParamsResponse> identity_params;

    // Guardian identity key (Ed25519, 64-byte libsodium secret key) that signs
    // every reply. The owner pins the public half at enrollment. Generated at
    // start-up if empty (fine for tests; a real guardian keeps it).
    SecureBytes identity_secret_key;
};

class GuardianNode {
public:
    explicit GuardianNode(GuardianConfig config);
    ~GuardianNode();
    GuardianNode(const GuardianNode&) = delete;
    GuardianNode& operator=(const GuardianNode&) = delete;

    // Binds 127.0.0.1:0, starts the accept thread. Throws on failure.
    void start();
    // Idempotent. Stops accepting and joins the thread.
    void stop();

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }
    [[nodiscard]] const std::string& guardian_id() const noexcept { return cfg_.guardian_id; }
    [[nodiscard]] const zk::NullifierRegistry& registry() const noexcept { return *registry_; }
    [[nodiscard]] std::size_t pending_challenges() const;
    [[nodiscard]] std::size_t requests_served() const noexcept { return served_.load(); }
    [[nodiscard]] const Bytes32& identity_public_key() const noexcept { return identity_pk_; }

    // Message handlers (public so they can be unit-tested without sockets).
    proto::ChallengeResponse handle_challenge(const proto::ChallengeRequest& req);
    proto::ShardRecoveryResponse handle_recovery(const proto::ShardRecoveryRequest& req);
    proto::ShardRecoveryResponse handle_claim(const proto::ClaimRequest& req);
    proto::CancelResponse handle_cancel(const proto::CancelRequest& req);
    proto::ParamsResponse handle_params(const proto::ParamsRequest& req) const;
    [[nodiscard]] std::size_t pending_releases() const;
    // False when the challenge rate limit is hit (the connection is then dropped).
    bool allow_challenge(std::int64_t now, const std::string& source = {});

private:
    void accept_loop();
    void serve_connection(std::uintptr_t raw_socket, const std::string& source = {});
    std::optional<Bytes32> consume_challenge(const Bytes32& nonce, std::int64_t now);
    proto::ShardRecoveryResponse release_to(const Bytes32& requester_kx_public_key);
    bool spend(const Bytes32& nullifier);  // registry + durable store
    proto::ErrorCode deny(proto::ErrorCode specific) const;

    struct Pending {
        Bytes32 nullifier{};
        Bytes32 requester_kx_public_key{};
        std::int64_t release_at = 0;
    };
    mutable std::mutex pending_mu_;
    std::map<proto::PendingId, Pending> pending_;
    std::mutex store_mu_;
    std::array<std::uint8_t, 32> fake_params_key_{};
    std::mutex rate_mu_;
    std::vector<std::int64_t> recent_challenges_;
    std::map<std::string, std::vector<std::int64_t>> recent_by_source_;

    GuardianConfig cfg_;
    std::shared_ptr<zk::NullifierRegistry> registry_;
    std::unique_ptr<zk::IZKVerifier> verifier_;

    mutable std::mutex challenges_mu_;
    struct OpenChallenge {
        std::int64_t issued_at = 0;
        bool protected_ = false;  // for the enrolled account
    };
    std::map<Bytes32, OpenChallenge> challenges_;  // nonce -> issue info

    std::uintptr_t listen_socket_;
    std::uint16_t port_ = 0;
    std::atomic<bool> running_{false};
    std::atomic<bool> stopping_{false};
    std::atomic<std::size_t> served_{0};
    std::thread thread_;
    Bytes32 identity_pk_{};
    void reply(std::uintptr_t raw_socket, proto::MsgType type, std::span<const std::uint8_t> request_payload,
               std::vector<std::uint8_t> payload) const;
};

// --- client side ------------------------------------------------------------
// Pass the guardian's pinned identity key to reject unsigned or forged replies.
// With nullptr the signature is stripped but not checked (tests, first contact).
namespace client {

proto::ChallengeResponse request_challenge(std::uint16_t port, const proto::ChallengeRequest& req,
                                           int timeout_ms = 3000, const Bytes32* guardian_identity = nullptr);

proto::ShardRecoveryResponse request_shard(std::uint16_t port,
                                           const proto::ShardRecoveryRequest& req,
                                           int timeout_ms = 3000, const Bytes32* guardian_identity = nullptr);

proto::ShardRecoveryResponse claim_shard(std::uint16_t port, const proto::ClaimRequest& req,
                                         int timeout_ms = 3000, const Bytes32* guardian_identity = nullptr);

proto::CancelResponse cancel_release(std::uint16_t port, const proto::CancelRequest& req,
                                     int timeout_ms = 3000, const Bytes32* guardian_identity = nullptr);

proto::ParamsResponse request_params(std::uint16_t port, const proto::ParamsRequest& req,
                                     int timeout_ms = 3000, const Bytes32* guardian_identity = nullptr);

// Sends arbitrary bytes and returns the reply frame, or std::nullopt if the
// guardian closed the connection without replying (used by hardening tests).
std::optional<proto::Frame> exchange_raw(std::uint16_t port, const std::vector<std::uint8_t>& bytes,
                                         int timeout_ms = 3000);

}  // namespace client

}  // namespace zkg::node
