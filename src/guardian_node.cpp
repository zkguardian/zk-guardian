#include "zkg/guardian_node.hpp"

#include "net_util.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <chrono>
#include <cstdint>
#include <exception>
#include <iterator>
#include <stdexcept>
#include <utility>

#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#endif

namespace zkg::node {

namespace {

net::socket_t to_sock(std::uintptr_t raw) { return static_cast<net::socket_t>(raw); }
std::uintptr_t from_sock(net::socket_t s) { return static_cast<std::uintptr_t>(s); }

proto::Frame read_frame(net::socket_t s) {
    std::array<std::uint8_t, proto::kHeaderSize> header{};
    net::recv_exact(s, header);
    const std::uint32_t length = proto::parse_frame_length(header);  // throws before allocating
    std::vector<std::uint8_t> body(length);
    net::recv_exact(s, body);
    return proto::decode_frame_body(body);
}

void write_frame(net::socket_t s, proto::MsgType type, std::vector<std::uint8_t> payload) {
    const auto bytes = proto::encode_frame(proto::Frame{type, std::move(payload)});
    net::send_all(s, bytes);
}

proto::Frame round_trip(std::uint16_t port, proto::MsgType type, std::vector<std::uint8_t> payload,
                        proto::MsgType expected, int timeout_ms, const Bytes32* guardian_identity) {
    auto sock = net::connect_ipv4("127.0.0.1", port, timeout_ms);
    const std::vector<std::uint8_t> request = payload;
    write_frame(sock.get(), type, std::move(payload));
    auto reply = read_frame(sock.get());
    if (reply.type != expected) throw proto::ProtocolError("unexpected reply message type");
    reply.payload = proto::open_signed_reply(reply.type, request, reply.payload, guardian_identity);
    return reply;
}

}  // namespace

std::int64_t system_unix_now() {
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

GuardianNode::GuardianNode(GuardianConfig config)
    : cfg_(std::move(config)),
      registry_(std::make_shared<zk::NullifierRegistry>()),
      listen_socket_(from_sock(net::kInvalidSocket)) {
    ensure_sodium();
    if (cfg_.identity_secret_key.size() == 0) {
        cfg_.identity_secret_key = SecureBytes(crypto_sign_SECRETKEYBYTES);
        crypto_sign_keypair(identity_pk_.data(), cfg_.identity_secret_key.data());
    } else if (cfg_.identity_secret_key.size() != crypto_sign_SECRETKEYBYTES) {
        throw std::invalid_argument("identity_secret_key must be a 64-byte Ed25519 secret key");
    } else {
        crypto_sign_ed25519_sk_to_pk(identity_pk_.data(), cfg_.identity_secret_key.data());
    }
    if (cfg_.guardian_id.empty() || cfg_.account_id.empty()) {
        throw std::invalid_argument("guardian_id and account_id are required");
    }
    if (cfg_.storage_key.size() != vault::kKeySize) {
        throw std::invalid_argument("storage_key must be 32 bytes");
    }
    if (cfg_.sealed_shard.meta.guardian_id != cfg_.guardian_id ||
        cfg_.sealed_shard.meta.account_id != cfg_.account_id) {
        throw std::invalid_argument("sealed shard metadata does not match guardian config");
    }
    if (!cfg_.clock) cfg_.clock = system_unix_now;
    randombytes_buf(fake_params_key_.data(), fake_params_key_.size());
    if (cfg_.release_delay_sec < 0) throw std::invalid_argument("release delay must not be negative");
    if (cfg_.release_delay_sec > 0 && cfg_.verifier != VerifierKind::Dleq) {
        throw std::invalid_argument("the time-lock needs the DLEQ verifier");
    }
    if (!cfg_.spent_store_path.empty()) {
        // Reload spent nullifiers: a restart must not reset replay protection.
        if (std::FILE* f = std::fopen(cfg_.spent_store_path.c_str(), "rb")) {
            Bytes32 n{};
            while (std::fread(n.data(), 1, n.size(), f) == n.size()) registry_->try_consume(n);
            std::fclose(f);
        }
    }
    if (cfg_.verifier == VerifierKind::Dleq) {
        // The verifier enforces the nullifier domain for this account + epoch.
        verifier_ = std::make_unique<zk::dleq::DleqZKVerifier>(
            registry_, zk::recovery_domain(cfg_.account_id, cfg_.sealed_shard.meta.epoch),
            cfg_.challenge_ttl_sec);
    } else {
        verifier_ = std::make_unique<zk::LocalMockZKVerifier>(registry_, cfg_.challenge_ttl_sec);
    }
}

GuardianNode::~GuardianNode() { stop(); }

void GuardianNode::start() {
    if (running_.exchange(true)) return;
    net::ensure_net();

    net::Socket sock(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (!sock.valid()) {
        running_ = false;
        throw net::NetError("socket() failed");
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(0);  // ephemeral
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(sock.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof addr) != 0 ||
        ::listen(sock.get(), 16) != 0) {
        running_ = false;
        throw net::NetError("bind/listen on 127.0.0.1:0 failed");
    }
    sockaddr_in bound{};
    socklen_t len = sizeof bound;
    if (::getsockname(sock.get(), reinterpret_cast<sockaddr*>(&bound), &len) != 0) {
        running_ = false;
        throw net::NetError("getsockname failed");
    }
    port_ = ntohs(bound.sin_port);

    // The node now owns the handle; stop() closes it.
    listen_socket_ = from_sock(sock.release());

    stopping_ = false;
    thread_ = std::thread([this] { accept_loop(); });
}

void GuardianNode::stop() {
    if (!running_.exchange(false)) return;
    stopping_ = true;
    // Wake the blocking accept() portably with a throwaway connection.
    try {
        auto wake = net::connect_ipv4("127.0.0.1", port_, 500);
    } catch (const std::exception&) {
        // Listener may already be gone; joining below is still safe.
    }
    if (thread_.joinable()) thread_.join();
    net::close_socket(to_sock(listen_socket_));
    listen_socket_ = from_sock(net::kInvalidSocket);
}

std::size_t GuardianNode::pending_challenges() const {
    std::lock_guard<std::mutex> lock(challenges_mu_);
    return challenges_.size();
}

namespace {
// Rate-limit key for a peer: its IP address (port ignored). Empty if unknown.
std::string source_key(const sockaddr_storage& peer) {
    char buf[64] = {};
    if (peer.ss_family == AF_INET) {
        const auto* a = reinterpret_cast<const sockaddr_in*>(&peer);
        if (::inet_ntop(AF_INET, &a->sin_addr, buf, sizeof buf) != nullptr) return buf;
    } else if (peer.ss_family == AF_INET6) {
        const auto* a = reinterpret_cast<const sockaddr_in6*>(&peer);
        if (::inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof buf) != nullptr) return buf;
    }
    return {};
}
}  // namespace

void GuardianNode::accept_loop() {
    const net::socket_t listener = to_sock(listen_socket_);
    while (!stopping_) {
        sockaddr_storage peer{};
        socklen_t peer_len = sizeof peer;
        net::socket_t c = ::accept(listener, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        if (c == net::kInvalidSocket) {
            if (stopping_) break;
            continue;
        }
        net::Socket conn(c);
        if (stopping_) break;
        serve_connection(from_sock(conn.get()), source_key(peer));
    }
}

void GuardianNode::reply(std::uintptr_t raw_socket, proto::MsgType type, std::span<const std::uint8_t> request_payload,
                         std::vector<std::uint8_t> payload) const {
    const auto m = proto::reply_signing_message(type, request_payload, payload);
    std::array<std::uint8_t, proto::kReplySigSize> sig{};
    crypto_sign_detached(sig.data(), nullptr, m.data(), m.size(), cfg_.identity_secret_key.data());
    payload.insert(payload.end(), sig.begin(), sig.end());
    write_frame(to_sock(raw_socket), type, std::move(payload));
}

void GuardianNode::serve_connection(std::uintptr_t raw_socket, const std::string& source) {
    const net::socket_t s = to_sock(raw_socket);
    net::set_io_timeouts(s, cfg_.io_timeout_ms);
    try {
        const proto::Frame req = read_frame(s);
        switch (req.type) {
            case proto::MsgType::ChallengeReq: {
                const auto msg = proto::decode_challenge_request(req.payload);
                if (!allow_challenge(cfg_.clock(), source)) return;  // rate limited: drop, no reply
                reply(raw_socket, proto::MsgType::ChallengeResp, req.payload, proto::encode(handle_challenge(msg)));
                break;
            }
            case proto::MsgType::ShardRecoveryReq: {
                proto::ShardRecoveryResponse resp;
                try {
                    resp = handle_recovery(proto::decode_shard_recovery_request(req.payload));
                } catch (const proto::ProtocolError&) {
                    resp.error = proto::ErrorCode::BadRequest;
                }
                reply(raw_socket, proto::MsgType::ShardRecoveryResp, req.payload, proto::encode(resp));
                break;
            }
            case proto::MsgType::ParamsReq: {
                const auto msg = proto::decode_params_request(req.payload);
                if (!allow_challenge(cfg_.clock(), source)) return;  // shares the challenge rate limit
                reply(raw_socket, proto::MsgType::ParamsResp, req.payload, proto::encode(handle_params(msg)));
                break;
            }
            case proto::MsgType::ClaimReq: {
                proto::ShardRecoveryResponse resp;
                try {
                    resp = handle_claim(proto::decode_claim_request(req.payload));
                } catch (const proto::ProtocolError&) {
                    resp.error = proto::ErrorCode::BadRequest;
                }
                reply(raw_socket, proto::MsgType::ShardRecoveryResp, req.payload, proto::encode(resp));
                break;
            }
            case proto::MsgType::CancelReq: {
                proto::CancelResponse resp;
                try {
                    resp = handle_cancel(proto::decode_cancel_request(req.payload));
                } catch (const proto::ProtocolError&) {
                    resp.cancelled = false;
                }
                reply(raw_socket, proto::MsgType::CancelResp, req.payload, proto::encode(resp));
                break;
            }
            default:
                // Response types are never valid as requests: drop silently.
                return;
        }
        ++served_;
    } catch (const std::exception&) {
        // Malformed / oversized / timed-out peers are dropped without a reply.
        // Nothing sensitive is logged.
    }
}

proto::ChallengeResponse GuardianNode::handle_challenge(const proto::ChallengeRequest& req) {
    // Challenges are issued for any account id, so a probe cannot learn which
    // accounts this guardian protects. The response is identical either way;
    // only the eviction order below differs, which a caller cannot observe
    // (a missing nonce and a bad proof both get the same uniform Denied).
    const std::int64_t now = cfg_.clock();
    proto::ChallengeResponse resp;
    randombytes_buf(resp.nonce.data(), resp.nonce.size());
    resp.timestamp_unix = now;
    const bool prot = !cfg_.account_id.empty() && req.account_id == cfg_.account_id && cfg_.max_protected_challenges > 0;

    std::lock_guard<std::mutex> lock(challenges_mu_);
    std::size_t protected_count = 0;
    for (auto it = challenges_.begin(); it != challenges_.end();) {
        if (now - it->second.issued_at > cfg_.challenge_ttl_sec) {
            it = challenges_.erase(it);
        } else {
            protected_count += it->second.protected_ ? 1U : 0U;
            ++it;
        }
    }
    auto evict_oldest = [&](bool want_protected) {
        auto victim = challenges_.end();
        for (auto it = challenges_.begin(); it != challenges_.end(); ++it) {
            if (it->second.protected_ != want_protected) continue;
            if (victim == challenges_.end() || it->second.issued_at < victim->second.issued_at) victim = it;
        }
        if (victim == challenges_.end()) return false;
        challenges_.erase(victim);
        return true;
    };
    if (prot && protected_count >= cfg_.max_protected_challenges) evict_oldest(true);
    if (challenges_.size() >= cfg_.max_pending_challenges) {
        // Bounded memory: evict the oldest unprotected challenge first.
        if (!evict_oldest(false)) evict_oldest(true);
    }
    challenges_.emplace(resp.nonce, OpenChallenge{now, prot});
    return resp;
}

std::optional<Bytes32> GuardianNode::consume_challenge(const Bytes32& nonce, std::int64_t now) {
    std::lock_guard<std::mutex> lock(challenges_mu_);
    auto it = challenges_.find(nonce);
    if (it == challenges_.end()) return std::nullopt;
    const std::int64_t issued = it->second.issued_at;
    challenges_.erase(it);  // single use, even if the proof later fails
    if (now - issued > cfg_.challenge_ttl_sec) return std::nullopt;
    return nonce;
}

proto::ErrorCode GuardianNode::deny(proto::ErrorCode specific) const {
    return cfg_.uniform_errors ? proto::ErrorCode::Denied : specific;
}

bool GuardianNode::allow_challenge(std::int64_t now, const std::string& source) {
    std::lock_guard<std::mutex> lock(rate_mu_);
    const auto expired = [&](std::int64_t t) { return now - t >= cfg_.rate_window_sec; };
    std::erase_if(recent_challenges_, expired);
    std::vector<std::int64_t>* bucket = nullptr;
    if (cfg_.max_challenges_per_source_window > 0 && !source.empty()) {
        for (auto it = recent_by_source_.begin(); it != recent_by_source_.end();) {
            std::erase_if(it->second, expired);
            it = it->second.empty() ? recent_by_source_.erase(it) : std::next(it);
        }
        auto found = recent_by_source_.find(source);
        if (found == recent_by_source_.end() && recent_by_source_.size() >= cfg_.max_tracked_sources) {
            // Table full: drop the source whose newest request is oldest.
            auto stalest = recent_by_source_.begin();
            for (auto it = recent_by_source_.begin(); it != recent_by_source_.end(); ++it) {
                if (it->second.back() < stalest->second.back()) stalest = it;
            }
            recent_by_source_.erase(stalest);
        }
        bucket = &recent_by_source_[source];
        if (bucket->size() >= cfg_.max_challenges_per_source_window) return false;
    }
    if (recent_challenges_.size() >= cfg_.max_challenges_per_window) return false;
    recent_challenges_.push_back(now);
    if (bucket != nullptr) bucket->push_back(now);
    return true;
}

std::size_t GuardianNode::pending_releases() const {
    std::lock_guard<std::mutex> lock(pending_mu_);
    return pending_.size();
}

bool GuardianNode::spend(const Bytes32& nullifier) {
    std::lock_guard<std::mutex> lock(store_mu_);
    if (!registry_->try_consume(nullifier)) return false;
    if (!cfg_.spent_store_path.empty()) {
        // Durable before the shard leaves: append, flush, fsync.
        std::FILE* f = std::fopen(cfg_.spent_store_path.c_str(), "ab");
        bool ok = f != nullptr && std::fwrite(nullifier.data(), 1, nullifier.size(), f) == nullifier.size() &&
                  std::fflush(f) == 0;
#if defined(_WIN32)
        ok = ok && _commit(_fileno(f)) == 0;
#else
        ok = ok && ::fsync(::fileno(f)) == 0;
#endif
        if (f != nullptr) std::fclose(f);
        if (!ok) throw std::runtime_error("could not persist spent nullifier");
    }
    return true;
}

proto::ShardRecoveryResponse GuardianNode::release_to(const Bytes32& requester_kx_public_key) {
    proto::ShardRecoveryResponse resp;
    auto share = vault::unseal(cfg_.sealed_shard, cfg_.storage_key.view());
    if (!share) {
        resp.error = proto::ErrorCode::InternalError;
        return resp;
    }
    Bytes32 server_pk{};
    SecureBytes server_sk(crypto_kx_SECRETKEYBYTES);
    crypto_kx_keypair(server_pk.data(), server_sk.data());
    SecureBytes rx(crypto_kx_SESSIONKEYBYTES);
    SecureBytes tx(crypto_kx_SESSIONKEYBYTES);
    if (crypto_kx_server_session_keys(rx.data(), tx.data(), server_pk.data(), server_sk.data(),
                                      requester_kx_public_key.data()) != 0) {
        resp.error = proto::ErrorCode::BadRequest;
        return resp;
    }
    resp.sealed = vault::seal(share->view(), tx.view(), cfg_.sealed_shard.meta);
    resp.guardian_kx_public_key = server_pk;
    resp.error = proto::ErrorCode::Ok;
    return resp;  // share, server_sk, rx, tx are zeroized by SecureBytes destructors
}

proto::ShardRecoveryResponse GuardianNode::handle_recovery(const proto::ShardRecoveryRequest& req) {
    proto::ShardRecoveryResponse resp;
    const std::int64_t now = cfg_.clock();

    if (req.guardian_id != cfg_.guardian_id) {
        resp.error = deny(proto::ErrorCode::WrongGuardian);
        return resp;
    }
    if (req.account_id != cfg_.account_id) {
        resp.error = deny(proto::ErrorCode::UnknownAccount);
        return resp;
    }
    if (sodium_memcmp(req.proof.identity_commitment.data(), cfg_.enrolled_commitment.data(),
                      cfg_.enrolled_commitment.size()) != 0) {
        resp.error = deny(proto::ErrorCode::CommitmentMismatch);
        return resp;
    }
    const auto nonce = consume_challenge(req.proof.challenge_nonce, now);
    if (!nonce) {
        resp.error = proto::ErrorCode::UnknownChallenge;
        return resp;
    }
    // Reject a requester key that can never be answered BEFORE anything is spent.
    {
        Bytes32 probe_pk{};
        SecureBytes probe_sk(crypto_kx_SECRETKEYBYTES);
        crypto_kx_keypair(probe_pk.data(), probe_sk.data());
        SecureBytes rx(crypto_kx_SESSIONKEYBYTES);
        SecureBytes tx(crypto_kx_SESSIONKEYBYTES);
        if (crypto_kx_server_session_keys(rx.data(), tx.data(), probe_pk.data(), probe_sk.data(),
                                          req.requester_kx_public_key.data()) != 0) {
            resp.error = proto::ErrorCode::BadRequest;
            return resp;
        }
    }
    // Bind the proof to the requester key carried in THIS request: if anyone
    // swapped the key in transit, the DLEQ transcript no longer matches.
    zk::ZKProofPayload proof = req.proof;
    proof.context_binding = req.requester_kx_public_key;

    if (cfg_.verifier != VerifierKind::Dleq) {
        // Legacy mock path: verify-and-spend in one step, release at once.
        const zk::VerificationResult vr = verifier_->verify(proof, std::span<const std::uint8_t, 32>(*nonce), now);
        if (!vr.ok()) {
            resp.error = proto::from_verify_status(vr.status);
            return resp;
        }
        return release_to(req.requester_kx_public_key);
    }

    const zk::VerifyStatus st =
        zk::dleq::check_proof(proof, zk::recovery_domain(cfg_.account_id, cfg_.sealed_shard.meta.epoch));
    if (st != zk::VerifyStatus::Ok) {
        resp.error = proto::from_verify_status(st);
        return resp;
    }
    const std::int64_t ts = proof.timestamp_unix;
    if ((ts < now && now - ts > cfg_.challenge_ttl_sec) || (ts > now && ts - now > cfg_.challenge_ttl_sec)) {
        resp.error = proto::ErrorCode::StaleTimestamp;
        return resp;
    }
    // The nullifier is spent only when a shard actually leaves this guardian.
    if (registry_->contains(proof.nullifier)) {
        resp.error = proto::ErrorCode::NullifierReplayed;
        return resp;
    }
    if (cfg_.release_delay_sec > 0) {
        std::lock_guard<std::mutex> lock(pending_mu_);
        const auto open = static_cast<std::size_t>(std::count_if(pending_.begin(), pending_.end(), [&](const auto& kv) {
            return sodium_memcmp(kv.second.nullifier.data(), proof.nullifier.data(), 32) == 0;
        }));
        if (open >= cfg_.max_pending_per_owner) {
            resp.error = proto::ErrorCode::TooManyPending;
            return resp;
        }
        proto::PendingId id{};
        randombytes_buf(id.data(), id.size());
        pending_.emplace(id, Pending{proof.nullifier, req.requester_kx_public_key, now + cfg_.release_delay_sec});
        resp.error = proto::ErrorCode::Pending;
        resp.pending_id = id;
        resp.release_at_unix = now + cfg_.release_delay_sec;
        return resp;
    }
    if (!spend(proof.nullifier)) {
        resp.error = proto::ErrorCode::NullifierReplayed;
        return resp;
    }
    return release_to(req.requester_kx_public_key);
}

proto::ShardRecoveryResponse GuardianNode::handle_claim(const proto::ClaimRequest& req) {
    proto::ShardRecoveryResponse resp;
    const std::int64_t now = cfg_.clock();
    Pending p;
    {
        std::lock_guard<std::mutex> lock(pending_mu_);
        auto it = pending_.find(req.pending_id);
        if (it == pending_.end()) {
            resp.error = proto::ErrorCode::Cancelled;
            return resp;
        }
        if (now < it->second.release_at) {
            resp.error = proto::ErrorCode::TimeLocked;
            resp.pending_id = req.pending_id;
            resp.release_at_unix = it->second.release_at;
            return resp;
        }
        p = it->second;
        pending_.erase(it);
    }
    if (!spend(p.nullifier)) {
        resp.error = proto::ErrorCode::NullifierReplayed;
        return resp;
    }
    return release_to(p.requester_kx_public_key);
}

proto::ParamsResponse GuardianNode::handle_params(const proto::ParamsRequest& req) const {
    if (cfg_.identity_params && req.account_id == cfg_.account_id) return *cfg_.identity_params;
    // Stable fake answer: keyed BLAKE2b of the account id. Same shape and
    // defaults as a real enrollment, so a probe cannot tell the difference.
    std::array<std::uint8_t, 48> h{};
    crypto_generichash(h.data(), h.size(), reinterpret_cast<const std::uint8_t*>(req.account_id.data()),
                       req.account_id.size(), fake_params_key_.data(), fake_params_key_.size());
    proto::ParamsResponse r;
    std::copy_n(h.begin(), 16, r.kdf_salt.begin());
    std::copy_n(h.begin() + 16, 32, r.user_salt.begin());
    r.ops_limit = 3;
    r.mem_limit_kib = 64U * 1024U;
    sodium_memzero(h.data(), h.size());
    return r;
}

proto::CancelResponse GuardianNode::handle_cancel(const proto::CancelRequest& req) {
    proto::CancelResponse resp;
    if (!cfg_.veto_public_key) return resp;
    const auto msg = proto::veto_message(req.pending_id);
    if (crypto_sign_verify_detached(req.signature.data(), msg.data(), msg.size(), cfg_.veto_public_key->data()) != 0) {
        return resp;
    }
    std::lock_guard<std::mutex> lock(pending_mu_);
    resp.cancelled = pending_.erase(req.pending_id) == 1;
    return resp;
}

// --- client -------------------------------------------------------------------

namespace client {

proto::ChallengeResponse request_challenge(std::uint16_t port, const proto::ChallengeRequest& req,
                                           int timeout_ms, const Bytes32* guardian_identity) {
    const auto reply = round_trip(port, proto::MsgType::ChallengeReq, proto::encode(req),
                                  proto::MsgType::ChallengeResp, timeout_ms, guardian_identity);
    return proto::decode_challenge_response(reply.payload);
}

proto::ShardRecoveryResponse request_shard(std::uint16_t port,
                                           const proto::ShardRecoveryRequest& req, int timeout_ms, const Bytes32* guardian_identity) {
    const auto reply = round_trip(port, proto::MsgType::ShardRecoveryReq, proto::encode(req),
                                  proto::MsgType::ShardRecoveryResp, timeout_ms, guardian_identity);
    return proto::decode_shard_recovery_response(reply.payload);
}

proto::ShardRecoveryResponse claim_shard(std::uint16_t port, const proto::ClaimRequest& req, int timeout_ms, const Bytes32* guardian_identity) {
    const auto reply = round_trip(port, proto::MsgType::ClaimReq, proto::encode(req),
                                  proto::MsgType::ShardRecoveryResp, timeout_ms, guardian_identity);
    return proto::decode_shard_recovery_response(reply.payload);
}

proto::CancelResponse cancel_release(std::uint16_t port, const proto::CancelRequest& req, int timeout_ms, const Bytes32* guardian_identity) {
    const auto reply = round_trip(port, proto::MsgType::CancelReq, proto::encode(req),
                                  proto::MsgType::CancelResp, timeout_ms, guardian_identity);
    return proto::decode_cancel_response(reply.payload);
}

proto::ParamsResponse request_params(std::uint16_t port, const proto::ParamsRequest& req, int timeout_ms, const Bytes32* guardian_identity) {
    const auto reply = round_trip(port, proto::MsgType::ParamsReq, proto::encode(req), proto::MsgType::ParamsResp,
                                  timeout_ms, guardian_identity);
    return proto::decode_params_response(reply.payload);
}

std::optional<proto::Frame> exchange_raw(std::uint16_t port, const std::vector<std::uint8_t>& bytes,
                                         int timeout_ms) {
    auto sock = net::connect_ipv4("127.0.0.1", port, timeout_ms);
    net::send_all(sock.get(), bytes);
    try {
        return read_frame(sock.get());
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

}  // namespace client

}  // namespace zkg::node
