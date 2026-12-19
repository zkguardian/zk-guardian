// test_part7.cpp - guardian hardening: time-lock and veto, no owner lockout,
// durable replay records, challenge rate limit, uniform errors, and recovery
// that routes around a bad share.
#include "zkg/guardian_node.hpp"
#include "zkg/protocol.hpp"
#include "zkg/regtest_wallet.hpp"
#include "zkg/secure_bytes.hpp"
#include "zkg/shamir.hpp"
#include "zkg/shard_vault.hpp"
#include "zkg/zk_dleq.hpp"
#include "zkg/zk_identity.hpp"

#include <sodium.h>

#include <cstdint>
#include <cstdio>
#include <exception>
#include <iostream>
#include <memory>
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

std::span<const std::uint8_t, 32> fixed32(const SecureBytes& b) { return std::span<const std::uint8_t, 32>(b.data(), 32); }

constexpr const char* kAccount = "acct-hardening";
constexpr std::uint64_t kEpoch = 7;
constexpr std::int64_t kDelay = 72 * 3600;

struct Owner {
    SecureBytes att = SecureBytes::random(32);
    SecureBytes salt = SecureBytes::random(32);
    Bytes32 commitment{};
    Bytes32 veto_pk{};
    SecureBytes veto_sk{SecureBytes(crypto_sign_SECRETKEYBYTES)};
    Owner() {
        commitment = zk::dleq::identity_commitment(fixed32(att), fixed32(salt));
        crypto_sign_keypair(veto_pk.data(), veto_sk.data());
    }
};

struct Device {
    Bytes32 pk{};
    SecureBytes sk{SecureBytes(crypto_kx_SECRETKEYBYTES)};
    Device() { crypto_kx_keypair(pk.data(), sk.data()); }
};

node::GuardianConfig make_cfg(const Owner& o, const SecureBytes& share, int index, std::int64_t* clock_now) {
    node::GuardianConfig cfg;
    cfg.guardian_id = "guardian-" + std::to_string(index);
    cfg.account_id = kAccount;
    cfg.enrolled_commitment = o.commitment;
    cfg.storage_key = vault::generate_key();
    cfg.sealed_shard = vault::seal(share.view(), cfg.storage_key.view(),
                                   {kAccount, cfg.guardian_id, static_cast<std::uint8_t>(index), kEpoch});
    cfg.clock = [clock_now] { return *clock_now; };
    cfg.veto_public_key = o.veto_pk;
    return cfg;
}

proto::ShardRecoveryRequest ask(node::GuardianNode& g, const Owner& o, const Device& d, std::int64_t now) {
    const auto ch = g.handle_challenge({kAccount});
    proto::ShardRecoveryRequest req;
    req.account_id = kAccount;
    req.guardian_id = g.guardian_id();
    req.requester_kx_public_key = d.pk;
    req.proof = zk::dleq::make_proof(fixed32(o.att), fixed32(o.salt), zk::recovery_domain(kAccount, kEpoch), ch.nonce,
                                     now, d.pk);
    return req;
}

proto::CancelRequest veto(const Owner& o, const proto::PendingId& id) {
    proto::CancelRequest c;
    c.pending_id = id;
    const auto msg = proto::veto_message(id);
    crypto_sign_detached(c.signature.data(), nullptr, msg.data(), msg.size(), o.veto_sk.data());
    return c;
}

void test_timelock_and_veto() {
    std::cout << "Time-lock and veto\n";
    std::int64_t now = 1'800'000'000;
    Owner o;
    const SecureBytes secret = SecureBytes::random(32);
    auto shares = shamir::split(secret.view(), 3, 5);
    auto cfg = make_cfg(o, shares[0], 1, &now);
    cfg.release_delay_sec = kDelay;
    node::GuardianNode g(std::move(cfg));

    Device thief;
    auto r1 = g.handle_recovery(ask(g, o, thief, now));
    check(r1.error == proto::ErrorCode::Pending && r1.release_at_unix == now + kDelay,
          "valid proof starts a 72-hour time-lock instead of releasing");
    check(g.handle_claim({r1.pending_id}).error == proto::ErrorCode::TimeLocked, "claim before the delay is refused");

    proto::CancelRequest forged = veto(o, r1.pending_id);
    forged.signature[0] ^= 0x01;
    check(!g.handle_cancel(forged).cancelled, "a forged veto signature cancels nothing");
    check(g.handle_cancel(veto(o, r1.pending_id)).cancelled, "the owner's device key cancels the thief's request");
    now += kDelay + 1;
    check(g.handle_claim({r1.pending_id}).error == proto::ErrorCode::Cancelled, "the thief collects nothing after the delay");

    Device owner_phone;
    auto r2 = g.handle_recovery(ask(g, o, owner_phone, now));
    check(r2.error == proto::ErrorCode::Pending, "after cancelling the thief, the owner can still start a recovery");
    now += kDelay + 1;
    auto rel = g.handle_claim({r2.pending_id});
    check(rel.error == proto::ErrorCode::Ok, "the owner collects the shard after the delay");
    SecureBytes rx(crypto_kx_SESSIONKEYBYTES), tx(crypto_kx_SESSIONKEYBYTES);
    const bool kx_ok = crypto_kx_client_session_keys(rx.data(), tx.data(), owner_phone.pk.data(), owner_phone.sk.data(),
                                                     rel.guardian_kx_public_key.data()) == 0;
    auto opened = kx_ok ? vault::unseal(rel.sealed, rx.view()) : std::nullopt;
    check(opened && opened->ct_equals(shares[0].view()), "released shard opens only with the owner's new device key");
    check(g.handle_claim({r2.pending_id}).error == proto::ErrorCode::Cancelled, "a collected request cannot be collected twice");
    check(g.handle_recovery(ask(g, o, owner_phone, now)).error == proto::ErrorCode::NullifierReplayed,
          "after a release, a second release this epoch is refused");
}

void test_pending_cap_and_wire() {
    std::cout << "Open-request cap and wire format\n";
    std::int64_t now = 1'800'000'000;
    Owner o;
    const SecureBytes secret = SecureBytes::random(32);
    auto shares = shamir::split(secret.view(), 3, 5);
    auto cfg = make_cfg(o, shares[1], 2, &now);
    cfg.release_delay_sec = kDelay;
    node::GuardianNode g(std::move(cfg));
    Device d;
    int pending = 0;
    proto::ErrorCode last = proto::ErrorCode::Ok;
    for (int i = 0; i < 4; ++i) {
        last = g.handle_recovery(ask(g, o, d, now)).error;
        if (last == proto::ErrorCode::Pending) ++pending;
    }
    check(pending == 3 && last == proto::ErrorCode::TooManyPending, "open time-locked requests per owner capped at 3");

    // Same flow over real sockets: pending, cancel and claim messages round-trip.
    g.start();
    const auto ch = node::client::request_challenge(g.port(), {kAccount});
    (void)ch;
    proto::ShardRecoveryResponse resp;
    {
        Owner o2;  // different owner: uniform denial on the wire
        auto req = ask(g, o2, d, now);
        resp = node::client::request_shard(g.port(), req);
    }
    check(resp.error == proto::ErrorCode::Denied, "unknown owner gets the uniform Denied over TCP");
    const auto cancel_resp = node::client::cancel_release(g.port(), veto(o, proto::PendingId{}));
    check(!cancel_resp.cancelled, "cancel of an unknown request round-trips as not cancelled");
    const auto claim_resp = node::client::claim_shard(g.port(), {proto::PendingId{}});
    check(claim_resp.error == proto::ErrorCode::Cancelled, "claim of an unknown request round-trips as Cancelled");
    g.stop();

    const auto bytes = proto::encode(proto::ShardRecoveryResponse{proto::ErrorCode::Pending, {}, {}, {1, 2, 3}, 42});
    const auto back = proto::decode_shard_recovery_response(bytes);
    check(back.error == proto::ErrorCode::Pending && back.pending_id[2] == 3 && back.release_at_unix == 42,
          "Pending response encodes and decodes its id and release time");
}

void test_durable_replay_record() {
    std::cout << "Replay record survives a restart\n";
    std::int64_t now = 1'800'000'000;
    const std::string path = "zkg_test_spent_" + std::to_string(randombytes_random()) + ".bin";
    Owner o;
    const SecureBytes secret = SecureBytes::random(32);
    auto shares = shamir::split(secret.view(), 3, 5);
    auto cfg = make_cfg(o, shares[2], 3, &now);
    cfg.spent_store_path = path;
    const SecureBytes storage_key(cfg.storage_key.view());
    const auto sealed = cfg.sealed_shard;
    Device d;
    {
        node::GuardianNode g(std::move(cfg));
        check(g.handle_recovery(ask(g, o, d, now)).error == proto::ErrorCode::Ok, "first recovery releases");
    }
    auto cfg2 = make_cfg(o, shares[2], 3, &now);
    cfg2.storage_key = SecureBytes(storage_key.view());
    cfg2.sealed_shard = sealed;
    cfg2.spent_store_path = path;
    node::GuardianNode g2(std::move(cfg2));
    check(g2.registry().size() == 1, "restarted guardian reloads 1 spent nullifier from disk");
    check(g2.handle_recovery(ask(g2, o, d, now)).error == proto::ErrorCode::NullifierReplayed,
          "replay after a restart is still refused");
    std::remove(path.c_str());
}

void test_signed_replies() {
    std::cout << "Signed guardian replies\n";
    std::int64_t now = 1'800'000'000;
    Owner o;
    const SecureBytes secret = SecureBytes::random(32);
    auto shares = shamir::split(secret.view(), 3, 5);
    node::GuardianNode g(make_cfg(o, shares[0], 1, &now));
    g.start();
    const Bytes32 pinned = g.identity_public_key();
    check(!throws([&] { (void)node::client::request_challenge(g.port(), {kAccount}, 3000, &pinned); }),
          "reply verifies against the pinned guardian key");
    check(!throws([&] { (void)node::client::request_params(g.port(), {kAccount}, 3000, &pinned); }),
          "params reply is signed too");
    Bytes32 other{};
    {
        std::array<std::uint8_t, 64> sk{};
        crypto_sign_keypair(other.data(), sk.data());
    }
    check(throws([&] { (void)node::client::request_challenge(g.port(), {kAccount}, 3000, &other); }),
          "a reply is refused when the pinned key belongs to someone else (impostor guardian)");
    g.stop();
    // A signed reply cannot be replayed as the answer to a different request,
    // or altered in transit.
    std::array<std::uint8_t, 64> sk{};
    Bytes32 pk{};
    crypto_sign_keypair(pk.data(), sk.data());
    const std::vector<std::uint8_t> req_a = {1, 2, 3}, req_b = {1, 2, 4}, inner = {9, 9, 9, 9};
    const auto m = proto::reply_signing_message(proto::MsgType::ShardRecoveryResp, req_a, inner);
    std::vector<std::uint8_t> signed_reply = inner;
    signed_reply.resize(inner.size() + 64);
    crypto_sign_detached(signed_reply.data() + inner.size(), nullptr, m.data(), m.size(), sk.data());
    check(proto::open_signed_reply(proto::MsgType::ShardRecoveryResp, req_a, signed_reply, &pk) == inner,
          "signed reply opens for the request it answers");
    check(throws([&] { (void)proto::open_signed_reply(proto::MsgType::ShardRecoveryResp, req_b, signed_reply, &pk); }),
          "the same reply replayed for another request is refused");
    auto tampered = signed_reply;
    tampered[0] ^= 1;
    check(throws([&] { (void)proto::open_signed_reply(proto::MsgType::ShardRecoveryResp, req_a, tampered, &pk); }),
          "an altered reply is refused");
    check(throws([&] { (void)proto::open_signed_reply(proto::MsgType::ShardRecoveryResp, req_a, inner, &pk); }),
          "an unsigned (too short) reply is refused");
}

void test_flood_resistance() {
    std::cout << "Flood resistance (per-source limits, protected owner challenge)\n";
    std::int64_t now = 1'800'000'000;
    Owner o;
    const SecureBytes secret = SecureBytes::random(32);
    auto shares = shamir::split(secret.view(), 3, 5);
    {
        auto cfg = make_cfg(o, shares[0], 1, &now);
        cfg.max_challenges_per_window = 100;
        cfg.max_challenges_per_source_window = 5;
        node::GuardianNode g(std::move(cfg));
        int flooder = 0;
        for (int i = 0; i < 50; ++i) flooder += g.allow_challenge(now, "203.0.113.9") ? 1 : 0;
        check(flooder == 5, "one address gets only its own 5 challenges per window");
        check(g.allow_challenge(now, "198.51.100.7"), "another address is still served during the flood");
    }
    {
        auto cfg = make_cfg(o, shares[1], 2, &now);
        cfg.max_pending_challenges = 64;
        node::GuardianNode g(std::move(cfg));
        Device phone;
        // The owner asks for a challenge, then an attacker floods with other account ids.
        const auto ch = g.handle_challenge({kAccount});
        for (int i = 0; i < 5000; ++i) (void)g.handle_challenge({"acct-junk-" + std::to_string(i)});
        check(g.pending_challenges() <= 64, "open challenges stay bounded during the flood");
        proto::ShardRecoveryRequest req;
        req.account_id = kAccount;
        req.guardian_id = g.guardian_id();
        req.requester_kx_public_key = phone.pk;
        req.proof = zk::dleq::make_proof(fixed32(o.att), fixed32(o.salt), zk::recovery_domain(kAccount, kEpoch), ch.nonce,
                                         now, phone.pk);
        check(g.handle_recovery(req).error == proto::ErrorCode::Ok, "the owner's challenge survives a 5,000-request flood");
    }
}

void test_rate_limit_and_uniform_errors() {
    std::cout << "Rate limit and uniform errors\n";
    std::int64_t now = 1'800'000'000;
    Owner o;
    const SecureBytes secret = SecureBytes::random(32);
    auto shares = shamir::split(secret.view(), 3, 5);
    auto cfg = make_cfg(o, shares[3], 4, &now);
    cfg.max_challenges_per_window = 3;
    cfg.rate_window_sec = 60;
    node::GuardianNode g(std::move(cfg));
    int allowed = 0;
    for (int i = 0; i < 5; ++i) allowed += g.allow_challenge(now) ? 1 : 0;
    check(allowed == 3, "only 3 challenges allowed per 60-second window");
    now += 61;
    check(g.allow_challenge(now), "challenges allowed again after the window");
    g.start();
    for (int i = 0; i < 2; ++i) (void)node::client::request_challenge(g.port(), {kAccount});
    check(throws([&] { (void)node::client::request_challenge(g.port(), {kAccount}); }),
          "over the limit, the guardian drops the connection without a reply");
    g.stop();

    Device d;
    auto req = ask(g, o, d, now);
    req.account_id = "acct-somebody-else";
    check(g.handle_recovery(req).error == proto::ErrorCode::Denied, "unknown account gets the same Denied as a bad owner");
    auto cfg2 = make_cfg(o, shares[3], 4, &now);
    cfg2.uniform_errors = false;
    node::GuardianNode g2(std::move(cfg2));
    auto req2 = ask(g2, o, d, now);
    req2.account_id = "acct-somebody-else";
    check(g2.handle_recovery(req2).error == proto::ErrorCode::UnknownAccount,
          "with uniform errors switched off (debugging), the specific code is shown");
}

void test_bad_share_routed_around() {
    std::cout << "Recovery routes around a bad share\n";
    const SecureBytes secret = SecureBytes::random(32);
    const Bytes32 commitment = wallet::master_secret_commitment(secret.view());
    auto shares = shamir::split(secret.view(), 3, 5);
    shares[1][5] ^= 0x5A;  // guardian 2 is faulty or malicious
    Device d;
    std::vector<wallet::CollectedShard> collected;
    for (int i = 0; i < 4; ++i) {
        const std::string gid = "guardian-" + std::to_string(i + 1);
        Bytes32 gpk{};
        SecureBytes gsk(crypto_kx_SECRETKEYBYTES);
        crypto_kx_keypair(gpk.data(), gsk.data());
        SecureBytes rx(crypto_kx_SESSIONKEYBYTES), tx(crypto_kx_SESSIONKEYBYTES);
        if (crypto_kx_server_session_keys(rx.data(), tx.data(), gpk.data(), gsk.data(), d.pk.data()) != 0) continue;
        proto::ShardRecoveryResponse r;
        r.error = proto::ErrorCode::Ok;
        r.guardian_kx_public_key = gpk;
        r.sealed = vault::seal(shares[i].view(), tx.view(), {kAccount, gid, static_cast<std::uint8_t>(i + 1), kEpoch});
        collected.push_back({gid, r});
    }
    wallet::RecoveryParams params;
    params.account_id = kAccount;
    params.master_secret_commitment = commitment;
    std::size_t used = 0;
    SecureBytes got = wallet::recover_master_secret(collected, d.pk, d.sk, params, &used);
    check(got.ct_equals(secret.view()) && used == 3, "4 shards with 1 bad: the right 3 are found and the secret matches");
    std::vector<wallet::CollectedShard> three(collected.begin(), collected.begin() + 3);
    check(throws([&] { (void)wallet::recover_master_secret(three, d.pk, d.sk, params); }),
          "3 shards including the bad one: refused, never a wrong secret");
}

}  // namespace

int main() {
    if (sodium_init() < 0) return 1;
    test_timelock_and_veto();
    test_pending_cap_and_wire();
    test_durable_replay_record();
    test_signed_replies();
    test_flood_resistance();
    test_rate_limit_and_uniform_errors();
    test_bad_share_routed_around();
    std::cout << '\n' << (g_checks - g_failures) << '/' << g_checks << " checks passed\n";
    return g_failures == 0 ? 0 : 1;
}
