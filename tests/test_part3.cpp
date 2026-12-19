// test_part3.cpp - end-to-end: 5 loopback guardians, ZK-gated shard release,
// reconstruction, regtest mock spend, replay blocking, zeroization.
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
#include <cstdlib>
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

std::span<const std::uint8_t, 32> fixed32(const zkg::SecureBytes& b) {
    return std::span<const std::uint8_t, 32>(b.data(), 32);
}

using namespace zkg;

constexpr const char* kAccount = "acct-alice-001";
constexpr std::uint64_t kEpoch = 1;
constexpr std::uint8_t kThreshold = 3;
constexpr std::uint8_t kGuardians = 5;

// ---------------------------------------------------------------------------

void test_framing() {
    std::cout << "Wire framing\n";
    using namespace zkg::proto;
    ChallengeRequest req{kAccount};
    const auto bytes = encode_frame(Frame{MsgType::ChallengeReq, encode(req)});
    const Frame back = decode_frame(bytes);
    check(back.type == MsgType::ChallengeReq &&
              decode_challenge_request(back.payload).account_id == kAccount,
          "CHALLENGE_REQ round-trips through a frame");
    check(bytes[0] == 0 && bytes[1] == 0 && bytes[2] == 0 &&
              bytes[3] == static_cast<std::uint8_t>(1 + 1 + std::string(kAccount).size()),
          "length prefix is 4-byte big-endian (type + payload)");

    std::array<std::uint8_t, 4> big{0x00, 0x01, 0x00, 0x01};  // 65537
    check(throws([&] { (void)parse_frame_length(big); }), "header claiming 65537 bytes rejected");
    std::array<std::uint8_t, 4> zero{0, 0, 0, 0};
    check(throws([&] { (void)parse_frame_length(zero); }), "zero-length frame rejected");
    check(throws([&] {
              (void)encode_frame(Frame{MsgType::ChallengeReq, std::vector<std::uint8_t>(kMaxFrameSize)});
          }),
          "encoder refuses payload over 64 KiB");

    auto payload = encode(req);
    payload.push_back(0xAA);
    check(throws([&] { (void)decode_challenge_request(payload); }), "trailing bytes rejected");
    check(throws([&] { (void)decode_frame_body(std::vector<std::uint8_t>{0x7F}); }),
          "unknown message type rejected");
}

void test_rpc_stub_offline() {
    std::cout << "LocalRpcRegtestClient (offline checks)\n";
    using wallet::LocalRpcRegtestClient;
    LocalRpcRegtestClient::Config remote;
    remote.host = "192.168.1.10";
    check(throws([&] { LocalRpcRegtestClient c(std::move(remote)); }),
          "non-loopback RPC host refused");

    check(LocalRpcRegtestClient::parse_btc_amount("0.001") == 100000, "0.001 BTC = 100000 sats");
    check(LocalRpcRegtestClient::parse_btc_amount("50") == 5000000000ULL, "50 BTC = 5e9 sats");
    check(throws([] { (void)LocalRpcRegtestClient::parse_btc_amount("1.000000001"); }),
          "more than 8 decimals rejected");

    const std::string canned =
        R"({"result":{"success":true,"txouts":9,"height":101,"unspents":[)"
        R"({"txid":"aa00000000000000000000000000000000000000000000000000000000000001","vout":0,)"
        R"("scriptPubKey":"0014ab","desc":"addr(x)#c","amount":0.50000000,"coinbase":false,"height":101},)"
        R"({"txid":"bb00000000000000000000000000000000000000000000000000000000000002","vout":3,)"
        R"("scriptPubKey":"0014cd","desc":"addr(x)#c","amount":1.25,"coinbase":true,"height":1}],)"
        R"("total_amount":1.75},"error":null,"id":1})";
    const auto utxos = LocalRpcRegtestClient::parse_scantxoutset(canned, "bcrt1qexample");
    check(utxos.size() == 2 && utxos[0].amount_sats == 50000000 && utxos[1].vout == 3 &&
              utxos[1].amount_sats == 125000000,
          "scantxoutset response parsed into 2 UTXOs");
    check(throws([] {
              (void)LocalRpcRegtestClient::parse_scantxoutset(
                  R"({"result":null,"error":{"code":-8,"message":"Invalid descriptor"},"id":1})", "x");
          }),
          "RPC error object surfaces as an exception");
    check(LocalRpcRegtestClient::extract_result_string(R"({"result":"deadbeef","error":null,"id":2})")
                  .value_or("") == "deadbeef",
          "sendrawtransaction txid extracted");
}

// ---------------------------------------------------------------------------

void test_end_to_end() {
    std::cout << "End-to-end recovery over loopback TCP\n";

    // ---------------- Enrollment (on the user's original device) -------------
    const SecureBytes master_secret = SecureBytes::random(32);
    const Bytes32 secret_commitment = wallet::master_secret_commitment(master_secret.view());
    const SecureBytes attestation = SecureBytes::random(32);  // simulated human attestation
    const SecureBytes salt = SecureBytes::random(32);
    const Bytes32 enrolled_commitment = zk::dleq::identity_commitment(fixed32(attestation), fixed32(salt));

    auto shares = shamir::split(master_secret.view(), kThreshold, kGuardians);

    std::vector<std::unique_ptr<node::GuardianNode>> guardians;
    for (std::uint8_t i = 0; i < kGuardians; ++i) {
        node::GuardianConfig cfg;
        cfg.guardian_id = "guardian-" + std::to_string(i + 1);
        cfg.account_id = kAccount;
        cfg.enrolled_commitment = enrolled_commitment;
        cfg.storage_key = vault::generate_key();
        cfg.sealed_shard = vault::seal(shares[i].view(), cfg.storage_key.view(),
                                       {kAccount, cfg.guardian_id, static_cast<std::uint8_t>(i + 1), kEpoch});
        guardians.push_back(std::make_unique<node::GuardianNode>(std::move(cfg)));
        guardians.back()->start();
    }
    for (auto& s : shares) s.wipe();

    bool ports_ok = true;
    for (const auto& g : guardians) ports_ok = ports_ok && g->port() != 0;
    check(ports_ok, "5 guardians listening on ephemeral 127.0.0.1 ports");

    // ---------------- Recovery (on a new device) -------------------------------
    Bytes32 kx_pk{};
    SecureBytes kx_sk(crypto_kx_SECRETKEYBYTES);
    crypto_kx_keypair(kx_pk.data(), kx_sk.data());
    const std::string domain = zk::recovery_domain(kAccount, kEpoch);

    std::vector<wallet::CollectedShard> collected;
    std::vector<proto::ShardRecoveryRequest> sent_requests;
    for (std::size_t gi : {0U, 2U, 4U}) {
        auto& g = *guardians[gi];
        const auto ch = node::client::request_challenge(g.port(), {kAccount});
        proto::ShardRecoveryRequest req;
        req.account_id = kAccount;
        req.guardian_id = g.guardian_id();
        req.requester_kx_public_key = kx_pk;
        req.proof = zk::dleq::make_proof(fixed32(attestation), fixed32(salt), domain, ch.nonce,
                                        node::system_unix_now(), kx_pk);
        auto resp = node::client::request_shard(g.port(), req);
        check(resp.error == proto::ErrorCode::Ok,
              g.guardian_id() + " released its shard (" + proto::to_string(resp.error) + ")");
        collected.push_back({g.guardian_id(), std::move(resp)});
        sent_requests.push_back(req);
    }
    check(collected.size() == 3, "collected 3 encrypted shards");

    // A request whose session key can never be answered must not use up the epoch.
    {
        auto& g = *guardians[3];
        const Bytes32 bad_pk{};  // all-zero X25519 key: no shared secret possible
        const auto ch1 = node::client::request_challenge(g.port(), {kAccount});
        proto::ShardRecoveryRequest bad;
        bad.account_id = kAccount;
        bad.guardian_id = g.guardian_id();
        bad.requester_kx_public_key = bad_pk;
        bad.proof = zk::dleq::make_proof(fixed32(attestation), fixed32(salt), domain, ch1.nonce,
                                        node::system_unix_now(), bad_pk);
        const auto r1 = node::client::request_shard(g.port(), bad);
        const auto ch2 = node::client::request_challenge(g.port(), {kAccount});
        proto::ShardRecoveryRequest good = bad;
        good.requester_kx_public_key = kx_pk;
        good.proof = zk::dleq::make_proof(fixed32(attestation), fixed32(salt), domain, ch2.nonce,
                                         node::system_unix_now(), kx_pk);
        const auto r2 = node::client::request_shard(g.port(), good);
        check(r1.error == proto::ErrorCode::BadRequest && r2.error == proto::ErrorCode::Ok,
              "invalid session key is refused without spending the nullifier");
    }

    // Manual unseal + reconstruct (what recover_and_sign_test_tx does internally).
    {
        std::vector<SecureBytes> plain;
        for (const auto& c : collected) {
            SecureBytes rx(crypto_kx_SESSIONKEYBYTES), tx(crypto_kx_SESSIONKEYBYTES);
            if (crypto_kx_client_session_keys(rx.data(), tx.data(), kx_pk.data(), kx_sk.data(),
                                              c.response.guardian_kx_public_key.data()) != 0) {
                continue;
            }
            auto s = vault::unseal(c.response.sealed, rx.view());
            if (s) plain.push_back(std::move(*s));
        }
        check(plain.size() == 3, "all 3 transport-sealed shards unseal with session keys");
        SecureBytes rebuilt = shamir::combine(plain, kThreshold);
        check(rebuilt.ct_equals(master_secret.view()), "reconstructed secret matches exactly");
        rebuilt.wipe();
        bool all_zero = rebuilt.is_all_zero();
        for (auto& p : plain) {
            p.wipe();
            all_zero = all_zero && p.is_all_zero();
        }
        check(all_zero, "manual reconstruction buffers zeroized after use");

        // A session key from a different requester cannot open the shards.
        Bytes32 other_pk{};
        SecureBytes other_sk(crypto_kx_SECRETKEYBYTES);
        crypto_kx_keypair(other_pk.data(), other_sk.data());
        SecureBytes rx(crypto_kx_SESSIONKEYBYTES), tx(crypto_kx_SESSIONKEYBYTES);
        const bool kx_ok =
            crypto_kx_client_session_keys(rx.data(), tx.data(), other_pk.data(), other_sk.data(),
                                          collected[0].response.guardian_kx_public_key.data()) == 0;
        check(kx_ok && !vault::unseal(collected[0].response.sealed, rx.view()).has_value(),
              "eavesdropper's session key cannot unseal a released shard");
    }

    // ---------------- Regtest spend ---------------------------------------------
    wallet::MockRegtestClient chain("regtest");
    const auto src = wallet::derive_test_key(master_secret.view(), wallet::Network::Regtest, 0);
    const std::string funding_txid(64, 'a');
    chain.add_utxo({funding_txid, 0, 100'000, src.address, ""});

    Bytes32 dest_pk{};
    randombytes_buf(dest_pk.data(), dest_pk.size());
    const std::string dest = wallet::test_address(dest_pk, wallet::Network::Regtest);

    wallet::RecoveryParams params;
    params.account_id = kAccount;
    params.threshold = kThreshold;
    params.master_secret_commitment = secret_commitment;
    params.destination_address = dest;
    params.amount_sats = 40'000;
    params.fee_sats = 500;

    const auto outcome = wallet::recover_and_sign_test_tx(collected, kx_pk, kx_sk, params, chain);
    check(outcome.txid.size() == 64 && chain.broadcast_log().size() == 1,
          "recover_and_sign_test_tx broadcast one transaction");
    check(outcome.source_address == src.address, "derived regtest address is deterministic");
    check(!chain.is_unspent(funding_txid, 0), "funding UTXO is now spent");
    const auto dest_utxos = chain.list_unspent(dest);
    check(dest_utxos.size() == 1 && dest_utxos[0].amount_sats == 40'000, "destination received 40000 sats");
    const auto change = chain.list_unspent(src.address);
    check(change.size() == 1 && change[0].amount_sats == 59'500, "change of 59500 sats returned (fee 500)");
    check(outcome.seed_zeroized, "reconstructed seed and shares zeroized before return");
    check(outcome.signing_key_zeroized, "derived signing key zeroized before return");
    check(throws([&] { (void)chain.broadcast_raw_tx(outcome.raw_tx_hex); }),
          "re-broadcasting the same transaction is rejected (double spend)");

    // ---------------- Failure paths of the wallet boundary ----------------------
    {
        wallet::MockRegtestClient mainnet("main");
        check(throws([&] { (void)wallet::recover_and_sign_test_tx(collected, kx_pk, kx_sk, params, mainnet); }),
              "refuses to run against a 'main' chain");
        wallet::MockRegtestClient testnet("test");
        check(throws([&] { (void)wallet::recover_and_sign_test_tx(collected, kx_pk, kx_sk, params, testnet); }),
              "refuses to run against public testnet");

        wallet::RecoveryParams bad = params;
        Bytes32 wrong{};
        wrong[0] = 1;
        bad.master_secret_commitment = wrong;
        wallet::MockRegtestClient c2;
        check(throws([&] { (void)wallet::recover_and_sign_test_tx(collected, kx_pk, kx_sk, bad, c2); }),
              "seed that fails the enrollment commitment is rejected");

        std::vector<wallet::CollectedShard> two(collected.begin(), collected.begin() + 2);
        check(throws([&] { (void)wallet::recover_and_sign_test_tx(two, kx_pk, kx_sk, params, c2); }),
              "2 of 5 shards cannot recover");

        auto tampered = collected;
        tampered[1].response.sealed.ciphertext[3] ^= 0x01;
        check(throws([&] { (void)wallet::recover_and_sign_test_tx(tampered, kx_pk, kx_sk, params, c2); }),
              "tampered shard is dropped, leaving too few to recover");
    }

    // ---------------- Replay protection on the network ----------------------------
    {
        auto& g = *guardians[0];
        auto replay = node::client::request_shard(g.port(), sent_requests[0]);
        check(replay.error == proto::ErrorCode::UnknownChallenge,
              std::string("exact replay of recovery request blocked (") + proto::to_string(replay.error) + ")");

        const auto ch = node::client::request_challenge(g.port(), {kAccount});
        proto::ShardRecoveryRequest req = sent_requests[0];
        req.proof = zk::dleq::make_proof(fixed32(attestation), fixed32(salt), domain, ch.nonce,
                                        node::system_unix_now(), kx_pk);
        auto again = node::client::request_shard(g.port(), req);
        check(again.error == proto::ErrorCode::NullifierReplayed,
              std::string("fresh challenge, same nullifier blocked (") + proto::to_string(again.error) + ")");
        check(g.registry().size() == 1, "guardian-1 registry holds exactly one consumed nullifier");
    }

    // ---------------- Request validation on an untouched guardian -----------------
    {
        auto& g = *guardians[1];
        auto ch = node::client::request_challenge(g.port(), {kAccount});
        proto::ShardRecoveryRequest req;
        req.account_id = kAccount;
        req.guardian_id = g.guardian_id();
        req.requester_kx_public_key = kx_pk;

        const SecureBytes impostor = SecureBytes::random(32);
        req.proof = zk::dleq::make_proof(fixed32(impostor), fixed32(salt), domain, ch.nonce,
                                        node::system_unix_now(), kx_pk);
        check(node::client::request_shard(g.port(), req).error == proto::ErrorCode::Denied,
              "different human (commitment mismatch) rejected");

        req.guardian_id = "guardian-9";
        check(node::client::request_shard(g.port(), req).error == proto::ErrorCode::Denied,
              "request addressed to another guardian rejected");

        req.guardian_id = g.guardian_id();
        ch = node::client::request_challenge(g.port(), {kAccount});
        req.proof = zk::dleq::make_proof(fixed32(attestation), fixed32(salt), domain, ch.nonce,
                                        node::system_unix_now() - 300, kx_pk);
        check(node::client::request_shard(g.port(), req).error == proto::ErrorCode::StaleTimestamp,
              "stale proof timestamp rejected over the wire");
        // Man-in-the-middle swaps the requester key while relaying a valid proof.
        ch = node::client::request_challenge(g.port(), {kAccount});
        req.proof = zk::dleq::make_proof(fixed32(attestation), fixed32(salt), domain, ch.nonce,
                                         node::system_unix_now(), kx_pk);
        Bytes32 mitm_pk{};
        SecureBytes mitm_sk(crypto_kx_SECRETKEYBYTES);
        crypto_kx_keypair(mitm_pk.data(), mitm_sk.data());
        proto::ShardRecoveryRequest swapped = req;
        swapped.requester_kx_public_key = mitm_pk;
        check(node::client::request_shard(g.port(), swapped).error == proto::ErrorCode::ProofInvalid,
              "requester key swapped in transit -> real proof fails (ProofInvalid)");

        // A Part-2 mock proof (forgeable by anyone) is no longer accepted.
        ch = node::client::request_challenge(g.port(), {kAccount});
        req.proof = zk::make_mock_proof(fixed32(attestation), fixed32(salt), domain, ch.nonce,
                                        node::system_unix_now());
        req.proof.identity_commitment = enrolled_commitment;  // even with the right commitment
        check(node::client::request_shard(g.port(), req).error == proto::ErrorCode::ProofMalformed,
              "forgeable mock proof rejected by the real verifier");
        check(g.registry().size() == 0, "rejected requests did not burn guardian-2's nullifier");

        // Oversized frame: header only, claiming 16 MiB.
        const std::vector<std::uint8_t> huge = {0x01, 0x00, 0x00, 0x00, 0x01};
        check(!node::client::exchange_raw(g.port(), huge).has_value(),
              "16 MiB frame header dropped without reply or allocation");
        // Garbage payload in a valid frame.
        const auto junk = proto::encode_frame({proto::MsgType::ShardRecoveryReq, {0x05, 'a'}});
        auto junk_reply = node::client::exchange_raw(g.port(), junk);
        check(junk_reply && proto::decode_shard_recovery_response(proto::open_signed_reply(junk_reply->type, junk, junk_reply->payload, nullptr)).error ==
                                proto::ErrorCode::BadRequest,
              "truncated recovery payload answered with BadRequest");
        check(node::client::request_challenge(g.port(), {kAccount}).timestamp_unix > 0,
              "guardian still healthy after hostile input");
    }

    for (auto& g : guardians) g->stop();
    check(throws([&] { (void)node::client::request_challenge(guardians[0]->port(), {kAccount}, 500); }),
          "stopped guardian no longer accepts connections");
}

}  // namespace

int main() {
    try {
        zkg::ensure_sodium();
        std::cout << "=== ZK-Guardian Part 3 tests ===\n";
        test_framing();
        test_rpc_stub_offline();
        test_end_to_end();
    } catch (const std::exception& e) {
        std::cout << "Unexpected exception: " << e.what() << '\n';
        return EXIT_FAILURE;
    }
    std::cout << "\n" << (g_checks - g_failures) << "/" << g_checks << " checks passed\n";
    return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
