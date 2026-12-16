// test_regtest_live.cpp - End-to-end against a REAL Bitcoin Core regtest node.
//
// Skipped (exit 0) unless ZKG_RPC_PORT is set. Configure with:
//   ZKG_RPC_PORT=18443
//   ZKG_RPC_COOKIE=<datadir>/regtest/.cookie      (or ZKG_RPC_USER + ZKG_RPC_PASS)
//
// Flow: fresh secret -> 3-of-5 guardians -> mine coins to the derived taproot
// address -> ZK recovery over loopback -> sign with the recovered key ->
// bitcoind accepts the transaction -> mine it -> recipient balance verified.
#include "zkg/bip39.hpp"
#include "zkg/chains.hpp"
#include "zkg/guardian_node.hpp"
#include "zkg/shamir.hpp"
#include "zkg/zk_dleq.hpp"

#include <sodium.h>

#include <cstdint>
#include <cstdlib>
#include <exception>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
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

std::string env(const char* name) {
    const char* v = std::getenv(name);  // NOLINT(concurrency-mt-unsafe): single-threaded at startup
    return v != nullptr ? std::string(v) : std::string();
}

using namespace zkg;

int run() {
    wallet::LocalRpcRegtestClient::Config cfg;
    cfg.port = static_cast<std::uint16_t>(std::stoi(env("ZKG_RPC_PORT")));
    std::string user = env("ZKG_RPC_USER");
    std::string pass = env("ZKG_RPC_PASS");
    if (const std::string cookie = env("ZKG_RPC_COOKIE"); !cookie.empty()) {
        std::ifstream f(cookie);
        std::string line;
        std::getline(f, line);
        const auto colon = line.find(':');
        if (colon == std::string::npos) throw std::runtime_error("cannot read cookie file " + cookie);
        user = line.substr(0, colon);
        pass = line.substr(colon + 1);
        sodium_memzero(line.data(), line.size());
    }
    cfg.rpc_user = user;
    cfg.rpc_password = SecureBytes(cu::as_bytes(pass));
    sodium_memzero(pass.data(), pass.size());
    wallet::LocalRpcRegtestClient rpc(std::move(cfg));
    chain::BitcoinRpcNode node(rpc);
    chain::BitcoinAdapter btc(node, 1000);

    std::cout << "Live Bitcoin Core regtest\n";
    check(rpc.chain_name() == "regtest", "connected to bitcoind, chain = regtest");

    // --- enrollment --------------------------------------------------------------
    constexpr const char* kAccount = "live-regtest-acct";
    const SecureBytes entropy = SecureBytes::random(32);
    const Bytes32 commitment = wallet::master_secret_commitment(entropy.view());
    const SecureBytes att = SecureBytes::random(32);
    const SecureBytes salt = SecureBytes::random(32);
    auto f32 = [](const SecureBytes& b) { return std::span<const std::uint8_t, 32>(b.data(), 32); };
    chain::IChainAdapter* const adapters[] = {&btc};
    const std::string address = chain::addresses_for(entropy.view(), adapters)[0];
    std::cout << "  account address: " << address << '\n';

    const SecureBytes other = SecureBytes::random(32);
    const std::string recipient = chain::addresses_for(other.view(), adapters)[0];
    const SecureBytes burn_secret = SecureBytes::random(32);
    const std::string burn = chain::addresses_for(burn_secret.view(), adapters)[0];

    // --- fund: 1 coinbase to us, then 100 blocks elsewhere so it matures ---------
    rpc.generate_to_address(1, address);
    rpc.generate_to_address(100, burn);
    const std::uint64_t funded = btc.balance(address);
    check(funded > 0, "mined a mature coinbase to the derived taproot address (" + std::to_string(funded) + " sats)");

    // --- guardians + ZK recovery ----------------------------------------------------
    auto shares = shamir::split(entropy.view(), 3, 5);
    std::vector<std::unique_ptr<node::GuardianNode>> guardians;
    for (std::uint8_t i = 0; i < 5; ++i) {
        node::GuardianConfig gc;
        gc.guardian_id = "g" + std::to_string(i + 1);
        gc.account_id = kAccount;
        gc.enrolled_commitment = zk::dleq::identity_commitment(f32(att), f32(salt));
        gc.storage_key = vault::generate_key();
        gc.sealed_shard = vault::seal(shares[i].view(), gc.storage_key.view(),
                                      {kAccount, gc.guardian_id, static_cast<std::uint8_t>(i + 1), 1});
        guardians.push_back(std::make_unique<node::GuardianNode>(std::move(gc)));
        guardians.back()->start();
    }
    for (auto& s : shares) s.wipe();

    Bytes32 kx_pk{};
    SecureBytes kx_sk(crypto_kx_SECRETKEYBYTES);
    crypto_kx_keypair(kx_pk.data(), kx_sk.data());
    std::vector<wallet::CollectedShard> collected;
    for (std::size_t gi : {0U, 2U, 3U}) {
        auto& g = *guardians[gi];
        const auto ch = node::client::request_challenge(g.port(), {kAccount});
        proto::ShardRecoveryRequest req;
        req.account_id = kAccount;
        req.guardian_id = g.guardian_id();
        req.requester_kx_public_key = kx_pk;
        req.proof = zk::dleq::make_proof(f32(att), f32(salt), zk::recovery_domain(kAccount, 1), ch.nonce,
                                         node::system_unix_now(), kx_pk);
        collected.push_back({g.guardian_id(), node::client::request_shard(g.port(), req)});
    }
    check(collected.size() == 3, "3 guardians released shards after verifying the ZK proof");

    wallet::RecoveryParams params;
    params.account_id = kAccount;
    params.threshold = 3;
    params.master_secret_commitment = commitment;
    const chain::ChainJob jobs[] = {{&btc, 0, {recipient, 100'000}}};
    const auto out = chain::recover_and_sign_multichain(collected, kx_pk, kx_sk, params, jobs);
    const auto& r = out.results[0];
    check(r.error.empty(), "bitcoind accepted the recovered wallet's taproot spend" +
                               (r.error.empty() ? std::string() : " (" + r.error + ")"));
    std::cout << "  txid: " << r.txid << '\n';
    check(out.secret_zeroized && out.keys_zeroized, "secret, seed and key zeroized before broadcast");

    rpc.generate_to_address(1, burn);
    check(btc.balance(recipient) == 100'000, "after 1 block the recipient holds exactly 100000 sats");
    check(btc.balance(address) == funded - 100'000 - 1000, "change returned to the recovered address");

    for (auto& g : guardians) g->stop();
    return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

}  // namespace

int main() {
    if (env("ZKG_RPC_PORT").empty()) {
        std::cout << "test_regtest_live: SKIPPED (set ZKG_RPC_PORT and ZKG_RPC_COOKIE to run against bitcoind)\n";
        return EXIT_SUCCESS;
    }
    try {
        ensure_sodium();
        std::cout << "=== ZK-Guardian live regtest test ===\n";
        const int rc = run();
        std::cout << "\n" << (g_checks - g_failures) << "/" << g_checks << " checks passed\n";
        return rc;
    } catch (const std::exception& e) {
        std::cout << "Unexpected exception: " << e.what() << '\n';
        return EXIT_FAILURE;
    }
}
