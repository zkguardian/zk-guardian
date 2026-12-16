// test_part6.cpp - real signing on three chains + multi-chain guardian recovery.
//   Bitcoin : official BIP-341 wallet test vectors (sighash + signatures).
//   Ethereum: byte-exact match with eth-account (RFC 6979 is deterministic).
//   Solana  : byte-exact match with solders (ed25519 is deterministic).
//   Then: 5 loopback guardians, one ZK recovery, transfers on all three chains.
#include "zkg/bip39.hpp"
#include "zkg/chains.hpp"
#include "zkg/crypto_util.hpp"
#include "zkg/guardian_node.hpp"
#include "zkg/shamir.hpp"
#include "zkg/zk_dleq.hpp"

#include <sodium.h>

#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

namespace {

#include "data/bip341_vectors.inc"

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
using namespace zkg::chain;

Bytes32 b32(const std::string& hex) {
    const auto v = cu::from_hex(hex);
    Bytes32 out{};
    std::copy(v.begin(), v.end(), out.begin());
    return out;
}

// --------------------------------------------------------------------------- Bitcoin
void test_bitcoin_vectors() {
    std::cout << "Bitcoin: BIP-341 official wallet vectors\n";
    const btc::Tx tx = btc::parse(cu::from_hex(kRawUnsignedTx));
    check(cu::hex(btc::serialize(tx, false)) == kRawUnsignedTx, "unsigned tx parses and re-serializes byte-exact");
    std::vector<btc::TxOut> spent;
    for (const auto& s : kSpent) spent.push_back({s.amount, cu::from_hex(s.spk)});

    for (const auto& in : kInputs) {
        const std::string tag = "input " + std::to_string(in.index) + " (hash type " + std::to_string(in.hash_type) + ")";
        const Bytes32 h = btc::taproot_sighash(tx, in.index, spent, in.hash_type);
        check(cu::hex(h) == in.sighash, tag + ": BIP-341 sighash matches");
        const Bytes32 root = std::string(in.merkle_root).empty() ? Bytes32{} : b32(in.merkle_root);
        const Bytes32* rootp = std::string(in.merkle_root).empty() ? nullptr : &root;
        const auto sig = btc::sign_keypath(cu::from_hex(in.internal_priv), h, rootp, nullptr);
        std::string w = cu::hex(sig);
        if (in.hash_type != 0) w += cu::hex(std::vector<std::uint8_t>{in.hash_type});
        check(w == in.witness, tag + ": BIP-340 signature matches expected witness");
    }
    int spk_ok = 0;
    for (const auto& v : kSpk) {
        const Bytes32 root = std::string(v.merkle_root).empty() ? Bytes32{} : b32(v.merkle_root);
        const Bytes32 q = btc::taproot_output_key(b32(v.internal_pub), std::string(v.merkle_root).empty() ? nullptr : &root);
        spk_ok += cu::hex(q) == v.tweaked_pub && cu::segwit_address_encode("bc", 1, q) == v.address;
    }
    check(spk_ok == static_cast<int>(std::size(kSpk)),
          "all " + std::to_string(std::size(kSpk)) + " taproot output keys + bech32m addresses match");
}

void test_bitcoin_mock_node() {
    std::cout << "Bitcoin: wallet against a validating mock regtest node\n";
    MockBitcoinNode node("regtest");
    BitcoinAdapter btc(node, 500);
    const auto seed = bip39::entropy_to_seed(cu::from_hex(std::string(64, '1')));
    auto from = btc.derive(seed.view(), 0);
    const auto to = btc.derive(seed.view(), 1).address;
    node.fund(from.address, 60'000);
    node.fund(from.address, 50'000);
    const auto tx = btc.sign_transfer(from, {to, 80'000});
    check(btc::parse(cu::from_hex(tx.raw)).inputs.size() == 2, "coin selection uses two inputs");
    check(btc.broadcast(tx) == tx.id, "node verifies both Schnorr signatures and accepts the spend");
    check(btc.balance(to) == 80'000 && btc.balance(from.address) == 29'500, "balances: 80000 sent, 29500 change");
    check(throws([&] { (void)btc.broadcast(tx); }), "double spend rejected");

    node.fund(from.address, 10'000);
    auto bad = btc.sign_transfer(from, {to, 5'000});
    auto raw = cu::from_hex(bad.raw);
    raw[raw.size() - 10] ^= 0x01;  // flip a bit inside the witness signature
    check(throws([&] { (void)node.broadcast(cu::hex(raw)); }), "tampered signature rejected");
    check(throws([&] { (void)btc.sign_transfer(from, {"tb1pexample", 1}); }), "signet address refused on regtest");
}

// --------------------------------------------------------------------------- Ethereum
#ifndef ZKG_BITCOIN_ONLY
void test_ethereum() {
    std::cout << "Ethereum: EIP-1559 signing\n";
    const auto seed = bip39::entropy_to_seed(cu::from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"));
    MockEthereumNode sepolia;
    EthereumAdapter eth(sepolia);
    auto a0 = eth.derive(seed.view(), 0);
    const auto a1 = eth.derive(seed.view(), 1);
    eth::TxParams p;
    p.chain_id = 11155111;
    p.nonce = 7;
    p.max_priority_fee_per_gas = 1'500'000'000;
    p.max_fee_per_gas = 30'000'000'000;
    p.to = eth::parse_address(a1.address);
    p.value = 10'000'000'000'000'000ULL;
    const auto raw = eth::sign_eip1559(p, a0.secret_key.view());
    check(cu::hex(raw) ==
              "02f87583aa36a7078459682f008506fc23ac0082520894a586108fea48130f1e9faa634dace29867629a39872386f26fc1000080c0"
              "80a0535f4af98f4e898b3c1f4dd2b9ab68f9c56a6cb7bd4dde0cae5ad23226e29bd9a03ae93bd6e42b7e85b2d3aae5db5df62075"
              "fadfe0306780b63ee3dbb8775d8586",
          "signed transaction is byte-identical to eth-account");
    check(cu::hex(eth::tx_hash(raw)) == "10b302697129c479085361d06adfe43f762e7bdcf82f8cfd486082e81775eb6d",
          "transaction hash matches eth-account");
    const auto d = eth::decode_and_recover(raw);
    check(eth::checksum_address(d.from) == a0.address && d.params.value == p.value, "decoder recovers the sender");

    sepolia.fund(a0.address, 1'000'000'000'000'000'000ULL);  // 1 ETH
    const auto tx = eth.sign_transfer(a0, {a1.address, 250'000'000'000'000'000ULL});
    check(eth.broadcast(tx) == tx.id, "mock Sepolia node verifies signature, chain id, nonce, funds");
    check(eth.balance(a1.address) == 250'000'000'000'000'000ULL, "recipient received 0.25 ETH");
    check(throws([&] { (void)eth.broadcast(tx); }), "replayed transaction rejected (nonce)");

    MockEthereumNode holesky(17000);
    holesky.fund(a0.address, 1'000'000'000'000'000'000ULL);
    check(throws([&] { (void)holesky.send_raw(tx.raw); }), "Sepolia transaction rejected on Holesky (EIP-155 chain id)");
    check(throws([] { (void)eth::parse_address("0xA586108FEA48130F1e9FAa634Dace29867629A39"); }),
          "bad EIP-55 checksum rejected");
}

// --------------------------------------------------------------------------- Solana
void test_solana() {
    std::cout << "Solana: System Program transfer\n";
    const auto seed = bip39::entropy_to_seed(cu::from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"));
    MockSolanaNode devnet;
    SolanaAdapter sol(devnet);
    auto a0 = sol.derive(seed.view(), 0);
    const auto a1 = sol.derive(seed.view(), 1);
    Bytes32 bh{};
    for (int i = 0; i < 32; ++i) bh[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(100 + i);
    Bytes32 from{};
    std::copy(a0.public_key.begin(), a0.public_key.end(), from.begin());
    const auto tx = sol::sign_transfer(a0.secret_key.view(), from, sol::parse_pubkey(a1.address), 123'456'789, bh);
    check(sol::base64(tx) ==
              "AcOv4aWkvsIfOuA3NRIQJZCWVCrqbOJmf9UsoF7CI5nng+ARZyg7QNNkRAMaHI4NGBZB7GK4ajs/s/AzjgHNogQBAAEDQUY4GEeX"
              "k8dXBfaYSn3dIvg9PpaMXCwDbOyIGt39XOyB8d9REOp0omqZybfxISrPbPth4IaMhAfAo8rYkM827QAAAAAAAAAAAAAAAAAAAAAA"
              "AAAAAAAAAAAAAAAAAAAAZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+f4CBgoMBAgIAAQwCAAAAFc1bBwAAAAA=",
          "signed transaction is byte-identical to solders");
    check(cu::base58_encode(std::span<const std::uint8_t>(tx.data() + 1, 64)) ==
              "4uvMGQJGiF9T8B6ih2RQgiRuQnMYdH1iWmKZji2G4tR4nYtanjJSBGz91TkQvBzKqF5zbNqoM3jhyhrWxoETkY6F",
          "transaction signature (id) matches solders");

    devnet.fund(a0.address, 2'000'000'000);  // 2 SOL
    const auto st = sol.sign_transfer(a0, {a1.address, 500'000'000});
    check(sol.broadcast(st) == st.id, "mock devnet verifies ed25519 signature and funds");
    check(sol.balance(a1.address) == 500'000'000 && sol.balance(a0.address) == 1'499'995'000,
          "balances: 0.5 SOL sent, 5000-lamport fee");
    check(throws([&] { (void)sol.broadcast(st); }), "replay rejected (blockhash expired)");
}

// --------------------------------------------------------------------------- multi-chain recovery
void test_multichain_recovery() {
    std::cout << "Multi-chain recovery through 5 loopback guardians\n";
    constexpr const char* kAccount = "acct-multi-001";
    const SecureBytes entropy = SecureBytes::random(32);
    const Bytes32 commitment = wallet::master_secret_commitment(entropy.view());
    const SecureBytes att = SecureBytes::random(32);
    const SecureBytes salt = SecureBytes::random(32);
    auto f32 = [](const SecureBytes& b) { return std::span<const std::uint8_t, 32>(b.data(), 32); };
    const Bytes32 enrolled = zk::dleq::identity_commitment(f32(att), f32(salt));

    MockBitcoinNode btc_node("regtest");
    MockEthereumNode eth_node(11155111);
    MockSolanaNode sol_node("devnet");
    BitcoinAdapter btc(btc_node);
    EthereumAdapter eth(eth_node);
    SolanaAdapter sol(sol_node);
    IChainAdapter* const adapters[] = {&btc, &eth, &sol};
    const auto addrs = addresses_for(entropy.view(), adapters);
    btc_node.fund(addrs[0], 1'000'000);
    eth_node.fund(addrs[1], 2'000'000'000'000'000'000ULL);
    sol_node.fund(addrs[2], 3'000'000'000ULL);

    auto shares = shamir::split(entropy.view(), 3, 5);
    std::vector<std::unique_ptr<node::GuardianNode>> guardians;
    for (std::uint8_t i = 0; i < 5; ++i) {
        node::GuardianConfig cfg;
        cfg.guardian_id = "g" + std::to_string(i + 1);
        cfg.account_id = kAccount;
        cfg.enrolled_commitment = enrolled;
        cfg.storage_key = vault::generate_key();
        cfg.sealed_shard = vault::seal(shares[i].view(), cfg.storage_key.view(),
                                       {kAccount, cfg.guardian_id, static_cast<std::uint8_t>(i + 1), 1});
        guardians.push_back(std::make_unique<node::GuardianNode>(std::move(cfg)));
        guardians.back()->start();
    }
    for (auto& s : shares) s.wipe();

    Bytes32 kx_pk{};
    SecureBytes kx_sk(crypto_kx_SECRETKEYBYTES);
    crypto_kx_keypair(kx_pk.data(), kx_sk.data());
    std::vector<wallet::CollectedShard> collected;
    for (std::size_t gi : {1U, 2U, 4U}) {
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

    // Destinations: fresh accounts from an unrelated secret.
    const SecureBytes other = SecureBytes::random(32);
    const auto dest = addresses_for(other.view(), adapters);
    wallet::RecoveryParams params;
    params.account_id = kAccount;
    params.threshold = 3;
    params.master_secret_commitment = commitment;
    const ChainJob jobs[] = {{&btc, 0, {dest[0], 400'000}},
                             {&eth, 0, {dest[1], 500'000'000'000'000'000ULL}},
                             {&sol, 0, {dest[2], 1'000'000'000ULL}}};
    const auto out = recover_and_sign_multichain(collected, kx_pk, kx_sk, params, jobs);
    bool all_ok = out.results.size() == 3;
    for (const auto& r : out.results) all_ok = all_ok && r.error.empty() && !r.txid.empty();
    check(all_ok, "one recovery signed and broadcast on Bitcoin, Ethereum, and Solana");
    check(out.results[0].from == addrs[0] && out.results[1].from == addrs[1] && out.results[2].from == addrs[2],
          "recovered keys control the original addresses on every chain");
    check(btc.balance(dest[0]) == 400'000 && eth.balance(dest[1]) == 500'000'000'000'000'000ULL &&
              sol.balance(dest[2]) == 1'000'000'000ULL,
          "all three recipients funded");
    check(out.secret_zeroized && out.keys_zeroized, "entropy, seed, and all 3 signing keys zeroized before broadcast");

    // Mainnet in the job list: refused before any secret is reconstructed.
    MockEthereumNode mainnet(1);
    EthereumAdapter eth_main(mainnet);
    const ChainJob bad_jobs[] = {{&btc, 0, {dest[0], 1000}}, {&eth_main, 0, {dest[1], 1}}};
    check(throws([&] { (void)recover_and_sign_multichain(collected, kx_pk, kx_sk, params, bad_jobs); }),
          "a mainnet adapter aborts the whole recovery up front");

    const std::vector<wallet::CollectedShard> two(collected.begin(), collected.begin() + 2);
    check(throws([&] { (void)recover_and_sign_multichain(two, kx_pk, kx_sk, params, jobs); }),
          "2 of 5 shards cannot recover on any chain");

    // One chain failing does not block the others.
    const ChainJob partial[] = {{&btc, 0, {dest[0], 999'999'999}}, {&sol, 0, {dest[2], 1'000}}};
    const auto p2 = recover_and_sign_multichain(collected, kx_pk, kx_sk, params, partial);
    check(!p2.results[0].error.empty() && p2.results[1].error.empty(),
          "insufficient BTC reported per chain; Solana transfer still succeeds");

    for (auto& g : guardians) g->stop();
}

#endif  // ZKG_BITCOIN_ONLY

}  // namespace

int main() {
    try {
        zkg::ensure_sodium();
        std::cout << "=== ZK-Guardian Part 6 tests (real signing on three chains) ===\n";
        test_bitcoin_vectors();
        test_bitcoin_mock_node();
#ifndef ZKG_BITCOIN_ONLY
        test_ethereum();
        test_solana();
        test_multichain_recovery();
#endif
    } catch (const std::exception& e) {
        std::cout << "Unexpected exception: " << e.what() << '\n';
        return EXIT_FAILURE;
    }
    std::cout << "\n" << (g_checks - g_failures) << "/" << g_checks << " checks passed\n";
    return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
