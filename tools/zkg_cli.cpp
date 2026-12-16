// zkg_cli.cpp - Interactive, fully self-contained ZK-Guardian simulator.
//
// Everything is simulated locally: a throwaway multi-chain test wallet, mock
// test-network nodes (Bitcoin regtest, Ethereum Sepolia, Solana devnet) that
// fully verify real signatures, and 5 guardian nodes on 127.0.0.1. No real
// wallet, network, or blockchain is touched.
//
// SECRET HYGIENE: this program never prints a private key, the master seed,
// an attestation secret, or plaintext shard bytes. It only prints public
// values (ports, addresses, txids) and short BLAKE2b fingerprints of public
// data (commitments, ciphertexts, proofs).
//
// Usage: zkg_cli [--auto] [--no-color] [--guardians 1,3,5] [--help]
#include "zkg/bip39.hpp"
#include "zkg/chains.hpp"
#include "zkg/guardian_node.hpp"
#include "zkg/passphrase.hpp"
#include "zkg/protocol.hpp"
#include "zkg/regtest_wallet.hpp"
#include "zkg/secure_bytes.hpp"
#include "zkg/shamir.hpp"
#include "zkg/shard_vault.hpp"
#include "zkg/zk_dleq.hpp"
#include "zkg/zk_identity.hpp"

#include <sodium.h>

#ifdef _WIN32
#include <windows.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace zkg;

// ---------------------------------------------------------------------------
// Presentation
// ---------------------------------------------------------------------------
struct Options {
    bool interactive = true;
    bool color = true;
    std::vector<int> picks;  // 1-based guardian numbers
};

Options g_opt;
int g_unexpected = 0;  // anything that did not behave as designed

const char* c(const char* code) { return g_opt.color ? code : ""; }
const char* RESET() { return c("\033[0m"); }
const char* BOLD() { return c("\033[1m"); }
const char* DIM() { return c("\033[2m"); }
const char* GREEN() { return c("\033[32m"); }
const char* RED() { return c("\033[31m"); }
const char* YELLOW() { return c("\033[33m"); }
const char* CYAN() { return c("\033[36m"); }

void enable_terminal() {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode)) {
        if (!SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) g_opt.color = false;
    } else {
        g_opt.color = false;  // output redirected to a file/pipe
    }
#endif
}

void pace(int ms) {
    if (g_opt.interactive) std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

void pause_for_enter() {
    if (!g_opt.interactive) return;
    std::cout << DIM() << "\n  Press Enter to continue..." << RESET() << std::flush;
    std::string line;
    std::getline(std::cin, line);
}

void act(int n, const std::string& title) {
    std::cout << "\n" << BOLD() << CYAN() << "=== ACT " << n << ": " << title << " "
              << std::string(std::max<std::size_t>(4, 58 - title.size()), '=') << RESET() << "\n";
}

void say(const std::string& s) { std::cout << "  " << s << "\n"; }
void note(const std::string& s) { std::cout << "  " << DIM() << s << RESET() << "\n"; }
void ok(const std::string& s) { std::cout << "  " << GREEN() << "[ OK ]" << RESET() << " " << s << "\n"; }
void bad(const std::string& s) {
    ++g_unexpected;
    std::cout << "  " << RED() << "[FAIL]" << RESET() << " " << s << "\n";
}
void step(const std::string& s) {
    std::cout << "  " << YELLOW() << "-->" << RESET() << " " << s << std::flush;
    pace(220);
}

// Short fingerprint of PUBLIC bytes: first 8 bytes of BLAKE2b-256, as hex.
std::string fp(std::span<const std::uint8_t> data) {
    Bytes32 h{};
    crypto_generichash(h.data(), h.size(), data.data(), data.size(), nullptr, 0);
    const std::string hex = to_hex(std::span<const std::uint8_t>(h.data(), 8));
    return hex.substr(0, 8) + "-" + hex.substr(8);
}


// Base units -> human units with a fixed number of decimals (integer math).
std::string human(std::uint64_t base, int decimals_total, int decimals_shown, const char* symbol) {
    std::uint64_t div = 1;
    for (int i = 0; i < decimals_total; ++i) div *= 10;
    std::uint64_t shown_div = 1;
    for (int i = 0; i < decimals_total - decimals_shown; ++i) shown_div *= 10;
    const std::uint64_t whole = base / div;
    const std::uint64_t frac = (base % div) / shown_div;
    std::ostringstream o;
    o << whole << "." << std::setw(decimals_shown) << std::setfill('0') << frac << " " << symbol;
    return o.str();
}

std::string amount(const std::string& chain_name, std::uint64_t base) {
    if (chain_name == "bitcoin") return human(base, 8, 8, "BTC");
    if (chain_name == "ethereum") return human(base, 18, 6, "ETH");
    return human(base, 9, 4, "SOL");
}

std::string label(const std::string& chain_name) {
    if (chain_name == "bitcoin") return "Bitcoin";
    if (chain_name == "ethereum") return "Ethereum";
    return "Solana";
}

std::span<const std::uint8_t, 32> fixed32(const SecureBytes& b) {
    return std::span<const std::uint8_t, 32>(b.data(), 32);
}


// ---------------------------------------------------------------------------
// Argument parsing
// ---------------------------------------------------------------------------
bool parse_picks(const std::string& text, std::vector<int>& out) {
    std::vector<int> v;
    std::string token;
    std::stringstream ss(text);
    while (ss >> token) {
        std::stringstream parts(token);
        std::string p;
        while (std::getline(parts, p, ',')) {
            if (p.empty()) continue;
            if (p.size() != 1 || p[0] < '1' || p[0] > '5') return false;
            v.push_back(p[0] - '0');
        }
    }
    std::sort(v.begin(), v.end());
    if (v.size() != 3 || std::adjacent_find(v.begin(), v.end()) != v.end()) return false;
    out = v;
    return true;
}

void usage() {
    std::cout << "zkg_cli - self-contained ZK-Guardian recovery simulator\n\n"
                 "  --auto            run without pauses or prompts\n"
                 "  --no-color        plain output (no ANSI colors)\n"
                 "  --guardians a,b,c pick the 3 guardians to recover from (1-5), e.g. 2,4,5\n"
                 "  --help            show this help\n";
}

// ---------------------------------------------------------------------------
// The demo
// ---------------------------------------------------------------------------
constexpr const char* kAccount = "sim-acct-0001";
constexpr std::uint64_t kEpoch = 1;
constexpr std::uint8_t kThreshold = 3;
constexpr std::uint8_t kGuardianCount = 5;

struct Recovered {
    std::vector<wallet::CollectedShard> shards;
    std::vector<proto::ShardRecoveryRequest> requests;
};

int run() {
    std::cout << BOLD() << "\n  ZK-GUARDIAN  |  3-of-5 private account recovery simulator\n" << RESET();
#ifndef ZKG_BITCOIN_ONLY
    note("Everything below is simulated locally: throwaway test keys, mock Bitcoin regtest,");
    note("Ethereum Sepolia and Solana devnet nodes that verify real signatures, and 5 guardian");
#else
    note("Everything below is simulated locally: throwaway test keys, a mock Bitcoin regtest");
    note("node that verifies real signatures (Bitcoin-only build), and 5 guardian");
#endif
    note("nodes on 127.0.0.1. Secrets are never printed; xxxxxxxx-xxxxxxxx values are");
    note("fingerprints of PUBLIC data.");
    pause_for_enter();

    // ----------------------------------------------------------------- ACT 1
    act(1, "Create one multi-chain test wallet");
    chain::MockBitcoinNode btc_node("regtest");
    chain::BitcoinAdapter btc(btc_node);
#ifndef ZKG_BITCOIN_ONLY
    chain::MockEthereumNode eth_node(11155111);
    chain::MockSolanaNode sol_node("devnet");
    chain::EthereumAdapter eth(eth_node);
    chain::SolanaAdapter sol(sol_node);
    const std::vector<chain::IChainAdapter*> adapters{&btc, &eth, &sol};
#else
    const std::vector<chain::IChainAdapter*> adapters{&btc};
#endif
    const std::size_t n_chains = adapters.size();

    auto master = std::make_unique<SecureBytes>(SecureBytes::random(32));
    const Bytes32 secret_commitment = wallet::master_secret_commitment(master->view());
    step("Generating a 24-word BIP-39 recovery phrase in locked memory... ");
    std::cout << GREEN() << "done" << RESET() << " (never displayed)\n";
    say("Secret commitment (public): " + fp(secret_commitment));
    note("The same 24 words work in any standard wallet. Each chain derives its own key:");
    const auto addresses = chain::addresses_for(master->view(), adapters);
    btc_node.fund(addresses[0], 1'000'000);                       // 0.01 BTC
#ifndef ZKG_BITCOIN_ONLY
    eth_node.fund(addresses[1], 1'000'000'000'000'000'000ULL);   // 1 ETH
    sol_node.fund(addresses[2], 2'000'000'000ULL);               // 2 SOL
#endif
    std::cout << "\n  " << BOLD() << std::left << std::setw(10) << "Chain" << std::setw(10) << "Network"
              << std::setw(66) << "Address" << "Balance" << RESET() << "\n";
    for (std::size_t i = 0; i < n_chains; ++i) {
        std::cout << "  " << std::left << std::setw(10) << label(adapters[i]->chain()) << std::setw(10)
                  << adapters[i]->network() << std::setw(66) << addresses[i] << GREEN()
                  << amount(adapters[i]->chain(), adapters[i]->balance(addresses[i])) << RESET() << "\n";
        pace(200);
    }
    std::cout << "\n";
#ifndef ZKG_BITCOIN_ONLY
    note("Paths: Bitcoin " + btc.path(0) + " (taproot), Ethereum " + eth.path(0) + ", Solana " + sol.path(0));
#else
    note("Path: Bitcoin " + btc.path(0) + " (taproot). Bitcoin-only build.");
#endif
    pause_for_enter();

    // ----------------------------------------------------------------- ACT 2
    act(2, "Enroll the owner with a recovery passphrase");
    note("The owner memorizes a 6-word recovery passphrase (66 bits). It is the only");
    note("thing needed to prove who they are after losing every device.");
    const std::string recovery_phrase = passphrase::generate();
    const passphrase::IdentityParams id_params = passphrase::new_params();
    step("Hardening the passphrase with Argon2id (64 MiB)... ");
    const SecureBytes attestation = passphrase::derive_attestation(recovery_phrase, id_params);
    std::cout << GREEN() << "done" << RESET() << " (passphrase shown once to the owner, hidden here)\n";
    const SecureBytes salt(std::span<const std::uint8_t>(id_params.user_salt));
    const Bytes32 enrolled = zk::dleq::identity_commitment(fixed32(attestation), fixed32(salt));
    step("Deriving identity commitment C = x*G on ristretto255... ");
    std::cout << GREEN() << "done" << RESET() << "\n";
    say("Identity commitment (public): " + fp(enrolled));
    note("Guardians store only C. It reveals nothing about the person or the secret.");
    pause_for_enter();

    // ----------------------------------------------------------------- ACT 3
    act(3, "Split the 24-word secret 3-of-5 across guardians");
    auto shares = shamir::split(master->view(), kThreshold, kGuardianCount);
    step("Shamir split over GF(2^8): 5 shares, any 3 recover... ");
    std::cout << GREEN() << "done" << RESET() << "\n\n";

    std::vector<std::unique_ptr<node::GuardianNode>> guardians;
    std::cout << "  " << BOLD() << std::left << std::setw(13) << "Guardian" << std::setw(18) << "Endpoint"
              << std::setw(8) << "Share" << std::setw(20) << "Sealed shard" << "Status" << RESET() << "\n";
    for (std::uint8_t i = 0; i < kGuardianCount; ++i) {
        node::GuardianConfig cfg;
        cfg.guardian_id = "guardian-" + std::to_string(i + 1);
        cfg.account_id = kAccount;
        cfg.enrolled_commitment = enrolled;
        cfg.identity_params = proto::ParamsResponse{id_params.kdf_salt, id_params.ops_limit, id_params.mem_limit_kib,
                                                    id_params.user_salt};
        cfg.storage_key = vault::generate_key();
        cfg.sealed_shard = vault::seal(shares[i].view(), cfg.storage_key.view(),
                                       {kAccount, cfg.guardian_id, static_cast<std::uint8_t>(i + 1), kEpoch});
        const std::string shard_fp = fp(cfg.sealed_shard.ciphertext);
        guardians.push_back(std::make_unique<node::GuardianNode>(std::move(cfg)));
        guardians.back()->start();
        std::cout << "  " << std::left << std::setw(13) << guardians.back()->guardian_id()
                  << std::setw(18) << ("127.0.0.1:" + std::to_string(guardians.back()->port()))
                  << std::setw(8) << ("#" + std::to_string(i + 1)) << std::setw(20) << shard_fp
                  << GREEN() << "LISTENING" << RESET() << "\n";
        pace(150);
    }
    bool shares_wiped = true;
    for (auto& s : shares) {
        s.wipe();
        shares_wiped = shares_wiped && s.is_all_zero();
    }
    std::cout << "\n";
    shares_wiped ? ok("Plaintext shares wiped from this device (verified all-zero)")
                 : bad("Plaintext shares were not wiped");
    note("Each shard is XChaCha20-Poly1305 sealed and bound to (account, guardian, index, epoch).");
    pause_for_enter();

    // ----------------------------------------------------------------- ACT 4
    act(4, "Disaster: the device is lost");
    master->wipe();
    const bool seed_gone = master->is_all_zero();
    master.reset();
    step("Phone falls into a lake. Local seed memory... ");
    std::cout << (seed_gone ? GREEN() : RED()) << (seed_gone ? "ZEROIZED" : "STILL PRESENT") << RESET() << "\n";
    if (!seed_gone) ++g_unexpected;
    for (std::size_t i = 0; i < n_chains; ++i) {
        say("Still on chain: " + amount(adapters[i]->chain(), adapters[i]->balance(addresses[i])) + " on " +
            label(adapters[i]->chain()) + " " + adapters[i]->network());
    }
    say("No device holds the seed. No single guardian can rebuild it.");
    pause_for_enter();

    // ----------------------------------------------------------------- ACT 5
    act(5, "Recover on a new device with a zero-knowledge proof");
    std::vector<int> picks = g_opt.picks;
    if (picks.empty()) {
        picks = {1, 3, 5};
        if (g_opt.interactive) {
            std::cout << "  Pick any 3 guardians to contact [1-5] (Enter = 1 3 5): " << std::flush;
            std::string line;
            std::getline(std::cin, line);
            if (!line.empty() && !parse_picks(line, picks)) {
                note("Not a valid choice of 3 different numbers 1-5; using 1 3 5.");
                picks = {1, 3, 5};
            }
        }
    }

    {
        step("New device: fetch public parameters, re-type the passphrase... ");
        const auto wire = node::client::request_params(guardians[static_cast<std::size_t>(picks[0] - 1)]->port(), {kAccount});
        passphrase::IdentityParams fetched;
        fetched.kdf_salt = wire.kdf_salt;
        fetched.ops_limit = wire.ops_limit;
        fetched.mem_limit_kib = wire.mem_limit_kib;
        fetched.user_salt = wire.user_salt;
        const SecureBytes rederived = passphrase::derive_attestation(recovery_phrase, fetched);
        if (rederived.ct_equals(attestation.view())) {
            std::cout << GREEN() << "identity re-derived" << RESET() << "\n";
        } else {
            std::cout << RED() << "MISMATCH" << RESET() << "\n";
            ++g_unexpected;
        }
    }
    Bytes32 kx_pk{};
    SecureBytes kx_sk(crypto_kx_SECRETKEYBYTES);
    crypto_kx_keypair(kx_pk.data(), kx_sk.data());
    say("New device session key (public): " + fp(kx_pk));
    const std::string domain = zk::recovery_domain(kAccount, kEpoch);
    say("Nullifier domain: " + domain + "\n");

    Recovered rec;
    for (int pick : picks) {
        auto& g = *guardians[static_cast<std::size_t>(pick - 1)];
        std::cout << "  " << BOLD() << g.guardian_id() << RESET() << DIM() << " @ 127.0.0.1:" << g.port() << RESET() << "\n";
        using clk = std::chrono::steady_clock;
        clk::duration work{};  // real crypto + network time, excluding display pacing

        step("CHALLENGE_REQ ............ ");
        auto t0 = clk::now();
        const auto ch = node::client::request_challenge(g.port(), {kAccount});
        work += clk::now() - t0;
        std::cout << "nonce " << fp(ch.nonce) << "\n";

        step("Proving (DLEQ, 65 bytes) . ");
        proto::ShardRecoveryRequest req;
        req.account_id = kAccount;
        req.guardian_id = g.guardian_id();
        req.requester_kx_public_key = kx_pk;
        t0 = clk::now();
        req.proof = zk::dleq::make_proof(fixed32(attestation), fixed32(salt), domain, ch.nonce,
                                         node::system_unix_now(), kx_pk);
        work += clk::now() - t0;
        std::cout << "proof " << fp(req.proof.proof_bytes) << "\n";

        step("SHARD_RECOVERY_REQ ....... ");
        t0 = clk::now();
        auto resp = node::client::request_shard(g.port(), req);
        work += clk::now() - t0;
        const double ms = std::chrono::duration<double, std::milli>(work).count();
        if (resp.error == proto::ErrorCode::Ok) {
            std::cout << GREEN() << "VERIFIED" << RESET() << " -> shard re-sealed to this device ("
                      << resp.sealed.ciphertext.size() << " B, " << fp(resp.sealed.ciphertext) << ")"
                      << DIM() << "  " << std::fixed << std::setprecision(1) << ms << " ms" << RESET() << "\n\n";
        } else {
            std::cout << RED() << proto::to_string(resp.error) << RESET() << "\n\n";
            ++g_unexpected;
        }
        rec.shards.push_back({g.guardian_id(), std::move(resp)});
        rec.requests.push_back(req);
    }
    ok("Collected " + std::to_string(rec.shards.size()) + " of 3 required shards. Guardians never saw the seed or the person.");
    pause_for_enter();

    // ----------------------------------------------------------------- ACT 6
    act(6, "Rebuild the 24 words, sign on every chain, wipe everything");
    wallet::RecoveryParams params;
    params.account_id = kAccount;
    params.threshold = kThreshold;
    params.master_secret_commitment = secret_commitment;

    // Recipients: fresh accounts from an unrelated throwaway secret.
    const SecureBytes recipient_secret = SecureBytes::random(32);
    const auto dest = chain::addresses_for(recipient_secret.view(), adapters);
#ifndef ZKG_BITCOIN_ONLY
    const std::vector<chain::ChainJob> jobs{{&btc, 0, {dest[0], 250'000}},
                                           {&eth, 0, {dest[1], 100'000'000'000'000'000ULL}},
                                           {&sol, 0, {dest[2], 500'000'000ULL}}};
#else
    const std::vector<chain::ChainJob> jobs{{&btc, 0, {dest[0], 250'000}}};
#endif

    step("Unsealing shards, Lagrange interpolation, BIP-39 seed, 3 chain keys... ");
    chain::MultiRecoveryOutcome out;
    try {
        out = chain::recover_and_sign_multichain(rec.shards, kx_pk, kx_sk, params, jobs);
        std::cout << GREEN() << "done" << RESET() << "\n";
    } catch (const std::exception& e) {
        std::cout << RED() << "failed: " << e.what() << RESET() << "\n";
        ++g_unexpected;
    }
    if (out.results.size() == 3) {
        ok("Rebuilt secret matches the enrollment commitment " + fp(secret_commitment));
        std::cout << "\n";
        for (std::size_t i = 0; i < n_chains; ++i) {
            const auto& r = out.results[i];
            if (!r.error.empty()) {
                bad(label(r.chain) + ": " + r.error);
                continue;
            }
            if (r.from != addresses[i]) bad(label(r.chain) + ": recovered a different address");
            const std::string id = r.txid.size() > 26 ? r.txid.substr(0, 14) + "..." + r.txid.substr(r.txid.size() - 8) : r.txid;
            std::cout << "  " << GREEN() << "[ OK ]" << RESET() << " " << std::left << std::setw(9) << label(r.chain)
                      << "sent " << std::setw(16) << amount(r.chain, jobs[i].transfer.amount) << " tx " << id
                      << DIM() << "  (same address as before loss)" << RESET() << "\n";
            pace(250);
        }
        std::cout << "\n";
        out.secret_zeroized ? ok("24-word secret and BIP-39 seed zeroized before broadcast (verified all-zero)")
                            : bad("Secret not zeroized");
        out.keys_zeroized ? ok("All 3 chain signing keys zeroized before broadcast (verified all-zero)")
                          : bad("Signing keys not zeroized");
        for (std::size_t i = 0; i < n_chains; ++i) {
            say(label(adapters[i]->chain()) + " recipient balance: " +
                amount(adapters[i]->chain(), adapters[i]->balance(dest[i])));
        }
    }
    pause_for_enter();

    // ----------------------------------------------------------------- ACT 7
    act(7, "Attack gauntlet: what if someone else tries?");
    std::vector<std::size_t> unused;
    for (std::size_t i = 0; i < kGuardianCount; ++i) {
        if (std::find(picks.begin(), picks.end(), static_cast<int>(i + 1)) == picks.end()) unused.push_back(i);
    }
    auto& used_g = *guardians[static_cast<std::size_t>(picks[0] - 1)];
    auto& fresh_g = *guardians[unused.at(0)];

    auto expect = [&](const std::string& label, proto::ErrorCode got, proto::ErrorCode want) {
        step(label);
        if (got == want) {
            std::cout << GREEN() << "BLOCKED" << RESET() << DIM() << " (" << proto::to_string(got) << ")" << RESET() << "\n";
        } else {
            std::cout << RED() << "NOT BLOCKED (" << proto::to_string(got) << ")" << RESET() << "\n";
            ++g_unexpected;
        }
    };

    // 1. Replay a captured request byte-for-byte.
    expect("Replay a captured recovery request ........ ",
           node::client::request_shard(used_g.port(), rec.requests[0]).error, proto::ErrorCode::UnknownChallenge);

    // 2. Fresh challenge, but the same human/nullifier again.
    {
        const auto ch = node::client::request_challenge(used_g.port(), {kAccount});
        auto req = rec.requests[0];
        req.proof = zk::dleq::make_proof(fixed32(attestation), fixed32(salt), domain, ch.nonce,
                                         node::system_unix_now(), kx_pk);
        expect("Second recovery with a spent nullifier .... ",
               node::client::request_shard(used_g.port(), req).error, proto::ErrorCode::NullifierReplayed);
    }

    proto::ShardRecoveryRequest base;
    base.account_id = kAccount;
    base.guardian_id = fresh_g.guardian_id();
    base.requester_kx_public_key = kx_pk;

    // 3. A different person.
    {
        const SecureBytes impostor = SecureBytes::random(32);
        const auto ch = node::client::request_challenge(fresh_g.port(), {kAccount});
        auto req = base;
        req.proof = zk::dleq::make_proof(fixed32(impostor), fixed32(salt), domain, ch.nonce,
                                         node::system_unix_now(), kx_pk);
        expect("Impostor with a different identity ........ ",
               node::client::request_shard(fresh_g.port(), req).error, proto::ErrorCode::Denied);
    }
    // 4. Man-in-the-middle swaps the session key to steal the shard.
    {
        const auto ch = node::client::request_challenge(fresh_g.port(), {kAccount});
        auto req = base;
        req.proof = zk::dleq::make_proof(fixed32(attestation), fixed32(salt), domain, ch.nonce,
                                         node::system_unix_now(), kx_pk);
        Bytes32 mitm{};
        SecureBytes mitm_sk(crypto_kx_SECRETKEYBYTES);
        crypto_kx_keypair(mitm.data(), mitm_sk.data());
        req.requester_kx_public_key = mitm;
        expect("Man-in-the-middle swaps the session key ... ",
               node::client::request_shard(fresh_g.port(), req).error, proto::ErrorCode::ProofInvalid);
    }
    // 5. Forged proof: knows the public commitment but not the secret.
    {
        const SecureBytes forger = SecureBytes::random(32);
        const auto ch = node::client::request_challenge(fresh_g.port(), {kAccount});
        auto req = base;
        req.proof = zk::dleq::make_proof(fixed32(forger), fixed32(salt), domain, ch.nonce,
                                         node::system_unix_now(), kx_pk);
        req.proof.identity_commitment = enrolled;  // copy the victim's public C
        expect("Forged proof using the public commitment .. ",
               node::client::request_shard(fresh_g.port(), req).error, proto::ErrorCode::ProofInvalid);
    }
    // 6. Stale proof (captured earlier, delayed).
    {
        const auto ch = node::client::request_challenge(fresh_g.port(), {kAccount});
        auto req = base;
        req.proof = zk::dleq::make_proof(fixed32(attestation), fixed32(salt), domain, ch.nonce,
                                         node::system_unix_now() - 600, kx_pk);
        expect("Proof timestamped 10 minutes ago .......... ",
               node::client::request_shard(fresh_g.port(), req).error, proto::ErrorCode::StaleTimestamp);
    }
    // 7. Two colluding shards are not enough.
    {
        step("Rebuild from only 2 of 5 shards ........... ");
        std::vector<wallet::CollectedShard> two(rec.shards.begin(), rec.shards.begin() + 2);
        try {
            (void)wallet::recover_master_secret(two, kx_pk, kx_sk, params);
            std::cout << RED() << "NOT BLOCKED" << RESET() << "\n";
            ++g_unexpected;
        } catch (const std::exception&) {
            std::cout << GREEN() << "BLOCKED" << RESET() << DIM() << " (below threshold)" << RESET() << "\n";
        }
    }
    // 8. Pointing the recovery at a mainnet chain.
    {
#ifndef ZKG_BITCOIN_ONLY
        step("Sign on Ethereum mainnet (chain id 1) ..... ");
        chain::MockEthereumNode mainnet(1);
        chain::EthereumAdapter main_adapter(mainnet);
        const chain::ChainJob main_job[] = {{&main_adapter, 0, {dest[1], 1}}};
#else
        step("Sign on Bitcoin mainnet .................. ");
        chain::MockBitcoinNode mainnet("main");
        chain::BitcoinAdapter main_adapter(mainnet);
        const chain::ChainJob main_job[] = {{&main_adapter, 0, {dest[0], 1}}};
#endif
        try {
            (void)chain::recover_and_sign_multichain(rec.shards, kx_pk, kx_sk, params, main_job);
            std::cout << RED() << "NOT BLOCKED" << RESET() << "\n";
            ++g_unexpected;
        } catch (const std::exception&) {
            std::cout << GREEN() << "BLOCKED" << RESET() << DIM() << " (test networks only)" << RESET() << "\n";
        }
    }
    std::cout << "\n";
    note("Failed attempts never burn the real owner's nullifier on untouched guardians:");
    say(fresh_g.guardian_id() + " consumed nullifiers: " + std::to_string(fresh_g.registry().size()));
    if (fresh_g.registry().size() != 0) ++g_unexpected;

    // ----------------------------------------------------------------- wrap up
    for (auto& g : guardians) g->stop();
    std::cout << "\n" << BOLD() << "=== SUMMARY " << std::string(60, '=') << RESET() << "\n";
    if (g_unexpected == 0) {
#ifndef ZKG_BITCOIN_ONLY
        ok("Bitcoin, Ethereum and Solana recovered from 3 of 5 guardians with one zero-knowledge proof.");
#else
        ok("Bitcoin recovered from 3 of 5 guardians with one zero-knowledge proof.");
#endif
        ok("Every attack was blocked. All guardians shut down cleanly.");
    } else {
        bad(std::to_string(g_unexpected) + " step(s) did not behave as designed (see above).");
    }
    note("Reminder: simulation only. See README.md for the production hardening checklist.");
    std::cout << "\n";
    return g_unexpected == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

}  // namespace

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--auto") {
            g_opt.interactive = false;
        } else if (a == "--no-color") {
            g_opt.color = false;
        } else if (a == "--guardians" && i + 1 < argc) {
            if (!parse_picks(argv[++i], g_opt.picks)) {
                std::cerr << "--guardians needs 3 different numbers from 1-5, e.g. 2,4,5\n";
                return 2;
            }
        } else if (a == "--help" || a == "-h") {
            usage();
            return 0;
        } else {
            std::cerr << "Unknown option: " << a << "\n";
            usage();
            return 2;
        }
    }
    enable_terminal();
    try {
        ensure_sodium();
        return run();
    } catch (const std::exception& e) {
        std::cerr << "zkg_cli: " << e.what() << "\n";
        return EXIT_FAILURE;
    }
}
