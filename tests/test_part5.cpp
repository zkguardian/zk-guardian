// test_part5.cpp - chain-agnostic key core: BIP-39, BIP-32/86/44, SLIP-10,
// Keccak-256, Base58, Bech32m. Every expected value comes from independent
// reference implementations (python-mnemonic, bip_utils) or published specs.
#include "zkg/bip39.hpp"
#include "zkg/chains.hpp"
#include "zkg/crypto_util.hpp"
#include "zkg/hd.hpp"

#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <string>
#include <vector>

namespace {

#include "data/key_vectors.inc"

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

std::string str(const SecureBytes& b) { return std::string(reinterpret_cast<const char*>(b.data()), b.size()); }
SecureBytes sb(const std::string& s) { return SecureBytes(cu::as_bytes(s)); }

void test_primitives() {
    std::cout << "Hash and encoding primitives\n";
    check(cu::hex(cu::keccak256({})) == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
          "Keccak-256('') matches Ethereum");
    check(cu::hex(cu::keccak256(cu::as_bytes("abc"))) ==
              "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
          "Keccak-256('abc')");
    std::string long_input(200, 'a');  // crosses the 136-byte rate boundary
    check(cu::hex(cu::keccak256(cu::as_bytes(long_input))).size() == 64, "Keccak-256 multi-block input");
    check(cu::hex(cu::sha256(cu::as_bytes("abc"))) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA-256('abc')");

    const cu::Bytes b58in = cu::from_hex("00000102030405ff");
    check(cu::base58_decode(cu::base58_encode(b58in)) == b58in, "Base58 round-trip keeps leading zeros");
    check(cu::base58_encode(cu::from_hex("00")) == "1", "Base58 of 0x00 is '1'");
    check(throws([] { (void)cu::base58_decode("0OIl"); }), "Base58 rejects 0, O, I, l");

    // BIP-350 test vector (mainnet taproot address of a known output key).
    const auto prog = cu::from_hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    check(cu::segwit_address_encode("bc", 1, prog) ==
              "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
          "Bech32m encodes BIP-350 vector");
    const auto dec = cu::segwit_address_decode("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
    check(dec && dec->witness_version == 1 && dec->program == prog, "Bech32m decodes back");
    check(!cu::segwit_address_decode("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj1"),
          "Bech32m rejects a bad checksum");
    check(!cu::segwit_address_decode("bcrt", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"),
          "segwit decoder rejects the wrong network prefix");
    check(cu::segwit_address_decode("bc", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").has_value(),
          "Bech32 (v0, BIP-173 vector) still decodes");
}

void test_bip39() {
    std::cout << "BIP-39 (24 words)\n";
    for (const auto& v : kKeyVecs) {
        const auto ent = cu::from_hex(v.entropy);
        const auto words = bip39::entropy_to_mnemonic(ent);
        const std::string tag = std::string(v.entropy).substr(0, 8) + "...";
        check(str(words) == v.mnemonic, "entropy " + tag + " -> reference mnemonic");
        check(bip39::mnemonic_to_entropy(words.view()).ct_equals(ent), "mnemonic -> entropy round-trip " + tag);
        check(cu::hex(bip39::mnemonic_to_seed(words.view(), "TREZOR").view()) == v.seed_trezor,
              "seed with passphrase 'TREZOR' matches " + tag);
        check(cu::hex(bip39::entropy_to_seed(ent).view()) == v.seed, "seed with empty passphrase matches " + tag);
    }
    std::string bad = kKeyVecs[0].mnemonic;
    bad.replace(bad.rfind(' ') + 1, std::string::npos, "zoo");
    check(throws([&] { (void)bip39::mnemonic_to_entropy(sb(bad).view()); }), "wrong last word -> checksum error");
    check(throws([&] { (void)bip39::mnemonic_to_entropy(sb("abandon abandon").view()); }), "wrong word count rejected");
    std::string unknown = kKeyVecs[0].mnemonic;
    unknown.replace(0, 7, "bitcoin");
    check(throws([&] { (void)bip39::mnemonic_to_entropy(sb(unknown).view()); }), "unknown word rejected");
    check(bip39::word_index("abandon") == 0 && bip39::word_index("zoo") == 2047, "wordlist is the official one");
}

void test_derivation() {
    std::cout << "HD derivation and addresses (Bitcoin / Ethereum / Solana)\n";
    chain::MockBitcoinNode regtest("regtest");
    chain::MockBitcoinNode signet("signet");
    chain::BitcoinAdapter btc_rt(regtest);
    chain::BitcoinAdapter btc_sn(signet);
#ifndef ZKG_BITCOIN_ONLY
    chain::MockEthereumNode sepolia;
    chain::MockSolanaNode devnet;
    chain::EthereumAdapter eth(sepolia);
    chain::SolanaAdapter sol(devnet);
#endif

    int btc_ok = 0, sig_ok = 0, eth_ok = 0, sol_ok = 0;
    for (const auto& v : kKeyVecs) {
        const auto seed = bip39::entropy_to_seed(cu::from_hex(v.entropy));
        for (std::uint32_t i = 0; i < 2; ++i) {
            btc_ok += btc_rt.derive(seed.view(), i).address == v.btc_regtest[i];
            sig_ok += btc_sn.derive(seed.view(), i).address == v.btc_signet[i];
#ifndef ZKG_BITCOIN_ONLY
            eth_ok += eth.derive(seed.view(), i).address == v.eth[i];
            sol_ok += sol.derive(seed.view(), i).address == v.sol[i];
#endif
        }
    }
    check(btc_ok == 6, "Bitcoin regtest BIP-86 taproot addresses match bip_utils (6/6)");
    check(sig_ok == 6, "Bitcoin signet BIP-86 taproot addresses match bip_utils (6/6)");
#ifndef ZKG_BITCOIN_ONLY
    check(eth_ok == 6, "Ethereum BIP-44 EIP-55 addresses match bip_utils (6/6)");
    check(sol_ok == 6, "Solana SLIP-10 addresses match bip_utils (6/6)");
#else
    (void)eth_ok;
    (void)sol_ok;
#endif

    check(hd::parse_path("m/86'/1'/0'/0/5") ==
              std::vector<std::uint32_t>{86 | hd::kHardened, 1 | hd::kHardened, hd::kHardened, 0, 5},
          "path parser");
    check(throws([] { (void)hd::parse_path("86'/1'"); }), "path without m/ rejected");
    const auto seed = bip39::entropy_to_seed(cu::from_hex(kKeyVecs[0].entropy));
    check(throws([&] { (void)hd::slip10_ed25519_derive_path(seed.view(), "m/44'/501'/0'/0"); }),
          "SLIP-10 ed25519 rejects non-hardened steps");

    // Mainnet is refused at the adapter.
    chain::MockBitcoinNode main_btc("main");
    chain::BitcoinAdapter btc_main(main_btc);
    check(throws([&] { (void)btc_main.derive(seed.view(), 0); }), "Bitcoin mainnet refused");
#ifndef ZKG_BITCOIN_ONLY
    chain::MockEthereumNode main_eth(1);
    chain::EthereumAdapter eth_main(main_eth);
    check(throws([&] { (void)eth_main.derive(seed.view(), 0); }), "Ethereum mainnet (chain id 1) refused");
    chain::MockSolanaNode main_sol("mainnet-beta");
    chain::SolanaAdapter sol_main(main_sol);
    check(throws([&] { (void)sol_main.derive(seed.view(), 0); }), "Solana mainnet-beta refused");
#endif
}

}  // namespace

int main() {
    try {
        zkg::ensure_sodium();
        std::cout << "=== ZK-Guardian Part 5 tests (chain-agnostic key core) ===\n";
        test_primitives();
        test_bip39();
        test_derivation();
    } catch (const std::exception& e) {
        std::cout << "Unexpected exception: " << e.what() << '\n';
        return EXIT_FAILURE;
    }
    std::cout << "\n" << (g_checks - g_failures) << "/" << g_checks << " checks passed\n";
    return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
