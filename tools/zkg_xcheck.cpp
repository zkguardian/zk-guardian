// zkg_xcheck.cpp - Cross-checks another implementation (the ZK-Guardian web app)
// against this C++ reference. Reads "key hexvalue" lines on stdin, written by
// the other implementation, and prints "key value" results on stdout:
//
//   * verifies the other side's DLEQ proof with zk::dleq::check_proof
//   * unseals the other side's sealed shard with vault::unseal
//   * combines the other side's Shamir shares with shamir::combine
//   * derives Bitcoin / Ethereum / Solana addresses from the same entropy
//   * computes the master-secret commitment
//   * makes its OWN DLEQ proof for the same inputs, for the other side to verify
//
// Only test values pass through here.
#include "zkg/bip39.hpp"
#include "zkg/passphrase.hpp"
#include "zkg/chains.hpp"
#include "zkg/regtest_wallet.hpp"
#include "zkg/shamir.hpp"
#include "zkg/shard_vault.hpp"
#include "zkg/zk_dleq.hpp"

#include <sodium.h>

#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

using namespace zkg;

namespace {

std::vector<std::uint8_t> unhex(const std::string& h) {
    std::vector<std::uint8_t> out(h.size() / 2);
    size_t bin_len = 0;
    if (sodium_hex2bin(out.data(), out.size(), h.c_str(), h.size(), nullptr, &bin_len, nullptr) != 0) {
        throw std::runtime_error("bad hex");
    }
    out.resize(bin_len);
    return out;
}
template <typename T>
std::string tohex(const T& b) {
    std::string s(b.size() * 2 + 1, '\0');
    sodium_bin2hex(s.data(), s.size(), b.data(), b.size());
    s.pop_back();
    return s;
}
Bytes32 b32(const std::string& h) {
    const auto v = unhex(h);
    if (v.size() != 32) throw std::runtime_error("need 32 bytes");
    Bytes32 o{};
    std::copy(v.begin(), v.end(), o.begin());
    return o;
}

}  // namespace

int main() {
    if (sodium_init() < 0) return 2;
    std::map<std::string, std::string> in;
    std::string line;
    while (std::getline(std::cin, line)) {
        std::istringstream ss(line);
        std::string k, v;
        if (ss >> k >> v) in[k] = v;
    }
    try {
        // 1. JS proof -> C++ verifier
        const std::string domain(reinterpret_cast<const char*>(unhex(in.at("domain")).data()),
                                 unhex(in.at("domain")).size());
        zk::ZKProofPayload p;
        p.identity_commitment = b32(in.at("C"));
        p.nullifier = b32(in.at("N"));
        p.challenge_nonce = b32(in.at("nonce"));
        p.timestamp_unix = std::stoll(in.at("ts"));
        p.context_binding = b32(in.at("ctx"));
        p.proof_bytes = unhex(in.at("proof"));
        std::cout << "js_proof_verifies " << (zk::dleq::check_proof(p, domain) == zk::VerifyStatus::Ok ? "yes" : "no") << "\n";
        auto bad = p;
        bad.context_binding[0] ^= 1;
        std::cout << "js_proof_tampered_ctx_rejected "
                  << (zk::dleq::check_proof(bad, domain) != zk::VerifyStatus::Ok ? "yes" : "no") << "\n";

        // 2. C++ proof for the same identity, for JS to verify
        const auto att = b32(in.at("att"));
        const auto salt = b32(in.at("salt"));
        auto cp = zk::dleq::make_proof(att, salt, domain, p.challenge_nonce, p.timestamp_unix, p.context_binding);
        std::cout << "cxx_C " << tohex(cp.identity_commitment) << "\n";
        std::cout << "cxx_N " << tohex(cp.nullifier) << "\n";
        std::cout << "cxx_proof " << tohex(cp.proof_bytes) << "\n";

        // 3. JS sealed shard -> C++ unseal
        vault::SealedShard s;
        const auto acct = unhex(in.at("account"));
        const auto gid = unhex(in.at("guardian"));
        s.meta.account_id.assign(acct.begin(), acct.end());
        s.meta.guardian_id.assign(gid.begin(), gid.end());
        s.meta.share_index = static_cast<std::uint8_t>(std::stoi(in.at("index")));
        s.meta.epoch = std::stoull(in.at("epoch"));
        const auto n = unhex(in.at("seal_nonce"));
        std::copy(n.begin(), n.end(), s.nonce.begin());
        s.ciphertext = unhex(in.at("seal_ct"));
        const auto key = unhex(in.at("seal_key"));
        auto opened = vault::unseal(s, key);
        std::cout << "cxx_unsealed " << (opened ? tohex(opened->view()) : std::string("FAIL")) << "\n";

        // 4. JS shares -> C++ combine
        std::vector<SecureBytes> shares;
        for (const char* k : {"share_a", "share_b", "share_c"}) {
            const auto v = unhex(in.at(k));
            SecureBytes sb(v.size());
            std::copy(v.begin(), v.end(), sb.data());
            shares.push_back(std::move(sb));
        }
        const SecureBytes secret = shamir::combine(shares, 3);
        std::cout << "cxx_combined " << tohex(secret.view()) << "\n";

        // 5. Chains + commitment from the same entropy
        const auto ent = unhex(in.at("entropy"));
        const SecureBytes seed = bip39::entropy_to_seed(ent);
        chain::MockBitcoinNode bn("signet");
        chain::BitcoinAdapter ba(bn);
        std::cout << "cxx_btc " << ba.derive(seed.view(), 0).address << "\n";
#ifndef ZKG_BITCOIN_ONLY
        chain::MockEthereumNode en;
        chain::MockSolanaNode sn;
        chain::EthereumAdapter ea(en);
        chain::SolanaAdapter sa(sn);
        std::cout << "cxx_eth " << ea.derive(seed.view(), 0).address << "\n";
        std::cout << "cxx_sol " << sa.derive(seed.view(), 0).address << "\n";
#endif
        // 6. Recovery passphrase: Argon2id with the same parameters.
        if (in.count("pass") != 0) {
            passphrase::IdentityParams pp;
            const auto ks = unhex(in.at("kdf_salt"));
            std::copy_n(ks.begin(), pp.kdf_salt.size(), pp.kdf_salt.begin());
            pp.ops_limit = static_cast<std::uint32_t>(std::stoul(in.at("kdf_ops")));
            pp.mem_limit_kib = static_cast<std::uint32_t>(std::stoul(in.at("kdf_mem_kib")));
            const auto ph = unhex(in.at("pass"));
            const SecureBytes a = passphrase::derive_attestation(
                std::string_view(reinterpret_cast<const char*>(ph.data()), ph.size()), pp);
            std::cout << "cxx_pass_att " << tohex(a.view()) << "\n";
        }
        std::cout << "cxx_secret_commitment " << tohex(wallet::master_secret_commitment(ent)) << "\n";
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
