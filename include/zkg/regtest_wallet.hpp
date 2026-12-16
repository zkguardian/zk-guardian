// regtest_wallet.hpp - Test-network wallet boundary: seed reconstruction,
// deterministic test key derivation, mock transaction signing, broadcast.
//
// SCOPE: Bitcoin regtest / signet ONLY. Every entry point refuses to run if
// the chain client reports any other chain (including "main" and "test").
//
// ----------------------------------------------------------------------------
// HONEST LIMITS OF THIS PROTOTYPE
// ----------------------------------------------------------------------------
// * Keys are Ed25519 (libsodium), derived from the 32-byte master seed with
//   BLAKE2b. Bitcoin uses secp256k1 (ECDSA / BIP-340 Schnorr), so the
//   addresses ("zkgrt1..." / "zkgsn1...") and transactions produced here are a
//   self-consistent MOCK format that MockRegtestClient validates. A real
//   bitcoind will reject them.
//
// * secp256k1 HOOK POINT. To produce real regtest transactions, replace the
//   two functions marked [secp256k1 hook] in regtest_wallet.cpp:
//     derive_test_key():  seed -> BIP-32 master (HMAC-SHA512 "Bitcoin seed")
//                         -> BIP-86 path m/86'/1'/0'/0/i (coin type 1 = test
//                         networks) -> x-only pubkey -> bech32m "bcrt1p..."
//     sign_transaction(): build a BIP-341 taproot sighash and sign with
//                         secp256k1_schnorrsig_sign32 (libsecp256k1), then
//                         serialize a real segwit transaction.
//   Keep the surrounding flow (reconstruct -> derive -> sign -> wipe ->
//   broadcast) unchanged.
//
// * LocalRpcRegtestClient speaks real bitcoind JSON-RPC (scantxoutset,
//   sendrawtransaction, getblockchaininfo) over plain HTTP to a LOOPBACK
//   address only, with a deliberately tiny JSON reader sized for those three
//   responses. It is a stub for wiring tests, not a general JSON client.
#pragma once

#include "zkg/protocol.hpp"
#include "zkg/secure_bytes.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace zkg::wallet {

class WalletError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

enum class Network : std::uint8_t { Regtest = 1, Signet = 2 };

// Maps a bitcoind chain name to a permitted Network, or throws WalletError
// for anything else ("main", "test", "testnet4", ...).
Network require_test_network(const std::string& chain_name);

struct Utxo {
    std::string txid;  // 64 lowercase hex chars
    std::uint32_t vout = 0;
    std::uint64_t amount_sats = 0;
    std::string address;
    std::string script_pubkey_hex;  // filled by LocalRpcRegtestClient (scantxoutset)
};

// ---------------------------------------------------------------------------
// Chain node client boundary
// ---------------------------------------------------------------------------
class IChainNodeClient {
public:
    virtual ~IChainNodeClient() = default;
    // bitcoind's getblockchaininfo "chain" value: "regtest", "signet", "main"...
    virtual std::string chain_name() = 0;
    virtual std::vector<Utxo> list_unspent(const std::string& address) = 0;
    // Returns the txid. Throws WalletError if the node rejects the transaction.
    virtual std::string broadcast_raw_tx(const std::string& raw_hex) = 0;
};

// Offline in-memory chain that fully validates the mock transaction format.
class MockRegtestClient final : public IChainNodeClient {
public:
    explicit MockRegtestClient(std::string chain = "regtest");

    std::string chain_name() override { return chain_; }
    std::vector<Utxo> list_unspent(const std::string& address) override;
    std::string broadcast_raw_tx(const std::string& raw_hex) override;

    void add_utxo(const Utxo& utxo);
    [[nodiscard]] bool is_unspent(const std::string& txid, std::uint32_t vout) const;
    [[nodiscard]] const std::vector<std::string>& broadcast_log() const noexcept { return log_; }

private:
    std::string chain_;
    std::map<std::pair<std::string, std::uint32_t>, Utxo> utxos_;
    std::vector<std::string> log_;  // txids accepted
};

// Minimal bitcoind JSON-RPC client (loopback only).
class LocalRpcRegtestClient final : public IChainNodeClient {
public:
    struct Config {
        std::string host = "127.0.0.1";  // must be a loopback IPv4 address
        std::uint16_t port = 18443;      // bitcoind regtest default
        std::string rpc_user;
        SecureBytes rpc_password;
        int timeout_ms = 5000;
    };

    explicit LocalRpcRegtestClient(Config cfg);

    std::string chain_name() override;
    std::vector<Utxo> list_unspent(const std::string& address) override;
    std::string broadcast_raw_tx(const std::string& raw_hex) override;
    // Regtest only: mines `blocks` blocks paying the coinbase to `address`.
    std::vector<std::string> generate_to_address(std::uint32_t blocks, const std::string& address);

    // Pure helpers, exposed for offline tests.
    static std::string build_request_body(const std::string& method, const std::string& params_json,
                                          std::uint64_t id);
    static std::vector<Utxo> parse_scantxoutset(const std::string& json, const std::string& address);
    static std::optional<std::string> extract_result_string(const std::string& json);
    static std::uint64_t parse_btc_amount(const std::string& decimal);  // "0.001" -> 100000

private:
    std::string call(const std::string& method, const std::string& params_json);

    Config cfg_;
    std::uint64_t next_id_ = 1;
};

// ---------------------------------------------------------------------------
// Keys, transactions, recovery
// ---------------------------------------------------------------------------
struct DerivedTestKey {
    SecureBytes signing_key;  // 64-byte Ed25519 secret key
    Bytes32 public_key{};
    std::string address;
};

// [secp256k1 hook] Deterministic: same seed/network/index -> same key.
DerivedTestKey derive_test_key(std::span<const std::uint8_t> seed32, Network net, std::uint32_t index);

// Mock address: "zkgrt1"/"zkgsn1" + hex(BLAKE2b-160(pubkey)).
std::string test_address(const Bytes32& public_key, Network net);

// BLAKE2b-256 commitment to the master secret, recorded at enrollment so a
// corrupted or malicious share is detected after reconstruction.
Bytes32 master_secret_commitment(std::span<const std::uint8_t> secret32);

struct TxInput {
    std::string txid;
    std::uint32_t vout = 0;
};

struct TxOutput {
    std::string address;
    std::uint64_t amount_sats = 0;
};

struct TestTransaction {
    Network network = Network::Regtest;
    std::vector<TxInput> inputs;
    std::vector<TxOutput> outputs;
};

// [secp256k1 hook] Signs and serializes to hex.
std::string sign_transaction(const TestTransaction& tx, const DerivedTestKey& key);

struct CollectedShard {
    std::string guardian_id;  // the guardian the request was sent to
    proto::ShardRecoveryResponse response;
};

struct RecoveryParams {
    std::string account_id;
    std::uint8_t threshold = 3;
    std::optional<Bytes32> master_secret_commitment;  // strongly recommended
    std::uint32_t key_index = 0;
    std::string destination_address;
    std::uint64_t amount_sats = 0;
    std::uint64_t fee_sats = 0;
};

struct RecoveryOutcome {
    std::string txid;
    std::string raw_tx_hex;
    std::string source_address;
    std::size_t shards_used = 0;
    bool seed_zeroized = false;         // self-check run before returning
    bool signing_key_zeroized = false;  // self-check run before returning
};

// Chain-agnostic core: unseals shards with the requester's crypto_kx session,
// reconstructs the 32-byte master secret into SecureBytes, and checks it
// against the enrollment commitment (if given). Throws WalletError if fewer
// than params.threshold valid shards are available or the commitment fails.
// Only account_id, threshold and master_secret_commitment of params are used.
SecureBytes recover_master_secret(std::span<const CollectedShard> shards, const Bytes32& requester_kx_public_key,
                                  const SecureBytes& requester_kx_secret_key, const RecoveryParams& params,
                                  std::size_t* shards_used = nullptr);

// Legacy Part 3 flow (mock Ed25519 test keys). New code should use
// chain::recover_and_sign_multichain (chains.hpp).
// Unseals shards with the requester's crypto_kx session, reconstructs the
// seed into SecureBytes, verifies it against the enrollment commitment,
// derives the test key, signs a spend, WIPES all secrets, then broadcasts.
RecoveryOutcome recover_and_sign_test_tx(std::span<const CollectedShard> shards,
                                         const Bytes32& requester_kx_public_key,
                                         const SecureBytes& requester_kx_secret_key,
                                         const RecoveryParams& params, IChainNodeClient& chain);

}  // namespace zkg::wallet
