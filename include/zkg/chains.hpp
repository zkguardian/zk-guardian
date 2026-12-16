// chains.hpp - Chain-agnostic recovery: one guardian-protected secret, any chain.
//
// The guardians protect 32 bytes of BIP-39 entropy. Nothing in the guardian
// network, the wire protocol, or the zero-knowledge layer knows which chain it
// protects. A chain plugs in through IChainAdapter, which derives its key from
// the standard BIP-39 seed with that chain's usual path and signs its native
// transaction format:
//
//   Chain     Curve / scheme             Path                    Networks allowed
//   Bitcoin   secp256k1 Schnorr (P2TR)   m/86'/1'/0'/0/i         regtest, signet
//   Ethereum  secp256k1 ECDSA (EIP-1559) m/44'/60'/0'/0/i        Sepolia, Holesky, Hoodi, local dev
//   Solana    ed25519                    m/44'/501'/i'/0'        devnet, testnet, localnet
//
// Adding a chain = one IChainAdapter + one node interface. Every adapter
// refuses mainnet. (Bitcoin uses coin type 1, the BIP-44 test-network coin
// type, so test keys never collide with mainnet keys.)
#pragma once

#include "zkg/crypto_util.hpp"
#include "zkg/regtest_wallet.hpp"
#include "zkg/secure_bytes.hpp"

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace zkg::chain {

using cu::Bytes;

class ChainError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct DerivedAccount {
    std::string chain;
    std::string network;
    std::string path;
    std::string address;
    Bytes public_key;
    SecureBytes secret_key;  // chain-specific: secp256k1 scalar (32 B) or ed25519 secret key (64 B)
};

struct Transfer {
    std::string to;
    std::uint64_t amount = 0;  // base units: sats, wei, lamports
};

struct SignedTx {
    std::string chain;
    std::string network;
    std::string id;        // txid / tx hash / signature, in the chain's usual display form
    std::string raw;       // hex (Bitcoin, Ethereum) or base64 (Solana)
    std::uint64_t fee = 0; // base units (Ethereum: max fee the sender can pay)
};

class IChainAdapter {
public:
    virtual ~IChainAdapter() = default;
    [[nodiscard]] virtual std::string chain() const = 0;   // "bitcoin", "ethereum", "solana"
    [[nodiscard]] virtual std::string unit() const = 0;    // "sats", "wei", "lamports"
    virtual std::string network() = 0;                     // asks the node; throws if not a test network
    [[nodiscard]] virtual std::string path(std::uint32_t index) const = 0;
    virtual DerivedAccount derive(std::span<const std::uint8_t> bip39_seed, std::uint32_t index) = 0;
    virtual std::uint64_t balance(const std::string& address) = 0;
    virtual SignedTx sign_transfer(const DerivedAccount& from, const Transfer& t) = 0;
    virtual std::string broadcast(const SignedTx& tx) = 0;
};

// ============================================================================
// Bitcoin (taproot key path, BIP-86 / BIP-340 / BIP-341)
// ============================================================================
namespace btc {

struct TxIn {
    Bytes32 prev_txid_le{};  // internal byte order (reverse of the displayed txid)
    std::uint32_t vout = 0;
    std::uint32_t sequence = 0xfffffffdU;
    Bytes script_sig;
};
struct TxOut {
    std::uint64_t amount = 0;
    Bytes script_pubkey;
};
struct Tx {
    std::int32_t version = 2;
    std::vector<TxIn> inputs;
    std::vector<TxOut> outputs;
    std::uint32_t locktime = 0;
    std::vector<std::vector<Bytes>> witness;  // one stack per input (may be empty)
};

Bytes serialize(const Tx& tx, bool with_witness);
Tx parse(std::span<const std::uint8_t> raw);  // with or without witness; throws ChainError
std::string txid(const Tx& tx);               // display hex
Bytes32 txid_from_hex(const std::string& display_hex);  // -> internal byte order

// BIP-341 key-path signature hash for SIGHASH_DEFAULT (0x00) or SIGHASH_ALL (0x01).
Bytes32 taproot_sighash(const Tx& tx, std::size_t input_index, std::span<const TxOut> spent_outputs,
                        std::uint8_t hash_type);

// x-only output key Q = P + H_TapTweak(P || merkle_root?) * G.
Bytes32 taproot_output_key(const Bytes32& internal_xonly, const Bytes32* merkle_root);
// BIP-340 signature with the tweaked key; aux = nullptr means all-zero aux randomness.
std::array<std::uint8_t, 64> sign_keypath(std::span<const std::uint8_t> internal_seckey, const Bytes32& sighash,
                                          const Bytes32* merkle_root, const Bytes32* aux);
bool verify_schnorr(const Bytes32& xonly_pubkey, const Bytes32& msg, std::span<const std::uint8_t> sig64);

Bytes script_from_address(const std::string& address, const std::string& hrp);
std::string hrp_for(const std::string& network);  // "regtest" -> "bcrt", "signet" -> "tb"

}  // namespace btc

struct BtcUtxo {
    std::string txid;  // display hex
    std::uint32_t vout = 0;
    std::uint64_t amount = 0;
    Bytes script_pubkey;
};

class IBitcoinNode {
public:
    virtual ~IBitcoinNode() = default;
    virtual std::string chain_name() = 0;  // bitcoind getblockchaininfo "chain"
    virtual std::vector<BtcUtxo> list_unspent(const std::string& address) = 0;
    virtual std::string broadcast(const std::string& raw_hex) = 0;  // returns txid
};

// In-memory node that fully validates taproot key-path spends (real BIP-341
// sighash + BIP-340 signature checks), like a miniature regtest node.
class MockBitcoinNode final : public IBitcoinNode {
public:
    explicit MockBitcoinNode(std::string chain = "regtest");
    std::string chain_name() override { return chain_; }
    std::vector<BtcUtxo> list_unspent(const std::string& address) override;
    std::string broadcast(const std::string& raw_hex) override;
    void fund(const std::string& address, std::uint64_t amount_sats);  // simulated faucet

private:
    std::string chain_;
    std::map<std::pair<std::string, std::uint32_t>, BtcUtxo> utxos_;
};

// Real bitcoind over JSON-RPC (loopback only), via wallet::LocalRpcRegtestClient.
class BitcoinRpcNode final : public IBitcoinNode {
public:
    explicit BitcoinRpcNode(wallet::LocalRpcRegtestClient& rpc) : rpc_(rpc) {}
    std::string chain_name() override { return rpc_.chain_name(); }
    std::vector<BtcUtxo> list_unspent(const std::string& address) override;
    std::string broadcast(const std::string& raw_hex) override { return rpc_.broadcast_raw_tx(raw_hex); }

private:
    wallet::LocalRpcRegtestClient& rpc_;
};

class BitcoinAdapter final : public IChainAdapter {
public:
    explicit BitcoinAdapter(IBitcoinNode& node, std::uint64_t fee_sats = 1000) : node_(node), fee_(fee_sats) {}
    [[nodiscard]] std::string chain() const override { return "bitcoin"; }
    [[nodiscard]] std::string unit() const override { return "sats"; }
    std::string network() override;
    [[nodiscard]] std::string path(std::uint32_t index) const override;
    DerivedAccount derive(std::span<const std::uint8_t> seed, std::uint32_t index) override;
    std::uint64_t balance(const std::string& address) override;
    SignedTx sign_transfer(const DerivedAccount& from, const Transfer& t) override;
    std::string broadcast(const SignedTx& tx) override { return node_.broadcast(tx.raw); }

private:
    IBitcoinNode& node_;
    std::uint64_t fee_;
};

#ifndef ZKG_BITCOIN_ONLY
// ============================================================================
// Ethereum (EIP-1559 type-2 transactions)
// ============================================================================
namespace eth {

using Address = std::array<std::uint8_t, 20>;

struct TxParams {
    std::uint64_t chain_id = 0;
    std::uint64_t nonce = 0;
    std::uint64_t max_priority_fee_per_gas = 0;  // wei
    std::uint64_t max_fee_per_gas = 0;           // wei
    std::uint64_t gas_limit = 21000;
    Address to{};
    std::uint64_t value = 0;  // wei (uint64 caps a single transfer at ~18.4 ETH: fine for test networks)
};

Address address_from_pubkey(std::span<const std::uint8_t, 65> uncompressed);
std::string checksum_address(const Address& a);                 // EIP-55 "0x..."
Address parse_address(const std::string& text);                 // validates EIP-55 if mixed case
Bytes sign_eip1559(const TxParams& p, std::span<const std::uint8_t> seckey32);  // raw signed tx
Bytes32 tx_hash(std::span<const std::uint8_t> raw);
// Decodes a signed type-2 transfer and recovers the sender; throws ChainError.
struct Decoded {
    TxParams params;
    Address from{};
};
Decoded decode_and_recover(std::span<const std::uint8_t> raw);
std::optional<std::string> network_name(std::uint64_t chain_id);  // nullopt = not an allowed test network

}  // namespace eth

class IEthereumNode {
public:
    virtual ~IEthereumNode() = default;
    virtual std::uint64_t chain_id() = 0;
    virtual std::uint64_t nonce(const std::string& address) = 0;
    virtual std::uint64_t balance(const std::string& address) = 0;
    virtual std::uint64_t max_priority_fee() = 0;
    virtual std::uint64_t max_fee() = 0;
    virtual std::string send_raw(const std::string& raw_hex) = 0;  // returns 0x tx hash
};

class MockEthereumNode final : public IEthereumNode {
public:
    explicit MockEthereumNode(std::uint64_t chain_id = 11155111);  // Sepolia
    std::uint64_t chain_id() override { return chain_id_; }
    std::uint64_t nonce(const std::string& address) override;
    std::uint64_t balance(const std::string& address) override;
    std::uint64_t max_priority_fee() override { return 1'000'000'000ULL; }  // 1 gwei
    std::uint64_t max_fee() override { return 20'000'000'000ULL; }          // 20 gwei
    std::string send_raw(const std::string& raw_hex) override;
    void fund(const std::string& address, std::uint64_t wei);

private:
    std::uint64_t chain_id_;
    std::map<eth::Address, std::uint64_t> balances_;
    std::map<eth::Address, std::uint64_t> nonces_;
};

class EthereumAdapter final : public IChainAdapter {
public:
    explicit EthereumAdapter(IEthereumNode& node) : node_(node) {}
    [[nodiscard]] std::string chain() const override { return "ethereum"; }
    [[nodiscard]] std::string unit() const override { return "wei"; }
    std::string network() override;
    [[nodiscard]] std::string path(std::uint32_t index) const override;
    DerivedAccount derive(std::span<const std::uint8_t> seed, std::uint32_t index) override;
    std::uint64_t balance(const std::string& address) override { return node_.balance(address); }
    SignedTx sign_transfer(const DerivedAccount& from, const Transfer& t) override;
    std::string broadcast(const SignedTx& tx) override { return node_.send_raw(tx.raw); }

private:
    IEthereumNode& node_;
};

// ============================================================================
// Solana (legacy message, System Program transfer)
// ============================================================================
namespace sol {

inline constexpr std::uint64_t kFeePerSignature = 5000;  // lamports

// Message bytes for a System Program transfer from -> to.
Bytes transfer_message(const Bytes32& from, const Bytes32& to, std::uint64_t lamports, const Bytes32& recent_blockhash);
// Wire transaction: compact-u16(1) || signature || message.
Bytes sign_transfer(std::span<const std::uint8_t> ed25519_sk64, const Bytes32& from, const Bytes32& to,
                    std::uint64_t lamports, const Bytes32& recent_blockhash);
Bytes32 parse_pubkey(const std::string& base58);
std::string base64(std::span<const std::uint8_t> data);
Bytes from_base64(const std::string& text);

}  // namespace sol

class ISolanaNode {
public:
    virtual ~ISolanaNode() = default;
    virtual std::string cluster() = 0;  // "devnet", "testnet", "localnet", "mainnet-beta"
    virtual Bytes32 latest_blockhash() = 0;
    virtual std::uint64_t balance(const std::string& address) = 0;
    virtual std::string send(const std::string& tx_base64) = 0;  // returns base58 signature
};

class MockSolanaNode final : public ISolanaNode {
public:
    explicit MockSolanaNode(std::string cluster = "devnet");
    std::string cluster() override { return cluster_; }
    Bytes32 latest_blockhash() override { return blockhash_; }
    std::uint64_t balance(const std::string& address) override;
    std::string send(const std::string& tx_base64) override;
    void fund(const std::string& address, std::uint64_t lamports);

private:
    std::string cluster_;
    Bytes32 blockhash_{};
    std::map<Bytes32, std::uint64_t> balances_;
};

class SolanaAdapter final : public IChainAdapter {
public:
    explicit SolanaAdapter(ISolanaNode& node) : node_(node) {}
    [[nodiscard]] std::string chain() const override { return "solana"; }
    [[nodiscard]] std::string unit() const override { return "lamports"; }
    std::string network() override;
    [[nodiscard]] std::string path(std::uint32_t index) const override;
    DerivedAccount derive(std::span<const std::uint8_t> seed, std::uint32_t index) override;
    std::uint64_t balance(const std::string& address) override { return node_.balance(address); }
    SignedTx sign_transfer(const DerivedAccount& from, const Transfer& t) override;
    std::string broadcast(const SignedTx& tx) override { return node_.send(tx.raw); }

private:
    ISolanaNode& node_;
};

#endif  // ZKG_BITCOIN_ONLY

// ============================================================================
// Chain-agnostic recovery
// ============================================================================

// Public addresses for a secret (used at enrollment to show what is protected).
std::vector<std::string> addresses_for(std::span<const std::uint8_t> entropy32,
                                       std::span<IChainAdapter* const> adapters, std::uint32_t index = 0);

struct ChainJob {
    IChainAdapter* adapter = nullptr;
    std::uint32_t index = 0;
    Transfer transfer;
};

struct ChainResult {
    std::string chain;
    std::string network;
    std::string from;
    std::string txid;
    std::uint64_t fee = 0;
    std::string error;  // empty on success
};

struct MultiRecoveryOutcome {
    std::vector<ChainResult> results;
    std::size_t shards_used = 0;
    bool secret_zeroized = false;  // entropy, BIP-39 phrase and seed
    bool keys_zeroized = false;    // every derived signing key
};

// Unseal -> reconstruct entropy -> check enrollment commitment -> BIP-39 seed
// -> derive + sign on every chain -> WIPE all secrets -> broadcast.
// A failure on one chain is reported in its ChainResult and does not stop the
// others; a failure to reconstruct the secret throws.
MultiRecoveryOutcome recover_and_sign_multichain(std::span<const wallet::CollectedShard> shards,
                                                 const Bytes32& requester_kx_public_key,
                                                 const SecureBytes& requester_kx_secret_key,
                                                 const wallet::RecoveryParams& params,
                                                 std::span<const ChainJob> jobs);

}  // namespace zkg::chain
