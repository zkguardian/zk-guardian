// chain_solana.cpp - System Program transfers signed with ed25519.
#include "zkg/chains.hpp"

#include "zkg/hd.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstring>

namespace zkg::chain {

namespace sol {

namespace {

constexpr std::uint32_t kTransferInstruction = 2;  // SystemInstruction::Transfer

void compact_u16(Bytes& out, std::uint16_t v) {
    while (true) {
        std::uint8_t b = v & 0x7F;
        v = static_cast<std::uint16_t>(v >> 7);
        if (v == 0) {
            out.push_back(b);
            return;
        }
        out.push_back(static_cast<std::uint8_t>(b | 0x80));
    }
}

}  // namespace

Bytes transfer_message(const Bytes32& from, const Bytes32& to, std::uint64_t lamports, const Bytes32& blockhash) {
    if (from == to) throw ChainError("solana: self-transfer not supported");
    Bytes m;
    m.push_back(1);  // required signatures
    m.push_back(0);  // read-only signed accounts
    m.push_back(1);  // read-only unsigned accounts (the System Program)
    compact_u16(m, 3);
    m.insert(m.end(), from.begin(), from.end());
    m.insert(m.end(), to.begin(), to.end());
    m.insert(m.end(), 32, 0);  // System Program id = 11111111111111111111111111111111
    m.insert(m.end(), blockhash.begin(), blockhash.end());
    compact_u16(m, 1);  // one instruction
    m.push_back(2);     // program id index
    compact_u16(m, 2);
    m.push_back(0);
    m.push_back(1);
    compact_u16(m, 12);
    cu::put_le32(m, kTransferInstruction);
    cu::put_le64(m, lamports);
    return m;
}

Bytes sign_transfer(std::span<const std::uint8_t> sk64, const Bytes32& from, const Bytes32& to,
                    std::uint64_t lamports, const Bytes32& blockhash) {
    if (sk64.size() != crypto_sign_SECRETKEYBYTES) throw ChainError("solana: secret key must be 64 bytes");
    if (std::memcmp(sk64.data() + 32, from.data(), 32) != 0) throw ChainError("solana: key does not match sender");
    const Bytes msg = transfer_message(from, to, lamports, blockhash);
    std::array<std::uint8_t, crypto_sign_BYTES> sig{};
    crypto_sign_detached(sig.data(), nullptr, msg.data(), msg.size(), sk64.data());
    Bytes tx;
    compact_u16(tx, 1);
    tx.insert(tx.end(), sig.begin(), sig.end());
    tx.insert(tx.end(), msg.begin(), msg.end());
    return tx;
}

Bytes32 parse_pubkey(const std::string& base58) {
    const Bytes b = cu::base58_decode(base58);
    if (b.size() != 32) throw ChainError("solana: address must decode to 32 bytes");
    Bytes32 out{};
    std::copy(b.begin(), b.end(), out.begin());
    return out;
}

std::string base64(std::span<const std::uint8_t> data) {
    ensure_sodium();
    std::string out(sodium_base64_ENCODED_LEN(data.size(), sodium_base64_VARIANT_ORIGINAL), '\0');
    sodium_bin2base64(out.data(), out.size(), data.data(), data.size(), sodium_base64_VARIANT_ORIGINAL);
    out.pop_back();
    return out;
}

Bytes from_base64(const std::string& text) {
    ensure_sodium();
    Bytes out(text.size());
    std::size_t len = 0;
    if (sodium_base642bin(out.data(), out.size(), text.data(), text.size(), nullptr, &len, nullptr,
                          sodium_base64_VARIANT_ORIGINAL) != 0) {
        throw ChainError("solana: invalid base64");
    }
    out.resize(len);
    return out;
}

}  // namespace sol

// ---- MockSolanaNode ------------------------------------------------------------------

MockSolanaNode::MockSolanaNode(std::string cluster) : cluster_(std::move(cluster)) {
    ensure_sodium();
    randombytes_buf(blockhash_.data(), blockhash_.size());
}

void MockSolanaNode::fund(const std::string& address, std::uint64_t lamports) {
    balances_[sol::parse_pubkey(address)] += lamports;
}

std::uint64_t MockSolanaNode::balance(const std::string& address) {
    const auto it = balances_.find(sol::parse_pubkey(address));
    return it == balances_.end() ? 0 : it->second;
}

std::string MockSolanaNode::send(const std::string& tx_base64) {
    if (cluster_ != "devnet" && cluster_ != "testnet" && cluster_ != "localnet") {
        throw ChainError("mock node: not a test cluster");
    }
    const Bytes tx = sol::from_base64(tx_base64);
    // Layout check against exactly what sign_transfer produces.
    if (tx.size() != 1 + 64 + 3 + 1 + 96 + 32 + 1 + 1 + 1 + 2 + 1 + 12 || tx[0] != 1) {
        throw ChainError("mock node: unexpected transaction layout");
    }
    const std::uint8_t* sig = tx.data() + 1;
    const std::span<const std::uint8_t> msg(tx.data() + 65, tx.size() - 65);
    Bytes32 from{}, to{}, bh{};
    std::copy_n(msg.begin() + 4, 32, from.begin());
    std::copy_n(msg.begin() + 36, 32, to.begin());
    std::copy_n(msg.begin() + 100, 32, bh.begin());
    std::uint64_t lamports = 0;
    for (int i = 7; i >= 0; --i) lamports = (lamports << 8) | msg[msg.size() - 8 + static_cast<std::size_t>(i)];
    const Bytes expected = sol::transfer_message(from, to, lamports, bh);
    if (!std::equal(expected.begin(), expected.end(), msg.begin(), msg.end())) {
        throw ChainError("mock node: not a System Program transfer");
    }
    if (crypto_sign_verify_detached(sig, msg.data(), msg.size(), from.data()) != 0) {
        throw ChainError("mock node: invalid signature");
    }
    if (bh != blockhash_) throw ChainError("mock node: blockhash not found (expired)");
    if (balances_[from] < lamports + sol::kFeePerSignature) throw ChainError("mock node: insufficient funds");
    balances_[from] -= lamports + sol::kFeePerSignature;
    balances_[to] += lamports;
    randombytes_buf(blockhash_.data(), blockhash_.size());  // next slot
    return cu::base58_encode(std::span<const std::uint8_t>(sig, 64));
}

// ---- SolanaAdapter ----------------------------------------------------------------------

std::string SolanaAdapter::network() {
    const std::string c = node_.cluster();
    if (c != "devnet" && c != "testnet" && c != "localnet") {
        throw ChainError("solana: refusing cluster '" + c + "' (devnet/testnet/localnet only)");
    }
    return c;
}

std::string SolanaAdapter::path(std::uint32_t index) const {
    return "m/44'/501'/" + std::to_string(index) + "'/0'";
}

DerivedAccount SolanaAdapter::derive(std::span<const std::uint8_t> seed, std::uint32_t index) {
    DerivedAccount a;
    a.chain = chain();
    a.network = network();
    a.path = path(index);
    const hd::ExtendedKey k = hd::slip10_ed25519_derive_path(seed, a.path);
    Bytes32 pk{};
    a.secret_key = SecureBytes(crypto_sign_SECRETKEYBYTES);
    crypto_sign_seed_keypair(pk.data(), a.secret_key.data(), k.key.data());
    a.public_key.assign(pk.begin(), pk.end());
    a.address = cu::base58_encode(pk);
    return a;
}

SignedTx SolanaAdapter::sign_transfer(const DerivedAccount& from, const Transfer& t) {
    const std::string net = network();
    if (t.amount == 0) throw ChainError("solana: amount must be positive");
    Bytes32 f{};
    std::copy(from.public_key.begin(), from.public_key.end(), f.begin());
    const Bytes tx = sol::sign_transfer(from.secret_key.view(), f, sol::parse_pubkey(t.to), t.amount,
                                        node_.latest_blockhash());
    SignedTx s;
    s.chain = chain();
    s.network = net;
    s.id = cu::base58_encode(std::span<const std::uint8_t>(tx.data() + 1, 64));
    s.raw = sol::base64(tx);
    s.fee = sol::kFeePerSignature;
    return s;
}

}  // namespace zkg::chain
