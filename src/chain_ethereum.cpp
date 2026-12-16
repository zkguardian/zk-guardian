// chain_ethereum.cpp - EIP-1559 (type-2) transfers signed with secp256k1.
#include "zkg/chains.hpp"

#include "secp_ctx.hpp"
#include "zkg/hd.hpp"

#include <secp256k1_recovery.h>
#include <sodium.h>

#include <algorithm>
#include <cctype>
#include <cstring>

namespace zkg::chain {

namespace eth {

namespace {

Bytes be_uint(std::uint64_t v) {
    Bytes out;
    for (int s = 56; s >= 0; s -= 8) {
        const auto b = static_cast<std::uint8_t>(v >> s);
        if (!out.empty() || b != 0) out.push_back(b);
    }
    return out;  // 0 -> empty
}

void rlp_len_prefix(Bytes& out, std::size_t len, std::uint8_t short_base, std::uint8_t long_base) {
    if (len <= 55) {
        out.push_back(static_cast<std::uint8_t>(short_base + len));
    } else {
        const Bytes l = be_uint(len);
        out.push_back(static_cast<std::uint8_t>(long_base + l.size()));
        out.insert(out.end(), l.begin(), l.end());
    }
}

void rlp_bytes(Bytes& out, std::span<const std::uint8_t> b) {
    if (b.size() == 1 && b[0] < 0x80) {
        out.push_back(b[0]);
        return;
    }
    rlp_len_prefix(out, b.size(), 0x80, 0xb7);
    out.insert(out.end(), b.begin(), b.end());
}

void rlp_uint(Bytes& out, std::uint64_t v) { rlp_bytes(out, be_uint(v)); }

Bytes rlp_list(const Bytes& payload) {
    Bytes out;
    rlp_len_prefix(out, payload.size(), 0xc0, 0xf7);
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

Bytes unsigned_fields(const TxParams& p) {
    Bytes f;
    rlp_uint(f, p.chain_id);
    rlp_uint(f, p.nonce);
    rlp_uint(f, p.max_priority_fee_per_gas);
    rlp_uint(f, p.max_fee_per_gas);
    rlp_uint(f, p.gas_limit);
    rlp_bytes(f, p.to);
    rlp_uint(f, p.value);
    rlp_bytes(f, {});      // data: empty
    f.push_back(0xc0);     // access list: empty
    return f;
}

Bytes32 signing_hash(const TxParams& p) {
    Bytes msg{0x02};
    const Bytes body = rlp_list(unsigned_fields(p));
    msg.insert(msg.end(), body.begin(), body.end());
    return cu::keccak256(msg);
}

// Minimal RLP reader for one flat list of byte strings (plus empty sub-lists).
struct RlpItem {
    bool is_list = false;
    Bytes data;
};

std::vector<RlpItem> rlp_decode_flat_list(std::span<const std::uint8_t> in) {
    std::size_t pos = 0;
    auto read_len = [&](std::size_t n) {
        if (n == 0 || n > 8 || in.size() - pos < n) throw ChainError("rlp: bad length");
        if (in[pos] == 0) throw ChainError("rlp: non-canonical length");
        std::size_t v = 0;
        for (std::size_t i = 0; i < n; ++i) v = (v << 8) | in[pos++];
        return v;
    };
    if (in.empty() || in[0] < 0xc0) throw ChainError("rlp: expected list");
    std::size_t list_len = 0;
    if (in[0] <= 0xf7) {
        list_len = in[0] - 0xc0u;
        pos = 1;
    } else {
        pos = 1;
        list_len = read_len(in[0] - 0xf7u);
    }
    if (in.size() - pos != list_len) throw ChainError("rlp: list length mismatch");
    std::vector<RlpItem> items;
    while (pos < in.size()) {
        const std::uint8_t b = in[pos];
        RlpItem it;
        std::size_t len = 0;
        if (b < 0x80) {
            it.data.push_back(b);
            ++pos;
            items.push_back(std::move(it));
            continue;
        }
        if (b <= 0xb7) {
            len = b - 0x80u;
            ++pos;
        } else if (b <= 0xbf) {
            ++pos;
            len = read_len(b - 0xb7u);
        } else if (b <= 0xf7) {
            it.is_list = true;
            len = b - 0xc0u;
            ++pos;
        } else {
            throw ChainError("rlp: nested long list not supported");
        }
        if (in.size() - pos < len) throw ChainError("rlp: truncated");
        it.data.assign(in.begin() + static_cast<std::ptrdiff_t>(pos), in.begin() + static_cast<std::ptrdiff_t>(pos + len));
        if (!it.is_list && len == 1 && it.data[0] < 0x80) throw ChainError("rlp: non-canonical byte");
        pos += len;
        items.push_back(std::move(it));
    }
    return items;
}

std::uint64_t as_uint(const RlpItem& it) {
    if (it.is_list || it.data.size() > 8) throw ChainError("rlp: integer too large");
    if (!it.data.empty() && it.data[0] == 0) throw ChainError("rlp: integer has leading zero");
    std::uint64_t v = 0;
    for (auto b : it.data) v = (v << 8) | b;
    return v;
}

}  // namespace

Address address_from_pubkey(std::span<const std::uint8_t, 65> uncompressed) {
    const Bytes32 h = cu::keccak256(uncompressed.subspan(1));
    Address a{};
    std::copy(h.begin() + 12, h.end(), a.begin());
    return a;
}

std::string checksum_address(const Address& a) {
    const std::string lower = cu::hex(a);
    const Bytes32 h = cu::keccak256(cu::as_bytes(lower));
    std::string out = "0x";
    for (std::size_t i = 0; i < lower.size(); ++i) {
        char c = lower[i];
        const int nibble = (h[i / 2] >> (i % 2 == 0 ? 4 : 0)) & 0xF;
        if (c >= 'a' && c <= 'f' && nibble >= 8) c = static_cast<char>(c - 'a' + 'A');
        out.push_back(c);
    }
    return out;
}

Address parse_address(const std::string& text) {
    std::string body = text;
    if (body.size() == 42 && body[0] == '0' && (body[1] == 'x' || body[1] == 'X')) body = body.substr(2);
    if (body.size() != 40) throw ChainError("ethereum address must be 20 bytes of hex");
    const Bytes raw = cu::from_hex(body);
    Address a{};
    std::copy(raw.begin(), raw.end(), a.begin());
    const bool has_upper = std::any_of(body.begin(), body.end(), [](char c) { return c >= 'A' && c <= 'F'; });
    const bool has_lower = std::any_of(body.begin(), body.end(), [](char c) { return c >= 'a' && c <= 'f'; });
    if (has_upper && has_lower && checksum_address(a) != "0x" + body) {
        throw ChainError("ethereum address fails EIP-55 checksum");
    }
    return a;
}

Bytes sign_eip1559(const TxParams& p, std::span<const std::uint8_t> seckey32) {
    if (seckey32.size() != 32) throw ChainError("secret key must be 32 bytes");
    const Bytes32 h = signing_hash(p);
    secp256k1_ecdsa_recoverable_signature sig;
    // RFC 6979 deterministic nonce (libsecp256k1 default); low-s is enforced.
    if (secp256k1_ecdsa_sign_recoverable(detail::secp(), &sig, h.data(), seckey32.data(), nullptr, nullptr) != 1) {
        throw ChainError("ecdsa signing failed");
    }
    std::array<std::uint8_t, 64> rs{};
    int recid = 0;
    secp256k1_ecdsa_recoverable_signature_serialize_compact(detail::secp(), rs.data(), &recid, &sig);

    Bytes f = unsigned_fields(p);
    rlp_uint(f, static_cast<std::uint64_t>(recid));
    auto strip = [](std::span<const std::uint8_t> b) {
        std::size_t i = 0;
        while (i < b.size() && b[i] == 0) ++i;
        return Bytes(b.begin() + static_cast<std::ptrdiff_t>(i), b.end());
    };
    rlp_bytes(f, strip(std::span<const std::uint8_t>(rs.data(), 32)));
    rlp_bytes(f, strip(std::span<const std::uint8_t>(rs.data() + 32, 32)));
    Bytes raw{0x02};
    const Bytes body = rlp_list(f);
    raw.insert(raw.end(), body.begin(), body.end());
    return raw;
}

Bytes32 tx_hash(std::span<const std::uint8_t> raw) { return cu::keccak256(raw); }

Decoded decode_and_recover(std::span<const std::uint8_t> raw) {
    if (raw.empty() || raw[0] != 0x02) throw ChainError("ethereum: not a type-2 transaction");
    const auto items = rlp_decode_flat_list(raw.subspan(1));
    if (items.size() != 12) throw ChainError("ethereum: expected 12 fields");
    Decoded d;
    d.params.chain_id = as_uint(items[0]);
    d.params.nonce = as_uint(items[1]);
    d.params.max_priority_fee_per_gas = as_uint(items[2]);
    d.params.max_fee_per_gas = as_uint(items[3]);
    d.params.gas_limit = as_uint(items[4]);
    if (items[5].is_list || items[5].data.size() != 20) throw ChainError("ethereum: bad 'to'");
    std::copy(items[5].data.begin(), items[5].data.end(), d.params.to.begin());
    d.params.value = as_uint(items[6]);
    if (items[7].is_list || !items[7].data.empty()) throw ChainError("ethereum: only plain transfers (no data)");
    if (!items[8].is_list || !items[8].data.empty()) throw ChainError("ethereum: access list must be empty");
    const std::uint64_t y = as_uint(items[9]);
    if (y > 1) throw ChainError("ethereum: bad y-parity");
    std::array<std::uint8_t, 64> rs{};
    for (int k = 0; k < 2; ++k) {
        const auto& v = items[static_cast<std::size_t>(10 + k)];
        if (v.is_list || v.data.size() > 32 || v.data.empty()) throw ChainError("ethereum: bad r/s");
        std::copy(v.data.begin(), v.data.end(), rs.begin() + 32 * k + (32 - static_cast<std::ptrdiff_t>(v.data.size())));
    }
    const Bytes32 h = signing_hash(d.params);
    secp256k1_ecdsa_recoverable_signature sig;
    if (secp256k1_ecdsa_recoverable_signature_parse_compact(detail::secp(), &sig, rs.data(), static_cast<int>(y)) != 1) {
        throw ChainError("ethereum: bad signature encoding");
    }
    secp256k1_ecdsa_signature normal;
    secp256k1_ecdsa_recoverable_signature_convert(detail::secp(), &normal, &sig);
    secp256k1_ecdsa_signature normalized;
    if (secp256k1_ecdsa_signature_normalize(detail::secp(), &normalized, &normal) != 0) {
        throw ChainError("ethereum: high-s signature rejected (EIP-2)");
    }
    secp256k1_pubkey pub;
    if (secp256k1_ecdsa_recover(detail::secp(), &pub, &sig, h.data()) != 1) throw ChainError("ethereum: recovery failed");
    std::array<std::uint8_t, 65> u{};
    std::size_t len = u.size();
    secp256k1_ec_pubkey_serialize(detail::secp(), u.data(), &len, &pub, SECP256K1_EC_UNCOMPRESSED);
    d.from = address_from_pubkey(u);
    return d;
}

std::optional<std::string> network_name(std::uint64_t chain_id) {
    switch (chain_id) {
        case 11155111: return "sepolia";
        case 17000: return "holesky";
        case 560048: return "hoodi";
        case 31337: return "local (anvil/hardhat)";
        case 1337: return "local (geth dev)";
        default: return std::nullopt;
    }
}

}  // namespace eth

// ---- MockEthereumNode ----------------------------------------------------------------

MockEthereumNode::MockEthereumNode(std::uint64_t chain_id) : chain_id_(chain_id) {}

void MockEthereumNode::fund(const std::string& address, std::uint64_t wei) {
    balances_[eth::parse_address(address)] += wei;
}

std::uint64_t MockEthereumNode::nonce(const std::string& address) {
    const auto it = nonces_.find(eth::parse_address(address));
    return it == nonces_.end() ? 0 : it->second;
}

std::uint64_t MockEthereumNode::balance(const std::string& address) {
    const auto it = balances_.find(eth::parse_address(address));
    return it == balances_.end() ? 0 : it->second;
}

std::string MockEthereumNode::send_raw(const std::string& raw_hex) {
    if (!eth::network_name(chain_id_)) throw ChainError("mock node: not a test network");
    const Bytes raw = cu::from_hex(raw_hex);
    const auto d = eth::decode_and_recover(raw);
    if (d.params.chain_id != chain_id_) throw ChainError("mock node: wrong chain id (replay protection)");
    if (d.params.nonce != nonces_[d.from]) throw ChainError("mock node: bad nonce");
    if (d.params.gas_limit < 21000) throw ChainError("mock node: gas limit too low");
    const std::uint64_t base_fee = 10'000'000'000ULL;  // 10 gwei
    if (d.params.max_fee_per_gas < base_fee) throw ChainError("mock node: max fee below base fee");
    const std::uint64_t price = std::min(d.params.max_fee_per_gas, base_fee + d.params.max_priority_fee_per_gas);
    const std::uint64_t worst = d.params.value + d.params.gas_limit * d.params.max_fee_per_gas;
    if (balances_[d.from] < worst) throw ChainError("mock node: insufficient funds");
    balances_[d.from] -= d.params.value + 21000 * price;
    balances_[d.params.to] += d.params.value;
    ++nonces_[d.from];
    return "0x" + cu::hex(eth::tx_hash(raw));
}

// ---- EthereumAdapter ---------------------------------------------------------------------

std::string EthereumAdapter::network() {
    const auto id = node_.chain_id();
    const auto name = eth::network_name(id);
    if (!name) throw ChainError("ethereum: refusing chain id " + std::to_string(id) + " (test networks only)");
    return *name;
}

std::string EthereumAdapter::path(std::uint32_t index) const { return "m/44'/60'/0'/0/" + std::to_string(index); }

DerivedAccount EthereumAdapter::derive(std::span<const std::uint8_t> seed, std::uint32_t index) {
    DerivedAccount a;
    a.chain = chain();
    a.network = network();
    a.path = path(index);
    hd::ExtendedKey k = hd::bip32_derive_path(seed, a.path);
    const auto pub = hd::secp_pubkey_uncompressed(k.key.view());
    a.public_key.assign(pub.begin(), pub.end());
    a.address = eth::checksum_address(eth::address_from_pubkey(pub));
    a.secret_key = std::move(k.key);
    return a;
}

SignedTx EthereumAdapter::sign_transfer(const DerivedAccount& from, const Transfer& t) {
    eth::TxParams p;
    p.chain_id = node_.chain_id();
    const std::string net = network();
    p.nonce = node_.nonce(from.address);
    p.max_priority_fee_per_gas = node_.max_priority_fee();
    p.max_fee_per_gas = node_.max_fee();
    p.gas_limit = 21000;
    p.to = eth::parse_address(t.to);
    p.value = t.amount;
    const Bytes raw = eth::sign_eip1559(p, from.secret_key.view());
    SignedTx s;
    s.chain = chain();
    s.network = net;
    s.id = "0x" + cu::hex(eth::tx_hash(raw));
    s.raw = "0x" + cu::hex(raw);
    s.fee = p.gas_limit * p.max_fee_per_gas;
    return s;
}

}  // namespace zkg::chain
