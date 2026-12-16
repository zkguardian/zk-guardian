// chain_bitcoin.cpp - Taproot key-path wallet (BIP-86 / BIP-340 / BIP-341).
#include "zkg/chains.hpp"

#include "secp_ctx.hpp"
#include "zkg/hd.hpp"

#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <sodium.h>

#include <algorithm>
#include <cstring>

namespace zkg::chain {

namespace btc {

namespace {

struct Reader {
    std::span<const std::uint8_t> d;
    std::size_t pos = 0;
    void need(std::size_t n) const {
        if (d.size() - pos < n) throw ChainError("bitcoin tx: truncated");
    }
    std::uint8_t u8() { need(1); return d[pos++]; }
    std::uint32_t le32() {
        need(4);
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(d[pos++]) << (8 * i);
        return v;
    }
    std::uint64_t le64() {
        need(8);
        std::uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(d[pos++]) << (8 * i);
        return v;
    }
    std::uint64_t varint() {
        const std::uint8_t b = u8();
        if (b < 0xfd) return b;
        if (b == 0xfd) { need(2); std::uint64_t v = d[pos] | (static_cast<std::uint64_t>(d[pos + 1]) << 8); pos += 2; return v; }
        if (b == 0xfe) return le32();
        return le64();
    }
    Bytes bytes(std::size_t n) {
        if (n > 4'000'000) throw ChainError("bitcoin tx: field too large");
        need(n);
        Bytes v(d.begin() + static_cast<std::ptrdiff_t>(pos), d.begin() + static_cast<std::ptrdiff_t>(pos + n));
        pos += n;
        return v;
    }
};

void put_varbytes(Bytes& out, std::span<const std::uint8_t> b) {
    cu::put_varint(out, b.size());
    out.insert(out.end(), b.begin(), b.end());
}

Bytes32 tap_tweak(const Bytes32& internal, const Bytes32* merkle_root) {
    Bytes data(internal.begin(), internal.end());
    if (merkle_root != nullptr) data.insert(data.end(), merkle_root->begin(), merkle_root->end());
    return cu::tagged_hash("TapTweak", data);
}

}  // namespace

Bytes serialize(const Tx& tx, bool with_witness) {
    bool has_witness = false;
    if (with_witness) {
        for (const auto& w : tx.witness) has_witness = has_witness || !w.empty();
    }
    Bytes out;
    cu::put_le32(out, static_cast<std::uint32_t>(tx.version));
    if (has_witness) {
        out.push_back(0x00);
        out.push_back(0x01);
    }
    cu::put_varint(out, tx.inputs.size());
    for (const auto& in : tx.inputs) {
        out.insert(out.end(), in.prev_txid_le.begin(), in.prev_txid_le.end());
        cu::put_le32(out, in.vout);
        put_varbytes(out, in.script_sig);
        cu::put_le32(out, in.sequence);
    }
    cu::put_varint(out, tx.outputs.size());
    for (const auto& o : tx.outputs) {
        cu::put_le64(out, o.amount);
        put_varbytes(out, o.script_pubkey);
    }
    if (has_witness) {
        for (std::size_t i = 0; i < tx.inputs.size(); ++i) {
            const auto& stack = i < tx.witness.size() ? tx.witness[i] : std::vector<Bytes>{};
            cu::put_varint(out, stack.size());
            for (const auto& item : stack) put_varbytes(out, item);
        }
    }
    cu::put_le32(out, tx.locktime);
    return out;
}

Tx parse(std::span<const std::uint8_t> raw) {
    Reader r{raw};
    Tx tx;
    tx.version = static_cast<std::int32_t>(r.le32());
    bool segwit = false;
    if (raw.size() > r.pos + 1 && raw[r.pos] == 0x00 && raw[r.pos + 1] == 0x01) {
        segwit = true;
        r.pos += 2;
    }
    const auto n_in = r.varint();
    if (n_in == 0 || n_in > 10000) throw ChainError("bitcoin tx: bad input count");
    for (std::uint64_t i = 0; i < n_in; ++i) {
        TxIn in;
        r.need(32);
        std::copy_n(raw.begin() + static_cast<std::ptrdiff_t>(r.pos), 32, in.prev_txid_le.begin());
        r.pos += 32;
        in.vout = r.le32();
        in.script_sig = r.bytes(r.varint());
        in.sequence = r.le32();
        tx.inputs.push_back(std::move(in));
    }
    const auto n_out = r.varint();
    if (n_out == 0 || n_out > 10000) throw ChainError("bitcoin tx: bad output count");
    for (std::uint64_t i = 0; i < n_out; ++i) {
        TxOut o;
        o.amount = r.le64();
        o.script_pubkey = r.bytes(r.varint());
        tx.outputs.push_back(std::move(o));
    }
    if (segwit) {
        tx.witness.resize(tx.inputs.size());
        for (auto& stack : tx.witness) {
            const auto items = r.varint();
            if (items > 1000) throw ChainError("bitcoin tx: witness too large");
            for (std::uint64_t k = 0; k < items; ++k) stack.push_back(r.bytes(r.varint()));
        }
    }
    tx.locktime = r.le32();
    if (r.pos != raw.size()) throw ChainError("bitcoin tx: trailing bytes");
    return tx;
}

std::string txid(const Tx& tx) {
    Bytes32 h = cu::sha256d(serialize(tx, false));
    std::reverse(h.begin(), h.end());
    return cu::hex(h);
}

Bytes32 txid_from_hex(const std::string& display_hex) {
    const Bytes b = cu::from_hex(display_hex);
    if (b.size() != 32) throw ChainError("txid must be 32 bytes");
    Bytes32 out{};
    std::reverse_copy(b.begin(), b.end(), out.begin());
    return out;
}

Bytes32 taproot_sighash(const Tx& tx, std::size_t input_index, std::span<const TxOut> spent, std::uint8_t hash_type) {
    if (hash_type != 0x00 && hash_type != 0x01) throw ChainError("only SIGHASH_DEFAULT/ALL are supported");
    if (spent.size() != tx.inputs.size()) throw ChainError("spent outputs must match inputs");
    if (input_index >= tx.inputs.size()) throw ChainError("input index out of range");

    Bytes prevouts, amounts, spks, seqs, outs;
    for (std::size_t i = 0; i < tx.inputs.size(); ++i) {
        prevouts.insert(prevouts.end(), tx.inputs[i].prev_txid_le.begin(), tx.inputs[i].prev_txid_le.end());
        cu::put_le32(prevouts, tx.inputs[i].vout);
        cu::put_le64(amounts, spent[i].amount);
        put_varbytes(spks, spent[i].script_pubkey);
        cu::put_le32(seqs, tx.inputs[i].sequence);
    }
    for (const auto& o : tx.outputs) {
        cu::put_le64(outs, o.amount);
        put_varbytes(outs, o.script_pubkey);
    }
    Bytes msg;
    msg.push_back(0x00);  // epoch
    msg.push_back(hash_type);
    cu::put_le32(msg, static_cast<std::uint32_t>(tx.version));
    cu::put_le32(msg, tx.locktime);
    for (const Bytes* part : {&prevouts, &amounts, &spks, &seqs, &outs}) {
        const Bytes32 h = cu::sha256(*part);
        msg.insert(msg.end(), h.begin(), h.end());
    }
    msg.push_back(0x00);  // spend_type: key path, no annex
    cu::put_le32(msg, static_cast<std::uint32_t>(input_index));
    return cu::tagged_hash("TapSighash", msg);
}

Bytes32 taproot_output_key(const Bytes32& internal_xonly, const Bytes32* merkle_root) {
    const auto* ctx = detail::secp();
    secp256k1_xonly_pubkey p;
    if (secp256k1_xonly_pubkey_parse(ctx, &p, internal_xonly.data()) != 1) throw ChainError("bad internal key");
    const Bytes32 t = tap_tweak(internal_xonly, merkle_root);
    secp256k1_pubkey q;
    if (secp256k1_xonly_pubkey_tweak_add(ctx, &q, &p, t.data()) != 1) throw ChainError("taproot tweak failed");
    secp256k1_xonly_pubkey qx;
    if (secp256k1_xonly_pubkey_from_pubkey(ctx, &qx, nullptr, &q) != 1) throw ChainError("taproot tweak failed");
    Bytes32 out{};
    secp256k1_xonly_pubkey_serialize(ctx, out.data(), &qx);
    return out;
}

std::array<std::uint8_t, 64> sign_keypath(std::span<const std::uint8_t> internal_seckey, const Bytes32& sighash,
                                          const Bytes32* merkle_root, const Bytes32* aux) {
    if (internal_seckey.size() != 32) throw ChainError("secret key must be 32 bytes");
    const auto* ctx = detail::secp();
    secp256k1_keypair kp;
    if (secp256k1_keypair_create(ctx, &kp, internal_seckey.data()) != 1) throw ChainError("bad secret key");
    secp256k1_xonly_pubkey p;
    if (secp256k1_keypair_xonly_pub(ctx, &p, nullptr, &kp) != 1) {
        sodium_memzero(&kp, sizeof kp);
        throw ChainError("bad keypair");
    }
    Bytes32 px{};
    secp256k1_xonly_pubkey_serialize(ctx, px.data(), &p);
    const Bytes32 t = tap_tweak(px, merkle_root);
    if (secp256k1_keypair_xonly_tweak_add(ctx, &kp, t.data()) != 1) {
        sodium_memzero(&kp, sizeof kp);
        throw ChainError("taproot key tweak failed");
    }
    Bytes32 zero{};
    std::array<std::uint8_t, 64> sig{};
    const int ok = secp256k1_schnorrsig_sign32(ctx, sig.data(), sighash.data(), &kp,
                                               aux != nullptr ? aux->data() : zero.data());
    sodium_memzero(&kp, sizeof kp);
    if (ok != 1) throw ChainError("schnorr signing failed");
    return sig;
}

bool verify_schnorr(const Bytes32& xonly_pubkey, const Bytes32& msg, std::span<const std::uint8_t> sig64) {
    if (sig64.size() != 64) return false;
    const auto* ctx = detail::secp();
    secp256k1_xonly_pubkey p;
    if (secp256k1_xonly_pubkey_parse(ctx, &p, xonly_pubkey.data()) != 1) return false;
    return secp256k1_schnorrsig_verify(ctx, sig64.data(), msg.data(), msg.size(), &p) == 1;
}

std::string hrp_for(const std::string& network) {
    if (network == "regtest") return "bcrt";
    if (network == "signet") return "tb";
    throw ChainError("bitcoin: refusing network '" + network + "' (regtest/signet only)");
}

Bytes script_from_address(const std::string& address, const std::string& hrp) {
    const auto dec = cu::segwit_address_decode(hrp, address);
    if (!dec) throw ChainError("not a valid " + hrp + " segwit address: " + address);
    Bytes s;
    s.push_back(dec->witness_version == 0 ? 0x00 : static_cast<std::uint8_t>(0x50 + dec->witness_version));
    s.push_back(static_cast<std::uint8_t>(dec->program.size()));
    s.insert(s.end(), dec->program.begin(), dec->program.end());
    return s;
}

}  // namespace btc

// ---- MockBitcoinNode ----------------------------------------------------------------

MockBitcoinNode::MockBitcoinNode(std::string chain) : chain_(std::move(chain)) {}

void MockBitcoinNode::fund(const std::string& address, std::uint64_t amount_sats) {
    Bytes32 id{};
    randombytes_buf(id.data(), id.size());
    BtcUtxo u{cu::hex(id), 0, amount_sats, btc::script_from_address(address, btc::hrp_for(chain_))};
    utxos_[{u.txid, 0}] = u;
}

std::vector<BtcUtxo> MockBitcoinNode::list_unspent(const std::string& address) {
    const Bytes spk = btc::script_from_address(address, btc::hrp_for(chain_));
    std::vector<BtcUtxo> out;
    for (const auto& [k, u] : utxos_) {
        if (u.script_pubkey == spk) out.push_back(u);
    }
    return out;
}

std::string MockBitcoinNode::broadcast(const std::string& raw_hex) {
    (void)btc::hrp_for(chain_);  // network guard
    const btc::Tx tx = btc::parse(cu::from_hex(raw_hex));
    if (tx.witness.size() != tx.inputs.size()) throw ChainError("mock node: missing witness");

    std::vector<btc::TxOut> spent;
    std::vector<std::pair<std::string, std::uint32_t>> keys;
    std::uint64_t in_total = 0;
    for (const auto& in : tx.inputs) {
        Bytes32 disp = in.prev_txid_le;
        std::reverse(disp.begin(), disp.end());
        const auto key = std::make_pair(cu::hex(disp), in.vout);
        auto it = utxos_.find(key);
        if (it == utxos_.end()) throw ChainError("mock node: input missing or already spent");
        spent.push_back({it->second.amount, it->second.script_pubkey});
        keys.push_back(key);
        in_total += it->second.amount;
    }
    for (std::size_t i = 0; i < tx.inputs.size(); ++i) {
        const Bytes& spk = spent[i].script_pubkey;
        if (spk.size() != 34 || spk[0] != 0x51 || spk[1] != 0x20) throw ChainError("mock node: only P2TR inputs");
        const auto& stack = tx.witness[i];
        if (stack.size() != 1 || (stack[0].size() != 64 && stack[0].size() != 65)) {
            throw ChainError("mock node: expected one key-path signature");
        }
        const std::uint8_t ht = stack[0].size() == 65 ? stack[0][64] : 0x00;
        if (stack[0].size() == 65 && ht != 0x01) throw ChainError("mock node: unsupported sighash type");
        const Bytes32 sighash = btc::taproot_sighash(tx, i, spent, ht);
        Bytes32 q{};
        std::copy_n(spk.begin() + 2, 32, q.begin());
        if (!btc::verify_schnorr(q, sighash, std::span<const std::uint8_t>(stack[0].data(), 64))) {
            throw ChainError("mock node: invalid schnorr signature");
        }
    }
    std::uint64_t out_total = 0;
    for (const auto& o : tx.outputs) out_total += o.amount;
    if (out_total > in_total) throw ChainError("mock node: outputs exceed inputs");

    const std::string id = btc::txid(tx);
    for (const auto& k : keys) utxos_.erase(k);
    for (std::uint32_t i = 0; i < tx.outputs.size(); ++i) {
        utxos_[{id, i}] = BtcUtxo{id, i, tx.outputs[i].amount, tx.outputs[i].script_pubkey};
    }
    return id;
}

// ---- BitcoinRpcNode ---------------------------------------------------------------------

std::vector<BtcUtxo> BitcoinRpcNode::list_unspent(const std::string& address) {
    const std::string hrp = btc::hrp_for(rpc_.chain_name());
    std::vector<BtcUtxo> out;
    for (const auto& u : rpc_.list_unspent(address)) {
        out.push_back(BtcUtxo{u.txid, u.vout, u.amount_sats,
                              u.script_pubkey_hex.empty() ? btc::script_from_address(address, hrp)
                                                          : cu::from_hex(u.script_pubkey_hex)});
    }
    return out;
}

// ---- BitcoinAdapter -------------------------------------------------------------------------

std::string BitcoinAdapter::network() {
    const std::string n = node_.chain_name();
    (void)btc::hrp_for(n);  // throws unless regtest/signet
    return n;
}

std::string BitcoinAdapter::path(std::uint32_t index) const { return "m/86'/1'/0'/0/" + std::to_string(index); }

DerivedAccount BitcoinAdapter::derive(std::span<const std::uint8_t> seed, std::uint32_t index) {
    DerivedAccount a;
    a.chain = chain();
    a.network = network();
    a.path = path(index);
    hd::ExtendedKey k = hd::bip32_derive_path(seed, a.path);
    const auto pub = hd::secp_pubkey_compressed(k.key.view());
    Bytes32 internal{};
    std::copy(pub.begin() + 1, pub.end(), internal.begin());
    const Bytes32 q = btc::taproot_output_key(internal, nullptr);
    a.public_key.assign(q.begin(), q.end());
    a.address = cu::segwit_address_encode(btc::hrp_for(a.network), 1, q);
    a.secret_key = std::move(k.key);
    return a;
}

std::uint64_t BitcoinAdapter::balance(const std::string& address) {
    std::uint64_t total = 0;
    for (const auto& u : node_.list_unspent(address)) total += u.amount;
    return total;
}

SignedTx BitcoinAdapter::sign_transfer(const DerivedAccount& from, const Transfer& t) {
    const std::string net = network();
    const std::string hrp = btc::hrp_for(net);
    if (t.amount == 0) throw ChainError("bitcoin: amount must be positive");
    const Bytes dest = btc::script_from_address(t.to, hrp);
    const Bytes self = btc::script_from_address(from.address, hrp);

    auto utxos = node_.list_unspent(from.address);
    std::sort(utxos.begin(), utxos.end(), [](const BtcUtxo& a, const BtcUtxo& b) { return a.amount > b.amount; });
    const std::uint64_t target = t.amount + fee_;
    btc::Tx tx;
    std::vector<btc::TxOut> spent;
    std::uint64_t selected = 0;
    for (const auto& u : utxos) {
        if (selected >= target) break;
        btc::TxIn in;
        in.prev_txid_le = btc::txid_from_hex(u.txid);
        in.vout = u.vout;
        tx.inputs.push_back(in);
        spent.push_back({u.amount, u.script_pubkey});
        selected += u.amount;
    }
    if (selected < target) throw ChainError("bitcoin: insufficient funds at " + from.address);
    tx.outputs.push_back({t.amount, dest});
    std::uint64_t fee = fee_;
    const std::uint64_t change = selected - target;
    if (change >= 330) {
        tx.outputs.push_back({change, self});  // P2TR dust limit is 330 sats
    } else {
        fee += change;
    }
    tx.witness.resize(tx.inputs.size());
    for (std::size_t i = 0; i < tx.inputs.size(); ++i) {
        const Bytes32 h = btc::taproot_sighash(tx, i, spent, 0x00);
        Bytes32 aux{};
        randombytes_buf(aux.data(), aux.size());  // BIP-340 recommends fresh aux randomness
        const auto sig = btc::sign_keypath(from.secret_key.view(), h, nullptr, &aux);
        tx.witness[i].push_back(Bytes(sig.begin(), sig.end()));
    }
    SignedTx s;
    s.chain = chain();
    s.network = net;
    s.id = btc::txid(tx);
    s.raw = cu::hex(btc::serialize(tx, true));
    s.fee = fee;
    return s;
}

}  // namespace zkg::chain
