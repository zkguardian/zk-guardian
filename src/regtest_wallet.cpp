#include "zkg/regtest_wallet.hpp"

#include "net_util.hpp"
#include "zkg/shamir.hpp"
#include "zkg/shard_vault.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <string>
#include <string_view>
#include <utility>

namespace zkg::wallet {

namespace {

constexpr std::string_view kKeyTag = "zk-guardian:regtest-key:v1";
constexpr std::string_view kSighashTag = "zk-guardian:regtest-sighash:v1";
constexpr std::string_view kSecretCommitTag = "zk-guardian:master-secret:v1";
constexpr std::array<std::uint8_t, 6> kTxMagic = {'Z', 'K', 'G', 'T', 'X', '1'};
constexpr std::size_t kMaxTxItems = 64;

// ---- byte helpers ----------------------------------------------------------

void put_u32(std::vector<std::uint8_t>& o, std::uint32_t v) {
    for (int s = 24; s >= 0; s -= 8) o.push_back(static_cast<std::uint8_t>((v >> s) & 0xFFU));
}
void put_u64(std::vector<std::uint8_t>& o, std::uint64_t v) {
    for (int s = 56; s >= 0; s -= 8) o.push_back(static_cast<std::uint8_t>((v >> s) & 0xFFU));
}

std::vector<std::uint8_t> hex_decode(const std::string& hex) {
    if (hex.size() % 2 != 0) throw WalletError("hex string has odd length");
    std::vector<std::uint8_t> out(hex.size() / 2);
    std::size_t len = 0;
    const char* end = nullptr;
    if (sodium_hex2bin(out.data(), out.size(), hex.data(), hex.size(), nullptr, &len, &end) != 0 ||
        len != out.size() || end != hex.data() + hex.size()) {
        throw WalletError("invalid hex string");
    }
    return out;
}

Bytes32 txid_bytes(const std::string& txid_hex) {
    if (txid_hex.size() != 64) throw WalletError("txid must be 64 hex characters");
    const auto raw = hex_decode(txid_hex);
    Bytes32 out{};
    std::copy(raw.begin(), raw.end(), out.begin());
    return out;
}

void hash_lp(crypto_generichash_state& st, std::span<const std::uint8_t> data) {
    std::array<std::uint8_t, 8> len{};
    const auto n = static_cast<std::uint64_t>(data.size());
    for (std::size_t i = 0; i < 8; ++i) len[i] = static_cast<std::uint8_t>((n >> (56 - 8 * i)) & 0xFFU);
    crypto_generichash_update(&st, len.data(), len.size());
    if (!data.empty()) crypto_generichash_update(&st, data.data(), data.size());
}

std::span<const std::uint8_t> as_bytes(std::string_view s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

// ---- mock transaction format ------------------------------------------------
//   body = magic[6] | net u8 | n_in u8 | (txid[32] | vout u32)*
//          | n_out u8 | (addr_len u8 | addr | amount u64)* | pubkey[32]
//   raw  = body | ed25519_sig[64] over BLAKE2b(LP(tag) || LP(body))

std::vector<std::uint8_t> serialize_body(const TestTransaction& tx, const Bytes32& pubkey) {
    if (tx.inputs.empty() || tx.inputs.size() > kMaxTxItems) throw WalletError("bad input count");
    if (tx.outputs.empty() || tx.outputs.size() > kMaxTxItems) throw WalletError("bad output count");
    std::vector<std::uint8_t> b(kTxMagic.begin(), kTxMagic.end());
    b.push_back(static_cast<std::uint8_t>(tx.network));
    b.push_back(static_cast<std::uint8_t>(tx.inputs.size()));
    for (const auto& in : tx.inputs) {
        const auto id = txid_bytes(in.txid);
        b.insert(b.end(), id.begin(), id.end());
        put_u32(b, in.vout);
    }
    b.push_back(static_cast<std::uint8_t>(tx.outputs.size()));
    for (const auto& out : tx.outputs) {
        if (out.address.empty() || out.address.size() > 255) throw WalletError("bad output address");
        b.push_back(static_cast<std::uint8_t>(out.address.size()));
        b.insert(b.end(), out.address.begin(), out.address.end());
        put_u64(b, out.amount_sats);
    }
    b.insert(b.end(), pubkey.begin(), pubkey.end());
    return b;
}

Bytes32 sighash(std::span<const std::uint8_t> body) {
    crypto_generichash_state st{};
    crypto_generichash_init(&st, nullptr, 0, 32);
    hash_lp(st, as_bytes(kSighashTag));
    hash_lp(st, body);
    Bytes32 h{};
    crypto_generichash_final(&st, h.data(), h.size());
    return h;
}

struct ParsedTx {
    TestTransaction tx;
    Bytes32 pubkey{};
};

ParsedTx parse_and_verify(const std::vector<std::uint8_t>& raw) {
    std::size_t pos = 0;
    auto need = [&](std::size_t n) {
        if (raw.size() - pos < n) throw WalletError("transaction truncated");
    };
    auto u8 = [&]() { need(1); return raw[pos++]; };
    auto u32 = [&]() {
        need(4);
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v = (v << 8) | raw[pos++];
        return v;
    };
    auto u64 = [&]() {
        need(8);
        std::uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | raw[pos++];
        return v;
    };

    ParsedTx p;
    need(kTxMagic.size());
    if (!std::equal(kTxMagic.begin(), kTxMagic.end(), raw.begin())) throw WalletError("bad tx magic");
    pos += kTxMagic.size();
    const std::uint8_t net = u8();
    if (net != static_cast<std::uint8_t>(Network::Regtest) && net != static_cast<std::uint8_t>(Network::Signet)) {
        throw WalletError("transaction is not for a test network");
    }
    p.tx.network = static_cast<Network>(net);
    const std::size_t n_in = u8();
    if (n_in == 0 || n_in > kMaxTxItems) throw WalletError("bad input count");
    for (std::size_t i = 0; i < n_in; ++i) {
        need(32);
        TxInput in;
        in.txid = to_hex(std::span<const std::uint8_t>(raw.data() + pos, 32));
        pos += 32;
        in.vout = u32();
        p.tx.inputs.push_back(std::move(in));
    }
    const std::size_t n_out = u8();
    if (n_out == 0 || n_out > kMaxTxItems) throw WalletError("bad output count");
    for (std::size_t i = 0; i < n_out; ++i) {
        const std::size_t alen = u8();
        need(alen);
        TxOutput out;
        out.address.assign(reinterpret_cast<const char*>(raw.data() + pos), alen);
        pos += alen;
        out.amount_sats = u64();
        p.tx.outputs.push_back(std::move(out));
    }
    need(32);
    std::copy_n(raw.begin() + static_cast<std::ptrdiff_t>(pos), 32, p.pubkey.begin());
    pos += 32;
    const std::size_t body_len = pos;
    need(crypto_sign_BYTES);
    if (raw.size() != body_len + crypto_sign_BYTES) throw WalletError("trailing bytes in transaction");

    const Bytes32 h = sighash(std::span<const std::uint8_t>(raw.data(), body_len));
    if (crypto_sign_verify_detached(raw.data() + body_len, h.data(), h.size(), p.pubkey.data()) != 0) {
        throw WalletError("signature verification failed");
    }
    return p;
}

// ---- tiny JSON reader for three bitcoind responses ----------------------------

std::size_t find_value(const std::string& json, const std::string& key, std::size_t from,
                       std::size_t to) {
    const std::string needle = "\"" + key + "\"";
    std::size_t k = json.find(needle, from);
    if (k == std::string::npos || k >= to) return std::string::npos;
    std::size_t p = k + needle.size();
    while (p < to && std::isspace(static_cast<unsigned char>(json[p]))) ++p;
    if (p >= to || json[p] != ':') return std::string::npos;
    ++p;
    while (p < to && std::isspace(static_cast<unsigned char>(json[p]))) ++p;
    return p < to ? p : std::string::npos;
}

std::optional<std::string> read_string_at(const std::string& json, std::size_t p, std::size_t to) {
    if (p == std::string::npos || p >= to || json[p] != '"') return std::nullopt;
    const std::size_t end = json.find('"', p + 1);
    if (end == std::string::npos || end >= to) return std::nullopt;
    std::string s = json.substr(p + 1, end - p - 1);
    if (s.find('\\') != std::string::npos) return std::nullopt;  // escapes not supported
    return s;
}

std::optional<std::string> read_number_at(const std::string& json, std::size_t p, std::size_t to) {
    if (p == std::string::npos) return std::nullopt;
    std::size_t e = p;
    while (e < to && (std::isdigit(static_cast<unsigned char>(json[e])) || json[e] == '.' || json[e] == '-')) ++e;
    if (e == p) return std::nullopt;
    return json.substr(p, e - p);
}

void throw_if_rpc_error(const std::string& json) {
    const std::size_t p = find_value(json, "error", 0, json.size());
    if (p == std::string::npos) throw WalletError("RPC response missing 'error' field");
    if (json.compare(p, 4, "null") == 0) return;
    const auto msg = read_string_at(json, find_value(json, "message", p, json.size()), json.size());
    throw WalletError("bitcoind RPC error: " + msg.value_or("(unparsed)"));
}

bool is_safe_token(const std::string& s) {
    return !s.empty() && s.size() <= 128 &&
           std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isalnum(c) != 0; });
}

bool is_loopback_ipv4(const std::string& host) {
    in_addr a{};
    if (inet_pton(AF_INET, host.c_str(), &a) != 1) return false;
    return (ntohl(a.s_addr) >> 24) == 127;
}

}  // namespace

// ============================================================================

Network require_test_network(const std::string& chain_name) {
    if (chain_name == "regtest") return Network::Regtest;
    if (chain_name == "signet") return Network::Signet;
    throw WalletError("refusing to operate on chain '" + chain_name + "': regtest/signet only");
}

// ---- MockRegtestClient --------------------------------------------------------

MockRegtestClient::MockRegtestClient(std::string chain) : chain_(std::move(chain)) {}

void MockRegtestClient::add_utxo(const Utxo& utxo) {
    (void)txid_bytes(utxo.txid);  // validates format
    utxos_[{utxo.txid, utxo.vout}] = utxo;
}

bool MockRegtestClient::is_unspent(const std::string& txid, std::uint32_t vout) const {
    return utxos_.count({txid, vout}) != 0;
}

std::vector<Utxo> MockRegtestClient::list_unspent(const std::string& address) {
    std::vector<Utxo> out;
    for (const auto& [k, u] : utxos_) {
        if (u.address == address) out.push_back(u);
    }
    return out;
}

std::string MockRegtestClient::broadcast_raw_tx(const std::string& raw_hex) {
    const Network net = require_test_network(chain_);
    const auto raw = hex_decode(raw_hex);
    const ParsedTx p = parse_and_verify(raw);
    if (p.tx.network != net) throw WalletError("transaction network does not match node");

    const std::string owner = test_address(p.pubkey, net);
    std::uint64_t in_total = 0;
    for (const auto& in : p.tx.inputs) {
        auto it = utxos_.find({in.txid, in.vout});
        if (it == utxos_.end()) throw WalletError("input missing or already spent");
        if (it->second.address != owner) throw WalletError("input not owned by signing key");
        in_total += it->second.amount_sats;
    }
    std::uint64_t out_total = 0;
    for (const auto& o : p.tx.outputs) {
        if (o.amount_sats > std::numeric_limits<std::uint64_t>::max() - out_total) {
            throw WalletError("output overflow");
        }
        out_total += o.amount_sats;
    }
    if (out_total > in_total) throw WalletError("outputs exceed inputs");

    Bytes32 id{};
    crypto_generichash(id.data(), id.size(), raw.data(), raw.size(), nullptr, 0);
    const std::string txid = to_hex(id);

    for (const auto& in : p.tx.inputs) utxos_.erase({in.txid, in.vout});
    for (std::uint32_t i = 0; i < p.tx.outputs.size(); ++i) {
        utxos_[{txid, i}] = Utxo{txid, i, p.tx.outputs[i].amount_sats, p.tx.outputs[i].address, ""};
    }
    log_.push_back(txid);
    return txid;
}

// ---- LocalRpcRegtestClient ----------------------------------------------------

LocalRpcRegtestClient::LocalRpcRegtestClient(Config cfg) : cfg_(std::move(cfg)) {
    net::ensure_net();
    if (!is_loopback_ipv4(cfg_.host)) {
        throw WalletError("LocalRpcRegtestClient only connects to loopback (127.0.0.0/8)");
    }
}

std::string LocalRpcRegtestClient::build_request_body(const std::string& method,
                                                      const std::string& params_json,
                                                      std::uint64_t id) {
    if (!is_safe_token(method)) throw WalletError("invalid RPC method name");
    return "{\"jsonrpc\":\"1.0\",\"id\":" + std::to_string(id) + ",\"method\":\"" + method +
           "\",\"params\":" + params_json + "}";
}

std::optional<std::string> LocalRpcRegtestClient::extract_result_string(const std::string& json) {
    return read_string_at(json, find_value(json, "result", 0, json.size()), json.size());
}

std::uint64_t LocalRpcRegtestClient::parse_btc_amount(const std::string& decimal) {
    if (decimal.empty() || decimal.size() > 24) throw WalletError("bad amount");
    const std::size_t dot = decimal.find('.');
    const std::string whole = decimal.substr(0, dot);
    std::string frac = dot == std::string::npos ? "" : decimal.substr(dot + 1);
    if (whole.empty() || frac.size() > 8) throw WalletError("bad amount");
    auto digits = [](const std::string& s) {
        return std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isdigit(c) != 0; });
    };
    if (!digits(whole) || !digits(frac)) throw WalletError("bad amount");
    frac.append(8 - frac.size(), '0');
    std::uint64_t sats = 0;
    for (char c : whole + frac) {
        const auto d = static_cast<std::uint64_t>(c - '0');
        if (sats > (std::numeric_limits<std::uint64_t>::max() - d) / 10) throw WalletError("amount overflow");
        sats = sats * 10 + d;
    }
    return sats;
}

std::vector<Utxo> LocalRpcRegtestClient::parse_scantxoutset(const std::string& json,
                                                            const std::string& address) {
    throw_if_rpc_error(json);
    std::vector<Utxo> out;
    std::size_t p = find_value(json, "unspents", 0, json.size());
    if (p == std::string::npos || json[p] != '[') throw WalletError("no 'unspents' array");
    ++p;
    while (true) {
        while (p < json.size() && (std::isspace(static_cast<unsigned char>(json[p])) || json[p] == ',')) ++p;
        if (p >= json.size()) throw WalletError("unterminated 'unspents' array");
        if (json[p] == ']') break;
        if (json[p] != '{') throw WalletError("unexpected token in 'unspents'");
        // Find the matching '}' (objects here contain only scalars and strings).
        std::size_t q = p + 1;
        bool in_str = false;
        for (; q < json.size(); ++q) {
            if (json[q] == '"') in_str = !in_str;
            else if (!in_str && json[q] == '}') break;
        }
        if (q >= json.size()) throw WalletError("unterminated object");
        const auto txid = read_string_at(json, find_value(json, "txid", p, q), q);
        const auto vout = read_number_at(json, find_value(json, "vout", p, q), q);
        const auto amount = read_number_at(json, find_value(json, "amount", p, q), q);
        const auto spk = read_string_at(json, find_value(json, "scriptPubKey", p, q), q);
        if (!txid || !vout || !amount) throw WalletError("utxo missing txid/vout/amount");
        Utxo u;
        u.txid = *txid;
        u.vout = static_cast<std::uint32_t>(std::stoul(*vout));
        u.amount_sats = parse_btc_amount(*amount);
        u.address = address;
        u.script_pubkey_hex = spk.value_or("");
        out.push_back(std::move(u));
        p = q + 1;
    }
    return out;
}

std::string LocalRpcRegtestClient::call(const std::string& method, const std::string& params_json) {
    const std::string body = build_request_body(method, params_json, next_id_++);

    // Basic auth header value, kept in SecureBytes.
    SecureBytes cred(cfg_.rpc_user.size() + 1 + cfg_.rpc_password.size());
    std::copy(cfg_.rpc_user.begin(), cfg_.rpc_user.end(), cred.data());
    cred[cfg_.rpc_user.size()] = ':';
    if (!cfg_.rpc_password.empty()) {
        std::copy(cfg_.rpc_password.data(), cfg_.rpc_password.data() + cfg_.rpc_password.size(),
                  cred.data() + cfg_.rpc_user.size() + 1);
    }
    const std::size_t b64_len = sodium_base64_ENCODED_LEN(cred.size(), sodium_base64_VARIANT_ORIGINAL);
    SecureBytes b64(b64_len);
    sodium_bin2base64(reinterpret_cast<char*>(b64.data()), b64_len, cred.data(), cred.size(),
                      sodium_base64_VARIANT_ORIGINAL);

    std::string head = "POST / HTTP/1.1\r\nHost: " + cfg_.host + ":" + std::to_string(cfg_.port) +
                       "\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " +
                       std::to_string(body.size()) + "\r\nAuthorization: Basic ";
    std::string request = head;
    request.append(reinterpret_cast<const char*>(b64.data()), b64_len - 1);  // drop NUL
    request += "\r\n\r\n" + body;

    std::vector<std::uint8_t> response;
    try {
        auto sock = net::connect_ipv4(cfg_.host, cfg_.port, cfg_.timeout_ms);
        net::send_all(sock.get(), as_bytes(request));
        sodium_memzero(request.data(), request.size());
        response = net::recv_until_close(sock.get(), 8U * 1024U * 1024U);
    } catch (const net::NetError& e) {
        sodium_memzero(request.data(), request.size());
        throw WalletError(std::string("RPC transport error: ") + e.what());
    }

    const std::string text(response.begin(), response.end());
    const std::size_t sep = text.find("\r\n\r\n");
    if (sep == std::string::npos || text.compare(0, 5, "HTTP/") != 0) {
        throw WalletError("malformed HTTP response from bitcoind");
    }
    const std::size_t sp = text.find(' ');
    const int status = (sp != std::string::npos) ? std::atoi(text.c_str() + sp + 1) : 0;
    if (status == 401 || status == 403) throw WalletError("bitcoind rejected RPC credentials");
    const std::string json = text.substr(sep + 4);
    if (status != 200 && json.find("\"error\"") == std::string::npos) {
        throw WalletError("bitcoind HTTP status " + std::to_string(status));
    }
    throw_if_rpc_error(json);
    return json;
}

std::vector<std::string> LocalRpcRegtestClient::generate_to_address(std::uint32_t blocks, const std::string& address) {
    if (require_test_network(chain_name()) != Network::Regtest) {
        throw WalletError("generatetoaddress is only allowed on regtest");
    }
    if (!is_safe_token(address)) throw WalletError("address contains unexpected characters");
    const std::string json = call("generatetoaddress", "[" + std::to_string(blocks) + ",\"" + address + "\"]");
    std::vector<std::string> hashes;
    std::size_t p = find_value(json, "result", 0, json.size());
    if (p == std::string::npos || json[p] != '[') throw WalletError("generatetoaddress: bad result");
    while (true) {
        p = json.find_first_of("\"]", p + 1);
        if (p == std::string::npos || json[p] == ']') break;
        const auto h = read_string_at(json, p, json.size());
        if (!h) break;
        hashes.push_back(*h);
        p += h->size() + 1;
    }
    return hashes;
}

std::string LocalRpcRegtestClient::chain_name() {
    const std::string json = call("getblockchaininfo", "[]");
    const auto chain = read_string_at(json, find_value(json, "chain", 0, json.size()), json.size());
    if (!chain) throw WalletError("getblockchaininfo: missing 'chain'");
    return *chain;
}

std::vector<Utxo> LocalRpcRegtestClient::list_unspent(const std::string& address) {
    require_test_network(chain_name());
    if (!is_safe_token(address)) throw WalletError("address contains unexpected characters");
    const std::string json = call("scantxoutset", "[\"start\",[\"addr(" + address + ")\"]]");
    return parse_scantxoutset(json, address);
}

std::string LocalRpcRegtestClient::broadcast_raw_tx(const std::string& raw_hex) {
    require_test_network(chain_name());
    (void)hex_decode(raw_hex);  // validate before embedding in JSON
    const std::string json = call("sendrawtransaction", "[\"" + raw_hex + "\"]");
    const auto txid = extract_result_string(json);
    if (!txid) throw WalletError("sendrawtransaction: missing txid");
    return *txid;
}

// ---- keys & signing -----------------------------------------------------------

std::string test_address(const Bytes32& public_key, Network net) {
    std::array<std::uint8_t, 20> h{};
    crypto_generichash(h.data(), h.size(), public_key.data(), public_key.size(), nullptr, 0);
    return std::string(net == Network::Regtest ? "zkgrt1" : "zkgsn1") + to_hex(h);
}

DerivedTestKey derive_test_key(std::span<const std::uint8_t> seed32, Network net, std::uint32_t index) {
    ensure_sodium();
    if (seed32.size() != 32) throw WalletError("seed must be 32 bytes");

    std::vector<std::uint8_t> msg;
    msg.insert(msg.end(), kKeyTag.begin(), kKeyTag.end());
    msg.push_back(static_cast<std::uint8_t>(net));
    put_u32(msg, index);

    SecureBytes child_seed(crypto_sign_SEEDBYTES);
    crypto_generichash(child_seed.data(), child_seed.size(), msg.data(), msg.size(), seed32.data(),
                       seed32.size());

    DerivedTestKey key;
    key.signing_key = SecureBytes(crypto_sign_SECRETKEYBYTES);
    crypto_sign_seed_keypair(key.public_key.data(), key.signing_key.data(), child_seed.data());
    key.address = test_address(key.public_key, net);
    return key;  // child_seed wiped by destructor
}

Bytes32 master_secret_commitment(std::span<const std::uint8_t> secret32) {
    if (secret32.size() != 32) throw WalletError("secret must be 32 bytes");
    crypto_generichash_state st{};
    crypto_generichash_init(&st, nullptr, 0, 32);
    hash_lp(st, as_bytes(kSecretCommitTag));
    hash_lp(st, secret32);
    Bytes32 out{};
    crypto_generichash_final(&st, out.data(), out.size());
    return out;
}

std::string sign_transaction(const TestTransaction& tx, const DerivedTestKey& key) {
    if (key.signing_key.size() != crypto_sign_SECRETKEYBYTES) throw WalletError("bad signing key");
    std::vector<std::uint8_t> raw = serialize_body(tx, key.public_key);
    const Bytes32 h = sighash(raw);
    std::array<std::uint8_t, crypto_sign_BYTES> sig{};
    crypto_sign_detached(sig.data(), nullptr, h.data(), h.size(), key.signing_key.data());
    raw.insert(raw.end(), sig.begin(), sig.end());
    return to_hex(raw);
}

// ---- recovery -------------------------------------------------------------------

SecureBytes recover_master_secret(std::span<const CollectedShard> shards, const Bytes32& requester_kx_public_key,
                                  const SecureBytes& requester_kx_secret_key, const RecoveryParams& params,
                                  std::size_t* shards_used) {
    ensure_sodium();
    if (requester_kx_secret_key.size() != crypto_kx_SECRETKEYBYTES) {
        throw WalletError("requester kx secret key must be 32 bytes");
    }
    // 1. Unseal every guardian response with its crypto_kx session key.
    std::vector<SecureBytes> shares;
    for (const auto& c : shards) {
        const auto& r = c.response;
        if (r.error != proto::ErrorCode::Ok) continue;
        if (r.sealed.meta.guardian_id != c.guardian_id || r.sealed.meta.account_id != params.account_id) {
            continue;  // response does not belong to this request
        }
        SecureBytes rx(crypto_kx_SESSIONKEYBYTES);
        SecureBytes tx(crypto_kx_SESSIONKEYBYTES);
        if (crypto_kx_client_session_keys(rx.data(), tx.data(), requester_kx_public_key.data(),
                                          requester_kx_secret_key.data(),
                                          r.guardian_kx_public_key.data()) != 0) {
            continue;
        }
        auto share = vault::unseal(r.sealed, rx.view());
        if (share) shares.push_back(std::move(*share));
    }
    if (shares.size() < params.threshold) {
        throw WalletError("only " + std::to_string(shares.size()) + " valid shards; need " +
                          std::to_string(params.threshold));
    }

    // 2. Reconstruct into locked, auto-wiping memory. Without a commitment the
    //    first `threshold` shares are used. With one, every `threshold`-subset is
    //    tried until one matches, so a bad share from a faulty or malicious
    //    guardian cannot block recovery while enough honest shares exist.
    const std::size_t n = shares.size();
    const std::size_t t = params.threshold;
    std::vector<std::size_t> idx(t);
    for (std::size_t i = 0; i < t; ++i) idx[i] = i;
    for (;;) {
        std::vector<SecureBytes> subset;
        subset.reserve(t);
        for (std::size_t i : idx) subset.emplace_back(shares[i].view());
        SecureBytes secret = shamir::combine(subset, params.threshold);
        for (auto& sb : subset) sb.wipe();
        bool ok = true;
        if (params.master_secret_commitment) {
            const Bytes32 got = master_secret_commitment(secret.view());
            ok = sodium_memcmp(got.data(), params.master_secret_commitment->data(), got.size()) == 0;
        }
        if (ok) {
            for (auto& sh : shares) sh.wipe();
            if (shards_used != nullptr) *shards_used = t;
            return secret;
        }
        secret.wipe();
        // Next combination in lexicographic order.
        std::size_t k = t;
        while (k > 0 && idx[k - 1] == n - t + (k - 1)) --k;
        if (k == 0) break;
        ++idx[k - 1];
        for (std::size_t j = k; j < t; ++j) idx[j] = idx[j - 1] + 1;
    }
    for (auto& sh : shares) sh.wipe();
    throw WalletError("reconstructed secret does not match enrollment commitment");
}

RecoveryOutcome recover_and_sign_test_tx(std::span<const CollectedShard> shards,
                                         const Bytes32& requester_kx_public_key,
                                         const SecureBytes& requester_kx_secret_key,
                                         const RecoveryParams& params, IChainNodeClient& chain) {
    ensure_sodium();
    // 0. Hard network guard before touching any secret.
    const Network net = require_test_network(chain.chain_name());

    if (params.amount_sats == 0) throw WalletError("amount must be positive");
    if (params.destination_address.empty()) throw WalletError("destination address required");

    // 1-3. Unseal, reconstruct, and check against the enrollment commitment.
    std::size_t shards_used = 0;
    SecureBytes seed = recover_master_secret(shards, requester_kx_public_key, requester_kx_secret_key,
                                             params, &shards_used);

    // 4. Derive the test key and select coins.
    DerivedTestKey key = derive_test_key(seed.view(), net, params.key_index);
    seed.wipe();  // the seed is no longer needed once the key exists

    auto utxos = chain.list_unspent(key.address);
    std::sort(utxos.begin(), utxos.end(),
              [](const Utxo& a, const Utxo& b) { return a.amount_sats > b.amount_sats; });
    const std::uint64_t target = params.amount_sats + params.fee_sats;
    if (target < params.amount_sats) throw WalletError("amount + fee overflow");

    TestTransaction tx;
    tx.network = net;
    std::uint64_t selected = 0;
    for (const auto& u : utxos) {
        if (selected >= target) break;
        tx.inputs.push_back({u.txid, u.vout});
        selected += u.amount_sats;
    }
    if (selected < target) {
        key.signing_key.wipe();
        throw WalletError("insufficient funds at " + key.address);
    }
    tx.outputs.push_back({params.destination_address, params.amount_sats});
    if (selected > target) tx.outputs.push_back({key.address, selected - target});  // change

    // 5. Sign, then wipe every secret BEFORE any further network I/O.
    RecoveryOutcome outcome;
    outcome.raw_tx_hex = sign_transaction(tx, key);
    outcome.source_address = key.address;
    outcome.shards_used = shards_used;

    key.signing_key.wipe();
    seed.wipe();
    outcome.seed_zeroized = seed.is_all_zero();
    outcome.signing_key_zeroized = key.signing_key.is_all_zero();

    // 6. Broadcast.
    outcome.txid = chain.broadcast_raw_tx(outcome.raw_tx_hex);
    return outcome;
}

}  // namespace zkg::wallet
