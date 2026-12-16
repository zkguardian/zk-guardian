#include "zkg/crypto_util.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstring>

namespace zkg::cu {

// --- hashes -------------------------------------------------------------------

Bytes32 sha256(std::span<const std::uint8_t> data) {
    ensure_sodium();
    Bytes32 out{};
    crypto_hash_sha256(out.data(), data.data(), data.size());
    return out;
}

Bytes32 sha256d(std::span<const std::uint8_t> data) {
    const Bytes32 first = sha256(data);
    return sha256(first);
}

Bytes32 tagged_hash(std::string_view tag, std::span<const std::uint8_t> data) {
    const Bytes32 th = sha256(as_bytes(tag));
    crypto_hash_sha256_state st;
    crypto_hash_sha256_init(&st);
    crypto_hash_sha256_update(&st, th.data(), th.size());
    crypto_hash_sha256_update(&st, th.data(), th.size());
    crypto_hash_sha256_update(&st, data.data(), data.size());
    Bytes32 out{};
    crypto_hash_sha256_final(&st, out.data());
    return out;
}

namespace {

constexpr std::array<std::uint64_t, 24> kKeccakRc = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
constexpr std::array<int, 24> kKeccakRot = {1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
                                            27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44};
constexpr std::array<int, 24> kKeccakPi = {10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
                                           15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1};

inline std::uint64_t rotl(std::uint64_t x, int s) { return (x << s) | (x >> (64 - s)); }

void keccak_f(std::array<std::uint64_t, 25>& a) {
    for (int round = 0; round < 24; ++round) {
        std::array<std::uint64_t, 5> c{};
        for (int x = 0; x < 5; ++x) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for (int x = 0; x < 5; ++x) {
            const std::uint64_t d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
            for (int y = 0; y < 25; y += 5) a[y + x] ^= d;
        }
        std::uint64_t t = a[1];
        for (int i = 0; i < 24; ++i) {
            const int j = kKeccakPi[i];
            const std::uint64_t tmp = a[j];
            a[j] = rotl(t, kKeccakRot[i]);
            t = tmp;
        }
        for (int y = 0; y < 25; y += 5) {
            std::array<std::uint64_t, 5> row{};
            for (int x = 0; x < 5; ++x) row[x] = a[y + x];
            for (int x = 0; x < 5; ++x) a[y + x] = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5]);
        }
        a[0] ^= kKeccakRc[round];
    }
}

}  // namespace

Bytes32 keccak256(std::span<const std::uint8_t> data) {
    constexpr std::size_t rate = 136;
    std::array<std::uint64_t, 25> st{};
    auto absorb_block = [&](const std::uint8_t* block) {
        for (std::size_t i = 0; i < rate / 8; ++i) {
            std::uint64_t lane = 0;
            for (int b = 7; b >= 0; --b) lane = (lane << 8) | block[i * 8 + static_cast<std::size_t>(b)];
            st[i] ^= lane;
        }
        keccak_f(st);
    };
    std::size_t off = 0;
    while (data.size() - off >= rate) {
        absorb_block(data.data() + off);
        off += rate;
    }
    std::array<std::uint8_t, rate> last{};
    std::copy(data.begin() + static_cast<std::ptrdiff_t>(off), data.end(), last.begin());
    last[data.size() - off] ^= 0x01;  // original Keccak padding
    last[rate - 1] ^= 0x80;
    absorb_block(last.data());
    Bytes32 out{};
    for (std::size_t i = 0; i < 32; ++i) out[i] = static_cast<std::uint8_t>(st[i / 8] >> (8 * (i % 8)));
    return out;
}

std::array<std::uint8_t, 64> hmac_sha512(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
    ensure_sodium();
    crypto_auth_hmacsha512_state st;
    crypto_auth_hmacsha512_init(&st, key.data(), key.size());
    crypto_auth_hmacsha512_update(&st, data.data(), data.size());
    std::array<std::uint8_t, 64> out{};
    crypto_auth_hmacsha512_final(&st, out.data());
    sodium_memzero(&st, sizeof st);
    return out;
}

void pbkdf2_hmac_sha512(std::span<const std::uint8_t> password, std::span<const std::uint8_t> salt,
                        std::uint32_t iterations, std::span<std::uint8_t> out) {
    ensure_sodium();
    if (iterations == 0) throw std::invalid_argument("pbkdf2: iterations must be > 0");
    SecureBytes u(64);
    SecureBytes t(64);
    std::size_t produced = 0;
    for (std::uint32_t block = 1; produced < out.size(); ++block) {
        crypto_auth_hmacsha512_state st;
        crypto_auth_hmacsha512_init(&st, password.data(), password.size());
        crypto_auth_hmacsha512_update(&st, salt.data(), salt.size());
        const std::uint8_t be[4] = {static_cast<std::uint8_t>(block >> 24), static_cast<std::uint8_t>(block >> 16),
                                    static_cast<std::uint8_t>(block >> 8), static_cast<std::uint8_t>(block)};
        crypto_auth_hmacsha512_update(&st, be, 4);
        crypto_auth_hmacsha512_final(&st, u.data());
        std::memcpy(t.data(), u.data(), 64);
        for (std::uint32_t i = 1; i < iterations; ++i) {
            crypto_auth_hmacsha512_init(&st, password.data(), password.size());
            crypto_auth_hmacsha512_update(&st, u.data(), 64);
            crypto_auth_hmacsha512_final(&st, u.data());
            for (std::size_t k = 0; k < 64; ++k) t[k] = static_cast<std::uint8_t>(t[k] ^ u[k]);
        }
        sodium_memzero(&st, sizeof st);
        const std::size_t n = std::min<std::size_t>(64, out.size() - produced);
        std::memcpy(out.data() + produced, t.data(), n);
        produced += n;
    }
}

// --- hex -------------------------------------------------------------------------

Bytes from_hex(std::string_view text) {
    if (text.size() >= 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) text.remove_prefix(2);
    if (text.size() % 2 != 0) throw EncodingError("hex: odd length");
    Bytes out(text.size() / 2);
    std::size_t len = 0;
    const char* end = nullptr;
    if (sodium_hex2bin(out.data(), out.size(), text.data(), text.size(), nullptr, &len, &end) != 0 ||
        len != out.size() || end != text.data() + text.size()) {
        throw EncodingError("hex: invalid character");
    }
    return out;
}

std::string hex(std::span<const std::uint8_t> data) { return to_hex(data); }

// --- Base58 ---------------------------------------------------------------------------

namespace {
constexpr std::string_view kB58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
}

std::string base58_encode(std::span<const std::uint8_t> data) {
    std::size_t zeros = 0;
    while (zeros < data.size() && data[zeros] == 0) ++zeros;
    std::vector<std::uint8_t> b58((data.size() - zeros) * 138 / 100 + 1, 0);
    std::size_t length = 0;
    for (std::size_t i = zeros; i < data.size(); ++i) {
        int carry = data[i];
        std::size_t j = 0;
        for (auto it = b58.rbegin(); (carry != 0 || j < length) && it != b58.rend(); ++it, ++j) {
            carry += 256 * (*it);
            *it = static_cast<std::uint8_t>(carry % 58);
            carry /= 58;
        }
        length = j;
    }
    auto it = b58.begin() + static_cast<std::ptrdiff_t>(b58.size() - length);
    while (it != b58.end() && *it == 0) ++it;
    std::string out(zeros, '1');
    for (; it != b58.end(); ++it) out.push_back(kB58[*it]);
    return out;
}

Bytes base58_decode(std::string_view text) {
    std::size_t ones = 0;
    while (ones < text.size() && text[ones] == '1') ++ones;
    std::vector<std::uint8_t> b256((text.size() - ones) * 733 / 1000 + 1, 0);
    std::size_t length = 0;
    for (std::size_t i = ones; i < text.size(); ++i) {
        const auto pos = kB58.find(text[i]);
        if (pos == std::string_view::npos) throw EncodingError("base58: invalid character");
        int carry = static_cast<int>(pos);
        std::size_t j = 0;
        for (auto it = b256.rbegin(); (carry != 0 || j < length) && it != b256.rend(); ++it, ++j) {
            carry += 58 * (*it);
            *it = static_cast<std::uint8_t>(carry % 256);
            carry /= 256;
        }
        length = j;
    }
    auto it = b256.begin() + static_cast<std::ptrdiff_t>(b256.size() - length);
    while (it != b256.end() && *it == 0) ++it;
    Bytes out(ones, 0);
    out.insert(out.end(), it, b256.end());
    return out;
}

// --- Bech32 / Bech32m --------------------------------------------------------------------

namespace {

constexpr std::string_view kBech32Chars = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
constexpr std::uint32_t kBech32Const = 1;
constexpr std::uint32_t kBech32mConst = 0x2bc830a3;

std::uint32_t polymod(const std::vector<std::uint8_t>& v) {
    std::uint32_t chk = 1;
    for (auto x : v) {
        const std::uint32_t top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ x;
        const std::uint32_t gen[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
        for (int i = 0; i < 5; ++i) {
            if ((top >> i) & 1U) chk ^= gen[i];
        }
    }
    return chk;
}

std::vector<std::uint8_t> hrp_expand(std::string_view hrp) {
    std::vector<std::uint8_t> r;
    for (char c : hrp) r.push_back(static_cast<std::uint8_t>(static_cast<unsigned char>(c) >> 5));
    r.push_back(0);
    for (char c : hrp) r.push_back(static_cast<std::uint8_t>(static_cast<unsigned char>(c) & 31));
    return r;
}

bool convert_bits(std::vector<std::uint8_t>& out, std::span<const std::uint8_t> in, int from, int to, bool pad) {
    std::uint32_t acc = 0;
    int bits = 0;
    const std::uint32_t maxv = (1U << to) - 1;
    for (auto v : in) {
        if ((v >> from) != 0) return false;
        acc = (acc << from) | v;
        bits += from;
        while (bits >= to) {
            bits -= to;
            out.push_back(static_cast<std::uint8_t>((acc >> bits) & maxv));
        }
    }
    if (pad) {
        if (bits > 0) out.push_back(static_cast<std::uint8_t>((acc << (to - bits)) & maxv));
    } else if (bits >= from || ((acc << (to - bits)) & maxv) != 0) {
        return false;
    }
    return true;
}

}  // namespace

std::string segwit_address_encode(std::string_view hrp, int witness_version, std::span<const std::uint8_t> program) {
    if (witness_version < 0 || witness_version > 16) throw EncodingError("bech32: bad witness version");
    std::vector<std::uint8_t> data{static_cast<std::uint8_t>(witness_version)};
    convert_bits(data, program, 8, 5, true);
    const std::uint32_t k = witness_version == 0 ? kBech32Const : kBech32mConst;
    auto values = hrp_expand(hrp);
    values.insert(values.end(), data.begin(), data.end());
    values.insert(values.end(), 6, 0);
    const std::uint32_t mod = polymod(values) ^ k;
    std::string out(hrp);
    out.push_back('1');
    for (auto d : data) out.push_back(kBech32Chars[d]);
    for (int i = 0; i < 6; ++i) out.push_back(kBech32Chars[(mod >> (5 * (5 - i))) & 31]);
    return out;
}

std::optional<SegwitAddress> segwit_address_decode(std::string_view expected_hrp, std::string_view addr) {
    if (addr.size() < 8 || addr.size() > 90) return std::nullopt;
    bool lower = false;
    bool upper = false;
    std::string a(addr);
    for (char& c : a) {
        if (c < 33 || c > 126) return std::nullopt;
        if (c >= 'a' && c <= 'z') lower = true;
        if (c >= 'A' && c <= 'Z') {
            upper = true;
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    if (lower && upper) return std::nullopt;
    const auto sep = a.rfind('1');
    if (sep == std::string::npos || sep == 0 || sep + 7 > a.size()) return std::nullopt;
    const std::string hrp = a.substr(0, sep);
    if (hrp != expected_hrp) return std::nullopt;
    std::vector<std::uint8_t> data;
    for (std::size_t i = sep + 1; i < a.size(); ++i) {
        const auto p = kBech32Chars.find(a[i]);
        if (p == std::string_view::npos) return std::nullopt;
        data.push_back(static_cast<std::uint8_t>(p));
    }
    auto values = hrp_expand(hrp);
    values.insert(values.end(), data.begin(), data.end());
    const std::uint32_t chk = polymod(values);
    if (data.empty()) return std::nullopt;
    const int version = data[0];
    const std::uint32_t want = version == 0 ? kBech32Const : kBech32mConst;
    if (chk != want) return std::nullopt;
    SegwitAddress out;
    out.witness_version = version;
    if (!convert_bits(out.program, std::span<const std::uint8_t>(data.data() + 1, data.size() - 7), 5, 8, false)) {
        return std::nullopt;
    }
    if (version > 16 || out.program.size() < 2 || out.program.size() > 40) return std::nullopt;
    if (version == 0 && out.program.size() != 20 && out.program.size() != 32) return std::nullopt;
    return out;
}

void put_le32(Bytes& out, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}
void put_le64(Bytes& out, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}
void put_varint(Bytes& out, std::uint64_t v) {
    if (v < 0xfd) {
        out.push_back(static_cast<std::uint8_t>(v));
    } else if (v <= 0xffff) {
        out.push_back(0xfd);
        out.push_back(static_cast<std::uint8_t>(v));
        out.push_back(static_cast<std::uint8_t>(v >> 8));
    } else if (v <= 0xffffffffULL) {
        out.push_back(0xfe);
        put_le32(out, static_cast<std::uint32_t>(v));
    } else {
        out.push_back(0xff);
        put_le64(out, v);
    }
}

}  // namespace zkg::cu
