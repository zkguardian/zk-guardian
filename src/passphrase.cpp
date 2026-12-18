// passphrase.cpp - see passphrase.hpp.
#include "zkg/passphrase.hpp"

#include "zkg/bip39.hpp"

#include <sodium.h>

#include <cctype>
#include <string>

namespace zkg::passphrase {
namespace {
constexpr std::string_view kTag = "zk-guardian:passphrase:v1";
}  // namespace

IdentityParams new_params() {
    ensure_sodium();
    IdentityParams p;
    randombytes_buf(p.kdf_salt.data(), p.kdf_salt.size());
    randombytes_buf(p.user_salt.data(), p.user_salt.size());
    return p;
}

std::string normalize(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    bool pending_space = false;
    for (const char ch : in) {
        const auto c = static_cast<unsigned char>(ch);
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            pending_space = !out.empty();
            continue;
        }
        if (c < 0x21 || c > 0x7E) throw PassphraseError("passphrase must be printable ASCII");
        if (pending_space) out.push_back(' ');
        pending_space = false;
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    if (out.empty()) throw PassphraseError("passphrase is empty");
    return out;
}

std::string generate(std::size_t words) {
    ensure_sodium();
    if (words == 0) throw PassphraseError("need at least one word");
    std::string out;
    for (std::size_t i = 0; i < words; ++i) {
        if (i != 0) out.push_back(' ');
        out.append(bip39::word_at(static_cast<int>(randombytes_uniform(2048))));
    }
    return out;
}

bool strong_enough(std::string_view s) {
    std::size_t words = 0;
    bool all_listed = true;
    std::size_t start = 0;
    while (start <= s.size()) {
        const std::size_t end = s.find(' ', start);
        const std::string_view w = s.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start);
        if (!w.empty()) {
            ++words;
            if (bip39::word_index(w) < 0) all_listed = false;
        }
        if (end == std::string_view::npos) break;
        start = end + 1;
    }
    // Generated passphrases only: human-made phrases are guessable offline if a
    // guardian's stored commitment ever leaks, so they are refused.
    return words >= kGeneratedWords && all_listed;
}

SecureBytes derive_attestation(std::string_view passphrase, const IdentityParams& params) {
    ensure_sodium();
    if (params.ops_limit < kMinOpsLimit || params.ops_limit > kMaxOpsLimit ||
        params.mem_limit_kib < kMinMemLimitKiB || params.mem_limit_kib > kMaxMemLimitKiB) {
        throw PassphraseError("identity KDF parameters out of bounds");
    }
    const std::string norm = normalize(passphrase);
    SecureBytes pw(kTag.size() + 1 + norm.size());
    std::copy(kTag.begin(), kTag.end(), pw.data());
    pw[kTag.size()] = 0x00;
    std::copy(norm.begin(), norm.end(), pw.data() + kTag.size() + 1);
    SecureBytes out(32);
    static_assert(kKdfSaltSize == crypto_pwhash_SALTBYTES);
    if (crypto_pwhash(out.data(), out.size(), reinterpret_cast<const char*>(pw.data()), pw.size(),
                      params.kdf_salt.data(), params.ops_limit,
                      static_cast<std::size_t>(params.mem_limit_kib) * 1024U, crypto_pwhash_ALG_ARGON2ID13) != 0) {
        sodium_memzero(const_cast<char*>(norm.data()), norm.size());
        throw PassphraseError("Argon2id failed (out of memory?)");
    }
    sodium_memzero(const_cast<char*>(norm.data()), norm.size());
    return out;
}

}  // namespace zkg::passphrase
