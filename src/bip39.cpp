#include "zkg/bip39.hpp"

#include "zkg/crypto_util.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <string>

namespace zkg::bip39 {

namespace {

constexpr std::array<const char*, 2048> kWords = {
#include "bip39_english.inc"
};

constexpr std::size_t kWordCount = 24;

}  // namespace

std::string_view word_at(int index) {
    if (index < 0 || index >= static_cast<int>(kWords.size())) throw Bip39Error("word index out of range");
    return kWords[static_cast<std::size_t>(index)];
}

int word_index(std::string_view word) {
    // The list is sorted, so binary search.
    const auto it = std::lower_bound(kWords.begin(), kWords.end(), word,
                                     [](const char* a, std::string_view b) { return std::string_view(a) < b; });
    if (it == kWords.end() || std::string_view(*it) != word) return -1;
    return static_cast<int>(it - kWords.begin());
}

SecureBytes entropy_to_mnemonic(std::span<const std::uint8_t> entropy32) {
    if (entropy32.size() != 32) throw Bip39Error("entropy must be 32 bytes (24 words)");
    const Bytes32 h = cu::sha256(entropy32);
    // 256 bits of entropy + 8 checksum bits = 264 bits = 24 x 11 bits.
    SecureBytes bits(33);
    std::memcpy(bits.data(), entropy32.data(), 32);
    bits[32] = h[0];

    std::size_t total = 0;
    std::array<std::uint16_t, kWordCount> idx{};
    for (std::size_t w = 0; w < kWordCount; ++w) {
        std::uint16_t v = 0;
        for (std::size_t b = 0; b < 11; ++b) {
            const std::size_t bit = w * 11 + b;
            v = static_cast<std::uint16_t>((v << 1) | ((bits[bit / 8] >> (7 - bit % 8)) & 1U));
        }
        idx[w] = v;
        total += std::strlen(kWords[v]) + (w == 0 ? 0 : 1);
    }
    SecureBytes out(total);
    std::size_t pos = 0;
    for (std::size_t w = 0; w < kWordCount; ++w) {
        if (w != 0) out[pos++] = ' ';
        const char* word = kWords[idx[w]];
        const std::size_t n = std::strlen(word);
        std::memcpy(out.data() + pos, word, n);
        pos += n;
    }
    sodium_memzero(idx.data(), sizeof idx);
    return out;
}

SecureBytes mnemonic_to_entropy(std::span<const std::uint8_t> mnemonic_utf8) {
    const std::string_view text(reinterpret_cast<const char*>(mnemonic_utf8.data()), mnemonic_utf8.size());
    SecureBytes bits(33);
    std::size_t count = 0;
    std::size_t start = 0;
    while (start <= text.size()) {
        std::size_t end = text.find(' ', start);
        if (end == std::string_view::npos) end = text.size();
        const std::string_view word = text.substr(start, end - start);
        if (word.empty()) throw Bip39Error("mnemonic has empty word or extra spaces");
        if (count == kWordCount) throw Bip39Error("mnemonic must have exactly 24 words");
        const int v = word_index(word);
        if (v < 0) throw Bip39Error("unknown word in mnemonic");
        for (std::size_t b = 0; b < 11; ++b) {
            const std::size_t bit = count * 11 + b;
            if ((static_cast<unsigned>(v) >> (10 - b)) & 1U) {
                bits[bit / 8] = static_cast<std::uint8_t>(bits[bit / 8] | (1U << (7 - bit % 8)));
            }
        }
        ++count;
        start = end + 1;
        if (end == text.size()) break;
    }
    if (count != kWordCount) throw Bip39Error("mnemonic must have exactly 24 words");
    SecureBytes entropy(bits.view().first(32));
    const Bytes32 h = cu::sha256(entropy.view());
    if (h[0] != bits[32]) throw Bip39Error("mnemonic checksum mismatch");
    return entropy;
}

SecureBytes mnemonic_to_seed(std::span<const std::uint8_t> mnemonic_utf8, std::string_view passphrase) {
    std::string salt = "mnemonic";
    salt.append(passphrase);
    SecureBytes seed(64);
    cu::pbkdf2_hmac_sha512(mnemonic_utf8, cu::as_bytes(salt), 2048, seed.span());
    sodium_memzero(salt.data(), salt.size());
    return seed;
}

SecureBytes entropy_to_seed(std::span<const std::uint8_t> entropy32, std::string_view passphrase) {
    const SecureBytes words = entropy_to_mnemonic(entropy32);
    return mnemonic_to_seed(words.view(), passphrase);
}

}  // namespace zkg::bip39
