// secure_bytes.hpp - RAII container for secret byte material.
//
// Guarantees:
//   * Fixed-size heap allocation (never reallocates, so no stale copies are
//     left behind the way std::vector growth can leave them).
//   * Contents are wiped with sodium_memzero on destruction, on assignment
//     over existing contents, and in moved-from objects.
//   * Best-effort sodium_mlock to keep pages out of swap (failure is
//     tolerated: some platforms cap locked memory for unprivileged users).
//   * Never printed: there is deliberately no operator<< or to_string.
#pragma once

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>

namespace zkg {

// Initializes libsodium exactly once. Safe to call from any thread.
inline void ensure_sodium() {
    static const int rc = sodium_init();  // thread-safe static init
    if (rc < 0) {
        throw std::runtime_error("libsodium initialization failed");
    }
}

using Bytes32 = std::array<std::uint8_t, 32>;

class SecureBytes {
public:
    SecureBytes() noexcept = default;

    explicit SecureBytes(std::size_t size) { allocate(size); }

    SecureBytes(std::span<const std::uint8_t> src) {  // NOLINT: implicit is convenient
        allocate(src.size());
        if (size_ != 0) std::copy(src.begin(), src.end(), data_);
    }

    SecureBytes(const SecureBytes& other) : SecureBytes(other.view()) {}

    SecureBytes(SecureBytes&& other) noexcept
        : data_(std::exchange(other.data_, nullptr)),
          size_(std::exchange(other.size_, 0)),
          locked_(std::exchange(other.locked_, false)) {}

    SecureBytes& operator=(const SecureBytes& other) {
        if (this != &other) {
            SecureBytes tmp(other);
            swap(tmp);  // old contents are wiped when tmp is destroyed
        }
        return *this;
    }

    SecureBytes& operator=(SecureBytes&& other) noexcept {
        if (this != &other) {
            release();
            data_ = std::exchange(other.data_, nullptr);
            size_ = std::exchange(other.size_, 0);
            locked_ = std::exchange(other.locked_, false);
        }
        return *this;
    }

    ~SecureBytes() { release(); }

    void swap(SecureBytes& other) noexcept {
        std::swap(data_, other.data_);
        std::swap(size_, other.size_);
        std::swap(locked_, other.locked_);
    }

    [[nodiscard]] std::uint8_t* data() noexcept { return data_; }
    [[nodiscard]] const std::uint8_t* data() const noexcept { return data_; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0; }

    [[nodiscard]] std::span<std::uint8_t> span() noexcept { return {data_, size_}; }
    [[nodiscard]] std::span<const std::uint8_t> view() const noexcept { return {data_, size_}; }

    std::uint8_t& operator[](std::size_t i) {
        if (i >= size_) throw std::out_of_range("SecureBytes index out of range");
        return data_[i];
    }
    const std::uint8_t& operator[](std::size_t i) const {
        if (i >= size_) throw std::out_of_range("SecureBytes index out of range");
        return data_[i];
    }

    // Overwrites contents with zeros but keeps the allocation.
    void wipe() noexcept {
        if (data_ != nullptr && size_ != 0) sodium_memzero(data_, size_);
    }

    // Constant-time check that every byte is zero (used by tests/self-checks).
    [[nodiscard]] bool is_all_zero() const noexcept {
        if (size_ == 0) return true;
        return sodium_is_zero(data_, size_) == 1;
    }

    // Constant-time equality.
    [[nodiscard]] bool ct_equals(std::span<const std::uint8_t> other) const noexcept {
        if (other.size() != size_) return false;
        if (size_ == 0) return true;
        return sodium_memcmp(data_, other.data(), size_) == 0;
    }

    static SecureBytes random(std::size_t size) {
        ensure_sodium();
        SecureBytes out(size);
        if (size != 0) randombytes_buf(out.data_, size);
        return out;
    }

private:
    void allocate(std::size_t size) {
        ensure_sodium();
        if (size == 0) return;
        data_ = new std::uint8_t[size];
        size_ = size;
        sodium_memzero(data_, size_);
        locked_ = (sodium_mlock(data_, size_) == 0);
    }

    void release() noexcept {
        if (data_ != nullptr) {
            if (locked_) {
                sodium_munlock(data_, size_);  // munlock also zeroes
            }
            sodium_memzero(data_, size_);
            delete[] data_;
        }
        data_ = nullptr;
        size_ = 0;
        locked_ = false;
    }

    std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
    bool locked_ = false;
};

// Hex encoding for PUBLIC data only (ids, public keys, ciphertexts, txids).
// Never pass SecureBytes contents to this function.
inline std::string to_hex(std::span<const std::uint8_t> bytes) {
    ensure_sodium();
    std::string out(bytes.size() * 2 + 1, '\0');
    sodium_bin2hex(out.data(), out.size(), bytes.data(), bytes.size());
    out.pop_back();  // drop the trailing NUL
    return out;
}

}  // namespace zkg
