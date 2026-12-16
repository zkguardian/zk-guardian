// net_util.hpp - private, minimal cross-platform blocking TCP helpers
// (POSIX sockets / Winsock2). Loopback use only in this prototype.
#pragma once

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace zkg::net {

#ifdef _WIN32
using socket_t = SOCKET;
inline constexpr socket_t kInvalidSocket = INVALID_SOCKET;
#else
using socket_t = int;
inline constexpr socket_t kInvalidSocket = -1;
#endif

class NetError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

inline void ensure_net() {
#ifdef _WIN32
    struct WsaInit {
        WsaInit() {
            WSADATA data{};
            if (WSAStartup(MAKEWORD(2, 2), &data) != 0) throw NetError("WSAStartup failed");
        }
        ~WsaInit() { WSACleanup(); }
    };
    static WsaInit init;
#endif
}

inline void close_socket(socket_t s) noexcept {
    if (s == kInvalidSocket) return;
#ifdef _WIN32
    closesocket(s);
#else
    ::close(s);
#endif
}

// RAII owner for a socket handle.
class Socket {
public:
    Socket() noexcept = default;
    explicit Socket(socket_t s) noexcept : s_(s) {}
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& o) noexcept : s_(o.s_) { o.s_ = kInvalidSocket; }
    Socket& operator=(Socket&& o) noexcept {
        if (this != &o) {
            close_socket(s_);
            s_ = o.s_;
            o.s_ = kInvalidSocket;
        }
        return *this;
    }
    ~Socket() { close_socket(s_); }
    [[nodiscard]] socket_t get() const noexcept { return s_; }
    [[nodiscard]] bool valid() const noexcept { return s_ != kInvalidSocket; }
    // Gives up ownership without closing.
    [[nodiscard]] socket_t release() noexcept {
        const socket_t s = s_;
        s_ = kInvalidSocket;
        return s;
    }

private:
    socket_t s_ = kInvalidSocket;
};

inline void set_io_timeouts(socket_t s, int timeout_ms) {
#ifdef _WIN32
    const DWORD tv = static_cast<DWORD>(timeout_ms);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof tv);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof tv);
#else
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = static_cast<decltype(tv.tv_usec)>((timeout_ms % 1000) * 1000);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
#endif
#ifdef SO_NOSIGPIPE  // macOS / BSD
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
}

inline void send_all(socket_t s, std::span<const std::uint8_t> data) {
#ifdef MSG_NOSIGNAL
    constexpr int kFlags = MSG_NOSIGNAL;  // Linux: no SIGPIPE on closed peer
#else
    constexpr int kFlags = 0;
#endif
    std::size_t sent = 0;
    while (sent < data.size()) {
        const auto chunk = static_cast<int>(std::min<std::size_t>(data.size() - sent, 1U << 20));
        const auto n = ::send(s, reinterpret_cast<const char*>(data.data() + sent), chunk, kFlags);
        if (n <= 0) throw NetError("send failed");
        sent += static_cast<std::size_t>(n);
    }
}

// Reads exactly out.size() bytes or throws (timeout, reset, or EOF).
inline void recv_exact(socket_t s, std::span<std::uint8_t> out) {
    std::size_t got = 0;
    while (got < out.size()) {
        const auto chunk = static_cast<int>(std::min<std::size_t>(out.size() - got, 1U << 20));
        const auto n = ::recv(s, reinterpret_cast<char*>(out.data() + got), chunk, 0);
        if (n <= 0) throw NetError("recv failed or connection closed");
        got += static_cast<std::size_t>(n);
    }
}

// Reads until EOF, refusing to buffer more than max_bytes.
inline std::vector<std::uint8_t> recv_until_close(socket_t s, std::size_t max_bytes) {
    std::vector<std::uint8_t> out;
    std::uint8_t buf[4096];
    for (;;) {
        const auto n = ::recv(s, reinterpret_cast<char*>(buf), static_cast<int>(sizeof buf), 0);
        if (n == 0) break;
        if (n < 0) throw NetError("recv failed");
        if (out.size() + static_cast<std::size_t>(n) > max_bytes) throw NetError("response too large");
        out.insert(out.end(), buf, buf + n);
    }
    return out;
}

// Connects to an IPv4 address (dotted quad) and port.
inline Socket connect_ipv4(const std::string& host, std::uint16_t port, int timeout_ms) {
    ensure_net();
    Socket sock(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (!sock.valid()) throw NetError("socket() failed");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) throw NetError("bad IPv4 address");
    set_io_timeouts(sock.get(), timeout_ms);
    if (::connect(sock.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof addr) != 0) {
        throw NetError("connect() failed to " + host + ":" + std::to_string(port));
    }
    int one = 1;
    setsockopt(sock.get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof one);
    return sock;
}

}  // namespace zkg::net
