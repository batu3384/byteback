#include "agent/net_sock.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include <cstring>

namespace byteback {
namespace remote {

namespace {

#ifdef _WIN32
using SockLen = int;
constexpr SOCKET INVALID_SOCK = INVALID_SOCKET;
inline void closeFd(SOCKET s) { closesocket(s); }
#else
using SockLen = socklen_t;
using SOCKET = int;
constexpr SOCKET INVALID_SOCK = -1;
inline void closeFd(int s) { close(s); }
#endif

SOCKET toNative(SockHandle s) { return static_cast<SOCKET>(s); }
SockHandle fromNative(SOCKET s) { return static_cast<SockHandle>(s); }

bool fillAddr(const std::string& host, uint16_t port, sockaddr_storage& ss, SockLen& slen,
              std::string& err) {
    std::memset(&ss, 0, sizeof(ss));
    // Numeric addresses only: the agent protocol is LAN-oriented and name
    // resolution adds attack surface plus blocking latency for no benefit.
    in_addr a4{};
    if (inet_pton(AF_INET, host.c_str(), &a4) == 1) {
        sockaddr_in* sa = reinterpret_cast<sockaddr_in*>(&ss);
        sa->sin_family = AF_INET;
        sa->sin_port = htons(port);
        sa->sin_addr = a4;
        slen = static_cast<SockLen>(sizeof(sockaddr_in));
        return true;
    }
    in6_addr a6{};
    if (inet_pton(AF_INET6, host.c_str(), &a6) == 1) {
        sockaddr_in6* sa = reinterpret_cast<sockaddr_in6*>(&ss);
        sa->sin6_family = AF_INET6;
        sa->sin6_port = htons(port);
        sa->sin6_addr = a6;
        slen = static_cast<SockLen>(sizeof(sockaddr_in6));
        return true;
    }
    err = "address must be numeric IPv4/IPv6: " + host;
    return false;
}

std::string addrToString(const sockaddr_storage& ss) {
    char buf[INET6_ADDRSTRLEN] = {};
    if (ss.ss_family == AF_INET) {
        const auto* sa = reinterpret_cast<const sockaddr_in*>(&ss);
        if (inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof(buf))) return buf;
    } else if (ss.ss_family == AF_INET6) {
        const auto* sa = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (inet_ntop(AF_INET6, &sa->sin6_addr, buf, sizeof(buf))) return buf;
    }
    return {};
}

// macOS lacks MSG_NOSIGNAL; the socket option is the only SIGPIPE suppression
// there. Harmless elsewhere — Linux uses the send() flag.
inline void applyNoSigpipe(SOCKET s) {
#if defined(SO_NOSIGPIPE) && !defined(_WIN32)
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)s;
#endif
}

} // namespace

bool sockInit() {
#ifdef _WIN32
    static bool once = [] {
        WSADATA wsa{};
        return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    }();
    return once;
#else
    return true;
#endif
}

SockHandle tcpListen(const std::string& bindAddr, uint16_t& port, std::string& err) {
    if (!sockInit()) {
        err = "socket init failed";
        return kInvalidSock;
    }
    sockaddr_storage ss{};
    SockLen slen = 0;
    if (!fillAddr(bindAddr, port, ss, slen, err)) return kInvalidSock;
    SOCKET s = socket(ss.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCK) {
        err = "socket() failed";
        return kInvalidSock;
    }
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
    if (bind(s, reinterpret_cast<const sockaddr*>(&ss), slen) != 0) {
        err = "bind() failed on " + bindAddr;
        closeFd(s);
        return kInvalidSock;
    }
    if (listen(s, 4) != 0) {
        err = "listen() failed";
        closeFd(s);
        return kInvalidSock;
    }
    if (port == 0) {
        sockaddr_storage actual{};
        SockLen alen = static_cast<SockLen>(sizeof(actual));
        if (getsockname(s, reinterpret_cast<sockaddr*>(&actual), &alen) == 0) {
            if (actual.ss_family == AF_INET) {
                port = ntohs(reinterpret_cast<const sockaddr_in*>(&actual)->sin_port);
            } else if (actual.ss_family == AF_INET6) {
                port = ntohs(reinterpret_cast<const sockaddr_in6*>(&actual)->sin6_port);
            }
        }
    }
    return fromNative(s);
}

SockHandle tcpAccept(SockHandle listener, std::string& peerOut) {
    sockaddr_storage ss{};
    SockLen slen = static_cast<SockLen>(sizeof(ss));
    SOCKET c = accept(toNative(listener), reinterpret_cast<sockaddr*>(&ss), &slen);
    if (c == INVALID_SOCK) return kInvalidSock;
    applyNoSigpipe(c);
    peerOut = addrToString(ss);
    return fromNative(c);
}

SockHandle tcpConnect(const std::string& host, uint16_t port, std::string& err, int timeoutMs) {
    if (!sockInit()) {
        err = "socket init failed";
        return kInvalidSock;
    }
    sockaddr_storage ss{};
    SockLen slen = 0;
    if (!fillAddr(host, port, ss, slen, err)) return kInvalidSock;
    SOCKET s = socket(ss.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCK) {
        err = "socket() failed";
        return kInvalidSock;
    }
    applyNoSigpipe(s);
    // Non-blocking connect + poll: scan creation happens on the shell's UI
    // thread, so a dead host must fail inside seconds, not the OS retransmit
    // budget. The socket is put back to blocking mode for the TLS session.
#ifdef _WIN32
    u_long nbio = 1;
    if (ioctlsocket(s, FIONBIO, &nbio) != 0) {
        err = "ioctlsocket(FIONBIO) failed";
        closeFd(s);
        return kInvalidSock;
    }
#else
    const int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0 || fcntl(s, F_SETFL, flags | O_NONBLOCK) != 0) {
        err = "fcntl(O_NONBLOCK) failed";
        closeFd(s);
        return kInvalidSock;
    }
#endif
    int rc = connect(s, reinterpret_cast<const sockaddr*>(&ss), slen);
    if (rc != 0) {
#ifdef _WIN32
        const int ce = WSAGetLastError();
        const bool inProgress = ce == WSAEWOULDBLOCK;
#else
        const bool inProgress = errno == EINPROGRESS;
#endif
        if (!inProgress) {
            err = "connect() to " + host + " failed";
            closeFd(s);
            return kInvalidSock;
        }
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(s, &wfds);
        timeval tv{};
        tv.tv_sec = timeoutMs / 1000;
        tv.tv_usec = (timeoutMs % 1000) * 1000;
        rc = select(static_cast<int>(s) + 1, nullptr, &wfds, nullptr, &tv);
        if (rc <= 0) {
            err = rc == 0 ? "connect() to " + host + " timed out"
                          : "connect() to " + host + " failed";
            closeFd(s);
            return kInvalidSock;
        }
        int soErr = 0;
        SockLen soLen = static_cast<SockLen>(sizeof(soErr));
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &soLen) != 0 ||
            soErr != 0) {
            err = "connect() to " + host + " failed";
            closeFd(s);
            return kInvalidSock;
        }
    }
    // Back to blocking for the TLS record stream.
#ifdef _WIN32
    u_long bio = 0;
    ioctlsocket(s, FIONBIO, &bio);
#else
    fcntl(s, F_SETFL, flags & ~O_NONBLOCK);
#endif
    return fromNative(s);
}

bool readExact(SockHandle s, uint8_t* buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        const int rc = recv(toNative(s), reinterpret_cast<char*>(buf + got),
                            static_cast<int>(len - got), 0);
        if (rc <= 0) return false;
        got += static_cast<size_t>(rc);
    }
    return true;
}

// POSIX kills the process with SIGPIPE when a send hits a peer-closed socket —
// the remote agent must survive clients vanishing mid-transfer. Linux takes
// MSG_NOSIGNAL per call; macOS is covered by SO_NOSIGPIPE at creation.
#ifdef MSG_NOSIGNAL
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;
#endif

bool writeExact(SockHandle s, const uint8_t* buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        const int rc = send(toNative(s), reinterpret_cast<const char*>(buf + sent),
                            static_cast<int>(len - sent), kSendFlags);
        if (rc <= 0) return false;
        sent += static_cast<size_t>(rc);
    }
    return true;
}

int sockRecv(SockHandle s, uint8_t* buf, size_t len) {
#ifdef _WIN32
    return recv(static_cast<SOCKET>(s), reinterpret_cast<char*>(buf), static_cast<int>(len), 0);
#else
    return static_cast<int>(recv(static_cast<int>(s), buf, len, 0));
#endif
}

int sockSend(SockHandle s, const uint8_t* buf, size_t len) {
#ifdef _WIN32
    return send(static_cast<SOCKET>(s), reinterpret_cast<const char*>(buf), static_cast<int>(len), 0);
#else
    return static_cast<int>(send(static_cast<int>(s), buf, len, kSendFlags));
#endif
}

void closeSock(SockHandle s) {
    if (s == kInvalidSock) return;
#ifndef _WIN32
    // Linux: close() alone does not wake a recv()/accept() blocked in another
    // thread; shutdown() tears down the connection and forces the wakeup.
    shutdown(toNative(s), SHUT_RDWR);
#endif
    closeFd(toNative(s));
}

void closeListen(SockHandle s) {
    closeSock(s);
}

std::string peerAddrOf(SockHandle s) {
    sockaddr_storage ss{};
    SockLen slen = static_cast<SockLen>(sizeof(ss));
    if (getpeername(toNative(s), reinterpret_cast<sockaddr*>(&ss), &slen) != 0) return {};
    return addrToString(ss);
}

} // namespace remote
} // namespace byteback
