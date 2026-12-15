#pragma once

// Minimal portable TCP socket shim for the remote recovery agent.
// Blocking sockets only — the protocol is synchronous request/response.

#include <cstdint>
#include <string>

namespace byteback {
namespace remote {

using SockHandle = intptr_t;
constexpr SockHandle kInvalidSock = static_cast<SockHandle>(-1);

// Process-wide socket library init (WSAStartup on Windows). Idempotent.
bool sockInit();

// Listen on bindAddr ("127.0.0.1", "0.0.0.0", "::1", ...) at port; port 0 picks
// an ephemeral port written back to `port`. Returns kInvalidSock on failure.
SockHandle tcpListen(const std::string& bindAddr, uint16_t& port, std::string& err);

// Accept one connection. `peerOut` receives the dotted peer address (for
// auth rate limiting). Returns kInvalidSock on failure/close.
SockHandle tcpAccept(SockHandle listener, std::string& peerOut);

SockHandle tcpConnect(const std::string& host, uint16_t port, std::string& err, int timeoutMs = 8000);

// Apply blocking receive/send timeouts in milliseconds via SO_RCVTIMEO /
// SO_SNDTIMEO. A negative value leaves that direction unchanged; 0 disables
// the timeout. Returns false if the socket is invalid or setsockopt fails.
bool tcpSetTimeouts(SockHandle s, int recvMs, int sendMs);

// Exact-count IO. readExact returns false on EOF/error before len bytes.
bool readExact(SockHandle s, uint8_t* buf, size_t len);
bool writeExact(SockHandle s, const uint8_t* buf, size_t len);

// Raw partial IO for TLS BIO callbacks; <=0 on error, 0 on orderly close.
int sockRecv(SockHandle s, uint8_t* buf, size_t len);
int sockSend(SockHandle s, const uint8_t* buf, size_t len);

void closeSock(SockHandle s);
void closeListen(SockHandle s);

// Peer address of a connected socket, empty on failure.
std::string peerAddrOf(SockHandle s);

} // namespace remote
} // namespace byteback
