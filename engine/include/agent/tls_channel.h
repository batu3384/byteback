#pragma once

// TLS 1.3 PSK channel over a connected TCP socket, shared by the agent
// (server) and the remote source (client). Wraps mbedTLS; the version floor
// is pinned to TLS 1.3 in both directions.

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "agent/net_sock.h"

namespace byteback {
namespace remote {

class TlsChannel {
public:
    ~TlsChannel();
    TlsChannel(const TlsChannel&) = delete;
    TlsChannel& operator=(const TlsChannel&) = delete;

    // Server side: perform the TLS 1.3 handshake on an accepted socket using
    // the agent's PSK. Returns nullptr on handshake failure (auth failure,
    // wrong token, protocol mismatch).
    static std::unique_ptr<TlsChannel> serverHandshake(SockHandle sock,
                                                       const std::vector<uint8_t>& psk,
                                                       std::string& err);

    // Client side: connect handshake with the pairing token as PSK.
    static std::unique_ptr<TlsChannel> clientHandshake(SockHandle sock,
                                                       const std::vector<uint8_t>& psk,
                                                       std::string& err);

    bool readExact(uint8_t* buf, size_t len);
    bool writeExact(const uint8_t* buf, size_t len);

    // Framed message IO (remote_protocol.h framing).
    bool readMessage(uint8_t& opcode, std::vector<uint8_t>& payload);
    bool writeMessage(uint8_t opcode, const std::vector<uint8_t>& payload);

    void shutdown();

private:
    TlsChannel() = default;
    struct Impl;
    std::unique_ptr<Impl> impl_;
    static std::unique_ptr<TlsChannel> handshakeImpl(SockHandle sock,
                                                     const std::vector<uint8_t>& psk,
                                                     bool server, std::string& err);
};

// Decode the user-facing pairing token text (hex, case-insensitive, spaces
// and dashes ignored) into PSK bytes. Requires at least 128 bits (32 hex chars).
// Returns false on malformed or too-short input.
bool decodePairingToken(const std::string& text, std::vector<uint8_t>& pskOut);

// Generate a fresh random pairing token: raw PSK bytes + printable hex text.
bool generatePairingToken(std::vector<uint8_t>& pskOut, std::string& textOut);

} // namespace remote
} // namespace byteback
