#pragma once

// Read-only remote recovery agent server. Serves block reads, drive lists and
// SMART blobs over TLS 1.3 PSK. One connection at a time — a recovery scan is
// a sequential pipeline and concurrency would only multiply disk seeks.

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "agent/net_sock.h"
#include "agent/remote_protocol.h"

namespace byteback {
namespace remote {

// Drive backend abstraction — the real one serves physical disks read-only;
// tests inject memory images.
class AgentBackend {
public:
    virtual ~AgentBackend() = default;
    virtual std::vector<DriveEntry> listDrives() = 0;
    virtual bool openReadOnly(uint32_t index, uint64_t& sizeOut, std::string& err) = 0;
    virtual bool readBlock(uint32_t index, uint64_t offset, uint32_t len,
                           std::vector<uint8_t>& out, std::string& err) = 0;
    virtual bool getSmart(uint32_t index, std::vector<uint8_t>& out, std::string& err) = 0;
};

class AgentServer {
public:
    AgentServer(AgentBackend& backend, std::vector<uint8_t> psk);
    ~AgentServer();
    AgentServer(const AgentServer&) = delete;
    AgentServer& operator=(const AgentServer&) = delete;

    // Binds bindAddr (numeric IPv4/IPv6). port 0 picks an ephemeral port,
    // written back. The accept loop starts immediately on success.
    bool start(const std::string& bindAddr, uint16_t& portInOut, std::string& err);
    void stop();
    bool running() const { return running_.load(); }

    // Telemetry for tests and the agent CLI.
    uint64_t authedSessions() const { return authedSessions_.load(); }
    uint64_t rejectedHandshakes() const { return rejectedHandshakes_.load(); }

private:
    void acceptLoop();
    void serveSession(SockHandle sock);

    AgentBackend& backend_;
    std::vector<uint8_t> psk_;
    std::atomic<bool> running_{false};
    std::atomic<bool> stopRequested_{false};
    std::atomic<uint64_t> authedSessions_{0};
    std::atomic<uint64_t> rejectedHandshakes_{0};
    SockHandle listener_ = kInvalidSock;
    // Active session socket, closed by stop() so a blocked readMessage()
    // unblocks and the accept thread can exit. Atomic because stop() runs on
    // the caller's thread while serveSession runs on the accept thread.
    std::atomic<SockHandle> activeSock_{kInvalidSock};
    std::thread acceptThread_;
};

} // namespace remote
} // namespace byteback
