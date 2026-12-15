#pragma once

// Read-only remote recovery agent server. Serves block reads, drive lists and
// SMART blobs over TLS 1.3 PSK across a bounded pool of concurrent sessions so
// one silent or long-running client cannot starve probes or other connections.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "agent/net_sock.h"
#include "agent/remote_protocol.h"

namespace byteback {
namespace remote {

// Bounded sliding-window auth throttler: each peer may fail at most
// kMaxFailuresPerMinute handshakes per minute. Peer tracking is capped at
// kMaxPeers with oldest-entry eviction so address-flooding cannot OOM the agent.
class AuthThrottle {
public:
    static constexpr size_t kMaxPeers = 4096;
    static constexpr size_t kMaxFailuresPerMinute = 5;

    bool allow(const std::string& peer);
    void noteFailure(const std::string& peer);
    size_t trackedPeerCount() const;

private:
    struct PeerEntry {
        std::deque<std::chrono::steady_clock::time_point> times;
        std::list<std::string>::iterator orderIt;
    };

    mutable std::mutex mutex_;
    std::list<std::string> order_;
    std::unordered_map<std::string, PeerEntry> failures_;
};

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
    static constexpr size_t kMaxConcurrentSessions = 8;
    static constexpr int kDefaultHandshakeTimeoutMs = 5000;
    static constexpr int kDefaultIoTimeoutMs = 15000;

    AgentServer(AgentBackend& backend, std::vector<uint8_t> psk);
    ~AgentServer();
    AgentServer(const AgentServer&) = delete;
    AgentServer& operator=(const AgentServer&) = delete;

    // Binds bindAddr (numeric IPv4/IPv6). port 0 picks an ephemeral port,
    // written back. The accept loop starts immediately on success.
    bool start(const std::string& bindAddr, uint16_t& portInOut, std::string& err);
    void stop();
    bool running() const { return running_.load(); }

    // Configure per-session handshake and RPC socket timeouts in milliseconds.
    void setSessionTimeouts(int handshakeMs, int ioMs);

    // Telemetry for tests and the agent CLI.
    uint64_t authedSessions() const { return authedSessions_.load(); }
    uint64_t rejectedHandshakes() const { return rejectedHandshakes_.load(); }
    uint64_t throttledConnections() const { return throttledConnections_.load(); }

private:
    struct Session {
        std::atomic<SockHandle> sock{kInvalidSock};
        std::atomic<bool> done{false};
        std::thread thread;
    };

    void acceptLoop();
    void reapFinishedSessions();
    void serveSession(Session* session, std::string peer);

    AgentBackend& backend_;
    std::vector<uint8_t> psk_;
    std::atomic<bool> running_{false};
    std::atomic<bool> stopRequested_{false};
    std::atomic<uint64_t> authedSessions_{0};
    std::atomic<uint64_t> rejectedHandshakes_{0};
    std::atomic<uint64_t> throttledConnections_{0};
    std::atomic<int> handshakeTimeoutMs_{kDefaultHandshakeTimeoutMs};
    std::atomic<int> ioTimeoutMs_{kDefaultIoTimeoutMs};
    std::atomic<SockHandle> listener_{kInvalidSock};
    std::mutex sessionsMutex_;
    std::vector<std::unique_ptr<Session>> sessions_;
    std::mutex backendMutex_;
    AuthThrottle throttle_;
    std::thread acceptThread_;
};

} // namespace remote
} // namespace byteback
