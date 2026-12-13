#include "agent/agent_server.h"
#include "agent/net_sock.h"
#include "agent/tls_channel.h"

#include <chrono>
#include <cstring>
#include <deque>
#include <mutex>
#include <unordered_map>

namespace byteback {
namespace remote {

namespace {

void writeError(TlsChannel& ch, uint8_t code, const std::string& msg) {
    std::vector<uint8_t> payload;
    payload.push_back(code);
    payload.insert(payload.end(), msg.begin(), msg.end());
    ch.writeMessage(kOpError, payload);
}

// Crude sliding-window auth throttler: a peer may fail at most 5 handshakes
// per minute. Plenty for a mistyped token, useless for brute force.
class AuthThrottle {
public:
    bool allow(const std::string& peer) {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = std::chrono::steady_clock::now();
        auto& q = failures_[peer];
        while (!q.empty() && now - q.front() > std::chrono::minutes(1)) q.pop_front();
        return q.size() < 5;
    }
    void noteFailure(const std::string& peer) {
        std::lock_guard<std::mutex> lock(mutex_);
        failures_[peer].push_back(std::chrono::steady_clock::now());
    }

private:
    std::mutex mutex_;
    std::unordered_map<std::string, std::deque<std::chrono::steady_clock::time_point>> failures_;
};

AuthThrottle& throttle() {
    static AuthThrottle t;
    return t;
}

} // namespace

AgentServer::AgentServer(AgentBackend& backend, std::vector<uint8_t> psk)
    : backend_(backend), psk_(std::move(psk)) {}

AgentServer::~AgentServer() {
    stop();
}

bool AgentServer::start(const std::string& bindAddr, uint16_t& portInOut, std::string& err) {
    if (running_.load()) {
        err = "agent server already running";
        return false;
    }
    listener_ = tcpListen(bindAddr, portInOut, err);
    if (listener_ == kInvalidSock) return false;
    stopRequested_ = false;
    running_ = true;
    acceptThread_ = std::thread(&AgentServer::acceptLoop, this);
    return true;
}

void AgentServer::stop() {
    stopRequested_ = true;
    if (listener_ != kInvalidSock) {
        // Closing the listener unblocks accept() on every supported platform.
        closeListen(listener_);
        listener_ = kInvalidSock;
    }
    // Exactly one of stop() and serveSession() wins the exchange and closes
    // the active session socket — no double close.
    const SockHandle active = activeSock_.exchange(kInvalidSock);
    if (active != kInvalidSock) closeSock(active);
    if (acceptThread_.joinable()) acceptThread_.join();
    running_ = false;
}

void AgentServer::acceptLoop() {
    while (!stopRequested_.load()) {
        std::string peer;
        const SockHandle sock = tcpAccept(listener_, peer);
        if (sock == kInvalidSock) {
            if (stopRequested_.load()) break;
            continue;
        }
        if (!throttle().allow(peer)) {
            closeSock(sock);
            continue;
        }
        serveSession(sock);
    }
}

void AgentServer::serveSession(SockHandle sock) {
    std::string tlsErr;
    auto ch = TlsChannel::serverHandshake(sock, psk_, tlsErr);
    if (!ch) {
        throttle().noteFailure(peerAddrOf(sock));
        rejectedHandshakes_++;
        closeSock(sock);
        return;
    }
    authedSessions_++;
    activeSock_ = sock;
    while (!stopRequested_.load()) {
        uint8_t opcode = 0;
        std::vector<uint8_t> payload;
        if (!ch->readMessage(opcode, payload)) break;
        Cursor cur{payload.data(), payload.size(), 0};
        if (opcode == kOpListDrives) {
            std::vector<uint8_t> resp;
            encodeDriveList(resp, backend_.listDrives());
            if (!ch->writeMessage(kOpListDrives, resp)) break;
        } else if (opcode == kOpOpenReadOnly) {
            uint32_t index = 0;
            uint64_t size = 0;
            std::string err;
            if (!cur.u32(index)) {
                writeError(*ch, 1, "malformed OPEN_READONLY");
            } else if (!backend_.openReadOnly(index, size, err)) {
                writeError(*ch, 2, err.empty() ? "open failed" : err);
            } else {
                std::vector<uint8_t> resp;
                putBe64(resp, size);
                if (!ch->writeMessage(kOpOpenReadOnly, resp)) break;
            }
        } else if (opcode == kOpReadBlock) {
            uint32_t index = 0;
            uint64_t offset = 0;
            uint32_t len = 0;
            std::vector<uint8_t> data;
            std::string err;
            if (!cur.u32(index) || !cur.u64(offset) || !cur.u32(len)) {
                writeError(*ch, 1, "malformed READ_BLOCK");
            } else if (len == 0 || len > kMaxReadBlockBytes) {
                writeError(*ch, 3, "read length out of range");
            } else if (!backend_.readBlock(index, offset, len, data, err)) {
                writeError(*ch, 3, err.empty() ? "read failed" : err);
            } else {
                if (!ch->writeMessage(kOpReadBlock, data)) break;
            }
        } else if (opcode == kOpGetSmart) {
            uint32_t index = 0;
            std::vector<uint8_t> blob;
            std::string err;
            if (!cur.u32(index)) {
                writeError(*ch, 1, "malformed GET_SMART");
            } else if (!backend_.getSmart(index, blob, err)) {
                writeError(*ch, 4, err.empty() ? "smart query failed" : err);
            } else {
                std::vector<uint8_t> resp;
                putBe16(resp, static_cast<uint16_t>(blob.size()));
                resp.insert(resp.end(), blob.begin(), blob.end());
                if (!ch->writeMessage(kOpGetSmart, resp)) break;
            }
        } else {
            writeError(*ch, 0, "unknown opcode");
        }
    }
    ch->shutdown();
    if (activeSock_.exchange(kInvalidSock) != kInvalidSock) {
        closeSock(sock);
    }
}

} // namespace remote
} // namespace byteback
