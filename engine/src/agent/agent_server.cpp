#include "agent/agent_server.h"
#include "agent/net_sock.h"
#include "agent/tls_channel.h"

#include <cstring>
#include <iterator>

namespace byteback {
namespace remote {

namespace {

const std::string& normalizePeerKey(const std::string& peer) {
    static const std::string kUnknownPeer = "<unknown>";
    return peer.empty() ? kUnknownPeer : peer;
}

void writeError(TlsChannel& ch, uint8_t code, const std::string& msg) {
    std::vector<uint8_t> payload;
    payload.reserve(1u + msg.size());
    payload.push_back(code);
    payload.insert(payload.end(), msg.begin(), msg.end());
    ch.writeMessage(kOpError, payload);
}

} // namespace

bool AuthThrottle::allow(const std::string& peer) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string& key = normalizePeerKey(peer);
    auto it = failures_.find(key);
    if (it == failures_.end()) return true;
    const auto now = std::chrono::steady_clock::now();
    auto& q = it->second.times;
    while (!q.empty() && now - q.front() > std::chrono::minutes(1)) {
        q.pop_front();
    }
    if (q.empty()) {
        order_.erase(it->second.orderIt);
        failures_.erase(it);
        return true;
    }
    return q.size() < kMaxFailuresPerMinute;
}

void AuthThrottle::noteFailure(const std::string& peer) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string& key = normalizePeerKey(peer);
    const auto now = std::chrono::steady_clock::now();
    auto it = failures_.find(key);
    if (it != failures_.end()) {
        auto& q = it->second.times;
        while (!q.empty() && now - q.front() > std::chrono::minutes(1)) {
            q.pop_front();
        }
        if (q.size() >= kMaxFailuresPerMinute) {
            q.pop_front();
        }
        q.push_back(now);
        order_.splice(order_.end(), order_, it->second.orderIt);
        return;
    }
    while (failures_.size() >= kMaxPeers && !order_.empty()) {
        const std::string& oldest = order_.front();
        failures_.erase(oldest);
        order_.pop_front();
    }
    order_.push_back(key);
    PeerEntry entry;
    entry.times.push_back(now);
    entry.orderIt = std::prev(order_.end());
    failures_.emplace(key, std::move(entry));
}

size_t AuthThrottle::trackedPeerCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return failures_.size();
}

AgentServer::AgentServer(AgentBackend& backend, std::vector<uint8_t> psk)
    : backend_(backend), psk_(std::move(psk)) {}

AgentServer::~AgentServer() {
    stop();
}

void AgentServer::setSessionTimeouts(int handshakeMs, int ioMs) {
    if (handshakeMs > 0) handshakeTimeoutMs_.store(handshakeMs);
    if (ioMs > 0) ioTimeoutMs_.store(ioMs);
}

bool AgentServer::start(const std::string& bindAddr, uint16_t& portInOut, std::string& err) {
    if (running_.load()) {
        err = "agent server already running";
        return false;
    }
    const SockHandle sock = tcpListen(bindAddr, portInOut, err);
    if (sock == kInvalidSock) return false;
    listener_.store(sock);
    stopRequested_.store(false);
    running_.store(true);
    acceptThread_ = std::thread(&AgentServer::acceptLoop, this);
    return true;
}

void AgentServer::stop() {
    stopRequested_.store(true);
    const SockHandle l = listener_.exchange(kInvalidSock);
    if (l != kInvalidSock) {
        // Closing the listener unblocks accept() on every supported platform.
        closeListen(l);
    }
    // Wake any currently blocked session workers immediately so shutdown does
    // not wait for socket timeouts.
    {
        std::lock_guard<std::mutex> lock(sessionsMutex_);
        for (auto& s : sessions_) {
            const SockHandle sh = s->sock.exchange(kInvalidSock);
            if (sh != kInvalidSock) closeSock(sh);
        }
    }
    if (acceptThread_.joinable()) acceptThread_.join();

    // acceptThread_ has exited, so no new sessions can be added. Close any
    // session spawned in the window before acceptThread_ exited and join all.
    std::vector<std::unique_ptr<Session>> remaining;
    {
        std::lock_guard<std::mutex> lock(sessionsMutex_);
        remaining.swap(sessions_);
    }
    for (auto& s : remaining) {
        const SockHandle sh = s->sock.exchange(kInvalidSock);
        if (sh != kInvalidSock) closeSock(sh);
    }
    for (auto& s : remaining) {
        if (s->thread.joinable()) s->thread.join();
    }
    running_.store(false);
}

void AgentServer::reapFinishedSessions() {
    std::vector<std::unique_ptr<Session>> finished;
    {
        std::lock_guard<std::mutex> lock(sessionsMutex_);
        auto it = sessions_.begin();
        while (it != sessions_.end()) {
            if ((*it)->done.load(std::memory_order_acquire)) {
                finished.push_back(std::move(*it));
                it = sessions_.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (auto& s : finished) {
        if (s->thread.joinable()) s->thread.join();
    }
}

void AgentServer::acceptLoop() {
    while (!stopRequested_.load()) {
        const SockHandle l = listener_.load();
        if (l == kInvalidSock) break;
        std::string peer;
        const SockHandle sock = tcpAccept(l, peer);
        if (sock == kInvalidSock) {
            if (stopRequested_.load() || listener_.load() == kInvalidSock) break;
            continue;
        }
        if (!throttle_.allow(peer)) {
            throttledConnections_++;
            closeSock(sock);
            continue;
        }
        reapFinishedSessions();
        bool accepted = false;
        {
            std::lock_guard<std::mutex> lock(sessionsMutex_);
            if (!stopRequested_.load() && sessions_.size() < kMaxConcurrentSessions) {
                auto sess = std::make_unique<Session>();
                sess->sock.store(sock);
                Session* rawSess = sess.get();
                try {
                    sess->thread =
                        std::thread(&AgentServer::serveSession, this, rawSess, std::move(peer));
                    sessions_.push_back(std::move(sess));
                    accepted = true;
                } catch (...) {
                    accepted = false;
                }
            }
        }
        if (!accepted) {
            closeSock(sock);
        }
    }
}

void AgentServer::serveSession(Session* session, std::string peer) {
    struct DoneGuard {
        Session* s;
        ~DoneGuard() {
            const SockHandle sh = s->sock.exchange(kInvalidSock);
            if (sh != kInvalidSock) closeSock(sh);
            s->done.store(true, std::memory_order_release);
        }
    } guard{session};

    const SockHandle sock = session->sock.load();
    if (sock == kInvalidSock || stopRequested_.load()) {
        return;
    }

    const int hsMs = handshakeTimeoutMs_.load();
    tcpSetTimeouts(sock, hsMs, hsMs);

    std::string tlsErr;
    auto ch = TlsChannel::serverHandshake(sock, psk_, tlsErr);
    if (!ch) {
        // Use the peer address captured at tcpAccept() so a disconnect/RST
        // during handshake cannot bypass throttling via empty getpeername().
        throttle_.noteFailure(peer);
        rejectedHandshakes_++;
        return;
    }

    const int ioMs = ioTimeoutMs_.load();
    tcpSetTimeouts(sock, ioMs, ioMs);
    authedSessions_++;

    while (!stopRequested_.load()) {
        uint8_t opcode = 0;
        std::vector<uint8_t> payload;
        if (!ch->readMessage(opcode, payload)) break;
        Cursor cur{payload.data(), payload.size(), 0};
        if (opcode == kOpListDrives) {
            std::vector<DriveEntry> drives;
            {
                std::lock_guard<std::mutex> lock(backendMutex_);
                drives = backend_.listDrives();
            }
            std::vector<uint8_t> resp;
            encodeDriveList(resp, drives);
            if (resp.size() + 1u > kMaxMessageBytes) {
                writeError(*ch, 4, "drive list too large");
            } else if (!ch->writeMessage(kOpListDrives, resp)) {
                break;
            }
        } else if (opcode == kOpOpenReadOnly) {
            uint32_t index = 0;
            uint64_t size = 0;
            std::string err;
            if (!cur.u32(index)) {
                writeError(*ch, 1, "malformed OPEN_READONLY");
            } else {
                bool ok = false;
                {
                    std::lock_guard<std::mutex> lock(backendMutex_);
                    ok = backend_.openReadOnly(index, size, err);
                }
                if (!ok) {
                    writeError(*ch, 2, err.empty() ? "open failed" : err);
                } else {
                    std::vector<uint8_t> resp;
                    putBe64(resp, size);
                    if (!ch->writeMessage(kOpOpenReadOnly, resp)) break;
                }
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
            } else {
                bool ok = false;
                {
                    std::lock_guard<std::mutex> lock(backendMutex_);
                    ok = backend_.readBlock(index, offset, len, data, err);
                }
                if (!ok) {
                    writeError(*ch, 3, err.empty() ? "read failed" : err);
                } else if (data.size() != static_cast<size_t>(len) ||
                           data.size() > kMaxReadBlockBytes) {
                    writeError(*ch, 3, "read size mismatch");
                } else {
                    if (!ch->writeMessage(kOpReadBlock, data)) break;
                }
            }
        } else if (opcode == kOpGetSmart) {
            uint32_t index = 0;
            std::vector<uint8_t> blob;
            std::string err;
            if (!cur.u32(index)) {
                writeError(*ch, 1, "malformed GET_SMART");
            } else {
                bool ok = false;
                {
                    std::lock_guard<std::mutex> lock(backendMutex_);
                    ok = backend_.getSmart(index, blob, err);
                }
                if (!ok) {
                    writeError(*ch, 4, err.empty() ? "smart query failed" : err);
                } else if (blob.size() > 0xFFFFu ||
                           blob.size() + 3u > static_cast<size_t>(kMaxMessageBytes)) {
                    writeError(*ch, 4, "smart payload too large");
                } else {
                    std::vector<uint8_t> resp;
                    resp.reserve(2u + blob.size());
                    putBe16(resp, static_cast<uint16_t>(blob.size()));
                    resp.insert(resp.end(), blob.begin(), blob.end());
                    if (!ch->writeMessage(kOpGetSmart, resp)) break;
                }
            }
        } else {
            writeError(*ch, 0, "unknown opcode");
        }
    }
    if (session->sock.load() != kInvalidSock) {
        ch->shutdown();
    }
}

} // namespace remote
} // namespace byteback
