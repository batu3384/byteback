#include "io/remote_source.h"
#include "byteback_io.h"

#include "agent/net_sock.h"
#include "agent/tls_channel.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <list>
#include <mutex>
#include <unordered_map>

namespace byteback {

namespace {

constexpr size_t kBlockBytes = 1u << 20; // 1 MiB cache blocks
constexpr size_t kBlockCacheCount = 8;

// One synchronous TLS connection to the agent. Not thread-safe on its own —
// callers serialize through the source's mutex.
class RemoteConn {
public:
    ~RemoteConn() { drop(); }

    bool connect(const std::string& host, uint16_t port, const std::vector<uint8_t>& psk,
                 std::string& err) {
        drop();
        sock_ = remote::tcpConnect(host, port, err);
        if (sock_ == remote::kInvalidSock) return false;
        remote::tcpSetTimeouts(sock_, 5000, 5000);
        ch_ = remote::TlsChannel::clientHandshake(sock_, psk, err);
        if (!ch_) {
            remote::closeSock(sock_);
            sock_ = remote::kInvalidSock;
            return false;
        }
        remote::tcpSetTimeouts(sock_, 15000, 15000);
        return true;
    }

    void drop() {
        ch_.reset();
        if (sock_ != remote::kInvalidSock) {
            remote::closeSock(sock_);
            sock_ = remote::kInvalidSock;
        }
    }

    // Round-trip one request. False on transport failure or protocol error;
    // agent error replies set `errOut` and return false.
    bool rpc(uint8_t opcode, const std::vector<uint8_t>& req, std::vector<uint8_t>& resp,
             std::string& errOut) {
        if (!ch_) return false;
        if (!ch_->writeMessage(opcode, req)) return false;
        uint8_t rop = 0;
        if (!ch_->readMessage(rop, resp)) return false;
        if (rop == remote::kOpError) {
            remote::Cursor cur{resp.data(), resp.size(), 0};
            uint8_t code = 0;
            std::string msg;
            cur.u8(code);
            cur.str(resp.size() > 0 ? resp.size() - 1 : 0, msg);
            errOut = msg.empty() ? "remote agent error" : msg;
            return false;
        }
        if (rop != opcode) {
            errOut = "remote agent protocol mismatch";
            return false;
        }
        return true;
    }

    bool connected() const { return ch_ != nullptr; }

private:
    remote::SockHandle sock_ = remote::kInvalidSock;
    std::unique_ptr<remote::TlsChannel> ch_;
};

class RemoteByteSource final : public ByteSource {
public:
    RemoteByteSource(std::string host, uint16_t port, uint32_t diskIndex, std::vector<uint8_t> psk,
                     uint64_t size)
        : host_(std::move(host)), port_(port), diskIndex_(diskIndex), psk_(std::move(psk)),
          size_(size) {}

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (len == 0) return true;
        std::lock_guard<std::mutex> lock(mutex_);
        if (!buf || offset > size_ || len > size_ - offset) {
            lastErr_ = "remote read out of range";
            return false;
        }
        size_t done = 0;
        while (done < len) {
            const uint64_t pos = offset + done;
            const uint64_t blockIdx = pos / kBlockBytes;
            const size_t inBlock = static_cast<size_t>(pos % kBlockBytes);
            const size_t chunk = std::min<size_t>(len - done, kBlockBytes - inBlock);
            const std::vector<uint8_t>* block = fetchBlock(blockIdx);
            if (!block) return false;
            if (inBlock > block->size() || chunk > block->size() - inBlock) {
                lastErr_ = "remote block cache entry truncated";
                return false;
            }
            std::memcpy(buf + done, block->data() + inBlock, chunk);
            done += chunk;
        }
        return true;
    }

    uint64_t size() const override { return size_; }
    std::string lastError() const override { return lastErr_; }

private:
    // Establishes the connection when needed and runs one RPC, reconnecting
    // once transparently on transport failure.
    bool rpcWithReconnect(uint8_t opcode, const std::vector<uint8_t>& req,
                          std::vector<uint8_t>& resp) {
        std::string err;
        if (!conn_.connected()) {
            if (!conn_.connect(host_, port_, psk_, err)) {
                lastErr_ = err;
                return false;
            }
            if (!openDisk(err)) {
                lastErr_ = err;
                return false;
            }
        }
        std::string rpcErr;
        if (conn_.rpc(opcode, req, resp, rpcErr)) return true;
        if (!rpcErr.empty()) {
            // A well-formed agent error reply: the connection is alive, the
            // request itself was rejected. Retrying would not help.
            lastErr_ = rpcErr;
            return false;
        }
        // Transport failure: drop, reconnect, retry once.
        conn_.drop();
        if (!conn_.connect(host_, port_, psk_, err) || !openDisk(err)) {
            lastErr_ = err;
            return false;
        }
        rpcErr.clear();
        if (!conn_.rpc(opcode, req, resp, rpcErr)) {
            lastErr_ = rpcErr.empty() ? "remote transport failure" : rpcErr;
            return false;
        }
        return true;
    }

    bool openDisk(std::string& err) {
        std::vector<uint8_t> req;
        remote::putBe32(req, diskIndex_);
        std::vector<uint8_t> resp;
        std::string rpcErr;
        if (!conn_.rpc(remote::kOpOpenReadOnly, req, resp, rpcErr)) {
            err = rpcErr.empty() ? "remote open transport failure" : rpcErr;
            return false;
        }
        remote::Cursor cur{resp.data(), resp.size(), 0};
        uint64_t sz = 0;
        if (!cur.u64(sz)) {
            err = "remote open reply malformed";
            return false;
        }
        return true;
    }

    const std::vector<uint8_t>* fetchBlock(uint64_t blockIdx) {
        auto it = cache_.find(blockIdx);
        if (it != cache_.end()) {
            lru_.erase(it->second.second);
            lru_.push_front(blockIdx);
            it->second.second = lru_.begin();
            return &it->second.first;
        }
        if (blockIdx > std::numeric_limits<uint64_t>::max() / kBlockBytes) {
            lastErr_ = "remote block index overflow";
            return nullptr;
        }
        const uint64_t off = blockIdx * kBlockBytes;
        if (off >= size_) {
            lastErr_ = "remote block offset out of range";
            return nullptr;
        }
        const uint32_t len = static_cast<uint32_t>(std::min<uint64_t>(kBlockBytes, size_ - off));
        if (len == 0) {
            lastErr_ = "remote block length is zero";
            return nullptr;
        }
        std::vector<uint8_t> req;
        remote::putBe32(req, diskIndex_);
        remote::putBe64(req, off);
        remote::putBe32(req, len);
        std::vector<uint8_t> resp;
        if (!rpcWithReconnect(remote::kOpReadBlock, req, resp)) return nullptr;
        if (resp.size() != static_cast<size_t>(len)) {
            lastErr_ = "remote read block size mismatch (expected " + std::to_string(len) +
                       ", got " + std::to_string(resp.size()) + ")";
            return nullptr;
        }
        if (lru_.size() >= kBlockCacheCount) {
            cache_.erase(lru_.back());
            lru_.pop_back();
        }
        lru_.push_front(blockIdx);
        auto inserted = cache_.emplace(blockIdx, std::make_pair(std::move(resp), lru_.begin()));
        return &inserted.first->second.first;
    }

    std::string host_;
    uint16_t port_ = 0;
    uint32_t diskIndex_ = 0;
    std::vector<uint8_t> psk_;
    uint64_t size_ = 0;
    std::string lastErr_;
    std::mutex mutex_;
    RemoteConn conn_;
    std::list<uint64_t> lru_;
    std::unordered_map<uint64_t, std::pair<std::vector<uint8_t>, std::list<uint64_t>::iterator>>
        cache_;
};

bool connectAndOpen(const std::string& host, uint16_t port, uint32_t diskIndex,
                    const std::vector<uint8_t>& psk, uint64_t& sizeOut, std::string& err,
                    RemoteConn& conn) {
    if (!conn.connect(host, port, psk, err)) return false;
    std::vector<uint8_t> req;
    remote::putBe32(req, diskIndex);
    std::vector<uint8_t> resp;
    std::string rpcErr;
    if (!conn.rpc(remote::kOpOpenReadOnly, req, resp, rpcErr)) {
        err = rpcErr.empty() ? "remote open transport failure" : rpcErr;
        return false;
    }
    remote::Cursor cur{resp.data(), resp.size(), 0};
    if (!cur.u64(sizeOut)) {
        err = "remote open reply malformed";
        return false;
    }
    return true;
}

} // namespace

namespace remote {

bool remoteListDrives(const std::string& host, uint16_t port, const std::string& tokenText,
                      std::vector<DriveEntry>& drives, std::string& err) {
    std::vector<uint8_t> psk;
    if (!decodePairingToken(tokenText, psk)) {
        err = "pairing token malformed";
        return false;
    }
    RemoteConn conn;
    if (!conn.connect(host, port, psk, err)) return false;
    std::vector<uint8_t> resp;
    std::string rpcErr;
    if (!conn.rpc(kOpListDrives, {}, resp, rpcErr)) {
        err = rpcErr.empty() ? "remote list transport failure" : rpcErr;
        return false;
    }
    Cursor cur{resp.data(), resp.size(), 0};
    if (!decodeDriveList(cur, drives)) {
        err = "remote drive list malformed";
        return false;
    }
    return true;
}

bool parseRemoteUri(const std::string& uri, RemoteUri& out) {
    std::string s = uri;
    const std::string scheme = "remote://";
    if (s.compare(0, scheme.size(), scheme) == 0) s = s.substr(scheme.size());
    const auto slash = s.find('/');
    if (slash == std::string::npos || slash == 0) return false;
    const std::string authority = s.substr(0, slash);
    const std::string diskPart = s.substr(slash + 1);
    const auto colon = authority.rfind(':');
    if (colon == std::string::npos || colon == 0) return false;
    out.host = authority.substr(0, colon);
    try {
        const unsigned long p = std::stoul(authority.substr(colon + 1));
        if (p == 0 || p > 65535) return false;
        out.port = static_cast<uint16_t>(p);
    } catch (...) { return false; }
    // Accept "diskN" or a bare number.
    std::string num = diskPart;
    if (num.compare(0, 4, "disk") == 0) num = num.substr(4);
    if (num.empty()) return false;
    try {
        size_t used = 0;
        const unsigned long d = std::stoul(num, &used);
        if (used != num.size() || d > 0xFFFFul) return false;
        out.diskIndex = static_cast<uint32_t>(d);
    } catch (...) { return false; }
    return true;
}

} // namespace remote

std::unique_ptr<ByteSource> openRemoteByteSource(const std::string& host, uint16_t port,
                                                 uint32_t diskIndex, const std::string& tokenText,
                                                 std::string& err) {
    std::vector<uint8_t> psk;
    if (!remote::decodePairingToken(tokenText, psk)) {
        err = "pairing token malformed";
        return nullptr;
    }
    RemoteConn conn;
    uint64_t size = 0;
    if (!connectAndOpen(host, port, diskIndex, psk, size, err, conn)) return nullptr;
    if (size == 0) {
        err = "remote disk size is zero";
        return nullptr;
    }
    return std::make_unique<RemoteByteSource>(host, port, diskIndex, std::move(psk), size);
}

bool DiskReader::attachRemote(const std::string& host, uint16_t port, uint32_t diskIndex,
                              const std::string& token, std::string* errOut) {
    std::string err;
    auto src = openRemoteByteSource(host, port, diskIndex, token, err);
    if (!src) {
        if (errOut) *errOut = err;
        return false;
    }
    std::lock_guard<std::mutex> lock(ioMutex_);
    closeDriveUnlocked();
    rawBackend_ = std::move(src);
    rawBackendIsHttp_ = false;
    rawBackendIsVhd_ = false;
    sectorSize_ = 512;
    diskSize_ = rawBackend_->size();
    currentDriveIndex_ = -1;
    rawFilePath_.clear();
    return true;
}

namespace {

class RemoteVolume final : public VirtualVolume {
public:
    RemoteVolume(std::string host, uint16_t port, uint32_t diskIndex, std::vector<uint8_t> psk,
                 uint64_t size)
        : src_(std::make_unique<RemoteByteSource>(host, port, diskIndex, std::move(psk), size)),
          size_(size), key_("remote://" + host + ":" + std::to_string(port) + "/disk" +
                            std::to_string(diskIndex)) {}

    std::vector<uint8_t> read(size_t offset, size_t length) const override {
        std::vector<uint8_t> out(length);
        if (length == 0) return out;
        if (!src_->read(static_cast<uint64_t>(offset), out.data(), length)) {
            throw std::runtime_error("remote read failed: " + src_->lastError());
        }
        return out;
    }
    uint64_t capacity() const override { return size_; }
    std::string resumeKey() const override { return key_; }

private:
    // RemoteByteSource serializes its own reads internally.
    std::unique_ptr<RemoteByteSource> src_;
    uint64_t size_ = 0;
    std::string key_;
};

} // namespace

std::shared_ptr<VirtualVolume> openRemoteVolume(const std::string& host, uint16_t port,
                                                uint32_t diskIndex, const std::string& tokenText,
                                                std::string& err) {
    std::vector<uint8_t> psk;
    if (!remote::decodePairingToken(tokenText, psk)) {
        err = "pairing token malformed";
        return nullptr;
    }
    uint64_t size = 0;
    {
        RemoteConn conn;
        if (!connectAndOpen(host, port, diskIndex, psk, size, err, conn)) return nullptr;
    }
    return std::make_shared<RemoteVolume>(host, port, diskIndex, std::move(psk), size);
}

} // namespace byteback
