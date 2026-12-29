#include "fs/ios_backup.h"
#include "crypto/byteback_aes_kwp.h"
#include "recovery/path_util.h"
#include "../../third_party/sqlite3.h"

#include <mbedtls/aes.h>
#include <mbedtls/pkcs5.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <list>
#include <map>
#include <mutex>
#include <sstream>
#include <unordered_map>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace byteback {
namespace {

constexpr uint32_t kIsoSector = 2048u;
// Largest 2048-byte multiple strictly below 4 GiB (ECMA-119 §6.5.1 multi-extent boundary).
constexpr uint32_t kMaxIsoExtentBytes = 0xFFFFF800u;
constexpr uint64_t kMaxIsoLba = 0xFFFFFFFFull;
constexpr uint64_t kMaxIsoVolumeBytes = kMaxIsoLba * static_cast<uint64_t>(kIsoSector);

void scrubMem(void* p, size_t n) {
    if (!p || n == 0) return;
    volatile uint8_t* q = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) q[i] = 0;
}

void putBoth16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

void putBoth32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[4] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[5] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[6] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[7] = static_cast<uint8_t>(v & 0xFFu);
}

void putIsoDate7(uint8_t* p, int64_t unixSec) {
    if (unixSec <= 0) {
        p[0] = 120; p[1] = 1; p[2] = 1; p[3] = 0; p[4] = 0; p[5] = 0; p[6] = 0;
        return;
    }
    std::time_t t = static_cast<std::time_t>(unixSec);
    std::tm tmv{};
#ifdef _WIN32
    gmtime_s(&tmv, &t);
#else
    gmtime_r(&t, &tmv);
#endif
    p[0] = static_cast<uint8_t>(std::max<int>(0, std::min<int>(255, tmv.tm_year)));
    p[1] = static_cast<uint8_t>(tmv.tm_mon + 1);
    p[2] = static_cast<uint8_t>(tmv.tm_mday);
    p[3] = static_cast<uint8_t>(tmv.tm_hour);
    p[4] = static_cast<uint8_t>(tmv.tm_min);
    p[5] = static_cast<uint8_t>(tmv.tm_sec);
    p[6] = 0; // UTC
}

std::vector<uint8_t> utf8ToUtf16Be(const std::string& s, size_t maxUnits) {
    std::vector<uint8_t> out;
    size_t i = 0;
    size_t units = 0;
    while (i < s.size() && units < maxUnits) {
        uint32_t cp = 0;
        const uint8_t b0 = static_cast<uint8_t>(s[i]);
        if (b0 < 0x80u) {
            cp = b0;
            i += 1;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            cp = ((b0 & 0x1Fu) << 6) | (static_cast<uint8_t>(s[i + 1]) & 0x3Fu);
            i += 2;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            cp = ((b0 & 0x0Fu) << 12) |
                 ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(s[i + 2]) & 0x3Fu);
            i += 3;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < s.size()) {
            cp = ((b0 & 0x07u) << 18) |
                 ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<uint8_t>(s[i + 2]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(s[i + 3]) & 0x3Fu);
            i += 4;
        } else {
            cp = '?';
            i += 1;
        }
        if (cp > 0xFFFFu) cp = '_'; // Joliet UCS-2 BMP
        out.push_back(static_cast<uint8_t>((cp >> 8) & 0xFFu));
        out.push_back(static_cast<uint8_t>(cp & 0xFFu));
        ++units;
    }
    return out;
}

struct DirNode {
    std::string name;
    std::map<std::string, std::unique_ptr<DirNode>> dirs;
    struct FileExtent {
        uint32_t startLba = 0;
        uint32_t byteLength = 0;
    };
    struct FileRef {
        std::string name;
        size_t entryIdx = 0;
        uint64_t sizeBytes = 0;
        int64_t mtime = 0;
        std::vector<FileExtent> extents;
    };
    std::vector<FileRef> files;
    uint32_t lba = 0;
    uint32_t byteSize = 0;
    std::vector<uint8_t> serialized;
};

void appendDirRecord(std::vector<uint8_t>& buf, uint32_t extentLba, uint32_t dataLen,
                     int64_t mtime, uint8_t flags, const std::vector<uint8_t>& fileId) {
    const uint8_t idLen = static_cast<uint8_t>(std::min<size_t>(fileId.size(), 210u));
    uint8_t recLen = static_cast<uint8_t>(33u + idLen + ((idLen % 2u == 0) ? 1u : 0u));
    // ECMA-119: a directory record may never cross a 2048-byte sector boundary.
    const size_t posInSec = buf.size() % kIsoSector;
    if (posInSec + recLen > kIsoSector) {
        buf.resize(buf.size() + (kIsoSector - posInSec), 0);
    }
    const size_t start = buf.size();
    buf.resize(start + recLen, 0);
    uint8_t* r = buf.data() + start;
    r[0] = recLen;
    r[1] = 0;
    putBoth32(r + 2, extentLba);
    putBoth32(r + 10, dataLen);
    putIsoDate7(r + 18, mtime);
    r[25] = flags;
    r[26] = 0;
    r[27] = 0;
    putBoth16(r + 28, 1u); // volume sequence number
    r[32] = idLen;
    if (idLen > 0) std::memcpy(r + 33, fileId.data(), idLen);
}

void collectDirsPreorder(DirNode* node, std::vector<DirNode*>& out) {
    out.push_back(node);
    for (auto& kv : node->dirs) {
        collectDirsPreorder(kv.second.get(), out);
    }
}

uint32_t serializeDirPlaceholder(DirNode* node, uint32_t selfLba, uint32_t parentLba,
                                 const std::map<const DirNode*, uint32_t>& dirLbas,
                                 const std::map<const DirNode*, uint32_t>& dirSizes) {
    std::vector<uint8_t> buf;
    appendDirRecord(buf, selfLba, dirSizes.count(node) ? dirSizes.at(node) : kIsoSector, 0, 0x02u, {0x00u});
    appendDirRecord(buf, parentLba, kIsoSector, 0, 0x02u, {0x01u});
    for (const auto& kv : node->dirs) {
        const DirNode* child = kv.second.get();
        const uint32_t cLba = dirLbas.count(child) ? dirLbas.at(child) : 0u;
        const uint32_t cSz = dirSizes.count(child) ? dirSizes.at(child) : kIsoSector;
        appendDirRecord(buf, cLba, cSz, 0, 0x02u, utf8ToUtf16Be(child->name, 64));
    }
    for (const auto& f : node->files) {
        const auto encodedName = utf8ToUtf16Be(f.name, 64);
        if (f.extents.empty()) {
            appendDirRecord(buf, 0u, 0u, f.mtime, 0x00u, encodedName);
        } else {
            for (size_t ei = 0; ei < f.extents.size(); ++ei) {
                // ECMA-119 §6.5.1: bit 7 (0x80) = non-final extent of multi-extent file.
                const uint8_t flags = (ei + 1u < f.extents.size()) ? 0x80u : 0x00u;
                appendDirRecord(buf, f.extents[ei].startLba, f.extents[ei].byteLength,
                                f.mtime, flags, encodedName);
            }
        }
    }
    if (buf.size() % kIsoSector != 0) {
        buf.resize(((buf.size() + kIsoSector - 1) / kIsoSector) * kIsoSector, 0);
    }
    if (buf.empty()) buf.resize(kIsoSector, 0);
    node->serialized = std::move(buf);
    return static_cast<uint32_t>(node->serialized.size());
}

struct BackingExtent {
    uint64_t isoOffset = 0;
    uint64_t byteLength = 0;
    uint64_t fileOffset = 0;
    std::string hostPath;
    bool encrypted = false;
    uint8_t aesKey[32]{};
};

class LogicalIsoVolume final : public VirtualVolume {
public:
    LogicalIsoVolume(std::vector<uint8_t> meta, std::vector<BackingExtent> extents,
                     uint64_t totalCapacity, std::string key)
        : meta_(std::move(meta)), extents_(std::move(extents)),
          capacity_(totalCapacity), key_(std::move(key)) {}

    ~LogicalIsoVolume() override {
        {
            std::lock_guard<std::mutex> lk(cacheMu_);
            for (auto& node : lruList_) {
                if (node.stream.is_open()) node.stream.close();
            }
            lruMap_.clear();
            lruList_.clear();
        }
        for (auto& ex : extents_) {
            scrubMem(ex.aesKey, sizeof(ex.aesKey));
        }
    }

    std::vector<uint8_t> read(size_t offset, size_t len) const override {
        if (len == 0 || offset >= capacity_) return {};
        const size_t avail = static_cast<size_t>(std::min<uint64_t>(len, capacity_ - offset));
        std::vector<uint8_t> out(avail, 0);
        size_t pos = 0;
        while (pos < avail) {
            const uint64_t cur = static_cast<uint64_t>(offset) + static_cast<uint64_t>(pos);
            if (cur < meta_.size()) {
                const size_t take = static_cast<size_t>(std::min<uint64_t>(avail - pos, meta_.size() - cur));
                std::memcpy(out.data() + pos, meta_.data() + cur, take);
                pos += take;
                continue;
            }
            // Binary search the extent whose isoOffset <= cur.
            auto it = std::upper_bound(
                extents_.begin(), extents_.end(), cur,
                [](uint64_t v, const BackingExtent& e) { return v < e.isoOffset; });
            if (it == extents_.begin()) {
                const uint64_t gap = (it != extents_.end()) ? (it->isoOffset - cur) : (avail - pos);
                pos += static_cast<size_t>(std::min<uint64_t>(avail - pos, gap));
                continue;
            }
            --it;
            const uint64_t rel = cur - it->isoOffset;
            if (rel >= it->byteLength) {
                // Inside trailing 2048-byte sector padding (zeros already filled).
                auto nextIt = it + 1;
                const uint64_t nextStart = (nextIt != extents_.end()) ? nextIt->isoOffset : capacity_;
                const uint64_t skip = (nextStart > cur) ? (nextStart - cur) : (avail - pos);
                pos += static_cast<size_t>(std::min<uint64_t>(avail - pos, skip));
                continue;
            }
            const size_t take = static_cast<size_t>(std::min<uint64_t>(avail - pos, it->byteLength - rel));
            const uint64_t hostOff = it->fileOffset + rel;
            if (!it->encrypted) {
                readHostRange(it->hostPath, hostOff, out.data() + pos, take);
            } else {
                // Random-access AES-256-CBC decryption (zero IV at block 0; previous ciphertext block otherwise).
                const uint64_t blkStart = (hostOff / 16ull) * 16ull;
                const uint64_t blkEnd = ((hostOff + take + 15ull) / 16ull) * 16ull;
                const size_t ctLen = static_cast<size_t>(blkEnd - blkStart);
                uint8_t iv[16]{};
                std::vector<uint8_t> ct(ctLen, 0), pt(ctLen, 0);
                size_t got = 0;
                if (blkStart >= 16ull) {
                    std::vector<uint8_t> ivAndCt(16u + ctLen, 0);
                    const size_t totalGot = readHostRange(it->hostPath, blkStart - 16ull, ivAndCt.data(), ivAndCt.size());
                    if (totalGot > 16u) {
                        std::memcpy(iv, ivAndCt.data(), 16u);
                        got = totalGot - 16u;
                        std::memcpy(ct.data(), ivAndCt.data() + 16u, got);
                    }
                    scrubMem(ivAndCt.data(), ivAndCt.size());
                } else {
                    got = readHostRange(it->hostPath, blkStart, ct.data(), ctLen);
                }
                const size_t decLen = (got / 16u) * 16u;
                if (decLen > 0) {
                    mbedtls_aes_context aes;
                    mbedtls_aes_init(&aes);
                    if (mbedtls_aes_setkey_dec(&aes, it->aesKey, 256) == 0) {
                        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, decLen, iv, ct.data(), pt.data());
                        const size_t skip = static_cast<size_t>(hostOff - blkStart);
                        const size_t copyN = std::min<size_t>(take, decLen > skip ? decLen - skip : 0u);
                        if (copyN > 0) std::memcpy(out.data() + pos, pt.data() + skip, copyN);
                    }
                    mbedtls_aes_free(&aes);
                }
                scrubMem(pt.data(), pt.size());
                scrubMem(iv, sizeof(iv));
            }
            pos += take;
        }
        return out;
    }

    uint64_t capacity() const override { return capacity_; }
    std::string resumeKey() const override { return key_; }

private:
    static constexpr size_t kHandleCacheCapacity = 32u;

    struct CacheNode {
        std::string path;
        std::ifstream stream;
    };

    using LruList = std::list<CacheNode>;

    LruList::iterator getOrOpenUnlocked(const std::string& hostPath) const {
        auto mapIt = lruMap_.find(hostPath);
        if (mapIt != lruMap_.end()) {
            lruList_.splice(lruList_.begin(), lruList_, mapIt->second);
            return mapIt->second;
        }
        while (lruList_.size() >= kHandleCacheCapacity) {
            auto& tail = lruList_.back();
            if (tail.stream.is_open()) tail.stream.close();
            lruMap_.erase(tail.path);
            lruList_.pop_back();
        }
        std::ifstream f(utf8Path(hostPath), std::ios::binary);
        if (!f.is_open()) return lruList_.end();
        lruList_.emplace_front();
        auto nodeIt = lruList_.begin();
        nodeIt->path = hostPath;
        nodeIt->stream = std::move(f);
        lruMap_[nodeIt->path] = nodeIt;
        return nodeIt;
    }

    size_t readHostRange(const std::string& hostPath, uint64_t hostOff, uint8_t* dst, size_t want) const {
        if (want == 0 || hostPath.empty()) return 0;
        std::lock_guard<std::mutex> lk(cacheMu_);
        auto nodeIt = getOrOpenUnlocked(hostPath);
        if (nodeIt == lruList_.end()) return 0;

        size_t got = 0;
        bool ok = false;
        if (nodeIt->stream.is_open()) {
            nodeIt->stream.clear();
            nodeIt->stream.seekg(static_cast<std::streamoff>(hostOff), std::ios::beg);
            if (nodeIt->stream.good()) {
                nodeIt->stream.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(want));
                got = static_cast<size_t>(std::max<std::streamsize>(0, nodeIt->stream.gcount()));
                ok = !nodeIt->stream.bad() && (got == want || nodeIt->stream.eof());
            }
        }
        if (!ok) {
            nodeIt->stream.close();
            nodeIt->stream.clear();
            nodeIt->stream.open(utf8Path(hostPath), std::ios::binary);
            if (!nodeIt->stream.is_open()) {
                lruMap_.erase(nodeIt->path);
                lruList_.erase(nodeIt);
                return 0;
            }
            nodeIt->stream.seekg(static_cast<std::streamoff>(hostOff), std::ios::beg);
            if (nodeIt->stream.good()) {
                nodeIt->stream.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(want));
                got = static_cast<size_t>(std::max<std::streamsize>(0, nodeIt->stream.gcount()));
            } else {
                got = 0;
            }
        }
        nodeIt->stream.clear();
        return got;
    }

    std::vector<uint8_t> meta_;
    std::vector<BackingExtent> extents_;
    uint64_t capacity_ = 0;
    std::string key_;
    mutable std::mutex cacheMu_;
    mutable LruList lruList_;
    mutable std::unordered_map<std::string, LruList::iterator> lruMap_;
};

uint32_t rdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}

uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t rdBeN(const uint8_t* p, size_t n) {
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) v = (v << 8) | p[i];
    return v;
}

std::vector<uint8_t> decodeBase64(const std::string& in) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<uint8_t> out;
    uint32_t buf = 0;
    int bits = -8;
    for (char c : in) {
        if (c == '=') break;
        const int v = val(c);
        if (v < 0) continue;
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFFu));
            bits -= 8;
        }
    }
    return out;
}

std::vector<uint8_t> extractPlistXmlData(const std::string& xml, const std::string& key) {
    const std::string needle = "<key>" + key + "</key>";
    size_t p = xml.find(needle);
    if (p == std::string::npos) return {};
    size_t s = xml.find("<data>", p + needle.size());
    if (s == std::string::npos) return {};
    s += 6;
    size_t e = xml.find("</data>", s);
    if (e == std::string::npos) return {};
    return decodeBase64(xml.substr(s, e - s));
}

// Minimal self-contained binary plist ("bplist00") reader for Apple Manifest.plist & MBFile blobs.
struct BplistReader {
    const uint8_t* data = nullptr;
    size_t size = 0;
    uint8_t offSize = 0;
    uint8_t refSize = 0;
    uint64_t numObjs = 0;
    uint64_t topObj = 0;
    uint64_t offTbl = 0;

    bool init(const uint8_t* d, size_t n) {
        if (!d || n < 40 || std::memcmp(d, "bplist00", 8) != 0) return false;
        data = d; size = n;
        const uint8_t* tr = d + n - 32;
        offSize = tr[6];
        refSize = tr[7];
        numObjs = rdBeN(tr + 8, 8);
        topObj = rdBeN(tr + 16, 8);
        offTbl = rdBeN(tr + 24, 8);
        if (offSize == 0 || offSize > 8 || refSize == 0 || refSize > 8 || numObjs == 0 ||
            topObj >= numObjs || offTbl >= n - 32 || numObjs > (n - 32 - offTbl) / offSize) {
            return false;
        }
        return true;
    }

    bool objOffset(uint64_t idx, size_t& out) const {
        if (idx >= numObjs) return false;
        const uint64_t off = rdBeN(data + offTbl + idx * offSize, offSize);
        if (off < 8 || off >= offTbl) return false;
        out = static_cast<size_t>(off);
        return true;
    }

    bool readCount(size_t& pos, uint8_t lo, uint64_t& cntOut) const {
        if (lo < 0x0Fu) { cntOut = lo; return true; }
        if (pos >= offTbl) return false;
        const uint8_t marker = data[pos++];
        if ((marker & 0xF0u) != 0x10u) return false;
        const size_t nbytes = size_t{1} << (marker & 0x0Fu);
        if (nbytes > 8 || pos + nbytes > offTbl) return false;
        cntOut = rdBeN(data + pos, nbytes);
        pos += nbytes;
        return true;
    }

    bool readString(uint64_t idx, std::string& out) const {
        size_t pos = 0;
        if (!objOffset(idx, pos)) return false;
        const uint8_t m = data[pos++];
        const uint8_t hi = m >> 4;
        uint64_t cnt = 0;
        if (!readCount(pos, m & 0x0Fu, cnt)) return false;
        if (hi == 5 || hi == 7) {
            if (cnt > offTbl - pos) return false;
            out.assign(reinterpret_cast<const char*>(data + pos), static_cast<size_t>(cnt));
            return true;
        }
        if (hi == 6) {
            if (cnt > (offTbl - pos) / 2) return false;
            out.clear();
            out.reserve(static_cast<size_t>(std::min<uint64_t>(cnt * 3ull, 65536ull)));
            auto appendUtf8 = [&](uint32_t cp) {
                if (cp < 0x80u) {
                    out.push_back(static_cast<char>(cp));
                } else if (cp < 0x800u) {
                    out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
                    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                } else if (cp < 0x10000u) {
                    out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
                    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                } else if (cp <= 0x10FFFFu) {
                    out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
                    out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
                    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                } else {
                    out.push_back(static_cast<char>(0xEFu));
                    out.push_back(static_cast<char>(0xBFu));
                    out.push_back(static_cast<char>(0xBDu));
                }
            };
            for (uint64_t i = 0; i < cnt; ++i) {
                const uint16_t u1 = static_cast<uint16_t>(
                    (static_cast<uint16_t>(data[pos + i * 2]) << 8) | data[pos + i * 2 + 1]);
                if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                    if (i + 1 < cnt) {
                        const uint16_t u2 = static_cast<uint16_t>(
                            (static_cast<uint16_t>(data[pos + (i + 1) * 2]) << 8) | data[pos + (i + 1) * 2 + 1]);
                        if (u2 >= 0xDC00u && u2 <= 0xDFFFu) {
                            const uint32_t cp = 0x10000u +
                                ((static_cast<uint32_t>(u1 - 0xD800u) << 10) |
                                 static_cast<uint32_t>(u2 - 0xDC00u));
                            appendUtf8(cp);
                            ++i;
                            continue;
                        }
                    }
                    appendUtf8(0xFFFDu);
                } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                    appendUtf8(0xFFFDu);
                } else {
                    appendUtf8(u1);
                }
            }
            return true;
        }
        return false;
    }

    bool readData(uint64_t idx, std::vector<uint8_t>& out) const {
        size_t pos = 0;
        if (!objOffset(idx, pos)) return false;
        const uint8_t m = data[pos++];
        if ((m >> 4) != 4) return false;
        uint64_t cnt = 0;
        if (!readCount(pos, m & 0x0Fu, cnt) || cnt > offTbl - pos) return false;
        out.assign(data + pos, data + pos + static_cast<size_t>(cnt));
        return true;
    }

    bool readInt(uint64_t idx, uint64_t& out) const {
        size_t pos = 0;
        if (!objOffset(idx, pos)) return false;
        const uint8_t m = data[pos++];
        if ((m >> 4) == 1) {
            const size_t nbytes = size_t{1} << (m & 0x0Fu);
            if (nbytes > 8 || pos + nbytes > offTbl) return false;
            out = rdBeN(data + pos, nbytes);
            return true;
        }
        if ((m >> 4) == 8) { // UID (NSKeyedArchiver CF$UID)
            const size_t nbytes = (m & 0x0Fu) + 1u;
            if (nbytes > 8 || pos + nbytes > offTbl) return false;
            out = rdBeN(data + pos, nbytes);
            return true;
        }
        return false;
    }

    bool readBool(uint64_t idx, bool& out) const {
        size_t pos = 0;
        if (!objOffset(idx, pos)) return false;
        if (data[pos] == 0x08) { out = false; return true; }
        if (data[pos] == 0x09) { out = true; return true; }
        return false;
    }

    bool readDict(uint64_t idx, std::map<std::string, uint64_t>& out) const {
        size_t pos = 0;
        if (!objOffset(idx, pos)) return false;
        const uint8_t m = data[pos++];
        if ((m >> 4) != 0x0Du) return false;
        uint64_t cnt = 0;
        if (!readCount(pos, m & 0x0Fu, cnt) || cnt > 4096 || cnt * 2ull * refSize > offTbl - pos) return false;
        for (uint64_t i = 0; i < cnt; ++i) {
            const uint64_t kRef = rdBeN(data + pos + i * refSize, refSize);
            const uint64_t vRef = rdBeN(data + pos + (cnt + i) * refSize, refSize);
            std::string k;
            if (readString(kRef, k)) out[k] = vRef;
        }
        return true;
    }

    bool readArray(uint64_t idx, std::vector<uint64_t>& out) const {
        size_t pos = 0;
        if (!objOffset(idx, pos)) return false;
        const uint8_t m = data[pos++];
        if ((m >> 4) != 0x0Au) return false;
        uint64_t cnt = 0;
        if (!readCount(pos, m & 0x0Fu, cnt) || cnt > 65536 || cnt * refSize > offTbl - pos) return false;
        out.clear();
        for (uint64_t i = 0; i < cnt; ++i) {
            out.push_back(rdBeN(data + pos + i * refSize, refSize));
        }
        return true;
    }
};

struct IosManifestPlist {
    bool isEncrypted = false;
    std::vector<uint8_t> keybag;
    std::vector<uint8_t> manifestKey;
};

bool extractPlistBool(const std::string& xml, const std::string& key);
std::string extractPlistString(const std::string& xml, const std::string& key);

std::vector<uint8_t> readFileBounded(const std::filesystem::path& path, size_t maxBytes) {
    std::ifstream f(path, std::ios::binary);
    if (!f.is_open()) return {};
    std::vector<uint8_t> buf;
    uint8_t chunk[16384];
    while (buf.size() < maxBytes) {
        const size_t want = std::min<size_t>(sizeof(chunk), maxBytes - buf.size());
        f.read(reinterpret_cast<char*>(chunk), static_cast<std::streamsize>(want));
        const size_t got = static_cast<size_t>(f.gcount());
        if (got == 0) break;
        buf.insert(buf.end(), chunk, chunk + got);
    }
    return buf;
}

bool parseManifestPlist(const std::filesystem::path& path, IosManifestPlist& out) {
    const std::vector<uint8_t> raw = readFileBounded(path, 16u * 1024u * 1024u);
    if (raw.empty()) return false;
    BplistReader bp;
    if (bp.init(raw.data(), raw.size())) {
        std::map<std::string, uint64_t> root;
        if (!bp.readDict(bp.topObj, root)) return false;
        if (root.count("IsEncrypted")) bp.readBool(root["IsEncrypted"], out.isEncrypted);
        if (root.count("BackupKeyBag")) bp.readData(root["BackupKeyBag"], out.keybag);
        if (root.count("ManifestKey")) bp.readData(root["ManifestKey"], out.manifestKey);
        return true;
    }
    const std::string xml(raw.begin(), raw.end());
    out.isEncrypted = extractPlistBool(xml, "IsEncrypted");
    out.keybag = extractPlistXmlData(xml, "BackupKeyBag");
    out.manifestKey = extractPlistXmlData(xml, "ManifestKey");
    return true;
}

void parseInfoPlist(const std::filesystem::path& path, IosBackupInfo& info) {
    const std::vector<uint8_t> raw = readFileBounded(path, 2u * 1024u * 1024u);
    if (raw.empty()) return;
    BplistReader bp;
    if (bp.init(raw.data(), raw.size())) {
        std::map<std::string, uint64_t> root;
        if (bp.readDict(bp.topObj, root)) {
            if (root.count("Device Name")) bp.readString(root["Device Name"], info.deviceName);
            if (root.count("Product Type")) bp.readString(root["Product Type"], info.productType);
            if (root.count("Product Version")) bp.readString(root["Product Version"], info.iosVersion);
            if (root.count("Serial Number")) bp.readString(root["Serial Number"], info.serialNumber);
        }
        return;
    }
    const std::string infoXml(raw.begin(), raw.end());
    info.deviceName = extractPlistString(infoXml, "Device Name");
    info.productType = extractPlistString(infoXml, "Product Type");
    info.iosVersion = extractPlistString(infoXml, "Product Version");
    info.serialNumber = extractPlistString(infoXml, "Serial Number");
}

// Unlock Apple iOS BackupKeyBag (double PBKDF2-SHA256/SHA1 + RFC 3394 AES-256-KeyWrap).
bool unlockIosKeybag(const std::vector<uint8_t>& keybag, const std::string& password,
                     std::unordered_map<uint32_t, std::vector<uint8_t>>& classKeysOut) {
    if (keybag.size() < 24 || password.empty()) return false;
    std::vector<uint8_t> salt, dpsl;
    uint32_t iter = 0, dpic = 0;
    struct RawClassKey { uint32_t clas = 0; uint32_t wrap = 0; std::vector<uint8_t> wpky; };
    std::vector<RawClassKey> rawKeys;
    RawClassKey cur;
    bool inClass = false;

    size_t pos = 0;
    while (pos + 8 <= keybag.size()) {
        const std::string tag(reinterpret_cast<const char*>(keybag.data() + pos), 4);
        const uint32_t len = rdBe32(keybag.data() + pos + 4);
        pos += 8;
        if (len > keybag.size() - pos) break;
        const uint8_t* val = keybag.data() + pos;
        pos += len;

        if (tag == "SALT" && !inClass) { salt.assign(val, val + len); }
        else if (tag == "ITER" && !inClass && len == 4) { iter = rdBe32(val); }
        else if (tag == "DPSL" && !inClass) { dpsl.assign(val, val + len); }
        else if (tag == "DPIC" && !inClass && len == 4) { dpic = rdBe32(val); }
        else if (tag == "UUID") {
            if (inClass && cur.clas != 0 && cur.wpky.size() == 40) rawKeys.push_back(cur);
            cur = RawClassKey{};
            inClass = true;
        } else if (tag == "CLAS" && inClass && len == 4) { cur.clas = rdBe32(val); }
        else if (tag == "WRAP" && inClass && len == 4) { cur.wrap = rdBe32(val); }
        else if (tag == "WPKY" && inClass) { cur.wpky.assign(val, val + len); }
    }
    if (inClass && cur.clas != 0 && cur.wpky.size() == 40) rawKeys.push_back(cur);

    if (salt.empty() || iter == 0 || rawKeys.empty()) return false;

    uint8_t step1[32]{};
    uint8_t passcodeKey[32]{};
    const uint8_t* pbkdfIn = reinterpret_cast<const uint8_t*>(password.data());
    size_t pbkdfInLen = password.size();
    if (!dpsl.empty() && dpic > 0) {
        if (mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, pbkdfIn, pbkdfInLen,
                                          dpsl.data(), dpsl.size(), dpic, 32, step1) != 0) {
            return false;
        }
        pbkdfIn = step1;
        pbkdfInLen = 32;
    }
    if (mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA1, pbkdfIn, pbkdfInLen,
                                      salt.data(), salt.size(), iter, 32, passcodeKey) != 0) {
        scrubMem(step1, sizeof(step1));
        return false;
    }
    scrubMem(step1, sizeof(step1));

    classKeysOut.clear();
    for (const auto& rk : rawKeys) {
        if ((rk.wrap & 2u) == 0 || rk.wpky.size() != 40) continue;
        std::vector<uint8_t> ck(32, 0);
        size_t outLen = 0;
        if (crypto::aesKwpUnwrap(passcodeKey, 32, rk.wpky.data(), rk.wpky.size(),
                                 ck.data(), ck.size(), &outLen) && outLen == 32) {
            classKeysOut[rk.clas] = std::move(ck);
        }
    }
    scrubMem(passcodeKey, sizeof(passcodeKey));
    return !classKeysOut.empty();
}

bool unwrapIosKeyBlob(const std::vector<uint8_t>& blob,
                      const std::unordered_map<uint32_t, std::vector<uint8_t>>& classKeys,
                      uint8_t outKey[32]) {
    if (blob.size() < 44) return false;
    const uint32_t clas = rdLe32(blob.data());
    auto it = classKeys.find(clas);
    if (it == classKeys.end() || it->second.size() != 32) return false;
    size_t outLen = 0;
    return crypto::aesKwpUnwrap(it->second.data(), 32, blob.data() + 4, 40, outKey, 32, &outLen) && outLen == 32;
}

bool decryptAes256CbcZeroIvUnpad(const uint8_t key[32], const uint8_t* ct, size_t ctLen,
                                 std::vector<uint8_t>& ptOut) {
    if (!ct || ctLen == 0 || (ctLen % 16) != 0) return false;
    ptOut.assign(ctLen, 0);
    uint8_t iv[16]{};
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    const int rc1 = mbedtls_aes_setkey_dec(&aes, key, 256);
    const int rc2 = (rc1 == 0) ? mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, ctLen, iv, ct, ptOut.data()) : -1;
    mbedtls_aes_free(&aes);
    if (rc2 != 0) { ptOut.clear(); return false; }
    const uint8_t pad = ptOut.back();
    if (pad == 0 || pad > 16 || pad > ptOut.size()) return true; // tolerate unpadded raw DB
    bool validPad = true;
    for (size_t i = 0; i < pad; ++i) {
        if (ptOut[ptOut.size() - 1 - i] != pad) { validPad = false; break; }
    }
    if (validPad) ptOut.resize(ptOut.size() - pad);
    return true;
}

// Parse per-file MBFile binary plist (flat dict or NSKeyedArchiver $objects) for EncryptionKey & Size.
bool parseMbFileEncryptionMeta(const uint8_t* blob, size_t blobLen,
                               std::vector<uint8_t>& encKeyOut, uint64_t& sizeOut) {
    BplistReader bp;
    if (!bp.init(blob, blobLen)) return false;
    std::map<std::string, uint64_t> root;
    if (!bp.readDict(bp.topObj, root)) return false;
    if (root.count("EncryptionKey")) {
        bp.readData(root["EncryptionKey"], encKeyOut);
        if (root.count("Size")) bp.readInt(root["Size"], sizeOut);
        return !encKeyOut.empty();
    }
    if (root.count("$objects")) {
        std::vector<uint64_t> objs;
        if (!bp.readArray(root["$objects"], objs)) return false;
        for (uint64_t objRef : objs) {
            std::map<std::string, uint64_t> d;
            if (!bp.readDict(objRef, d)) continue;
            if (d.count("EncryptionKey")) {
                if (d.count("Size")) bp.readInt(d["Size"], sizeOut);
                uint64_t ekRef = d["EncryptionKey"];
                if (!bp.readData(ekRef, encKeyOut)) {
                    uint64_t uid = 0;
                    if (bp.readInt(ekRef, uid) && uid < objs.size()) {
                        if (!bp.readData(objs[uid], encKeyOut)) {
                            std::map<std::string, uint64_t> kd;
                            if (bp.readDict(objs[uid], kd) && kd.count("NS.data")) {
                                bp.readData(kd["NS.data"], encKeyOut);
                            }
                        }
                    }
                }
                if (!encKeyOut.empty()) return true;
            }
        }
    }
    return false;
}

std::string extractPlistString(const std::string& xml, const std::string& key) {
    const std::string needle = "<key>" + key + "</key>";
    size_t p = xml.find(needle);
    if (p == std::string::npos) return {};
    size_t s = xml.find("<string>", p + needle.size());
    if (s == std::string::npos) return {};
    s += 8;
    size_t e = xml.find("</string>", s);
    if (e == std::string::npos) return {};
    return xml.substr(s, e - s);
}

bool extractPlistBool(const std::string& xml, const std::string& key) {
    const std::string needle = "<key>" + key + "</key>";
    size_t p = xml.find(needle);
    if (p == std::string::npos) return false;
    size_t nextKey = xml.find("<key>", p + needle.size());
    size_t tPos = xml.find("<true/>", p + needle.size());
    return tPos != std::string::npos && (nextKey == std::string::npos || tPos < nextKey);
}

int64_t fileMtimeUnix(const std::filesystem::path& p) {
    std::error_code ec;
    const auto ft = std::filesystem::last_write_time(p, ec);
    if (ec) return 0;
    const auto sysNow = std::chrono::system_clock::now();
    const auto fileNow = std::filesystem::file_time_type::clock::now();
    const auto sysTp = std::chrono::time_point_cast<std::chrono::system_clock::duration>(ft - fileNow + sysNow);
    return std::chrono::duration_cast<std::chrono::seconds>(sysTp.time_since_epoch()).count();
}

} // namespace

std::shared_ptr<VirtualVolume> buildLogicalIsoVolume(
    const std::string& volumeLabel,
    const std::string& resumeKey,
    std::vector<LogicalFileEntry> entries,
    std::string& errOut) {
    if (entries.empty()) {
        errOut = "no files found in logical backup source";
        return nullptr;
    }

    auto root = std::make_unique<DirNode>();
    root->name = "";

    // Build nested directory tree from virtual paths.
    for (size_t idx = 0; idx < entries.size(); ++idx) {
        std::string vp = entries[idx].virtualPath;
        for (char& c : vp) if (c == '\\') c = '/';
        while (!vp.empty() && vp.front() == '/') vp.erase(vp.begin());
        if (vp.empty()) continue;

        DirNode* cur = root.get();
        size_t pos = 0;
        while (true) {
            const size_t sl = vp.find('/', pos);
            if (sl == std::string::npos) {
                std::string fname = vp.substr(pos);
                if (!fname.empty()) {
                    DirNode::FileRef ref;
                    ref.name = std::move(fname);
                    ref.entryIdx = idx;
                    ref.sizeBytes = std::min<uint64_t>(entries[idx].sizeBytes, kMaxIsoVolumeBytes);
                    ref.mtime = entries[idx].modifiedAt;
                    if (ref.sizeBytes == 0) {
                        ref.extents.push_back(DirNode::FileExtent{0u, 0u});
                    } else {
                        uint64_t rem = ref.sizeBytes;
                        while (rem > 0) {
                            const uint32_t chunk = static_cast<uint32_t>(
                                std::min<uint64_t>(rem, static_cast<uint64_t>(kMaxIsoExtentBytes)));
                            ref.extents.push_back(DirNode::FileExtent{0u, chunk});
                            rem -= chunk;
                        }
                    }
                    cur->files.push_back(std::move(ref));
                }
                break;
            }
            std::string seg = vp.substr(pos, sl - pos);
            pos = sl + 1;
            if (seg.empty() || seg == "." || seg == "..") continue;
            auto& child = cur->dirs[seg];
            if (!child) {
                child = std::make_unique<DirNode>();
                child->name = seg;
            }
            cur = child.get();
        }
    }

    std::vector<DirNode*> allDirs;
    collectDirsPreorder(root.get(), allDirs);

    // Pass 1: measure directory byte sizes to compute exact LBAs.
    // Sectors 0..15: system area, 16: PVD, 17: Joliet SVD, 18: VDT, 19+: directories, then file extents.
    std::map<const DirNode*, uint32_t> dirLbas;
    std::map<const DirNode*, uint32_t> dirSizes;
    uint64_t nextLba = 19ull;
    for (DirNode* d : allDirs) {
        const uint32_t sz = serializeDirPlaceholder(d, 0, 0, dirLbas, dirSizes);
        const uint64_t dirSectors = (static_cast<uint64_t>(sz) + kIsoSector - 1ull) / kIsoSector;
        if (nextLba > kMaxIsoLba || dirSectors > kMaxIsoLba - nextLba) {
            for (auto& e : entries) scrubMem(e.aesKey, sizeof(e.aesKey));
            errOut = "logical ISO directory metadata exceeds ECMA-119 8 TiB LBA limit";
            return nullptr;
        }
        dirLbas[d] = static_cast<uint32_t>(nextLba);
        dirSizes[d] = sz;
        d->lba = static_cast<uint32_t>(nextLba);
        d->byteSize = sz;
        nextLba += dirSectors;
    }

    // Assign file extent LBAs sequentially after all directory sectors.
    // Files > kMaxIsoExtentBytes are split into consecutive ECMA-119 multi-extent records.
    std::vector<BackingExtent> extents;
    extents.reserve(entries.size());
    for (DirNode* d : allDirs) {
        for (auto& f : d->files) {
            if (f.sizeBytes == 0) {
                if (!f.extents.empty()) {
                    f.extents[0].startLba = static_cast<uint32_t>(std::min<uint64_t>(nextLba, kMaxIsoLba));
                    f.extents[0].byteLength = 0u;
                }
                continue;
            }
            uint64_t fileOff = 0;
            for (auto& ext : f.extents) {
                const uint64_t extSectors =
                    (static_cast<uint64_t>(ext.byteLength) + kIsoSector - 1ull) / kIsoSector;
                if (nextLba > kMaxIsoLba || extSectors > kMaxIsoLba - nextLba) {
                    ext.startLba = static_cast<uint32_t>(kMaxIsoLba);
                    ext.byteLength = 0u;
                    continue;
                }
                ext.startLba = static_cast<uint32_t>(nextLba);
                BackingExtent ex;
                ex.isoOffset = nextLba * static_cast<uint64_t>(kIsoSector);
                ex.byteLength = ext.byteLength;
                ex.fileOffset = fileOff;
                ex.hostPath = entries[f.entryIdx].hostPath;
                ex.encrypted = entries[f.entryIdx].encrypted;
                if (ex.encrypted) std::memcpy(ex.aesKey, entries[f.entryIdx].aesKey, 32);
                extents.push_back(std::move(ex));
                fileOff += ext.byteLength;
                nextLba += extSectors;
            }
        }
    }

    const uint64_t clampedNextLba = std::min<uint64_t>(nextLba, kMaxIsoLba);

    // Pass 2: finalize directory blocks with real LBAs & sizes.
    std::map<const DirNode*, uint32_t> parentLbaMap;
    parentLbaMap[root.get()] = root->lba;
    for (DirNode* d : allDirs) {
        for (const auto& kv : d->dirs) parentLbaMap[kv.second.get()] = d->lba;
    }
    const uint64_t metaSectors = static_cast<uint64_t>(allDirs.back()->lba) +
                                 (static_cast<uint64_t>(allDirs.back()->byteSize) / kIsoSector);
    std::vector<uint8_t> meta(static_cast<size_t>(metaSectors) * kIsoSector, 0);

    // Build PVD at sector 16 and Joliet SVD at sector 17, VDT at sector 18.
    auto fillDescriptor = [&](uint8_t* desc, uint8_t type, bool joliet) {
        desc[0] = type;
        std::memcpy(desc + 1, "CD001", 5);
        desc[6] = 1;
        std::memset(desc + 8, ' ', 64);
        if (joliet) {
            const auto vbe = utf8ToUtf16Be(volumeLabel, 16);
            std::memset(desc + 40, 0, 32);
            if (!vbe.empty()) std::memcpy(desc + 40, vbe.data(), std::min<size_t>(vbe.size(), 32));
            // Joliet UCS-2 Level 3 escape sequence: %/E
            desc[88] = 0x25; desc[89] = 0x2F; desc[90] = 0x45;
        } else {
            const size_t n = std::min<size_t>(volumeLabel.size(), 32);
            std::memcpy(desc + 40, volumeLabel.data(), n);
        }
        putBoth32(desc + 80, static_cast<uint32_t>(clampedNextLba)); // Volume Space Size
        putBoth16(desc + 120, 1u);              // Volume Set Size
        putBoth16(desc + 124, 1u);              // Volume Sequence Number
        putBoth16(desc + 128, static_cast<uint16_t>(kIsoSector)); // Logical Block Size
        // Root directory record at offset 156 (34 bytes).
        uint8_t* rr = desc + 156;
        rr[0] = 34;
        putBoth32(rr + 2, root->lba);
        putBoth32(rr + 10, root->byteSize);
        putIsoDate7(rr + 18, 0);
        rr[25] = 0x02u;
        putBoth16(rr + 28, 1u);
        rr[32] = 1;
        rr[33] = 0x00u;
        desc[881] = 1; // File Structure Version
    };
    fillDescriptor(meta.data() + 16u * kIsoSector, 1u, false);
    fillDescriptor(meta.data() + 17u * kIsoSector, 2u, true);
    uint8_t* vdt = meta.data() + 18u * kIsoSector;
    vdt[0] = 255u;
    std::memcpy(vdt + 1, "CD001", 5);
    vdt[6] = 1u;

    for (DirNode* d : allDirs) {
        serializeDirPlaceholder(d, d->lba, parentLbaMap[d], dirLbas, dirSizes);
        std::memcpy(meta.data() + static_cast<size_t>(d->lba) * kIsoSector,
                    d->serialized.data(), d->serialized.size());
    }

    for (auto& e : entries) {
        scrubMem(e.aesKey, sizeof(e.aesKey));
    }

    const uint64_t totalCap = clampedNextLba * static_cast<uint64_t>(kIsoSector);
    return std::make_shared<LogicalIsoVolume>(std::move(meta), std::move(extents), totalCap, resumeKey);
}

std::vector<IosBackupInfo> discoverIosBackups(const std::vector<std::string>& extraRoots) {
    namespace fs = std::filesystem;
    std::vector<fs::path> roots;
    for (const auto& r : extraRoots) {
        if (!r.empty()) roots.push_back(utf8Path(r));
    }
#ifdef _WIN32
    if (const char* appData = std::getenv("APPDATA"); appData && appData[0] != '\0') {
        roots.push_back(utf8Path(appData) / "Apple Computer" / "MobileSync" / "Backup");
    }
    if (const char* userProf = std::getenv("USERPROFILE"); userProf && userProf[0] != '\0') {
        roots.push_back(utf8Path(userProf) / "Apple" / "MobileSync" / "Backup");
    }
#elif defined(__APPLE__)
    if (const char* home = std::getenv("HOME"); home && home[0] != '\0') {
        roots.push_back(utf8Path(home) / "Library" / "Application Support" / "MobileSync" / "Backup");
    }
#else
    if (const char* home = std::getenv("HOME"); home && home[0] != '\0') {
        roots.push_back(utf8Path(home) / ".local" / "share" / "MobileSync" / "Backup");
    }
#endif

    std::vector<IosBackupInfo> out;
    std::error_code ec;
    for (const auto& root : roots) {
        if (!fs::exists(root, ec) || !fs::is_directory(root, ec)) continue;
        for (const auto& entry : fs::directory_iterator(root, ec)) {
            if (ec || !entry.is_directory(ec)) continue;
            const fs::path dir = entry.path();
            const fs::path manifestDb = dir / "Manifest.db";
            if (!fs::exists(manifestDb, ec)) continue;

            IosBackupInfo info;
            info.backupDir = pathToUtf8(dir);
            info.id = "iosbackup:" + info.backupDir;

            parseInfoPlist(dir / "Info.plist", info);
            if (info.deviceName.empty()) info.deviceName = pathToUtf8(dir.filename());

            info.encrypted = isIosBackupEncrypted(info.backupDir);

            if (!info.encrypted) {
                sqlite3* db = nullptr;
                if (sqlite3_open_v2(pathToUtf8(manifestDb).c_str(), &db, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK) {
                    sqlite3_stmt* st = nullptr;
                    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM Files WHERE flags = 1;", -1, &st, nullptr) == SQLITE_OK) {
                        if (sqlite3_step(st) == SQLITE_ROW) {
                            info.fileCount = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
                        }
                        sqlite3_finalize(st);
                    }
                    sqlite3_close(db);
                }
            }
            // Sum host payload size (bounded to avoid stalling UI on giant backups)
            uint64_t bytes = 0;
            size_t walked = 0;
            for (const auto& sub : fs::recursive_directory_iterator(dir, fs::directory_options::skip_permission_denied, ec)) {
                if (ec) break;
                if (sub.is_regular_file(ec)) {
                    bytes += sub.file_size(ec);
                    if (++walked >= 200000) break;
                }
            }
            info.totalBytes = bytes;
            out.push_back(std::move(info));
        }
    }
    return out;
}

bool isIosBackupEncrypted(const std::string& backupDir) {
    namespace fs = std::filesystem;
    IosManifestPlist mp;
    if (!parseManifestPlist(utf8Path(backupDir) / "Manifest.plist", mp)) return false;
    return mp.isEncrypted;
}

std::shared_ptr<VirtualVolume> assembleIosBackupVolume(const std::string& backupDir, std::string& errOut,
                                                       const std::string& password) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path dir = utf8Path(backupDir);
    if (!fs::exists(dir, ec) || !fs::is_directory(dir, ec)) {
        errOut = "iOS backup directory does not exist: " + backupDir;
        return nullptr;
    }
    IosManifestPlist mp;
    parseManifestPlist(dir / "Manifest.plist", mp);

    const fs::path manifestDb = dir / "Manifest.db";
    if (!fs::exists(manifestDb, ec)) {
        errOut = "Manifest.db not found in iOS backup directory";
        return nullptr;
    }

    std::unordered_map<uint32_t, std::vector<uint8_t>> classKeys;
    struct ClassKeysScrubber {
        std::unordered_map<uint32_t, std::vector<uint8_t>>& m;
        ~ClassKeysScrubber() {
            for (auto& kv : m) scrubMem(kv.second.data(), kv.second.size());
        }
    } scrubClassKeys{classKeys};
    sqlite3* db = nullptr;
    unsigned char* sqliteMemBuf = nullptr;

    if (mp.isEncrypted) {
        if (password.empty()) {
            errOut = "iOS backup is encrypted; enter the backup password to unlock";
            return nullptr;
        }
        if (!unlockIosKeybag(mp.keybag, password, classKeys)) {
            errOut = "could not unlock iOS BackupKeyBag: check the backup password";
            return nullptr;
        }
        uint8_t manifestAesKey[32]{};
        if (!unwrapIosKeyBlob(mp.manifestKey, classKeys, manifestAesKey)) {
            scrubMem(manifestAesKey, sizeof(manifestAesKey));
            errOut = "could not unwrap iOS ManifestKey with unlocked keybag";
            return nullptr;
        }
        std::ifstream mbf(manifestDb, std::ios::binary);
        std::vector<uint8_t> encDb((std::istreambuf_iterator<char>(mbf)), std::istreambuf_iterator<char>());
        std::vector<uint8_t> decDb;
        const bool decOk = decryptAes256CbcZeroIvUnpad(manifestAesKey, encDb.data(), encDb.size(), decDb);
        scrubMem(manifestAesKey, sizeof(manifestAesKey));
        if (!decOk || decDb.size() < 16 || std::memcmp(decDb.data(), "SQLite format 3\0", 16) != 0) {
            scrubMem(decDb.data(), decDb.size());
            errOut = "decrypted Manifest.db is not a valid SQLite database (wrong password?)";
            return nullptr;
        }
        if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
            scrubMem(decDb.data(), decDb.size());
            errOut = "cannot open in-memory SQLite for decrypted Manifest.db";
            if (db) sqlite3_close(db);
            return nullptr;
        }
        sqliteMemBuf = static_cast<unsigned char*>(sqlite3_malloc64(decDb.size()));
        if (!sqliteMemBuf) {
            scrubMem(decDb.data(), decDb.size());
            sqlite3_close(db);
            errOut = "out of memory loading decrypted Manifest.db";
            return nullptr;
        }
        std::memcpy(sqliteMemBuf, decDb.data(), decDb.size());
        const size_t decDbSize = decDb.size();
        scrubMem(decDb.data(), decDb.size());
        decDb.clear();
        if (sqlite3_deserialize(db, "main", sqliteMemBuf, static_cast<sqlite3_int64>(decDbSize),
                                static_cast<sqlite3_int64>(decDbSize),
                                SQLITE_DESERIALIZE_FREEONCLOSE | SQLITE_DESERIALIZE_READONLY) != SQLITE_OK) {
            scrubMem(sqliteMemBuf, decDbSize);
            sqlite3_free(sqliteMemBuf);
            sqlite3_close(db);
            errOut = "cannot deserialize decrypted iOS Manifest.db";
            return nullptr;
        }
    } else {
        if (sqlite3_open_v2(pathToUtf8(manifestDb).c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
            errOut = "cannot open iOS Manifest.db";
            if (db) sqlite3_close(db);
            return nullptr;
        }
    }

    std::vector<LogicalFileEntry> entries;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT fileID, domain, relativePath, file FROM Files WHERE flags = 1;", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const char* fid = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
            const char* dom = reinterpret_cast<const char*>(sqlite3_column_text(st, 1));
            const char* rel = reinterpret_cast<const char*>(sqlite3_column_text(st, 2));
            const uint8_t* fblob = static_cast<const uint8_t*>(sqlite3_column_blob(st, 3));
            const int fblobLen = sqlite3_column_bytes(st, 3);
            if (!fid || fid[0] == '\0' || !rel || rel[0] == '\0') continue;
            const std::string fileId(fid);
            fs::path hostFile;
            if (fileId.size() >= 2) {
                hostFile = dir / fileId.substr(0, 2) / fileId;
            }
            if (!fs::exists(hostFile, ec)) {
                hostFile = dir / fileId;
            }
            if (!fs::exists(hostFile, ec) || !fs::is_regular_file(hostFile, ec)) continue;

            LogicalFileEntry e;
            const std::string domainStr = (dom && dom[0] != '\0') ? std::string(dom) : std::string("Root");
            e.virtualPath = domainStr + "/" + std::string(rel);
            e.hostPath = pathToUtf8(hostFile);
            e.sizeBytes = fs::file_size(hostFile, ec);
            e.modifiedAt = fileMtimeUnix(hostFile);

            if (mp.isEncrypted && fblob && fblobLen > 0) {
                std::vector<uint8_t> encKeyBlob;
                uint64_t plainSize = 0;
                if (parseMbFileEncryptionMeta(fblob, static_cast<size_t>(fblobLen), encKeyBlob, plainSize)) {
                    if (unwrapIosKeyBlob(encKeyBlob, classKeys, e.aesKey)) {
                        e.encrypted = true;
                        if (plainSize > 0 && plainSize <= e.sizeBytes) {
                            e.sizeBytes = plainSize;
                        }
                    } else {
                        continue; // skip files whose class key could not be unwrapped
                    }
                }
            }
            entries.push_back(std::move(e));
        }
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    for (auto& kv : classKeys) scrubMem(kv.second.data(), kv.second.size());

    if (entries.empty()) {
        errOut = "no readable backup payload files found in Manifest.db";
        return nullptr;
    }
    return buildLogicalIsoVolume("IOS_BACKUP", "iosbackup:" + backupDir, std::move(entries), errOut);
}

std::shared_ptr<VirtualVolume> assembleLogicalFolderVolume(
    const std::string& folderDir, const std::string& volumeLabel, std::string& errOut) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path root = utf8Path(folderDir);
    if (!fs::exists(root, ec) || !fs::is_directory(root, ec)) {
        errOut = "folder does not exist: " + folderDir;
        return nullptr;
    }
    std::vector<LogicalFileEntry> entries;
    for (const auto& item : fs::recursive_directory_iterator(root, fs::directory_options::skip_permission_denied, ec)) {
        if (ec) break;
        if (!item.is_regular_file(ec)) continue;
        const fs::path rel = fs::relative(item.path(), root, ec);
        if (ec) continue;
        LogicalFileEntry e;
        e.virtualPath = pathToUtf8(rel);
        e.hostPath = pathToUtf8(item.path());
        e.sizeBytes = item.file_size(ec);
        e.modifiedAt = fileMtimeUnix(item.path());
        entries.push_back(std::move(e));
        if (entries.size() >= 500000u) break;
    }
    return buildLogicalIsoVolume(volumeLabel, "folder:" + folderDir, std::move(entries), errOut);
}

namespace {

bool isValidIosUdid(const std::string& udid) {
    if (udid.size() < 8u || udid.size() > 64u) return false;
    if (udid.front() == '-') return false;
    for (unsigned char c : udid) {
        const bool ok = (c >= '0' && c <= '9') ||
                        (c >= 'a' && c <= 'f') ||
                        (c >= 'A' && c <= 'F') ||
                        c == '-';
        if (!ok) return false;
    }
    return true;
}

bool hasControlChars(const std::string& s) {
    for (unsigned char c : s) {
        if (c < 0x20u || c == 0x7Fu) return true;
    }
    return false;
}

#ifdef _WIN32
std::wstring quoteWinArg(const std::wstring& arg) {
    std::wstring out;
    out.push_back(L'"');
    size_t backslashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') {
            ++backslashes;
        } else if (c == L'"') {
            out.append(backslashes * 2u + 1u, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            if (backslashes > 0) {
                out.append(backslashes, L'\\');
                backslashes = 0;
            }
            out.push_back(c);
        }
    }
    if (backslashes > 0) {
        out.append(backslashes * 2u, L'\\');
    }
    out.push_back(L'"');
    return out;
}

bool isTrustedNonReparseExecutable(const std::filesystem::path& exePath,
                                   const std::filesystem::path& trustedRoot) {
    const DWORD attrs = GetFileAttributesW(exePath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) return false;
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
    std::filesystem::path cur = exePath.parent_path();
    while (!cur.empty()) {
        const DWORD dAttrs = GetFileAttributesW(cur.c_str());
        if (dAttrs == INVALID_FILE_ATTRIBUTES || (dAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return false;
        }
        if (cur == trustedRoot) return true;
        const auto parent = cur.parent_path();
        if (parent == cur) break;
        cur = parent;
    }
    return false;
}

std::wstring findTrustedLibimobiledeviceTool(const wchar_t* exeName) {
    namespace fs = std::filesystem;
    wchar_t sysWinDir[MAX_PATH]{};
    const UINT n = GetSystemWindowsDirectoryW(sysWinDir, MAX_PATH);
    if (n < 3 || n >= MAX_PATH) return {};
    const fs::path driveRoot = fs::path(std::wstring(sysWinDir, n)).root_path();
    if (driveRoot.empty()) return {};

    const fs::path pfRoots[2] = {
        driveRoot / L"Program Files",
        driveRoot / L"Program Files (x86)"
    };
    const wchar_t* const relDirs[] = {
        L"libimobiledevice",
        L"libimobiledevice\\bin",
        L"Common Files\\Apple\\Mobile Device Support",
        L"iMobie\\libimobiledevice",
        L"3uTools\\libimobiledevice"
    };
    for (const auto& root : pfRoots) {
        for (const wchar_t* sub : relDirs) {
            const fs::path cand = root / sub / exeName;
            if (isTrustedNonReparseExecutable(cand, root)) {
                return cand.wstring();
            }
        }
    }
    return {};
}
#endif

} // namespace

std::vector<IosUsbDevice> listConnectedIosUsbDevices() {
    std::vector<IosUsbDevice> out;
#ifdef _WIN32
    const std::wstring exePath = findTrustedLibimobiledeviceTool(L"idevice_id.exe");
    if (exePath.empty()) {
        return out;
    }
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE rdPipe = nullptr, wrPipe = nullptr;
    if (!CreatePipe(&rdPipe, &wrPipe, &sa, 0)) return out;
    SetHandleInformation(rdPipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wrPipe;
    si.hStdError = wrPipe;

    std::wstring cmd = quoteWinArg(exePath) + L" -l";
    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(exePath.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                                   CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wrPipe);
    if (!ok) {
        CloseHandle(rdPipe);
        return out;
    }
    std::string output;
    const ULONGLONG deadline = GetTickCount64() + 2000ull;
    bool exited = false;
    auto drainPipe = [&]() {
        char buf[1024];
        DWORD avail = 0;
        while (PeekNamedPipe(rdPipe, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            DWORD got = 0;
            const DWORD toRead = static_cast<DWORD>(std::min<DWORD>(avail, static_cast<DWORD>(sizeof(buf))));
            if (!ReadFile(rdPipe, buf, toRead, &got, nullptr) || got == 0) break;
            if (output.size() < 16384u) {
                const size_t take = std::min<size_t>(got, 16384u - output.size());
                output.append(buf, take);
            }
        }
    };
    while (true) {
        drainPipe();
        const DWORD w = WaitForSingleObject(pi.hProcess, 25);
        if (w == WAIT_OBJECT_0) {
            drainPipe();
            exited = true;
            break;
        }
        if (w != WAIT_TIMEOUT || GetTickCount64() >= deadline) {
            break;
        }
    }
    if (!exited) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 500);
        output.clear();
    }
    CloseHandle(rdPipe);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    std::istringstream iss(output);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (isValidIosUdid(line)) {
            IosUsbDevice dev;
            dev.udid = line;
            dev.name = "iOS USB Device (" + line.substr(0, 8) + ")";
            out.push_back(std::move(dev));
        }
    }
#endif
    return out;
}

bool triggerIosUsbBackup(const std::string& udid, const std::string& destDir, std::string& errOut) {
    if (udid.empty() || destDir.empty()) {
        errOut = "UDID and destination directory are required";
        return false;
    }
    if (!isValidIosUdid(udid)) {
        errOut = "invalid iOS device UDID";
        return false;
    }
    if (hasControlChars(destDir)) {
        errOut = "invalid characters in destination directory";
        return false;
    }
#ifdef _WIN32
    const std::wstring exePath = findTrustedLibimobiledeviceTool(L"idevicebackup2.exe");
    if (exePath.empty()) {
        errOut = "idevicebackup2.exe not found in trusted system paths; use Apple Devices / iTunes local backup";
        return false;
    }
    const std::wstring wudid(udid.begin(), udid.end());
    const std::wstring wdest = utf8Path(destDir).wstring();
    std::wstring cmd = quoteWinArg(exePath) + L" -u " + quoteWinArg(wudid) +
                       L" backup " + quoteWinArg(wdest);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exePath.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        errOut = "failed to launch idevicebackup2.exe";
        return false;
    }
    const DWORD waitRc = WaitForSingleObject(pi.hProcess, 600000);
    if (waitRc != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        errOut = (waitRc == WAIT_TIMEOUT) ? "idevicebackup2 timed out" : "failed waiting for idevicebackup2";
        return false;
    }
    DWORD exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (exitCode != 0) {
        errOut = "idevicebackup2 exited with code " + std::to_string(exitCode);
        return false;
    }
    return true;
#else
    errOut = "direct iOS USB backup is Windows-only";
    return false;
#endif
}

} // namespace byteback
