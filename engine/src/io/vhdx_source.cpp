#include "io/vhd_source.h"
#include "io/vhd_source_internal.h"
#include "fs/refs_integrity.h"
#include "io/byte_source.h"
#include "recovery/path_util.h"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

namespace byteback {
namespace {

constexpr size_t kVhdFooter = 512;
constexpr size_t kDynHeader = 1024;
constexpr uint32_t kVhdTypeFixed = 2;
constexpr uint32_t kVhdTypeDynamic = 3;
constexpr uint32_t kVhdTypeDifferencing = 4;
constexpr uint32_t kDynBlockSize = 65536;
constexpr size_t k1MiB = 1u << 20;
constexpr size_t k64KiB = 64u << 10;
constexpr size_t kVhdxHeader = 4096;

constexpr uint8_t kGuidBat[16] = {
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42,
    0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08};
constexpr uint8_t kGuidMeta[16] = {
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B,
    0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E};
constexpr uint8_t kGuidFileParams[16] = {
    0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D,
    0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B};
constexpr uint8_t kGuidVirtSize[16] = {
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48,
    0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8};
constexpr uint8_t kGuidDiskId[16] = {
    0xAB, 0x12, 0xCA, 0xBE, 0xE6, 0xB2, 0x23, 0x45,
    0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46};
constexpr uint8_t kGuidLogiSec[16] = {
    0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47,
    0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F};
constexpr uint8_t kGuidPhysSec[16] = {
    0xC7, 0x48, 0xA3, 0xCD, 0x5D, 0x44, 0x71, 0x44,
    0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56};
// MS-VHDX Parent Locator metadata item {A8D35F2D-B30B-454D-ABF7-D3D84834AB0C}
constexpr uint8_t kGuidParentLocator[16] = {
    0x2D, 0x5F, 0xD3, 0xA8, 0x0B, 0xB3, 0x4D, 0x45,
    0xAB, 0xF7, 0xD3, 0xD8, 0x48, 0x34, 0xAB, 0x0C};
// VHDX parent locator type {B7A83E0B-4DDA-4DD4-958D-7C0CADD07C65}
constexpr uint8_t kGuidParentType[16] = {
    0x0B, 0x3E, 0xA8, 0xB7, 0xDA, 0x4D, 0xD4, 0x4D,
    0x95, 0x8D, 0x7C, 0x0C, 0xAD, 0xD0, 0x7C, 0x65};

void writeBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

void writeBe64(uint8_t* p, uint64_t v) {
    writeBe32(p, static_cast<uint32_t>(v >> 32));
    writeBe32(p + 4, static_cast<uint32_t>(v));
}

uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint64_t readBe64(const uint8_t* p) {
    return (static_cast<uint64_t>(readBe32(p)) << 32) | readBe32(p + 4);
}

void writeLe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}

void writeLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

void writeLe64(uint8_t* p, uint64_t v) {
    writeLe32(p, static_cast<uint32_t>(v));
    writeLe32(p + 4, static_cast<uint32_t>(v >> 32));
}

uint16_t readLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t readLe64(const uint8_t* p) {
    return static_cast<uint64_t>(readLe32(p)) | (static_cast<uint64_t>(readLe32(p + 4)) << 32);
}

uint32_t onesComplementSum(const uint8_t* p, size_t n, size_t skipOff, size_t skipLen) {
    uint32_t sum = 0;
    for (size_t i = 0; i < n; ++i) {
        if (i >= skipOff && i < skipOff + skipLen) continue;
        sum += p[i];
    }
    return ~sum;
}

void writeCrc32c(uint8_t* p, size_t n, size_t crcOff) {
    std::memset(p + crcOff, 0, 4);
    writeLe32(p + crcOff, refsCrc32c(p, n));
}

bool crc32cOk(const uint8_t* p, size_t n, size_t crcOff) {
    std::vector<uint8_t> tmp(p, p + n);
    std::memset(tmp.data() + crcOff, 0, 4);
    return readLe32(p + crcOff) == refsCrc32c(tmp.data(), n);
}

void writeFooter(uint8_t* f, uint64_t virtualSize, uint32_t diskType, uint64_t dataOffset) {
    std::memset(f, 0, kVhdFooter);
    std::memcpy(f, "conectix", 8);
    writeBe32(f + 8, 2);
    writeBe32(f + 0x0C, 0x00010000);
    writeBe64(f + 0x10, dataOffset);
    std::memcpy(f + 0x1C, "bytb", 4);
    writeBe64(f + 0x28, virtualSize);
    writeBe64(f + 0x30, virtualSize);
    writeBe32(f + 0x3C, diskType);
    writeBe32(f + 0x40, onesComplementSum(f, kVhdFooter, 0x40, 4));
}

void writeVhdxHeader(uint8_t* h, uint64_t seq) {
    std::memset(h, 0, kVhdxHeader);
    std::memcpy(h, "head", 4);
    writeLe64(h + 8, seq);
    std::memset(h + 16, 0x11, 16);
    std::memset(h + 32, 0x22, 16);
    writeLe16(h + 66, 1);
    writeCrc32c(h, kVhdxHeader, 4);
}

void writeRegionTable(uint8_t* t, uint64_t metaOff, uint64_t batOff) {
    std::memset(t, 0, k64KiB);
    std::memcpy(t, "regi", 4);
    writeLe32(t + 8, 2);
    uint8_t* e0 = t + 16;
    std::memcpy(e0, kGuidBat, 16);
    writeLe64(e0 + 16, batOff);
    writeLe32(e0 + 24, static_cast<uint32_t>(k1MiB));
    writeLe32(e0 + 28, 1);
    uint8_t* e1 = t + 48;
    std::memcpy(e1, kGuidMeta, 16);
    writeLe64(e1 + 16, metaOff);
    writeLe32(e1 + 24, static_cast<uint32_t>(k1MiB));
    writeLe32(e1 + 28, 1);
    writeCrc32c(t, k64KiB, 4);
}

void writeMetaEntry(uint8_t* e, const uint8_t* guid, uint32_t off, uint32_t len, uint32_t bits) {
    std::memcpy(e, guid, 16);
    writeLe32(e + 16, off);
    writeLe32(e + 20, len);
    writeLe32(e + 24, bits);
}

bool replayVhdxLog(std::vector<uint8_t>& file, const uint8_t* hdr, std::string& err) {
    const uint64_t logOff = readLe64(hdr + 72);
    const uint32_t logLen = readLe32(hdr + 68);
    if (logOff % k1MiB != 0 || logLen % k1MiB != 0 || logLen == 0 || logLen > 16u * k1MiB) {
        err = "VHDX log geometry invalid";
        return false;
    }
    if (logOff > file.size() || logLen > file.size() - logOff) {
        err = "VHDX log out of range";
        return false;
    }
    const uint8_t* guid = hdr + 48;
    struct Hit {
        uint32_t pos = 0;
        uint32_t len = 0;
        uint64_t seq = 0;
    };
    std::vector<Hit> hits;
    uint32_t pos = 0;
    while (pos + 64 <= logLen) {
        uint8_t* e = file.data() + static_cast<size_t>(logOff) + pos;
        if (std::memcmp(e, "loge", 4) != 0) {
            pos += 4096;
            continue;
        }
        const uint32_t elen = readLe32(e + 8);
        if (elen < 4096 || (elen % 4096) != 0 || elen > logLen - pos) {
            pos += 4096;
            continue;
        }
        const uint64_t seq = readLe64(e + 16);
        if (seq == 0 || std::memcmp(e + 32, guid, 16) != 0) {
            pos += 4096;
            continue;
        }
        std::vector<uint8_t> tmp(e, e + elen);
        std::memset(tmp.data() + 4, 0, 4);
        if (readLe32(e + 4) != refsCrc32c(tmp.data(), tmp.size())) {
            pos += 4096;
            continue;
        }
        hits.push_back({pos, elen, seq});
        pos += elen;
    }
    std::sort(hits.begin(), hits.end(), [](const Hit& a, const Hit& b) { return a.seq < b.seq; });
    for (const auto& hit : hits) {
        uint8_t* e = file.data() + static_cast<size_t>(logOff) + hit.pos;
        const uint32_t nDesc = readLe32(e + 24);
        if (nDesc > 126) {
            err = "VHDX log descriptor count invalid";
            return false;
        }
        const uint64_t seq = hit.seq;
        uint32_t dataI = 0;
        for (uint32_t i = 0; i < nDesc; ++i) {
            uint8_t* d = e + 64 + static_cast<size_t>(i) * 32;
            if (readLe64(d + 24) != seq) {
                err = "VHDX log descriptor sequence mismatch";
                return false;
            }
            const uint64_t foff = readLe64(d + 16);
            if ((foff % 4096) != 0) {
                err = "VHDX log offset unaligned";
                return false;
            }
            if (std::memcmp(d, "desc", 4) == 0) {
                const uint64_t dpos = 4096ull + static_cast<uint64_t>(dataI) * 4096ull;
                if (dpos + 4096 > hit.len) {
                    err = "VHDX log data sector missing";
                    return false;
                }
                uint8_t* ds = e + static_cast<size_t>(dpos);
                if (std::memcmp(ds, "data", 4) != 0) {
                    err = "VHDX log data signature invalid";
                    return false;
                }
                const uint64_t dseq = (static_cast<uint64_t>(readLe32(ds + 4)) << 32) | readLe32(ds + 4092);
                if (dseq != seq) {
                    err = "VHDX log data sequence mismatch";
                    return false;
                }
                if (foff > file.size() || 4096ull > file.size() - foff) {
                    err = "VHDX log write out of range";
                    return false;
                }
                uint8_t sec[4096];
                std::memcpy(sec, d + 8, 8);
                std::memcpy(sec + 8, ds + 8, 4084);
                std::memcpy(sec + 4092, d + 4, 4);
                std::memcpy(file.data() + static_cast<size_t>(foff), sec, 4096);
                ++dataI;
            } else if (std::memcmp(d, "zero", 4) == 0) {
                const uint64_t zlen = readLe64(d + 8);
                if ((zlen % 4096) != 0 || foff > file.size() || zlen > file.size() - foff) {
                    err = "VHDX log zero range invalid";
                    return false;
                }
                std::memset(file.data() + static_cast<size_t>(foff), 0, static_cast<size_t>(zlen));
            } else {
                err = "VHDX log descriptor invalid";
                return false;
            }
        }
    }
    return true;
}

bool utf16EqualsAscii(const uint8_t* p, size_t n, const char* ascii) {
    size_t i = 0;
    for (; ascii[i]; ++i) {
        if (i * 2 + 2 > n) return false;
        if (p[i * 2] != static_cast<uint8_t>(ascii[i]) || p[i * 2 + 1] != 0) return false;
    }
    return i * 2 == n;
}

std::string utf16ToAscii(const uint8_t* p, size_t n) {
    if ((n % 2) != 0) return {};
    std::string s;
    s.reserve(n / 2);
    for (size_t i = 0; i < n; i += 2) {
        if (p[i + 1] != 0) return {};
        s.push_back(static_cast<char>(p[i]));
    }
    return s;
}

bool parseVhdxParentLocator(const uint8_t* loc, size_t len, std::string& rel, std::string& absPath) {
    rel.clear();
    absPath.clear();
    if (!loc || len < 32 || std::memcmp(loc, kGuidParentType, 16) != 0) return false;
    const uint16_t kv = readLe16(loc + 18);
    if (kv == 0 || kv > 8) return false;
    for (uint16_t i = 0; i < kv; ++i) {
        const uint8_t* e = loc + 20 + static_cast<size_t>(i) * 12;
        if (e + 12 > loc + len) return false;
        const uint32_t kOff = readLe32(e);
        const uint32_t vOff = readLe32(e + 4);
        const uint16_t kLen = readLe16(e + 8);
        const uint16_t vLen = readLe16(e + 10);
        if (static_cast<uint64_t>(kOff) + kLen > len ||
            static_cast<uint64_t>(vOff) + vLen > len) return false;
        if (utf16EqualsAscii(loc + kOff, kLen, "relative_win32_path")) {
            rel = utf16ToAscii(loc + vOff, vLen);
        } else if (utf16EqualsAscii(loc + kOff, kLen, "absolute_win32_path")) {
            absPath = utf16ToAscii(loc + vOff, vLen);
        }
    }
    return !rel.empty() || !absPath.empty();
}

bool resolveVhdxParentPath(const std::string& imagePath, const uint8_t* parentLoc,
                           size_t parentLocLen, std::string& parentPath, std::string& err) {
    parentPath.clear();
    if (imagePath.empty()) {
        err = "VHDX parent / differencing not supported";
        return false;
    }
    if (!parentLoc || parentLocLen == 0) {
        err = "VHDX parent locator missing";
        return false;
    }
    std::string rel, absPath;
    if (!parseVhdxParentLocator(parentLoc, parentLocLen, rel, absPath)) {
        err = "VHDX parent locator invalid";
        return false;
    }
    // Security: never follow arbitrary absolute, UNC, or device paths from
    // untrusted VHDX metadata (prevents local file disclosure and SMB NTLM
    // leaks). Resolve only a plain sibling filename next to imagePath.
    std::string candidateName = rel;
    if (candidateName.empty()) {
        err = "VHDX parent absolute path refused; place parent next to child with relative locator";
        return false;
    }
    // Hyper-V relative_win32_path frequently prefixes sibling filenames with ".\" or "./".
    if (candidateName.size() > 2 && candidateName[0] == '.' &&
        (candidateName[1] == '\\' || candidateName[1] == '/')) {
        candidateName.erase(0, 2);
    }
    if (candidateName.empty() || candidateName == "." || candidateName == ".." ||
        candidateName.find('\\') != std::string::npos ||
        candidateName.find('/') != std::string::npos ||
        candidateName.find(':') != std::string::npos) {
        err = "VHDX parent relative path invalid";
        return false;
    }
    parentPath = pathToUtf8(utf8Path(imagePath).parent_path() / utf8Path(candidateName));
    if (parentPath.empty() || isHttpUrl(parentPath) || parentPath == imagePath) {
        err = "VHDX parent path invalid";
        return false;
    }
    return true;
}

bool replayVhdxLogStreaming(ByteSource& backing, const uint8_t* hdr,
                            std::map<uint64_t, std::vector<uint8_t>>& overlay,
                            std::string& err) {
    overlay.clear();
    const uint64_t fileSize = backing.size();
    const uint64_t logOff = readLe64(hdr + 72);
    const uint32_t logLen = readLe32(hdr + 68);
    if (logOff % k1MiB != 0 || logLen % k1MiB != 0 || logLen == 0 || logLen > 64u * k1MiB) {
        err = "VHDX log geometry invalid";
        return false;
    }
    if (logOff > fileSize || logLen > fileSize - logOff) {
        err = "VHDX log out of range";
        return false;
    }
    std::vector<uint8_t> logBuf(logLen);
    if (!backing.read(logOff, logBuf.data(), logBuf.size())) {
        err = "VHDX log read failed";
        return false;
    }
    const uint8_t* guid = hdr + 48;
    struct Hit {
        uint32_t pos = 0;
        uint32_t len = 0;
        uint32_t tail = 0;
        uint64_t seq = 0;
    };
    auto extractEntryBytes = [&](uint32_t pos, uint32_t elen, std::vector<uint8_t>& out) {
        out.resize(elen);
        if (pos + elen <= logLen) {
            std::memcpy(out.data(), logBuf.data() + pos, elen);
        } else {
            const uint32_t firstPart = logLen - pos;
            std::memcpy(out.data(), logBuf.data() + pos, firstPart);
            std::memcpy(out.data() + firstPart, logBuf.data(), elen - firstPart);
        }
    };

    std::vector<Hit> hits;
    uint32_t pos = 0;
    while (pos + 64 <= logLen) {
        const uint8_t* e = logBuf.data() + pos;
        if (std::memcmp(e, "loge", 4) != 0) {
            pos += 4096;
            continue;
        }
        const uint32_t elen = readLe32(e + 8);
        if (elen < 4096 || (elen % 4096) != 0 || elen > logLen) {
            pos += 4096;
            continue;
        }
        const uint64_t seq = readLe64(e + 16);
        if (seq == 0 || std::memcmp(e + 32, guid, 16) != 0) {
            pos += 4096;
            continue;
        }
        std::vector<uint8_t> entryBytes;
        extractEntryBytes(pos, elen, entryBytes);
        const uint32_t storedCrc = readLe32(entryBytes.data() + 4);
        std::memset(entryBytes.data() + 4, 0, 4);
        if (storedCrc != refsCrc32c(entryBytes.data(), entryBytes.size())) {
            pos += 4096;
            continue;
        }
        const uint32_t tail = readLe32(entryBytes.data() + 12);
        hits.push_back({pos, elen, tail, seq});
        if (pos + elen <= logLen) {
            pos += elen;
        } else {
            break; // Wrapped entry consumed the tail of the circular log buffer.
        }
    }
    if (hits.empty()) return true;

    std::sort(hits.begin(), hits.end(), [](const Hit& a, const Hit& b) { return a.seq < b.seq; });
    std::map<uint32_t, size_t> byPos;
    for (size_t i = 0; i < hits.size(); ++i) byPos[hits[i].pos] = i;

    // MS-VHDX 1.0 Section 2.3.2: prefer the highest-sequence active chain starting at head.tail.
    std::vector<size_t> activeIndices;
    for (size_t hi = hits.size(); hi-- > 0;) {
        const Hit& head = hits[hi];
        if (head.tail >= logLen || (head.tail % 4096u) != 0) continue;
        std::vector<size_t> chain;
        uint32_t cur = head.tail;
        uint64_t expectedSeq = 0;
        bool ok = false;
        for (size_t steps = 0; steps <= hits.size(); ++steps) {
            auto it = byPos.find(cur);
            if (it == byPos.end()) break;
            const Hit& h = hits[it->second];
            if (steps > 0 && h.seq != expectedSeq) break;
            chain.push_back(it->second);
            if (cur == head.pos) {
                ok = true;
                break;
            }
            expectedSeq = h.seq + 1;
            cur = static_cast<uint32_t>((static_cast<uint64_t>(cur) + h.len) % logLen);
        }
        if (ok) {
            activeIndices = std::move(chain);
            break;
        }
    }
    if (activeIndices.empty()) {
        activeIndices.reserve(hits.size());
        for (size_t i = 0; i < hits.size(); ++i) activeIndices.push_back(i);
    }

    constexpr uint64_t kMaxZeroSectors = 65536ull; // 256 MiB cap on zero-descriptor replay
    uint64_t totalZeroSectors = 0;
    std::vector<uint8_t> entryBytes;
    for (const size_t idx : activeIndices) {
        const Hit& hit = hits[idx];
        extractEntryBytes(hit.pos, hit.len, entryBytes);
        const uint8_t* e = entryBytes.data();
        const uint32_t nDesc = readLe32(e + 24);
        const uint64_t descSectors = (64ull + static_cast<uint64_t>(nDesc) * 32ull + 4095ull) / 4096ull;
        if (descSectors * 4096ull > hit.len) {
            err = "VHDX log descriptor count invalid";
            return false;
        }
        const uint64_t seq = hit.seq;
        uint32_t dataI = 0;
        for (uint32_t i = 0; i < nDesc; ++i) {
            const uint8_t* d = e + 64 + static_cast<size_t>(i) * 32;
            if (readLe64(d + 24) != seq) {
                err = "VHDX log descriptor sequence mismatch";
                return false;
            }
            const uint64_t foff = readLe64(d + 16);
            if ((foff % 4096ull) != 0) {
                err = "VHDX log offset unaligned";
                return false;
            }
            if (std::memcmp(d, "desc", 4) == 0) {
                const uint64_t dpos = (descSectors + static_cast<uint64_t>(dataI)) * 4096ull;
                if (dpos + 4096ull > hit.len) {
                    err = "VHDX log data sector missing";
                    return false;
                }
                const uint8_t* ds = e + static_cast<size_t>(dpos);
                if (std::memcmp(ds, "data", 4) != 0) {
                    err = "VHDX log data signature invalid";
                    return false;
                }
                const uint64_t dseq = (static_cast<uint64_t>(readLe32(ds + 4)) << 32) | readLe32(ds + 4092);
                if (dseq != seq) {
                    err = "VHDX log data sequence mismatch";
                    return false;
                }
                if (foff > fileSize || 4096ull > fileSize - foff) {
                    err = "VHDX log write out of range";
                    return false;
                }
                std::vector<uint8_t> sec(4096);
                std::memcpy(sec.data(), d + 8, 8);
                std::memcpy(sec.data() + 8, ds + 8, 4084);
                std::memcpy(sec.data() + 4092, d + 4, 4);
                overlay[foff] = std::move(sec);
                ++dataI;
            } else if (std::memcmp(d, "zero", 4) == 0) {
                const uint64_t zlen = readLe64(d + 8);
                if ((zlen % 4096ull) != 0 || foff > fileSize || zlen > fileSize - foff ||
                    zlen > kMaxZeroSectors * 4096ull) {
                    err = "VHDX log zero range invalid";
                    return false;
                }
                const uint64_t nSec = zlen / 4096ull;
                if (nSec > kMaxZeroSectors - totalZeroSectors) {
                    err = "VHDX log zero range invalid";
                    return false;
                }
                totalZeroSectors += nSec;
                for (uint64_t s = 0; s < nSec; ++s) {
                    // Empty vector sentinel represents a zeroed 4 KiB file sector.
                    overlay[foff + s * 4096ull].clear();
                }
            } else {
                err = "VHDX log descriptor invalid";
                return false;
            }
        }
    }
    return true;
}

class VhdxLogOverlayByteSource final : public ByteSource {
public:
    VhdxLogOverlayByteSource(std::unique_ptr<ByteSource> base,
                             std::map<uint64_t, std::vector<uint8_t>> overlay)
        : base_(std::move(base)), overlay_(std::move(overlay)) {}

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (len == 0) return true;
        const uint64_t sz = base_->size();
        if (!buf || offset > sz || len > sz - offset) {
            lastErr_ = "VHDX overlay read out of range";
            return false;
        }
        if (!base_->read(offset, buf, len)) {
            lastErr_ = base_->lastError();
            return false;
        }
        if (overlay_.empty()) return true;
        const uint64_t firstSec = (offset / 4096ull) * 4096ull;
        const uint64_t endOff = offset + len;
        for (auto it = overlay_.lower_bound(firstSec);
             it != overlay_.end() && it->first < endOff; ++it) {
            const uint64_t secStart = it->first;
            const uint64_t secEnd = secStart + 4096ull;
            const uint64_t lo = std::max<uint64_t>(offset, secStart);
            const uint64_t hi = std::min<uint64_t>(endOff, secEnd);
            if (hi <= lo) continue;
            const size_t dstOff = static_cast<size_t>(lo - offset);
            const size_t srcOff = static_cast<size_t>(lo - secStart);
            const size_t n = static_cast<size_t>(hi - lo);
            if (it->second.size() == 4096u) {
                std::memcpy(buf + dstOff, it->second.data() + srcOff, n);
            } else {
                std::memset(buf + dstOff, 0, n);
            }
        }
        return true;
    }

    uint64_t size() const override { return base_->size(); }
    std::string lastError() const override { return lastErr_; }

private:
    std::unique_ptr<ByteSource> base_;
    std::map<uint64_t, std::vector<uint8_t>> overlay_;
    std::string lastErr_;
};

struct VhdxVisitGuard {
    std::vector<std::string>& visited;
    VhdxVisitGuard(std::vector<std::string>& v, std::string key) : visited(v) {
        visited.push_back(std::move(key));
    }
    ~VhdxVisitGuard() {
        if (!visited.empty()) visited.pop_back();
    }
};

bool extractVhdxPayloadImpl(const uint8_t* image, size_t n, std::vector<uint8_t>& payload,
                        std::string& err, const std::string& imagePath,
                        std::vector<std::string>& visited) {
    payload.clear();
    std::vector<uint8_t> scratch;
    if (n < 5 * k64KiB) {
        err = "VHDX too small";
        return false;
    }
    const uint8_t* bestHdr = nullptr;
    uint64_t bestSeq = 0;
    const size_t hdrOffs[2] = {k64KiB, 2 * k64KiB};
    for (size_t off : hdrOffs) {
        if (off + kVhdxHeader > n) continue;
        const uint8_t* h = image + off;
        if (std::memcmp(h, "head", 4) != 0) continue;
        if (!crc32cOk(h, kVhdxHeader, 4)) continue;
        if (readLe16(h + 66) != 1) continue;
        const uint64_t seq = readLe64(h + 8);
        if (!bestHdr || seq > bestSeq) {
            bestHdr = h;
            bestSeq = seq;
        }
    }
    if (!bestHdr) {
        err = "VHDX header invalid";
        return false;
    }
    const uint32_t logLen = readLe32(bestHdr + 68);
    bool logGuid = false;
    for (int i = 0; i < 16; ++i) {
        if (bestHdr[48 + i] != 0) logGuid = true;
    }
    if (logGuid && logLen != 0) {
        scratch.assign(image, image + n);
        const size_t hdrPos = static_cast<size_t>(bestHdr - image);
        if (!replayVhdxLog(scratch, scratch.data() + hdrPos, err)) {
            payload.clear();
            return false;
        }
        image = scratch.data();
        n = scratch.size();
        bestHdr = scratch.data() + hdrPos;
    }

    const uint8_t* region = nullptr;
    const size_t regOffs[2] = {3 * k64KiB, 4 * k64KiB};
    for (size_t off : regOffs) {
        if (off + k64KiB > n) continue;
        const uint8_t* t = image + off;
        if (std::memcmp(t, "regi", 4) != 0) continue;
        if (!crc32cOk(t, k64KiB, 4)) continue;
        region = t;
        break;
    }
    if (!region) {
        err = "VHDX region table invalid";
        return false;
    }

    uint64_t batOff = 0, metaOff = 0;
    uint32_t batLen = 0, metaLen = 0;
    const uint32_t entryCount = readLe32(region + 8);
    if (entryCount == 0 || entryCount > 2047) {
        err = "VHDX region table invalid";
        return false;
    }
    for (uint32_t i = 0; i < entryCount; ++i) {
        const uint8_t* e = region + 16 + static_cast<size_t>(i) * 32;
        if (e + 32 > region + k64KiB) {
            err = "VHDX region table invalid";
            return false;
        }
        const uint64_t fileOff = readLe64(e + 16);
        const uint32_t length = readLe32(e + 24);
        const uint32_t required = readLe32(e + 28) & 1u;
        if ((fileOff % k1MiB) != 0 || (length % k1MiB) != 0 || length == 0) {
            err = "VHDX region alignment invalid";
            return false;
        }
        if (std::memcmp(e, kGuidBat, 16) == 0) {
            batOff = fileOff;
            batLen = length;
        } else if (std::memcmp(e, kGuidMeta, 16) == 0) {
            metaOff = fileOff;
            metaLen = length;
        } else if (required) {
            err = "unsupported required VHDX region";
            return false;
        }
    }
    if (batOff == 0 || metaOff == 0 || batOff >= n || metaOff >= n ||
        batLen > n - batOff || metaLen > n - metaOff || metaLen < k64KiB) {
        err = "VHDX BAT or metadata region missing";
        return false;
    }

    const uint8_t* meta = image + static_cast<size_t>(metaOff);
    if (std::memcmp(meta, "metadata", 8) != 0) {
        err = "VHDX metadata signature mismatch";
        return false;
    }
    const uint16_t metaCount = readLe16(meta + 10);
    if (metaCount == 0 || metaCount > 2047) {
        err = "VHDX metadata table invalid";
        return false;
    }

    uint32_t blockSize = 0;
    uint32_t fileParamBits = 0;
    uint64_t virtualSize = 0;
    uint32_t logicalSector = 0;
    bool sawFile = false, sawSize = false, sawLogi = false, sawDiskId = false, sawPhys = false;
    const uint8_t* parentLoc = nullptr;
    size_t parentLocLen = 0;
    for (uint16_t i = 0; i < metaCount; ++i) {
        const uint8_t* e = meta + 32 + static_cast<size_t>(i) * 32;
        if (e + 32 > meta + k64KiB) {
            err = "VHDX metadata table invalid";
            return false;
        }
        const uint32_t itemOff = readLe32(e + 16);
        const uint32_t itemLen = readLe32(e + 20);
        const uint32_t bits = readLe32(e + 24);
        if (itemLen == 0 || itemOff < k64KiB ||
            static_cast<uint64_t>(itemOff) + itemLen > metaLen) {
            err = "VHDX metadata item out of range";
            return false;
        }
        const uint8_t* item = meta + itemOff;
        if (std::memcmp(e, kGuidFileParams, 16) == 0 && itemLen >= 8) {
            blockSize = readLe32(item);
            fileParamBits = readLe32(item + 4);
            sawFile = true;
        } else if (std::memcmp(e, kGuidVirtSize, 16) == 0 && itemLen >= 8) {
            virtualSize = readLe64(item);
            sawSize = true;
        } else if (std::memcmp(e, kGuidLogiSec, 16) == 0 && itemLen >= 4) {
            logicalSector = readLe32(item);
            sawLogi = true;
        } else if (std::memcmp(e, kGuidDiskId, 16) == 0 && itemLen >= 16) {
            sawDiskId = true;
        } else if (std::memcmp(e, kGuidPhysSec, 16) == 0 && itemLen >= 4) {
            sawPhys = true;
        } else if (std::memcmp(e, kGuidParentLocator, 16) == 0) {
            parentLoc = item;
            parentLocLen = itemLen;
        } else if (bits & 4u) {
            err = "unsupported required VHDX metadata";
            return false;
        }
    }
    if (!sawFile || !sawSize || !sawLogi || !sawDiskId || !sawPhys) {
        err = "VHDX required metadata missing";
        return false;
    }
    std::vector<uint8_t> parentPayload;
    if (fileParamBits & 2u) {
        std::string parentPath;
        if (!resolveVhdxParentPath(imagePath, parentLoc, parentLocLen, parentPath, err)) {
            return false;
        }
        if (!extractVhdFileDepth(parentPath, parentPayload, err, visited)) return false;
    }
    if (logicalSector != 512) {
        err = "VHDX logical sector size must be 512";
        return false;
    }
    if (virtualSize == 0 || (virtualSize % 512) != 0) {
        err = "invalid VHDX virtual size";
        return false;
    }
    if (virtualSize > kVhdFamilyMaxExpandBytes) {
        err = "VHDX virtual size exceeds 64 MiB cap";
        return false;
    }
    if (blockSize < k1MiB || blockSize > (256u << 20) || (blockSize & (blockSize - 1)) != 0) {
        err = "invalid VHDX block size";
        return false;
    }

    const uint64_t dataBlocks = (virtualSize + blockSize - 1) / blockSize;
    const uint64_t chunkRatio = (1ull << 23) * static_cast<uint64_t>(logicalSector) / blockSize;
    if (chunkRatio == 0 || dataBlocks == 0 || dataBlocks > 65536) {
        err = "invalid VHDX BAT size";
        return false;
    }
    const uint64_t batEntries = dataBlocks + (dataBlocks - 1) / chunkRatio;
    const uint64_t batBytes = batEntries * 8;
    if (batBytes > batLen) {
        err = "VHDX BAT out of range";
        return false;
    }

    if (fileParamBits & 2u) {
        if (parentPayload.size() != virtualSize) {
            err = "VHDX parent virtual size mismatch";
            payload.clear();
            return false;
        }
        payload = std::move(parentPayload);
    } else {
        payload.assign(static_cast<size_t>(virtualSize), 0);
    }
    const uint8_t* bat = image + static_cast<size_t>(batOff);
    uint64_t payloadIndex = 0;
    for (uint64_t i = 0; i < batEntries && payloadIndex < dataBlocks; ++i) {
        const bool isBitmap = ((i + 1) % (chunkRatio + 1)) == 0;
        if (isBitmap) continue;
        const uint64_t entry = readLe64(bat + static_cast<size_t>(i) * 8);
        const uint32_t state = static_cast<uint32_t>(entry & 7ull);
        const uint64_t virtOff = payloadIndex * blockSize;
        ++payloadIndex;
        if (virtOff >= virtualSize) break;
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(blockSize, virtualSize - virtOff));
        if (state == 2) {
            std::memset(payload.data() + static_cast<size_t>(virtOff), 0, chunk);
            continue;
        }
        if (state != 6 && state != 7) continue;
        const uint64_t fileOff = (entry >> 20) * k1MiB;
        if (fileOff == 0 || fileOff > n || chunk > n - fileOff) {
            err = "VHDX payload block out of range";
            payload.clear();
            return false;
        }
        if (state == 7 && (fileParamBits & 2u)) {
            // PAYLOAD_BLOCK_PARTIALLY_PRESENT (differencing VHDX): consult the
            // chunk's sector bitmap BAT entry (one 1 MiB bitmap block per chunkRatio
            // payload blocks, 1 bit per logical sector, LSB-first).
            const uint64_t pIdx = payloadIndex - 1;
            const uint64_t chunkIdx = pIdx / chunkRatio;
            const uint64_t sbBatIdx = chunkIdx * (chunkRatio + 1) + chunkRatio;
            const uint64_t batCap = batLen / 8;
            const uint64_t sectorsPerBlock = blockSize / logicalSector;
            if (sbBatIdx >= batCap || sectorsPerBlock == 0) {
                err = "VHDX partially-present block missing sector bitmap BAT entry";
                payload.clear();
                return false;
            }
            const uint64_t sbEntry = readLe64(bat + static_cast<size_t>(sbBatIdx) * 8);
            const uint32_t sbState = static_cast<uint32_t>(sbEntry & 7ull);
            const uint64_t sbFileOff = (sbEntry >> 20) * k1MiB;
            const uint64_t bitStart = (pIdx % chunkRatio) * sectorsPerBlock;
            if (sbState != 6 || sbFileOff == 0 || sbFileOff > n || k1MiB > n - sbFileOff) {
                err = "VHDX partially-present block has invalid sector bitmap";
                payload.clear();
                return false;
            }
            const uint8_t* sb = image + static_cast<size_t>(sbFileOff);
            const uint64_t nSec = (chunk + logicalSector - 1) / logicalSector;
            for (uint64_t s = 0; s < nSec; ++s) {
                const uint64_t bit = bitStart + s;
                if ((bit / 8) < k1MiB && (sb[static_cast<size_t>(bit / 8)] & (1u << (bit % 8))) != 0) {
                    const size_t offInBlk = static_cast<size_t>(s * logicalSector);
                    const size_t copyLen = std::min<size_t>(logicalSector, chunk - offInBlk);
                    std::memcpy(payload.data() + static_cast<size_t>(virtOff) + offInBlk,
                                image + static_cast<size_t>(fileOff) + offInBlk, copyLen);
                }
            }
            continue;
        }
        std::memcpy(payload.data() + static_cast<size_t>(virtOff), image + static_cast<size_t>(fileOff),
                    chunk);
    }
    return true;
}

struct VhdxBatBlock {
    uint64_t fileOff = 0; // physical byte offset in backing (state 6 or 7)
    uint8_t state = 0;    // 0=not present, 1=undefined, 2=zero, 3=unmapped, 6=present, 7=partial
};

class VhdxByteSource final : public ByteSource {
public:
    VhdxByteSource(std::unique_ptr<ByteSource> backing, uint64_t virtualSize,
                   uint32_t blockSize, uint32_t logicalSector, uint64_t chunkRatio,
                   std::vector<VhdxBatBlock> blocks,
                   std::vector<uint64_t> chunkBitmapFileOffs,
                   std::unique_ptr<ByteSource> parent)
        : backing_(std::move(backing)),
          virtualSize_(virtualSize),
          blockSize_(blockSize),
          logicalSector_(logicalSector),
          chunkRatio_(chunkRatio),
          blocks_(std::move(blocks)),
          chunkBitmapFileOffs_(std::move(chunkBitmapFileOffs)),
          parent_(std::move(parent)) {}

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (len == 0) return true;
        if (!buf || offset > virtualSize_ || len > virtualSize_ - offset) {
            lastErr_ = "VHDX read out of range";
            return false;
        }
        size_t done = 0;
        while (done < len) {
            const uint64_t pos = offset + done;
            const uint64_t blkIdx = pos / blockSize_;
            const uint64_t inBlk = pos % blockSize_;
            const size_t chunk = static_cast<size_t>(
                std::min<uint64_t>(len - done, blockSize_ - inBlk));
            const VhdxBatBlock blk = (blkIdx < blocks_.size())
                ? blocks_[static_cast<size_t>(blkIdx)]
                : VhdxBatBlock{};
            if (blk.state == 6) {
                if (!backing_->read(blk.fileOff + inBlk, buf + done, chunk)) {
                    lastErr_ = backing_->lastError();
                    return false;
                }
            } else if (blk.state == 7) {
                if (!readPartialBlock(blkIdx, blk.fileOff, inBlk, pos, buf + done, chunk)) {
                    return false;
                }
            } else if (blk.state == 2 || blk.state == 3 || blk.state == 1) {
                // PAYLOAD_BLOCK_ZERO / UNMAPPED / UNDEFINED explicitly yields zeros (masks parent).
                std::memset(buf + done, 0, chunk);
            } else if (parent_) {
                // PAYLOAD_BLOCK_NOT_PRESENT (0) on differencing VHDX falls back to parent.
                if (!parent_->read(pos, buf + done, chunk)) {
                    lastErr_ = parent_->lastError();
                    return false;
                }
            } else {
                std::memset(buf + done, 0, chunk);
            }
            done += chunk;
        }
        return true;
    }

    uint64_t size() const override { return virtualSize_; }
    std::string lastError() const override { return lastErr_; }

private:
    bool ensureSectorBitmap(uint64_t blkIdx) {
        if (haveSb_ && cachedSbBlk_ == blkIdx) return true;
        const uint64_t chunkIdx = blkIdx / chunkRatio_;
        if (chunkIdx >= chunkBitmapFileOffs_.size() ||
            chunkBitmapFileOffs_[static_cast<size_t>(chunkIdx)] == 0) {
            lastErr_ = "VHDX partially-present block missing sector bitmap";
            return false;
        }
        const uint64_t sectorsPerBlock = blockSize_ / logicalSector_;
        const uint64_t bitStart = (blkIdx % chunkRatio_) * sectorsPerBlock;
        const uint64_t byteStart = bitStart / 8ull;
        const size_t byteLen = static_cast<size_t>((sectorsPerBlock + 7ull) / 8ull);
        if (byteStart > k1MiB || byteLen > k1MiB - byteStart) {
            lastErr_ = "VHDX sector bitmap slice out of range";
            return false;
        }
        sbCache_.assign(byteLen, 0);
        if (!backing_->read(chunkBitmapFileOffs_[static_cast<size_t>(chunkIdx)] + byteStart,
                            sbCache_.data(), sbCache_.size())) {
            haveSb_ = false;
            lastErr_ = backing_->lastError();
            return false;
        }
        cachedSbBlk_ = blkIdx;
        haveSb_ = true;
        return true;
    }

    bool sectorBitSet(uint64_t secInBlk) const {
        const size_t byteIdx = static_cast<size_t>(secInBlk / 8ull);
        if (byteIdx >= sbCache_.size()) return false;
        return (sbCache_[byteIdx] & static_cast<uint8_t>(1u << (secInBlk % 8ull))) != 0;
    }

    bool readPartialBlock(uint64_t blkIdx, uint64_t blkFileOff, uint64_t inBlk, uint64_t virtPos,
                          uint8_t* dst, size_t chunk) {
        if (!ensureSectorBitmap(blkIdx)) return false;
        size_t sub = 0;
        while (sub < chunk) {
            const uint64_t blkByte = inBlk + sub;
            const uint64_t sec = blkByte / logicalSector_;
            const uint64_t inSec = blkByte % logicalSector_;
            const bool present = sectorBitSet(sec);
            size_t run = static_cast<size_t>(
                std::min<uint64_t>(chunk - sub, logicalSector_ - inSec));
            while (sub + run < chunk) {
                const uint64_t nextSec = (inBlk + sub + run) / logicalSector_;
                if (sectorBitSet(nextSec) != present) break;
                const size_t nextStep = static_cast<size_t>(
                    std::min<uint64_t>(chunk - (sub + run), static_cast<uint64_t>(logicalSector_)));
                run += nextStep;
            }
            if (present) {
                if (!backing_->read(blkFileOff + blkByte, dst + sub, run)) {
                    lastErr_ = backing_->lastError();
                    return false;
                }
            } else if (parent_) {
                if (!parent_->read(virtPos + sub, dst + sub, run)) {
                    lastErr_ = parent_->lastError();
                    return false;
                }
            } else {
                std::memset(dst + sub, 0, run);
            }
            sub += run;
        }
        return true;
    }

    std::unique_ptr<ByteSource> backing_;
    uint64_t virtualSize_ = 0;
    uint32_t blockSize_ = 0;
    uint32_t logicalSector_ = 512;
    uint64_t chunkRatio_ = 1;
    std::vector<VhdxBatBlock> blocks_;
    std::vector<uint64_t> chunkBitmapFileOffs_;
    std::unique_ptr<ByteSource> parent_;
    std::vector<uint8_t> sbCache_;
    uint64_t cachedSbBlk_ = 0;
    bool haveSb_ = false;
    std::string lastErr_;
};

} // namespace

std::unique_ptr<ByteSource> openVhdxByteSourceDepth(const std::string& path, std::string& err,
                                                    std::vector<std::string>& visited,
                                                    uint32_t* outSectorSize) {
    err.clear();
    if (visited.size() >= kMaxVirtualDiskChainDepth) {
        err = "virtual disk parent chain exceeds maximum depth";
        return nullptr;
    }
    std::error_code ec;
    const auto canon = std::filesystem::weakly_canonical(utf8Path(path), ec);
    const std::string key = ec ? path : pathToUtf8(canon);
    for (const auto& seen : visited) {
        if (seen == key) {
            err = "virtual disk parent cycle detected";
            return nullptr;
        }
    }
    VhdxVisitGuard visitGuard(visited, key);

    std::string ioErr;
    std::unique_ptr<ByteSource> backing = openFileByteSource(path, ioErr);
    if (!backing) return nullptr;
    const uint64_t fileSize = backing->size();
    if (fileSize < 5 * k64KiB) return nullptr;

    std::vector<uint8_t> headBuf(3 * k64KiB);
    if (!backing->read(0, headBuf.data(), headBuf.size())) return nullptr;
    if (std::memcmp(headBuf.data(), "vhdxfile", 8) != 0) return nullptr;

    const uint8_t* bestHdr = nullptr;
    uint64_t bestSeq = 0;
    const size_t hdrOffs[2] = {k64KiB, 2 * k64KiB};
    for (size_t off : hdrOffs) {
        const uint8_t* h = headBuf.data() + off;
        if (std::memcmp(h, "head", 4) != 0) continue;
        if (!crc32cOk(h, kVhdxHeader, 4)) continue;
        if (readLe16(h + 66) != 1) continue;
        const uint64_t seq = readLe64(h + 8);
        if (!bestHdr || seq > bestSeq) {
            bestHdr = h;
            bestSeq = seq;
        }
    }
    if (!bestHdr) {
        err = "VHDX header invalid";
        return nullptr;
    }

    // Active journal log: replay into a compact 4 KiB sparse overlay layered over
    // the underlying FileByteSource so metadata, BAT, bitmaps, and data all see
    // committed journal writes in O(replayed sectors) RAM.
    const uint32_t logLen = readLe32(bestHdr + 68);
    bool logGuid = false;
    for (int i = 0; i < 16; ++i) {
        if (bestHdr[48 + i] != 0) logGuid = true;
    }
    if (logGuid && logLen != 0) {
        std::map<uint64_t, std::vector<uint8_t>> overlay;
        if (!replayVhdxLogStreaming(*backing, bestHdr, overlay, err)) {
            return nullptr;
        }
        if (!overlay.empty()) {
            backing = std::make_unique<VhdxLogOverlayByteSource>(std::move(backing), std::move(overlay));
        }
    }

    // Read Region Tables through backing (so any log-replayed region table is visible).
    std::vector<uint8_t> regBuf(2 * k64KiB);
    if (!backing->read(3 * k64KiB, regBuf.data(), regBuf.size())) {
        err = "VHDX region table read failed";
        return nullptr;
    }
    const uint8_t* region = nullptr;
    const size_t regOffs[2] = {0, k64KiB};
    for (size_t off : regOffs) {
        const uint8_t* t = regBuf.data() + off;
        if (std::memcmp(t, "regi", 4) != 0) continue;
        if (!crc32cOk(t, k64KiB, 4)) continue;
        region = t;
        break;
    }
    if (!region) {
        err = "VHDX region table invalid";
        return nullptr;
    }

    uint64_t batOff = 0, metaOff = 0;
    uint32_t batLen = 0, metaLen = 0;
    const uint32_t entryCount = readLe32(region + 8);
    if (entryCount == 0 || entryCount > 2047) {
        err = "VHDX region table invalid";
        return nullptr;
    }
    for (uint32_t i = 0; i < entryCount; ++i) {
        const uint8_t* e = region + 16 + static_cast<size_t>(i) * 32;
        if (e + 32 > region + k64KiB) {
            err = "VHDX region table invalid";
            return nullptr;
        }
        const uint64_t fOff = readLe64(e + 16);
        const uint32_t length = readLe32(e + 24);
        const uint32_t required = readLe32(e + 28) & 1u;
        if ((fOff % k1MiB) != 0 || (length % k1MiB) != 0 || length == 0) {
            err = "VHDX region alignment invalid";
            return nullptr;
        }
        if (std::memcmp(e, kGuidBat, 16) == 0) {
            batOff = fOff;
            batLen = length;
        } else if (std::memcmp(e, kGuidMeta, 16) == 0) {
            metaOff = fOff;
            metaLen = length;
        } else if (required) {
            err = "unsupported required VHDX region";
            return nullptr;
        }
    }
    if (batOff == 0 || metaOff == 0 || batOff >= fileSize || metaOff >= fileSize ||
        batLen > fileSize - batOff || metaLen > fileSize - metaOff ||
        metaLen < k64KiB || metaLen > (16u << 20) || batLen > (64u << 20)) {
        err = "VHDX BAT or metadata region missing";
        return nullptr;
    }

    std::vector<uint8_t> meta(metaLen);
    if (!backing->read(metaOff, meta.data(), metaLen)) {
        err = "VHDX metadata read failed";
        return nullptr;
    }
    if (std::memcmp(meta.data(), "metadata", 8) != 0) {
        err = "VHDX metadata signature mismatch";
        return nullptr;
    }
    const uint16_t metaCount = readLe16(meta.data() + 10);
    if (metaCount == 0 || metaCount > 2047) {
        err = "VHDX metadata table invalid";
        return nullptr;
    }

    uint32_t blockSize = 0;
    uint32_t fileParamBits = 0;
    uint64_t virtualSize = 0;
    uint32_t logicalSector = 0;
    bool sawFile = false, sawSize = false, sawLogi = false, sawDiskId = false, sawPhys = false;
    const uint8_t* parentLoc = nullptr;
    size_t parentLocLen = 0;
    for (uint16_t i = 0; i < metaCount; ++i) {
        const uint8_t* e = meta.data() + 32 + static_cast<size_t>(i) * 32;
        if (e + 32 > meta.data() + k64KiB) {
            err = "VHDX metadata table invalid";
            return nullptr;
        }
        const uint32_t itemOff = readLe32(e + 16);
        const uint32_t itemLen = readLe32(e + 20);
        const uint32_t bits = readLe32(e + 24);
        if (itemLen == 0 || itemOff < k64KiB ||
            static_cast<uint64_t>(itemOff) + itemLen > metaLen) {
            err = "VHDX metadata item out of range";
            return nullptr;
        }
        const uint8_t* item = meta.data() + itemOff;
        if (std::memcmp(e, kGuidFileParams, 16) == 0 && itemLen >= 8) {
            blockSize = readLe32(item);
            fileParamBits = readLe32(item + 4);
            sawFile = true;
        } else if (std::memcmp(e, kGuidVirtSize, 16) == 0 && itemLen >= 8) {
            virtualSize = readLe64(item);
            sawSize = true;
        } else if (std::memcmp(e, kGuidLogiSec, 16) == 0 && itemLen >= 4) {
            logicalSector = readLe32(item);
            sawLogi = true;
        } else if (std::memcmp(e, kGuidDiskId, 16) == 0 && itemLen >= 16) {
            sawDiskId = true;
        } else if (std::memcmp(e, kGuidPhysSec, 16) == 0 && itemLen >= 4) {
            sawPhys = true;
        } else if (std::memcmp(e, kGuidParentLocator, 16) == 0) {
            parentLoc = item;
            parentLocLen = itemLen;
        } else if (bits & 4u) {
            err = "unsupported required VHDX metadata";
            return nullptr;
        }
    }
    if (!sawFile || !sawSize || !sawLogi || !sawDiskId || !sawPhys) {
        err = "VHDX required metadata missing";
        return nullptr;
    }
    if ((logicalSector != 512 && logicalSector != 4096) || virtualSize == 0 ||
        (virtualSize % logicalSector) != 0) {
        err = "invalid VHDX virtual size or sector size";
        return nullptr;
    }
    if (blockSize < k1MiB || blockSize > (256u << 20) || (blockSize & (blockSize - 1)) != 0) {
        err = "invalid VHDX block size";
        return nullptr;
    }

    const bool hasParent = (fileParamBits & 2u) != 0;
    std::unique_ptr<ByteSource> parent;
    if (hasParent) {
        std::string parentPath;
        if (!resolveVhdxParentPath(path, parentLoc, parentLocLen, parentPath, err)) {
            return nullptr;
        }
        std::string perr;
        parent = openVirtualDiskByteSourceDepth(parentPath, perr, visited, nullptr);
        if (!parent) {
            err = perr.empty() ? "VHDX parent image could not be opened" : perr;
            return nullptr;
        }
        if (parent->size() != virtualSize) {
            err = "VHDX parent virtual size mismatch";
            return nullptr;
        }
    }

    const uint64_t dataBlocks = (virtualSize + blockSize - 1) / blockSize;
    const uint64_t chunkRatio = (1ull << 23) * static_cast<uint64_t>(logicalSector) / blockSize;
    if (chunkRatio == 0 || dataBlocks == 0 || dataBlocks > (4ull << 20)) {
        err = "invalid VHDX BAT size";
        return nullptr;
    }
    const uint64_t batEntries = dataBlocks + (dataBlocks - 1) / chunkRatio;
    const uint64_t batBytes = batEntries * 8ull;
    if (batBytes > batLen) {
        err = "VHDX BAT out of range";
        return nullptr;
    }

    // Differencing VHDX may carry a trailing sector-bitmap BAT entry for the final chunk.
    const uint64_t numChunks = (dataBlocks + chunkRatio - 1) / chunkRatio;
    const uint64_t diffBatEntries = numChunks * (chunkRatio + 1);
    const uint64_t batReadBytes = hasParent
        ? std::min<uint64_t>(batLen, std::max<uint64_t>(batEntries, diffBatEntries) * 8ull)
        : batBytes;
    const uint64_t batReadEntries = batReadBytes / 8ull;

    std::vector<uint8_t> bat(static_cast<size_t>(batReadBytes));
    if (!backing->read(batOff, bat.data(), bat.size())) {
        err = "VHDX BAT read failed";
        return nullptr;
    }

    std::vector<VhdxBatBlock> blocks(static_cast<size_t>(dataBlocks));
    std::vector<uint64_t> chunkBitmapFileOffs;
    if (hasParent) chunkBitmapFileOffs.assign(static_cast<size_t>(numChunks), 0);

    uint64_t payloadIndex = 0;
    for (uint64_t i = 0; i < batEntries && payloadIndex < dataBlocks; ++i) {
        if (((i + 1) % (chunkRatio + 1)) == 0) continue; // sector bitmap entry
        const uint64_t entry = readLe64(bat.data() + static_cast<size_t>(i) * 8);
        const uint32_t state = static_cast<uint32_t>(entry & 7ull);
        const uint64_t virtOff = payloadIndex * blockSize;
        VhdxBatBlock blk;
        blk.state = static_cast<uint8_t>(state);
        if (state == 6 || state == 7) {
            const uint64_t fOff = (entry >> 20) * k1MiB;
            const uint64_t chunk = std::min<uint64_t>(blockSize, virtualSize - virtOff);
            if (fOff == 0 || fOff > fileSize || chunk > fileSize - fOff) {
                err = "VHDX payload block out of range";
                return nullptr;
            }
            blk.fileOff = fOff;
            if (state == 7) {
                if (!hasParent) {
                    err = "VHDX partially-present block requires differencing parent";
                    return nullptr;
                }
                const uint64_t chunkIdx = payloadIndex / chunkRatio;
                const uint64_t sbBatIdx = chunkIdx * (chunkRatio + 1) + chunkRatio;
                if (sbBatIdx >= batReadEntries) {
                    err = "VHDX partially-present block missing sector bitmap BAT entry";
                    return nullptr;
                }
                const uint64_t sbEntry = readLe64(bat.data() + static_cast<size_t>(sbBatIdx) * 8);
                const uint32_t sbState = static_cast<uint32_t>(sbEntry & 7ull);
                const uint64_t sbFileOff = (sbEntry >> 20) * k1MiB;
                if (sbState != 6 || sbFileOff == 0 || sbFileOff > fileSize ||
                    k1MiB > fileSize - sbFileOff) {
                    err = "VHDX partially-present block has invalid sector bitmap";
                    return nullptr;
                }
                chunkBitmapFileOffs[static_cast<size_t>(chunkIdx)] = sbFileOff;
            }
        }
        blocks[static_cast<size_t>(payloadIndex)] = blk;
        ++payloadIndex;
    }

    if (outSectorSize) *outSectorSize = logicalSector;
    return std::make_unique<VhdxByteSource>(std::move(backing), virtualSize, blockSize,
                                            logicalSector, chunkRatio, std::move(blocks),
                                            std::move(chunkBitmapFileOffs), std::move(parent));
}

std::unique_ptr<ByteSource> openVhdxByteSource(const std::string& path, std::string& err,
                                               uint32_t* outSectorSize) {
    std::vector<std::string> visited;
    return openVhdxByteSourceDepth(path, err, visited, outSectorSize);
}

bool extractVhdxPayload(const uint8_t* image, size_t n, std::vector<uint8_t>& payload,
                        std::string& err, const std::string& imagePath,
                        std::vector<std::string>& visited) {
    return extractVhdxPayloadImpl(image, n, payload, err, imagePath, visited);
}

std::vector<uint8_t> wrapVhdx(const std::vector<uint8_t>& payload, bool hasParent,
                              const std::string& parentRelative) {
    const uint64_t virtualSize = payload.size();
    const uint32_t blockSize = static_cast<uint32_t>(k1MiB);
    const uint32_t blocks = virtualSize == 0
        ? 0
        : static_cast<uint32_t>((virtualSize + blockSize - 1) / blockSize);
    const uint64_t metaOff = k1MiB;
    const uint64_t batOff = 2ull * k1MiB;
    uint64_t nextData = 3ull * k1MiB;

    const uint64_t absent = hasParent ? 0ull : 2ull;
    std::vector<uint64_t> bat(blocks, absent);
    std::vector<uint8_t> dataBlobs;
    for (uint32_t i = 0; i < blocks; ++i) {
        const size_t off = static_cast<size_t>(i) * blockSize;
        const size_t n = std::min(static_cast<size_t>(blockSize), payload.size() - off);
        bool used = false;
        for (size_t j = 0; j < n; ++j) {
            if (payload[off + j] != 0) {
                used = true;
                break;
            }
        }
        if (!used) continue;
        bat[i] = (nextData / k1MiB) << 20 | 6ull;
        std::vector<uint8_t> blk(blockSize, 0);
        std::memcpy(blk.data(), payload.data() + off, n);
        dataBlobs.insert(dataBlobs.end(), blk.begin(), blk.end());
        nextData += k1MiB;
    }

    std::vector<uint8_t> out(static_cast<size_t>(3ull * k1MiB), 0);
    std::memcpy(out.data(), "vhdxfile", 8);
    const char* creator = "byteback";
    for (size_t i = 0; creator[i]; ++i) {
        out[8 + i * 2] = static_cast<uint8_t>(creator[i]);
    }
    writeVhdxHeader(out.data() + k64KiB, 1);
    writeVhdxHeader(out.data() + 2 * k64KiB, 0);
    writeRegionTable(out.data() + 3 * k64KiB, metaOff, batOff);
    writeRegionTable(out.data() + 4 * k64KiB, metaOff, batOff);

    uint8_t* meta = out.data() + static_cast<size_t>(metaOff);
    std::memcpy(meta, "metadata", 8);
    const bool loc = hasParent && !parentRelative.empty();
    writeLe16(meta + 10, loc ? 6 : 5);
    constexpr uint32_t kItemBase = static_cast<uint32_t>(k64KiB);
    writeMetaEntry(meta + 32, kGuidFileParams, kItemBase, 8, 4);
    writeMetaEntry(meta + 64, kGuidVirtSize, kItemBase + 8, 8, 6);
    writeMetaEntry(meta + 96, kGuidDiskId, kItemBase + 16, 16, 6);
    writeMetaEntry(meta + 128, kGuidLogiSec, kItemBase + 32, 4, 6);
    writeMetaEntry(meta + 160, kGuidPhysSec, kItemBase + 36, 4, 6);
    writeLe32(meta + kItemBase, blockSize);
    writeLe32(meta + kItemBase + 4, hasParent ? 2u : 0u);
    writeLe64(meta + kItemBase + 8, virtualSize);
    std::memset(meta + kItemBase + 16, 0xAB, 16);
    writeLe32(meta + kItemBase + 32, 512);
    writeLe32(meta + kItemBase + 36, 512);
    if (loc) {
        const char* key = "relative_win32_path";
        const uint32_t kLen = static_cast<uint32_t>(std::strlen(key) * 2);
        const uint32_t vLen = static_cast<uint32_t>(parentRelative.size() * 2);
        const uint32_t kOff = 32;
        const uint32_t vOff = kOff + kLen;
        const uint32_t locLen = vOff + vLen;
        const uint32_t locOff = kItemBase + 40;
        writeMetaEntry(meta + 192, kGuidParentLocator, locOff, locLen, 4);
        uint8_t* pl = meta + locOff;
        std::memcpy(pl, kGuidParentType, 16);
        writeLe16(pl + 18, 1);
        writeLe32(pl + 20, kOff);
        writeLe32(pl + 24, vOff);
        writeLe16(pl + 28, static_cast<uint16_t>(kLen));
        writeLe16(pl + 30, static_cast<uint16_t>(vLen));
        for (uint32_t i = 0; key[i]; ++i) {
            pl[kOff + i * 2] = static_cast<uint8_t>(key[i]);
        }
        for (size_t i = 0; i < parentRelative.size(); ++i) {
            pl[vOff + i * 2] = static_cast<uint8_t>(parentRelative[i]);
        }
    }

    uint8_t* batp = out.data() + static_cast<size_t>(batOff);
    for (uint32_t i = 0; i < blocks; ++i) writeLe64(batp + static_cast<size_t>(i) * 8, bat[i]);
    out.insert(out.end(), dataBlobs.begin(), dataBlobs.end());
    return out;
}

} // namespace byteback