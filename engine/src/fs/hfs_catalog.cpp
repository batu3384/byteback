#include "fs/hfs_catalog.h"
#include "byteback_fs.h"
#include "forensic/audit_logger.h"
#include <zlib.h>
#include <algorithm>
#include <cstring>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace byteback {

namespace {

constexpr size_t kHfsCatalogForkOff = 272;
constexpr size_t kHfsExtentsForkOff = 192;
constexpr size_t kHfsAttributesForkOff = 352;
constexpr size_t kHfsPlusCatalogFileSize = 248; // Apple TN1150 HFSPlusCatalogFile
constexpr uint16_t kHfsDataForkType = 0;
constexpr uint16_t kHfsResourceForkType = 0xFF;
constexpr uint32_t kHfsAttrInlineData = 0x10u;
constexpr uint32_t kHfsHardLinkFileType = 0x686C6E6Bu; // 'hlnk'
constexpr uint32_t kHfsPlusCreator = 0x6866732Bu;      // 'hfs+'
constexpr uint32_t kHfsDecmpfsMagic = 0x636D7066u;     // "fpmc" LE
constexpr uint64_t kMaxHfsDecmpfsResident = 64ull * 1024 * 1024;

uint16_t be16(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}

uint32_t be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint64_t be64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

uint16_t le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t le64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

bool decompressHfsLzvn(const uint8_t* src, size_t srcLen, std::vector<uint8_t>& out,
                       size_t expectedLen) {
    if (expectedLen > kMaxHfsDecmpfsResident) return false;
    out.assign(expectedLen, 0);
    size_t sp = 0;
    size_t dp = 0;
    size_t dPrev = 0;

    while (sp < srcLen) {
        const uint8_t opc = src[sp];
        if (opc == 0x06u) break; // eos
        if (opc == 0x0Eu || opc == 0x16u) { // nop
            ++sp;
            continue;
        }
        if ((opc >= 0x70u && opc <= 0x7Fu) || (opc >= 0xD0u && opc <= 0xDFu) ||
            opc == 0x1Eu || opc == 0x26u || opc == 0x2Eu || opc == 0x36u || opc == 0x3Eu) {
            return false; // udef
        }
        if (opc == 0xE0u) { // lrg_l
            if (sp + 2 > srcLen) return false;
            const size_t L = static_cast<size_t>(src[sp + 1]) + 16u;
            sp += 2;
            if (sp + L > srcLen || dp + L > expectedLen) return false;
            if (L > 0) std::memcpy(out.data() + dp, src + sp, L);
            sp += L;
            dp += L;
            continue;
        }
        if (opc >= 0xE1u && opc <= 0xEFu) { // sml_l
            const size_t L = static_cast<size_t>(opc & 0x0Fu);
            sp += 1;
            if (sp + L > srcLen || dp + L > expectedLen) return false;
            if (L > 0) std::memcpy(out.data() + dp, src + sp, L);
            sp += L;
            dp += L;
            continue;
        }
        if (opc == 0xF0u) { // lrg_m
            if (sp + 2 > srcLen) return false;
            const size_t M = static_cast<size_t>(src[sp + 1]) + 16u;
            sp += 2;
            if (dPrev == 0 || dPrev > dp || dp + M > expectedLen) return false;
            for (size_t k = 0; k < M; ++k) out[dp + k] = out[dp - dPrev + k];
            dp += M;
            continue;
        }
        if (opc >= 0xF1u) { // sml_m
            const size_t M = static_cast<size_t>(opc & 0x0Fu);
            sp += 1;
            if (dPrev == 0 || dPrev > dp || dp + M > expectedLen) return false;
            for (size_t k = 0; k < M; ++k) out[dp + k] = out[dp - dPrev + k];
            dp += M;
            continue;
        }

        size_t L = 0;
        size_t M = 0;
        size_t D = 0;
        if (opc >= 0xA0u && opc <= 0xBFu) { // med_d
            if (sp + 3 > srcLen) return false;
            const uint16_t opc23 = le16(src + sp + 1);
            L = static_cast<size_t>((opc >> 3) & 0x03u);
            M = static_cast<size_t>(((opc & 0x07u) << 2) | (opc23 & 0x03u)) + 3u;
            D = static_cast<size_t>(opc23 >> 2);
            sp += 3;
        } else if ((opc & 0x07u) == 0x06u) { // pre_d
            L = static_cast<size_t>((opc >> 6) & 0x03u);
            M = static_cast<size_t>((opc >> 3) & 0x07u) + 3u;
            D = dPrev;
            sp += 1;
        } else if ((opc & 0x07u) == 0x07u) { // lrg_d
            if (sp + 3 > srcLen) return false;
            L = static_cast<size_t>((opc >> 6) & 0x03u);
            M = static_cast<size_t>((opc >> 3) & 0x07u) + 3u;
            D = static_cast<size_t>(le16(src + sp + 1));
            sp += 3;
        } else { // sml_d
            if (sp + 2 > srcLen) return false;
            L = static_cast<size_t>((opc >> 6) & 0x03u);
            M = static_cast<size_t>((opc >> 3) & 0x07u) + 3u;
            D = (static_cast<size_t>(opc & 0x07u) << 8) | static_cast<size_t>(src[sp + 1]);
            sp += 2;
        }

        if (sp + L > srcLen || dp + L > expectedLen) return false;
        if (L > 0) std::memcpy(out.data() + dp, src + sp, L);
        sp += L;
        dp += L;
        dPrev = D;
        if (D == 0 || D > dp || dp + M > expectedLen) return false;
        for (size_t k = 0; k < M; ++k) out[dp + k] = out[dp - D + k];
        dp += M;
    }

    if (dp != expectedLen) {
        out.clear();
        return false;
    }
    return true;
}

bool decompressHfsZlib(const uint8_t* src, size_t srcLen, std::vector<uint8_t>& out,
                       size_t expectedLen) {
    if (!src || srcLen == 0 || expectedLen > kMaxHfsDecmpfsResident) return false;
    out.assign(expectedLen, 0);
    if (expectedLen == 0) return true;
    z_stream strm{};
    if (inflateInit(&strm) != Z_OK) {
        out.clear();
        return false;
    }
    strm.next_in = const_cast<Bytef*>(src);
    strm.avail_in = static_cast<uInt>(std::min<size_t>(srcLen, static_cast<size_t>(UINT32_MAX)));
    strm.next_out = out.data();
    strm.avail_out = static_cast<uInt>(expectedLen);
    int ret = Z_OK;
    while (ret == Z_OK && strm.avail_out > 0) {
        ret = inflate(&strm, Z_FINISH);
        if (ret == Z_BUF_ERROR) break;
    }
    const size_t produced = static_cast<size_t>(strm.total_out);
    inflateEnd(&strm);
    if ((ret != Z_STREAM_END && produced != expectedLen) || produced != expectedLen) {
        out.clear();
        return false;
    }
    return true;
}

bool decompressHfsDecmpfs(const std::vector<uint8_t>& decmpfsAttr,
                          const std::vector<uint8_t>* rsrcFork,
                          uint64_t& uncompSizeOut,
                          std::vector<uint8_t>& out,
                          bool& usedRsrcOut) {
    out.clear();
    uncompSizeOut = 0;
    usedRsrcOut = false;
    if (decmpfsAttr.size() < 16) return false;
    if (le32(decmpfsAttr.data()) != kHfsDecmpfsMagic) return false;
    const uint32_t compType = le32(decmpfsAttr.data() + 4);
    const uint64_t uncompSize = le64(decmpfsAttr.data() + 8);
    uncompSizeOut = uncompSize;
    if (uncompSize == 0) return true;
    if (uncompSize > kMaxHfsDecmpfsResident) return false;

    const uint8_t* payload = decmpfsAttr.data() + 16;
    const size_t payloadLen = decmpfsAttr.size() - 16;

    if (compType == 3u) { // inline zlib (or 0xFF raw)
        if (payloadLen == 0) return false;
        if (payload[0] == 0xFFu) {
            if (payloadLen < 1u + uncompSize) return false;
            out.assign(payload + 1, payload + 1 + static_cast<size_t>(uncompSize));
            return true;
        }
        return decompressHfsZlib(payload, payloadLen, out, static_cast<size_t>(uncompSize));
    }

    if (compType == 7u) { // inline LZVN (or 0x06 raw)
        if (payloadLen == 0) return false;
        if (payload[0] == 0x06u) {
            if (payloadLen < 1u + uncompSize) return false;
            out.assign(payload + 1, payload + 1 + static_cast<size_t>(uncompSize));
            return true;
        }
        return decompressHfsLzvn(payload, payloadLen, out, static_cast<size_t>(uncompSize));
    }

    if (compType == 4u && rsrcFork && rsrcFork->size() >= 20) {
        const uint8_t* r = rsrcFork->data();
        const uint32_t dataOff = be32(r);
        if (dataOff < 16u || static_cast<uint64_t>(dataOff) + 4ull > rsrcFork->size()) return false;
        const uint32_t rsrcEntryLen = be32(r + dataOff);
        if (rsrcEntryLen < 4u ||
            static_cast<uint64_t>(dataOff) + 4ull + rsrcEntryLen > rsrcFork->size()) return false;
        const uint8_t* base = r + dataOff + 4u;
        const uint32_t numChunks = le32(base);
        const uint64_t expectedChunks = (uncompSize + 65535ull) / 65536ull;
        if (numChunks == 0 || numChunks != expectedChunks ||
            4ull + static_cast<uint64_t>(numChunks) * 8ull > rsrcEntryLen) return false;
        out.reserve(static_cast<size_t>(uncompSize));
        for (uint32_t c = 0; c < numChunks; ++c) {
            const uint32_t cOff = le32(base + 4u + static_cast<size_t>(c) * 8u);
            const uint32_t cLen = le32(base + 8u + static_cast<size_t>(c) * 8u);
            if (cLen == 0 || static_cast<uint64_t>(cOff) + cLen > rsrcEntryLen) {
                out.clear();
                return false;
            }
            const size_t chunkWant = static_cast<size_t>(
                std::min<uint64_t>(65536ull, uncompSize - out.size()));
            const uint8_t* cPtr = base + cOff;
            if (cPtr[0] == 0xFFu) {
                if (cLen < 1u + chunkWant) { out.clear(); return false; }
                out.insert(out.end(), cPtr + 1, cPtr + 1 + chunkWant);
            } else {
                std::vector<uint8_t> tmp;
                if (!decompressHfsZlib(cPtr, cLen, tmp, chunkWant)) { out.clear(); return false; }
                out.insert(out.end(), tmp.begin(), tmp.end());
            }
        }
        usedRsrcOut = (out.size() == uncompSize);
        return usedRsrcOut;
    }

    if (compType == 8u && rsrcFork && rsrcFork->size() >= 8) {
        const uint64_t expectedChunks = (uncompSize + 65535ull) / 65536ull;
        const uint64_t tableBytes = (expectedChunks + 1ull) * 4ull;
        const uint8_t* base = rsrcFork->data();
        size_t baseLen = rsrcFork->size();
        uint32_t firstOff = le32(base);
        if (firstOff != tableBytes && baseLen >= 20) {
            const uint32_t dataOff = be32(base);
            if (dataOff >= 16u && static_cast<uint64_t>(dataOff) + 4ull <= baseLen) {
                const uint32_t rlen = be32(base + dataOff);
                if (rlen >= 8u && static_cast<uint64_t>(dataOff) + 4ull + rlen <= baseLen &&
                    le32(base + dataOff + 4u) == tableBytes) {
                    base += dataOff + 4u;
                    baseLen = rlen;
                    firstOff = le32(base);
                }
            }
        }
        if (firstOff != tableBytes || tableBytes > baseLen) return false;
        out.reserve(static_cast<size_t>(uncompSize));
        for (uint64_t c = 0; c < expectedChunks; ++c) {
            const uint32_t cStart = le32(base + static_cast<size_t>(c) * 4u);
            const uint32_t cEnd = le32(base + static_cast<size_t>(c + 1) * 4u);
            if (cEnd <= cStart || cEnd > baseLen) { out.clear(); return false; }
            const uint32_t cLen = cEnd - cStart;
            const size_t chunkWant = static_cast<size_t>(
                std::min<uint64_t>(65536ull, uncompSize - out.size()));
            const uint8_t* cPtr = base + cStart;
            if (cPtr[0] == 0x06u && cLen == 1u + chunkWant) {
                out.insert(out.end(), cPtr + 1, cPtr + 1 + chunkWant);
            } else {
                std::vector<uint8_t> tmp;
                if (!decompressHfsLzvn(cPtr, cLen, tmp, chunkWant)) { out.clear(); return false; }
                out.insert(out.end(), tmp.begin(), tmp.end());
            }
        }
        usedRsrcOut = (out.size() == uncompSize);
        return usedRsrcOut;
    }

    return false;
}

int64_t hfsDateToUnix(uint32_t hfs) {
    constexpr uint32_t kHfsUnixDelta = 2082844800u;
    if (hfs < kHfsUnixDelta) return 0;
    return static_cast<int64_t>(hfs - kHfsUnixDelta);
}

struct HfsExtent {
    uint32_t startBlock = 0;
    uint32_t blockCount = 0;
};

struct HfsFork {
    uint64_t logicalSize = 0;
    std::vector<HfsExtent> extents;
};

bool readAt(DiskReader& reader, uint64_t offset, uint32_t size, std::vector<uint8_t>& out) {
    out.resize(size);
    auto res = reader.readBytes(offset, size, out.data());
    return readComplete(res, size);
}

bool parseFork(const uint8_t* data, HfsFork& fork) {
    fork.logicalSize = be64(data);
    fork.extents.clear();
    const uint8_t* ext = data + 16;
    // HFSPlusExtentDescriptor is 8 bytes (startBlock u32 + blockCount u32);
    // HFSPlusForkData holds 8 of them (80 bytes total).
    for (int i = 0; i < 8; ++i) {
        HfsExtent e;
        e.startBlock = be32(ext + i * 8);
        e.blockCount = be32(ext + i * 8 + 4);
        if (e.blockCount > 0) fork.extents.push_back(e);
    }
    return !fork.extents.empty() || fork.logicalSize > 0;
}

std::string utf16BeToUtf8(const uint8_t* data, uint16_t charCount) {
    std::string out;
    out.reserve(charCount);
    for (uint16_t i = 0; i < charCount; ++i) {
        uint16_t ch = be16(data + i * 2);
        if (ch < 0x80) out.push_back(static_cast<char>(ch));
        else if (ch < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (ch >> 6)));
            out.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xE0 | (ch >> 12)));
            out.push_back(static_cast<char>(0x80 | ((ch >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
        }
    }
    return out;
}

void forkToRuns(const HfsFork& fork, uint32_t blockSize, uint64_t partitionOffsetBytes,
                uint32_t sectorSize, std::vector<FileRecord::DataRun>& runs) {
    if (sectorSize == 0) sectorSize = 512;
    for (const auto& e : fork.extents) {
        if (e.blockCount == 0) continue;
        uint64_t byteOff = partitionOffsetBytes + static_cast<uint64_t>(e.startBlock) * blockSize;
        uint64_t startSector = byteOff / sectorSize;
        uint64_t sectorCount = (static_cast<uint64_t>(e.blockCount) * blockSize + sectorSize - 1) / sectorSize;
        if (sectorCount == 0) sectorCount = 1;
        runs.push_back({startSector, sectorCount});
    }
}

struct HfsPrivateInode {
    uint32_t backingFileId = 0;
    HfsFork dataFork;
    HfsFork rsrcFork;
    bool haveData = false;
    bool haveRsrc = false;
    int64_t createdAt = 0;
    int64_t modifiedAt = 0;
};

struct HfsHardLinkPending {
    uint32_t fileId = 0;
    uint32_t parentId = 0;
    std::string name;
    std::string fullPath;
    uint32_t inodeNum = 0;
    int64_t createdAt = 0;
    int64_t modifiedAt = 0;
    bool unused = false;
    bool fromJournal = false;
};

struct CatalogCtx {
    DiskReader* reader = nullptr;
    uint64_t partitionOffset = 0;
    uint32_t blockSize = 4096;
    uint32_t sectorSize = 512;
    FileSystemParser::FileRecordCallback* callback = nullptr;
    std::atomic<bool>* isRunning = nullptr;
    std::unordered_map<uint32_t, std::string> paths;
    std::unordered_set<uint32_t> seenFileIds;
    HfsFork catalogFileFork;
    HfsFork extentsFileFork;
    HfsFork attributesFileFork;
    bool hasExtentsFile = false;
    bool hasAttributesFile = false;
    bool catalogForkMapped = false;
    uint32_t catalogNodeSize = 4096;
    bool extentsForkMapped = false;
    uint32_t extentsNodeSize = 4096;
    bool attributesForkMapped = false;
    uint32_t attributesNodeSize = 4096;
    int fileCount = 0;
    int maxFiles = 0;
    bool emittedLimit = false;
    bool catalogUnread = false;
    bool emittedVolName = false;
    uint32_t privateDataFolderId = 0;
    std::unordered_map<uint32_t, std::vector<uint8_t>> decmpfsAttrs;
    std::unordered_map<uint32_t, std::unordered_map<uint32_t, HfsPrivateInode>> privateInodesByParent;
    std::vector<HfsHardLinkPending> pendingHardLinks;
    // ponytail: visited sets stop cycles/fanout at the source; the global
    // budget remains only as a memory guard for genuinely huge trees.
    // Catalog nodes persist; extent nodes reset per file (the shared
    // overflow B-tree is re-walked for every file with many extents).
    size_t nodesVisited = 0;
    std::unordered_set<uint32_t> visitedNodes;
    std::unordered_set<uint32_t> extentWalkNodes;
    std::unordered_set<uint32_t> attrWalkNodes;
};

constexpr size_t kHfsMaxNodeVisits = 1u << 20;

bool isHfsPrivateDataName(const std::string& name) {
    static const std::string kPrivateName("\0\0\0\0HFS+ Private Data", 21);
    return name == kPrivateName;
}

bool parsePrivateInodeName(const std::string& name, uint32_t& inodeNumOut) {
    if (name.size() <= 5 || name.compare(0, 5, "iNode") != 0) return false;
    uint64_t val = 0;
    for (size_t i = 5; i < name.size(); ++i) {
        const char ch = name[i];
        if (ch < '0' || ch > '9') return false;
        val = val * 10u + static_cast<uint64_t>(ch - '0');
        if (val > UINT32_MAX) return false;
    }
    inodeNumOut = static_cast<uint32_t>(val);
    return true;
}

bool walkExtentNode(CatalogCtx& ctx, uint32_t block, int depth,
                    uint32_t fileId, uint16_t forkType, HfsFork& fork);

bool readForkNode(DiskReader& reader, uint64_t partitionOffset, uint32_t blockSize,
                  const HfsFork& fork, uint32_t nodeNum, uint32_t nodeSize,
                  std::vector<uint8_t>& out) {
    if (nodeSize < 512 || nodeSize > 65536 || blockSize == 0) return false;
    out.assign(nodeSize, 0);
    uint64_t logicalOff = static_cast<uint64_t>(nodeNum) * nodeSize;
    uint32_t filled = 0;
    uint64_t cursor = 0;
    for (const auto& e : fork.extents) {
        const uint64_t extBytes = static_cast<uint64_t>(e.blockCount) * blockSize;
        if (logicalOff + filled >= cursor + extBytes) {
            cursor += extBytes;
            continue;
        }
        const uint64_t inExt = (logicalOff + filled) - cursor;
        const uint32_t take = static_cast<uint32_t>(
            std::min<uint64_t>(nodeSize - filled, extBytes - inExt));
        const uint64_t diskOff = partitionOffset + static_cast<uint64_t>(e.startBlock) * blockSize + inExt;
        auto res = reader.readBytes(diskOff, take, out.data() + filled);
        if (!readComplete(res, take)) return false;
        filled += take;
        if (filled >= nodeSize) return true;
        cursor += extBytes;
    }
    return filled >= nodeSize;
}

bool appendOverflowExtents(CatalogCtx& ctx, uint32_t fileId, uint16_t forkType, HfsFork& fork);

bool readForkBytes(CatalogCtx& ctx, uint32_t fileId, uint16_t forkType, HfsFork& fork,
                   std::vector<uint8_t>& out) {
    out.clear();
    if (fork.logicalSize == 0 || fork.logicalSize > kMaxHfsDecmpfsResident) return false;
    appendOverflowExtents(ctx, fileId, forkType, fork);
    out.assign(static_cast<size_t>(fork.logicalSize), 0);
    uint64_t copied = 0;
    for (const auto& e : fork.extents) {
        if (copied >= fork.logicalSize) break;
        if (e.blockCount == 0) continue;
        const uint64_t extBytes = static_cast<uint64_t>(e.blockCount) * ctx.blockSize;
        const uint64_t take = std::min<uint64_t>(extBytes, fork.logicalSize - copied);
        const uint64_t diskOff = ctx.partitionOffset + static_cast<uint64_t>(e.startBlock) * ctx.blockSize;
        auto res = ctx.reader->readBytes(diskOff, static_cast<uint32_t>(take),
                                         out.data() + static_cast<size_t>(copied));
        if (!readComplete(res, take)) {
            out.clear();
            return false;
        }
        copied += take;
    }
    return copied == fork.logicalSize;
}

void parseAttrRecord(CatalogCtx& ctx, const uint8_t* rec, uint16_t recLen) {
    // Apple TN1150 HFSPlusAttrKey:
    //   keyLength u16 @0, pad u16 @2, fileID u32 @4, startBlock u32 @8,
    //   attrNameLen u16 @12 (UTF-16 chars), attrName[attrNameLen] @14
    if (recLen < 16) return;
    const uint16_t keyLen = be16(rec);
    if (keyLen < 12 || static_cast<size_t>(2) + keyLen > recLen) return;
    const uint32_t fileId = be32(rec + 4);
    const uint32_t startBlock = be32(rec + 8);
    if (fileId == 0 || startBlock != 0) return;
    const uint16_t attrNameLen = be16(rec + 12);
    if (attrNameLen == 0 || static_cast<uint32_t>(12) + static_cast<uint32_t>(attrNameLen) * 2u > keyLen) {
        return;
    }
    const std::string attrName = utf16BeToUtf8(rec + 14, attrNameLen);
    if (attrName != "com.apple.decmpfs") return;

    const uint8_t* val = rec + 2 + keyLen;
    const uint16_t valLen = static_cast<uint16_t>(recLen - (2 + keyLen));
    // HFSPlusAttrData: recordType u32 @0 (0x10 = inline), reserved[2] @4, attrSize u32 @12, attrData @16
    if (valLen < 16 || be32(val) != kHfsAttrInlineData) return;
    const uint32_t attrSize = be32(val + 12);
    if (attrSize < 16 || static_cast<uint64_t>(16) + attrSize > valLen) return;
    ctx.decmpfsAttrs[fileId].assign(val + 16, val + 16 + attrSize);
}

bool walkAttributesNode(CatalogCtx& ctx, uint32_t block, int depth) {
    if (ctx.isRunning && !(*ctx.isRunning)) return false;
    if (depth > 24) return true;
    if (!ctx.attrWalkNodes.insert(block).second) return true;
    if (++ctx.nodesVisited > kHfsMaxNodeVisits) return false;

    std::vector<uint8_t> node;
    const uint32_t nsz = ctx.attributesForkMapped ? ctx.attributesNodeSize : ctx.blockSize;
    const bool readOk = ctx.attributesForkMapped
        ? readForkNode(*ctx.reader, ctx.partitionOffset, ctx.blockSize, ctx.attributesFileFork, block, nsz, node)
        : readAt(*ctx.reader, ctx.partitionOffset + static_cast<uint64_t>(block) * ctx.blockSize, nsz, node);
    if (!readOk || node.size() < 14) return true;

    const uint8_t kind = node[8];
    const uint16_t numRecords = be16(node.data() + 10);
    if (numRecords == 0 || !hfsOffsetTableFits(nsz, numRecords)) return true;

    std::vector<uint16_t> offsets(numRecords + 1);
    const size_t offTable = nsz - static_cast<size_t>(numRecords + 1) * 2;
    for (uint16_t i = 0; i <= numRecords; ++i) {
        offsets[i] = be16(node.data() + offTable + i * 2);
    }

    if (kind == 0xFF) {
        for (uint16_t i = 0; i < numRecords; ++i) {
            const uint16_t start = offsets[i];
            const uint16_t end = offsets[i + 1];
            if (end <= start || end > nsz) continue;
            parseAttrRecord(ctx, node.data() + start, static_cast<uint16_t>(end - start));
        }
        return true;
    }

    if (kind == 0) {
        for (uint16_t i = 0; i < numRecords; ++i) {
            const uint16_t start = offsets[i];
            const uint16_t end = offsets[i + 1];
            if (end <= start + 4 || end > nsz) continue;
            const uint32_t child = be32(node.data() + end - 4);
            if (!walkAttributesNode(ctx, child, depth + 1)) return false;
        }
    }
    return true;
}

void loadAttributesDecmpfs(CatalogCtx& ctx) {
    if (!ctx.hasAttributesFile || ctx.attributesFileFork.extents.empty()) return;
    uint32_t root = ctx.attributesFileFork.extents.front().startBlock;
    ctx.attributesForkMapped = false;
    ctx.attributesNodeSize = ctx.blockSize;
    std::vector<uint8_t> hdr0;
    if (readAt(*ctx.reader, ctx.partitionOffset + static_cast<uint64_t>(root) * ctx.blockSize,
               ctx.blockSize, hdr0) &&
        hdr0.size() >= 36 && hdr0[8] == 1) {
        const uint32_t rn = be32(hdr0.data() + 16);
        const uint16_t ns = be16(hdr0.data() + 32);
        if (rn > 0 && ns >= 512 && ns <= 65536) {
            ctx.attributesForkMapped = true;
            ctx.attributesNodeSize = ns;
            root = rn;
        }
    }
    ctx.attrWalkNodes.clear();
    walkAttributesNode(ctx, root, 0);
}

bool appendOverflowExtents(CatalogCtx& ctx, uint32_t fileId, uint16_t forkType, HfsFork& fork) {
    if (!ctx.hasExtentsFile || ctx.extentsFileFork.extents.empty()) return false;
    uint64_t mapped = 0;
    for (const auto& e : fork.extents) mapped += static_cast<uint64_t>(e.blockCount) * ctx.blockSize;
    if (fork.logicalSize <= mapped) return false;
    if (fork.extents.size() < 8) return false;
    if (fork.extents.back().blockCount == 0) return false;

    HfsFork extra;
    uint32_t root = ctx.extentsFileFork.extents.front().startBlock;
    ctx.extentsForkMapped = false;
    ctx.extentsNodeSize = ctx.blockSize;
    std::vector<uint8_t> hdr0;
    if (readAt(*ctx.reader, ctx.partitionOffset + static_cast<uint64_t>(root) * ctx.blockSize,
               ctx.blockSize, hdr0) &&
        hdr0.size() >= 36 && hdr0[8] == 1) {
        // Real HFS+ kBTHeaderNode at node 0: BTHeaderRec @14 (rootNode @+2, nodeSize @+18).
        const uint32_t rn = be32(hdr0.data() + 16);
        const uint16_t ns = be16(hdr0.data() + 32);
        if (rn > 0 && ns >= 512 && ns <= 65536) {
            ctx.extentsForkMapped = true;
            ctx.extentsNodeSize = ns;
            root = rn;
        }
    }
    ctx.extentWalkNodes.clear();
    if (!walkExtentNode(ctx, root, 0, fileId, forkType, extra)) return false;
    for (const auto& e : extra.extents) {
        if (e.blockCount > 0) fork.extents.push_back(e);
    }
    return !extra.extents.empty();
}

bool parseExtentRecord(const uint8_t* rec, uint16_t recLen,
                       uint32_t fileId, uint16_t forkType, HfsFork& fork) {
    if (recLen < 8) return true;
    uint16_t keyLen = be16(rec);
    if (keyLen < 6 || keyLen + 2 > recLen) return true;
    // HFSPlusExtentKey: forkType u8, pad u8, fileID u32, startBlock u32.
    uint8_t recFork = rec[2];
    uint32_t recFile = be32(rec + 4);
    if (recFile != fileId || recFork != (forkType & 0xFF)) return true;
    const uint8_t* val = rec + 2 + keyLen;
    uint16_t valLen = recLen - (2 + keyLen);
    if (valLen < 64) return true; // HFSPlusExtentRecord = 8 descriptors x 8 bytes
    for (int i = 0; i < 8; ++i) {
        HfsExtent e;
        e.startBlock = be32(val + i * 8);
        e.blockCount = be32(val + i * 8 + 4);
        if (e.blockCount > 0) fork.extents.push_back(e);
    }
    return true;
}

bool walkExtentNode(CatalogCtx& ctx, uint32_t block, int depth,
                    uint32_t fileId, uint16_t forkType, HfsFork& fork) {
    if (ctx.isRunning && !(*ctx.isRunning)) return false;
    if (depth > 24) return true;
    if (!ctx.extentWalkNodes.insert(block).second) return true;
    if (++ctx.nodesVisited > kHfsMaxNodeVisits) return false;

    std::vector<uint8_t> node;
    const uint32_t nsz = ctx.extentsForkMapped ? ctx.extentsNodeSize : ctx.blockSize;
    bool readOk = ctx.extentsForkMapped
        ? readForkNode(*ctx.reader, ctx.partitionOffset, ctx.blockSize, ctx.extentsFileFork, block, nsz, node)
        : readAt(*ctx.reader, ctx.partitionOffset + static_cast<uint64_t>(block) * ctx.blockSize, nsz, node);
    if (!readOk) {
        ctx.catalogUnread = true;
        return true;
    }

    uint8_t kind = node[8];  // BTNodeDescriptor: forwardLink(4) backLink(4) kind(1) height(1) numRecords(2)
    uint16_t numRecords = be16(node.data() + 10);
    if (numRecords == 0) return true;
    if (!hfsOffsetTableFits(nsz, numRecords)) return true;

    std::vector<uint16_t> offsets(numRecords + 1);
    size_t offTable = nsz - static_cast<size_t>(numRecords + 1) * 2;
    for (uint16_t i = 0; i <= numRecords; ++i) {
        offsets[i] = be16(node.data() + offTable + i * 2);
    }

    if (kind == 0xFF) {
        for (uint16_t i = 0; i < numRecords; ++i) {
            uint16_t start = offsets[i];
            uint16_t end = offsets[i + 1];
            if (end <= start || end > nsz) continue;
            if (!parseExtentRecord(node.data() + start, static_cast<uint16_t>(end - start),
                                   fileId, forkType, fork)) {
                return false;
            }
        }
        return true;
    }

    if (kind == 0) {
        for (uint16_t i = 0; i < numRecords; ++i) {
            uint16_t start = offsets[i];
            uint16_t end = offsets[i + 1];
            if (end <= start + 4 || end > nsz) continue;
            uint32_t child = be32(node.data() + end - 4);
            if (!walkExtentNode(ctx, child, depth + 1, fileId, forkType, fork)) return false;
        }
    }
    return true;
}

bool walkCatalogNode(CatalogCtx& ctx, uint32_t block, int depth);

bool parseCatalogRecord(CatalogCtx& ctx, const uint8_t* rec, uint16_t recLen, bool unused = false,
                        bool fromJournal = false) {
    if (recLen < 8) return true;
    uint16_t keyLen = be16(rec);
    if (keyLen < 6 || keyLen + 2 > recLen) return true;
    uint32_t parentId = be32(rec + 2);
    uint16_t nameLen = be16(rec + 6);
    // Apple TN1150 HFSUniStr255.length is UTF-16 character count (keyLen == 6 + 2*nameLen).
    // Also accept legacy byte-length fixtures where keyLen == 6 + nameLen.
    uint16_t charCount = 0;
    if (static_cast<uint32_t>(6) + static_cast<uint32_t>(nameLen) * 2u == keyLen &&
        static_cast<uint32_t>(8) + static_cast<uint32_t>(nameLen) * 2u <= recLen) {
        charCount = nameLen;
    } else if (static_cast<uint32_t>(6) + nameLen <= keyLen &&
               static_cast<uint32_t>(8) + nameLen <= recLen) {
        charCount = static_cast<uint16_t>(nameLen / 2);
    } else {
        return true;
    }
    std::string name = utf16BeToUtf8(rec + 8, charCount);
    const uint8_t* val = rec + 2 + keyLen;
    uint16_t valLen = recLen - (2 + keyLen);
    if (valLen < 2) return true;
    uint16_t recType = be16(val);
    if (recType != 1 && recType != 2 && recType != 3 && recType != 4) return true;
    if (unused && recType != 2) return true;
    if (ctx.maxFiles > 0 && recType == 2 && ctx.fileCount >= ctx.maxFiles) {
        if (!ctx.emittedLimit && ctx.callback) {
            FileRecord sentinel{};
            sentinel.id = -1;
            sentinel.parentId = -1;
            sentinel.name = "[HFS] catalog truncated at " + std::to_string(ctx.maxFiles);
            sentinel.path = "/";
            sentinel.source = "hfs_limit";
            sentinel.category = "System";
            sentinel.status = 1;
            sentinel.confidence = 100;
            (*ctx.callback)(sentinel);
            ctx.emittedLimit = true;
            forensic::AuditLogger::GetInstance().LogEvent(
                "HFS_CATALOG_TRUNCATED | count=" + std::to_string(ctx.fileCount) +
                " | max=" + std::to_string(ctx.maxFiles));
        }
        return false;
    }

    std::string parentPath = "/";
    auto pit = ctx.paths.find(parentId);
    if (pit != ctx.paths.end()) parentPath = pit->second;
    std::string fullPath = parentPath;
    if (!fullPath.empty() && fullPath.back() != '/') fullPath += '/';
    fullPath += name;

    auto registerFolderThread = [&]() {
        if (valLen < 10) return;
        uint32_t realParent = be32(val + 4);
        uint16_t vNameLen = be16(val + 8);
        if (vNameLen == 0) return;
        uint16_t vChars = (static_cast<uint32_t>(10) + static_cast<uint32_t>(vNameLen) * 2u <= valLen)
            ? vNameLen
            : ((static_cast<uint32_t>(10) + vNameLen <= valLen) ? static_cast<uint16_t>(vNameLen / 2) : 0);
        if (vChars == 0) return;
        std::string vName = utf16BeToUtf8(val + 10, vChars);
        if (vName.empty()) return;
        std::string vp = ctx.paths.count(realParent) ? ctx.paths[realParent] : "/";
        if (!vp.empty() && vp.back() != '/') vp += '/';
        ctx.paths[parentId] = vp + vName;
    };

    auto registerFolderRecord = [&](uint32_t folderId) {
        if (folderId != 0) {
            ctx.paths[folderId] = fullPath;
            if (isHfsPrivateDataName(name)) {
                ctx.privateDataFolderId = folderId;
            }
        }
        if (parentId == 1 && !name.empty() && !ctx.emittedVolName && ctx.callback) {
            FileRecord fr;
            fr.id = -1;
            fr.parentId = 1;
            fr.name = name;
            fr.path = "/";
            fr.status = 1;
            fr.confidence = 5;
            fr.category = "System";
            fr.source = kHfsVolNameSource;
            (*ctx.callback)(fr);
            ctx.emittedVolName = true;
        }
    };

    // Apple TN1150 record types:
    //   1 = kHFSPlusFolderRecord (88 bytes, folderID @8)
    //   2 = kHFSPlusFileRecord (248 bytes, fileID @8, dataFork @88, rsrcFork @168)
    //   3 = kHFSPlusFolderThreadRecord (parentID @4, nodeName @8)
    //   4 = kHFSPlusFileThreadRecord (also legacy synthetic folder in unit fixtures)
    if (recType == 3) {
        registerFolderThread();
        return true;
    }
    if (recType == 1) {
        if (ctx.catalogForkMapped || (valLen >= 88 && !name.empty())) {
            registerFolderRecord(be32(val + 8));
        } else {
            registerFolderThread();
        }
        return true;
    }
    if (recType == 4) {
        if (!ctx.catalogForkMapped && valLen >= 16 && !name.empty()) {
            registerFolderRecord(be32(val + 12));
        }
        return true;
    }

    // File record (recType == 2).
    if (name.empty()) return true;
    const bool useTn1150 = ctx.catalogForkMapped ||
        (valLen >= kHfsPlusCatalogFileSize && be32(val + 8) != 0) ||
        (valLen >= 88 + 80 && be32(val + 8) != 0 && be32(val + 12) != 0 &&
         be64(val + 88) > 0 && be64(val + 92) == 0);
    const size_t fileIdOff = useTn1150 ? 8u : 12u;
    const size_t createOff = useTn1150 ? 12u : 16u;
    const size_t modOff = useTn1150 ? 16u : 20u;
    const size_t inodeNumOff = useTn1150 ? 44u : 48u;
    const size_t fdTypeOff = useTn1150 ? 48u : 52u;
    const size_t fdCreatorOff = useTn1150 ? 52u : 56u;
    const size_t dataForkOff = useTn1150 ? 88u : 92u;
    const size_t rsrcForkOff = useTn1150 ? 168u : 172u;
    if (valLen < dataForkOff + 80) return true;
    uint32_t fileId = be32(val + fileIdOff);
    if (fileId == 0 || ctx.seenFileIds.count(fileId)) return true;
    HfsFork dataFork;
    const bool haveData = parseFork(val + dataForkOff, dataFork);
    HfsFork rsrcFork;
    const bool haveRsrc = valLen >= rsrcForkOff + 80 && parseFork(val + rsrcForkOff, rsrcFork);
    const int64_t createdAt = (valLen >= createOff + 4) ? hfsDateToUnix(be32(val + createOff)) : 0;
    const int64_t modifiedAt = (valLen >= modOff + 4) ? hfsDateToUnix(be32(val + modOff)) : 0;

    // Hard-link entry: Finder fileType == 'hlnk' and fileCreator == 'hfs+' with
    // permissions.special.iNodeNum pointing into "\0\0\0\0HFS+ Private Data/iNode<N>".
    if (valLen >= fdCreatorOff + 4 &&
        be32(val + fdTypeOff) == kHfsHardLinkFileType &&
        be32(val + fdCreatorOff) == kHfsPlusCreator) {
        const uint32_t inodeNum = be32(val + inodeNumOff);
        if (inodeNum != 0) {
            ctx.pendingHardLinks.push_back(
                {fileId, parentId, name, fullPath, inodeNum, createdAt, modifiedAt, unused, fromJournal});
            ctx.seenFileIds.insert(fileId);
            return true;
        }
    }

    // Backing inode file inside "\0\0\0\0HFS+ Private Data" (named "iNode<decimal>").
    uint32_t privInodeNum = 0;
    if (parsePrivateInodeName(name, privInodeNum) &&
        (haveData || haveRsrc || ctx.decmpfsAttrs.count(fileId) != 0)) {
        HfsPrivateInode pin;
        pin.backingFileId = fileId;
        pin.dataFork = dataFork;
        pin.rsrcFork = rsrcFork;
        pin.haveData = haveData;
        pin.haveRsrc = haveRsrc;
        pin.createdAt = createdAt;
        pin.modifiedAt = modifiedAt;
        ctx.privateInodesByParent[parentId][privInodeNum] = std::move(pin);
        if (ctx.privateDataFolderId != 0 && parentId == ctx.privateDataFolderId) {
            ctx.seenFileIds.insert(fileId);
            return true;
        }
    }

    auto emitDecmpfsIfPresent = [&](uint32_t attrFileId, HfsFork& rf, bool rfPresent,
                                    uint32_t recParentId, const std::string& recName,
                                    const std::string& recPath, int64_t cAt, int64_t mAt,
                                    bool isUnused, bool isJournal, bool& consumedRsrc) -> bool {
        consumedRsrc = false;
        auto dit = ctx.decmpfsAttrs.find(attrFileId);
        if (dit == ctx.decmpfsAttrs.end()) return false;
        std::vector<uint8_t> rsrcBytes;
        const std::vector<uint8_t>* rsrcPtr = nullptr;
        if (rfPresent && readForkBytes(ctx, attrFileId, kHfsResourceForkType, rf, rsrcBytes)) {
            rsrcPtr = &rsrcBytes;
        }
        uint64_t uncompSize = 0;
        std::vector<uint8_t> inflated;
        bool usedRsrc = false;
        if (!decompressHfsDecmpfs(dit->second, rsrcPtr, uncompSize, inflated, usedRsrc)) {
            return false;
        }
        if (ctx.maxFiles > 0 && ctx.fileCount >= ctx.maxFiles) return true;
        FileRecord fr;
        fr.id = -1;
        fr.parentId = recParentId;
        fr.name = recName;
        auto dot = recName.find_last_of('.');
        fr.extension = (dot != std::string::npos && dot + 1 < recName.size())
            ? recName.substr(dot + 1) : "";
        fr.path = recPath;
        fr.sizeBytes = uncompSize;
        fr.residentData = std::move(inflated);
        if (isJournal) {
            fr.status = 0;
            fr.confidence = 50;
            fr.source = kHfsJournalSource;
        } else if (isUnused) {
            fr.status = 0;
            fr.confidence = 48;
            fr.source = kHfsCatalogUnusedSource;
        } else {
            fr.status = 1;
            fr.confidence = 85;
            fr.source = "hfs_catalog";
        }
        fr.category = "File";
        fr.createdAt = cAt;
        fr.modifiedAt = mAt;
        (*ctx.callback)(fr);
        ++ctx.fileCount;
        consumedRsrc = usedRsrc;
        return true;
    };

    const bool hasDecmpfsAttr = ctx.decmpfsAttrs.count(fileId) != 0;
    if (!haveData && !haveRsrc && !hasDecmpfsAttr) return true;

    auto emitFork = [&](HfsFork& fork, uint16_t forkType, const std::string& recName,
                        const std::string& recPath) {
        if (ctx.maxFiles > 0 && ctx.fileCount >= ctx.maxFiles) return;
        appendOverflowExtents(ctx, fileId, forkType, fork);
        FileRecord fr;
        fr.id = -1;
        fr.parentId = parentId;
        fr.name = recName;
        auto dot = recName.find_last_of('.');
        fr.extension = (dot != std::string::npos && dot + 1 < recName.size())
            ? recName.substr(dot + 1) : "";
        fr.path = recPath;
        fr.sizeBytes = fork.logicalSize;
        forkToRuns(fork, ctx.blockSize, ctx.partitionOffset, ctx.sectorSize, fr.runs);
        if (!fr.runs.empty()) {
            fr.startSector = fr.runs.front().startSector;
            uint64_t end = fr.startSector;
            for (const auto& r : fr.runs) end = std::max(end, r.startSector + r.sectorCount);
            fr.endSector = end;
        }
        if (fromJournal) {
            fr.status = 0;
            fr.confidence = 50;
            fr.source = kHfsJournalSource;
        } else if (unused) {
            fr.status = 0;
            fr.confidence = 48;
            fr.source = kHfsCatalogUnusedSource;
        } else if (fr.runs.empty() && fork.logicalSize > 0) {
            fr.status = 0;
            fr.confidence = 30;
            fr.source = "hfs_catalog";
        } else {
            fr.status = 1;
            fr.confidence = 85;
            fr.source = "hfs_catalog";
        }
        fr.category = "File";
        fr.createdAt = createdAt;
        fr.modifiedAt = modifiedAt;
        (*ctx.callback)(fr);
        ++ctx.fileCount;
    };

    bool consumedRsrc = false;
    const bool emittedDecmpfs = hasDecmpfsAttr &&
        emitDecmpfsIfPresent(fileId, rsrcFork, haveRsrc, parentId, name, fullPath,
                             createdAt, modifiedAt, unused, fromJournal, consumedRsrc);
    if (!emittedDecmpfs && haveData) emitFork(dataFork, kHfsDataForkType, name, fullPath);
    if (haveRsrc && !consumedRsrc) emitFork(rsrcFork, kHfsResourceForkType, name + ".rsrc", fullPath + ".rsrc");
    ctx.seenFileIds.insert(fileId);
    return true;
}

void resolvePendingHardLinks(CatalogCtx& ctx) {
    if (ctx.pendingHardLinks.empty() || !ctx.callback) return;
    const std::unordered_map<uint32_t, HfsPrivateInode>* privMap = nullptr;
    if (ctx.privateDataFolderId != 0) {
        auto it = ctx.privateInodesByParent.find(ctx.privateDataFolderId);
        if (it != ctx.privateInodesByParent.end()) privMap = &it->second;
    }
    auto findInode = [&](uint32_t inodeNum) -> HfsPrivateInode* {
        if (privMap) {
            auto it = ctx.privateInodesByParent[ctx.privateDataFolderId].find(inodeNum);
            if (it != ctx.privateInodesByParent[ctx.privateDataFolderId].end()) return &it->second;
        }
        for (auto& kv : ctx.privateInodesByParent) {
            auto it = kv.second.find(inodeNum);
            if (it != kv.second.end()) return &it->second;
        }
        return nullptr;
    };

    for (const auto& hl : ctx.pendingHardLinks) {
        if (ctx.maxFiles > 0 && ctx.fileCount >= ctx.maxFiles) break;
        HfsPrivateInode* pin = findInode(hl.inodeNum);
        if (!pin) continue;

        const uint32_t attrOwner = ctx.decmpfsAttrs.count(pin->backingFileId)
            ? pin->backingFileId
            : hl.fileId;
        auto dit = ctx.decmpfsAttrs.find(attrOwner);
        if (dit != ctx.decmpfsAttrs.end()) {
            std::vector<uint8_t> rsrcBytes;
            const std::vector<uint8_t>* rsrcPtr = nullptr;
            HfsFork rCopy = pin->rsrcFork;
            if (pin->haveRsrc &&
                readForkBytes(ctx, pin->backingFileId, kHfsResourceForkType, rCopy, rsrcBytes)) {
                rsrcPtr = &rsrcBytes;
            }
            uint64_t uncompSize = 0;
            std::vector<uint8_t> inflated;
            bool usedRsrc = false;
            if (decompressHfsDecmpfs(dit->second, rsrcPtr, uncompSize, inflated, usedRsrc)) {
                FileRecord fr;
                fr.id = -1;
                fr.parentId = hl.parentId;
                fr.name = hl.name;
                auto dot = hl.name.find_last_of('.');
                fr.extension = (dot != std::string::npos && dot + 1 < hl.name.size())
                    ? hl.name.substr(dot + 1) : "";
                fr.path = hl.fullPath;
                fr.sizeBytes = uncompSize;
                fr.residentData = std::move(inflated);
                fr.status = (hl.fromJournal || hl.unused) ? 0 : 1;
                fr.confidence = hl.fromJournal ? 50 : (hl.unused ? 48 : 85);
                fr.source = hl.fromJournal ? kHfsJournalSource
                          : (hl.unused ? kHfsCatalogUnusedSource : "hfs_catalog");
                fr.category = "File";
                fr.createdAt = hl.createdAt ? hl.createdAt : pin->createdAt;
                fr.modifiedAt = hl.modifiedAt ? hl.modifiedAt : pin->modifiedAt;
                (*ctx.callback)(fr);
                ++ctx.fileCount;
                continue;
            }
        }

        if (pin->haveData) {
            HfsFork dCopy = pin->dataFork;
            appendOverflowExtents(ctx, pin->backingFileId, kHfsDataForkType, dCopy);
            FileRecord fr;
            fr.id = -1;
            fr.parentId = hl.parentId;
            fr.name = hl.name;
            auto dot = hl.name.find_last_of('.');
            fr.extension = (dot != std::string::npos && dot + 1 < hl.name.size())
                ? hl.name.substr(dot + 1) : "";
            fr.path = hl.fullPath;
            fr.sizeBytes = dCopy.logicalSize;
            forkToRuns(dCopy, ctx.blockSize, ctx.partitionOffset, ctx.sectorSize, fr.runs);
            if (!fr.runs.empty()) {
                fr.startSector = fr.runs.front().startSector;
                uint64_t end = fr.startSector;
                for (const auto& r : fr.runs) end = std::max(end, r.startSector + r.sectorCount);
                fr.endSector = end;
            }
            fr.status = (hl.fromJournal || hl.unused) ? 0 : 1;
            fr.confidence = hl.fromJournal ? 50 : (hl.unused ? 48 : 85);
            fr.source = hl.fromJournal ? kHfsJournalSource
                      : (hl.unused ? kHfsCatalogUnusedSource : "hfs_catalog");
            fr.category = "File";
            fr.createdAt = hl.createdAt ? hl.createdAt : pin->createdAt;
            fr.modifiedAt = hl.modifiedAt ? hl.modifiedAt : pin->modifiedAt;
            (*ctx.callback)(fr);
            ++ctx.fileCount;
        }
    }
    ctx.pendingHardLinks.clear();
}

bool scanUnusedLeafSlack(CatalogCtx& ctx, const uint8_t* node, uint32_t blockSize,
                         uint16_t numRecords, const std::vector<uint16_t>& offsets) {
    const size_t offTable = blockSize - static_cast<size_t>(numRecords + 1) * 2;
    size_t usedEnd = 14;
    for (uint16_t off : offsets) {
        if (off > usedEnd && off <= offTable) usedEnd = off;
    }
    size_t p = usedEnd;
    while (p + 10 < offTable) {
        const uint8_t* rec = node + p;
        const uint16_t keyLen = be16(rec);
        if (keyLen < 6 || keyLen > 516) {
            p += 2;
            continue;
        }
        const uint16_t nameLen = be16(rec + 6);
        const bool keyShapeOk =
            (static_cast<uint32_t>(6) + static_cast<uint32_t>(nameLen) * 2u == keyLen) ||
            (static_cast<uint32_t>(6) + nameLen == keyLen);
        if (!keyShapeOk) {
            p += 2;
            continue;
        }
        // TN1150 standard HFSPlusCatalogFile size is 248 bytes (88B header + 80B dataFork + 80B rsrcFork).
        size_t valSize = kHfsPlusCatalogFileSize;
        if (!ctx.catalogForkMapped && p + static_cast<size_t>(2) + keyLen + valSize > offTable &&
            p + static_cast<size_t>(2) + keyLen + 172u <= offTable) {
            valSize = 172u; // legacy synthetic fixture near tail of node
        }
        const size_t recLen = static_cast<size_t>(2) + keyLen + valSize;
        if (p + recLen > offTable) {
            p += 2;
            continue;
        }
        if (be16(rec + 2 + keyLen) != 2) {
            p += 2;
            continue;
        }
        if (!parseCatalogRecord(ctx, rec, static_cast<uint16_t>(recLen), true)) return false;
        p += recLen;
        if (p & 1) ++p;
    }
    return true;
}

bool walkCatalogNode(CatalogCtx& ctx, uint32_t block, int depth) {
    if (ctx.isRunning && !(*ctx.isRunning)) return false;
    if (depth > 24) return true;
    if (!ctx.visitedNodes.insert(block).second) return true;
    if (++ctx.nodesVisited > kHfsMaxNodeVisits) return false;

    std::vector<uint8_t> node;
    const uint32_t nsz = ctx.catalogForkMapped ? ctx.catalogNodeSize : ctx.blockSize;
    bool readOk = ctx.catalogForkMapped
        ? readForkNode(*ctx.reader, ctx.partitionOffset, ctx.blockSize, ctx.catalogFileFork, block, nsz, node)
        : readAt(*ctx.reader, ctx.partitionOffset + static_cast<uint64_t>(block) * ctx.blockSize, nsz, node);
    if (!readOk) {
        ctx.catalogUnread = true;
        return true;
    }

    uint8_t kind = node[8];  // BTNodeDescriptor: kind at 8, numRecords at 10
    uint16_t numRecords = be16(node.data() + 10);
    if (!hfsOffsetTableFits(nsz, numRecords)) return true;

    std::vector<uint16_t> offsets(numRecords + 1);
    size_t offTable = nsz - static_cast<size_t>(numRecords + 1) * 2;
    for (uint16_t i = 0; i <= numRecords; ++i) {
        offsets[i] = be16(node.data() + offTable + i * 2);
    }

    if (kind == 0xFF) {
        for (uint16_t i = 0; i < numRecords; ++i) {
            uint16_t start = offsets[i];
            uint16_t end = offsets[i + 1];
            if (end <= start || end > nsz) continue;
            if (!parseCatalogRecord(ctx, node.data() + start, static_cast<uint16_t>(end - start))) return false;
        }
        return scanUnusedLeafSlack(ctx, node.data(), nsz, numRecords, offsets);
    }

    if (kind == 0) {
        for (uint16_t i = 0; i < numRecords; ++i) {
            uint16_t start = offsets[i];
            uint16_t end = offsets[i + 1];
            if (end <= start + 4 || end > nsz) continue;
            uint32_t child = be32(node.data() + end - 4);
            if (!walkCatalogNode(ctx, child, depth + 1)) return false;
        }
    }
    return true;
}

uint16_t jnl16(const uint8_t* p, bool be) {
    return be ? be16(p) : static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t jnl32(const uint8_t* p, bool be) {
    return be ? be32(p)
              : static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
                    (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t jnl64(const uint8_t* p, bool be) {
    if (be) return be64(p);
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

uint32_t appleJournalCksum(const uint8_t* p, uint32_t n, uint32_t ckOff) {
    uint32_t cksum = 0;
    for (uint32_t i = 0; i < n; ++i) {
        const uint8_t b = (i >= ckOff && i < ckOff + 4) ? 0 : p[i];
        cksum = (cksum << 8) ^ (cksum + b);
    }
    return ~cksum;
}

// Bounded 1 MiB streaming window reader over circular HFS+ journals of arbitrary size.
class HfsJournalWindow {
public:
    HfsJournalWindow(DiskReader& reader, uint64_t journalAbs, uint64_t jSize, uint32_t jhdrSize)
        : reader_(reader), journalAbs_(journalAbs), jSize_(jSize), jhdrSize_(jhdrSize) {}

    bool readSlice(uint64_t pos, uint32_t n, std::vector<uint8_t>& out) {
        if (n == 0 || jSize_ <= jhdrSize_) return false;
        const uint64_t ringLen = jSize_ - jhdrSize_;
        out.assign(n, 0);
        uint32_t got = 0;
        while (got < n) {
            if (pos >= jSize_) {
                if (pos < jhdrSize_) return false;
                pos = jhdrSize_ + ((pos - jhdrSize_) % ringLen);
            }
            if (pos < jhdrSize_ || pos >= jSize_) return false;
            const uint64_t room = jSize_ - pos;
            const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(room, n - got));

            if (!hasWindow_ || pos < winStart_ || pos >= winStart_ + winLen_) {
                const uint32_t loadLen = static_cast<uint32_t>(
                    std::min<uint64_t>(kWindowBytes, jSize_ - pos));
                winBuf_.resize(loadLen);
                auto res = reader_.readBytes(journalAbs_ + pos, loadLen, winBuf_.data());
                if (!readComplete(res, loadLen)) {
                    hasWindow_ = false;
                    return false;
                }
                winStart_ = pos;
                winLen_ = loadLen;
                hasWindow_ = true;
            }
            const uint64_t inWin = pos - winStart_;
            const uint32_t take = static_cast<uint32_t>(
                std::min<uint64_t>(want, winLen_ - inWin));
            std::memcpy(out.data() + got, winBuf_.data() + static_cast<size_t>(inWin), take);
            got += take;
            pos += take;
        }
        return true;
    }

private:
    static constexpr uint32_t kWindowBytes = 1u << 20; // 1 MiB bounded window
    DiskReader& reader_;
    uint64_t journalAbs_ = 0;
    uint64_t jSize_ = 0;
    uint32_t jhdrSize_ = 0;
    std::vector<uint8_t> winBuf_;
    uint64_t winStart_ = 0;
    uint32_t winLen_ = 0;
    bool hasWindow_ = false;
};

void parseJournalCatalogNode(CatalogCtx& ctx, const uint8_t* node, uint32_t nodeSize) {
    if (nodeSize < 14 || node[8] != 0xFF) return;
    const uint16_t numRecords = be16(node + 10);
    if (!hfsOffsetTableFits(nodeSize, numRecords)) return;
    std::vector<uint16_t> offsets(numRecords + 1);
    const size_t offTable = nodeSize - static_cast<size_t>(numRecords + 1) * 2;
    for (uint16_t i = 0; i <= numRecords; ++i) {
        offsets[i] = be16(node + offTable + i * 2);
    }
    for (uint16_t i = 0; i < numRecords; ++i) {
        const uint16_t start = offsets[i];
        const uint16_t end = offsets[i + 1];
        if (end <= start || end > nodeSize) continue;
        parseCatalogRecord(ctx, node + start, static_cast<uint16_t>(end - start), false, true);
    }
}

void replayHfsJournal(CatalogCtx& ctx, const uint8_t* hdrSector) {
    constexpr uint32_t kJournaledMask = 0x00002000;
    constexpr uint32_t kJiInFs = 0x00000001;
    constexpr uint32_t kJiOtherDev = 0x00000002;
    constexpr uint32_t kJiNeedInit = 0x00000004;
    constexpr uint32_t kJnlMagic = 0x4A4E4C78;
    constexpr uint32_t kJnlEndian = 0x12345678;

    if ((be32(hdrSector + 4) & kJournaledMask) == 0) return;
    const uint32_t jibBlock = be32(hdrSector + 12);
    if (jibBlock == 0) return;

    std::vector<uint8_t> jib;
    const uint64_t jibOff = ctx.partitionOffset + static_cast<uint64_t>(jibBlock) * ctx.blockSize;
    if (!readAt(*ctx.reader, jibOff, 512, jib)) return;
    const uint32_t flags = be32(jib.data());
    if ((flags & kJiInFs) == 0 || (flags & kJiOtherDev) != 0 || (flags & kJiNeedInit) != 0) return;
    const uint64_t jRel = be64(jib.data() + 36);
    const uint64_t jSize = be64(jib.data() + 44);
    if (jSize < 512) return;

    const uint64_t journalAbs = ctx.partitionOffset + jRel;
    const uint64_t diskBytes = ctx.reader->getDiskSize();
    if (diskBytes > 0 && (journalAbs >= diskBytes || jSize > diskBytes - journalAbs)) return;

    std::vector<uint8_t> hdr;
    if (!readAt(*ctx.reader, journalAbs, 512, hdr)) return;

    bool be = true;
    if (be32(hdr.data()) == kJnlMagic && be32(hdr.data() + 4) == kJnlEndian) be = true;
    else if (jnl32(hdr.data(), false) == kJnlMagic && jnl32(hdr.data() + 4, false) == kJnlEndian) be = false;
    else return;

    const uint64_t start = jnl64(hdr.data() + 8, be);
    const uint64_t end = jnl64(hdr.data() + 16, be);
    const uint64_t size = jnl64(hdr.data() + 24, be);
    const uint32_t blhdrSize = jnl32(hdr.data() + 32, be);
    const uint32_t jhdrSize = jnl32(hdr.data() + 40, be);
    if (size != jSize || jhdrSize < 44 || jhdrSize > 4096 || jhdrSize > size) return;
    if (blhdrSize < 48 || blhdrSize > 4096 || blhdrSize > size - jhdrSize) return;
    if (jhdrSize > hdr.size()) {
        if (!readAt(*ctx.reader, journalAbs, jhdrSize, hdr)) return;
    }
    if (jnl32(hdr.data() + 36, be) != appleJournalCksum(hdr.data(), jhdrSize, 36)) return;
    if (start == end) return;
    if (start < jhdrSize || start >= size || end < jhdrSize || end > size) return;

    // Stream-scan arbitrary-size journals (32-512 MiB+) through a bounded 1 MiB window.
    HfsJournalWindow win(*ctx.reader, journalAbs, size, jhdrSize);
    const uint64_t ringLen = size - jhdrSize;
    std::unordered_set<uint64_t> visitedPos;
    uint64_t bytesWalked = 0;
    uint64_t pos = start;
    std::vector<uint8_t> bl;
    std::vector<uint8_t> block;
    while (pos != end && bytesWalked < ringLen) {
        if (ctx.isRunning && !(*ctx.isRunning)) return;
        if (!visitedPos.insert(pos).second) return;
        if (!win.readSlice(pos, blhdrSize, bl)) return;
        if (jnl32(bl.data() + 8, be) != appleJournalCksum(bl.data(), blhdrSize, 8)) return;
        const uint16_t maxBlocks = jnl16(bl.data(), be);
        const uint16_t numBlocks = jnl16(bl.data() + 2, be);
        const uint32_t bytesUsed = jnl32(bl.data() + 4, be);
        if (maxBlocks < 2 || numBlocks < 2 || numBlocks > maxBlocks) return;
        if (static_cast<uint32_t>(16 + numBlocks * 16) > blhdrSize) return;
        if (bytesUsed < blhdrSize || bytesUsed > ringLen) return;

        uint64_t dataPos = pos + blhdrSize;
        for (uint16_t i = 1; i < numBlocks; ++i) {
            const uint8_t* info = bl.data() + 16 + i * 16;
            const uint32_t bsize = jnl32(info + 8, be);
            if (bsize == 0 || bsize > 65536) return;
            if (!win.readSlice(dataPos, bsize, block)) return;
            parseJournalCatalogNode(ctx, block.data(), bsize);
            dataPos += bsize;
        }

        bytesWalked += bytesUsed;
        const uint64_t nextBl = jnl64(bl.data() + 16, be);
        if (nextBl != 0) {
            if (nextBl < jhdrSize || nextBl >= size) return;
            pos = nextBl;
        } else {
            pos += bytesUsed;
            if (pos == end) break;
            if (pos >= size) pos = jhdrSize + ((pos - jhdrSize) % ringLen);
        }
    }
}

} // namespace

bool scanHfsPlusCatalog(DiskReader& reader, uint64_t partitionOffsetBytes,
                        uint64_t partitionSizeBytes,
                        FileSystemParser::FileRecordCallback callback,
                        std::atomic<bool>* isRunning,
                        int maxFiles) {
    if (!reader.isOpen() && !reader.hasRaidBackend()) return false;
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    std::vector<uint8_t> hdrSector;
    auto isHfsMagic = [](const std::vector<uint8_t>& s) {
        if (s.size() < 2) return false;
        const uint16_t m = be16(s.data());
        // 'H+' (0x482B) = HFS+, 'HX' (0x4858) = HFSX (keep 0x5848 for legacy fixtures).
        return m == 0x482B || m == 0x4858 || m == 0x5848;
    };
    const bool primaryOk = readAt(reader, partitionOffsetBytes + 1024, 512, hdrSector) && isHfsMagic(hdrSector);
    if (!primaryOk) {
        uint64_t volBytes = partitionSizeBytes;
        if (volBytes == 0) volBytes = reader.getDiskSize();
        if (volBytes < 1024 + 512) return false;
        if (!readAt(reader, partitionOffsetBytes + volBytes - 1024, 512, hdrSector)) return false;
        if (!isHfsMagic(hdrSector)) return false;
    }

    uint32_t blockSize = be32(hdrSector.data() + 40);
    if (blockSize < 512 || blockSize > 65536) blockSize = 4096;

    HfsFork catalogFork;
    if (!parseFork(hdrSector.data() + kHfsCatalogForkOff, catalogFork)) return false;
    if (catalogFork.extents.empty()) return false;

    CatalogCtx ctx;
    ctx.reader = &reader;
    ctx.partitionOffset = partitionOffsetBytes;
    ctx.blockSize = blockSize;
    ctx.sectorSize = sectorSize;
    ctx.callback = &callback;
    ctx.isRunning = isRunning;
    ctx.maxFiles = maxFiles;
    ctx.paths[2] = "/";

    ctx.catalogFileFork = catalogFork;
    ctx.catalogNodeSize = blockSize;

    HfsFork extentsFork;
    if (parseFork(hdrSector.data() + kHfsExtentsForkOff, extentsFork) && !extentsFork.extents.empty()) {
        ctx.hasExtentsFile = true;
        ctx.extentsFileFork = std::move(extentsFork);
    }

    HfsFork attributesFork;
    if (hdrSector.size() >= kHfsAttributesForkOff + 80 &&
        parseFork(hdrSector.data() + kHfsAttributesForkOff, attributesFork) &&
        !attributesFork.extents.empty()) {
        ctx.hasAttributesFile = true;
        ctx.attributesFileFork = std::move(attributesFork);
        loadAttributesDecmpfs(ctx);
    }

    uint32_t rootBlock = catalogFork.extents.front().startBlock;
    // Check Node 0 of the catalog file: real HFS+ volumes start with a
    // kBTHeaderNode (kind == 1) whose BTHeaderRec specifies rootNode and nodeSize.
    std::vector<uint8_t> catHdrNode;
    if (readAt(reader, partitionOffsetBytes + static_cast<uint64_t>(rootBlock) * blockSize,
               blockSize, catHdrNode) &&
        catHdrNode.size() >= 36 && catHdrNode[8] == 1) {
        const uint32_t rn = be32(catHdrNode.data() + 16);
        const uint16_t ns = be16(catHdrNode.data() + 32);
        if (rn > 0 && ns >= 512 && ns <= 65536) {
            ctx.catalogForkMapped = true;
            ctx.catalogNodeSize = ns;
            rootBlock = rn;
        }
    }
    const bool ok = walkCatalogNode(ctx, rootBlock, 0);
    resolvePendingHardLinks(ctx);
    replayHfsJournal(ctx, hdrSector.data());
    resolvePendingHardLinks(ctx);
    if (ctx.catalogUnread && ctx.callback) {
        FileRecord sentinel{};
        sentinel.id = -1;
        sentinel.parentId = -1;
        sentinel.name = "Hfs_CatalogUnread";
        sentinel.path = kHfsCatalogUnreadPath;
        sentinel.source = kHfsCatalogUnreadSource;
        sentinel.category = "System";
        sentinel.status = 0;
        sentinel.confidence = 20;
        const uint64_t byteOff = ctx.partitionOffset + static_cast<uint64_t>(rootBlock) * ctx.blockSize;
        sentinel.startSector = byteOff / ctx.sectorSize;
        const uint64_t nsec = (static_cast<uint64_t>(ctx.blockSize) + ctx.sectorSize - 1) / ctx.sectorSize;
        sentinel.endSector = sentinel.startSector + (nsec == 0 ? 1 : nsec);
        (*ctx.callback)(sentinel);
    }
    return ok;
}

} // namespace byteback
