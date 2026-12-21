#include "fs/apfs_container.h"
#include "fs/apfs_crypto.h"
#include "crypto/byteback_aes.h"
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

uint16_t readLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint64_t readLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

std::string readCString(const uint8_t* p, size_t maxLen) {
    std::string out;
    for (size_t i = 0; i < maxLen && p[i] != 0; ++i) out.push_back(static_cast<char>(p[i]));
    return out;
}

bool readBlock(DiskReader& reader, uint64_t offset, uint32_t size, std::vector<uint8_t>& buf) {
    buf.resize(size);
    auto res = reader.readSectors(offset, size, buf.data());
    return readComplete(res, size);
}

// Sector-at-a-time so a faulted NXSB tail does not drop a complete prefix
// (probe already classified APFS from the first 512 bytes).
void readPrefixed(DiskReader& reader, uint64_t offset, uint32_t size, uint32_t sectorSize,
                  std::vector<uint8_t>& buf, bool& unread) {
    if (sectorSize == 0) sectorSize = 512;
    buf.assign(size, 0);
    std::vector<uint8_t> sec(sectorSize);
    for (uint32_t o = 0; o < size; o += sectorSize) {
        const uint32_t take = std::min(sectorSize, size - o);
        auto res = reader.readSectors(offset + o, take, sec.data());
        if (!readComplete(res, take)) {
            unread = true;
            continue;
        }
        std::memcpy(buf.data() + o, sec.data(), take);
    }
}

void emitNxsbUnread(FileSystemParser::FileRecordCallback& callback,
                    uint64_t partitionOffsetBytes, uint32_t sectorSize) {
    FileRecord fr;
    fr.id = -1;
    fr.name = "Apfs_NxsbUnread";
    fr.path = kApfsNxsbUnreadPath;
    fr.source = kApfsNxsbUnreadSource;
    fr.category = "System";
    fr.status = 0;
    fr.confidence = 20;
    fr.startSector = partitionOffsetBytes / sectorSize;
    const uint64_t nsec = (4096u + sectorSize - 1) / sectorSize;
    fr.endSector = fr.startSector + (nsec == 0 ? 1 : nsec);
    callback(fr);
}

void emitBlockUnread(FileSystemParser::FileRecordCallback& callback,
                     uint64_t partitionOffsetBytes, uint32_t sectorSize) {
    FileRecord fr;
    fr.id = -1;
    fr.name = "Apfs_BlockUnread";
    fr.path = kApfsBlockUnreadPath;
    fr.source = kApfsBlockUnreadSource;
    fr.category = "System";
    fr.status = 0;
    fr.confidence = 20;
    fr.startSector = partitionOffsetBytes / sectorSize;
    fr.endSector = fr.startSector + 1;
    callback(fr);
}

void emitCatalogUnread(FileSystemParser::FileRecordCallback& callback,
                       uint64_t partitionOffsetBytes, uint32_t sectorSize) {
    FileRecord fr;
    fr.id = -1;
    fr.name = "Apfs_CatalogUnread";
    fr.path = kApfsCatalogUnreadPath;
    fr.source = kApfsCatalogUnreadSource;
    fr.category = "System";
    fr.status = 0;
    fr.confidence = 20;
    fr.startSector = partitionOffsetBytes / sectorSize;
    fr.endSector = fr.startSector + 1;
    callback(fr);
}

constexpr uint64_t kApfsTypeInode = 3;
constexpr uint64_t kApfsTypeXattr = 4;
constexpr uint64_t kApfsTypeFileExtent = 8;
constexpr uint64_t kApfsTypeDirRec = 9;
constexpr uint32_t kObjBtreeRoot = 2; // APFS_OBJECT_TYPE_BTREE
constexpr uint32_t kObjBtreeNode = 3; // APFS_OBJECT_TYPE_BTREE_NODE
constexpr uint64_t kApfsCryptoSwId = 4;
constexpr uint8_t kFextCryptoIdIsTweak = 0x01u;
constexpr uint16_t kXattrDataStream = 0x0001u;
constexpr uint16_t kXattrDataEmbedded = 0x0002u;
constexpr uint32_t kDecmpfsMagic = 0x636D7066u; // "fpmc" LE
constexpr uint64_t kMaxDecmpfsResident = 64ull * 1024 * 1024;
constexpr const char* kApfsHwSepError =
    "APFS volume uses Apple T2/Silicon hardware Secure Enclave encryption";

// Pure-C++ Apple LZVN decompressor matching Apple lzfse/src/lzvn_decode_base.c.
bool decompressLzvn(const uint8_t* src, size_t srcLen, std::vector<uint8_t>& out,
                    size_t expectedLen) {
    if (expectedLen > kMaxDecmpfsResident) return false;
    out.assign(expectedLen, 0);
    size_t sp = 0;
    size_t dp = 0;
    size_t dPrev = 0;

    while (sp < srcLen) {
        const uint8_t opc = src[sp];
        if (opc == 0x06u) { // eos
            break;
        }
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
        if (opc >= 0xA0u && opc <= 0xBFu) { // med_d: 101LLMMM + 16-bit LE
            if (sp + 3 > srcLen) return false;
            const uint16_t opc23 = readLe16(src + sp + 1);
            L = static_cast<size_t>((opc >> 3) & 0x03u);
            M = static_cast<size_t>(((opc & 0x07u) << 2) | (opc23 & 0x03u)) + 3u;
            D = static_cast<size_t>(opc23 >> 2);
            sp += 3;
        } else if ((opc & 0x07u) == 0x06u) { // pre_d: LLMMM110
            L = static_cast<size_t>((opc >> 6) & 0x03u);
            M = static_cast<size_t>((opc >> 3) & 0x07u) + 3u;
            D = dPrev;
            sp += 1;
        } else if ((opc & 0x07u) == 0x07u) { // lrg_d: LLMMM111 + 16-bit LE D
            if (sp + 3 > srcLen) return false;
            L = static_cast<size_t>((opc >> 6) & 0x03u);
            M = static_cast<size_t>((opc >> 3) & 0x07u) + 3u;
            D = static_cast<size_t>(readLe16(src + sp + 1));
            sp += 3;
        } else { // sml_d: LLMMMDDD DDDDDDDD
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

bool decompressZlibBuffer(const uint8_t* src, size_t srcLen, std::vector<uint8_t>& out,
                          size_t expectedLen) {
    if (!src || srcLen == 0 || expectedLen > kMaxDecmpfsResident) return false;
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

bool decompressApfsDecmpfs(const std::vector<uint8_t>& decmpfsAttr,
                           const std::vector<uint8_t>* rsrcFork,
                           uint64_t& uncompSizeOut,
                           std::vector<uint8_t>& out) {
    out.clear();
    uncompSizeOut = 0;
    if (decmpfsAttr.size() < 16) return false;
    if (readLe32(decmpfsAttr.data()) != kDecmpfsMagic) return false;
    const uint32_t compType = readLe32(decmpfsAttr.data() + 4);
    const uint64_t uncompSize = readLe64(decmpfsAttr.data() + 8);
    uncompSizeOut = uncompSize;
    if (uncompSize == 0) return true;
    if (uncompSize > kMaxDecmpfsResident) return false;

    const uint8_t* payload = decmpfsAttr.data() + 16;
    const size_t payloadLen = decmpfsAttr.size() - 16;

    if (compType == 3u) { // inline zlib (or 0xFF raw)
        if (payloadLen == 0) return false;
        if (payload[0] == 0xFFu) {
            if (payloadLen < 1u + uncompSize) return false;
            out.assign(payload + 1, payload + 1 + static_cast<size_t>(uncompSize));
            return true;
        }
        return decompressZlibBuffer(payload, payloadLen, out, static_cast<size_t>(uncompSize));
    }

    if (compType == 7u) { // inline LZVN (or 0x06 raw)
        if (payloadLen == 0) return false;
        if (payload[0] == 0x06u) {
            if (payloadLen < 1u + uncompSize) return false;
            out.assign(payload + 1, payload + 1 + static_cast<size_t>(uncompSize));
            return true;
        }
        return decompressLzvn(payload, payloadLen, out, static_cast<size_t>(uncompSize));
    }

    if (compType == 4u) { // resource-fork 64 KiB chunked zlib
        if (!rsrcFork || rsrcFork->size() < 20) return false;
        const uint8_t* r = rsrcFork->data();
        const uint32_t dataOff = readBe32(r);
        if (dataOff < 16u || static_cast<uint64_t>(dataOff) + 4ull > rsrcFork->size()) return false;
        const uint32_t rsrcEntryLen = readBe32(r + dataOff);
        if (rsrcEntryLen < 4u ||
            static_cast<uint64_t>(dataOff) + 4ull + rsrcEntryLen > rsrcFork->size()) {
            return false;
        }
        const uint8_t* base = r + dataOff + 4u;
        const uint32_t numChunks = readLe32(base);
        const uint64_t expectedChunks = (uncompSize + 65535ull) / 65536ull;
        if (numChunks == 0 || numChunks != expectedChunks ||
            4ull + static_cast<uint64_t>(numChunks) * 8ull > rsrcEntryLen) {
            return false;
        }
        out.reserve(static_cast<size_t>(uncompSize));
        for (uint32_t c = 0; c < numChunks; ++c) {
            const uint32_t cOff = readLe32(base + 4u + static_cast<size_t>(c) * 8u);
            const uint32_t cLen = readLe32(base + 8u + static_cast<size_t>(c) * 8u);
            if (cLen == 0 || static_cast<uint64_t>(cOff) + cLen > rsrcEntryLen) {
                out.clear();
                return false;
            }
            const size_t chunkWant = static_cast<size_t>(
                std::min<uint64_t>(65536ull, uncompSize - out.size()));
            const uint8_t* cPtr = base + cOff;
            if (cPtr[0] == 0xFFu) {
                if (cLen < 1u + chunkWant) {
                    out.clear();
                    return false;
                }
                out.insert(out.end(), cPtr + 1, cPtr + 1 + chunkWant);
            } else {
                std::vector<uint8_t> tmp;
                if (!decompressZlibBuffer(cPtr, cLen, tmp, chunkWant)) {
                    out.clear();
                    return false;
                }
                out.insert(out.end(), tmp.begin(), tmp.end());
            }
        }
        return out.size() == uncompSize;
    }

    if (compType == 8u) { // resource-fork 64 KiB chunked LZVN
        if (!rsrcFork || rsrcFork->size() < 8) return false;
        const uint64_t expectedChunks = (uncompSize + 65535ull) / 65536ull;
        const uint64_t tableBytes = (expectedChunks + 1ull) * 4ull;
        const uint8_t* base = rsrcFork->data();
        size_t baseLen = rsrcFork->size();
        uint32_t firstOff = readLe32(base);
        if (firstOff != tableBytes && baseLen >= 20) {
            const uint32_t dataOff = readBe32(base);
            if (dataOff >= 16u && static_cast<uint64_t>(dataOff) + 4ull <= baseLen) {
                const uint32_t rlen = readBe32(base + dataOff);
                if (rlen >= 8u && static_cast<uint64_t>(dataOff) + 4ull + rlen <= baseLen &&
                    readLe32(base + dataOff + 4u) == tableBytes) {
                    base += dataOff + 4u;
                    baseLen = rlen;
                    firstOff = readLe32(base);
                }
            }
        }
        if (firstOff != tableBytes || tableBytes > baseLen) return false;
        out.reserve(static_cast<size_t>(uncompSize));
        for (uint64_t c = 0; c < expectedChunks; ++c) {
            const uint32_t cStart = readLe32(base + static_cast<size_t>(c) * 4u);
            const uint32_t cEnd = readLe32(base + static_cast<size_t>(c + 1) * 4u);
            if (cEnd <= cStart || cEnd > baseLen) {
                out.clear();
                return false;
            }
            const uint32_t cLen = cEnd - cStart;
            const size_t chunkWant = static_cast<size_t>(
                std::min<uint64_t>(65536ull, uncompSize - out.size()));
            const uint8_t* cPtr = base + cStart;
            if (cPtr[0] == 0x06u && cLen == 1u + chunkWant) {
                out.insert(out.end(), cPtr + 1, cPtr + 1 + chunkWant);
            } else {
                std::vector<uint8_t> tmp;
                if (!decompressLzvn(cPtr, cLen, tmp, chunkWant)) {
                    out.clear();
                    return false;
                }
                out.insert(out.end(), tmp.begin(), tmp.end());
            }
        }
        return out.size() == uncompSize;
    }

    return false;
}

void emitVolume(FileSystemParser::FileRecordCallback& callback, int volumeIndex,
                const std::string& volName, uint64_t off, uint64_t blockSize, uint32_t sectorSize) {
    FileRecord fr;
    fr.id = volumeIndex;
    fr.name = volName;
    fr.path = "/apfs/" + volName;
    fr.sizeBytes = blockSize;
    fr.startSector = off / sectorSize;
    fr.endSector = fr.startSector + std::max<uint64_t>(1, blockSize / sectorSize);
    fr.status = 0;
    fr.confidence = 90;
    fr.category = "System";
    fr.source = "apfs_volume";
    callback(fr);
}

// ---- Real APFS B-tree layout -------------------------------------------
// obj_phys header: 32 B, o_type u32 @24 (OBJECT_TYPE_MASK 0xFFFF).
// btree_node_phys: btn_flags u16 @32 (leaf=2, fixedKV=4), btn_level u16 @34,
// btn_nkeys u32 @36, table of contents at +56.
//   non-fixed KV (FS catalog): TOC = kvloc{ nloc{off,len}, nloc{off,len} } —
//   8 B entries; key forward from btn_data(+56)+table_space.len+k.off,
//   value BACKWARD from node end (valsStart - v.off, len = v.len).
//   fixed KV (omap): TOC = kvoff{k u16, v u16} — 4 B entries; key forward
//   from keys start + k, value BACKWARD from node end (valsStart - v).
// FS key starts with j_key u64: type = >>60, object id = & OBJ_ID_MASK.
// dir_rec key oid is the PARENT dir inode; value holds the file's inode id.
constexpr uint16_t kBtnRoot = 0x0001;
constexpr uint16_t kBtnLeaf = 0x0002;
constexpr uint16_t kBtnFixedKv = 0x0004;

struct ApfsDirRec {
    uint64_t parentOid = 0;
    uint64_t inodeId = 0;
    std::string name;
    int64_t dateAdded = 0;
    bool fromStaleTree = false;
    bool fromSnapshot = false;
};
struct ApfsInode {
    uint64_t parentId = 0;
    int64_t created = 0;
    int64_t modified = 0;
    uint64_t size = 0;
    uint16_t mode = 0;
};
struct ApfsXattrData {
    bool isStream = false;
    std::vector<uint8_t> embedded;
    uint64_t streamObjId = 0;
    uint64_t streamSize = 0;
};
struct ApfsAccum {
    std::vector<ApfsDirRec> dirRecs;
    std::unordered_map<uint64_t, ApfsInode> inodes;
    // inode -> (logical offset, run) so extents assemble in file order.
    std::unordered_map<uint64_t, std::vector<std::pair<uint64_t, FileRecord::DataRun>>> extents;
    std::unordered_map<uint64_t, ApfsXattrData> decmpfsXattrs;
    std::unordered_map<uint64_t, ApfsXattrData> rsrcForkXattrs;
    std::unordered_set<uint64_t> xattrStreamOids;
    std::unordered_set<std::string> emitted; // "inode/parent/name" dedup
};

// Parse ONE leaf node's TOC; accumulate catalog entries. Returns false when
// the block is not an APFS btree leaf (caller ignores it silently).
bool collectCatalogNode(const uint8_t* block, uint32_t blockSize,
                        uint64_t partitionOffsetBytes, uint32_t sectorSize,
                        ApfsAccum& acc, bool fromStaleTree, bool fromSnapshot = false) {
    if (blockSize < 80) return false;
    const uint32_t otype = readLe32(block + 24) & 0xFFFFu;
    if (otype != kObjBtreeNode && otype != kObjBtreeRoot) return false;
    const uint16_t btnFlags = static_cast<uint16_t>(block[32] | (block[33] << 8));
    if (!(btnFlags & kBtnLeaf)) return false;
    if (block[34] != 0 || block[35] != 0) return false; // btn_level == 0
    const uint32_t nkeys = readLe32(block + 36);
    if (nkeys == 0 || nkeys > 4096) return false;
    const bool fixedKv = (btnFlags & kBtnFixedKv) != 0;
    const size_t tocStride = fixedKv ? 4 : 8;
    if (56 + static_cast<size_t>(nkeys) * tocStride > blockSize) return false;
    // Keys grow forward from the end of the TOC (btn_data + table_space.len);
    // values grow backward from node end (minus the 40 B btree_info if root).
    const uint32_t tableLen = static_cast<uint16_t>(block[0x2A] | (block[0x2B] << 8));
    const uint64_t keysStart = 56ull + tableLen;
    const uint64_t valsStart = blockSize - ((btnFlags & kBtnRoot) ? 40 : 0);
    if (keysStart > valsStart) return false;

    for (uint32_t i = 0; i < nkeys; ++i) {
        uint64_t keyOff = 0, valOff = 0, valLen = 0;
        if (fixedKv) { // kvoff {k u16, v u16}
            const size_t e = 56 + static_cast<size_t>(i) * 4;
            const uint16_t k = static_cast<uint16_t>(block[e] | (block[e + 1] << 8));
            const uint16_t v = static_cast<uint16_t>(block[e + 2] | (block[e + 3] << 8));
            if (v == 0xFFFF || v > valsStart) continue;
            keyOff = keysStart + k;
            valOff = valsStart - v;
            valLen = blockSize - valOff;
        } else { // kvloc {k{off,len}, v{off,len}}
            const size_t e = 56 + static_cast<size_t>(i) * 8;
            const uint16_t ko = static_cast<uint16_t>(block[e] | (block[e + 1] << 8));
            const uint16_t vo = static_cast<uint16_t>(block[e + 4] | (block[e + 5] << 8));
            const uint16_t vl = static_cast<uint16_t>(block[e + 6] | (block[e + 7] << 8));
            if (vo == 0xFFFF || vo > valsStart) continue;
            keyOff = keysStart + ko;
            valOff = valsStart - vo;
            valLen = vl;
        }
        if (keyOff + 8 > blockSize || valOff + 4 > blockSize) continue;
        if (!fixedKv) {
            if (valOff + valLen > valsStart) continue;
            valLen = std::min<uint64_t>(valLen, blockSize - valOff);
        }
        const uint8_t* key = block + keyOff;
        const uint8_t* val = block + valOff;
        const uint64_t jkey = readLe64(key);
        const uint64_t typ = jkey >> 60;
        const uint64_t oid = jkey & ((1ull << 60) - 1);

        if (typ == kApfsTypeDirRec) {
            // apfs_drec_hashed_key: hdr(8) + name_len_and_hash u32 + name.
            // Non-hashed apfs_drec_key uses u16 name_len -> name at +10.
            // The +12 guard covers BOTH the hashed u32 at +8 and the plain
            // u16 at +8 (a name that can't fit is rejected by the len check).
            if (keyOff + 12 > blockSize || valOff + 8 > blockSize) continue;
            uint32_t nlen = readLe32(key + 8) & 0x3FFu;
            size_t nameOff = keyOff + 12;
            if (nlen == 0 || nlen > 255 || nameOff + nlen > blockSize) {
                nlen = static_cast<uint16_t>(key[8] | (key[9] << 8));
                nameOff = keyOff + 10;
            }
            if (nlen == 0 || nameOff + nlen > blockSize) continue;
            std::string name(reinterpret_cast<const char*>(block + nameOff), nlen);
            while (!name.empty() && name.back() == '\0') name.pop_back();
            if (name.empty()) continue;
            ApfsDirRec rec;
            rec.parentOid = oid;
            rec.inodeId = readLe64(val);
            if (valOff + 16 <= blockSize) {
                const uint64_t ns = readLe64(val + 8);
                if (ns >= 1000000000ull) rec.dateAdded = static_cast<int64_t>(ns / 1000000000ull);
            }
            rec.name = std::move(name);
            rec.fromStaleTree = fromStaleTree;
            rec.fromSnapshot = fromSnapshot;
            acc.dirRecs.push_back(std::move(rec));
        } else if (typ == kApfsTypeFileExtent) {
            // key: j_key(8) + logical_addr u64;
            // val: len_flags u64 + phys u64 + crypto_id u64 (j_file_extent_val_t, 24 B)
            if (keyOff + 16 > blockSize || valOff + 16 > blockSize) continue;
            const uint64_t logical = readLe64(key + 8);
            const uint64_t lenAndFlags = readLe64(val);
            const uint64_t len = lenAndFlags & ((1ull << 56) - 1);
            const uint8_t flags = static_cast<uint8_t>(lenAndFlags >> 56);
            const uint64_t phys = readLe64(val + 8);
            if (len == 0) continue;
            FileRecord::DataRun run;
            run.sectorCount = (len + sectorSize - 1) / sectorSize;
            if (run.sectorCount == 0) run.sectorCount = 1;
            run.byteCount = len;
            if (phys == 0) {
                // Explicit APFS sparse hole extent (phys_block_num == 0).
                run.startSector = UINT64_MAX;
            } else {
                run.startSector = (partitionOffsetBytes + phys * blockSize) / sectorSize;
                if (valOff + 24 <= blockSize && valLen >= 24) {
                    const uint64_t cryptoId = readLe64(val + 16);
                    if (cryptoId != 0) {
                        // Apple APFS: when crypto_id == CRYPTO_SW_ID (4) and
                        // FEXT_CRYPTO_ID_IS_TWEAK (0x01) is clear, the XTS tweak
                        // is derived from the physical 512-byte unit address.
                        if (cryptoId == kApfsCryptoSwId && (flags & kFextCryptoIdIsTweak) == 0u) {
                            run.apfsCryptoId = (phys * blockSize) / 512u;
                        } else {
                            run.apfsCryptoId = cryptoId;
                        }
                    }
                }
            }
            acc.extents[oid].push_back({logical, run});
        } else if (typ == kApfsTypeInode) {
            // Apple APFS j_inode_val_t: parent@0, create@16, mod@24, mode u16@80, pad1 u16@82,
            // uncompressed_size u64@84 (92B total before xfields).
            if (valOff + 8 > blockSize) continue;
            ApfsInode ino;
            ino.parentId = readLe64(val);
            if (valOff + 32 <= blockSize) {
                const uint64_t cns = readLe64(val + 16);
                const uint64_t mns = readLe64(val + 24);
                if (cns >= 1000000000ull) ino.created = static_cast<int64_t>(cns / 1000000000ull);
                if (mns >= 1000000000ull) ino.modified = static_cast<int64_t>(mns / 1000000000ull);
            }
            if (valOff + 82 <= blockSize) ino.mode = static_cast<uint16_t>(val[80] | (val[81] << 8));
            if (valOff + 92 <= blockSize) ino.size = readLe64(val + 84);
            acc.inodes[oid] = ino;
        } else if (typ == kApfsTypeXattr) {
            // Apple APFS j_xattr_key_t: j_key(8) + name_len u16 + name[name_len]
            // j_xattr_val_t: flags u16 + xdata_len u16 + xdata[]
            if (keyOff + 10 > blockSize || valLen < 4 || valOff + 4 > blockSize) continue;
            const uint16_t nameLen = readLe16(key + 8);
            if (nameLen == 0 || keyOff + 10u + nameLen > blockSize) continue;
            std::string xname(reinterpret_cast<const char*>(key + 10), nameLen);
            while (!xname.empty() && xname.back() == '\0') xname.pop_back();
            const bool isDecmpfs = (xname == "com.apple.decmpfs");
            const bool isRsrcFork = (xname == "com.apple.ResourceFork");
            if (!isDecmpfs && !isRsrcFork) continue;

            const uint16_t xflags = readLe16(val);
            const uint16_t xlen = readLe16(val + 2);
            const size_t avail = static_cast<size_t>(std::min<uint64_t>(xlen, valLen - 4u));
            if (valOff + 4u + avail > blockSize) continue;

            ApfsXattrData xd;
            if ((xflags & kXattrDataEmbedded) != 0u) {
                xd.isStream = false;
                xd.embedded.assign(val + 4, val + 4 + avail);
            } else if ((xflags & kXattrDataStream) != 0u && avail >= 16u) {
                xd.isStream = true;
                xd.streamObjId = readLe64(val + 4);
                xd.streamSize = readLe64(val + 12);
                if (xd.streamObjId != 0) acc.xattrStreamOids.insert(xd.streamObjId);
            } else {
                continue;
            }
            if (isDecmpfs) acc.decmpfsXattrs[oid] = std::move(xd);
            else acc.rsrcForkXattrs[oid] = std::move(xd);
        }
    }
    return true;
}

bool readApfsExtentStream(DiskReader* reader, const ApfsAccum& acc, uint64_t streamObjId,
                          uint64_t streamSize, uint32_t sectorSize, std::vector<uint8_t>& out) {
    out.clear();
    if (!reader || streamObjId == 0 || streamSize == 0 || streamSize > kMaxDecmpfsResident) {
        return false;
    }
    auto eit = acc.extents.find(streamObjId);
    if (eit == acc.extents.end() || eit->second.empty()) return false;
    auto ordered = eit->second;
    std::sort(ordered.begin(), ordered.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    const uint64_t secBytes = sectorSize ? static_cast<uint64_t>(sectorSize) : 512ull;
    out.assign(static_cast<size_t>(streamSize), 0);
    const uint8_t* vek = reader->apfsVek();
    for (const auto& lr : ordered) {
        const uint64_t logOff = lr.first;
        if (logOff >= streamSize) continue;
        const FileRecord::DataRun& run = lr.second;
        const uint64_t runLen = run.byteCount > 0 ? run.byteCount : (run.sectorCount * secBytes);
        const uint64_t copyLen = std::min<uint64_t>(runLen, streamSize - logOff);
        if (copyLen == 0) continue;
        if (run.startSector == UINT64_MAX) continue; // sparse zero hole
        const uint64_t diskOff = run.startSector * secBytes;
        if (run.apfsCryptoId != 0) {
            if (!vek) return false;
            const uint64_t alignedLen = ((copyLen + 511ull) / 512ull) * 512ull;
            std::vector<uint8_t> tmp(static_cast<size_t>(alignedLen), 0);
            if (!readComplete(reader->readBytes(diskOff, static_cast<uint32_t>(alignedLen), tmp.data()),
                              static_cast<uint32_t>(alignedLen))) {
                return false;
            }
            uint64_t uno = run.apfsCryptoId;
            for (size_t k = 0; k + 512 <= tmp.size(); k += 512, ++uno) {
                uint8_t tweak[16] = {};
                for (int b = 0; b < 8; ++b) tweak[b] = static_cast<uint8_t>(uno >> (8 * b));
                crypto::xtsAes128Crypt(vek, tweak, tmp.data() + k, tmp.data() + k, 512, false);
            }
            std::memcpy(out.data() + static_cast<size_t>(logOff), tmp.data(), static_cast<size_t>(copyLen));
        } else {
            if (!readComplete(reader->readBytes(diskOff, static_cast<uint32_t>(copyLen),
                                                out.data() + static_cast<size_t>(logOff)),
                              static_cast<uint32_t>(copyLen))) {
                return false;
            }
        }
    }
    return true;
}

bool resolveApfsXattrBytes(DiskReader* reader, const ApfsAccum& acc, const ApfsXattrData& xd,
                           uint32_t sectorSize, std::vector<uint8_t>& out) {
    if (!xd.isStream) {
        out = xd.embedded;
        return !out.empty();
    }
    return readApfsExtentStream(reader, acc, xd.streamObjId, xd.streamSize, sectorSize, out);
}

std::string apfsRecordTripleKey(uint64_t inodeId, uint64_t sizeBytes, int64_t modifiedAt) {
    return std::to_string(inodeId) + "\x1f" + std::to_string(sizeBytes) + "\x1f" +
           std::to_string(modifiedAt);
}

// Emit accumulated catalog as FileRecords with real paths. Directory names
// come from dir_rec values (inode id of the dir); parents from dir_rec keys.
void flushApfsCatalog(ApfsAccum& acc, DiskReader* reader, int& fileIndex, uint32_t sectorSize,
                      FileSystemParser::FileRecordCallback& callback,
                      bool isHistorical = false,
                      std::unordered_set<std::string>* liveTriples = nullptr,
                      std::unordered_set<std::string>* emittedStaleKeys = nullptr,
                      std::unordered_map<uint64_t, std::pair<uint64_t, std::string>>* sharedDirInfo = nullptr,
                      std::unordered_set<uint64_t>* liveExtentInodes = nullptr) {
    // inode -> (parent oid, own name)
    std::unordered_map<uint64_t, std::pair<uint64_t, std::string>> dirInfo;
    if (sharedDirInfo) dirInfo = *sharedDirInfo;
    std::unordered_set<uint64_t> dirOids;
    for (const auto& d : acc.dirRecs) {
        if (d.inodeId == 0) continue;
        dirInfo[d.inodeId] = {d.parentOid, d.name};
        if (sharedDirInfo && !isHistorical) (*sharedDirInfo)[d.inodeId] = {d.parentOid, d.name};
        dirOids.insert(d.parentOid);
    }
    std::unordered_map<uint64_t, std::string> pathMemo;
    auto dirPath = [&](uint64_t ino) -> std::string {
        auto cached = pathMemo.find(ino);
        if (cached != pathMemo.end()) return cached->second;
        std::vector<std::string> segs;
        std::unordered_set<uint64_t> hops{ino};
        uint64_t node = ino;
        for (int h = 0; h < 64 && node != 0 && node != 2; ++h) {
            auto it = dirInfo.find(node);
            if (it == dirInfo.end()) break;
            segs.push_back(it->second.second);
            node = it->second.first;
            if (!hops.insert(node).second) break;
        }
        std::string out;
        for (auto rit = segs.rbegin(); rit != segs.rend(); ++rit) out += "/" + *rit;
        pathMemo[ino] = out;
        return out;
    };

    const uint64_t secBytes = sectorSize ? static_cast<uint64_t>(sectorSize) : 512ull;

    for (const auto& d : acc.dirRecs) {
        const std::string dedupKey = std::to_string(d.inodeId) + "\x1f" +
                                     std::to_string(d.parentOid) + "\x1f" + d.name;
        if (!acc.emitted.insert(dedupKey).second) continue;

        const auto iit = acc.inodes.find(d.inodeId);
        const ApfsInode* ino = iit != acc.inodes.end() ? &iit->second : nullptr;

        std::vector<FileRecord::DataRun> runs;
        uint64_t size = ino ? ino->size : 0;
        auto eit = acc.extents.find(d.inodeId);
        if (eit != acc.extents.end()) {
            auto ordered = eit->second;
            std::sort(ordered.begin(), ordered.end(),
                      [](const auto& a, const auto& b) { return a.first < b.first; });
            std::unordered_set<uint64_t> seenLogical;
            uint64_t logicalCursor = 0;
            uint64_t end = 0;
            for (const auto& lr : ordered) {
                if (!seenLogical.insert(lr.first).second) continue;
                if (lr.first > logicalCursor) {
                    const uint64_t gap = lr.first - logicalCursor;
                    FileRecord::DataRun hole;
                    hole.startSector = UINT64_MAX;
                    hole.sectorCount = (gap + secBytes - 1) / secBytes;
                    if (hole.sectorCount == 0) hole.sectorCount = 1;
                    hole.byteCount = gap;
                    runs.push_back(hole);
                }
                runs.push_back(lr.second);
                const uint64_t runLen = lr.second.byteCount > 0
                    ? lr.second.byteCount
                    : (lr.second.sectorCount * secBytes);
                logicalCursor = std::max<uint64_t>(logicalCursor, lr.first + runLen);
                end = std::max<uint64_t>(end, lr.first + runLen);
            }
            if (size == 0) size = end;
        }

        // APFS decmpfs transparent compression (com.apple.decmpfs xattr).
        std::vector<uint8_t> decmpfsResident;
        bool hasDecmpfsResident = false;
        auto dit = acc.decmpfsXattrs.find(d.inodeId);
        if (dit != acc.decmpfsXattrs.end()) {
            std::vector<uint8_t> decmpfsBytes;
            if (resolveApfsXattrBytes(reader, acc, dit->second, sectorSize, decmpfsBytes)) {
                std::vector<uint8_t> rsrcBytes;
                const std::vector<uint8_t>* rsrcPtr = nullptr;
                auto rit = acc.rsrcForkXattrs.find(d.inodeId);
                if (rit != acc.rsrcForkXattrs.end() &&
                    resolveApfsXattrBytes(reader, acc, rit->second, sectorSize, rsrcBytes)) {
                    rsrcPtr = &rsrcBytes;
                }
                uint64_t uncompSize = 0;
                if (decompressApfsDecmpfs(decmpfsBytes, rsrcPtr, uncompSize, decmpfsResident)) {
                    size = uncompSize;
                    hasDecmpfsResident = true;
                } else if (uncompSize > 0 && size == 0) {
                    size = uncompSize;
                }
            }
        }

        const bool isDir = (ino && (ino->mode & 0xF000) == 0x4000) ||
                           dirOids.count(d.inodeId) != 0;
        const uint64_t finalSize = isDir ? 0 : size;
        const int64_t finalMod = ino ? ino->modified : 0;
        const std::string tripleKey = apfsRecordTripleKey(d.inodeId, finalSize, finalMod);

        if (isHistorical) {
            if (liveTriples && liveTriples->count(tripleKey)) continue;
            if (emittedStaleKeys && !emittedStaleKeys->insert(tripleKey + "\x1f" + d.name).second) {
                continue;
            }
        } else {
            if (liveTriples) liveTriples->insert(tripleKey);
            if (liveExtentInodes) liveExtentInodes->insert(d.inodeId);
        }

        FileRecord fr;
        fr.id = fileIndex++;
        fr.parentId = static_cast<int64_t>(d.parentOid);
        fr.name = d.name;
        size_t dotPos = fr.name.find_last_of('.');
        fr.extension = (dotPos != std::string::npos && dotPos + 1 < fr.name.size())
                       ? fr.name.substr(dotPos + 1) : "";
        fr.path = dirPath(d.parentOid) + "/" + d.name;
        fr.sizeBytes = finalSize;
        if (hasDecmpfsResident && !isDir) {
            fr.residentData = std::move(decmpfsResident);
        } else {
            fr.runs = std::move(runs);
        }
        if (!fr.runs.empty()) {
            bool haveStart = false;
            uint64_t totalNonSparse = 0;
            for (const auto& r : fr.runs) {
                if (r.startSector == UINT64_MAX) continue;
                if (!haveStart) {
                    fr.startSector = r.startSector;
                    haveStart = true;
                }
                totalNonSparse += r.sectorCount;
            }
            if (haveStart) fr.endSector = fr.startSector + totalNonSparse;
        }
        fr.status = d.fromStaleTree ? 0 : 1;
        fr.confidence = d.fromStaleTree ? 48
                        : ((fr.runs.empty() && fr.residentData.empty()) ? 70 : 85);
        fr.category = isDir ? "Folder" : "Document";
        fr.source = d.fromSnapshot ? "apfs_snapshot"
                    : (d.fromStaleTree ? kApfsOmapDeletedSource : "apfs_file");
        fr.createdAt = ino && ino->created ? ino->created : d.dateAdded;
        fr.modifiedAt = finalMod;
        callback(fr);
    }

    // Extents whose inode has no dir_rec still carry recoverable data —
    // emit them as unnamed extent records instead of dropping the runs.
    std::unordered_set<uint64_t> namedInodes;
    for (const auto& d : acc.dirRecs) namedInodes.insert(d.inodeId);
    for (const auto& kv : acc.extents) {
        if (namedInodes.count(kv.first) || acc.xattrStreamOids.count(kv.first)) continue;
        if (isHistorical && liveExtentInodes && liveExtentInodes->count(kv.first)) continue;
        if (!isHistorical && liveExtentInodes) liveExtentInodes->insert(kv.first);
        auto ordered = kv.second;
        std::sort(ordered.begin(), ordered.end(),
                  [](const auto& a, const auto& b) { return a.first < b.first; });
        FileRecord fr;
        fr.id = fileIndex++;
        fr.name = "extent_" + std::to_string(kv.first);
        fr.path = "/apfs/extent/" + std::to_string(kv.first);
        uint64_t logicalCursor = 0;
        uint64_t totalSectors = 0;
        uint64_t totalBytes = 0;
        bool haveStart = false;
        for (const auto& lr : ordered) {
            if (lr.first > logicalCursor) {
                const uint64_t gap = lr.first - logicalCursor;
                FileRecord::DataRun hole;
                hole.startSector = UINT64_MAX;
                hole.sectorCount = (gap + secBytes - 1) / secBytes;
                if (hole.sectorCount == 0) hole.sectorCount = 1;
                hole.byteCount = gap;
                fr.runs.push_back(hole);
            }
            fr.runs.push_back(lr.second);
            const uint64_t runLen = lr.second.byteCount > 0
                ? lr.second.byteCount
                : (lr.second.sectorCount * secBytes);
            logicalCursor = std::max<uint64_t>(logicalCursor, lr.first + runLen);
            totalBytes = std::max<uint64_t>(totalBytes, lr.first + runLen);
            if (lr.second.startSector != UINT64_MAX) {
                if (!haveStart) {
                    fr.startSector = lr.second.startSector;
                    haveStart = true;
                }
                totalSectors += lr.second.sectorCount;
            }
        }
        if (fr.runs.empty()) continue;
        if (haveStart) fr.endSector = fr.startSector + totalSectors;
        fr.sizeBytes = totalBytes;
        fr.status = 0;
        fr.confidence = 60;
        fr.category = "Document";
        fr.source = "apfs_extent";
        callback(fr);
    }
}

struct ApfsVolRoots {
    uint64_t omapPaddr = 0;
    uint64_t rootTreeOid = 0;
    uint64_t snapMetaTreeOid = 0;
    bool encrypted = false;
    bool unencrypted = false;
    uint8_t volumeUuid[16]{};
};

bool tryApsbAt(DiskReader& reader, uint64_t off, uint32_t blockSize, uint32_t sectorSize,
               int& volumeIndex, std::unordered_set<uint64_t>& seenVol,
               FileSystemParser::FileRecordCallback& callback, bool& unread,
               std::vector<ApfsVolRoots>* outRoots = nullptr,
               std::unordered_set<std::string>* seenVolUuids = nullptr) {
    std::vector<uint8_t> block;
    if (!readBlock(reader, off, blockSize, block)) {
        unread = true;
        return false;
    }
    if (std::strncmp(reinterpret_cast<char*>(block.data() + 32), "APSB", 4) != 0) return false;
    if (seenVol.count(off)) return true;
    // Snapshotted volume superblock copies share the live volume's uuid;
    // treating them as volumes would walk their stale fs-trees with live
    // provenance. Zero uuids (legacy/minimal fixture images) never dedup.
    if (seenVolUuids && block.size() >= 256) {
        std::string uuid(reinterpret_cast<const char*>(block.data() + 240), 16);
        if (uuid != std::string(16, '\0')) {
            if (!seenVolUuids->insert(uuid).second) {
                seenVol.insert(off);
                return true;
            }
        }
    }
    seenVol.insert(off);
    if (outRoots && block.size() >= 0x90) {
        // Apple APFS apfs_superblock_t: apfs_omap_oid @0x80 (physical block),
        // apfs_root_tree_oid @0x88 (virtual OID resolved through volume OMAP).
        const uint64_t volOmap = readLe64(block.data() + 0x80);
        const uint64_t volRootTree = readLe64(block.data() + 0x88);
        if (volOmap != 0) {
            ApfsVolRoots vr{volOmap, volRootTree, 0, false, false, {}};
            // apfs_snap_meta_tree_oid @0x98 (libfsapfs volume superblock table)
            if (block.size() >= 160) vr.snapMetaTreeOid = readLe64(block.data() + 0x98);
            if (block.size() >= 272) {
                const uint64_t fsFlags = readLe64(block.data() + 264);
                vr.unencrypted = (fsFlags & 0x1) != 0;
                vr.encrypted = (fsFlags & 0x8) != 0 && !vr.unencrypted; // ONEKEY, not UNENCRYPTED
                std::memcpy(vr.volumeUuid, block.data() + 240, 16);
            }
            outRoots->push_back(vr);
        }
    }
    std::string volName = readCString(block.data() + 0x240, 256);
    if (volName.empty()) volName = readCString(block.data() + 72, 128);
    if (volName.empty()) volName = "Volume_" + std::to_string(volumeIndex + 1);
    emitVolume(callback, volumeIndex++, volName, off, blockSize, sectorSize);
    return true;
}

// FileVault2 btree-node decryption: tweak0 = paddr * blockSize / 512,
// incremented per 512-byte unit (Apple APFS reference, encryption methods).
void decryptApfsNode(uint8_t* blk, uint32_t blockSize, uint64_t paddr, const uint8_t vek[32]) {
    uint64_t uno = paddr * (blockSize / 512);
    for (uint32_t k = 0; k + 512 <= blockSize; k += 512, ++uno) {
        uint8_t tweak[16] = {};
        for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(uno >> (8 * i));
        crypto::xtsAes128Crypt(vek, tweak, blk + k, blk + k, 512, false);
    }
}

// Walk an APFS catalog B-tree (root -> internal -> leaf) resolving virtual child
// OIDs through the volume's OMAP oidMap.
void walkCatalogBtree(DiskReader& reader, uint64_t partitionOffsetBytes, uint64_t blockSize,
                      uint64_t blockCount, uint32_t sectorSize, uint64_t paddr,
                      const std::unordered_map<uint64_t, uint64_t>& oidMap,
                      std::unordered_set<uint64_t>& visited, ApfsAccum& apfs,
                      bool staleTree, bool& unread, int depth = 0, bool encryptedVolume = false,
                      bool fromSnapshot = false) {
    if (depth > 32 || paddr == 0 || paddr >= blockCount || !visited.insert(paddr).second) return;
    std::vector<uint8_t> blk;
    if (!readBlock(reader, partitionOffsetBytes + paddr * blockSize,
                   static_cast<uint32_t>(blockSize), blk)) {
        unread = true;
        return;
    }
    // FileVault2: fs-tree nodes on ONEKEY volumes are encrypted with
    // position-based tweaks. A wrong key yields garbage that fails the
    // btree-node type check below, so misconfiguration degrades cleanly.
    if (encryptedVolume) {
        const uint8_t* vek = reader.apfsVek();
        if (vek && blk.size() >= blockSize)
            decryptApfsNode(blk.data(), static_cast<uint32_t>(blockSize), paddr, vek);
    }
    if (blk.size() < 80) return;
    const uint32_t otype = readLe32(blk.data() + 24) & 0xFFFFu;
    if (otype != kObjBtreeNode && otype != kObjBtreeRoot) return;
    const uint16_t level = static_cast<uint16_t>(blk[34] | (blk[35] << 8));
    if (level == 0) {
        collectCatalogNode(blk.data(), static_cast<uint32_t>(blockSize), partitionOffsetBytes,
                           sectorSize, apfs, staleTree, fromSnapshot);
        return;
    }
    const uint16_t btnFlags = static_cast<uint16_t>(blk[32] | (blk[33] << 8));
    const uint16_t tableLen = static_cast<uint16_t>(blk[0x2A] | (blk[0x2B] << 8));
    const uint32_t nkeys = readLe32(blk.data() + 36);
    if (nkeys == 0 || nkeys > 4096) return;
    const uint64_t valsStart = blockSize - ((btnFlags & kBtnRoot) ? 40 : 0);
    const bool fixedKv = (btnFlags & 0x0004u) != 0; // BTNODE_FIXED_KV_SIZE
    const size_t entrySize = fixedKv ? 4u : 8u;
    for (uint32_t i = 0; i < nkeys; ++i) {
        const size_t e = 56u + static_cast<size_t>(i) * entrySize;
        if (e + entrySize > 56u + tableLen || e + entrySize > blockSize) break;
        const uint16_t vo = fixedKv
            ? static_cast<uint16_t>(blk[e + 2] | (blk[e + 3] << 8))
            : static_cast<uint16_t>(blk[e + 4] | (blk[e + 5] << 8));
        if (vo == 0xFFFF || vo < 8 || vo > valsStart) continue;
        const uint64_t childOid = readLe64(blk.data() + (valsStart - vo));
        auto it = oidMap.find(childOid);
        uint64_t childPaddr = (it != oidMap.end()) ? it->second : childOid;
        if (childPaddr > 0 && childPaddr < blockCount) {
            walkCatalogBtree(reader, partitionOffsetBytes, blockSize, blockCount, sectorSize,
                             childPaddr, oidMap, visited, apfs, staleTree, unread, depth + 1,
                             encryptedVolume, fromSnapshot);
        }
    }
}

// Walk an omap b-tree: leaf entries fill oidMap (oid -> paddr), honoring
// ok_xid <= maxXid (selecting the latest version <= maxXid). Internal entries
// hold child physical block numbers (or virtual oids resolved after leaves).
void walkOmapBtree(DiskReader& reader, uint64_t partitionOffsetBytes, uint64_t blockSize,
                   uint64_t blockCount, uint64_t blockNum,
                   std::unordered_map<uint64_t, uint64_t>& oidMap,
                   std::unordered_map<uint64_t, uint64_t>& bestXidMap,
                   std::unordered_set<uint64_t>& visited, bool& unread,
                   std::vector<uint64_t>& pendingChildren,
                   uint64_t maxXid = UINT64_MAX, int depth = 0) {
    if (depth > 32 || blockNum == 0 || blockNum >= blockCount || visited.count(blockNum)) return;
    visited.insert(blockNum);
    std::vector<uint8_t> blk;
    if (!readBlock(reader, partitionOffsetBytes + blockNum * blockSize,
                   static_cast<uint32_t>(blockSize), blk)) {
        unread = true;
        return;
    }
    if (blk.size() < 80) return;
    uint32_t otype = readLe32(blk.data() + 24) & 0xFFFFu;
    if (otype != kObjBtreeNode && otype != kObjBtreeRoot) return;
    const uint16_t btnFlags = static_cast<uint16_t>(blk[32] | (blk[33] << 8));
    const uint16_t tableLen = static_cast<uint16_t>(blk[0x2A] | (blk[0x2B] << 8));
    const uint64_t keysStart = 56ull + tableLen;
    const uint64_t valsStart = blockSize - ((btnFlags & kBtnRoot) ? 40 : 0);
    if (keysStart > valsStart) return;
    uint16_t level = static_cast<uint16_t>(blk[34] | (blk[35] << 8));
    uint32_t nkeys = readLe32(blk.data() + 36);
    if (nkeys == 0 || nkeys > 4096) return;
    // omap nodes are fixed-KV: TOC entries are kvoff {k u16, v u16}; keys
    // forward from btn_data+table_space.len, values backward from valsStart
    // (node end minus 40 B btree_info_t when BTNODE_ROOT is set).
    // Leaf key = 16 B apfs_omap_key {ok_oid u64, ok_xid u64};
    // Leaf value = 16 B apfs_omap_val {flags u32, size u32, paddr u64};
    // non-leaf value = 8 B child paddr/oid.
    std::vector<uint64_t> children;
    for (uint32_t i = 0; i < nkeys; ++i) {
        const size_t e = 56 + static_cast<size_t>(i) * 4;
        if (e + 4 > blockSize) break;
        const uint16_t ko = static_cast<uint16_t>(blk[e] | (blk[e + 1] << 8));
        const uint16_t vo = static_cast<uint16_t>(blk[e + 2] | (blk[e + 3] << 8));
        const uint64_t need = (level == 0) ? 16ull : 8ull;
        if (vo == 0xFFFF || vo < need || vo > valsStart) continue;
        const uint64_t voff = valsStart - vo;
        if (level == 0) {
            if (voff + 16 > valsStart || keysStart + ko + 8 > blockSize) continue;
            const uint64_t oid = readLe64(blk.data() + keysStart + ko); // omap_key.ok_oid
            const uint64_t xid = (keysStart + ko + 16 <= blockSize)
                ? readLe64(blk.data() + keysStart + ko + 8)
                : 0ull; // omap_key.ok_xid
            const uint64_t paddr = readLe64(blk.data() + voff + 8);     // omap_val.ov_paddr
            if (oid != 0 && paddr > 0 && paddr < blockCount && xid <= maxXid) {
                auto it = bestXidMap.find(oid);
                if (it == bestXidMap.end() || xid >= it->second) {
                    bestXidMap[oid] = xid;
                    oidMap[oid] = paddr;
                }
            }
        } else {
            if (voff + 8 > valsStart) continue;
            const uint64_t childOid = readLe64(blk.data() + voff);
            if (childOid != 0) children.push_back(childOid);
        }
    }
    // In APFS omap B-trees, internal node values are physical block addresses
    // (paddr) directly; also allow oidMap resolution for synthetic fixtures.
    for (uint64_t c : children) {
        auto it = oidMap.find(c);
        if (it != oidMap.end()) {
            walkOmapBtree(reader, partitionOffsetBytes, blockSize, blockCount,
                          it->second, oidMap, bestXidMap, visited, unread, pendingChildren,
                          maxXid, depth + 1);
        } else if (c > 0 && c < blockCount) {
            walkOmapBtree(reader, partitionOffsetBytes, blockSize, blockCount,
                          c, oidMap, bestXidMap, visited, unread, pendingChildren,
                          maxXid, depth + 1);
        } else {
            pendingChildren.push_back(c);
        }
    }
}

bool resolveOmapTree(DiskReader& reader, uint64_t partitionOffsetBytes, uint64_t blockSize,
                     uint64_t blockCount, uint64_t omapRootBlock,
                     std::unordered_map<uint64_t, uint64_t>& oidMap, bool& unread,
                     uint64_t maxXid = UINT64_MAX) {
    if (omapRootBlock == 0 || omapRootBlock >= blockCount) return false;
    std::vector<uint8_t> rootBlk;
    if (!readBlock(reader, partitionOffsetBytes + omapRootBlock * blockSize,
                   static_cast<uint32_t>(blockSize), rootBlk)) {
        unread = true;
        return false;
    }
    uint64_t treeOid = omapRootBlock;
    if (rootBlk.size() >= 56) {
        const uint32_t otype = readLe32(rootBlk.data() + 24) & 0xFFFFu;
        if (otype != kObjBtreeNode && otype != kObjBtreeRoot) {
            const uint64_t named = readLe64(rootBlk.data() + 48); // om_tree_oid
            if (named > 0 && named < blockCount) treeOid = named;
        }
    }
    std::unordered_map<uint64_t, uint64_t> bestXidMap;
    std::unordered_set<uint64_t> visitedOmap;
    std::vector<uint64_t> pending;
    walkOmapBtree(reader, partitionOffsetBytes, blockSize, blockCount, treeOid, oidMap, bestXidMap,
                  visitedOmap, unread, pending, maxXid);
    for (int round = 0; round < 4 && !pending.empty(); ++round) {
        std::vector<uint64_t> next;
        next.swap(pending);
        for (uint64_t c : next) {
            auto it = oidMap.find(c);
            if (it != oidMap.end()) {
                walkOmapBtree(reader, partitionOffsetBytes, blockSize, blockCount,
                              it->second, oidMap, bestXidMap, visitedOmap, unread, pending, maxXid);
            } else {
                pending.push_back(c);
            }
        }
    }
    return !oidMap.empty();
}

constexpr uint64_t kApfsFsOnekey = 0x8;
constexpr uint64_t kApfsFsUnencrypted = 0x1;
constexpr uint16_t kKbTagHwReserved1 = 0x0001u;
constexpr uint16_t kKbTagWrappingMKey = 0x0005u;
constexpr uint16_t kKbTagVolumeMKey = 0x0006u;

thread_local std::string g_apfsLastUnlockError;

bool loadKeybagEntries(DiskReader& reader, uint64_t containerOff, uint32_t blockSize,
                       uint64_t startBlock, uint64_t blockCount, const uint8_t uuid[16],
                       std::vector<apfs::KeybagEntry>& entries) {
    if (startBlock == 0 || blockCount == 0 || blockCount > 256) return false;
    const uint64_t byteOff = containerOff + startBlock * blockSize;
    const uint64_t byteLen = blockCount * blockSize;
    if (byteLen > 4ull * 1024 * 1024) return false;
    std::vector<uint8_t> data(static_cast<size_t>(byteLen));
    auto res = reader.readSectors(byteOff, static_cast<uint32_t>(byteLen), data.data());
    if (!readComplete(res, static_cast<uint32_t>(byteLen))) return false;

    std::vector<apfs::KeybagEntry> trial;
    if (apfs::parseKeybag(data.data(), data.size(), trial)) {
        entries = std::move(trial);
        return true;
    }
    apfs::decryptKeybagBlocks(data.data(), data.size(), startBlock, blockSize, uuid);
    if (!apfs::parseKeybag(data.data(), data.size(), trial)) return false;
    entries = std::move(trial);
    return true;
}

const apfs::KeybagEntry* findEntry(const std::vector<apfs::KeybagEntry>& entries,
                                   const uint8_t uuid[16], uint16_t tag) {
    for (const auto& e : entries) {
        if (e.tag == tag && std::memcmp(e.uuid, uuid, 16) == 0) return &e;
    }
    return nullptr;
}

bool isHardwareSepTag(uint16_t tag) {
    return tag == kKbTagHwReserved1 || tag == kKbTagWrappingMKey || tag == kKbTagVolumeMKey;
}

bool detectApfsHardwareSep(DiskReader& reader, uint64_t containerOff, uint32_t blockSize,
                           const uint8_t* nxData, size_t nxSize, const uint8_t containerUuid[16],
                           const uint8_t* volumeUuid) {
    if (!nxData || nxSize < 1312 || blockSize == 0) return false;
    const uint64_t kbBase = readLe64(nxData + 1296);
    const uint64_t kbBlocks = readLe64(nxData + 1304);
    if (kbBase == 0 || kbBlocks == 0) return false;

    std::vector<apfs::KeybagEntry> containerEntries;
    if (!loadKeybagEntries(reader, containerOff, blockSize, kbBase, kbBlocks,
                           containerUuid, containerEntries)) {
        return false;
    }

    bool sawHwTagInContainer = false;
    bool sawAnyVolRecordPtr = false;
    for (const auto& e : containerEntries) {
        if (isHardwareSepTag(e.tag)) sawHwTagInContainer = true;
        if (e.tag == apfs::kKbTagVolumeUnlockRecords && e.data.size() == 16) {
            sawAnyVolRecordPtr = true;
        }
    }

    if (volumeUuid) {
        const apfs::KeybagEntry* recEntry =
            findEntry(containerEntries, volumeUuid, apfs::kKbTagVolumeUnlockRecords);
        const apfs::KeybagEntry* vekEntry =
            findEntry(containerEntries, volumeUuid, apfs::kKbTagVolumeKey);
        if (!recEntry || recEntry->data.size() != 16) {
            // Hardware-wrapped T2/SEP tags or VEK without any software unlock records prange.
            return sawHwTagInContainer || (vekEntry != nullptr);
        }
        const uint64_t volKbBase = readLe64(recEntry->data.data());
        const uint64_t volKbBlocks = readLe64(recEntry->data.data() + 8);
        std::vector<apfs::KeybagEntry> volumeEntries;
        if (!loadKeybagEntries(reader, containerOff, blockSize, volKbBase, volKbBlocks,
                               volumeUuid, volumeEntries)) {
            return sawHwTagInContainer;
        }
        size_t swKekCount = 0;
        bool sawHwTagInVol = false;
        for (const auto& e : volumeEntries) {
            if (isHardwareSepTag(e.tag)) sawHwTagInVol = true;
            if (e.tag != apfs::kKbTagVolumeUnlockRecords) continue;
            apfs::KekBlob kekBlob;
            if (apfs::decodeKekBlob(e.data.data(), e.data.size(), kekBlob) &&
                kekBlob.iterations > 0) {
                ++swKekCount;
            }
        }
        return swKekCount == 0 && (sawHwTagInContainer || sawHwTagInVol || !volumeEntries.empty());
    }

    // Container-wide check when no specific volumeUuid is given:
    if (sawHwTagInContainer && !sawAnyVolRecordPtr) return true;
    return false;
}

} // namespace

void collectOmapLeafPaddrs(const uint8_t* block, uint32_t blockSize, uint64_t blockCount,
                           std::vector<uint64_t>& paddrs) {
    (void)blockCount;
    if (!block || blockSize < 80) return;
    uint32_t otype = readLe32(block + 24) & 0xFFFFu;
    if (otype != kObjBtreeNode && otype != kObjBtreeRoot) return;
    const uint16_t btnFlags = static_cast<uint16_t>(block[32] | (block[33] << 8));
    uint16_t level = static_cast<uint16_t>(block[34] | (block[35] << 8));
    if (level != 0) return;
    uint32_t nkeys = readLe32(block + 36);
    if (nkeys == 0 || nkeys > 4096) return;
    const uint64_t valsStart = blockSize - ((btnFlags & kBtnRoot) ? 40 : 0);
    // fixed-KV kvoff: leaf value = apfs_omap_val, paddr at +8, backward
    // from valsStart (node end minus 40 B btree_info_t on root nodes).
    for (uint32_t i = 0; i < nkeys; ++i) {
        const size_t e = 56 + static_cast<size_t>(i) * 4;
        if (e + 4 > blockSize) break;
        const uint16_t vo = static_cast<uint16_t>(block[e + 2] | (block[e + 3] << 8));
        if (vo == 0xFFFF || vo < 16 || vo > valsStart) continue;
        uint64_t paddr = readLe64(block + valsStart - vo + 8);
        if (paddr > 0) paddrs.push_back(paddr);
    }
}

struct ApfsSnapEntry {
    uint64_t sblockPaddr = 0; // snapshotted volume superblock, physical block
    int64_t created = 0;
    std::string name;
};

// Parse one snapshot-metadata-tree leaf: key type 0x1 (APFS_TYPE_SNAP_METADATA)
// carries j_snap_metadata_val_t — extentref oid @0, volume superblock block
// number @8, creation time ns @16, name_len u16 @48, name @50 (libfsapfs).
bool collectSnapMetaNode(const uint8_t* block, uint32_t blockSize, std::vector<ApfsSnapEntry>& snaps) {
    if (blockSize < 80) return false;
    const uint32_t otype = readLe32(block + 24) & 0xFFFFu;
    if (otype != kObjBtreeNode && otype != kObjBtreeRoot) return false;
    const uint16_t btnFlags = static_cast<uint16_t>(block[32] | (block[33] << 8));
    if (!(btnFlags & kBtnLeaf)) return false;
    if (block[34] != 0 || block[35] != 0) return false;
    const uint32_t nkeys = readLe32(block + 36);
    if (nkeys == 0 || nkeys > 4096) return false;
    const bool fixedKv = (btnFlags & kBtnFixedKv) != 0;
    const size_t tocStride = fixedKv ? 4 : 8;
    if (56 + static_cast<size_t>(nkeys) * tocStride > blockSize) return false;
    const uint32_t tableLen = static_cast<uint16_t>(block[0x2A] | (block[0x2B] << 8));
    const uint64_t keysStart = 56ull + tableLen;
    const uint64_t valsStart = blockSize - ((btnFlags & kBtnRoot) ? 40 : 0);
    if (keysStart > valsStart) return false;

    for (uint32_t i = 0; i < nkeys; ++i) {
        uint64_t keyOff = 0, valOff = 0, valLen = 0;
        if (fixedKv) {
            const size_t e = 56 + static_cast<size_t>(i) * 4;
            const uint16_t k = static_cast<uint16_t>(block[e] | (block[e + 1] << 8));
            const uint16_t v = static_cast<uint16_t>(block[e + 2] | (block[e + 3] << 8));
            if (v == 0xFFFF || v > valsStart) continue;
            keyOff = keysStart + k;
            valOff = valsStart - v;
            valLen = blockSize - valOff;
        } else {
            const size_t e = 56 + static_cast<size_t>(i) * 8;
            const uint16_t ko = static_cast<uint16_t>(block[e] | (block[e + 1] << 8));
            const uint16_t vo = static_cast<uint16_t>(block[e + 4] | (block[e + 5] << 8));
            const uint16_t vl = static_cast<uint16_t>(block[e + 6] | (block[e + 7] << 8));
            if (vo == 0xFFFF || vo > valsStart) continue;
            keyOff = keysStart + ko;
            valOff = valsStart - vo;
            valLen = vl;
        }
        if (keyOff + 8 > blockSize || valOff + 8 > blockSize) continue;
        if (!fixedKv) {
            if (valOff + valLen > valsStart) continue;
            valLen = std::min<uint64_t>(valLen, blockSize - valOff);
        }
        const uint64_t jkey = readLe64(block + keyOff);
        if ((jkey >> 60) != 0x1) continue; // APFS_TYPE_SNAP_METADATA only
        if (valLen < 50 || valOff + 50 > blockSize) continue;
        ApfsSnapEntry se;
        se.sblockPaddr = readLe64(block + valOff + 8);
        const uint64_t cns = readLe64(block + valOff + 16);
        if (cns >= 1000000000ull) se.created = static_cast<int64_t>(cns / 1000000000ull);
        const uint16_t nlen = static_cast<uint16_t>(block[valOff + 48] | (block[valOff + 49] << 8));
        if (nlen > 1 && valOff + 50 + nlen <= blockSize) {
            se.name.assign(reinterpret_cast<const char*>(block + valOff + 50), nlen - 1);
            while (!se.name.empty() && se.name.back() == '\0') se.name.pop_back();
        }
        if (se.sblockPaddr != 0) snaps.push_back(std::move(se));
    }
    return true;
}

// Snapshot-metadata-tree traversal — same btree shape as the catalog walk,
// but leaves carry snapshot records instead of catalog entries.
void walkSnapMetaTree(DiskReader& reader, uint64_t partitionOffsetBytes, uint64_t blockSize,
                      uint64_t blockCount, uint64_t paddr,
                      const std::unordered_map<uint64_t, uint64_t>& oidMap,
                      std::unordered_set<uint64_t>& visited, std::vector<ApfsSnapEntry>& snaps,
                      bool& unread, int depth, bool encryptedVolume) {
    if (depth > 32 || paddr == 0 || paddr >= blockCount || !visited.insert(paddr).second) return;
    std::vector<uint8_t> blk;
    if (!readBlock(reader, partitionOffsetBytes + paddr * blockSize,
                   static_cast<uint32_t>(blockSize), blk)) {
        unread = true;
        return;
    }
    if (encryptedVolume) {
        const uint8_t* vek = reader.apfsVek();
        if (vek && blk.size() >= blockSize)
            decryptApfsNode(blk.data(), static_cast<uint32_t>(blockSize), paddr, vek);
    }
    if (blk.size() < 80) return;
    const uint32_t otype = readLe32(blk.data() + 24) & 0xFFFFu;
    if (otype != kObjBtreeNode && otype != kObjBtreeRoot) return;
    const uint16_t level = static_cast<uint16_t>(blk[34] | (blk[35] << 8));
    if (level == 0) {
        collectSnapMetaNode(blk.data(), static_cast<uint32_t>(blockSize), snaps);
        return;
    }
    const uint16_t btnFlags = static_cast<uint16_t>(blk[32] | (blk[33] << 8));
    const uint16_t tableLen = static_cast<uint16_t>(blk[0x2A] | (blk[0x2B] << 8));
    const uint32_t nkeys = readLe32(blk.data() + 36);
    if (nkeys == 0 || nkeys > 4096) return;
    const uint64_t valsStart = blockSize - ((btnFlags & kBtnRoot) ? 40 : 0);
    const bool fixedKv = (btnFlags & 0x0004u) != 0;
    const size_t entrySize = fixedKv ? 4u : 8u;
    for (uint32_t i = 0; i < nkeys; ++i) {
        const size_t e = 56u + static_cast<size_t>(i) * entrySize;
        if (e + entrySize > 56u + tableLen || e + entrySize > blockSize) break;
        const uint16_t vo = fixedKv
            ? static_cast<uint16_t>(blk[e + 2] | (blk[e + 3] << 8))
            : static_cast<uint16_t>(blk[e + 4] | (blk[e + 5] << 8));
        if (vo == 0xFFFF || vo < 8 || vo > valsStart) continue;
        const uint64_t childOid = readLe64(blk.data() + (valsStart - vo));
        auto it = oidMap.find(childOid);
        const uint64_t childPaddr = (it != oidMap.end()) ? it->second : childOid;
        if (childPaddr > 0 && childPaddr < blockCount) {
            walkSnapMetaTree(reader, partitionOffsetBytes, blockSize, blockCount, childPaddr,
                             oidMap, visited, snaps, unread, depth + 1, encryptedVolume);
        }
    }
}

bool walkApfsContainer(DiskReader& reader, uint64_t partitionOffsetBytes,
                       uint64_t partitionSizeBytes,
                       FileSystemParser::FileRecordCallback callback,
                       std::atomic<bool>* isRunning) {
    if (!reader.isOpen() && !reader.hasRaidBackend()) return false;

    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    uint64_t spanBytes = reader.getDiskSize();
    if (partitionSizeBytes > 0) spanBytes = std::min(spanBytes, partitionOffsetBytes + partitionSizeBytes);
    if (spanBytes <= partitionOffsetBytes) return false;

    std::vector<uint8_t> nx;
    bool nxUnread = false;
    readPrefixed(reader, partitionOffsetBytes, 4096, sectorSize, nx, nxUnread);
    auto looksNxsb = [](const std::vector<uint8_t>& b) {
        return b.size() > 36 &&
               std::strncmp(reinterpret_cast<const char*>(b.data() + 32), "NXSB", 4) == 0;
    };
    if (!looksNxsb(nx)) {
        if (nxUnread) {
            emitNxsbUnread(callback, partitionOffsetBytes, sectorSize);
            return true;
        }
        const uint64_t backupOff =
            (spanBytes >= partitionOffsetBytes + 4096) ? spanBytes - 4096 : 0;
        if (backupOff <= partitionOffsetBytes) return false;
        bool backupUnread = false;
        readPrefixed(reader, backupOff, 4096, sectorSize, nx, backupUnread);
        if (!looksNxsb(nx)) return false;
    }

    uint32_t blockSize32 = readLe32(nx.data() + 36);
    uint64_t blockSize = blockSize32;
    if (blockSize < 4096 || blockSize > 1024 * 1024) {
        uint64_t legacy = readLe64(nx.data() + 40);
        blockSize = (legacy >= 4096 && legacy <= 1024 * 1024) ? legacy : 4096;
    }
    // Apple APFS nx_superblock_t: nx_block_count is at +40 (0x28);
    // +48 is nx_features on real APFS, kept as fallback for legacy fixtures.
    uint64_t maxBlocks = (spanBytes - partitionOffsetBytes) / blockSize;
    uint64_t blockCount = (nx.size() >= 48) ? readLe64(nx.data() + 40) : 0;
    if (blockCount == 0 || blockCount > maxBlocks) {
        uint64_t alt = (nx.size() >= 56) ? readLe64(nx.data() + 48) : 0;
        if (alt > 0 && alt <= maxBlocks) blockCount = alt;
    }
    if (blockCount == 0 || blockCount > maxBlocks) blockCount = maxBlocks;
    if (blockCount == 0) return false;

    {
        FileRecord container;
        container.id = -1;
        container.name = "APFS_Container";
        container.path = "/apfs/";
        container.sizeBytes = blockCount * blockSize;
        container.startSector = partitionOffsetBytes / sectorSize;
        container.endSector = (partitionOffsetBytes + container.sizeBytes + sectorSize - 1) / sectorSize;
        container.status = 0;
        container.confidence = 95;
        container.category = "System";
        container.source = "apfs_container";
        callback(container);
    }

    int volumeIndex = 0;
    int fileIndex = 1000;
    std::unordered_set<uint64_t> seenVol;
    std::unordered_set<std::string> seenVolUuids;
    std::vector<ApfsVolRoots> volRoots;
    ApfsAccum liveApfs;
    bool blockUnread = false;
    bool catalogUnread = false;
    const uint64_t liveXid = (nx.size() >= 24) ? readLe64(nx.data() + 16) : 0ull;
    uint8_t containerUuid[16]{};
    if (nx.size() >= 88) std::memcpy(containerUuid, nx.data() + 72, 16);

    // Apple APFS nx_superblock_t: nx_omap_oid is at +0xA0 (+0x40 is nx_incompatible_features);
    // fall back to +0x40 only when +0xA0 is unset for compatibility with legacy fixtures.
    uint64_t omapOid = (nx.size() >= 0xA8) ? readLe64(nx.data() + 0xA0) : 0;
    if (omapOid == 0 || omapOid >= blockCount) {
        omapOid = (nx.size() >= 0x48) ? readLe64(nx.data() + 0x40) : 0;
    }
    uint64_t oidTreeOid = (nx.size() >= 0xB0) ? readLe64(nx.data() + 0xA8) : 0;

    std::unordered_map<uint64_t, uint64_t> liveContainerOidMap;
    if (omapOid > 0 && omapOid < blockCount) {
        resolveOmapTree(reader, partitionOffsetBytes, blockSize, blockCount, omapOid,
                        liveContainerOidMap, blockUnread, UINT64_MAX);
    }
    if (oidTreeOid != 0 && oidTreeOid != omapOid && oidTreeOid < blockCount) {
        resolveOmapTree(reader, partitionOffsetBytes, blockSize, blockCount, oidTreeOid,
                        liveContainerOidMap, blockUnread, UINT64_MAX);
    }

    if (nx.size() >= 184 + 100 * 8) {
        for (int i = 0; i < 100; ++i) {
            if (isRunning && !(*isRunning)) break;
            uint64_t oid = readLe64(nx.data() + 184 + static_cast<size_t>(i) * 8);
            if (oid == 0) continue;
            auto it = liveContainerOidMap.find(oid);
            const uint64_t paddr = (it != liveContainerOidMap.end()) ? it->second : oid;
            if (paddr == 0 || paddr >= blockCount) continue;
            tryApsbAt(reader, partitionOffsetBytes + paddr * blockSize,
                      static_cast<uint32_t>(blockSize), sectorSize, volumeIndex, seenVol,
                      callback, blockUnread, &volRoots, &seenVolUuids);
        }
    }

    std::vector<uint8_t> block(static_cast<size_t>(blockSize));
    const uint64_t probe = std::min<uint64_t>(blockCount, 256ull);
    for (uint64_t i = 0; i < probe; ++i) {
        if (isRunning && !(*isRunning)) break;
        uint64_t off = partitionOffsetBytes + i * blockSize;
        if (!readBlock(reader, off, static_cast<uint32_t>(blockSize), block)) {
            if (seenVol.empty()) blockUnread = true;
            else catalogUnread = true;
            continue;
        }
        if (std::strncmp(reinterpret_cast<char*>(block.data() + 32), "APSB", 4) == 0) {
            tryApsbAt(reader, off, static_cast<uint32_t>(blockSize), sectorSize, volumeIndex, seenVol,
                      callback, blockUnread, &volRoots, &seenVolUuids);
        }
        collectCatalogNode(block.data(), static_cast<uint32_t>(blockSize), partitionOffsetBytes,
                           sectorSize, liveApfs, false);
    }

    for (const auto& kv : liveContainerOidMap) {
        if (isRunning && !(*isRunning)) break;
        const uint64_t paddr = kv.second;
        if (paddr < probe || paddr >= blockCount) continue;
        const uint64_t off = partitionOffsetBytes + paddr * blockSize;
        if (!readBlock(reader, off, static_cast<uint32_t>(blockSize), block)) {
            blockUnread = true;
            continue;
        }
        if (std::strncmp(reinterpret_cast<char*>(block.data() + 32), "APSB", 4) == 0) {
            tryApsbAt(reader, off, static_cast<uint32_t>(blockSize), sectorSize, volumeIndex, seenVol,
                      callback, blockUnread, &volRoots, &seenVolUuids);
        }
        collectCatalogNode(block.data(), static_cast<uint32_t>(blockSize), partitionOffsetBytes,
                           sectorSize, liveApfs, false);
    }

    // Walk each discovered volume's own OMAP and FS catalog B-tree so real APFS
    // volumes with catalogs past block 255 are fully traversed.
    struct PendingSnapWork {
        ApfsVolRoots vr;
        std::unordered_map<uint64_t, uint64_t> volOidMap;
        bool volEnc = false;
    };
    std::vector<PendingSnapWork> pendingSnaps;
    std::unordered_set<uint64_t> walkedVolOmaps;
    for (size_t vi = 0; vi < volRoots.size(); ++vi) {
        if (isRunning && !(*isRunning)) break;
        const ApfsVolRoots vr = volRoots[vi];
        if (vr.omapPaddr == 0 || vr.omapPaddr >= blockCount) continue;
        if (!walkedVolOmaps.insert(vr.omapPaddr).second) continue;
        std::unordered_map<uint64_t, uint64_t> volOidMap;
        resolveOmapTree(reader, partitionOffsetBytes, blockSize, blockCount, vr.omapPaddr,
                        volOidMap, catalogUnread, UINT64_MAX);
        if (!vr.unencrypted && !reader.hasApfsVek()) {
            const bool isHwSep = detectApfsHardwareSep(
                reader, partitionOffsetBytes, static_cast<uint32_t>(blockSize),
                nx.data(), nx.size(), containerUuid, vr.volumeUuid);
            if (vr.encrypted || isHwSep) {
                FileRecord fr;
                fr.id = fileIndex++;
                fr.name = isHwSep ? kApfsHwSepError : "FileVault2_Encrypted_Volume";
                fr.path = "/apfs/encrypted-volume/" + std::to_string(vi);
                fr.sizeBytes = 0;
                fr.status = 2; // encrypted/other
                fr.confidence = 90;
                fr.category = "System";
                fr.source = "apfs_filevault_locked";
                callback(fr);
            }
        }
        const bool volEnc = vr.encrypted && reader.hasApfsVek();
        if (vr.rootTreeOid != 0) {
            auto rit = volOidMap.find(vr.rootTreeOid);
            const uint64_t rootPaddr = (rit != volOidMap.end()) ? rit->second : vr.rootTreeOid;
            std::unordered_set<uint64_t> visitedCat;
            walkCatalogBtree(reader, partitionOffsetBytes, blockSize, blockCount, sectorSize,
                             rootPaddr, volOidMap, visitedCat, liveApfs, false, catalogUnread,
                             0, volEnc);
        }
        if (vr.snapMetaTreeOid != 0 && (!vr.encrypted || volEnc)) {
            pendingSnaps.push_back({vr, std::move(volOidMap), volEnc});
        }
    }

    // Flush the live catalog first and record live (inode, size, modTime)
    // triples so snapshots and historical checkpoints deduplicate unchanged
    // live records without ever overwriting live inode/extent state.
    std::unordered_set<std::string> liveTriples;
    std::unordered_set<std::string> emittedStaleKeys;
    std::unordered_map<uint64_t, std::pair<uint64_t, std::string>> sharedDirInfo;
    std::unordered_set<uint64_t> liveExtentInodes;
    flushApfsCatalog(liveApfs, &reader, fileIndex, sectorSize, callback, false,
                     &liveTriples, &emittedStaleKeys, &sharedDirInfo, &liveExtentInodes);

    // APFS snapshots: walk each snapshot into its own accumulator, honoring
    // snapshot xid when available, then flush deduplicated against live.
    for (const auto& sw : pendingSnaps) {
        if (isRunning && !(*isRunning)) break;
        auto sit = sw.volOidMap.find(sw.vr.snapMetaTreeOid);
        const uint64_t snapRoot = (sit != sw.volOidMap.end()) ? sit->second : sw.vr.snapMetaTreeOid;
        std::unordered_set<uint64_t> visitedSnap;
        std::vector<ApfsSnapEntry> snaps;
        walkSnapMetaTree(reader, partitionOffsetBytes, blockSize, blockCount, snapRoot,
                         sw.volOidMap, visitedSnap, snaps, catalogUnread, 0, sw.volEnc);
        for (const auto& se : snaps) {
            if (isRunning && !(*isRunning)) break;
            if (se.sblockPaddr >= blockCount) continue;
            FileRecord sr;
            sr.id = fileIndex++;
            sr.name = "APFS_Snapshot_" + (se.name.empty() ? std::to_string(se.sblockPaddr) : se.name);
            sr.path = "/apfs/snapshots/" + sr.name;
            sr.sizeBytes = 0;
            sr.status = 0;
            sr.confidence = 90;
            sr.category = "System";
            sr.source = "apfs_snapshot_entry";
            sr.createdAt = se.created;
            callback(sr);

            std::vector<uint8_t> sbBlk;
            if (!readBlock(reader, partitionOffsetBytes + se.sblockPaddr * blockSize,
                           static_cast<uint32_t>(blockSize), sbBlk)) {
                catalogUnread = true;
                continue;
            }
            if (sbBlk.size() < 0x90 ||
                std::strncmp(reinterpret_cast<char*>(sbBlk.data() + 32), "APSB", 4) != 0)
                continue;
            const uint64_t snapXid = readLe64(sbBlk.data() + 16);
            const uint64_t snapOmapPaddr = readLe64(sbBlk.data() + 0x80);
            const uint64_t snapRootTree = readLe64(sbBlk.data() + 0x88);
            if (snapRootTree == 0) continue;

            const std::unordered_map<uint64_t, uint64_t>* activeOidMap = &sw.volOidMap;
            std::unordered_map<uint64_t, uint64_t> snapOidMap;
            if (snapXid > 0 && snapOmapPaddr > 0 && snapOmapPaddr < blockCount) {
                if (resolveOmapTree(reader, partitionOffsetBytes, blockSize, blockCount,
                                    snapOmapPaddr, snapOidMap, catalogUnread, snapXid)) {
                    activeOidMap = &snapOidMap;
                }
            }
            auto rit = activeOidMap->find(snapRootTree);
            const uint64_t rootPaddr = (rit != activeOidMap->end()) ? rit->second : snapRootTree;
            ApfsAccum snapAcc;
            std::unordered_set<uint64_t> visitedCatSnap;
            walkCatalogBtree(reader, partitionOffsetBytes, blockSize, blockCount, sectorSize,
                             rootPaddr, *activeOidMap, visitedCatSnap, snapAcc, true,
                             catalogUnread, 0, sw.volEnc, true);
            flushApfsCatalog(snapAcc, &reader, fileIndex, sectorSize, callback, true,
                             &liveTriples, &emittedStaleKeys, &sharedDirInfo, &liveExtentInodes);
        }
    }

    // Historical checkpoint B-tree walk: nx_xp_desc_blocks u32 @0x68,
    // nx_xp_desc_base u64 @0x70 (apfs.h nx_superblock).
    const uint32_t rawDescBlocks = (nx.size() >= 0x6C) ? readLe32(nx.data() + 0x68) : 0;
    const uint32_t descBlocks = rawDescBlocks & 0x7FFFFFFFu;
    const uint64_t descBase = (nx.size() >= 0x78) ? readLe64(nx.data() + 0x70) : 0;
    if (descBlocks > 0 && descBlocks <= 256 && descBase > 0 && descBase < blockCount) {
        std::unordered_set<uint64_t> walkedCpKey;
        for (uint32_t i = 0; i < descBlocks; ++i) {
            if (isRunning && !(*isRunning)) break;
            const uint64_t bno = descBase + i;
            if (bno >= blockCount) break;
            std::vector<uint8_t> desc;
            if (!readBlock(reader, partitionOffsetBytes + bno * blockSize,
                           static_cast<uint32_t>(blockSize), desc)) {
                blockUnread = true;
                continue;
            }
            if (desc.size() < 0xA8) continue;
            if (std::strncmp(reinterpret_cast<char*>(desc.data() + 32), "NXSB", 4) != 0) continue;
            const uint64_t cpXid = readLe64(desc.data() + 16);
            uint64_t cpOmap = readLe64(desc.data() + 0xA0);
            if (cpOmap == 0 || cpOmap >= blockCount) cpOmap = readLe64(desc.data() + 0x40);
            if (cpOmap == 0 || cpOmap >= blockCount) continue;
            if (cpOmap == omapOid && (cpXid == 0 || cpXid >= liveXid)) continue;
            const uint64_t dedupCp = (cpOmap << 20) ^ cpXid;
            if (!walkedCpKey.insert(dedupCp).second) continue;

            const uint64_t targetXid = (cpXid > 0 && (liveXid == 0 || cpXid < liveXid))
                ? cpXid : UINT64_MAX;
            std::unordered_map<uint64_t, uint64_t> cpOidMap;
            resolveOmapTree(reader, partitionOffsetBytes, blockSize, blockCount, cpOmap,
                            cpOidMap, blockUnread, targetXid);

            ApfsAccum cpAcc;
            std::unordered_set<uint64_t> cpApsbPaddrs;
            if (desc.size() >= 184 + 100 * 8) {
                for (int fi = 0; fi < 100; ++fi) {
                    const uint64_t fsOid = readLe64(desc.data() + 184 + static_cast<size_t>(fi) * 8);
                    if (fsOid == 0) continue;
                    auto it = cpOidMap.find(fsOid);
                    const uint64_t paddr = (it != cpOidMap.end()) ? it->second : fsOid;
                    if (paddr > 0 && paddr < blockCount) cpApsbPaddrs.insert(paddr);
                }
            }
            for (const auto& kv : cpOidMap) {
                if (isRunning && !(*isRunning)) break;
                const uint64_t paddr = kv.second;
                if (paddr == 0 || paddr >= blockCount) continue;
                std::vector<uint8_t> cand;
                if (!readBlock(reader, partitionOffsetBytes + paddr * blockSize,
                               static_cast<uint32_t>(blockSize), cand)) {
                    blockUnread = true;
                    continue;
                }
                if (cand.size() >= 0x90 &&
                    std::strncmp(reinterpret_cast<char*>(cand.data() + 32), "APSB", 4) == 0) {
                    cpApsbPaddrs.insert(paddr);
                } else {
                    collectCatalogNode(cand.data(), static_cast<uint32_t>(blockSize),
                                       partitionOffsetBytes, sectorSize, cpAcc, true);
                }
            }

            // Walk full volume OMAP + catalog B-trees for each checkpoint APSB.
            for (uint64_t apsbPaddr : cpApsbPaddrs) {
                if (isRunning && !(*isRunning)) break;
                std::vector<uint8_t> apsbBlk;
                if (!readBlock(reader, partitionOffsetBytes + apsbPaddr * blockSize,
                               static_cast<uint32_t>(blockSize), apsbBlk)) {
                    catalogUnread = true;
                    continue;
                }
                if (apsbBlk.size() < 0x90 ||
                    std::strncmp(reinterpret_cast<char*>(apsbBlk.data() + 32), "APSB", 4) != 0) {
                    continue;
                }
                const uint64_t volOmap = readLe64(apsbBlk.data() + 0x80);
                const uint64_t volRootTree = readLe64(apsbBlk.data() + 0x88);
                if (volOmap == 0 || volOmap >= blockCount || volRootTree == 0) continue;
                bool volEnc = false;
                if (apsbBlk.size() >= 272) {
                    const uint64_t fsFlags = readLe64(apsbBlk.data() + 264);
                    const bool isEnc = (fsFlags & kApfsFsOnekey) != 0 && (fsFlags & kApfsFsUnencrypted) == 0;
                    if (isEnc && !reader.hasApfsVek()) continue;
                    volEnc = isEnc && reader.hasApfsVek();
                }
                std::unordered_map<uint64_t, uint64_t> cpVolOidMap;
                resolveOmapTree(reader, partitionOffsetBytes, blockSize, blockCount, volOmap,
                                cpVolOidMap, catalogUnread, targetXid);
                auto rit = cpVolOidMap.find(volRootTree);
                const uint64_t rootPaddr = (rit != cpVolOidMap.end()) ? rit->second : volRootTree;
                std::unordered_set<uint64_t> visitedCpCat;
                walkCatalogBtree(reader, partitionOffsetBytes, blockSize, blockCount, sectorSize,
                                 rootPaddr, cpVolOidMap, visitedCpCat, cpAcc, true, catalogUnread,
                                 0, volEnc, false);
            }

            flushApfsCatalog(cpAcc, &reader, fileIndex, sectorSize, callback, true,
                             &liveTriples, &emittedStaleKeys, &sharedDirInfo, &liveExtentInodes);
        }
    }

    if (nxUnread) emitNxsbUnread(callback, partitionOffsetBytes, sectorSize);
    if (blockUnread) emitBlockUnread(callback, partitionOffsetBytes, sectorSize);
    if (catalogUnread) emitCatalogUnread(callback, partitionOffsetBytes, sectorSize);

    FileRecord tick;
    tick.id = -1;
    tick.startSector = (partitionOffsetBytes + blockCount * blockSize) / sectorSize;
    callback(tick);
    return true;
}

// ---- FileVault2 unlock orchestration ---------------------------------------
// nx_superblock: nx_uuid @72, nx_keylocker prange {base @1296, count @1304}.
// APSB: apfs_vol_uuid @240, apfs_fs_flags @264 (APFS_FS_ONEKEY = 0x8).

std::string lastApfsUnlockError() {
    return g_apfsLastUnlockError;
}

bool probeApfsVolumeEncryption(DiskReader& reader, uint64_t apsbOffsetBytes,
                               bool& encryptedOut, uint8_t volumeUuidOut[16]) {
    encryptedOut = false;
    std::vector<uint8_t> block(4096);
    auto res = reader.readSectors(apsbOffsetBytes, 4096, block.data());
    if (!readComplete(res, 4096)) return false;
    if (std::strncmp(reinterpret_cast<const char*>(block.data() + 32), "APSB", 4) != 0) return false;
    const uint64_t flags = readLe64(block.data() + 264);
    if (volumeUuidOut) std::memcpy(volumeUuidOut, block.data() + 240, 16);
    encryptedOut = (flags & kApfsFsOnekey) != 0 && (flags & kApfsFsUnencrypted) == 0;
    return true;
}

bool unlockApfsVolumeWithPassword(DiskReader& reader, uint64_t containerOffsetBytes,
                                  uint32_t blockSize, const uint8_t containerUuid[16],
                                  const uint8_t volumeUuid[16], const char* password,
                                  uint8_t vekOut[32], std::string* errOut) {
    g_apfsLastUnlockError.clear();
    if (errOut) errOut->clear();
    auto failWith = [&](const std::string& msg) {
        g_apfsLastUnlockError = msg;
        if (errOut) *errOut = msg;
        return false;
    };
    if (!password || password[0] == '\0' || blockSize == 0) {
        return failWith("APFS unlock requires a non-empty password");
    }

    // container keybag location from the caller-verified NXSB fields
    std::vector<uint8_t> nx(4096);
    auto res = reader.readSectors(containerOffsetBytes, 4096, nx.data());
    if (!readComplete(res, 4096)) return failWith("cannot read APFS container superblock");
    const uint64_t kbBase = readLe64(nx.data() + 1296);
    const uint64_t kbBlocks = readLe64(nx.data() + 1304);

    std::vector<apfs::KeybagEntry> containerEntries;
    if (!loadKeybagEntries(reader, containerOffsetBytes, blockSize, kbBase, kbBlocks,
                           containerUuid, containerEntries)) {
        return failWith("cannot read APFS container keybag");
    }

    bool sawHwSepContainer = false;
    for (const auto& e : containerEntries) {
        if (isHardwareSepTag(e.tag)) sawHwSepContainer = true;
    }

    // wrapped VEK for this volume lives in the CONTAINER keybag (tag 2)
    const apfs::KeybagEntry* vekEntry = findEntry(containerEntries, volumeUuid, apfs::kKbTagVolumeKey);
    // volume keybag location (tag 3, 16-byte prange payload)
    const apfs::KeybagEntry* recEntry = findEntry(containerEntries, volumeUuid, apfs::kKbTagVolumeUnlockRecords);
    if (!recEntry || recEntry->data.size() != 16) {
        if (sawHwSepContainer || vekEntry != nullptr) {
            forensic::AuditLogger::GetInstance().LogEvent(std::string("APFS_HW_SEP_DETECTED | ") + kApfsHwSepError);
            return failWith(kApfsHwSepError);
        }
        return failWith("APFS volume unlock record not found");
    }
    if (!vekEntry) {
        if (sawHwSepContainer) {
            forensic::AuditLogger::GetInstance().LogEvent(std::string("APFS_HW_SEP_DETECTED | ") + kApfsHwSepError);
            return failWith(kApfsHwSepError);
        }
        return failWith("APFS volume encryption key record not found");
    }

    apfs::VekBlob vekBlob;
    if (!apfs::decodeVekBlob(vekEntry->data.data(), vekEntry->data.size(), vekBlob)) {
        if (sawHwSepContainer) {
            forensic::AuditLogger::GetInstance().LogEvent(std::string("APFS_HW_SEP_DETECTED | ") + kApfsHwSepError);
            return failWith(kApfsHwSepError);
        }
        return failWith("malformed APFS VEK blob");
    }

    const uint64_t volKbBase = readLe64(recEntry->data.data());
    const uint64_t volKbBlocks = readLe64(recEntry->data.data() + 8);
    std::vector<apfs::KeybagEntry> volumeEntries;
    if (!loadKeybagEntries(reader, containerOffsetBytes, blockSize, volKbBase, volKbBlocks,
                           volumeUuid, volumeEntries)) {
        if (sawHwSepContainer) {
            forensic::AuditLogger::GetInstance().LogEvent(std::string("APFS_HW_SEP_DETECTED | ") + kApfsHwSepError);
            return failWith(kApfsHwSepError);
        }
        return failWith("cannot read APFS volume keybag");
    }

    // every unlock record (user / recovery) is a candidate KEK
    const std::string pw = password;
    uint8_t kek[32];
    size_t kekLen = 0;
    bool kekOk = false;
    size_t swKekCandidates = 0;
    bool sawHwSepVolume = false;
    for (const auto& e : volumeEntries) {
        if (isHardwareSepTag(e.tag)) sawHwSepVolume = true;
        if (e.tag != apfs::kKbTagVolumeUnlockRecords) continue;
        apfs::KekBlob kekBlob;
        if (!apfs::decodeKekBlob(e.data.data(), e.data.size(), kekBlob) ||
            kekBlob.iterations == 0) {
            continue;
        }
        ++swKekCandidates;
        if (apfs::unwrapKekWithPassword(pw, kekBlob, kek, kekLen)) {
            kekOk = true;
            break;
        }
    }
    if (swKekCandidates == 0 && (sawHwSepContainer || sawHwSepVolume || !volumeEntries.empty())) {
        forensic::AuditLogger::GetInstance().LogEvent(std::string("APFS_HW_SEP_DETECTED | ") + kApfsHwSepError);
        return failWith(kApfsHwSepError);
    }
    if (!kekOk) return failWith("incorrect FileVault2 password or recovery key");

    const bool ok = apfs::unwrapVek(vekBlob, kek, kekLen, vekOut);
    volatile uint8_t* p = kek;
    for (size_t i = 0; i < sizeof(kek); ++i) p[i] = 0;
    if (!ok) return failWith("failed to unwrap APFS volume encryption key");
    return true;
}

bool unlockApfsVolumeWithPassword(DiskReader& reader, uint64_t containerOffsetBytes,
                                  uint32_t blockSize, const uint8_t containerUuid[16],
                                  const uint8_t volumeUuid[16], const char* password,
                                  uint8_t vekOut[32]) {
    std::string err;
    return unlockApfsVolumeWithPassword(reader, containerOffsetBytes, blockSize,
                                        containerUuid, volumeUuid, password, vekOut, &err);
}

bool unlockApfsContainerWithPassword(DiskReader& reader, uint64_t containerOffsetBytes,
                                     const char* password, uint8_t vekOut[32],
                                     std::string* errOut) {
    g_apfsLastUnlockError.clear();
    if (errOut) errOut->clear();
    auto failWith = [&](const std::string& msg) {
        g_apfsLastUnlockError = msg;
        if (errOut) *errOut = msg;
        return false;
    };
    if (!password || password[0] == '\0') {
        return failWith("APFS unlock requires a non-empty password");
    }
    std::vector<uint8_t> nx(4096);
    auto res = reader.readSectors(containerOffsetBytes, 4096, nx.data());
    if (!readComplete(res, 4096)) return failWith("cannot read APFS container superblock");
    if (std::strncmp(reinterpret_cast<const char*>(nx.data() + 32), "NXSB", 4) != 0) {
        return failWith("not an APFS container superblock");
    }
    uint32_t blockSize = readLe32(nx.data() + 36);
    if (blockSize < 4096 || blockSize > 1024 * 1024) blockSize = 4096;
    uint8_t containerUuid[16];
    std::memcpy(containerUuid, nx.data() + 72, 16);
    const uint64_t diskBytes = reader.getDiskSize();
    const uint64_t maxBlocks = (diskBytes > containerOffsetBytes)
        ? (diskBytes - containerOffsetBytes) / blockSize
        : 0ull;
    uint64_t blockCount = readLe64(nx.data() + 40);
    if (blockCount == 0 || (maxBlocks > 0 && blockCount > maxBlocks)) {
        const uint64_t alt = readLe64(nx.data() + 48);
        if (alt > 0 && (maxBlocks == 0 || alt <= maxBlocks)) blockCount = alt;
    }
    if (blockCount == 0) blockCount = maxBlocks ? maxBlocks : 256ull;

    // Resolve volume APSB blocks through nx_omap_oid + nx_fs_oid[] first
    // (matching walkApfsContainer); keep physical 0..255 scan strictly as a
    // last-resort fallback if nx_omap is missing or damaged.
    uint64_t omapOid = readLe64(nx.data() + 0xA0);
    if (omapOid == 0 || omapOid >= blockCount) omapOid = readLe64(nx.data() + 0x40);
    std::unordered_map<uint64_t, uint64_t> oidMap;
    bool omapUnread = false;
    const bool omapOk = (omapOid > 0 && omapOid < blockCount) &&
        resolveOmapTree(reader, containerOffsetBytes, blockSize, blockCount, omapOid,
                        oidMap, omapUnread, UINT64_MAX);

    std::vector<uint64_t> candidates;
    std::unordered_set<uint64_t> seenPaddr;
    auto pushCand = [&](uint64_t paddr) {
        if (paddr > 0 && paddr < blockCount && seenPaddr.insert(paddr).second) {
            candidates.push_back(paddr);
        }
    };
    for (int i = 0; i < 100; ++i) {
        const uint64_t fsOid = readLe64(nx.data() + 184 + static_cast<size_t>(i) * 8);
        if (fsOid == 0) continue;
        auto it = oidMap.find(fsOid);
        if (it != oidMap.end()) pushCand(it->second);
        else pushCand(fsOid);
    }
    for (const auto& kv : oidMap) {
        pushCand(kv.second);
    }

    bool sawAnyApsb = false;
    bool sawHwSep = false;
    std::string lastErr;
    auto tryPaddr = [&](uint64_t paddr) -> bool {
        const uint64_t off = containerOffsetBytes + paddr * blockSize;
        bool encrypted = false;
        uint8_t volUuid[16]{};
        if (!probeApfsVolumeEncryption(reader, off, encrypted, volUuid)) return false;
        sawAnyApsb = true;
        if (!encrypted) return false;
        std::string volErr;
        if (unlockApfsVolumeWithPassword(reader, containerOffsetBytes, blockSize,
                                         containerUuid, volUuid, password, vekOut, &volErr)) {
            return true;
        }
        if (volErr == kApfsHwSepError) sawHwSep = true;
        if (!volErr.empty()) lastErr = volErr;
        return false;
    };

    for (uint64_t paddr : candidates) {
        if (tryPaddr(paddr)) return true;
    }

    // Last-resort fallback: physical scan of blocks 0..255 only if nx_omap
    // was missing/damaged or yielded no APSB superblocks.
    if (!omapOk || !sawAnyApsb) {
        const uint64_t probe = std::min<uint64_t>(blockCount, 256ull);
        for (uint64_t i = 0; i < probe; ++i) {
            if (!seenPaddr.insert(i).second) continue;
            if (tryPaddr(i)) return true;
        }
    }

    if (sawHwSep ||
        detectApfsHardwareSep(reader, containerOffsetBytes, blockSize,
                              nx.data(), nx.size(), containerUuid, nullptr)) {
        forensic::AuditLogger::GetInstance().LogEvent(std::string("APFS_HW_SEP_DETECTED | ") + kApfsHwSepError);
        return failWith(kApfsHwSepError);
    }
    return failWith(lastErr.empty() ? "could not unlock APFS FileVault2 volume" : lastErr);
}

bool unlockApfsContainerWithPassword(DiskReader& reader, uint64_t containerOffsetBytes,
                                     const char* password, uint8_t vekOut[32]) {
    std::string err;
    return unlockApfsContainerWithPassword(reader, containerOffsetBytes, password, vekOut, &err);
}

// ---- Apple Fusion Drive (Tier-0 SSD + Tier-1 HDD APFS Container) -----------

namespace {

constexpr uint64_t kApfsFusionTier2DeviceByteAddr = 0x4000000000000000ull;

uint16_t rdFusion16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

struct FusionMtExtent {
    uint64_t logicalStartBlock = 0;
    uint64_t blockCount = 0;
    uint64_t tier0Block = 0;
};

void walkFusionMiddleTree(DiskReader& ssd, DiskReader& hdd, uint32_t blockSize,
                          uint64_t ssdBlocks, uint64_t hddBlocks, uint64_t tier2BlockBit,
                          uint64_t nodeAddr,
                          std::vector<FusionMtExtent>& tier2Extents,
                          std::vector<FusionMtExtent>& flatExtents,
                          std::unordered_set<uint64_t>& visited, int depth = 0) {
    if (depth > 32 || nodeAddr == 0 || !visited.insert(nodeAddr).second) return;
    if (tier2Extents.size() + flatExtents.size() >= (1u << 20)) return;

    std::vector<uint8_t> mtBlk(blockSize, 0);
    bool readOk = false;
    if ((nodeAddr & tier2BlockBit) != 0) {
        const uint64_t hddBlk = nodeAddr & ~tier2BlockBit;
        if (hddBlk < hddBlocks) {
            readOk = hdd.readBytes(hddBlk * blockSize, blockSize, mtBlk.data()).success;
        }
    } else if (nodeAddr < ssdBlocks) {
        readOk = ssd.readBytes(nodeAddr * blockSize, blockSize, mtBlk.data()).success;
    } else if (nodeAddr - ssdBlocks < hddBlocks) {
        readOk = hdd.readBytes((nodeAddr - ssdBlocks) * blockSize, blockSize, mtBlk.data()).success;
    }
    if (!readOk || blockSize < 80) return;

    const uint16_t flags = rdFusion16(mtBlk.data() + 32);
    const uint16_t level = rdFusion16(mtBlk.data() + 34);
    const uint32_t nKeys = readLe32(mtBlk.data() + 36);
    const uint16_t tocOff = rdFusion16(mtBlk.data() + 40);
    const uint16_t tocLen = rdFusion16(mtBlk.data() + 42);
    const bool isLeaf = (level == 0) && ((flags & 0x0002u) != 0);
    const bool isInternal = (level > 0) && ((flags & 0x0002u) == 0);
    const bool isFixed = (flags & 0x0004u) != 0;
    if (!isFixed || (!isLeaf && !isInternal) || nKeys == 0 || nKeys > 4096) return;
    const size_t keyAreaStart = 56u + tocOff + tocLen;
    const size_t valAreaEnd = (flags & 0x0001u) ? (blockSize - 40u) : blockSize;
    if (keyAreaStart > valAreaEnd) return;

    for (uint32_t i = 0; i < nKeys; ++i) {
        const size_t tocPos = 56u + tocOff + static_cast<size_t>(i) * 4u;
        if (tocPos + 4 > blockSize) break;
        const uint16_t kOff = rdFusion16(mtBlk.data() + tocPos);
        const uint16_t vOff = rdFusion16(mtBlk.data() + tocPos + 2);
        if (vOff == 0xFFFFu || vOff > valAreaEnd) continue;
        if (isLeaf) {
            if (keyAreaStart + kOff + 8 > blockSize || vOff < 16u) continue;
            const uint64_t rawKey = readLe64(mtBlk.data() + keyAreaStart + kOff);
            const size_t vPos = valAreaEnd - vOff;
            const uint64_t t0Blk = readLe64(mtBlk.data() + vPos);
            const uint32_t cnt = readLe32(mtBlk.data() + vPos + 8);
            if (cnt > 0 && t0Blk < ssdBlocks && cnt <= ssdBlocks - t0Blk) {
                if ((rawKey & tier2BlockBit) != 0) {
                    tier2Extents.push_back({rawKey & ~tier2BlockBit, cnt, t0Blk});
                } else {
                    flatExtents.push_back({rawKey, cnt, t0Blk});
                }
            }
        } else {
            // Internal node (level > 0): value is 8-byte child block address.
            if (vOff < 8u) continue;
            const uint64_t childAddr = readLe64(mtBlk.data() + (valAreaEnd - vOff));
            if (childAddr != 0) {
                walkFusionMiddleTree(ssd, hdd, blockSize, ssdBlocks, hddBlocks, tier2BlockBit,
                                     childAddr, tier2Extents, flatExtents, visited, depth + 1);
            }
        }
    }
}

class ApfsFusionVolume final : public VirtualVolume {
public:
    ApfsFusionVolume(std::shared_ptr<DiskReader> ssd, std::shared_ptr<DiskReader> hdd,
                     uint32_t blockSize, uint64_t ssdBlocks, uint64_t hddBlocks,
                     uint64_t totalBlocks,
                     std::vector<FusionMtExtent> tier2Extents,
                     std::vector<FusionMtExtent> flatExtents)
        : ssd_(std::move(ssd)), hdd_(std::move(hdd)),
          blockSize_(blockSize), ssdBlocks_(ssdBlocks), hddBlocks_(hddBlocks),
          hddCapacity_(hddBlocks * blockSize), totalCapacity_(totalBlocks * blockSize),
          mtTier2Extents_(std::move(tier2Extents)), mtFlatExtents_(std::move(flatExtents)) {
        auto byStart = [](const FusionMtExtent& a, const FusionMtExtent& b) {
            return a.logicalStartBlock < b.logicalStartBlock;
        };
        std::sort(mtTier2Extents_.begin(), mtTier2Extents_.end(), byStart);
        std::sort(mtFlatExtents_.begin(), mtFlatExtents_.end(), byStart);
    }

    uint64_t capacity() const override { return totalCapacity_; }
    std::string resumeKey() const override {
        return "apfs-fusion:bs=" + std::to_string(blockSize_) + ":sz=" + std::to_string(totalCapacity_);
    }

    std::vector<uint8_t> read(size_t offset, size_t length) const override {
        if (length == 0) return {};
        auto findExtent = [](const std::vector<FusionMtExtent>& exts,
                             uint64_t blk) -> const FusionMtExtent* {
            if (exts.empty()) return nullptr;
            auto it = std::upper_bound(
                exts.begin(), exts.end(), blk,
                [](uint64_t b, const FusionMtExtent& e) { return b < e.logicalStartBlock; });
            if (it == exts.begin()) return nullptr;
            --it;
            if (blk >= it->logicalStartBlock && blk < it->logicalStartBlock + it->blockCount) {
                return &(*it);
            }
            return nullptr;
        };

        const uint64_t off64 = static_cast<uint64_t>(offset);
        if ((off64 & kApfsFusionTier2DeviceByteAddr) != 0) {
            // Explicit APFS Tier-2 (HDD) byte address with APFS_FUSION_TIER2_DEVICE_BYTE_ADDR set.
            const uint64_t hddBase = off64 & ~kApfsFusionTier2DeviceByteAddr;
            if (hddBase >= hddCapacity_) return {};
            const size_t want = static_cast<size_t>(std::min<uint64_t>(length, hddCapacity_ - hddBase));
            std::vector<uint8_t> out(want, 0);
            size_t done = 0;
            while (done < want) {
                const uint64_t curHdd = hddBase + done;
                const uint64_t hddBlk = curHdd / blockSize_;
                const uint64_t inBlk = curHdd % blockSize_;
                const size_t take = static_cast<size_t>(std::min<uint64_t>(want - done, blockSize_ - inBlk));
                const FusionMtExtent* t2mt = findExtent(mtTier2Extents_, hddBlk);
                if (t2mt) {
                    const uint64_t t0Off =
                        (t2mt->tier0Block + (hddBlk - t2mt->logicalStartBlock)) * blockSize_ + inBlk;
                    (void)ssd_->readBytes(t0Off, static_cast<uint32_t>(take), out.data() + done);
                } else if (const FusionMtExtent* fmt = findExtent(mtFlatExtents_, ssdBlocks_ + hddBlk)) {
                    const uint64_t t0Off =
                        (fmt->tier0Block + ((ssdBlocks_ + hddBlk) - fmt->logicalStartBlock)) * blockSize_ + inBlk;
                    (void)ssd_->readBytes(t0Off, static_cast<uint32_t>(take), out.data() + done);
                } else {
                    (void)hdd_->readBytes(curHdd, static_cast<uint32_t>(take), out.data() + done);
                }
                done += take;
            }
            return out;
        }

        if (off64 >= totalCapacity_) return {};
        const size_t want = static_cast<size_t>(std::min<uint64_t>(length, totalCapacity_ - off64));
        std::vector<uint8_t> out(want, 0);
        size_t done = 0;
        while (done < want) {
            const uint64_t cur = off64 + done;
            const uint64_t blk = cur / blockSize_;
            const uint64_t inBlk = cur % blockSize_;
            const size_t take = static_cast<size_t>(std::min<uint64_t>(want - done, blockSize_ - inBlk));
            if (const FusionMtExtent* mt = findExtent(mtFlatExtents_, blk)) {
                const uint64_t t0Off = (mt->tier0Block + (blk - mt->logicalStartBlock)) * blockSize_ + inBlk;
                (void)ssd_->readBytes(t0Off, static_cast<uint32_t>(take), out.data() + done);
            } else if (blk < ssdBlocks_) {
                (void)ssd_->readBytes(cur, static_cast<uint32_t>(take), out.data() + done);
            } else {
                const uint64_t hddBlk = blk - ssdBlocks_;
                if (const FusionMtExtent* t2mt = findExtent(mtTier2Extents_, hddBlk)) {
                    const uint64_t t0Off = (t2mt->tier0Block + (hddBlk - t2mt->logicalStartBlock)) * blockSize_ + inBlk;
                    (void)ssd_->readBytes(t0Off, static_cast<uint32_t>(take), out.data() + done);
                } else {
                    const uint64_t hddOff = hddBlk * blockSize_ + inBlk;
                    (void)hdd_->readBytes(hddOff, static_cast<uint32_t>(take), out.data() + done);
                }
            }
            done += take;
        }
        return out;
    }

private:
    std::shared_ptr<DiskReader> ssd_;
    std::shared_ptr<DiskReader> hdd_;
    uint32_t blockSize_ = 4096;
    uint64_t ssdBlocks_ = 0;
    uint64_t hddBlocks_ = 0;
    uint64_t hddCapacity_ = 0;
    uint64_t totalCapacity_ = 0;
    std::vector<FusionMtExtent> mtTier2Extents_;
    std::vector<FusionMtExtent> mtFlatExtents_;
};

} // namespace

std::shared_ptr<VirtualVolume> assembleApfsFusionVolume(
    std::shared_ptr<DiskReader> ssdTier0, std::shared_ptr<DiskReader> hddTier1,
    std::string& errOut) {
    if (!ssdTier0 || !hddTier1 || !ssdTier0->isOpen() || !hddTier1->isOpen()) {
        errOut = "Apple Fusion Drive requires open Tier-0 SSD and Tier-1 HDD readers";
        return nullptr;
    }
    uint8_t nx[4096]{};
    if (!ssdTier0->readBytes(0, sizeof(nx), nx).success || std::memcmp(nx + 32, "NXSB", 4) != 0) {
        errOut = "Tier-0 device does not start with an APFS NXSB superblock";
        return nullptr;
    }
    uint32_t blockSize = readLe32(nx + 36);
    if (blockSize < 4096 || blockSize > 65536 || (blockSize & (blockSize - 1)) != 0) blockSize = 4096;

    // nx_fusion_uuid @1336 (16 bytes), nx_fusion_mt_oid @1376 (uint64_t)
    const uint64_t fusionMtOid = readLe64(nx + 1376);
    const uint64_t ssdBlocks = ssdTier0->getDiskSize() / blockSize;
    const uint64_t hddBlocks = hddTier1->getDiskSize() / blockSize;
    uint64_t totalBlocks = readLe64(nx + 40);
    if (totalBlocks < ssdBlocks) totalBlocks = ssdBlocks + hddBlocks;
    totalBlocks = std::min<uint64_t>(totalBlocks, ssdBlocks + hddBlocks);

    const uint64_t tier2BlockBit = kApfsFusionTier2DeviceByteAddr / blockSize;
    std::vector<FusionMtExtent> tier2Extents;
    std::vector<FusionMtExtent> flatExtents;
    if (fusionMtOid != 0) {
        std::unordered_set<uint64_t> visited;
        walkFusionMiddleTree(*ssdTier0, *hddTier1, blockSize, ssdBlocks, hddBlocks, tier2BlockBit,
                             fusionMtOid, tier2Extents, flatExtents, visited, 0);
    }
    return std::make_shared<ApfsFusionVolume>(std::move(ssdTier0), std::move(hddTier1),
                                              blockSize, ssdBlocks, hddBlocks, totalBlocks,
                                              std::move(tier2Extents), std::move(flatExtents));
}

std::shared_ptr<VirtualVolume> assembleApfsFusionFromEvidencePaths(
    const std::string& ssdPath, const std::string& hddPath, std::string& errOut) {
    auto ssd = std::make_shared<DiskReader>();
    auto hdd = std::make_shared<DiskReader>();
    std::string e;
    if (!ssd->attachEvidenceImage(ssdPath, &e)) {
        errOut = "cannot open Fusion Drive Tier-0 SSD image: " + e;
        return nullptr;
    }
    if (!hdd->attachEvidenceImage(hddPath, &e)) {
        errOut = "cannot open Fusion Drive Tier-1 HDD image: " + e;
        return nullptr;
    }
    return assembleApfsFusionVolume(std::move(ssd), std::move(hdd), errOut);
}

} // namespace byteback
