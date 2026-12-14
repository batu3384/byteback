#include "fs/apfs_container.h"
#include "fs/apfs_crypto.h"
#include "crypto/byteback_aes.h"
#include <algorithm>
#include <cstring>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace byteback {

namespace {

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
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

constexpr uint64_t kApfsTypeDirRec = 9;
constexpr uint64_t kApfsTypeFileExtent = 8;
constexpr uint64_t kApfsTypeInode = 3;
constexpr uint32_t kObjBtreeRoot = 2; // APFS_OBJECT_TYPE_BTREE
constexpr uint32_t kObjBtreeNode = 3; // APFS_OBJECT_TYPE_BTREE_NODE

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
struct ApfsAccum {
    std::vector<ApfsDirRec> dirRecs;
    std::unordered_map<uint64_t, ApfsInode> inodes;
    // inode -> (logical offset, run) so extents assemble in file order.
    std::unordered_map<uint64_t, std::vector<std::pair<uint64_t, FileRecord::DataRun>>> extents;
    std::unordered_set<std::string> emitted; // "inode/name" dedup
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
        if (keyOff + 8 > blockSize || valOff + 8 > blockSize) continue;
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
            // Non-hashed apfs_drec_key uses u16 name_len → name at +10.
            // The +12 guard covers BOTH the hashed u32 at +8 and the plain
            // u16 at +8 (a name that can't fit is rejected by the len check).
            if (keyOff + 12 > blockSize) continue;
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
            if (valOff + 8 > blockSize) continue;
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
            const uint64_t len = readLe64(val) & ((1ull << 56) - 1);
            const uint64_t phys = readLe64(val + 8);
            if (phys == 0 || len == 0) continue;
            FileRecord::DataRun run;
            run.startSector = (partitionOffsetBytes + phys * blockSize) / sectorSize;
            run.sectorCount = (len + sectorSize - 1) / sectorSize;
            if (run.sectorCount == 0) run.sectorCount = 1;
            if (valOff + 24 <= blockSize && valLen >= 24) {
                const uint64_t cryptoId = readLe64(val + 16);
                // CRYPTO_SW_ID(4) is the ONEKEY placeholder: the tweak for the
                // first 512-byte unit. 0 means the extent is not encrypted.
                if (cryptoId != 0) run.apfsCryptoId = cryptoId;
            }
            acc.extents[oid].push_back({logical, run});
        } else if (typ == kApfsTypeInode) {
            // Apple APFS j_inode_val_t: parent@0, create@16, mod@24, mode u16@80, pad1 u16@82,
            // uncompressed_size u64@84 (92B total before xfields).
            ApfsInode ino;
            if (valOff + 8 <= blockSize) ino.parentId = readLe64(val);
            if (valOff + 32 <= blockSize) {
                const uint64_t cns = readLe64(val + 16);
                const uint64_t mns = readLe64(val + 24);
                if (cns >= 1000000000ull) ino.created = static_cast<int64_t>(cns / 1000000000ull);
                if (mns >= 1000000000ull) ino.modified = static_cast<int64_t>(mns / 1000000000ull);
            }
            if (valOff + 82 <= blockSize) ino.mode = static_cast<uint16_t>(val[80] | (val[81] << 8));
            if (valOff + 92 <= blockSize) ino.size = readLe64(val + 84);
            acc.inodes[oid] = ino;
        }
    }
    return true;
}

// Emit accumulated catalog as FileRecords with real paths. Directory names
// come from dir_rec values (inode id of the dir); parents from dir_rec keys.
void flushApfsCatalog(ApfsAccum& acc, int& fileIndex, uint32_t sectorSize,
                      FileSystemParser::FileRecordCallback& callback) {
    // inode -> (parent oid, own name) — only for inodes that are directories
    // named by a dir_rec.
    std::unordered_map<uint64_t, std::pair<uint64_t, std::string>> dirInfo;
    std::unordered_set<uint64_t> dirOids;
    for (const auto& d : acc.dirRecs) {
        if (d.inodeId == 0) continue;
        // Only a dir path needs this; storing all is harmless.
        dirInfo[d.inodeId] = {d.parentOid, d.name};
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

    for (const auto& d : acc.dirRecs) {
        const std::string dedupKey = std::to_string(d.inodeId) + "\x1f" + d.name;
        if (!acc.emitted.insert(dedupKey).second) continue;

        const auto iit = acc.inodes.find(d.inodeId);
        const ApfsInode* ino = iit != acc.inodes.end() ? &iit->second : nullptr;

        std::vector<FileRecord::DataRun> runs;
        uint64_t size = ino ? ino->size : 0;
        auto eit = acc.extents.find(d.inodeId);
        const uint64_t secBytes = sectorSize ? static_cast<uint64_t>(sectorSize) : 512ull;
        if (eit != acc.extents.end()) {
            auto ordered = eit->second;
            std::sort(ordered.begin(), ordered.end(),
                      [](const auto& a, const auto& b) { return a.first < b.first; });
            std::unordered_set<uint64_t> seenLogical;
            uint64_t end = 0;
            for (const auto& lr : ordered) {
                // Snapshot tree walks re-accumulate live extents under the
                // same logical offset; the first copy (live tree) wins.
                if (!seenLogical.insert(lr.first).second) continue;
                runs.push_back(lr.second);
                end = std::max<uint64_t>(end, lr.first + lr.second.sectorCount * secBytes);
            }
            if (size == 0) size = end;
        }

        FileRecord fr;
        fr.id = fileIndex++;
        fr.parentId = static_cast<int64_t>(d.parentOid);
        fr.name = d.name;
        size_t dotPos = fr.name.find_last_of('.');
        fr.extension = (dotPos != std::string::npos && dotPos + 1 < fr.name.size())
                       ? fr.name.substr(dotPos + 1) : "";
        const bool isDir = (ino && (ino->mode & 0xF000) == 0x4000) ||
                           dirOids.count(d.inodeId) != 0;
        fr.path = dirPath(d.parentOid) + "/" + d.name;
        fr.sizeBytes = isDir ? 0 : size;
        fr.runs = runs;
        if (!runs.empty()) {
            fr.startSector = runs.front().startSector;
            uint64_t total = 0;
            for (const auto& r : runs) total += r.sectorCount;
            fr.endSector = fr.startSector + total;
        }
        fr.status = d.fromStaleTree ? 0 : 1;
        fr.confidence = d.fromStaleTree ? 48 : (runs.empty() ? 70 : 85);
        fr.category = isDir ? "Folder" : "Document";
        fr.source = d.fromSnapshot ? "apfs_snapshot"
                    : (d.fromStaleTree ? kApfsOmapDeletedSource : "apfs_file");
        fr.createdAt = ino && ino->created ? ino->created : d.dateAdded;
        fr.modifiedAt = ino ? ino->modified : 0;
        callback(fr);
    }

    // Extents whose inode has no dir_rec still carry recoverable data —
    // emit them as unnamed extent records instead of dropping the runs.
    std::unordered_set<uint64_t> namedInodes;
    for (const auto& d : acc.dirRecs) namedInodes.insert(d.inodeId);
    for (const auto& kv : acc.extents) {
        if (namedInodes.count(kv.first)) continue;
        auto ordered = kv.second;
        std::sort(ordered.begin(), ordered.end(),
                  [](const auto& a, const auto& b) { return a.first < b.first; });
        FileRecord fr;
        fr.id = fileIndex++;
        fr.name = "extent_" + std::to_string(kv.first);
        fr.path = "/apfs/extent/" + std::to_string(kv.first);
        uint64_t total = 0;
        for (const auto& lr : ordered) {
            fr.runs.push_back(lr.second);
            total += lr.second.sectorCount;
        }
        if (fr.runs.empty()) continue;
        fr.startSector = fr.runs.front().startSector;
        fr.endSector = fr.startSector + total;
        fr.sizeBytes = total * (sectorSize ? static_cast<uint64_t>(sectorSize) : 512ull);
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
            ApfsVolRoots vr{volOmap, volRootTree, 0, false, {}};
            // apfs_snap_meta_tree_oid @0x98 (libfsapfs volume superblock table)
            if (block.size() >= 160) vr.snapMetaTreeOid = readLe64(block.data() + 0x98);
            if (block.size() >= 272) {
                const uint64_t fsFlags = readLe64(block.data() + 264);
                vr.encrypted = (fsFlags & 0x8) != 0 && (fsFlags & 0x1) == 0; // ONEKEY, not UNENCRYPTED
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

// Walk an omap b-tree: leaf entries fill oidMap (oid -> paddr), internal
// entries hold child oids that get resolved through the map afterwards.
void walkOmapBtree(DiskReader& reader, uint64_t partitionOffsetBytes, uint64_t blockSize,
                   uint64_t blockCount, uint64_t blockNum,
                   std::unordered_map<uint64_t, uint64_t>& oidMap,
                   std::unordered_set<uint64_t>& visited, bool& unread,
                   std::vector<uint64_t>& pendingChildren, int depth = 0) {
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
    // Leaf value = 16 B apfs_omap_val {flags u32, size u32, paddr u64};
    // non-leaf value = 8 B child oid.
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
            const uint64_t paddr = readLe64(blk.data() + voff + 8);     // omap_val.ov_paddr
            if (oid != 0 && paddr > 0 && paddr < blockCount) oidMap[oid] = paddr;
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
                          it->second, oidMap, visited, unread, pendingChildren, depth + 1);
        } else if (c > 0 && c < blockCount) {
            walkOmapBtree(reader, partitionOffsetBytes, blockSize, blockCount,
                          c, oidMap, visited, unread, pendingChildren, depth + 1);
        } else {
            pendingChildren.push_back(c);
        }
    }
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
    ApfsAccum apfs;
    bool blockUnread = false;
    bool catalogUnread = false;

    if (nx.size() >= 184 + 100 * 8) {
        for (int i = 0; i < 100; ++i) {
            if (isRunning && !(*isRunning)) break;
            uint64_t oid = readLe64(nx.data() + 184 + static_cast<size_t>(i) * 8);
            if (oid == 0 || oid >= blockCount) continue;
            tryApsbAt(reader, partitionOffsetBytes + oid * blockSize, static_cast<uint32_t>(blockSize),
                      sectorSize, volumeIndex, seenVol, callback, blockUnread, &volRoots, &seenVolUuids);
        }
    }

    std::vector<uint8_t> block(static_cast<size_t>(blockSize));
    const uint64_t probe = std::min(blockCount, uint64_t{256});
    // ponytail: any unread cluster in the 256-block spray sets the sentinel
    // (including non-APSB data). Upgrade: only nx_fs_oid / APSB / omap targets.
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
                           sectorSize, apfs, false);
    }

    // Apple APFS nx_superblock_t: nx_omap_oid is at +0xA0 (+0x40 is nx_incompatible_features);
    // fall back to +0x40 only when +0xA0 is unset for compatibility with legacy fixtures.
    uint64_t omapOid = (nx.size() >= 0xA8) ? readLe64(nx.data() + 0xA0) : 0;
    if (omapOid == 0 || omapOid >= blockCount) {
        omapOid = (nx.size() >= 0x48) ? readLe64(nx.data() + 0x40) : 0;
    }
    uint64_t oidTreeOid = (nx.size() >= 0xB0) ? readLe64(nx.data() + 0xA8) : 0;
    auto walkBtreeRoot = [&](uint64_t rootOid, bool staleTree) {
        if (rootOid == 0 || rootOid >= blockCount) return;
        std::vector<uint8_t> rootBlk;
        if (!readBlock(reader, partitionOffsetBytes + rootOid * blockSize, static_cast<uint32_t>(blockSize), rootBlk)) {
            blockUnread = true;
            return;
        }
        uint64_t treeOid = rootOid;
        if (rootBlk.size() >= 56) {
            uint64_t named = readLe64(rootBlk.data() + 48);
            if (named > 0 && named < blockCount) treeOid = named;
        }
        std::unordered_map<uint64_t, uint64_t> oidMap;
        std::unordered_set<uint64_t> visitedOmap;
        std::vector<uint64_t> pending;
        walkOmapBtree(reader, partitionOffsetBytes, blockSize, blockCount, treeOid, oidMap,
                      visitedOmap, blockUnread, pending);
        // Internal entries reference child oids; resolve them now that the
        // leaf map exists. Bounded retries — unresolvable children are lost.
        for (int round = 0; round < 4 && !pending.empty(); ++round) {
            std::vector<uint64_t> next;
            next.swap(pending);
            for (uint64_t c : next) {
                auto it = oidMap.find(c);
                if (it != oidMap.end())
                    walkOmapBtree(reader, partitionOffsetBytes, blockSize, blockCount,
                                  it->second, oidMap, visitedOmap, blockUnread, pending);
                else
                    pending.push_back(c);
            }
        }
        for (const auto& kv : oidMap) {
            if (isRunning && !(*isRunning)) break;
            uint64_t paddr = kv.second;
            if (isRunning && !(*isRunning)) break;
            if (paddr < probe) continue;
            uint64_t off = partitionOffsetBytes + paddr * blockSize;
            if (!readBlock(reader, off, static_cast<uint32_t>(blockSize), block)) {
                blockUnread = true;
                continue;
            }
            if (std::strncmp(reinterpret_cast<char*>(block.data() + 32), "APSB", 4) == 0) {
                tryApsbAt(reader, off, static_cast<uint32_t>(blockSize), sectorSize, volumeIndex, seenVol,
                          callback, blockUnread, &volRoots, &seenVolUuids);
            }
            collectCatalogNode(block.data(), static_cast<uint32_t>(blockSize), partitionOffsetBytes,
                               sectorSize, apfs, staleTree);
        }
    };
    walkBtreeRoot(omapOid, false);
    if (oidTreeOid != 0 && oidTreeOid != omapOid) walkBtreeRoot(oidTreeOid, false);

    // Walk each discovered volume's own OMAP and FS catalog B-tree so real APFS
    // volumes with catalogs past block 255 are fully traversed.
    std::unordered_set<uint64_t> walkedVolOmaps;
    for (size_t vi = 0; vi < volRoots.size(); ++vi) {
        if (isRunning && !(*isRunning)) break;
        const ApfsVolRoots vr = volRoots[vi];
        if (vr.omapPaddr == 0 || vr.omapPaddr >= blockCount) continue;
        if (!walkedVolOmaps.insert(vr.omapPaddr).second) continue;
        std::vector<uint8_t> omBlk;
        if (!readBlock(reader, partitionOffsetBytes + vr.omapPaddr * blockSize,
                       static_cast<uint32_t>(blockSize), omBlk)) {
            catalogUnread = true;
            continue;
        }
        uint64_t omTree = vr.omapPaddr;
        if (omBlk.size() >= 56) {
            const uint64_t named = readLe64(omBlk.data() + 48); // om_tree_oid
            if (named > 0 && named < blockCount) omTree = named;
        }
        std::unordered_map<uint64_t, uint64_t> volOidMap;
        std::unordered_set<uint64_t> volVisitedOmap;
        std::vector<uint64_t> volPending;
        walkOmapBtree(reader, partitionOffsetBytes, blockSize, blockCount, omTree, volOidMap,
                      volVisitedOmap, catalogUnread, volPending);
        if (vr.encrypted && !reader.hasApfsVek()) {
            // Locked FileVault2 volume: without the VEK the fs-tree is
            // unreadable ciphertext. Emit the volume as an encrypted hint
            // so the UI can offer password unlock instead of silence.
            FileRecord fr;
            fr.id = fileIndex++;
            fr.name = "FileVault2_Encrypted_Volume";
            fr.path = "/apfs/encrypted-volume/" + std::to_string(vi);
            fr.sizeBytes = 0;
            fr.status = 2; // encrypted/other
            fr.confidence = 90;
            fr.category = "System";
            fr.source = "apfs_filevault_locked";
            callback(fr);
        }
        if (vr.rootTreeOid != 0) {
            auto rit = volOidMap.find(vr.rootTreeOid);
            const uint64_t rootPaddr = (rit != volOidMap.end()) ? rit->second : vr.rootTreeOid;
            std::unordered_set<uint64_t> visitedCat;
            const bool volEnc = vr.encrypted && reader.hasApfsVek();
            walkCatalogBtree(reader, partitionOffsetBytes, blockSize, blockCount, sectorSize,
                             rootPaddr, volOidMap, visitedCat, apfs, false, catalogUnread, 0, volEnc);
        }

        // APFS snapshots: the snapshot-metadata tree (apfs_snap_meta_tree_oid,
        // virtual) names every snapshot and the physical block of its
        // snapshotted volume superblock copy. That copy's root tree is the
        // file system as it was — walked best-effort through the CURRENT
        // volume omap, so entries whose nodes were rewritten after the
        // snapshot may resolve to newer versions; records carry the lower
        // stale-tree confidence for that reason.
        const bool volEnc = vr.encrypted && reader.hasApfsVek();
        if (vr.snapMetaTreeOid != 0 && (!vr.encrypted || volEnc)) {
            auto sit = volOidMap.find(vr.snapMetaTreeOid);
            const uint64_t snapRoot = (sit != volOidMap.end()) ? sit->second : vr.snapMetaTreeOid;
            std::unordered_set<uint64_t> visitedSnap;
            std::vector<ApfsSnapEntry> snaps;
            walkSnapMetaTree(reader, partitionOffsetBytes, blockSize, blockCount, snapRoot,
                             volOidMap, visitedSnap, snaps, catalogUnread, 0, volEnc);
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
                const uint64_t snapRootTree = readLe64(sbBlk.data() + 0x88);
                if (snapRootTree == 0) continue;
                auto rit = volOidMap.find(snapRootTree);
                const uint64_t rootPaddr = (rit != volOidMap.end()) ? rit->second : snapRootTree;
                std::unordered_set<uint64_t> visitedCatSnap;
                walkCatalogBtree(reader, partitionOffsetBytes, blockSize, blockCount, sectorSize,
                                 rootPaddr, volOidMap, visitedCatSnap, apfs, true, catalogUnread,
                                 0, volEnc, true);
            }
        }
    }

    // nx_xp_desc_blocks u32 @0x68, nx_xp_desc_base u64 @0x70 (apfs.h nx_superblock).
    const uint32_t descBlocks = (nx.size() >= 0x6C) ? readLe32(nx.data() + 0x68) : 0;
    const uint64_t descBase = (nx.size() >= 0x78) ? readLe64(nx.data() + 0x70) : 0;
    if (descBlocks > 0 && descBlocks <= 64 && descBase > 0 && descBase < blockCount) {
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
            uint64_t stale = readLe64(desc.data() + 0xA0);
            if (stale == 0 || stale >= blockCount) stale = readLe64(desc.data() + 0x40);
            if (stale == 0 || stale >= blockCount || stale == omapOid) continue;
            walkBtreeRoot(stale, true);
        }
    }

    flushApfsCatalog(apfs, fileIndex, sectorSize, callback);

    if (nxUnread) emitNxsbUnread(callback, partitionOffsetBytes, sectorSize);
    if (blockUnread) emitBlockUnread(callback, partitionOffsetBytes, sectorSize);
    if (catalogUnread) emitCatalogUnread(callback, partitionOffsetBytes, sectorSize);

    FileRecord tick;
    tick.id = -1;
    tick.startSector = (partitionOffsetBytes + blockCount * blockSize) / sectorSize;
    callback(tick);
    return true;
}

} // namespace byteback

// ---- FileVault2 unlock orchestration ---------------------------------------
// nx_superblock: nx_uuid @72, nx_keylocker prange {base @1296, count @1304}.
// APSB: apfs_vol_uuid @240, apfs_fs_flags @264 (APFS_FS_ONEKEY = 0x8).

namespace byteback {

namespace {

constexpr uint64_t kApfsFsOnekey = 0x8;
constexpr uint64_t kApfsFsUnencrypted = 0x1;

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

    // Unencrypted keybags (legacy/self-consistent) parse directly; encrypted
    // ones only after the AES-XTS pass keyed on the owning uuid.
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

} // namespace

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
                                  uint8_t vekOut[32]) {
    if (!password || password[0] == '\0' || blockSize == 0) return false;

    // container keybag location from the caller-verified NXSB fields
    std::vector<uint8_t> nx(4096);
    auto res = reader.readSectors(containerOffsetBytes, 4096, nx.data());
    if (!readComplete(res, 4096)) return false;
    const uint64_t kbBase = readLe64(nx.data() + 1296);
    const uint64_t kbBlocks = readLe64(nx.data() + 1304);

    std::vector<apfs::KeybagEntry> containerEntries;
    if (!loadKeybagEntries(reader, containerOffsetBytes, blockSize, kbBase, kbBlocks,
                           containerUuid, containerEntries))
        return false;

    // wrapped VEK for this volume lives in the CONTAINER keybag (tag 2)
    const apfs::KeybagEntry* vekEntry = findEntry(containerEntries, volumeUuid, apfs::kKbTagVolumeKey);
    // volume keybag location (tag 3, 16-byte prange payload)
    const apfs::KeybagEntry* recEntry = findEntry(containerEntries, volumeUuid, apfs::kKbTagVolumeUnlockRecords);
    if (!vekEntry || !recEntry || recEntry->data.size() != 16) return false;

    apfs::VekBlob vekBlob;
    if (!apfs::decodeVekBlob(vekEntry->data.data(), vekEntry->data.size(), vekBlob)) return false;

    const uint64_t volKbBase = readLe64(recEntry->data.data());
    const uint64_t volKbBlocks = readLe64(recEntry->data.data() + 8);
    std::vector<apfs::KeybagEntry> volumeEntries;
    if (!loadKeybagEntries(reader, containerOffsetBytes, blockSize, volKbBase, volKbBlocks,
                           volumeUuid, volumeEntries))
        return false;

    // every unlock record (user / recovery) is a candidate KEK
    const std::string pw = password;
    uint8_t kek[32];
    size_t kekLen = 0;
    bool kekOk = false;
    for (const auto& e : volumeEntries) {
        if (e.tag != apfs::kKbTagVolumeUnlockRecords) continue;
        apfs::KekBlob kekBlob;
        if (!apfs::decodeKekBlob(e.data.data(), e.data.size(), kekBlob)) continue;
        if (apfs::unwrapKekWithPassword(pw, kekBlob, kek, kekLen)) {
            kekOk = true;
            break;
        }
    }
    if (!kekOk) return false;

    const bool ok = apfs::unwrapVek(vekBlob, kek, kekLen, vekOut);
    volatile uint8_t* p = kek;
    for (size_t i = 0; i < sizeof(kek); ++i) p[i] = 0;
    return ok;
}

bool unlockApfsContainerWithPassword(DiskReader& reader, uint64_t containerOffsetBytes,
                                     const char* password, uint8_t vekOut[32]) {
    if (!password || password[0] == '\0') return false;
    std::vector<uint8_t> nx(4096);
    auto res = reader.readSectors(containerOffsetBytes, 4096, nx.data());
    if (!readComplete(res, 4096)) return false;
    if (std::strncmp(reinterpret_cast<const char*>(nx.data() + 32), "NXSB", 4) != 0) return false;
    uint32_t blockSize = readLe32(nx.data() + 36);
    if (blockSize < 4096 || blockSize > 1024 * 1024) blockSize = 4096;
    uint8_t containerUuid[16];
    std::memcpy(containerUuid, nx.data() + 72, 16);
    const uint64_t blockCount = readLe64(nx.data() + 40);

    // Volume superblocks are physical objects near the container start; the
    // scan walk uses the same first-256-block spray before omap resolution.
    const uint64_t probe = std::min<uint64_t>(blockCount ? blockCount : 256, 256);
    std::vector<uint8_t> blk(4096);
    for (uint64_t i = 0; i < probe; ++i) {
        const uint64_t off = containerOffsetBytes + i * blockSize;
        auto r = reader.readSectors(off, 4096, blk.data());
        if (!readComplete(r, 4096)) continue;
        bool encrypted = false;
        uint8_t volUuid[16];
        if (!probeApfsVolumeEncryption(reader, off, encrypted, volUuid) || !encrypted) continue;
        if (unlockApfsVolumeWithPassword(reader, containerOffsetBytes, blockSize,
                                         containerUuid, volUuid, password, vekOut))
            return true;
    }
    return false;
}

// ---- Apple Fusion Drive (Tier-0 SSD + Tier-1 HDD APFS Container) -----------

namespace {

uint16_t rdFusion16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

struct FusionMtExtent {
    uint64_t logicalStartBlock = 0; // Tier-1 logical block index
    uint64_t blockCount = 0;
    uint64_t tier0Block = 0;        // cached location on Tier-0 SSD
};

class ApfsFusionVolume final : public VirtualVolume {
public:
    ApfsFusionVolume(std::shared_ptr<DiskReader> ssd, std::shared_ptr<DiskReader> hdd,
                     uint32_t blockSize, uint64_t ssdBlocks, uint64_t totalBlocks,
                     std::vector<FusionMtExtent> mtExtents)
        : ssd_(std::move(ssd)), hdd_(std::move(hdd)),
          blockSize_(blockSize), ssdBlocks_(ssdBlocks),
          totalCapacity_(totalBlocks * blockSize), mtExtents_(std::move(mtExtents)) {}

    uint64_t capacity() const override { return totalCapacity_; }
    std::string resumeKey() const override {
        return "apfs-fusion:bs=" + std::to_string(blockSize_) + ":sz=" + std::to_string(totalCapacity_);
    }

    std::vector<uint8_t> read(size_t offset, size_t length) const override {
        if (length == 0 || offset >= totalCapacity_) return {};
        const size_t want = static_cast<size_t>(std::min<uint64_t>(length, totalCapacity_ - offset));
        std::vector<uint8_t> out(want, 0);
        size_t done = 0;
        while (done < want) {
            const uint64_t cur = static_cast<uint64_t>(offset) + done;
            const uint64_t blk = cur / blockSize_;
            const uint64_t inBlk = cur % blockSize_;
            const size_t take = static_cast<size_t>(std::min<uint64_t>(want - done, blockSize_ - inBlk));
            // Check Fusion Middle Tree redirection (hot HDD blocks promoted to Tier-0 SSD).
            bool redirected = false;
            for (const auto& mt : mtExtents_) {
                if (blk >= mt.logicalStartBlock && blk < mt.logicalStartBlock + mt.blockCount) {
                    const uint64_t t0Off = (mt.tier0Block + (blk - mt.logicalStartBlock)) * blockSize_ + inBlk;
                    (void)ssd_->readBytes(t0Off, static_cast<uint32_t>(take), out.data() + done);
                    redirected = true;
                    break;
                }
            }
            if (!redirected) {
                if (blk < ssdBlocks_) {
                    (void)ssd_->readBytes(cur, static_cast<uint32_t>(take), out.data() + done);
                } else {
                    const uint64_t hddOff = (blk - ssdBlocks_) * blockSize_ + inBlk;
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
    uint64_t totalCapacity_ = 0;
    std::vector<FusionMtExtent> mtExtents_;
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

    // Optional Fusion Middle Tree leaf parsing (btree_node_phys_t at block fusionMtOid on Tier-0):
    // each entry maps fusion_mt_key_t (u64 logicalBlock) -> fusion_mt_val_t (u64 tier0Block, u32 blockCount, u32 flags)
    std::vector<FusionMtExtent> mtExtents;
    if (fusionMtOid > 0 && fusionMtOid < ssdBlocks) {
        std::vector<uint8_t> mtBlk(blockSize, 0);
        if (ssdTier0->readBytes(fusionMtOid * blockSize, blockSize, mtBlk.data()).success) {
            const uint16_t flags = rdFusion16(mtBlk.data() + 32);
            const uint32_t nKeys = readLe32(mtBlk.data() + 36);
            const uint16_t tocOff = rdFusion16(mtBlk.data() + 40);
            const uint16_t tocLen = rdFusion16(mtBlk.data() + 42);
            const bool isLeaf = (flags & 0x0002u) != 0;
            const bool isFixed = (flags & 0x0004u) != 0;
            if (isLeaf && isFixed && nKeys > 0 && nKeys <= 256) {
                const size_t keyAreaStart = 56u + tocOff + tocLen;
                const size_t valAreaEnd = (flags & 0x0001u) ? (blockSize - 40u) : blockSize;
                for (uint32_t i = 0; i < nKeys; ++i) {
                    const size_t tocPos = 56u + tocOff + i * 4u;
                    if (tocPos + 4 > blockSize) break;
                    const uint16_t kOff = rdFusion16(mtBlk.data() + tocPos);
                    const uint16_t vOff = rdFusion16(mtBlk.data() + tocPos + 2);
                    if (keyAreaStart + kOff + 8 > blockSize || vOff > valAreaEnd || valAreaEnd - vOff < 16) continue;
                    const uint64_t logBlk = readLe64(mtBlk.data() + keyAreaStart + kOff);
                    const uint64_t t0Blk = readLe64(mtBlk.data() + valAreaEnd - vOff);
                    const uint32_t cnt = readLe32(mtBlk.data() + valAreaEnd - vOff + 8);
                    if (cnt > 0 && t0Blk < ssdBlocks && cnt <= ssdBlocks - t0Blk) {
                        mtExtents.push_back({logBlk, cnt, t0Blk});
                    }
                }
            }
        }
    }
    return std::make_shared<ApfsFusionVolume>(std::move(ssdTier0), std::move(hddTier1),
                                              blockSize, ssdBlocks, totalBlocks, std::move(mtExtents));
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
