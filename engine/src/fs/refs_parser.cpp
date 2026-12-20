#include "fs/refs_parser.h"
#include "fs/refs_integrity.h"
#include "fs/ntfs_efs_dedup.h"
#include "fs/ntfs_util.h"
#include <algorithm>
#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <unordered_set>
#include <vector>

namespace byteback {

std::atomic<uint64_t> g_refsLinearProbeClusters{0};

namespace {

constexpr uint64_t kRefsSuperblockCluster = 30;

uint64_t refsLinearProbeLimit() {
    const uint64_t hook = g_refsLinearProbeClusters.load(std::memory_order_relaxed);
    return hook > 0 ? hook : kRefsLinearProbeClustersDefault;
}

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint16_t readLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint64_t readLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

bool readAt(DiskReader& reader, uint64_t offset, uint32_t size, std::vector<uint8_t>& buf) {
    buf.resize(size);
    auto res = reader.readSectors(offset, size, buf.data());
    return readComplete(res, size);
}

std::string sanitizeRefsName(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (unsigned char c : raw) {
        if (c < 0x20 || c == '/' || c == '\\' || c == ':') out.push_back('_');
        else out.push_back(static_cast<char>(c));
    }
    return out;
}

std::string utf16Name(const uint8_t* p, size_t bytes) {
    if (bytes < 2) return {};
    return ntfs::utf16leToUtf8(reinterpret_cast<const uint16_t*>(p), bytes / 2);
}

// ---------------------------------------------------------------------------
// Checkpointed ministore infrastructure (ReFS on-disk layout as documented in
// the libfsrefs format specification). Block numbers are in units of the
// metadata block size (v1: fixed 16 KiB; v3: the cluster size). A v3 block
// reference carries up to four block numbers: the fragments of one logical
// metadata block, sized 16 KiB on 4 KiB-cluster volumes and one cluster
// otherwise.
// ---------------------------------------------------------------------------

struct RefsBlockRef {
    uint64_t blk[4]{};
};

struct RefsLayout {
    DiskReader* reader = nullptr;
    uint64_t partOff = 0;
    uint32_t sectorSize = 512;
    uint32_t clusterSize = 4096;
    uint32_t metaBlockSize = 4096;     // one fragment
    uint32_t logicalBlockSize = 16384; // assembled logical metadata block
    uint64_t bandBlocks = 0;           // container band size in blocks (v3)
    uint32_t metaHeaderSize = 80;      // v3; v1 uses 48
    uint32_t blockRefSize = 48;        // v3; v1 uses 24
    int majorVer = 3;
    struct Band { uint64_t virtBase; uint64_t physStart; uint64_t len; };
    std::vector<Band> bands;           // empty = identity mapping
};

// Virtual block number -> physical block number. Single-container volumes
// (the common case) are identity-mapped. With a container table, virtual
// space strides in bands: container i owns virtual range [i*band,(i+1)*band)
// and its container-tree record gives the physical start and length.
uint64_t xlateBlock(const RefsLayout& fs, uint64_t vblk, bool& ok) {
    if (fs.bands.empty() || fs.bandBlocks == 0) {
        ok = true;
        return vblk;
    }
    const uint64_t bandId = vblk / fs.bandBlocks;
    const uint64_t within = vblk % fs.bandBlocks;
    auto it = std::lower_bound(
        fs.bands.begin(), fs.bands.end(), bandId,
        [](const RefsLayout::Band& b, uint64_t id) { return b.virtBase < id; });
    if (it != fs.bands.end() && it->virtBase == bandId && within < it->len) {
        ok = true;
        return it->physStart + within;
    }
    ok = false;
    return 0;
}

bool parseBlockRef(const RefsLayout& fs, const uint8_t* p, size_t len, RefsBlockRef& out) {
    if (fs.majorVer == 1) {
        if (len < 8) return false;
        out.blk[0] = readLe64(p);
        return true;
    }
    if (len < 32) return false;
    for (int i = 0; i < 4; ++i) out.blk[i] = readLe64(p + i * 8);
    return true;
}

// Read one logical metadata block: concatenate the fragments named by the
// block reference, stopping at the first absent or unreadable fragment.
bool readLogicalBlock(const RefsLayout& fs, const RefsBlockRef& ref, std::vector<uint8_t>& out) {
    out.assign(fs.logicalBlockSize, 0);
    bool any = false;
    uint32_t at = 0;
    for (int i = 0; i < 4 && at < fs.logicalBlockSize; ++i) {
        if (ref.blk[i] == 0) break;
        bool ok = false;
        const uint64_t phys = xlateBlock(fs, ref.blk[i], ok);
        if (!ok) break;
        const uint32_t want = std::min<uint32_t>(fs.metaBlockSize, fs.logicalBlockSize - at);
        std::vector<uint8_t> frag;
        if (!readAt(*fs.reader, fs.partOff + phys * fs.metaBlockSize, want, frag)) break;
        std::memcpy(out.data() + at, frag.data(), want);
        at += want;
        any = true;
    }
    return any;
}

// --- generic ministore node parsing ----------------------------------------
// Node body layout (after the metadata block header for on-disk blocks, or at
// the value start for embedded nodes):
//   +0  uint32 node header offset (relative to node body start)
//   +4  optional 36-byte tree header, then header data up to the node header
//   node header (32 bytes) — offsets relative to the node header start:
//     +0 data area start, +4 data area end, +12 level, +13 type flags,
//     +16 record offsets array start, +20 record count
//   record offsets: uint32 array; v3 sets the upper 16 bits (mask 0xffff)
//   record: size@0(4) keyOff@4(2) keySize@6(2) flags@8(2) valOff@10(2)
//     valSize@12(2); key/value offsets relative to the record start

struct RefsNodeRecord {
    const uint8_t* key = nullptr;
    size_t keyLen = 0;
    const uint8_t* val = nullptr;
    size_t valLen = 0;
    uint16_t flags = 0;
};

struct RefsNode {
    int level = 0;
    uint8_t typeFlags = 0;
    const uint8_t* headerData = nullptr;
    size_t headerDataLen = 0;
    std::vector<RefsNodeRecord> records;
};

bool parseMinistoreNode(const uint8_t* data, size_t dataSize, bool v3, RefsNode& out) {
    if (dataSize < 8) return false;
    const uint32_t nodeHdrOff = readLe32(data);
    if (nodeHdrOff < 4 || nodeHdrOff + 32 > dataSize) return false;
    size_t hdrStart = 4;
    if (nodeHdrOff >= 4 + 36) hdrStart = 4 + 36;
    if (hdrStart < nodeHdrOff) {
        out.headerData = data + hdrStart;
        out.headerDataLen = nodeHdrOff - hdrStart;
    }
    const uint8_t* nh = data + nodeHdrOff;
    const uint32_t dataAreaStart = readLe32(nh);
    const uint32_t dataAreaEnd = readLe32(nh + 4);
    out.level = nh[12];
    out.typeFlags = nh[13];
    const uint32_t recOffStart = readLe32(nh + 16);
    const uint32_t recCount = readLe32(nh + 20);
    if (dataAreaStart < 32 || dataAreaEnd > dataSize - nodeHdrOff) return false;
    if (dataAreaEnd < dataAreaStart) return false;
    if (recOffStart < 32 ||
        static_cast<uint64_t>(recOffStart) + static_cast<uint64_t>(recCount) * 4 >
            static_cast<uint64_t>(dataSize - nodeHdrOff)) {
        return false;
    }
    const uint8_t* offs = nh + recOffStart;
    for (uint32_t i = 0; i < recCount; ++i) {
        uint32_t recOff = readLe32(offs + i * 4);
        if (v3) recOff &= 0xffff;
        if (recOff < dataAreaStart || recOff >= dataAreaEnd) continue;
        if (recOff + 14 > dataAreaEnd) continue;
        const uint8_t* rec = nh + recOff;
        const uint32_t recSize = readLe32(rec);
        if (recSize < 14 || recOff + recSize > dataAreaEnd) continue;
        const uint16_t keyOff = readLe16(rec + 4);
        const uint16_t keyLen = readLe16(rec + 6);
        const uint16_t valOff = readLe16(rec + 10);
        const uint16_t valLen = readLe16(rec + 12);
        RefsNodeRecord r;
        r.flags = readLe16(rec + 8);
        if (keyLen > 0 && static_cast<uint32_t>(keyOff) + keyLen <= recSize) {
            r.key = rec + keyOff;
            r.keyLen = keyLen;
        }
        if (valLen > 0 && static_cast<uint32_t>(valOff) + valLen <= recSize) {
            r.val = rec + valOff;
            r.valLen = valLen;
        }
        out.records.push_back(r);
    }
    return true;
}

// Walk an on-disk ministore tree depth-first, invoking leafCb for every leaf
// record. Branch record values are block references to child nodes.
// nodeLifetime keeps block buffers alive while record spans are in use.
void walkTree(const RefsLayout& fs, const RefsBlockRef& root, uint64_t volBlocks,
              std::unordered_set<uint64_t>& visited, int depth,
              const std::function<void(const RefsNodeRecord&)>& leafCb) {
    if (depth > 16) return;
    std::vector<uint8_t> block;
    if (!readLogicalBlock(fs, root, block)) return;
    if (block.size() < fs.metaHeaderSize + 8) return;
    if (fs.majorVer == 3 && std::memcmp(block.data(), "MSB+", 4) != 0) return;
    RefsNode node;
    if (!parseMinistoreNode(block.data() + fs.metaHeaderSize, block.size() - fs.metaHeaderSize,
                            fs.majorVer == 3, node)) {
        return;
    }
    for (const auto& r : node.records) {
        // Branch records only exist in inner nodes (level > 0). Leaf records
        // may carry flag 0x0008 for embedded-ministore values (file entries,
        // non-resident attributes) — that is NOT a branch marker.
        if (node.level > 0) {
            // Branch: value is a block reference to the child node.
            RefsBlockRef child;
            if (r.val && parseBlockRef(fs, r.val, r.valLen, child) && child.blk[0] != 0 &&
                child.blk[0] < volBlocks && !visited.count(child.blk[0])) {
                visited.insert(child.blk[0]);
                walkTree(fs, child, volBlocks, visited, depth + 1, leafCb);
            }
        } else {
            leafCb(r);
        }
    }
}

// --- checkpoint chain ------------------------------------------------------

struct RefsCheckpoint {
    uint64_t seq = 0;
    std::vector<RefsBlockRef> treeRefs; // index per checkpoint trailer order
};

// Parse one checkpoint block. Returns false when the block is not a usable
// checkpoint. treeRefs[i] corresponds to ministore tree index i (0 = objects,
// 7 = containers, ...) for as many entries as the checkpoint carries.
bool parseCheckpoint(const RefsLayout& fs, uint64_t chkBlock, RefsCheckpoint& out) {
    RefsBlockRef selfRef;
    selfRef.blk[0] = chkBlock;
    std::vector<uint8_t> block;
    if (!readLogicalBlock(fs, selfRef, block)) return false;
    if (block.size() < fs.metaHeaderSize + 16 + 56) return false;
    if (fs.majorVer == 3 && std::memcmp(block.data(), "CHKP", 4) != 0) return false;

    const uint8_t* body = block.data() + fs.metaHeaderSize;
    const size_t bodyLen = block.size() - fs.metaHeaderSize;
    // Checkpoint header (16 bytes) then the trailer immediately after.
    if (bodyLen < 16 + 52) return false;
    const uint8_t* trailer = body + 16;
    out.seq = readLe64(trailer); // v1/v3: sequence/clock is the first qword
    const uint32_t numOffs = readLe32(trailer + (fs.majorVer == 1 ? 24 : 48));
    const uint32_t arrOff = fs.majorVer == 1 ? 28 : 52;
    if (numOffs == 0 || numOffs > 64) return false;
    if (16 + arrOff + static_cast<size_t>(numOffs) * 4 > bodyLen) return false;
    const uint8_t* arr = trailer + arrOff;
    for (uint32_t i = 0; i < numOffs; ++i) {
        const uint32_t refOff = readLe32(arr + i * 4); // relative to metadata block start
        if (refOff + fs.blockRefSize > block.size()) {
            out.treeRefs.push_back(RefsBlockRef{});
            continue;
        }
        RefsBlockRef ref;
        if (parseBlockRef(fs, block.data() + refOff, fs.blockRefSize, ref)) {
            out.treeRefs.push_back(ref);
        } else {
            out.treeRefs.push_back(RefsBlockRef{});
        }
    }
    return true;
}

} // namespace

bool probeRefsBoot(const uint8_t* boot, size_t bootLen, uint32_t& bytesPerSector,
                   uint32_t& sectorsPerCluster) {
    if (bootLen < 40) return false;
    if (std::memcmp(boot + 3, "ReFS\x00\x00\x00\x00", 8) != 0) return false;
    if (std::memcmp(boot + 16, "FSRS", 4) != 0) return false;
    bytesPerSector = readLe32(boot + 32);
    sectorsPerCluster = readLe32(boot + 36);
    if (bytesPerSector < 512 || bytesPerSector > 4096) return false;
    if (sectorsPerCluster == 0 || sectorsPerCluster > 256) return false;
    return true;
}

RefsParser::RefsParser() = default;
RefsParser::~RefsParser() = default;

namespace {

struct RefsAdsStream {
    std::string streamName;
    uint64_t sizeBytes = 0;
    std::vector<FileRecord::DataRun> runs;
    std::vector<uint8_t> resident;
};

// Accumulator for one scanned file entry.
struct RefsFileEntry {
    std::string name;
    std::string dirPath;
    uint64_t sizeBytes = 0;
    uint64_t objId = 0;
    int64_t createdAt = 0;
    int64_t modifiedAt = 0;
    std::vector<FileRecord::DataRun> runs;
    std::vector<uint8_t> resident;
    std::vector<RefsAdsStream> adsStreams;
    ntfs::DedupReparseInfo dedupInfo;
    bool stale = false;
};

// Parse the attribute records of a file-values embedded ministore node.
// Fills timestamps/size/resident/runs for one file. Units in data run records are
// metadata blocks; physical block numbers translate through containers.
void parseFileAttributes(const RefsLayout& fs, const uint8_t* nodeData, size_t nodeLen,
                         RefsFileEntry& out) {
    RefsNode node;
    if (!parseMinistoreNode(nodeData, nodeLen, fs.majorVer == 3, node)) return;
    if (node.headerData && node.headerDataLen >= 32) {
        // ReFS file_values header: 4 Windows FILETIME timestamps at +0..+24:
        //   +0 creationTime, +8 lastModificationTime,
        //   +16 entryModificationTime (metadata change), +24 lastAccessTime.
        const uint64_t createFt = readLe64(node.headerData + 0);
        const uint64_t modFt    = readLe64(node.headerData + 8);
        const uint64_t mftModFt = readLe64(node.headerData + 16);
        const uint64_t accessFt = readLe64(node.headerData + 24);
        (void)accessFt;
        out.createdAt  = ntfs::filetimeToUnix(createFt);
        out.modifiedAt = ntfs::filetimeToUnix(modFt != 0 ? modFt : mftModFt);
    }
    if (node.headerData && node.headerDataLen >= 72) {
        // File values header: data size @64, allocated size @72 — the byte
        // size of the unnamed $DATA stream.
        out.sizeBytes = readLe64(node.headerData + 64);
    }
    for (const auto& r : node.records) {
        if (!r.key || r.keyLen < 12) continue;
        const uint32_t attrType = readLe32(r.key + 8);
        if (attrType == 0xC0 && r.val && r.valLen >= 16) {
            // ReFS $REPARSE_POINT: Windows Server Data Deduplication (IO_REPARSE_TAG_DEDUP 0x80000013).
            const uint32_t dataOff = readLe32(r.val + 4);
            const uint32_t dataSize = readLe32(r.val + 8);
            if (dataOff + dataSize <= r.valLen && dataSize >= 16) {
                auto di = ntfs::parseDedupReparsePoint(r.val + dataOff, dataSize);
                if (di.valid) {
                    out.dedupInfo = std::move(di);
                    if (out.dedupInfo.logicalFileSize > out.sizeBytes) {
                        out.sizeBytes = out.dedupInfo.logicalFileSize;
                    }
                }
            }
            continue;
        }
        if (attrType != 0x80) continue; // $DATA (unnamed main stream + named ADS)
        const bool named = r.keyLen > 14;
        std::string adsName;
        if (named) {
            adsName = sanitizeRefsName(utf16Name(r.key + 12, r.keyLen - 12));
            if (adsName.empty()) continue;
        }
        if (!r.val) continue;
        std::vector<FileRecord::DataRun>* targetRuns = &out.runs;
        std::vector<uint8_t>* targetResident = &out.resident;
        RefsAdsStream adsEntry;
        if (named) {
            adsEntry.streamName = adsName;
            targetRuns = &adsEntry.runs;
            targetResident = &adsEntry.resident;
        }
        if ((r.flags & 0x0008) != 0) {
            // Non-resident: value is an embedded ministore node of data runs.
            // Shared/block-cloned extents (FSCTL_DUPLICATE_EXTENTS_TO_FILE) point to
            // valid physical blocks and are preserved verbatim per file/stream.
            RefsNode drNode;
            if (!parseMinistoreNode(r.val, r.valLen, fs.majorVer == 3, drNode)) continue;
            uint64_t nextLogical = 0;
            const uint32_t ss = fs.sectorSize ? fs.sectorSize : 512;
            for (const auto& dr : drNode.records) {
                if (!dr.val || dr.valLen < 24) continue;
                const uint64_t logical = readLe64(dr.val);
                const uint64_t numBlocks = readLe64(dr.val + 8);
                const uint64_t physVirt = readLe64(dr.val + 16);
                if (numBlocks == 0) continue;
                if (logical > nextLogical) {
                    const uint64_t holeBytes = (logical - nextLogical) * fs.metaBlockSize;
                    if (holeBytes >= ss) {
                        FileRecord::DataRun hole;
                        hole.startSector = UINT64_MAX;
                        hole.sectorCount = holeBytes / ss;
                        targetRuns->push_back(hole);
                    }
                }
                nextLogical = logical + numBlocks;
                FileRecord::DataRun run;
                if (physVirt == 0) {
                    run.startSector = UINT64_MAX;
                    run.sectorCount = (numBlocks * fs.metaBlockSize) / ss;
                    if (run.sectorCount > 0) targetRuns->push_back(run);
                    continue;
                }
                bool ok = false;
                const uint64_t phys = xlateBlock(fs, physVirt, ok);
                if (!ok) continue;
                const uint64_t byteOff = fs.partOff + phys * fs.metaBlockSize;
                run.startSector = byteOff / ss;
                run.sectorCount = (numBlocks * fs.metaBlockSize) / ss;
                targetRuns->push_back(run);
            }
            if (named) adsEntry.sizeBytes = nextLogical * fs.metaBlockSize;
        } else {
            // Resident: +4 data offset (rel value start), +8 data size.
            if (r.valLen >= 12) {
                const uint32_t dataOff = readLe32(r.val + 4);
                const uint32_t dataSize = readLe32(r.val + 8);
                if (dataOff + dataSize <= r.valLen && dataSize > 0) {
                    targetResident->assign(r.val + dataOff, r.val + dataOff + dataSize);
                    if (named) adsEntry.sizeBytes = dataSize;
                }
            }
        }
        if (named && (!adsEntry.runs.empty() || !adsEntry.resident.empty())) {
            out.adsStreams.push_back(std::move(adsEntry));
        }
    }
}

struct RefsScanState {
    const RefsLayout* fs = nullptr;
    uint64_t volBlocks = 0;
    std::map<uint64_t, RefsBlockRef> objects;
    std::unordered_set<uint64_t> walkWalkedObjects;
    std::vector<RefsFileEntry> files;
    std::atomic<bool>* isRunning = nullptr;
};

// Recursively walk a directory object tree, collecting file entries with
// their paths. Subdirectory entries chain through the objects map.
void walkDirectory(const RefsLayout& fs, RefsScanState& st, uint64_t dirObjId,
                   const std::string& prefix, int depth) {
    if (depth > 24 || (st.isRunning && !(*st.isRunning))) return;
    if (st.walkWalkedObjects.count(dirObjId)) return;
    st.walkWalkedObjects.insert(dirObjId);
    auto it = st.objects.find(dirObjId);
    if (it == st.objects.end()) return;
    std::unordered_set<uint64_t> visited;
    visited.insert(it->second.blk[0]);
    walkTree(fs, it->second, st.volBlocks, visited, 0, [&](const RefsNodeRecord& r) {
        if (st.isRunning && !(*st.isRunning)) return;
        if (!r.key || r.keyLen < 4) return;
        const uint16_t recType = readLe16(r.key);
        if (recType != 0x0030) return;
        const uint16_t entryType = readLe16(r.key + 2);
        std::string name = sanitizeRefsName(utf16Name(r.key + 4, r.keyLen - 4));
        if (name.empty() || name == "." || name == "..") return;
        if (entryType == 2 && r.val && r.valLen >= 8) {
            const uint64_t childObj = readLe64(r.val);
            walkDirectory(fs, st, childObj, prefix + name + "/", depth + 1);
        } else if (entryType == 1 && r.val) {
            RefsFileEntry fe;
            fe.name = name;
            fe.dirPath = prefix;
            parseFileAttributes(fs, r.val, r.valLen, fe);
            st.files.push_back(std::move(fe));
        }
    });
}

// Collect object records (object id -> tree root block ref) from the objects
// tree. v1 stores the block reference at value+0, v3 at value+32.
void collectObjects(const RefsLayout& fs, const RefsBlockRef& objectsRoot, uint64_t volBlocks,
                    std::map<uint64_t, RefsBlockRef>& out) {
    std::unordered_set<uint64_t> visited;
    visited.insert(objectsRoot.blk[0]);
    const size_t refOff = fs.majorVer == 1 ? 0 : 32;
    walkTree(fs, objectsRoot, volBlocks, visited, 0, [&](const RefsNodeRecord& r) {
        if (!r.key || r.keyLen < 16 || !r.val) return;
        const uint64_t objId = readLe64(r.key + 8);
        if (objId == 0) return;
        if (r.valLen < refOff + fs.blockRefSize) return;
        RefsBlockRef ref;
        if (parseBlockRef(fs, r.val + refOff, fs.blockRefSize, ref) && ref.blk[0] != 0) {
            out[objId] = ref;
        }
    });
}

// Container tree records: key = container/band identifier (first 8 bytes of
// the 160-byte value), value +144 cluster block number, +152 length in blocks.
void collectContainers(const RefsLayout& fs, const RefsBlockRef& containerRoot, uint64_t volBlocks,
                       RefsLayout& mutableFs) {
    std::unordered_set<uint64_t> visited;
    visited.insert(containerRoot.blk[0]);
    walkTree(fs, containerRoot, volBlocks, visited, 0, [&](const RefsNodeRecord& r) {
        if (!r.val || r.valLen < 160) return;
        const uint64_t bandId = readLe64(r.val);
        const uint64_t physStart = readLe64(r.val + 144);
        const uint64_t len = readLe64(r.val + 152);
        // physStart 0 is valid for band 0 (identity low range); only a
        // zero-length band is meaningless.
        if (len == 0) return;
        mutableFs.bands.push_back({bandId, physStart, len});
    });
    std::sort(mutableFs.bands.begin(), mutableFs.bands.end(),
              [](const RefsLayout::Band& a, const RefsLayout::Band& b) {
                  return a.virtBase < b.virtBase;
              });
    // Derive container band stride in blocks from Container Table metadata:
    // band 0's power-of-2 length (e.g. 0x4000 blocks = 64 MiB at 4 KiB clusters)
    // reflects the real volume container size without trusting VBR boot code bytes.
    for (const auto& b : mutableFs.bands) {
        if (b.virtBase == 0 && b.len >= 0x400u && (b.len & (b.len - 1u)) == 0) {
            mutableFs.bandBlocks = b.len;
            break;
        }
    }
}

void scanMetadataPageForEntries(const uint8_t* page, size_t pageSize, uint64_t pageOffsetBytes,
                                uint32_t sectorSize, int& fileIndex,
                                FileSystemParser::FileRecordCallback& callback,
                                std::unordered_set<std::string>& seen) {
    if (pageSize < 64) return;
    // Entry record key: 0x30 0x00, entry type uint16 LE at +2 (1 = file).
    for (size_t i = 0; i + 8 < pageSize; ++i) {
        if (page[i] != 0x30 || page[i + 1] != 0x00) continue;
        uint16_t entryType = readLe16(page + i + 2);
        if (entryType != 1) continue;
        size_t nameOff = i + 4;
        if (nameOff + 4 > pageSize) continue;
        size_t nameEnd = nameOff;
        while (nameEnd + 1 < pageSize && nameEnd - nameOff < 512) {
            if (page[nameEnd] == 0 && page[nameEnd + 1] == 0) break;
            nameEnd += 2;
        }
        if (nameEnd <= nameOff) continue;
        std::string name = ntfs::utf16leToUtf8(reinterpret_cast<const uint16_t*>(page + nameOff),
                                                 (nameEnd - nameOff) / 2);
        name = sanitizeRefsName(name);
        if (name.empty() || seen.count(name)) continue;
        seen.insert(name);

        FileRecord fr;
        fr.id = fileIndex++;
        fr.name = name;
        fr.path = "/" + name;
        fr.sizeBytes = 0;
        fr.startSector = pageOffsetBytes / sectorSize;
        fr.endSector = fr.startSector + std::max<uint64_t>(1, pageSize / sectorSize);
        fr.status = 0;
        // Discovery-only: the 0x30 0x00 key prefix + UTF-16 name heuristic
        // lists plausible directory names on real ReFS 3.x, but data runs are
        // NOT resolved — confidence stays low so nothing here reads as a
        // recoverable file.
        fr.confidence = 30;
        fr.category = "Document";
        fr.source = "refs_volume";
        callback(fr);
    }
}

void walkMinistoreNodeProbe(DiskReader& reader, uint64_t partitionOffsetBytes, uint64_t blockSize,
                            uint64_t blockCount, uint64_t blockNum, uint32_t sectorSize,
                            int& fileIndex, FileSystemParser::FileRecordCallback& callback,
                            std::unordered_set<uint64_t>& visitedBlocks,
                            std::unordered_set<std::string>& seenNames,
                            bool& pageUnread, std::atomic<bool>* isRunning, int depth = 0) {
    if (depth > 32 || (isRunning && !(*isRunning))) return;
    if (blockNum == 0 || blockNum >= blockCount || visitedBlocks.count(blockNum)) return;
    visitedBlocks.insert(blockNum);

    std::vector<uint8_t> page;
    uint64_t off = partitionOffsetBytes + blockNum * blockSize;
    if (!readAt(reader, off, static_cast<uint32_t>(blockSize), page)) {
        pageUnread = true;
        return;
    }
    if (page.size() < 8) return;

    scanMetadataPageForEntries(page.data(), page.size(), off, sectorSize, fileIndex, callback, seenNames);

    if (page.size() < 80 || std::memcmp(page.data(), "MSB+", 4) != 0) return;
    uint32_t nkeys = readLe32(page.data() + 36);
    if (nkeys == 0 || nkeys > 256) return;

    for (uint32_t k = 0; k < nkeys; ++k) {
        if (isRunning && !(*isRunning)) return;
        uint32_t recOff = 56 + k * 24;
        if (recOff + 24 > page.size()) break;
        uint64_t child = readLe64(page.data() + recOff + 16);
        if (child == 0 || child >= blockCount || child == blockNum) continue;
        walkMinistoreNodeProbe(reader, partitionOffsetBytes, blockSize, blockCount, child,
                               sectorSize, fileIndex, callback, visitedBlocks, seenNames, pageUnread,
                               isRunning, depth + 1);
    }
}

} // namespace

bool RefsParser::scanAt(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning,
                        uint64_t partitionOffsetBytes, uint64_t partitionSizeBytes) {
    if (!reader.isOpen() && !reader.hasRaidBackend()) return false;

    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    std::vector<uint8_t> boot(sectorSize);
    if (!readAt(reader, partitionOffsetBytes, sectorSize, boot)) return false;

    uint32_t bytesPerSector = 0;
    uint32_t sectorsPerCluster = 0;
    if (!probeRefsBoot(boot.data(), boot.size(), bytesPerSector, sectorsPerCluster)) return false;

    const uint64_t clusterSize = static_cast<uint64_t>(bytesPerSector) * sectorsPerCluster;
    const uint64_t superOff = partitionOffsetBytes + kRefsSuperblockCluster * clusterSize;

    RefsLayout fs;
    fs.reader = &reader;
    fs.partOff = partitionOffsetBytes;
    fs.sectorSize = sectorSize;
    fs.clusterSize = static_cast<uint32_t>(clusterSize);
    fs.majorVer = boot[40];
    const int minorVer = boot[41];
    (void)minorVer;
    if (fs.majorVer == 1) {
        fs.metaBlockSize = 16 * 1024;
        fs.logicalBlockSize = 16 * 1024;
        fs.metaHeaderSize = 48;
        fs.blockRefSize = 24;
    } else {
        fs.majorVer = 3; // treat 2.x as closest to v3 mechanics
        fs.metaBlockSize = static_cast<uint32_t>(clusterSize);
        fs.logicalBlockSize = clusterSize == 4096 ? 16384 : static_cast<uint32_t>(clusterSize);
        fs.metaHeaderSize = 80;
        fs.blockRefSize = 48;
        // Container band size in blocks: default 0x4000 (refined from Container Table
        // metadata in collectContainers); never read x86 boot code bytes at boot+64.
        fs.bandBlocks = 0x4000;
    }

    std::vector<uint8_t> supb;
    bool supbUnread = false;
    auto looksSupb = [](const std::vector<uint8_t>& b) {
        return b.size() >= 48 && std::memcmp(b.data(), "SUPB", 4) == 0;
    };
    if (!readAt(reader, superOff, static_cast<uint32_t>(clusterSize), supb)) {
        supbUnread = true;
    } else if (!looksSupb(supb)) {
        uint64_t volBytes = partitionSizeBytes != 0 ? partitionSizeBytes : reader.getDiskSize();
        const uint64_t lastOff =
            (volBytes >= clusterSize) ? partitionOffsetBytes + volBytes - clusterSize : 0;
        const uint64_t last1Off =
            (volBytes >= 2 * clusterSize) ? lastOff - clusterSize : 0;
        auto tryBackup = [&](uint64_t off) {
            return off > partitionOffsetBytes && off != superOff &&
                   readAt(reader, off, static_cast<uint32_t>(clusterSize), supb) && looksSupb(supb);
        };
        if (!tryBackup(lastOff) && !tryBackup(last1Off)) {
            return false;
        }
    }

    int supbIntegrityConf = 90;
    const bool supbChecked = !supbUnread && tryVerifyRefsMetadataPage(supb.data(), supb.size(), supbIntegrityConf);

    int fileIndex = 0;
    std::unordered_set<std::string> seenNames;
    std::unordered_set<uint64_t> visitedBlocks;

    uint64_t spanBytes = reader.getDiskSize();
    if (partitionSizeBytes > 0) spanBytes = std::min(spanBytes, partitionOffsetBytes + partitionSizeBytes);
    const uint64_t blockCount = (spanBytes > partitionOffsetBytes)
                                    ? (spanBytes - partitionOffsetBytes) / clusterSize
                                    : 0;

    bool emittedTreeFiles = false;
    bool usedProbe = false;
    bool pageUnread = false;

    // --- primary path: checkpointed ministore walk -------------------------
    if (!supbUnread && blockCount > 0) {
        // Superblock body starts after the metadata block header; checkpoint
        // references data offset @32 of the superblock struct is relative to
        // the metadata block start.
        const uint32_t chkRefsOff = readLe32(supb.data() + fs.metaHeaderSize + 32);
        const uint32_t chkRefsCount = readLe32(supb.data() + fs.metaHeaderSize + 36);
        std::vector<RefsCheckpoint> checkpoints;
        if (chkRefsOff + static_cast<size_t>(chkRefsCount) * 8 <= supb.size() && chkRefsCount <= 4) {
            for (uint32_t i = 0; i < chkRefsCount; ++i) {
                const uint64_t chkBlock = readLe64(supb.data() + chkRefsOff + i * 8);
                if (chkBlock == 0 || chkBlock >= blockCount) continue;
                RefsCheckpoint cp;
                if (parseCheckpoint(fs, chkBlock, cp)) checkpoints.push_back(cp);
            }
        }
        // Highest sequence first; the older checkpoint then supplies
        // stale/deleted entries the primary no longer carries.
        std::sort(checkpoints.begin(), checkpoints.end(),
                  [](const RefsCheckpoint& a, const RefsCheckpoint& b) { return a.seq > b.seq; });

        std::unordered_set<std::string> emittedPaths;
        bool firstPass = true;
        for (const auto& cp : checkpoints) {
            if (isRunning && !(*isRunning)) break;
            if (cp.treeRefs.empty()) continue;
            RefsLayout xfs = fs;
            if (cp.treeRefs.size() > 7 && cp.treeRefs[7].blk[0] != 0) {
                collectContainers(xfs, cp.treeRefs[7], blockCount, xfs);
            }
            RefsScanState st;
            st.fs = &xfs;
            st.volBlocks = blockCount;
            st.isRunning = isRunning;
            collectObjects(xfs, cp.treeRefs[0], blockCount, st.objects);
            static constexpr uint64_t kRefsRootDirectoryId = 0x600;
            walkDirectory(xfs, st, kRefsRootDirectoryId, "/", 0);

            // Pre-index MS-DEDUP .ccc containers from this checkpoint (multi-run & resident).
            std::vector<ntfs::DedupContainerSource> dedupContainers;
            for (const auto& cand : st.files) {
                if (cand.runs.empty() && cand.resident.empty()) continue;
                const bool isCcc = cand.name.size() >= 4 &&
                    cand.name[cand.name.size() - 4] == '.' &&
                    (cand.name[cand.name.size() - 3] | 0x20) == 'c' &&
                    (cand.name[cand.name.size() - 2] | 0x20) == 'c' &&
                    (cand.name[cand.name.size() - 1] | 0x20) == 'c';
                if (!isCcc && cand.dirPath.find("Dedup") == std::string::npos) continue;
                ntfs::DedupContainerSource cs;
                cs.runs = cand.runs;
                cs.resident = cand.resident;
                uint8_t hdrBuf[64]{};
                bool haveHdr = false;
                if (cs.resident.size() >= 64u) {
                    std::memcpy(hdrBuf, cs.resident.data(), 64u);
                    haveHdr = true;
                } else if (!cs.runs.empty()) {
                    haveHdr = ntfs::readBytesFromRuns(reader, cs.runs, 0, 64u, hdrBuf);
                }
                if (haveHdr) {
                    const auto chdr = ntfs::parseDedupContainerHeader(hdrBuf, sizeof(hdrBuf));
                    if (chdr.valid) cs.containerId = chdr.containerId;
                }
                dedupContainers.push_back(std::move(cs));
            }

            for (auto& fe : st.files) {
                const std::string fullPath = fe.dirPath + fe.name;
                if (emittedPaths.count(fullPath)) continue;
                emittedPaths.insert(fullPath);

                FileRecord fr;
                fr.id = fileIndex++;
                fr.name = fe.name;
                fr.path = fullPath;
                const size_t dot = fe.name.rfind('.');
                if (dot != std::string::npos && dot + 1 < fe.name.size()) {
                    fr.extension = fe.name.substr(dot + 1);
                }
                fr.sizeBytes = fe.sizeBytes;
                fr.createdAt = fe.createdAt;
                fr.modifiedAt = fe.modifiedAt;
                fr.runs = fe.runs;
                fr.residentData = std::move(fe.resident);
                // Live checkpoint entries exist (status = 1); older/stale checkpoint
                // entries represent deleted/superseded files (status = 0).
                fr.status = firstPass ? 1 : 0;
                fr.confidence = firstPass ? 85 : 48;
                fr.category = "Document";
                fr.source = fe.dedupInfo.valid
                                ? (firstPass ? "refs_dedup" : "refs_dedup_stale")
                                : (firstPass ? "refs_file" : "refs_file_stale");
                if (fe.dedupInfo.valid && fr.residentData.empty() && !dedupContainers.empty()) {
                    std::vector<ntfs::DedupChunkRef> chunks;
                    if (!fe.dedupInfo.inlineStreamMap.empty()) {
                        ntfs::parseDedupStreamMap(fe.dedupInfo.inlineStreamMap.data(),
                                                  fe.dedupInfo.inlineStreamMap.size(), chunks);
                    } else if (fe.dedupInfo.streamMapLength > 0 &&
                               fe.dedupInfo.streamMapLength <= (16u << 20)) {
                        const ntfs::DedupContainerSource* mapCont = nullptr;
                        for (const auto& c : dedupContainers) {
                            if (c.containerId == fe.dedupInfo.containerId && fe.dedupInfo.containerId != 0) {
                                mapCont = &c;
                                break;
                            }
                        }
                        if (!mapCont) mapCont = &dedupContainers[0];
                        std::vector<uint8_t> rawMap(fe.dedupInfo.streamMapLength);
                        bool gotMap = false;
                        if (!mapCont->resident.empty()) {
                            if (fe.dedupInfo.streamMapOffset <= mapCont->resident.size() &&
                                fe.dedupInfo.streamMapLength <= mapCont->resident.size() - fe.dedupInfo.streamMapOffset) {
                                std::memcpy(rawMap.data(),
                                            mapCont->resident.data() + static_cast<size_t>(fe.dedupInfo.streamMapOffset),
                                            fe.dedupInfo.streamMapLength);
                                gotMap = true;
                            }
                        } else if (!mapCont->runs.empty()) {
                            gotMap = ntfs::readBytesFromRuns(reader, mapCont->runs,
                                                             fe.dedupInfo.streamMapOffset,
                                                             fe.dedupInfo.streamMapLength,
                                                             rawMap.data());
                        }
                        if (gotMap) {
                            if (rawMap.size() >= 24 &&
                                (std::memcmp(rawMap.data(), "CKHR", 4) == 0 ||
                                 std::memcmp(rawMap.data(), "Ckhr", 4) == 0)) {
                                std::vector<uint8_t> decMap;
                                if (ntfs::decompressDedupChunk(rawMap.data(), rawMap.size(), 0, 0, decMap)) {
                                    rawMap = std::move(decMap);
                                }
                            }
                            ntfs::parseDedupStreamMap(rawMap.data(), rawMap.size(), chunks);
                        }
                    }
                    if (!chunks.empty()) {
                        constexpr size_t kMaxResidentRebuilt = 16u << 20;
                        std::vector<uint8_t> rebuilt;
                        bool overflow = false;
                        const bool ok = ntfs::reconstructDedupFileStreaming(
                            reader, chunks, dedupContainers, fe.sizeBytes,
                            [&](const uint8_t* data, size_t len) -> bool {
                                if (rebuilt.size() + len > kMaxResidentRebuilt) {
                                    overflow = true;
                                    return false;
                                }
                                rebuilt.insert(rebuilt.end(), data, data + len);
                                return true;
                            });
                        if (ok && !overflow && !rebuilt.empty()) {
                            fr.residentData = std::move(rebuilt);
                        }
                    }
                }
                if (!fr.runs.empty()) {
                    fr.startSector = fr.runs.front().startSector;
                    fr.endSector = fr.runs.back().startSector + fr.runs.back().sectorCount;
                }
                callback(fr);
                for (auto& ads : fe.adsStreams) {
                    FileRecord adsFr = fr;
                    adsFr.id = ++fileIndex;
                    adsFr.name = fe.name + ":" + ads.streamName;
                    adsFr.extension = ads.streamName;
                    adsFr.path = fe.dirPath + adsFr.name;
                    adsFr.sizeBytes = ads.sizeBytes;
                    adsFr.runs = std::move(ads.runs);
                    adsFr.residentData = std::move(ads.resident);
                    adsFr.source = "refs_ads";
                    adsFr.confidence = std::max(0, fr.confidence - 5);
                    if (!adsFr.runs.empty()) {
                        adsFr.startSector = adsFr.runs.front().startSector;
                        adsFr.endSector = adsFr.runs.back().startSector + adsFr.runs.back().sectorCount;
                    }
                    callback(adsFr);
                }
                emittedTreeFiles = true;
            }
            firstPass = false;
        }
    }

    // --- fallback: linear probe when the checkpoint walk emitted nothing ---
    if (!emittedTreeFiles && blockCount > 0) {
        if (!supbUnread && supb.size() >= fs.metaHeaderSize + 36) {
            uint64_t chkOff = readLe32(supb.data() + fs.metaHeaderSize + 32);
            if (chkOff >= fs.metaHeaderSize && chkOff + 8 <= supb.size()) {
                uint64_t chkBlock = readLe64(supb.data() + chkOff);
                if (chkBlock > 0 && chkBlock < blockCount) {
                    walkMinistoreNodeProbe(reader, partitionOffsetBytes, clusterSize, blockCount,
                                           chkBlock, sectorSize, fileIndex, callback, visitedBlocks,
                                           seenNames, pageUnread, isRunning);
                }
            }
        }
        // Linear probe when checkpoint walk is empty. Cap is honesty-labeled
        // (/refs-probe-capped/) so a complete scan does not imply a full tree.
        if (seenNames.empty()) {
            usedProbe = true;
            bool probeFail = false;
            const uint64_t probeCap = refsLinearProbeLimit();
            const uint64_t probe = std::min(blockCount, probeCap);
            for (uint64_t b = 0; b < probe; ++b) {
                if (isRunning && !(*isRunning)) break;
                if (b == kRefsSuperblockCluster) continue;
                walkMinistoreNodeProbe(reader, partitionOffsetBytes, clusterSize, blockCount, b,
                                       sectorSize, fileIndex, callback, visitedBlocks, seenNames,
                                       probeFail, isRunning);
            }
            if (probeFail && seenNames.empty()) pageUnread = true;
        }
    }

    {
        FileRecord vol;
        vol.id = -1;
        vol.name = "ReFS_Volume";
        const uint64_t probeCap = refsLinearProbeLimit();
        const bool probeCapped = usedProbe && blockCount > probeCap;
        vol.path = probeCapped ? "/refs-probe-capped/"
                               : (usedProbe ? "/refs-probe/" : (emittedTreeFiles ? "/refs-tree/" : "/refs/"));
        vol.sizeBytes = partitionSizeBytes > 0 ? partitionSizeBytes : reader.getDiskSize();
        vol.startSector = partitionOffsetBytes / sectorSize;
        vol.endSector = vol.startSector + std::max<uint64_t>(1, vol.sizeBytes / sectorSize);
        vol.status = 0;
        vol.confidence = supbChecked ? supbIntegrityConf : 90;
        if (emittedTreeFiles) vol.confidence = 90;
        if (probeCapped) vol.confidence = std::min(vol.confidence, 35);
        else if (usedProbe) vol.confidence = std::min(vol.confidence, 45);
        if (supbUnread) vol.confidence = std::min(vol.confidence, 20);
        if (pageUnread) vol.confidence = std::min(vol.confidence, 20);
        vol.category = "System";
        vol.source = "refs_volume";
        callback(vol);
    }

    if (supbUnread) {
        FileRecord sentinel;
        sentinel.id = -1;
        sentinel.name = "Refs_SupbUnread";
        sentinel.path = kRefsSupbUnreadPath;
        sentinel.source = kRefsSupbUnreadSource;
        sentinel.category = "System";
        sentinel.status = 0;
        sentinel.confidence = 20;
        sentinel.startSector = superOff / sectorSize;
        const uint64_t nsec = (clusterSize + sectorSize - 1) / sectorSize;
        sentinel.endSector = sentinel.startSector + (nsec == 0 ? 1 : nsec);
        callback(sentinel);
    }

    if (pageUnread) {
        FileRecord sentinel;
        sentinel.id = -1;
        sentinel.name = "Refs_PageUnread";
        sentinel.path = kRefsPageUnreadPath;
        sentinel.source = kRefsPageUnreadSource;
        sentinel.category = "System";
        sentinel.status = 0;
        sentinel.confidence = 20;
        callback(sentinel);
    }

    if (blockCount == 0) return true;

    FileRecord tick;
    tick.id = -1;
    tick.startSector = (partitionOffsetBytes + blockCount * clusterSize) / sectorSize;
    callback(tick);
    return true;
}

bool RefsParser::scan(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning) {
    return scanAt(reader, callback, isRunning, 0, 0);
}

} // namespace byteback
