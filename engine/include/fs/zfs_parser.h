#pragma once

// Read-only ZFS (OpenZFS) recovery parser.
//
// Implemented from the OpenZFS 2.2.x on-disk layout (sys/spa.h, sys/dnode.h,
// sys/zap_impl.h, sys/zap_leaf.h, sys/sa_impl.h, sys/dmu_objset.h):
//  - vdev labels L0..L3 (256 KiB each), nvlist is XDR big-endian
//  - uberblock ring 128 KiB at +128 KiB in the label, slots 1 KiB apart,
//    magic 0x00BAB10C; highest valid ub_txg wins
//  - blkptr_t 128 bytes: dva[3] (asize/vdev/offset in 512-byte units),
//    blk_prop bit fields (lsize@0, psize@16, compress@32, embedded@39,
//    type@48, level@56, byteorder@63)
//  - physical byte = 4 MiB + (dva_offset << 9) for single-device vdevs
//  - MOS: uberblock -> objset -> object 0 ZAP "root_dataset" -> dsl_dir ->
//    dsl_dataset -> ds_bp -> ZPL objset -> master node ZAP "ROOT"
//  - micro-ZAP (ZBT_MICRO) and fat-ZAP (ZBT_HEADER + leaf chunks) directories
//  - ZPL attributes through SA (system attributes) bonus buffer layouts
//
// shortcut: single-device vdevs and mirrors only (first readable copy); RAID-Z
// variable-width stripes are a follow-up. gzip/zstd/zle compression, embedded
// blkptrs, gang blocks, big-endian pools and native-encrypted datasets are
// reported but not read.
//
// lzjb and lz4 decompression are implemented in-process.

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace byteback {

class DiskReader;
struct FileRecord;

namespace zfs {

constexpr uint64_t kUberblockMagic = 0x00BAB10CULL;
constexpr uint64_t kLabelSize = 256 * 1024;
constexpr uint64_t kUberblockRingOff = 128 * 1024;
constexpr uint32_t kUberblockSlots = 128;
constexpr uint64_t kDataStart = 4 * 1024 * 1024; // after 2 labels + boot area
constexpr uint64_t kZapMagic = 0x2F52AB2ABULL;
constexpr uint64_t kZbtLeaf = (1ULL << 63) + 0;
constexpr uint64_t kZbtHeader = (1ULL << 63) + 1;
constexpr uint64_t kZbtMicro = (1ULL << 63) + 3;
constexpr uint32_t kZapLeafMagic = 0x2AB1EAF;
constexpr uint32_t kSaMagic = 0x2F505A;

// zio_compress values (zio_compress_table in zio_compress.c — positional!)
enum Compress : uint8_t {
    kCompInherit = 0, kCompOn, kCompOff, kCompLzjb, kCompEmpty,
    kCompGzip1, kCompGzip2, kCompGzip3, kCompGzip4, kCompGzip5, kCompGzip6,
    kCompGzip7, kCompGzip8, kCompGzip9, kCompZle, kCompLz4, kCompZstd,
};

// zio_checksum values of interest
enum Checksum : uint8_t {
    kSumInherit = 0, kSumOn, kSumOff, kSumLabel, kSumGangHeader, kSumZilog,
    kSumFletcher2, kSumFletcher4, kSumSha256,
};

struct Uberblock {
    uint64_t txg = 0;
    uint64_t timestamp = 0;
    uint64_t version = 0;
    uint8_t rootbp[128]{}; // raw MOS root blkptr
    bool byteSwapped = false;
};

struct Blkptr {
    uint64_t dvaVdev[3]{};
    uint64_t dvaOffset[3]{};   // in 512-byte units
    uint64_t dvaAsize[3]{};    // bytes
    uint64_t lsize = 0;
    uint64_t psize = 0;
    uint8_t compress = 0;
    uint8_t checksum = 0;
    uint8_t type = 0;
    uint8_t level = 0;
    bool embedded = false;
    bool byteSwapped = false;
    uint64_t birth = 0;
    uint64_t fill = 0;
    uint64_t cksum[4]{};
};

void decodeBlkptr(const uint8_t raw[128], Blkptr& out);

struct UberScan {
    bool found = false;
    Uberblock best;            // highest txg
    std::vector<Uberblock> all; // valid uberblocks, txg descending
};

// Scan all 4 vdev labels for valid uberblocks.
UberScan scanUberblocks(DiskReader& reader, uint64_t partStart, uint64_t partSize);

// XDR nvlist subset: flat lookup of uint64 / string / nested nvlist values.
struct NvValue {
    enum Kind { kNone, kU64, kStr, kNvlist, kNvlistArray } kind = kNone;
    uint64_t u64 = 0;
    std::string str;
    std::vector<uint8_t> nvlistBytes; // raw XDR bytes of nested nvlist/array element
};
// Parse one XDR nvlist blob; keys mapped to values. Nested nvlists keep raw
// bytes for a second-pass parse.
bool parseNvlist(const uint8_t* data, size_t len,
                 std::vector<std::pair<std::string, NvValue>>& out, std::string& err);

// Decompress lzjb stream (lsize bytes out). Returns false on malformed input.
bool lzjbDecompress(const uint8_t* in, size_t inLen, uint8_t* out, size_t outLen);

// Fletcher4 over little-endian 64-bit words (ZFS on-disk form).
void fletcher4(const uint8_t* data, size_t len, uint64_t out[4]);

// ZAP directory entry: name -> value (usually object id).
struct ZapEntry {
    std::string name;
    uint64_t value = 0; // first uint64 of the value
};

class ZfsVolume; // fwd — the readable object graph

// One file or directory recovered from a ZPL objset.
struct ZfsNode {
    uint64_t objectId = 0;
    uint64_t parentObject = 0;
    std::string name;      // file name within its directory
    std::string path;      // resolved full path
    uint64_t size = 0;
    uint64_t mode = 0;
    uint64_t links = 0;
    int64_t mtimeSec = 0;
    int64_t crtimeSec = 0;
    bool isDir = false;
    bool deleted = false;
    struct Run {
        uint64_t physByte = 0;   // absolute disk byte offset of the block
        uint64_t physBytes = 0;  // psize on disk
        uint64_t logicalBytes = 0; // lsize uncompressed
        uint64_t fileOffset = 0;
        uint8_t codec = 0;       // Compress values; 3=lzjb 4=lz4 supported
    };
    std::vector<Run> runs;
    bool unsupportedCodec = false;
    bool checksumBad = false;
};

// Walk the object graph of one ZPL dataset and emit all nodes.
struct ZfsWalkResult {
    bool ok = false;
    std::string err;
    std::vector<ZfsNode> nodes;
    uint64_t txg = 0;
    uint64_t poolGuid = 0;
    std::string datasetName;
};

// Full pipeline: scan uberblocks at [partStart, partStart+partSize), walk the
// MOS into the first ZPL dataset, emit nodes. vdev 0 only.
ZfsWalkResult walkZfs(DiskReader& reader, uint64_t partStart, uint64_t partSize);

// Walk the best TXG plus older surviving TXG uberblocks; nodes that only
// exist in an older transaction are emitted with deleted=true.
ZfsWalkResult walkZfsWithHistory(DiskReader& reader, uint64_t partStart, uint64_t partSize);

// Decompress one physical block image into `out` (resized to outLogical).
// codec: 2=lzjb, 3=lz4. Exposed for the recovery-time run reader.
bool zfsInflateBlock(uint8_t codec, const uint8_t* in, size_t inSize,
                     std::vector<uint8_t>& out, size_t outLogical);

// Scan-coordinator entry: walk the pool and emit FileRecords (live and
// older-TXG deleted). Callback shape matches FileSystemParser.
bool scanZfsAt(DiskReader& reader,
               std::function<void(const FileRecord&)> callback,
               std::atomic<bool>* isRunning, uint64_t partitionOffsetBytes,
               uint64_t partitionSizeBytes);

// Lower-level object reader exposed for tests.
class ZfsObjects {
public:
    ZfsObjects(DiskReader& reader, uint64_t partStart) : reader_(reader), partStart_(partStart) {}
    // Read the block a blkptr points at; decompressed to lsize. First
    // readable DVA wins. Sets checksumOk=false when the checksum mismatches.
    bool readBlock(const Blkptr& bp, std::vector<uint8_t>& out, bool* checksumOk = nullptr) const;
    // Read object `obj` of an objset whose meta dnode sits at the start of
    // `metaRoot` (the objset_phys block). objsetType: 1=mos 2=zpl (os_type)
    bool readObjsetDnode(const uint8_t* objsetBlock, size_t len, uint64_t obj,
                         std::vector<uint8_t>& dnodeOut) const;
private:
    DiskReader& reader_;
    uint64_t partStart_;
};

} // namespace zfs
} // namespace byteback
