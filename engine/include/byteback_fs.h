#pragma once

#include "byteback_db.h"
#include "byteback_io.h"
#include <functional>
#include <vector>
#include <atomic>
#include <unordered_map>
#include <utility>
#include <memory>

namespace byteback {

class FileSystemParser {
public:
    virtual ~FileSystemParser() = default;

    // Callback invoked for every discovered file record.
    using FileRecordCallback = std::function<void(const FileRecord&)>;

    // Scan the provided disk and invoke the callback for each file found.
    // isRunning allows cooperative cancellation from the main thread.
    virtual bool scan(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning = nullptr) = 0;
};

class NTFSParser : public FileSystemParser {
public:
    NTFSParser();
    ~NTFSParser() override;

    bool scan(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning = nullptr) override;

    bool scanAt(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning,
                uint64_t partitionOffsetBytes, uint64_t partitionSizeBytes = 0,
                bool carveOrphanMft = true);

private:
    // FAZ 1.1: compact per-record index built by the Pass-1 MFT walk. Pass-1
    // retains ONLY these entries — the previous design accumulated a full
    // FileRecord (strings, runs, resident blob) per record and scaled with the
    // record count into the gigabyte range. Pass-2 re-reads each record's bytes
    // from disk (byteOffset/byteLen), re-parses it with the shared attribute
    // parser and streams it to the callback, so at most one record is
    // materialized at a time.
    struct MftEntry {
        uint64_t byteOffset = 0;  // absolute byte offset of the record start
        uint32_t byteLen = 0;     // record length used while parsing in Pass-1
        uint64_t mftRef = 0;      // MFT record number; UINT64_MAX when unknown
        uint8_t flags = 0;        // MFT record flags snapshot (0x01 in-use, 0x02 dir)
        // runs_codec serializeRuns() of the unnamed non-resident $DATA
        // attribute. Resident $DATA bytes are NOT retained — Pass-2 re-reads
        // them from the on-disk record (K1: nothing is dropped; the orphan
        // sweep emits any entry Pass-2 could not re-read).
        std::vector<uint8_t> packedRuns;
    };
    // Map key tag for entries whose MFT record number is unknown (records
    // found outside the $MFT runs). Real refs are 48-bit, so the tag bit
    // cannot collide.
    static constexpr uint64_t kOrphanEntryKeyBit = 0x8000000000000000ULL;
};

class FATParser : public FileSystemParser {
public:
    FATParser();
    ~FATParser() override;

    bool scan(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning = nullptr) override;

    // Partition-aware variant: partitionOffsetBytes is the byte offset of the
    // partition start (0 = whole disk / raw image). Pass the partition's
    // start sector * sectorSize when the MBR/GPT layout is known so the boot
    // sector and cluster geometry resolve at the right location.
    bool scanAt(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning,
                uint64_t partitionOffsetBytes);

private:
    void parseFAT(DiskReader& reader, uint64_t partitionOffset, FileRecordCallback callback, std::atomic<bool>* isRunning);
    void parseExFAT(DiskReader& reader, uint64_t partitionOffset, FileRecordCallback callback, std::atomic<bool>* isRunning);
};

class Ext4Parser : public FileSystemParser {
public:
    Ext4Parser();
    ~Ext4Parser() override;

    bool scan(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning = nullptr) override;

    bool scanAt(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning,
                uint64_t partitionOffsetBytes);
};

class HFSParser : public FileSystemParser {
public:
    HFSParser();
    ~HFSParser() override;

    bool scan(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning = nullptr) override;

    bool scanAt(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning,
                uint64_t partitionOffsetBytes, uint64_t partitionSizeBytes = 0);
};

class APFSParser : public FileSystemParser {
public:
    APFSParser();
    ~APFSParser() override;

    bool scan(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning = nullptr) override;

    bool scanAt(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning,
                uint64_t partitionOffsetBytes, uint64_t partitionSizeBytes = 0);
};

namespace btrfs {

// btrfs uapi compression ids (BTRFS_COMPRESS_* in linux/btrfs_tree.h).
constexpr uint8_t kCompressNone = 0;
constexpr uint8_t kCompressZlib = 1;
constexpr uint8_t kCompressLzo = 2;
constexpr uint8_t kCompressZstd = 3;

// Decompress one compressed extent payload into exactly outLogical bytes.
// Wire formats (kernel fs/btrfs/{zlib,lzo,zstd}.c):
//   zlib — one plain zlib stream over the whole extent
//   lzo  — u32be total payload length, then per 4 KiB uncompressed page:
//          u32be compressed length + one LZO1X stream
//   zstd — one raw zstd frame, no extra framing
bool btrfsInflateExtent(uint8_t codec, const uint8_t* in, size_t inSize,
                        std::vector<uint8_t>& out, size_t outLogical);

// Flattened virtual-device layout shared by multi-device scan emission and
// the recovery volume: each member occupies [base, base+size) in input order,
// so a run sector always names exactly one byte in exactly one image.
// devices: ordered (devid, reader) pairs — order determines the bases.
std::unordered_map<uint64_t, uint64_t> btrfsComputeFlatBases(
    const std::vector<std::pair<uint64_t, DiskReader*>>& devices);

// Recovery-side synthetic volume over the flattened layout. Install it with
// DiskReader::setRaidBackend so recovery-time reads land in the same byte
// space the scan emitted. Members stay owned by the caller's shared_ptrs.
std::shared_ptr<VirtualVolume> assembleBtrfsFlatVolume(
    const std::vector<std::pair<uint64_t, std::shared_ptr<DiskReader>>>& devices,
    const std::unordered_map<uint64_t, uint64_t>& partOffs);

// Assemble a multi-device btrfs volume from ordered evidence image paths.
// Each member's devid is probed from its own superblock copy. When membersOut
// is given it receives the (devid, reader) pairs in input order so the scan
// side can route through scanMultiAt with the same ordering.
std::shared_ptr<VirtualVolume> assembleBtrfsFromEvidencePaths(
    const std::vector<std::string>& paths, std::string& err,
    std::vector<std::pair<uint64_t, std::shared_ptr<DiskReader>>>* membersOut = nullptr);

} // namespace btrfs

class BtrfsParser : public FileSystemParser {
public:
    BtrfsParser();
    ~BtrfsParser() override;

    bool scan(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning = nullptr) override;

    bool scanAt(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning,
                uint64_t partitionOffsetBytes, uint64_t partitionSizeBytes = 0);

    // Multi-device scan: every chunk stripe resolves through the devid-keyed
    // member map. Run sectors are emitted in the flattened virtual layout
    // (btrfsComputeFlatBases), so recovery reads must use the same ordering
    // through the matching synthetic volume. partOffs may map each devid to
    // its partition offset inside the image (0 = whole-device btrfs).
    bool scanMultiAt(const std::vector<std::pair<uint64_t, DiskReader*>>& devices,
                     FileRecordCallback callback, std::atomic<bool>* isRunning,
                     const std::unordered_map<uint64_t, uint64_t>& partOffs);

    // Coordinator entry point: when the reader carries an assembled
    // btrfs-multi raid backend, scans through scanMultiAt with the volume's
    // own members; otherwise falls back to the single-device scanAt.
    bool scanAuto(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning,
                  uint64_t partitionOffsetBytes, uint64_t partitionSizeBytes = 0);
};

} // namespace byteback



