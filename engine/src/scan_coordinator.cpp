#include "scan_coordinator.h"
#include "scan/dedup_index.h"
#include "scan_progress.h"
#include "io/volume_mapper_win.h"
#include "fs/partition_scanner.h"
#include "fs/refs_parser.h"
#include "fs/unallocated_map.h"
#include "fs/ntfs_logfile.h"
#include "fs/ntfs_util.h"
#include "fs/virtual_raid.h"
#include "fs/vss_scanner.h"
#include "fs/bitlocker_fve.h"
#include "fs/luks.h"
#include "fs/xfs_parser.h"
#include "fs/ufs_parser.h"
#include "fs/f2fs_parser.h"
#include "fs/vmfs_parser.h"
#include "fs/zfs_parser.h"
#include "fs/iso9660_parser.h"
#include "fs/udf_parser.h"
#include "fs/lvm_parser.h"
#include "fs/ldm_parser.h"
#include "fs/hfs_catalog.h"
#include "carver/video_reconstructor.h"
#include "io/simd_scan.h"
#include "fs/apfs_container.h"
#include "byteback_fs.h"
#include <iostream>
#include <exception>
#include <chrono>
#include <cstring>
#include <climits>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <thread>

namespace byteback {

std::atomic<const char*> g_scanPhase{"metadata"};
std::atomic<uint64_t> g_phaseCurrent{0};
std::atomic<uint64_t> g_phaseTotal{0};
std::atomic<bool> g_carveInitFailed{false};

namespace {

thread_local ScanPhaseState* tl_activePhaseState = nullptr;

inline void storePhaseName(const char* phase) {
    if (tl_activePhaseState) {
        tl_activePhaseState->scanPhase.store(phase, std::memory_order_relaxed);
    } else {
        g_scanPhase.store(phase, std::memory_order_relaxed);
    }
}

inline void storePhaseProgress(uint64_t current, uint64_t total) {
    if (tl_activePhaseState) {
        tl_activePhaseState->phaseCurrent.store(current, std::memory_order_relaxed);
        tl_activePhaseState->phaseTotal.store(total, std::memory_order_relaxed);
    } else {
        g_phaseCurrent.store(current, std::memory_order_relaxed);
        g_phaseTotal.store(total, std::memory_order_relaxed);
    }
}

inline void storeCarveInitFailed(bool failed) {
    if (tl_activePhaseState) {
        tl_activePhaseState->carveInitFailed.store(failed, std::memory_order_relaxed);
    } else {
        g_carveInitFailed.store(failed, std::memory_order_relaxed);
    }
}

} // namespace

ScanPhaseState* activeScanPhaseState() {
    return tl_activePhaseState;
}

void setActiveScanPhaseState(ScanPhaseState* state) {
    tl_activePhaseState = state;
}

namespace {

using ProgressCallback = ScanCoordinator::ProgressCallback;

// A2: worker count for the parallel carve phase; 0 = auto.
std::atomic<unsigned> g_parallelCarveWorkers{0};

// A2: bounded hand-off between carve workers and the single consumer thread.
// Cap bounds memory when a worker refines candidates faster than the emit
// path (DB insert via the bridge callback) can consume them.
// One hand-off from a carve worker: a found record, or a progress note for
// work item `order` (sectors scanned / safe to resume from, range-relative).
struct CarveItem {
    FileRecord fr;
    bool note = false;
    size_t order = 0;
    uint64_t rel = 0;
    uint64_t safeRel = 0;
    bool rangeDone = false;
};

class BoundedRecordQueue {
public:
    explicit BoundedRecordQueue(size_t cap) : cap_(cap) {}

    enum class PopStatus { Got, Timeout, ClosedAndDrained };

    // Blocks while full. Returns false once the queue is closed (a producer
    // must then stop producing; the record is dropped).
    bool push(CarveItem fr) {
        {
            std::unique_lock<std::mutex> lock(mu_);
            cvNotFull_.wait(lock, [&] { return closed_ || q_.size() < cap_; });
            if (closed_) return false;
            q_.push_back(std::move(fr));
        }
        cvNotEmpty_.notify_one();
        return true;
    }

    // Blocks while empty (up to timeoutMs). ClosedAndDrained is terminal.
    PopStatus popFor(CarveItem& out, int timeoutMs) {
        std::unique_lock<std::mutex> lock(mu_);
        if (!cvNotEmpty_.wait_for(lock, std::chrono::milliseconds(timeoutMs),
                                  [&] { return closed_ || !q_.empty(); })) {
            return PopStatus::Timeout;
        }
        if (q_.empty()) return PopStatus::ClosedAndDrained;
        out = std::move(q_.front());
        q_.pop_front();
        lock.unlock();
        cvNotFull_.notify_one();
        return PopStatus::Got;
    }

    void close() {
        {
            std::lock_guard<std::mutex> lock(mu_);
            closed_ = true;
        }
        cvNotEmpty_.notify_all();
        cvNotFull_.notify_all();
    }

    bool empty() const {
        std::lock_guard<std::mutex> lock(mu_);
        return q_.empty();
    }

private:
    mutable std::mutex mu_;
    mutable std::condition_variable cvNotEmpty_;
    mutable std::condition_variable cvNotFull_;
    std::deque<CarveItem> q_;
    size_t cap_;
    bool closed_ = false;
};

} // namespace

void setParallelCarveWorkers(unsigned workers) {
    g_parallelCarveWorkers.store(workers, std::memory_order_relaxed);
}

unsigned parallelCarveWorkers() {
    return g_parallelCarveWorkers.load(std::memory_order_relaxed);
}

namespace {

void syncBadSectors(DiskReader& reader, std::vector<uint64_t>* badSectorOut,
                    uint64_t* lastSyncedBadReads = nullptr) {
    if (!badSectorOut) return;
    if (lastSyncedBadReads) {
        const uint64_t cur = reader.getBadSectorReads();
        if (cur == *lastSyncedBadReads) return;
        *lastSyncedBadReads = cur;
    }
    *badSectorOut = reader.getBadSectors();
}

// XfsParser emits (path, ino, size, isDir, runs) with runs as byte offsets
// relative to the partition — adapt to FileRecord like the other FS parsers.
// No progress ticks: the file records themselves drive emitProgress via
// callbackWrapper (XFS metadata walks are fast; a tick-per-N-files hook would
// need parser plumbing for little gain).
void emitXfsRecord(const std::string& path, uint64_t inodeNo, uint64_t sizeBytes, bool isDirectory,
                   const std::vector<std::pair<uint64_t, uint64_t>>& runs,
                   uint64_t partitionOffsetBytes, uint32_t sectorSize,
                   const FileSystemParser::FileRecordCallback& cb, int confidence,
                   int64_t modifiedAt) {
    if (path == kXfsDirUnreadPath) {
        FileRecord fr;
        fr.id = -1;
        fr.name = "Xfs_DirectoryUnread";
        fr.path = kXfsDirUnreadPath;
        fr.status = 0;
        fr.confidence = 20;
        fr.category = "System";
        fr.source = "xfs_dir_unread";
        cb(fr);
        return;
    }
    if (path == kXfsSbUnreadPath) {
        FileRecord fr;
        fr.id = -1;
        fr.name = "Xfs_SuperblockUnread";
        fr.path = kXfsSbUnreadPath;
        fr.status = 0;
        fr.confidence = 20;
        fr.category = "System";
        fr.source = kXfsSbUnreadSource;
        cb(fr);
        return;
    }
    if (path == kXfsInodeUnreadPath) {
        FileRecord fr;
        fr.id = -1;
        fr.name = "Xfs_InodeUnread";
        fr.path = kXfsInodeUnreadPath;
        fr.status = 0;
        fr.confidence = 20;
        fr.category = "System";
        fr.source = kXfsInodeUnreadSource;
        cb(fr);
        return;
    }
    if (path == kXfsBmapUnreadPath) {
        FileRecord fr;
        fr.id = -1;
        fr.name = "Xfs_BmapUnread";
        fr.path = kXfsBmapUnreadPath;
        fr.status = 0;
        fr.confidence = 20;
        fr.category = "System";
        fr.source = kXfsBmapUnreadSource;
        cb(fr);
        return;
    }
    if (path.rfind(kXfsVolNamePathPrefix, 0) == 0) {
        FileRecord fr;
        fr.id = -1;
        fr.name = path.substr(std::strlen(kXfsVolNamePathPrefix));
        fr.path = "/";
        fr.status = 1;
        fr.confidence = 5;
        fr.category = "System";
        fr.source = kXfsVolNameSource;
        cb(fr);
        return;
    }
    if (isDirectory) return;
    FileRecord fr;
    fr.id = static_cast<int64_t>(inodeNo & 0x7FFFFFFFFFFFFFFFLL);
    const size_t slash = path.find_last_of('/');
    fr.name = slash == std::string::npos ? path : path.substr(slash + 1);
    fr.path = path;
    const size_t dotPos = fr.name.find_last_of('.');
    fr.extension = (dotPos != std::string::npos && dotPos + 1 < fr.name.size())
                       ? fr.name.substr(dotPos + 1)
                       : "";
    fr.sizeBytes = sizeBytes;
    for (const auto& [byteOff, len] : runs) {
        if (len == 0) continue;
        FileRecord::DataRun r;
        if (byteOff == UINT64_MAX) {
            r.startSector = UINT64_MAX;
            r.byteOffset = 0;
            r.byteCount = len;
            r.sectorCount = (len + sectorSize - 1) / sectorSize;
            fr.runs.push_back(r);
            continue;
        }
        if (byteOff > UINT64_MAX - partitionOffsetBytes) continue;
        const uint64_t abs = partitionOffsetBytes + byteOff;
        r.startSector = abs / sectorSize;
        r.byteOffset = abs % sectorSize;
        r.byteCount = len;
        r.sectorCount = (r.byteOffset + len + sectorSize - 1) / sectorSize;
        fr.runs.push_back(r);
    }
    if (!fr.runs.empty()) {
        fr.startSector = (fr.runs.front().startSector == UINT64_MAX) ? 0 : fr.runs.front().startSector;
        fr.endSector = (fr.runs.back().startSector == UINT64_MAX)
            ? fr.startSector
            : fr.runs.back().startSector + fr.runs.back().sectorCount;
        fr.startByteOffset = fr.runs.front().byteOffset;
    }
    const bool unlinked = path.rfind(kXfsUnlinkedPathPrefix, 0) == 0;
    fr.status = unlinked ? 0 : 1;
    fr.confidence = confidence;
    fr.category = "File";
    fr.source = unlinked ? kXfsUnlinkedSource : "xfs_inode";
    fr.modifiedAt = modifiedAt;
    cb(fr);
}

// VmfsParser uses the XFS callback shape and partition-relative byte runs.
// Inline small files are unaligned, so preserve both the per-run byte offset
// and exact byte count instead of pretending they are sector-sized extents.
void emitVmfsRecord(const std::string& path, uint64_t fdId, uint64_t sizeBytes, bool isDirectory,
                    const std::vector<std::pair<uint64_t, uint64_t>>& runs,
                    uint64_t partitionOffsetBytes, uint32_t sectorSize,
                    const FileSystemParser::FileRecordCallback& cb, int confidence,
                    int64_t modifiedAt) {
    auto systemRecord = [&](const char* name, const char* sentinelPath, const char* source) {
        FileRecord fr;
        fr.id = -1;
        fr.name = name;
        fr.path = sentinelPath;
        fr.status = 0;
        fr.confidence = 20;
        fr.category = "System";
        fr.source = source;
        cb(fr);
    };
    if (path == kVmfsDirUnreadPath) {
        systemRecord("Vmfs_DirectoryUnread", kVmfsDirUnreadPath, kVmfsDirUnreadSource);
        return;
    }
    if (path == kVmfsFdUnreadPath) {
        systemRecord("Vmfs_FdUnread", kVmfsFdUnreadPath, kVmfsFdUnreadSource);
        return;
    }
    if (path == kVmfsBitmapUnreadPath) {
        systemRecord("Vmfs_BitmapUnread", kVmfsBitmapUnreadPath, kVmfsBitmapUnreadSource);
        return;
    }
    if (path.rfind(kVmfsVolNamePathPrefix, 0) == 0) {
        FileRecord fr;
        fr.id = -1;
        fr.name = path.substr(std::strlen(kVmfsVolNamePathPrefix));
        fr.path = "/";
        fr.status = 1;
        fr.confidence = 5;
        fr.category = "System";
        fr.source = kVmfsVolNameSource;
        cb(fr);
        return;
    }
    if (isDirectory) return;

    FileRecord fr;
    fr.id = static_cast<int64_t>(fdId & 0x7FFFFFFFFFFFFFFFLL);
    const size_t slash = path.find_last_of('/');
    fr.name = slash == std::string::npos ? path : path.substr(slash + 1);
    fr.path = path;
    const size_t dotPos = fr.name.find_last_of('.');
    fr.extension = (dotPos != std::string::npos && dotPos + 1 < fr.name.size())
                       ? fr.name.substr(dotPos + 1)
                       : "";
    fr.sizeBytes = sizeBytes;
    for (const auto& [byteOff, len] : runs) {
        if (len == 0) continue;
        FileRecord::DataRun r;
        if (byteOff == UINT64_MAX) {
            r.startSector = UINT64_MAX;
            r.byteOffset = 0;
            r.byteCount = len;
            r.sectorCount = (len + sectorSize - 1) / sectorSize;
            fr.runs.push_back(r);
            continue;
        }
        if (byteOff > UINT64_MAX - partitionOffsetBytes) continue;
        const uint64_t abs = partitionOffsetBytes + byteOff;
        r.startSector = abs / sectorSize;
        r.byteOffset = abs % sectorSize;
        r.byteCount = len;
        r.sectorCount = (r.byteOffset + len + sectorSize - 1) / sectorSize;
        fr.runs.push_back(r);
    }
    if (!fr.runs.empty()) {
        fr.startSector = (fr.runs.front().startSector == UINT64_MAX) ? 0 : fr.runs.front().startSector;
        fr.endSector = (fr.runs.back().startSector == UINT64_MAX)
            ? fr.startSector
            : fr.runs.back().startSector + fr.runs.back().sectorCount;
        fr.startByteOffset = fr.runs.front().byteOffset;
    }
    const bool deleted = path.rfind(kVmfsDeletedPathPrefix, 0) == 0;
    fr.status = deleted ? 0 : 1;
    fr.confidence = confidence;
    fr.category = "File";
    fr.source = deleted ? kVmfsDeletedSource : "vmfs_fd";
    fr.modifiedAt = modifiedAt;
    cb(fr);
}

void emitUnallocMapUnread(const FileSystemParser::FileRecordCallback& cb) {
    FileRecord fr;
    fr.id = -1;
    fr.name = "Unalloc_MapUnread";
    fr.path = kUnallocMapUnreadPath;
    fr.status = 0;
    fr.confidence = 20;
    fr.category = "System";
    fr.source = kUnallocMapUnreadSource;
    cb(fr);
}

void emitProbeUnread(const FileSystemParser::FileRecordCallback& cb) {
    FileRecord fr;
    fr.id = -1;
    fr.name = "Probe_Unread";
    fr.path = kProbeUnreadPath;
    fr.status = 0;
    fr.confidence = 20;
    fr.category = "System";
    fr.source = kProbeUnreadSource;
    cb(fr);
}

std::vector<SectorRange> prepareCarveRanges(DiskReader& reader, ScanBounds bounds, bool unallocatedOnly) {
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    uint64_t diskSectors = reader.getDiskSize() / sectorSize;

    uint64_t boundFirst = 0;
    uint64_t boundLast = diskSectors;
    if (bounds.active()) {
        boundFirst = bounds.startSector;
        boundLast = std::min(diskSectors, bounds.startSector + bounds.sizeInSectors);
    }

    std::vector<SectorRange> carveRanges;
    if (unallocatedOnly) {
        int64_t pStart = bounds.active() ? static_cast<int64_t>(bounds.startSector) : -1;
        uint64_t pSize = bounds.active() ? bounds.sizeInSectors : 0;
        carveRanges = collectUnallocatedForScan(reader, pStart, pSize);
    }
    if (carveRanges.empty()) {
        if (unallocatedOnly) return {};
        carveRanges.push_back({boundFirst, boundLast > boundFirst ? boundLast - boundFirst : 0});
    }
    return carveRanges;
}

bool ldmMapLogicalSector(const LdmPrivhead& ph, const std::vector<LdmPrt3>& parts,
                         uint64_t logical, uint64_t& physical) {
    for (const auto& p : parts) {
        if (logical >= p.volumeOffset && logical < p.volumeOffset + p.size) {
            physical = ph.logicalDiskStart + p.start + (logical - p.volumeOffset);
            return true;
        }
    }
    return false;
}

void remapLdmSpannedRecord(FileRecord& fr, const LdmPrivhead& ph, const std::vector<LdmPrt3>& parts) {
    auto takeInPart = [&](uint64_t logical) -> uint64_t {
        for (const auto& p : parts) {
            if (logical >= p.volumeOffset && logical < p.volumeOffset + p.size)
                return p.volumeOffset + p.size - logical;
        }
        return 0;
    };
    if (!fr.runs.empty()) {
        std::vector<FileRecord::DataRun> mapped;
        for (const auto& r : fr.runs) {
            uint64_t log = r.startSector;
            uint64_t left = r.sectorCount;
            uint64_t byteLeft = r.byteCount;
            while (left > 0) {
                uint64_t phys = 0;
                if (!ldmMapLogicalSector(ph, parts, log, phys)) break;
                const uint64_t take = std::min(left, takeInPart(log));
                if (take == 0) break;
                FileRecord::DataRun out{phys, take, 0};
                if (byteLeft > 0) {
                    out.byteCount = std::min<uint64_t>(byteLeft, take * 512ull);
                    byteLeft -= out.byteCount;
                }
                if (!mapped.empty() && mapped.back().byteCount == 0 && out.byteCount == 0 &&
                    mapped.back().startSector + mapped.back().sectorCount == phys) {
                    mapped.back().sectorCount += take;
                } else {
                    mapped.push_back(out);
                }
                log += take;
                left -= take;
            }
        }
        fr.runs = std::move(mapped);
    }
    uint64_t phys = 0;
    if (ldmMapLogicalSector(ph, parts, fr.startSector, phys)) fr.startSector = phys;
    if (!fr.runs.empty()) {
        const auto& last = fr.runs.back();
        fr.endSector = last.startSector + last.sectorCount;
    } else if (ldmMapLogicalSector(ph, parts, fr.endSector, phys)) {
        fr.endSector = phys;
    }
}

} // namespace


// ------------------------------------------------------------------
// Phase 1B: post-carve video reconstruction.
//
// Carve-emitted mp4/mov/braw records whose box walk found no moov (low
// confidence) get one re-analysis: read the carved bytes back, locate the
// mdat payload, classify the H.264 access units and — when keyframes plus
// inline SPS/PPS exist — emit an additional record tagged
// source=video_reconstructed. Recovery later rebuilds [ftyp][mdat][moov]
// from reconstructJson without rescanning the source.
// shortcut: only the first 64 MiB of a candidate is analyzed; longer videos
// reconstruct partially. upgrade: chunked classification with overlap.
// ------------------------------------------------------------------
bool isVideoCarveCandidate(const FileRecord& fr) {
    if (!DedupIndex::isCarveFamilySource(fr.source)) return false;
    if (fr.sizeBytes < 64 * 1024) return false;
    if (fr.confidence >= 90) return false; // already has a moov — nothing to rebuild
    return fr.extension == "mp4" || fr.extension == "mov" || fr.extension == "braw" ||
           fr.extension == "insv" || fr.extension == "lrv" || fr.extension == "m4v" ||
           fr.extension == "3gp" || fr.extension == "mxf";
}

struct DiskByteChunk { uint64_t diskOff = 0; uint32_t len = 0; };

void appendChunksJson(std::string& json, const std::vector<DiskByteChunk>& chunks) {
    if (json.empty() || json.back() != (char)0x7d || chunks.empty()) return;
    json.pop_back();
    json += ",\"chunks\":[";
    for (size_t i = 0; i < chunks.size(); ++i) {
        if (i) json += ",";
        json += "[" + std::to_string(chunks[i].diskOff) + "," + std::to_string(chunks[i].len) + "]";
    }
    json += "]}";
}

// Fragmented chain: when the contiguous walk ends mid-stream (a slice NAL
// is open but its bytes run out), the rest of the recording lives in later
// unallocated clusters. Chain them by cluster-aligned continuation search:
// a candidate cluster is accepted when skipping the partial-NAL remainder
// lands exactly on valid length-prefixed NAL structure.
// shortcut: alignment is absolute-disk 32 KiB (typical SD cluster) and the
// forward window is 16 MiB; multi-cluster-spanning single NALs abort the
// chain. upgrade: volume-relative alignment from the FS boot sector, larger
// window, entropy-based re-sync.
carver::ReconstructionOutcome tryFragmentedAvcChain(DiskReader& reader, uint64_t streamAbsOff,
                                            const uint8_t* head, size_t headLen,
                                            std::atomic<bool>* isRunning, bool hevc = false,
                                            const carver::CodecProfile* ref = nullptr,
                                            const std::vector<SectorRange>* unalloc = nullptr,
                                            uint32_t detectedClusterBytes = 0) {
    carver::ReconstructionOutcome none;
    const uint32_t kAlign = (detectedClusterBytes >= 4096u && detectedClusterBytes <= (1u << 20))
                                ? detectedClusterBytes : (32u * 1024u);
    constexpr uint64_t kWindow = 64ull << 20;
    constexpr size_t kMaxChunks = 1024;

    auto walk = hevc ? carver::walkHevcStream(head, headLen)
                            : carver::walkAvcStream(head, headLen);
    if (walk.frames.empty()) return none;
    // The trailing NAL starts where the last COMPLETE frame ends: payload
    // bytes are not validated during the walk, so validEnd may already be
    // inside foreign allocation junk. Anchoring on the frame boundary keeps
    // the length-prefix parse honest.
    const auto& lastFrame = walk.frames.back();
    const size_t nalStart = static_cast<size_t>(lastFrame.offset) + lastFrame.length;
    if (nalStart + 5 > headLen) return none; // stream looks complete
    const uint32_t nalLen = (static_cast<uint32_t>(head[nalStart]) << 24) |
                            (static_cast<uint32_t>(head[nalStart + 1]) << 16) |
                            (static_cast<uint32_t>(head[nalStart + 2]) << 8) |
                            static_cast<uint32_t>(head[nalStart + 3]);
    if (nalLen == 0 || nalLen > (64u << 20)) return none;
    if (hevc) {
        if (nalStart + 6 > headLen) return none;
        const uint8_t h0 = head[nalStart + 4];
        if (h0 & 0x80) return none;
        if ((head[nalStart + 5] & 0x07) == 0) return none; // temporal_id_plus1
        const uint8_t t = (h0 >> 1) & 0x3F;
        if (t > 21) return none; // chain only mid-frame cuts
    } else {
        const uint8_t nalHdr = head[nalStart + 4];
        if (nalHdr & 0x80) return none;
        const uint8_t nalType = nalHdr & 0x1F;
        if (nalType != 1 && nalType != 5) return none; // chain only mid-frame cuts
    }

    // Chunk1 hypothesis: stream bytes continue to the next 32 KiB boundary.
    const uint64_t validEndAbs = streamAbsOff + nalStart;
    uint64_t chunkEndAbs = (validEndAbs + kAlign - 1) / kAlign * kAlign;
    if (chunkEndAbs == validEndAbs) chunkEndAbs += kAlign;
    const uint64_t inChunk = chunkEndAbs - validEndAbs;
    const uint64_t nalTotal = 4ull + nalLen;
    if (inChunk >= nalTotal) return none; // NAL completes inside chunk1: unhandled shape
    const uint64_t remaining = nalTotal - inChunk;
    if (remaining >= static_cast<uint64_t>(kAlign) * 16ull) return none; // cap extreme corrupted NALs

    // Logical stream head = carve bytes up to the chunk1 boundary.
    const size_t headStreamLen = static_cast<size_t>(nalStart + inChunk);
    if (headStreamLen > headLen) return none; // carve too short for the hypothesis
    std::vector<uint8_t> logical(head, head + headStreamLen);

    std::vector<DiskByteChunk> chunks;
    chunks.push_back({streamAbsOff, static_cast<uint32_t>(headStreamLen)});

    uint64_t searchFrom = chunkEndAbs;
    uint64_t skip = remaining;
    const uint64_t diskSize = reader.getDiskSize();
    for (size_t iter = 0; iter < kMaxChunks; ++iter) {
        if (isRunning && !(*isRunning)) return none;
        // Multi-cluster NAL continuation: when a single 4K keyframe NAL spans
        // multiple clusters (skip >= kAlign), read enough contiguous clusters
        // to cross the NAL boundary and score the landing cluster.
        const uint32_t probeClusters = static_cast<uint32_t>(skip / kAlign) + 1u;
        const uint32_t probeBytes = probeClusters * kAlign;
        uint64_t bestPos = 0;
        int bestScore = 0;
        std::vector<uint8_t> bestBuf;
        std::vector<uint8_t> probeScratch(probeBytes);
        for (uint64_t pos = searchFrom; pos < searchFrom + kWindow && pos + probeBytes <= diskSize; pos += kAlign) {
            // Owned clusters are never stream continuations: a live file
            // sitting there means the camera wrote elsewhere. Skipping them
            // also shrinks the read window on mostly-allocated volumes.
            if (unalloc && !unalloc->empty()) {
                const uint64_t sec = pos / 512;
                const uint64_t secEnd = (pos + probeBytes - 1) / 512;
                auto it = std::upper_bound(
                    unalloc->begin(), unalloc->end(), sec,
                    [](uint64_t s, const SectorRange& r) { return s < r.start; });
                bool inside = false;
                if (it != unalloc->begin()) {
                    --it;
                    inside = (sec >= it->start && secEnd < it->start + it->count);
                }
                if (!inside) continue;
            }
            auto res = reader.readBytes(pos, probeBytes, probeScratch.data());
            if (!res.success || res.bytesRead < skip + 8) continue;
            const size_t gotBytes = static_cast<size_t>(res.bytesRead);
            const int score = carver::scoreAvcContinuation(probeScratch.data(), gotBytes, static_cast<uint32_t>(skip), hevc);
            if (score > bestScore) {
                bestScore = score;
                bestPos = pos;
                bestBuf.assign(probeScratch.data(), probeScratch.data() + gotBytes);
            }
        }
        if (bestScore == 0) break;

        chunks.push_back({bestPos, static_cast<uint32_t>(bestBuf.size())});
        logical.insert(logical.end(), bestBuf.begin(), bestBuf.end());

        // Re-walk the concatenated tail: does the stream continue past this chunk?
        const auto tail = hevc ? carver::walkHevcStream(logical.data(), logical.size())
                               : carver::walkAvcStream(logical.data(), logical.size());
        if (tail.partialNalRemaining == 0) break; // stream ends inside accepted data
        if (tail.validEnd + 5 > logical.size()) break;
        const size_t tNal = tail.validEnd;
        const uint32_t tLen = (static_cast<uint32_t>(logical[tNal]) << 24) |
                              (static_cast<uint32_t>(logical[tNal + 1]) << 16) |
                              (static_cast<uint32_t>(logical[tNal + 2]) << 8) |
                              static_cast<uint32_t>(logical[tNal + 3]);
        if (tLen == 0 || tLen > (64u << 20)) break;
        const uint64_t consumed = logical.size() - tNal;
        const uint64_t total = 4ull + tLen;
        if (consumed >= total) break;
        skip = total - consumed;
        if (skip >= static_cast<uint64_t>(kAlign) * 16ull) break;
        searchFrom = bestPos + bestBuf.size();
    }

    if (chunks.size() < 2) return none;

    auto outcome = hevc ? carver::analyzeHevcMdatPayload(logical.data(), logical.size(), ref)
                        : carver::analyzeAvcMdatPayload(logical.data(), logical.size(), ref);
    if (!outcome.ok) return none;
    // Inject the physical chunk map into the persisted parameters; frames stay
    // logical-stream relative, recovery resolves them through the chunk table.
    appendChunksJson(outcome.paramsJson, chunks);
    return outcome;
}

// --- camera moov-guided de-interleaving ------------------------------------
//
// GoPro writes the high-resolution MP4 and low-resolution LRV in alternating
// filesystem-cluster bursts; DJI handheld/drone cameras show the same MP4/LRF
// cross-interleaving pattern. A surviving finalized moov is the oracle: its
// sample table states exact logical file offsets, while this walk decides only
// which physical clusters realize those logical clusters.

struct CameraMoovAtom {
    uint64_t diskOff = 0;
    carver::MoovSampleIndex index;
};

uint32_t scanRdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint16_t scanRdLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint64_t scanRdBe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | static_cast<uint64_t>(p[i]);
    return v;
}

bool isProxyVideoRecord(const FileRecord& fr) {
    auto toLower = [](std::string s) {
        for (char& c : s) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        return s;
    };
    const std::string ext = toLower(fr.extension);
    if (ext == "lrv" || ext == "lrf" || ext == "thm") return true;
    const std::string name = toLower(fr.name);
    const auto endsWith = [&](const char* suf) {
        const size_t sl = std::strlen(suf);
        return name.size() >= sl && name.compare(name.size() - sl, sl, suf) == 0;
    };
    return endsWith(".lrv") || endsWith(".lrf") || endsWith(".thm");
}

// Detect unfinalized battery-pull / crash camera recordings starting with
// [ftyp]...[mdat size==0] (or Blackmagic BRAW [wide][mdat size==0]).
// parseIsobmffBounded deliberately drops mdat(size==0) so raw carving does not
// emit arbitrary disk tails; this detector forwards them to VideoReconstructor.
bool hasUnfinalizedMdatBox(const uint8_t* data, size_t len, std::string& extOut) {
    if (!data || len < 16) return false;
    bool brawOpener = false;
    std::string ext = "mp4";
    size_t pos = 0;

    const uint32_t firstLen = scanRdBe32(data);
    if (firstLen == 8u && std::memcmp(data + 4, "wide", 4) == 0) {
        brawOpener = true;
        ext = "braw";
        pos = 8;
    } else if (firstLen >= 16u && firstLen <= 512u && firstLen <= len &&
               std::memcmp(data + 4, "ftyp", 4) == 0) {
        for (int k = 8; k < 12; ++k) {
            if (data[k] < 0x20 || data[k] > 0x7E) return false;
        }
        if (std::memcmp(data + 8, "qt  ", 4) == 0) ext = "mov";
        else if (std::memcmp(data + 8, "3gp", 3) == 0 || std::memcmp(data + 8, "3g2", 3) == 0) ext = "3gp";
        else if (std::memcmp(data + 8, "M4V ", 4) == 0) ext = "m4v";
        pos = firstLen;
    } else {
        return false;
    }

    for (int box = 0; box < 16 && pos + 8 <= len; ++box) {
        uint64_t boxLen = scanRdBe32(data + pos);
        const uint8_t* type = data + pos + 4;
        uint64_t hdrLen = 8;
        if (boxLen == 1u) {
            if (pos + 16 > len) return false;
            boxLen = scanRdBe64(data + pos + 8);
            hdrLen = 16;
        }
        if (std::memcmp(type, "mdat", 4) == 0) {
            if (boxLen == 0ull) {
                extOut = ext;
                return true;
            }
            return false; // finalized mdat size
        }
        if (brawOpener) return false; // BRAW places mdat immediately after wide
        if (std::memcmp(type, "moov", 4) == 0) return false;
        if (boxLen < hdrLen || boxLen > len - pos) return false;
        pos += static_cast<size_t>(boxLen);
    }
    return false;
}

// Single-pass free-space scan for BOTH standalone moov atoms (whose first child
// is mvhd) AND unfinalized camera recordings ([ftyp]...[mdat size==0]).
// Uses 4 KiB SIMD zero-block skipping and defers moov parsing until candidates exist.
void scanMoovsAndUnfinalizedMdats(DiskReader& reader,
                                  const std::vector<SectorRange>& ranges,
                                  bool alreadyHaveCandidates,
                                  std::set<uint64_t>& knownCandidateStarts,
                                  std::vector<CameraMoovAtom>& moovsOut,
                                  std::vector<FileRecord>& unfinalizedOut,
                                  std::atomic<bool>* isRunning) {
    const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512;
    const uint64_t diskSize = reader.getDiskSize();
    const uint64_t diskSectors = diskSize / ss;
    constexpr uint64_t kChunk = 1ull << 20;
    constexpr size_t kOverlap = 64;
    constexpr uint32_t kMaxMoov = 16u << 20;

    struct RawMoovLoc {
        uint64_t diskOff = 0;
        uint32_t boxLen = 0;
    };
    std::vector<RawMoovLoc> rawMoovs;
    std::set<uint64_t> seenMoovOffs;

    std::vector<uint8_t> buf(kOverlap + static_cast<size_t>(kChunk));
    std::vector<uint8_t> extraProbe;
    for (const auto& range : ranges) {
        if (rawMoovs.size() >= 2048 && unfinalizedOut.size() >= 512) break;
        if (isRunning && !(*isRunning)) break;
        if (range.start >= diskSectors) continue;
        const uint64_t sectorCount = std::min<uint64_t>(range.count, diskSectors - range.start);
        const uint64_t begin = range.start * static_cast<uint64_t>(ss);
        const uint64_t end = std::min<uint64_t>(diskSize, begin + sectorCount * static_cast<uint64_t>(ss));
        uint64_t pos = begin;
        size_t tailLen = 0;
        while (pos < end) {
            if (isRunning && !(*isRunning)) return;
            const uint64_t want64 = std::min<uint64_t>(kChunk, end - pos);
            const uint32_t want = static_cast<uint32_t>(want64);
            const auto rr = reader.readBytes(pos, want, buf.data() + tailLen);
            if (!rr.success || rr.bytesRead == 0) break;
            const size_t curLen = tailLen + static_cast<size_t>(rr.bytesRead);
            const uint64_t base = pos - tailLen;

            for (size_t i = 4; i + 12 <= curLen; ++i) {
                if (i + 4096 <= curLen && simd::isAllZeroBlock(buf.data() + i, 4096)) {
                    i += 4095;
                    continue;
                }
                const uint8_t b = buf[i];
                if (b == 'm' && rawMoovs.size() < 2048 &&
                    std::memcmp(buf.data() + i, "moov", 4) == 0 &&
                    std::memcmp(buf.data() + i + 8, "mvhd", 4) == 0) {
                    const uint32_t boxLen = scanRdBe32(buf.data() + i - 4);
                    if (boxLen >= 96 && boxLen <= kMaxMoov) {
                        const uint64_t boxAbs = (base + i) - 4;
                        if (boxAbs >= begin && boxAbs + boxLen <= diskSize &&
                            seenMoovOffs.insert(boxAbs).second) {
                            rawMoovs.push_back({boxAbs, boxLen});
                        }
                    }
                    continue;
                }
                if ((b == 'f' && std::memcmp(buf.data() + i, "ftyp", 4) == 0) ||
                    (b == 'w' && std::memcmp(buf.data() + i, "wide", 4) == 0)) {
                    if (unfinalizedOut.size() >= 512) continue;
                    const uint32_t firstLen = scanRdBe32(buf.data() + i - 4);
                    if (b == 'f' && (firstLen < 16u || firstLen > 512u)) continue;
                    if (b == 'w' && firstLen != 8u) continue;
                    const uint64_t fileAbs = (base + i) - 4;
                    if (fileAbs < begin || fileAbs >= end) continue;
                    if (knownCandidateStarts.count(fileAbs)) continue;

                    const uint64_t availInRange = end - fileAbs;
                    if (availInRange < 4096) continue;
                    const size_t probeWant = static_cast<size_t>(std::min<uint64_t>(65536ull, availInRange));
                    const uint8_t* probePtr = nullptr;
                    size_t probeLen = 0;
                    if (i - 4 + probeWant <= curLen) {
                        probePtr = buf.data() + (i - 4);
                        probeLen = probeWant;
                    } else {
                        extraProbe.resize(probeWant);
                        const auto pr = reader.readBytes(fileAbs, static_cast<uint32_t>(probeWant), extraProbe.data());
                        if (pr.success && pr.bytesRead >= 16) {
                            probePtr = extraProbe.data();
                            probeLen = pr.bytesRead;
                        }
                    }
                    std::string ext;
                    if (probePtr && hasUnfinalizedMdatBox(probePtr, probeLen, ext)) {
                        knownCandidateStarts.insert(fileAbs);
                        FileRecord cand;
                        cand.id = 0;
                        cand.startSector = fileAbs / ss;
                        cand.startByteOffset = fileAbs % ss;
                        cand.sizeBytes = std::min<uint64_t>(availInRange, 4ull << 30);
                        cand.endSector = (fileAbs + cand.sizeBytes + ss - 1) / ss;
                        cand.extension = ext;
                        cand.name = "unfinalized_" + std::to_string(cand.startSector) + "." + ext;
                        cand.path = "/recovered_raw/" + cand.name;
                        cand.category = "Video";
                        cand.source = "carver";
                        cand.status = 0;
                        cand.confidence = 65;
                        unfinalizedOut.push_back(std::move(cand));
                    }
                }
            }
            if (curLen > kOverlap) {
                std::memmove(buf.data(), buf.data() + (curLen - kOverlap), kOverlap);
                tailLen = kOverlap;
            } else {
                tailLen = curLen;
            }
            pos += rr.bytesRead;
            if (rr.bytesRead < want) break;
        }
    }

    if (!alreadyHaveCandidates && unfinalizedOut.empty()) return;
    for (const auto& rm : rawMoovs) {
        if (isRunning && !(*isRunning)) break;
        std::vector<uint8_t> moov(rm.boxLen);
        const auto mr = reader.readBytes(rm.diskOff, rm.boxLen, moov.data());
        if (!mr.success || mr.bytesRead != rm.boxLen) continue;
        CameraMoovAtom atom;
        atom.diskOff = rm.diskOff;
        if (!carver::parseMoovSampleIndex(moov.data(), moov.size(), atom.index)) continue;
        moovsOut.push_back(std::move(atom));
    }
}

struct VolumeClusterGeometry {
    uint64_t startSector = 0;
    uint64_t endSector = 0;
    uint32_t clusterBytes = 0;
};

bool exFatClusterBytesFromBoot(const uint8_t* boot, size_t len, uint32_t sectorSize, uint32_t& out) {
    if (len < 512 || std::memcmp(boot + 3, "EXFAT   ", 8) != 0) return false;
    const uint8_t bpsShift = boot[108];
    const uint8_t spcShift = boot[109];
    if (bpsShift < 9 || bpsShift > 16 || spcShift > 25 || bpsShift + spcShift > 25) return false;
    const uint32_t bytesPerSector = 1u << bpsShift;
    if (bytesPerSector != sectorSize) return false;
    const uint64_t bytes = 1ull << (bpsShift + spcShift);
    if (bytes == 0 || bytes > (32u << 20)) return false;
    out = static_cast<uint32_t>(bytes);
    return true;
}

bool fatClusterBytesFromBoot(const uint8_t* boot, size_t len, uint32_t sectorSize, uint32_t& out) {
    if (len < 512) return false;
    const bool fat16 = std::memcmp(boot + 54, "FAT", 3) == 0;
    const bool fat32 = std::memcmp(boot + 82, "FAT", 3) == 0;
    if (!fat16 && !fat32) return false;
    const uint16_t bytesPerSector = scanRdLe16(boot + 11);
    const uint8_t sectorsPerCluster = boot[13];
    if (bytesPerSector != sectorSize || sectorsPerCluster == 0 ||
        (sectorsPerCluster & (sectorsPerCluster - 1)) != 0) return false;
    const uint64_t bytes = static_cast<uint64_t>(bytesPerSector) * sectorsPerCluster;
    if (bytes > (32u << 20)) return false;
    out = static_cast<uint32_t>(bytes);
    return true;
}

bool clusterBytesFromVolumeBoot(DiskReader& reader, uint64_t startSector, uint32_t sectorSize, uint32_t& out) {
    std::vector<uint8_t> boot(sectorSize);
    for (uint64_t bootSector : {startSector, startSector + 12}) { // exFAT backup boot is +12
        const uint64_t at = bootSector * static_cast<uint64_t>(sectorSize);
        const auto rr = reader.readBytes(at, sectorSize, boot.data());
        if (!rr.success || rr.bytesRead < 512) continue;
        if (exFatClusterBytesFromBoot(boot.data(), rr.bytesRead, sectorSize, out)) return true;
        if (fatClusterBytesFromBoot(boot.data(), rr.bytesRead, sectorSize, out)) return true;
    }
    return false;
}

std::vector<VolumeClusterGeometry> collectVolumeClusterGeometries(DiskReader& reader) {
    std::vector<VolumeClusterGeometry> out;
    const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512;
    PartitionScanner scanner(&reader);
    const auto parts = scanner.parseTables();
    for (const auto& p : parts) {
        uint32_t clusterBytes = 0;
        if (!clusterBytesFromVolumeBoot(reader, p.startSector, ss, clusterBytes)) continue;
        VolumeClusterGeometry g;
        g.startSector = p.startSector;
        g.endSector = p.startSector + p.sizeInSectors;
        g.clusterBytes = clusterBytes;
        out.push_back(g);
    }
    if (out.empty()) {
        uint32_t clusterBytes = 0;
        if (clusterBytesFromVolumeBoot(reader, 0, ss, clusterBytes)) {
            out.push_back({0, reader.getDiskSize() / ss, clusterBytes});
        }
    }
    return out;
}

uint32_t clusterSizeForFileStart(const std::vector<VolumeClusterGeometry>& geometries,
                                 uint64_t fileStart, uint32_t sectorSize) {
    const uint64_t sector = fileStart / sectorSize;
    for (const auto& g : geometries) {
        if (sector >= g.startSector && sector < g.endSector) return g.clusterBytes;
    }
    return 0;
}

struct ClusterWalkResult {
    bool complete = false;
    std::vector<uint64_t> physicalIndex; // logical cluster -> physical clusters after fileStart
    std::vector<uint8_t> quality;        // 1 = anchor-validated, 2 = tentative unknown
    size_t anchored = 0;
    size_t unknown = 0;
    size_t foreign = 0;
    size_t evictions = 0;
};

ClusterWalkResult walkCameraClusters(DiskReader& reader,
                                     uint64_t fileStart,
                                     const carver::MoovSampleIndex& index,
                                     const carver::MoovClusterWalker& walker,
                                     uint32_t clusterSize,
                                     uint64_t maxLogicalClusters,
                                     std::atomic<bool>* isRunning) {
    ClusterWalkResult result;
    if (clusterSize == 0 || walker.clusterCount() == 0) return result;
    const uint64_t target = maxLogicalClusters == 0
        ? walker.clusterCount()
        : std::min<uint64_t>(walker.clusterCount(), maxLogicalClusters);
    if (target == 0) return result;
    const uint64_t slack = std::max<uint64_t>(64, target);
    const uint64_t physicalLimit = target + slack;
    const uint64_t diskSize = reader.getDiskSize();

    for (uint64_t physical = 0;
         result.physicalIndex.size() < target && physical < physicalLimit;
         ++physical) {
        if (isRunning && !(*isRunning)) return result;
        const uint64_t logical = result.physicalIndex.size();
        const uint64_t logicalBytesLeft = index.mediaEnd - logical * static_cast<uint64_t>(clusterSize);
        const uint32_t minNeed = static_cast<uint32_t>(std::min<uint64_t>(clusterSize, logicalBytesLeft));
        if (fileStart > diskSize || physical > (UINT64_MAX - fileStart) / clusterSize) break;
        const uint64_t diskOff = fileStart + physical * static_cast<uint64_t>(clusterSize);
        if (diskOff >= diskSize) break;
        // Read full physical cluster (clamped to disk end) so shiftedLogical eviction checks stay complete.
        const uint32_t readWant = static_cast<uint32_t>(std::min<uint64_t>(clusterSize, diskSize - diskOff));
        std::vector<uint8_t> buf(readWant);
        const auto rr = reader.readBytes(diskOff, readWant, buf.data());
        if (!rr.success || rr.bytesRead < std::min<uint32_t>(minNeed, 512u)) break;
        buf.resize(rr.bytesRead);

        // JPEG/photo-preview bursts are documented between camera video runs.
        if (buf.size() >= 3 && buf[0] == 0xFF && buf[1] == 0xD8 && buf[2] == 0xFF) {
            ++result.foreign;
            continue;
        }
        const auto validation = walker.check(logical, buf.data(), buf.size());
        if (validation == carver::MoovClusterValidation::Bad && physical == 0) {
            return result; // fileStart is fixed evidence; never resynchronize it forward
        }
        if (validation == carver::MoovClusterValidation::Ok) {
            result.physicalIndex.push_back(physical);
            result.quality.push_back(1);
            continue;
        }
        if (validation == carver::MoovClusterValidation::Unknown) {
            result.physicalIndex.push_back(physical);
            result.quality.push_back(2);
            continue;
        }

        size_t trailingUnknown = 0;
        for (auto it = result.quality.rbegin(); it != result.quality.rend() && *it == 2; ++it) ++trailingUnknown;
        bool evicted = false;
        if (trailingUnknown > 0 && !result.physicalIndex.empty()) {
            const uint64_t shiftedLogical = result.physicalIndex.size() - 1;
            if (walker.check(shiftedLogical, buf.data(), buf.size()) == carver::MoovClusterValidation::Ok) {
                const size_t evictAt = result.physicalIndex.size() - trailingUnknown;
                result.physicalIndex.erase(result.physicalIndex.begin() + static_cast<std::ptrdiff_t>(evictAt));
                result.quality.erase(result.quality.begin() + static_cast<std::ptrdiff_t>(evictAt));
                result.physicalIndex.push_back(physical);
                result.quality.push_back(1);
                ++result.evictions;
                evicted = true;
            }
        }
        if (!evicted) ++result.foreign;
    }

    result.complete = result.physicalIndex.size() == target;
    for (uint8_t q : result.quality) {
        if (q == 1) ++result.anchored;
        else if (q == 2) ++result.unknown;
    }
    return result;
}

bool betterClusterProbe(const ClusterWalkResult& a, const ClusterWalkResult& b) {
    if (a.anchored != b.anchored) return a.anchored > b.anchored;
    if (a.evictions != b.evictions) return a.evictions < b.evictions;
    if (a.foreign != b.foreign) return a.foreign < b.foreign;
    return a.physicalIndex.size() > b.physicalIndex.size();
}

std::vector<DiskByteChunk> chunksFromClusterMap(uint64_t fileStart,
                                                const carver::MoovSampleIndex& index,
                                                const ClusterWalkResult& walk,
                                                uint32_t clusterSize,
                                                uint64_t payloadOff) {
    std::vector<DiskByteChunk> chunks;
    for (size_t logical = 0; logical < walk.physicalIndex.size(); ++logical) {
        const uint64_t logicalStart = static_cast<uint64_t>(logical) * clusterSize;
        const uint64_t logicalEnd = std::min<uint64_t>(logicalStart + clusterSize, index.mediaEnd);
        const uint64_t start = std::max<uint64_t>(logicalStart, payloadOff);
        if (start >= logicalEnd) continue;
        const uint64_t len64 = logicalEnd - start;
        if (len64 == 0 || len64 > UINT32_MAX) continue;
        DiskByteChunk c;
        c.diskOff = fileStart + walk.physicalIndex[logical] * static_cast<uint64_t>(clusterSize) +
                    (start - logicalStart);
        c.len = static_cast<uint32_t>(len64);
        if (!chunks.empty() && chunks.back().diskOff + chunks.back().len == c.diskOff &&
            static_cast<uint64_t>(chunks.back().len) + c.len <= (64ull << 20)) {
            chunks.back().len += c.len;
        } else {
            chunks.push_back(c);
        }
    }
    return chunks;
}

carver::ReconstructionOutcome tryMoovGuidedDeinterleave(
        DiskReader& reader,
        uint64_t fileStart,
        uint64_t payloadOff,
        const std::vector<CameraMoovAtom>& moovs,
        const std::vector<VolumeClusterGeometry>& geometries,
        std::atomic<bool>* isRunning) {
    carver::ReconstructionOutcome none;
    if (moovs.empty()) return none;
    const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512;
    const uint32_t detected = clusterSizeForFileStart(geometries, fileStart, ss);
    std::vector<uint32_t> clusterSizes;
    if (detected != 0) {
        clusterSizes.push_back(detected);
    } else {
        clusterSizes.push_back(128u * 1024u);
        clusterSizes.push_back(32u * 1024u);
    }

    const CameraMoovAtom* bestMoov = nullptr;
    uint32_t bestClusterSize = 0;
    ClusterWalkResult bestProbe;
    for (const auto& moov : moovs) {
        if (moov.index.mediaEnd <= payloadOff) continue;
        for (uint32_t clusterSize : clusterSizes) {
            if (isRunning && !(*isRunning)) return none;
            carver::MoovClusterWalker walker(moov.index, clusterSize);
            if (walker.clusterCount() == 0) continue;
            auto probe = walkCameraClusters(reader, fileStart, moov.index, walker,
                                            clusterSize, 24, isRunning);
            if (!probe.complete || probe.anchored == 0) continue;
            if (!bestMoov || betterClusterProbe(probe, bestProbe)) {
                bestMoov = &moov;
                bestClusterSize = clusterSize;
                bestProbe = std::move(probe);
            }
        }
    }
    if (!bestMoov) return none;

    carver::MoovClusterWalker walker(bestMoov->index, bestClusterSize);
    auto full = walkCameraClusters(reader, fileStart, bestMoov->index, walker,
                                   bestClusterSize, 0, isRunning);
    if (!full.complete || full.anchored == 0) return none;
    if (walker.clusterCount() > 2 && full.anchored < 2) return none;

    auto outcome = carver::analyzeMoovSampleIndex(bestMoov->index, payloadOff);
    if (!outcome.ok) return none;
    const auto chunks = chunksFromClusterMap(fileStart, bestMoov->index, full, bestClusterSize, payloadOff);
    uint64_t covered = 0;
    for (const auto& c : chunks) covered += c.len;
    if (covered != bestMoov->index.mediaEnd - payloadOff) return none;
    appendChunksJson(outcome.paramsJson, chunks);
    return outcome;
}

struct HarvestedDonor {
    carver::CodecProfile profile;
    bool isProxy = false;
    uint64_t fileSize = 0;
    uint64_t startSector = 0;

    uint64_t pixels() const {
        return static_cast<uint64_t>(profile.width) * static_cast<uint64_t>(profile.height);
    }
};

// Select the best matching reference donor profile for a candidate video.
// Filters out .lrv/.lrf/.thm proxy donors whenever a non-proxy main clip exists
// for that codec, and ranks main donors by highest resolution (preventing
// low-res proxy poisoning even when raw carving lost the .lrv extension).
const carver::CodecProfile* selectBestDonor(const std::vector<HarvestedDonor>& donors,
                                            carver::CodecProfile::Codec codec,
                                            const FileRecord& cand) {
    const bool candProxy = isProxyVideoRecord(cand);
    bool hasMain = false;
    for (const auto& d : donors) {
        if (d.profile.codec == codec && !d.isProxy) {
            hasMain = true;
            break;
        }
    }

    const HarvestedDonor* best = nullptr;
    for (const auto& d : donors) {
        if (d.profile.codec != codec) continue;
        if (!candProxy && hasMain && d.isProxy) continue;
        if (!best) {
            best = &d;
            continue;
        }
        if (candProxy) {
            // Proxy candidate prefers explicit proxy donor, then lower resolution.
            if (d.isProxy != best->isProxy) {
                if (d.isProxy) best = &d;
                continue;
            }
            if (d.pixels() != best->pixels()) {
                if (d.pixels() < best->pixels()) best = &d;
                continue;
            }
        } else {
            // Main clip candidate prefers non-proxy and higher resolution.
            if (d.isProxy != best->isProxy) {
                if (!d.isProxy) best = &d;
                continue;
            }
            if (d.pixels() != best->pixels()) {
                if (d.pixels() > best->pixels()) best = &d;
                continue;
            }
        }
        // Tie-breaker: closest file size to candidate (or larger donor when tied).
        const uint64_t diffD = d.fileSize >= cand.sizeBytes ? (d.fileSize - cand.sizeBytes)
                                                            : (cand.sizeBytes - d.fileSize);
        const uint64_t diffB = best->fileSize >= cand.sizeBytes ? (best->fileSize - cand.sizeBytes)
                                                                : (cand.sizeBytes - best->fileSize);
        if (diffD < diffB || (diffD == diffB && d.fileSize > best->fileSize)) {
            best = &d;
        }
    }
    return best ? &best->profile : nullptr;
}

struct VideoObservationCollector {
    std::vector<FileRecord> candidates;
    std::vector<FileRecord> mainRefs;
    std::vector<FileRecord> proxyRefs;

    void observe(const FileRecord& fr) {
        if (candidates.size() < 2048 && isVideoCarveCandidate(fr)) {
            candidates.push_back(fr);
            return;
        }
        std::string ext = fr.extension;
        for (char& c : ext) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        const bool isMainExt = (ext == "mp4" || ext == "mov" || ext == "m4v" ||
                                ext == "braw" || ext == "insv" || ext == "3gp");
        const bool isProxyExt = (ext == "lrv" || ext == "lrf" || ext == "thm");
        if (!isMainExt && !isProxyExt) return;
        // Keep intact siblings (>= 256 KiB) as donor refs; also keep smaller
        // FS video records (>= 64 KiB) so unfinalized moov-less FS clips can
        // be promoted during reconstruction.
        if (fr.sizeBytes < 64 * 1024) return;
        if (isProxyExt || isProxyVideoRecord(fr)) {
            if (proxyRefs.size() < 64) proxyRefs.push_back(fr);
        } else {
            if (mainRefs.size() < 256) mainRefs.push_back(fr);
        }
    }

    std::vector<FileRecord> mergedRefs() const {
        std::vector<FileRecord> out;
        out.reserve(mainRefs.size() + proxyRefs.size());
        out.insert(out.end(), mainRefs.begin(), mainRefs.end());
        out.insert(out.end(), proxyRefs.begin(), proxyRefs.end());
        return out;
    }
};

void runVideoReconstructionPass(DiskReader& reader,
                                const std::vector<FileRecord>& candidates,
                                const std::vector<FileRecord>& refCandidates,
                                const FileSystemParser::FileRecordCallback& emit,
                                std::atomic<bool>* isRunning,
                                const std::vector<SectorRange>* unalloc = nullptr) {
    using namespace byteback::carver;
    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512;
    constexpr uint64_t kHeadBufCap = 16ull << 20;
    constexpr uint64_t kStreamAnalyzeCap = 4ull << 30;

    std::vector<SectorRange> wholeDiskMoovRange;
    const std::vector<SectorRange>* moovRanges = unalloc;
    if (!moovRanges || moovRanges->empty()) {
        wholeDiskMoovRange.push_back({0, reader.getDiskSize() / sectorSize});
        moovRanges = &wholeDiskMoovRange;
    }
    const uint64_t totalRangeBytes = totalSectorCount(*moovRanges) * static_cast<uint64_t>(sectorSize);

    // Avoid a second multi-TB scan pass on huge drives that have zero video
    // records or carve hits. Any volume with video hits, intact siblings, or
    // <= 4 GiB scan span always runs unfinalized mdat(size==0) discovery.
    if (candidates.empty() && refCandidates.empty() && totalRangeBytes > (4ull << 30)) {
        return;
    }

    std::vector<FileRecord> workingCandidates = candidates;
    std::set<uint64_t> knownCandidateStarts;
    for (const auto& c : workingCandidates) {
        knownCandidateStarts.insert(c.startSector * static_cast<uint64_t>(sectorSize) + c.startByteOffset);
    }

    // Reference profile harvest: collect ALL valid intact MP4/MOV/LRV donor
    // profiles instead of stopping at the first match so a low-res .LRV proxy
    // never poisons 4K main clips. Also promote moov-less / mdat(size==0)
    // filesystem video records into workingCandidates.
    std::vector<HarvestedDonor> donors;
    for (const auto& rc : refCandidates) {
        if (isRunning && !(*isRunning)) break;
        const uint64_t rcStart = rc.startSector * static_cast<uint64_t>(sectorSize) + rc.startByteOffset;
        constexpr uint32_t kProbe = 384 * 1024;
        CodecProfile p;
        bool got = false;
        std::vector<uint8_t> headProbe;
        {
            const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(kProbe, rc.sizeBytes));
            if (want > 4096) {
                headProbe.resize(want);
                const auto r = reader.readBytes(rcStart, want, headProbe.data());
                if (r.success && r.bytesRead > 4096) {
                    headProbe.resize(r.bytesRead);
                    got = harvestReferenceProfile(headProbe.data(), headProbe.size(), p);
                } else {
                    headProbe.clear();
                }
            }
        }
        if (!got && rc.sizeBytes > kProbe) {
            // Regular moov lives at the file tail; probe the last 384 KiB.
            const uint64_t tailStart = rcStart + rc.sizeBytes - kProbe;
            std::vector<uint8_t> probe(kProbe);
            const auto r = reader.readBytes(tailStart, kProbe, probe.data());
            if (r.success && r.bytesRead > 4096) {
                got = harvestReferenceProfile(probe.data(), r.bytesRead, p);
            }
        }
        if (got) {
            const bool proxy = isProxyVideoRecord(rc);
            bool merged = false;
            for (auto& existing : donors) {
                if (existing.profile.codec == p.codec &&
                    existing.profile.width == p.width &&
                    existing.profile.height == p.height &&
                    existing.profile.spsPps == p.spsPps) {
                    if (!proxy) existing.isProxy = false;
                    if (rc.sizeBytes > existing.fileSize) existing.fileSize = rc.sizeBytes;
                    merged = true;
                    break;
                }
            }
            if (!merged) {
                donors.push_back({std::move(p), proxy, rc.sizeBytes, rc.startSector});
            }
        } else if (!headProbe.empty() && workingCandidates.size() < 2048 &&
                   !knownCandidateStarts.count(rcStart)) {
            std::string unfinExt;
            uint64_t mOff = 0, mLen = 0;
            if (hasUnfinalizedMdatBox(headProbe.data(), headProbe.size(), unfinExt) ||
                locateMdatPayload(headProbe.data(), headProbe.size(), mOff, mLen)) {
                knownCandidateStarts.insert(rcStart);
                workingCandidates.push_back(rc);
            }
        }
    }

    std::vector<CameraMoovAtom> standaloneMoovs;
    std::vector<FileRecord> unfinalizedCandidates;
    scanMoovsAndUnfinalizedMdats(reader, *moovRanges, !workingCandidates.empty(),
                                 knownCandidateStarts, standaloneMoovs,
                                 unfinalizedCandidates, isRunning);
    for (auto& uc : unfinalizedCandidates) {
        if (workingCandidates.size() >= 2048) break;
        workingCandidates.push_back(std::move(uc));
    }
    if (workingCandidates.empty()) return;

    const auto clusterGeometries = collectVolumeClusterGeometries(reader);
    int emitted = 0;

    for (const auto& cand : workingCandidates) {
        if (isRunning && !(*isRunning)) break;
        if (emitted >= 512) break;
        const uint64_t fileStart = cand.startSector * static_cast<uint64_t>(sectorSize) + cand.startByteOffset;
        const uint64_t readLen = std::min<uint64_t>(cand.sizeBytes, kHeadBufCap);
        if (readLen < 4096) continue;
        std::vector<uint8_t> buf(static_cast<size_t>(readLen));
        const auto res = reader.readBytes(fileStart, static_cast<uint32_t>(buf.size()), buf.data());
        if (!res.success || res.bytesRead < 4096) continue;
        buf.resize(res.bytesRead);

        uint64_t mdatOff = 0, mdatLen = 0;
        if (!locateMdatPayload(buf.data(), buf.size(), mdatOff, mdatLen)) continue;
        const uint64_t fullMdatLen = (cand.sizeBytes > mdatOff)
            ? std::min<uint64_t>(cand.sizeBytes - mdatOff, kStreamAnalyzeCap) : mdatLen;
        const uint32_t volCluster = clusterSizeForFileStart(clusterGeometries, fileStart, sectorSize);

        const CodecProfile* refAvc = selectBestDonor(donors, CodecProfile::Avc, cand);
        const CodecProfile* refHevc = selectBestDonor(donors, CodecProfile::Hevc, cand);

        // Exact sample-table evidence wins over stream-shape heuristics. The
        // moov-guided path also emits the logical->physical chunk map needed
        // for cluster-interleaved GoPro/DJI media.
        auto outcome = tryMoovGuidedDeinterleave(reader, fileStart, mdatOff,
                                                 standaloneMoovs, clusterGeometries, isRunning);
        if (!outcome.ok) {
            if (fullMdatLen > buf.size() - mdatOff) {
                auto streamRead = [&](uint64_t relOff, uint8_t* dst, size_t want) -> size_t {
                    if (isRunning && !(*isRunning)) return 0;
                    const auto rr = reader.readBytes(fileStart + mdatOff + relOff,
                                                     static_cast<uint32_t>(want), dst);
                    return rr.success ? rr.bytesRead : 0u;
                };
                outcome = carver::analyzeVideoMdatStreaming(fullMdatLen, false, refAvc, streamRead);
                if (!outcome.ok) {
                    outcome = carver::analyzeVideoMdatStreaming(fullMdatLen, true, refHevc, streamRead);
                }
            }
            if (!outcome.ok) {
                outcome = carver::analyzeAvcMdatPayload(buf.data() + mdatOff, static_cast<size_t>(mdatLen), refAvc);
            }
            if (!outcome.ok) {
                outcome = carver::analyzeHevcMdatPayload(buf.data() + mdatOff, static_cast<size_t>(mdatLen), refHevc);
            }
            if (!outcome.ok) {
                outcome = carver::analyzeProResMdatPayload(buf.data() + mdatOff, static_cast<size_t>(mdatLen), nullptr);
            }
            if (!outcome.ok) {
                outcome = carver::analyzeMjpegMdatPayload(buf.data() + mdatOff, static_cast<size_t>(mdatLen), nullptr);
            }
            // Fragmented recordings: when the stream is cut mid-frame the tail
            // lives in later clusters. Chain wins when it finds more frames.
            {
                const uint64_t streamAbsOff = fileStart + mdatOff;
                bool hevcStream = outcome.paramsJson.find("\"codec\":\"hevc\"") != std::string::npos;
                if (!outcome.ok) {
                    const auto wA = carver::walkAvcStream(buf.data() + mdatOff, static_cast<size_t>(mdatLen));
                    const auto wH = carver::walkHevcStream(buf.data() + mdatOff, static_cast<size_t>(mdatLen));
                    hevcStream = wH.frames.size() > wA.frames.size();
                }
                auto chained = tryFragmentedAvcChain(reader, streamAbsOff,
                                                     buf.data() + mdatOff, static_cast<size_t>(mdatLen),
                                                     isRunning, hevcStream,
                                                     hevcStream ? refHevc : refAvc, unalloc, volCluster);
                if (chained.ok && chained.frameCount > outcome.frameCount) {
                    outcome = std::move(chained);
                }
            }
        }
        if (!outcome.ok) continue;

        // Persist the absolute source position with the parameters so recovery
        // can re-read frame bytes: frame_abs = srcByteOff + mdatPayloadOff + frame.off
        std::string json = outcome.paramsJson;
        if (!json.empty() && json.back() == '}') {
            json.pop_back();
            json += ",\"srcByteOff\":" + std::to_string(fileStart);
            json += ",\"mdatPayloadOff\":" + std::to_string(mdatOff) + "}";
        }

        FileRecord fr;
        fr.id = 0;
        const bool isProRes = (json.find("\"codec\":\"prores\"") != std::string::npos);
        const std::string ext = isProRes ? "mov" : "mp4";
        fr.name = "reconstructed_video_" + std::to_string(cand.startSector) + "." + ext;
        fr.extension = ext;
        fr.path = "/recovered_raw/" + fr.name;
        fr.category = "Video";
        fr.source = "video_reconstructed";
        fr.startSector = cand.startSector;
        fr.startByteOffset = cand.startByteOffset;
        fr.endSector = cand.endSector;
        fr.status = cand.status;
        // packed frames + synthesized moov overhead (stsz/co64 grow per frame)
        fr.sizeBytes = outcome.packedVideoBytes + 4096 + 36ull * outcome.frameCount;
        fr.confidence = std::min(85, 55 + outcome.keyframes * 5);
        fr.reconstructed = true;
        fr.reconstructJson = std::move(json);
        emit(fr);
        ++emitted;
    }
}
void tagRaidScanSource(FileRecord& fr, const DiskReader& reader) {
    if (!reader.hasRaidBackend()) return;
    if (fr.source.empty()) return;
    if (fr.source == "vss_snapshot" || fr.source == "vss_unbound" || fr.source == "vss_bind" ||
        fr.source == "bitlocker_detect" || fr.source == "bitlocker_fve" ||
        fr.source == "luks_detect") return;
    // Honesty sentinels must keep their source so LIKE filters still match.
    if (fr.source.size() >= 7 && fr.source.compare(fr.source.size() - 7, 7, "_unread") == 0) return;
    if (fr.source.rfind("raid_", 0) == 0) return;
    // Carve rows keep their source: recovery, dedup and the carved counts key
    // on the carve family (single definition lives in DedupIndex).
    if (DedupIndex::isCarveFamilySource(fr.source)) return;
    fr.source = "raid_" + fr.source;
}

bool looksLikeBitLocker(const uint8_t* boot, size_t n) {
    // OEM name at offset 3 is "-FVE-FS-" (8 bytes). Older code matched a
    // 10-byte fake "-FVEF-SYS-" that never appears on real BitLocker volumes.
    return n >= 11 && std::memcmp(boot + 3, "-FVE-FS-", 8) == 0;
}

void emitBitLockerFromBoot(DiskReader& reader, const uint8_t* boot, size_t bootLen,
                           uint64_t volumeOffsetBytes, uint64_t startSector,
                           const FileSystemParser::FileRecordCallback& onFileFound) {
    BitLockerFveInfo info;
    parseBitLockerFve(boot, bootLen, nullptr, 0, info);
    if (info.metadataOffset > 0) {
        std::vector<uint8_t> meta(256, 0);
        uint64_t metaOff = volumeOffsetBytes + info.metadataOffset;
        if (reader.readSectors(metaOff, static_cast<uint32_t>(meta.size()), meta.data()).success) {
            parseBitLockerFve(boot, bootLen, meta.data(), meta.size(), info);
        }
    }
    emitBitLockerRecord(info, startSector, onFileFound);
}

void runQuickScan(DiskReader& reader,
                  FileSystemParser::FileRecordCallback onFileFound,
                  ProgressCallback onProgress,
                  std::atomic<bool>* isRunning,
                  std::vector<uint64_t>* badSectorOut,
                  bool ntfsCarveOrphans,
                  ScanBounds bounds) {
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    uint64_t diskSectors = reader.getDiskSize() / sectorSize;
    uint64_t totalSectors = diskSectors;
    if (bounds.active()) totalSectors = bounds.sizeInSectors;

    storePhaseName("metadata");
    MonotonicMeter meter;
    uint64_t workUnits = 0;
    const uint64_t progressTotal = totalSectors > 0 ? totalSectors : 1;

    auto emitProgress = [&](uint64_t done, uint64_t estimated) {
        uint64_t mapped = mapWorkToBudget(done, estimated, progressTotal);
        if (done > 0 && mapped == 0) mapped = 1;
        storePhaseProgress(mapped, progressTotal);
        onProgress(meter.tick(mapped), progressTotal);
    };

    uint64_t lastSyncedBadReads = 0;
    auto callbackWrapper = [&](const FileRecord& fr) {
        if (isRunning && !(*isRunning)) return;
        FileRecord out = fr;
        tagRaidScanSource(out, reader);
        const bool progressOnly = out.id == -1 && out.name.empty();
        if (progressOnly) {
            if (out.sizeBytes > 0) {
                emitProgress(out.startSector, out.sizeBytes);
            } else {
                ++workUnits;
                emitProgress(workUnits, std::max<uint64_t>(workUnits, 64));
            }
        } else {
            if (!out.name.empty() || out.id != -1) onFileFound(out);
            ++workUnits;
            emitProgress(workUnits, std::max<uint64_t>(workUnits, 64));
        }
        syncBadSectors(reader, badSectorOut, &lastSyncedBadReads);
    };

    bool bitlockerVolume = false;
    if (!bounds.active() && !reader.hasXtsFvek()) {
        std::vector<uint8_t> boot(sectorSize);
        if (reader.readSectors(0, sectorSize, boot.data()).success &&
            looksLikeBitLocker(boot.data(), boot.size())) {
            emitBitLockerFromBoot(reader, boot.data(), boot.size(), 0, 0, onFileFound);
            bitlockerVolume = true;
        }
    }

    PartitionScanner partScanner(&reader);
    std::vector<PartitionInfo> partitions = partScanner.parseTables();

    bool anyFsScanned = false;
    bool emittedProbeUnread = false;
    auto emitProbeUnreadOnce = [&]() {
        if (emittedProbeUnread) return;
        emittedProbeUnread = true;
        emitProbeUnread(callbackWrapper);
    };
    if (partScanner.tableUnread()) emitProbeUnreadOnce();

    std::function<void(const PartitionInfo&)> scanPartition;
    auto emitLuksDetect = [&](uint64_t offsetBytes) {
        FileRecord fr;
        fr.name = "[LUKS] Birim sifreli - parola gerekli";
        fr.path = "/";
        fr.startSector = offsetBytes / (sectorSize ? sectorSize : 512);
        fr.status = 2;
        fr.confidence = 90;
        fr.source = "luks_detect";
        fr.category = "Unknown";
        callbackWrapper(fr);
        anyFsScanned = true;
    };
    auto emitSpacesDetect = [&](uint64_t offsetBytes) {
        FileRecord fr;
        fr.name = "[Storage Spaces] havuz metadata";
        fr.path = "/";
        fr.startSector = offsetBytes / (sectorSize ? sectorSize : 512);
        fr.status = 2;
        fr.confidence = 80;
        fr.source = "spaces_detect";
        fr.category = "Unknown";
        callbackWrapper(fr);
        anyFsScanned = true;
    };
    auto scanLuksPayloadIfUnlocked = [&](uint64_t volumeOffsetBytes, uint64_t partSizeBytes) {
        if (!reader.hasXtsFvek()) return;
        const uint64_t pay = reader.xtsDecryptFromBytes();
        if (pay <= volumeOffsetBytes || (sectorSize != 0 && pay % sectorSize != 0)) return;
        PartitionInfo inner;
        inner.startSector = pay / sectorSize;
        uint64_t payloadBytes = 0;
        if (partSizeBytes > 0 && volumeOffsetBytes + partSizeBytes > pay)
            payloadBytes = volumeOffsetBytes + partSizeBytes - pay;
        else if (reader.getDiskSize() > pay)
            payloadBytes = reader.getDiskSize() - pay;
        inner.sizeInSectors = payloadBytes / sectorSize;
        if (inner.sizeInSectors == 0) return;
        scanPartition(inner);
    };
    std::vector<uint64_t> lvmPvOffs;
    auto scanLvmPv = [&](uint64_t pvOff) {
        lvmPvOffs.push_back(pvOff);
        std::vector<Lvm2LinearLv> lvs;
        if (!listLvm2LinearLvs(reader, pvOff, lvs)) {
            anyFsScanned = true;
            return;
        }
        for (const auto& lv : lvs) {
            if (lv.raid5 || lv.raid6 || lv.raid10 || lv.mirror || lv.stripeCount > 1) continue;
            if (lv.dataStartBytes < 512 || lv.sizeBytes < 512) continue;
            PartitionInfo syn;
            syn.startSector = (pvOff + lv.dataStartBytes) / sectorSize;
            syn.sizeInSectors = lv.sizeBytes / sectorSize;
            if (syn.sizeInSectors == 0) continue;
            scanPartition(syn);
        }
        anyFsScanned = true;
    };
    auto scanStripedLvm = [&]() {
        if (lvmPvOffs.size() < 2) return;
        std::vector<Lvm2LinearLv> lvs;
        bool got = false;
        for (uint64_t off : lvmPvOffs) {
            if (listLvm2LinearLvs(reader, off, lvs)) {
                got = true;
                break;
            }
        }
        if (!got) return;
        for (const auto& lv : lvs) {
            if (!lv.raid5 && !lv.raid6 && !lv.raid10 && !lv.mirror && lv.stripeCount < 2) continue;
            auto raid = assembleLvmStripedLv(reader, lvmPvOffs, lv);
            if (!raid) continue;
            DiskReader lvR;
            lvR.setRaidBackend(raid);
            const VolumeFsKind kind = probeVolumeAt(lvR, 0, sectorSize);
            if (kind == VolumeFsKind::Fat || kind == VolumeFsKind::ExFat) {
                FATParser fat;
                if (fat.scan(lvR, callbackWrapper, isRunning)) anyFsScanned = true;
            } else if (kind == VolumeFsKind::Ntfs) {
                NTFSParser ntfs;
                if (ntfs.scanAt(lvR, callbackWrapper, isRunning, 0, raid->capacity(), ntfsCarveOrphans))
                    anyFsScanned = true;
            } else if (kind == VolumeFsKind::Ext4) {
                Ext4Parser ext4;
                if (ext4.scanAt(lvR, callbackWrapper, isRunning, 0)) anyFsScanned = true;
            }
        }
    };

    scanPartition = [&](const PartitionInfo& part) {
        if (isRunning && !(*isRunning)) return;
        if (part.sizeInSectors == 0) return;

        uint64_t offsetBytes = part.startSector * sectorSize;
        uint64_t partSizeBytes = part.sizeInSectors * sectorSize;

        if (!reader.hasXtsFvek()) {
            std::vector<uint8_t> boot(sectorSize);
            if (reader.readSectors(offsetBytes, sectorSize, boot.data()).success &&
                looksLikeBitLocker(boot.data(), boot.size())) {
                emitBitLockerFromBoot(reader, boot.data(), boot.size(), offsetBytes, part.startSector, onFileFound);
                return;
            }
        }

        VolumeFsKind kind = probeVolumeAt(reader, offsetBytes, sectorSize);

        switch (kind) {
            case VolumeFsKind::Ntfs: {
                NTFSParser ntfs;
                if (ntfs.scanAt(reader, callbackWrapper, isRunning, offsetBytes, partSizeBytes,
                                ntfsCarveOrphans)) {
                    anyFsScanned = true;
                }
                break;
            }
            case VolumeFsKind::ExFat:
            case VolumeFsKind::Fat: {
                FATParser fat;
                if (fat.scanAt(reader, callbackWrapper, isRunning, offsetBytes)) {
                    anyFsScanned = true;
                }
                break;
            }
            case VolumeFsKind::Ext4: {
                Ext4Parser ext4;
                if (ext4.scanAt(reader, callbackWrapper, isRunning, offsetBytes)) {
                    anyFsScanned = true;
                }
                break;
            }
            case VolumeFsKind::Apfs: {
                APFSParser apfs;
                if (apfs.scanAt(reader, callbackWrapper, isRunning, offsetBytes, partSizeBytes)) {
                    anyFsScanned = true;
                }
                break;
            }
            case VolumeFsKind::Hfs: {
                HFSParser hfs;
                if (hfs.scanAt(reader, callbackWrapper, isRunning, offsetBytes, partSizeBytes)) {
                    anyFsScanned = true;
                }
                break;
            }
            case VolumeFsKind::Refs: {
                RefsParser refs;
                if (refs.scanAt(reader, callbackWrapper, isRunning, offsetBytes, partSizeBytes)) {
                    anyFsScanned = true;
                }
                break;
            }
            case VolumeFsKind::Xfs: {
                XfsParser xfs;
                if (xfs.open(reader, offsetBytes)) {
                    anyFsScanned = xfs.walkTree([&](const std::string& path, uint64_t inodeNo,
                                                    uint64_t sizeBytes, bool isDirectory,
                                                    const std::vector<std::pair<uint64_t, uint64_t>>& runs,
                                                    int confidence, int64_t modifiedAt) {
                        emitXfsRecord(path, inodeNo, sizeBytes, isDirectory, runs, offsetBytes,
                                      sectorSize, callbackWrapper, confidence, modifiedAt);
                    });
                }
                break;
            }
            case VolumeFsKind::Vmfs: {
                VmfsParser vmfs;
                if (vmfs.open(reader, offsetBytes)) {
                    anyFsScanned = vmfs.walkTree([&](const std::string& path, uint64_t fdId,
                                                     uint64_t sizeBytes, bool isDirectory,
                                                     const std::vector<std::pair<uint64_t, uint64_t>>& runs,
                                                     int confidence, int64_t modifiedAt) {
                        emitVmfsRecord(path, fdId, sizeBytes, isDirectory, runs, offsetBytes,
                                       sectorSize, callbackWrapper, confidence, modifiedAt);
                    });
                }
                break;
            }
            case VolumeFsKind::Btrfs: {
                BtrfsParser btrfs;
                if (btrfs.scanAuto(reader, callbackWrapper, isRunning, offsetBytes, partSizeBytes))
                    anyFsScanned = true;
                break;
            }
            case VolumeFsKind::Zfs: {
                if (zfs::scanZfsAt(reader, callbackWrapper, isRunning, offsetBytes, partSizeBytes))
                    anyFsScanned = true;
                break;
            }
            case VolumeFsKind::Ufs: {
                if (ufs::scanUfsAt(reader, callbackWrapper, isRunning, offsetBytes, partSizeBytes))
                    anyFsScanned = true;
                break;
            }
            case VolumeFsKind::F2fs: {
                if (f2fs::scanF2fsAt(reader, callbackWrapper, isRunning, offsetBytes, partSizeBytes))
                    anyFsScanned = true;
                break;
            }
            case VolumeFsKind::Iso9660: {
                Iso9660Parser iso;
                if (iso.scanAt(reader, callbackWrapper, isRunning, offsetBytes)) anyFsScanned = true;
                break;
            }
            case VolumeFsKind::Udf: {
                UdfParser udf;
                if (udf.scanAt(reader, callbackWrapper, isRunning, offsetBytes)) anyFsScanned = true;
                break;
            }
            case VolumeFsKind::Unread:
                emitProbeUnreadOnce();
                break;
            case VolumeFsKind::Lvm:
                scanLvmPv(offsetBytes);
                break;
            case VolumeFsKind::Luks:
                emitLuksDetect(offsetBytes);
                scanLuksPayloadIfUnlocked(offsetBytes, partSizeBytes);
                break;
            case VolumeFsKind::Spaces:
                emitSpacesDetect(offsetBytes);
                break;
            default:
                break;
        }
    };

    if (bounds.active()) {
        bool matched = false;
        for (const auto& part : partitions) {
            if (part.startSector != bounds.startSector) continue;
            matched = true;
            PartitionInfo scoped = part;
            if (bounds.sizeInSectors < scoped.sizeInSectors) {
                scoped.sizeInSectors = bounds.sizeInSectors;
            }
            scanPartition(scoped);
            break;
        }
        if (!matched) {
            PartitionInfo synthetic;
            synthetic.startSector = bounds.startSector;
            synthetic.sizeInSectors = bounds.sizeInSectors;
            scanPartition(synthetic);
        }
    } else {
        for (const auto& part : partitions) {
            scanPartition(part);
        }
    }
    {
        LdmPrivhead ph;
        if (readLdmPrivhead(reader, ph) && ph.logicalDiskSize > 0) {
            auto scanLdm = [&](uint64_t start, uint64_t sz) {
                if (sz == 0) return;
                const bool overlap = !bounds.active() ||
                    (start >= bounds.startSector && start < bounds.startSector + bounds.sizeInSectors);
                if (!overlap) return;
                PartitionInfo syn;
                syn.type = "LDM";
                syn.startSector = start;
                syn.sizeInSectors = sz;
                scanPartition(syn);
            };
            std::vector<LdmPrt3> prts;
            if (readLdmPrt3(reader, ph, prts)) {
                auto prtContiguous = [](const std::vector<LdmPrt3>& v) {
                    if (v.size() < 2) return false;
                    for (size_t i = 1; i < v.size(); ++i) {
                        if (v[i].volumeOffset != v[i - 1].volumeOffset + v[i - 1].size) return false;
                    }
                    return true;
                };
                auto scanSpanned = [&](const std::vector<LdmPrt3>& parts) {
                    std::vector<std::shared_ptr<DiskReader>> members;
                    std::vector<uint64_t> offs, lens;
                    members.reserve(parts.size());
                    for (const auto& p : parts) {
                        auto c = reader.clone();
                        if (!c) return false;
                        members.push_back(std::shared_ptr<DiskReader>(std::move(c)));
                        offs.push_back((ph.logicalDiskStart + p.start) * sectorSize);
                        lens.push_back(p.size * sectorSize);
                    }
                    std::shared_ptr<VirtualVolume> raid;
                    try {
                        raid = std::make_shared<VirtualRaid>(
                            RaidLevel::JBOD, std::move(members), 0, 0,
                            raid_layout::Raid5Algorithm::LeftAsymmetric, std::move(offs),
                            std::move(lens));
                    } catch (...) {
                        return false;
                    }
                    DiskReader lvR;
                    lvR.setRaidBackend(raid);
                    auto onSpanned = [&](const FileRecord& fr) {
                        FileRecord out = fr;
                        remapLdmSpannedRecord(out, ph, parts);
                        callbackWrapper(out);
                    };
                    const VolumeFsKind kind = probeVolumeAt(lvR, 0, sectorSize);
                    if (kind == VolumeFsKind::Fat || kind == VolumeFsKind::ExFat) {
                        FATParser fat;
                        if (fat.scan(lvR, onSpanned, isRunning)) anyFsScanned = true;
                    } else if (kind == VolumeFsKind::Ntfs) {
                        NTFSParser ntfs;
                        if (ntfs.scanAt(lvR, onSpanned, isRunning, 0, raid->capacity(), ntfsCarveOrphans))
                            anyFsScanned = true;
                    } else if (kind == VolumeFsKind::Ext4) {
                        Ext4Parser ext4;
                        if (ext4.scanAt(lvR, onSpanned, isRunning, 0)) anyFsScanned = true;
                    } else {
                        return false;
                    }
                    return true;
                };
                std::map<uint64_t, std::vector<LdmPrt3>> groups;
                for (const auto& p : prts) {
                    const uint64_t key = p.parentId != 0 ? p.parentId : (0x100000000ull + p.start);
                    groups[key].push_back(p);
                }
                for (auto& g : groups) {
                    auto& v = g.second;
                    std::sort(v.begin(), v.end(), [](const LdmPrt3& a, const LdmPrt3& b) {
                        return a.volumeOffset < b.volumeOffset;
                    });
                    if (prtContiguous(v) && scanSpanned(v)) continue;
                    for (const auto& p : v) scanLdm(ph.logicalDiskStart + p.start, p.size);
                }
            } else {
                scanLdm(ph.logicalDiskStart, ph.logicalDiskSize);
            }
        }
    }

    scanStripedLvm();

#ifdef _WIN32
    if (!bounds.active()) {
        scanVssSnapshotsBound(reader, callbackWrapper,
            [&](uint64_t current, uint64_t) {
                onProgress(meter.tick(std::min(current, progressTotal)), progressTotal);
            },
            isRunning);
    }
#endif

    if (!anyFsScanned && !bitlockerVolume && !bounds.active()) {
        VolumeFsKind kind0 = probeVolumeAt(reader, 0, sectorSize);
        switch (kind0) {
            case VolumeFsKind::Ntfs: {
                NTFSParser ntfs;
                ntfs.scanAt(reader, callbackWrapper, isRunning, 0, 0, ntfsCarveOrphans);
                break;
            }
            case VolumeFsKind::ExFat:
            case VolumeFsKind::Fat: {
                FATParser fat;
                fat.scan(reader, callbackWrapper, isRunning);
                break;
            }
            case VolumeFsKind::Ext4: {
                Ext4Parser ext4;
                ext4.scan(reader, callbackWrapper, isRunning);
                break;
            }
            case VolumeFsKind::Apfs: {
                APFSParser apfs;
                apfs.scanAt(reader, callbackWrapper, isRunning, 0, 0);
                break;
            }
            case VolumeFsKind::Hfs: {
                HFSParser hfs;
                hfs.scanAt(reader, callbackWrapper, isRunning, 0, 0);
                break;
            }
            case VolumeFsKind::Refs: {
                RefsParser refs;
                refs.scanAt(reader, callbackWrapper, isRunning, 0, 0);
                break;
            }
            case VolumeFsKind::Xfs: {
                XfsParser xfs;
                if (xfs.open(reader, 0)) {
                    xfs.walkTree([&](const std::string& path, uint64_t inodeNo,
                                     uint64_t sizeBytes, bool isDirectory,
                                     const std::vector<std::pair<uint64_t, uint64_t>>& runs,
                                     int confidence, int64_t modifiedAt) {
                        emitXfsRecord(path, inodeNo, sizeBytes, isDirectory, runs, 0, sectorSize,
                                      callbackWrapper, confidence, modifiedAt);
                    });
                }
                break;
            }
            case VolumeFsKind::Vmfs: {
                VmfsParser vmfs;
                if (vmfs.open(reader, 0)) {
                    vmfs.walkTree([&](const std::string& path, uint64_t fdId,
                                      uint64_t sizeBytes, bool isDirectory,
                                      const std::vector<std::pair<uint64_t, uint64_t>>& runs,
                                      int confidence, int64_t modifiedAt) {
                        emitVmfsRecord(path, fdId, sizeBytes, isDirectory, runs, 0, sectorSize,
                                       callbackWrapper, confidence, modifiedAt);
                    });
                }
                break;
            }
            case VolumeFsKind::Btrfs: {
                BtrfsParser btrfs;
                btrfs.scanAuto(reader, callbackWrapper, isRunning, 0, reader.getDiskSize());
                break;
            }
            case VolumeFsKind::Zfs:
                zfs::scanZfsAt(reader, callbackWrapper, isRunning, 0, reader.getDiskSize());
                break;
            case VolumeFsKind::Ufs:
                ufs::scanUfsAt(reader, callbackWrapper, isRunning, 0, reader.getDiskSize());
                break;
            case VolumeFsKind::F2fs:
                f2fs::scanF2fsAt(reader, callbackWrapper, isRunning, 0, reader.getDiskSize());
                break;
            case VolumeFsKind::Iso9660: {
                Iso9660Parser iso;
                iso.scanAt(reader, callbackWrapper, isRunning, 0);
                break;
            }
            case VolumeFsKind::Udf: {
                UdfParser udf;
                udf.scanAt(reader, callbackWrapper, isRunning, 0);
                break;
            }
            case VolumeFsKind::Unread:
                emitProbeUnreadOnce();
                break;
            case VolumeFsKind::Lvm:
                scanLvmPv(0);
                break;
            case VolumeFsKind::Luks:
                emitLuksDetect(0);
                scanLuksPayloadIfUnlocked(0, reader.getDiskSize());
                break;
            case VolumeFsKind::Spaces:
                emitSpacesDetect(0);
                break;
            default: {
                NTFSParser ntfs;
                if (!ntfs.scan(reader, callbackWrapper, isRunning)) {
                    FATParser fat;
                    if (!fat.scan(reader, callbackWrapper, isRunning)) {
                        Ext4Parser ext4;
                        ext4.scan(reader, callbackWrapper, isRunning);
                    }
                }
                break;
            }
        }
    }
}

// CA-033: carve ranges computed once. runDeepScan builds the unallocated map
// for progress budgeting and runCarveScan rebuilt it for carving — on an 8TB
// FAT volume that meant the FAT walk (I/O-bound) ran twice per deep scan.
// The public runCarveScan keeps its header signature; runDeepScan hands the
// already-built ranges through the impl (by value/reference down the call —
// no shared mutable globals).
void runCarveScanRangesImpl(DiskReader& reader,
                            FileSystemParser::FileRecordCallback onFileFound,
                            ProgressCallback onProgress,
                            std::atomic<bool>* isRunning,
                            std::vector<uint64_t>* badSectorOut,
                            std::vector<SectorRange> carveRanges,
                            uint64_t resumeCarveSector,
                            bool allowParallelCarve,
                            const CarveResumeCallback& onResumeCursor);

void runCarveScanImpl(DiskReader& reader,
                      FileSystemParser::FileRecordCallback onFileFound,
                      ProgressCallback onProgress,
                      std::atomic<bool>* isRunning,
                      std::vector<uint64_t>* badSectorOut,
                      ScanBounds bounds,
                      bool unallocatedOnly,
                      uint64_t resumeCarveSector,
                      std::vector<SectorRange>* precomputedRanges,
                      bool allowParallelCarve,
                      const CarveResumeCallback& onResumeCursor) {
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    storePhaseName("carve");
    std::vector<SectorRange> owned;
    std::vector<SectorRange>* ranges = precomputedRanges;
    // Precomputed ranges win whenever the caller supplies them (CA-033); an
    // empty/null pointer recomputes from the bounds with the requested mode.
    if (!ranges || ranges->empty()) {
        owned = prepareCarveRanges(reader, bounds, unallocatedOnly);
        ranges = &owned;
    }
    if (unallocatedOnly && g_unallocatedMapUnread.load(std::memory_order_relaxed)) {
        emitUnallocMapUnread(onFileFound);
    }
    std::vector<SectorRange> carveRanges = *ranges; // copy: caller may still hold it
    if (carveRanges.empty()) {
        storePhaseName("carve_skipped");
        return;
    }
    if (unallocatedOnly && g_unallocatedUsedFallback.load(std::memory_order_relaxed)) {
        storePhaseName("carve_fallback");
    } else if (unallocatedOnly && g_unallocatedMapUnread.load(std::memory_order_relaxed)) {
        storePhaseName("carve_bitmap_unread");
    }
    runCarveScanRangesImpl(reader, onFileFound, onProgress, isRunning, badSectorOut,
                           std::move(carveRanges), resumeCarveSector, allowParallelCarve, onResumeCursor);
}

// A2: carve a caller-supplied range list. Ranges are processed exactly as
// given (NOT merged — merging would change carve results at the seam: a file
// straddling two ranges is flushed at the range end by design). This is the
// shared core of runCarveScan and the seam the parallel phase hangs on.
void runCarveScanRangesImpl(DiskReader& reader,
                            FileSystemParser::FileRecordCallback onFileFound,
                            ProgressCallback onProgress,
                            std::atomic<bool>* isRunning,
                            std::vector<uint64_t>* badSectorOut,
                            std::vector<SectorRange> carveRanges,
                            uint64_t resumeCarveSector,
                            bool allowParallelCarve,
                            const CarveResumeCallback& onResumeCursor) {
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    uint64_t totalCarveSectors = totalSectorCount(carveRanges);
    const uint64_t progressTotal = totalCarveSectors > 0 ? totalCarveSectors : 1;
    MonotonicMeter meter;
    storePhaseProgress(0, progressTotal);

    auto stopped = [&] { return isRunning && !(*isRunning); };

    uint64_t lastSyncedBadReads = 0;
    auto callbackWrapper = [&](const FileRecord& fr) {
        if (stopped()) return;
        FileRecord out = fr;
        tagRaidScanSource(out, reader);
        if (!out.name.empty() || out.id != -1) onFileFound(out);
        syncBadSectors(reader, badSectorOut, &lastSyncedBadReads);
    };

    // Resume cursor, in resumeCarveSector units. It only moves forward, and
    // only on the emitting thread — so it never gets ahead of the records
    // already handed to onFileFound.
    uint64_t lastCursor = resumeCarveSector;
    auto reportCursor = [&](uint64_t value) {
        if (!onResumeCursor || value <= lastCursor) return;
        lastCursor = value;
        onResumeCursor(value);
    };

    constexpr int kUnifiedBgcBudget = 256;
    CarvingEngine carver;
    if (!carver.loadSignatures("")) {
        std::cerr << "Failed to load carving signatures" << std::endl;
        storeCarveInitFailed(true);
        return;
    }
    // Unify sequential and parallel BGC budgets so both modes produce
    // consistent rescue depth.
    carver.setBgcBudget(kUnifiedBgcBudget);

    // ------------------------------------------------------------------
    // Work-stealing parallel carve over ranges & 64 MiB overlapped sub-bands.
    //
    // Any range larger than 64 MiB (131072 sectors @ 512B) — including a
    // single whole-disk range in runFullCarveScan / runCarveOnlyScan or a
    // 1.9 TB contiguous free span — is split into 64 MiB work-stealing
    // sub-bands with a 1 MiB trailing overlap margin and strict [start, end)
    // emission deduplication so all CPU cores stay saturated without losing
    // boundary-straddling files or emitting duplicates.
    //
    // Physical drives and volume devices stay SEQUENTIAL even though clone()
    // would succeed: they are seek-bound (supportsParallelScan()).
    // The dedup/emit path stays single-threaded by construction: workers only
    // produce into the bounded queue; the one consumer runs callbackWrapper
    // and advances the resume checkpoint monotonically across completed bands.
    // ------------------------------------------------------------------
    // cursorBase: resume-cursor value at `start` (owned list sectors before it).
    struct CarveWork {
        uint64_t start;
        uint64_t end;
        uint64_t scanEnd;
        uint64_t cursorBase;
        bool isSubBand;
    };
    const uint64_t kBandSectors = std::max<uint64_t>(1ull, (64ull * 1024 * 1024) / sectorSize);
    const uint64_t kOverlapSectors = std::max<uint64_t>(1ull, (1ull * 1024 * 1024) / sectorSize);

    bool parallelViable = allowParallelCarve && reader.supportsParallelScan() &&
                          reader.clone() != nullptr;
    unsigned workerCount = 0;
    if (parallelViable) {
        unsigned n = g_parallelCarveWorkers.load(std::memory_order_relaxed);
        if (n == 0) {
            n = std::thread::hardware_concurrency();
            n = n == 0 ? 2u : std::min<unsigned>(n, 8u);
            n = std::max<unsigned>(n, 2u);
        }
        workerCount = n;
        if (workerCount < 2) parallelViable = false;
    }

    // Resume skip is applied identically in both paths (same accounting, same
    // progress shape) so DB checkpoints stay meaningful across the toggle.
    // `cursor` mirrors the sequential loop's carvedSectors (resume math);
    // `beforeWork` is ONLY the progress base — skipped sectors — so the
    // parallel phase reports beforeWork + scanned without double counting.
    uint64_t beforeWork = 0;    // skipped sectors (progress base)
    uint64_t cursor = 0;        // cumulative sector cursor for resume math
    uint64_t parallelTotal = 0; // owned sectors in the work list (excluding overlap)
    std::vector<CarveWork> work; // list order: the resume cursor depends on it
    bool cancelledDuringSkip = false;
    if (parallelViable) {
        for (const auto& rg : carveRanges) {
            if (stopped()) { cancelledDuringSkip = true; break; }
            if (rg.count == 0) continue;
            uint64_t rangeStart = rg.start;
            uint64_t rangeEnd = rg.start + rg.count;

            if (resumeCarveSector > 0 && cursor + rg.count <= resumeCarveSector) {
                cursor += rg.count;
                beforeWork += rg.count;
                onProgress(meter.tick(beforeWork), progressTotal);
                continue;
            }
            if (resumeCarveSector > cursor) {
                const uint64_t skip = resumeCarveSector - cursor;
                rangeStart += skip;
                cursor += skip;
                beforeWork += skip;
                if (rangeStart >= rangeEnd) {
                    cursor += rg.count - skip;
                    onProgress(meter.tick(beforeWork), progressTotal);
                    continue;
                }
            }
            const uint64_t remaining = rangeEnd - rangeStart;
            if (remaining > kBandSectors) {
                for (uint64_t bStart = rangeStart; bStart < rangeEnd; bStart += kBandSectors) {
                    const uint64_t bEnd = std::min<uint64_t>(bStart + kBandSectors, rangeEnd);
                    const uint64_t bScanEnd = std::min<uint64_t>(bEnd + kOverlapSectors, rangeEnd);
                    work.push_back({bStart, bEnd, bScanEnd, cursor, true});
                    parallelTotal += (bEnd - bStart);
                    cursor += (bEnd - bStart);
                }
            } else {
                work.push_back({rangeStart, rangeEnd, rangeEnd, cursor, false});
                parallelTotal += remaining;
                cursor += remaining;
            }
        }
        // Parallel needs at least 2 work items (ranges or sub-bands) and enough
        // work to amortize thread/clone startup (4 MiB floor).
        if (work.size() < 2 || parallelTotal * sectorSize < 4ull * 1024 * 1024) {
            parallelViable = false;
        }
    }

    if (parallelViable && !cancelledDuringSkip) {
        // Largest ranges/bands first so workers finish close together;
        // stable_sort preserves list order across equal 64 MiB sub-bands so
        // earlier bands finish first and advance the monotonic checkpoint.
        std::vector<size_t> schedule(work.size());
        for (size_t i = 0; i < schedule.size(); ++i) schedule[i] = i;
        std::stable_sort(schedule.begin(), schedule.end(), [&](size_t x, size_t y) {
            return (work[x].end - work[x].start) > (work[y].end - work[y].start);
        });

        workerCount = std::min<unsigned>(workerCount, static_cast<unsigned>(work.size()));
        std::vector<std::unique_ptr<DiskReader>> clones;
        clones.reserve(workerCount);
        for (unsigned i = 0; i < workerCount; ++i) {
            clones.push_back(reader.clone());
            if (!clones.back()) { // cannot happen behind supportsParallelScan(); be honest anyway
                parallelViable = false;
                break;
            }
        }

        if (parallelViable) {
            BoundedRecordQueue queue(10000);
            // One shared BGC budget for all workers: identical to the
            // sequential path (kUnifiedBgcBudget), and scanRangeSingle's
            // atomic path is race-free.
            std::atomic<int> sharedBgcBudget(kUnifiedBgcBudget);
            // Set when the emit consumer dies (callback exception): workers
            // must stop at the next range boundary instead of scanning on
            // into a queue nobody drains.
            std::atomic<bool> consumerGone{false};

            // Progress and resume cursor are folded on the consumer thread in
            // queue order: a worker queues a chunk's records before that
            // chunk's note, so a position is reported only after everything
            // found before it went through the emit path.
            std::vector<uint64_t> relDone(work.size(), 0);
            std::vector<uint64_t> safeRel(work.size(), 0);
            std::vector<char> rangeDone(work.size(), 0);
            size_t firstOpen = 0; // first work item (list order) not finished
            uint64_t doneSum = 0;
            auto applyNote = [&](const CarveItem& it) {
                if (stopped()) return; // records after a stop are dropped; no note may pass them
                const size_t i = it.order;
                const uint64_t len = work[i].end - work[i].start;
                const uint64_t rel = std::min<uint64_t>(it.rel, len);
                if (rel > relDone[i]) {
                    doneSum += rel - relDone[i];
                    relDone[i] = rel;
                }
                safeRel[i] = std::max<uint64_t>(safeRel[i], std::min<uint64_t>(it.safeRel, len));
                if (it.rangeDone) rangeDone[i] = 1;
                while (firstOpen < work.size() && rangeDone[firstOpen]) ++firstOpen;
                onProgress(meter.tick(beforeWork + doneSum), progressTotal);
                reportCursor(firstOpen == work.size() ? cursor
                                                      : work[firstOpen].cursorBase + safeRel[firstOpen]);
            };

            std::atomic<size_t> nextRange{0};
            std::atomic<bool> workerFailed{false};
            // Producers-done signal: the consumer runs on THIS thread, so the
            // workers must announce termination through a counter — joining
            // them before close() would deadlock against the drain loop.
            // RAII decrement: workers exit via `return` deep inside the try
            // block, which would skip a plain trailing fetch_sub.
            struct LiveWorkersGuard {
                std::atomic<int>& counter;
                BoundedRecordQueue& queue;
                ~LiveWorkersGuard() {
                    if (counter.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                        queue.close();
                    }
                }
            };
            std::atomic<int> liveWorkers(static_cast<int>(clones.size()));
            ScanPhaseState* const parentPhaseState = activeScanPhaseState();
            std::vector<std::thread> workers;
            workers.reserve(clones.size());
            for (size_t w = 0; w < clones.size(); ++w) {
                workers.emplace_back([&, w, parentPhaseState]() {
                    ScopedScanPhaseState workerPhaseGuard(parentPhaseState);
                    LiveWorkersGuard guard{liveWorkers, queue};
                    try {
                        for (;;) {
                            if (consumerGone.load(std::memory_order_relaxed)) return;
                            if (stopped()) return;
                            const size_t n = nextRange.fetch_add(1, std::memory_order_relaxed);
                            if (n >= schedule.size()) return;
                            const size_t order = schedule[n];
                            const uint64_t wStart = work[order].start;
                            const uint64_t wEnd = work[order].end;
                            const uint64_t wScanEnd = work[order].scanEnd;
                            const uint64_t emitFirst = work[order].isSubBand ? wStart : 0;
                            const uint64_t emitLast = work[order].isSubBand ? wEnd : 0;
                            auto sink = [&](const FileRecord& fr) {
                                CarveItem item;
                                item.order = order;
                                if (fr.id == -1 && fr.name.empty()) {
                                    // Progress tick: chunk end + safe resume sector,
                                    // clamped to owned band [wStart, wEnd).
                                    const uint64_t done = std::min<uint64_t>(fr.startSector, wEnd);
                                    const uint64_t safe = std::min<uint64_t>(fr.endSector, done);
                                    item.note = true;
                                    item.rel = done > wStart ? done - wStart : 0;
                                    item.safeRel = safe > wStart ? safe - wStart : 0;
                                } else {
                                    item.fr = fr;
                                }
                                // Blocks while full; returns false once the
                                // queue is closed (consumer died) — drop, the
                                // scan outcome is already lost.
                                queue.push(std::move(item));
                            };
                            carver.scanRangeSingle(*clones[w], wStart, wScanEnd, sink, isRunning,
                                                   emitFirst, emitLast, &sharedBgcBudget);
                            if (stopped()) return; // band not finished
                            CarveItem finished;
                            finished.note = true;
                            finished.order = order;
                            finished.rel = finished.safeRel = wEnd - wStart;
                            finished.rangeDone = true;
                            queue.push(std::move(finished));
                        }
                    } catch (const std::exception& e) {
                        std::cerr << "[byteback] parallel carve worker exception: "
                                  << e.what() << std::endl;
                        workerFailed = true;
                    } catch (...) {
                        std::cerr << "[byteback] parallel carve worker unknown exception" << std::endl;
                        workerFailed = true;
                    }
                });
            }

            // The consumer runs on THIS thread, so the worker threads and the
            // queue must be shut down HERE in every path. If the emit callback
            // throws, unwinding through `workers` while its threads are still
            // joinable would call std::terminate and take down the process —
            // the sequential path propagates the same exception cleanly to
            // ScanCoordinator::scanWorker, and so must this one.
            try {
                // Single consumer: the ONLY thread running the emit path, so
                // downstream dedup/DB insertion order logic stays
                // single-threaded exactly as in the sequential path.
                auto consume = [&](const CarveItem& item) {
                    if (item.note) applyNote(item);
                    else callbackWrapper(item.fr);
                };
                for (;;) {
                    CarveItem item;
                    auto st = queue.popFor(item, 200);
                    if (st == BoundedRecordQueue::PopStatus::Got) {
                        consume(item);
                        continue;
                    }
                    if (st == BoundedRecordQueue::PopStatus::ClosedAndDrained) break;
                    if (liveWorkers.load(std::memory_order_acquire) == 0 && queue.empty()) break;
                }
                for (auto& t : workers) t.join();
                // A2/B: clone reads recorded bad sectors on the CLONES
                // (telemetry is per-reader); merge them or the parallel phase
                // loses every sector its workers hit.
                for (const auto& c : clones) reader.mergeBadSectorTelemetryFrom(*c);
                queue.close();
                // Drain whatever is still queued.
                for (;;) {
                    CarveItem item;
                    if (queue.popFor(item, 0) != BoundedRecordQueue::PopStatus::Got) break;
                    consume(item);
                }
                if (workerFailed) {
                    // A worker that died mid-range leaves that range
                    // partially scanned: position and resume cursor stay
                    // where work actually finished, so a resume re-reads the
                    // gap (matches a cancelled scan's honesty).
                    std::cerr << "[byteback] parallel carve: a worker failed; "
                                 "results may be a subset" << std::endl;
                    onProgress(meter.tick(beforeWork + doneSum), progressTotal);
                    reportCursor(firstOpen == work.size() ? cursor
                                                          : work[firstOpen].cursorBase + safeRel[firstOpen]);
                } else if (!stopped()) {
                    // A stopped scan keeps its real position: reporting the
                    // full total would store "finished" for an unfinished run.
                    onProgress(meter.tick(progressTotal), progressTotal);
                    reportCursor(cursor);
                }
                return;
            } catch (...) {
                // Unblock the workers (a full queue would deadlock the join
                // below), stop them at the next range boundary, join, and let
                // the exception continue exactly as the sequential path does.
                consumerGone.store(true, std::memory_order_relaxed);
                queue.close();
                for (auto& t : workers) {
                    if (t.joinable()) t.join();
                }
                throw;
            }
        }
        // Cloning failed after all — fall through to the sequential loop
        // (the resume-skip progress above replays as monotonic no-ops).
    }

    uint64_t carvedSectors = 0;
    for (const auto& rg : carveRanges) {
        if (stopped()) break;
        if (rg.count == 0) continue;

        uint64_t rangeStart = rg.start;
        uint64_t rangeEnd = rg.start + rg.count;

        if (resumeCarveSector > 0 && carvedSectors + rg.count <= resumeCarveSector) {
            carvedSectors += rg.count;
            onProgress(meter.tick(carvedSectors), progressTotal);
            continue;
        }
        if (resumeCarveSector > carvedSectors) {
            uint64_t skip = resumeCarveSector - carvedSectors;
            rangeStart += skip;
            if (rangeStart >= rangeEnd) {
                carvedSectors += rg.count;
                onProgress(meter.tick(carvedSectors), progressTotal);
                continue;
            }
        }

        carver.scanRange(reader, rangeStart, rangeEnd,
                         [&](const FileRecord& fr) {
                             callbackWrapper(fr);
                             // Records after a stop are dropped above; the
                             // position must not move past them.
                             if (fr.id != -1 || stopped()) return;
                             if (fr.startSector > 0) {
                                 uint64_t rel = fr.startSector >= rg.start ? fr.startSector - rg.start : 0;
                                 onProgress(meter.tick(carvedSectors + rel), progressTotal);
                             }
                             if (fr.name.empty()) { // chunk tick: endSector = safe resume sector
                                 const uint64_t safe = std::min(fr.endSector, fr.startSector);
                                 reportCursor(carvedSectors + (safe > rg.start ? safe - rg.start : 0));
                             }
                         },
                         isRunning);
        if (stopped()) break; // the range end was not reached
        carvedSectors += rg.count;
        onProgress(meter.tick(carvedSectors), progressTotal);
        reportCursor(carvedSectors);
    }
}

void runCarveScan(DiskReader& reader,
                  FileSystemParser::FileRecordCallback onFileFound,
                  ProgressCallback onProgress,
                  std::atomic<bool>* isRunning,
                  std::vector<uint64_t>* badSectorOut,
                  ScanBounds bounds,
                  bool unallocatedOnly,
                  uint64_t resumeCarveSector) {
    runCarveScanImpl(reader, onFileFound, onProgress, isRunning, badSectorOut, bounds,
                     unallocatedOnly, resumeCarveSector, nullptr, /*allowParallelCarve=*/true, nullptr);
}

void runCarveScanRanges(DiskReader& reader,
                        FileSystemParser::FileRecordCallback onFileFound,
                        ProgressCallback onProgress,
                        std::atomic<bool>* isRunning,
                        std::vector<uint64_t>* badSectorOut,
                        std::vector<SectorRange> ranges,
                        uint64_t resumeCarveSector,
                        bool allowParallelCarve,
                        CarveResumeCallback onResumeCursor) {
    storePhaseName("carve");
    if (ranges.empty()) {
        storePhaseName("carve_skipped");
        return;
    }
    runCarveScanRangesImpl(reader, onFileFound, onProgress, isRunning, badSectorOut,
                           std::move(ranges), resumeCarveSector, allowParallelCarve, onResumeCursor);
}
void runDeepScan(DiskReader& reader,
                 FileSystemParser::FileRecordCallback onFileFound,
                 ProgressCallback onProgress,
                 std::atomic<bool>* isRunning,
                 std::vector<uint64_t>* badSectorOut,
                 ScanBounds bounds,
                 ScanTarget target,
                 ScanCheckpointCallback onCheckpoint) {
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    uint64_t totalSectors = bounds.active() ? bounds.sizeInSectors : reader.getDiskSize() / sectorSize;

    // CA-033: build the unallocated map once and hand it to the carve phase —
    // it used to be built here for the budget and rebuilt inside runCarveScan.
    std::vector<SectorRange> carveRanges = prepareCarveRanges(reader, bounds, true);
    const uint64_t carveTotal = totalSectorCount(carveRanges);
    const bool unallocCarve = carveTotal > 0;
    const uint64_t carveBudget =
        unallocCarve ? std::min(carveTotal, totalSectors) : totalSectors / 4;
    // Metadata share of the overall bar. Kept even when metadataComplete so
    // resume mid-carve maps onto [metaShare, total] instead of rewinding to 0.
    const uint64_t metaShare =
        totalSectors > carveBudget ? totalSectors - carveBudget : totalSectors / 2;
    const uint64_t metaBudget = target.metadataComplete ? 0 : metaShare;
    const uint64_t carveProgressBase = target.metadataComplete ? metaShare : metaBudget;

    MonotonicMeter overall;
    if (target.resumeAtSector > 0) overall.tick(std::min(totalSectors, target.resumeAtSector));
    auto emit = [&](uint64_t current) {
        onProgress(overall.tick(std::min(totalSectors, current)), totalSectors);
    };

    // 1B: observe video records (moov-less candidates + all intact siblings
    // including proxies) for post-carve video reconstruction.
    VideoObservationCollector videoCollector;
    auto userOnFileFound = onFileFound;
    decltype(onFileFound) observingCallback = [&](const FileRecord& fr) {
        videoCollector.observe(fr);
        userOnFileFound(fr);
    };

    if (!target.metadataComplete) {
        auto quickProgress = [&](uint64_t current, uint64_t total) {
            uint64_t denom = total > 0 ? total : 1;
            storePhaseProgress(current, denom);
            emit(mulDivU64(current, metaBudget, denom));
        };
        runQuickScan(reader, observingCallback, quickProgress, isRunning, badSectorOut, true, bounds);
        if (isRunning && !(*isRunning)) return;
        if (onCheckpoint) onCheckpoint(true, 0);
        emit(metaBudget);
    }

    auto carveProgress = [&](uint64_t current, uint64_t total) {
        uint64_t denom = total > 0 ? total : 1;
        storePhaseProgress(current, denom);
        uint64_t slice = carveBudget > 0 ? mulDivU64(current, carveBudget, denom) : current;
        emit(carveProgressBase + slice);
    };
    const CarveResumeCallback carveResume = [&](uint64_t resumeSector) {
        if (onCheckpoint) onCheckpoint(true, resumeSector);
    };
    runCarveScanImpl(reader, observingCallback, carveProgress, isRunning, badSectorOut, bounds,
                     unallocCarve, target.carveResumeSector,
                     unallocCarve ? &carveRanges : nullptr, target.parallelCarve, carveResume);
    if (isRunning && !(*isRunning)) return; // stopped mid-carve: keep the real position
    runVideoReconstructionPass(reader, videoCollector.candidates, videoCollector.mergedRefs(),
                               userOnFileFound, isRunning,
                               unallocCarve ? &carveRanges : nullptr);
    if (unallocCarve) {
        emit(totalSectors);
    } else {
        emit(carveProgressBase);
    }
}

void runFullCarveScan(DiskReader& reader,
                      FileSystemParser::FileRecordCallback onFileFound,
                      ProgressCallback onProgress,
                      std::atomic<bool>* isRunning,
                      std::vector<uint64_t>* badSectorOut,
                      ScanBounds bounds,
                      ScanTarget target,
                      ScanCheckpointCallback onCheckpoint) {
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    uint64_t totalSectors = bounds.active() ? bounds.sizeInSectors : reader.getDiskSize() / sectorSize;

    // A2: compute the full carve ranges once and hand them down so
    // target.parallelCarve governs the carve phase here too.
    std::vector<SectorRange> fullCarveRanges = prepareCarveRanges(reader, bounds, false);
    const uint64_t fullCarveTotal = totalSectorCount(fullCarveRanges);
    const uint64_t carveBudget = fullCarveTotal > 0 ? std::min<uint64_t>(fullCarveTotal, totalSectors) : totalSectors / 2;
    const uint64_t metaShare =
        totalSectors > carveBudget ? totalSectors - carveBudget : totalSectors / 2;
    const uint64_t metaBudget = target.metadataComplete ? 0 : metaShare;
    const uint64_t carveProgressBase = target.metadataComplete ? metaShare : metaBudget;

    MonotonicMeter overall;
    if (target.resumeAtSector > 0) overall.tick(std::min<uint64_t>(totalSectors, target.resumeAtSector));
    auto emit = [&](uint64_t current) {
        onProgress(overall.tick(std::min<uint64_t>(totalSectors, current)), totalSectors);
    };

    VideoObservationCollector videoCollector;
    auto userOnFileFound = onFileFound;
    decltype(onFileFound) observingCallback = [&](const FileRecord& fr) {
        videoCollector.observe(fr);
        userOnFileFound(fr);
    };

    if (!target.metadataComplete) {
        auto quickProgress = [&](uint64_t current, uint64_t total) {
            uint64_t denom = total > 0 ? total : 1;
            storePhaseProgress(current, denom);
            emit(mulDivU64(current, metaBudget, denom));
        };
        runQuickScan(reader, observingCallback, quickProgress, isRunning, badSectorOut, true, bounds);
        if (isRunning && !(*isRunning)) return;
        if (onCheckpoint) onCheckpoint(true, 0);
        emit(metaBudget);
    }

    auto carveProgress = [&](uint64_t current, uint64_t total) {
        uint64_t denom = total > 0 ? total : 1;
        storePhaseProgress(current, denom);
        uint64_t slice = carveBudget > 0 ? mulDivU64(current, carveBudget, denom) : current;
        emit(carveProgressBase + slice);
    };
    const CarveResumeCallback carveResume = [&](uint64_t resumeSector) {
        if (onCheckpoint) onCheckpoint(true, resumeSector);
    };
    runCarveScanImpl(reader, observingCallback, carveProgress, isRunning, badSectorOut, bounds,
                     false, target.carveResumeSector, &fullCarveRanges, target.parallelCarve, carveResume);
    if (isRunning && !(*isRunning)) return; // stopped mid-carve: keep the real position
    runVideoReconstructionPass(reader, videoCollector.candidates, videoCollector.mergedRefs(),
                               userOnFileFound, isRunning, &fullCarveRanges);
    if (fullCarveTotal > 0) {
        emit(totalSectors);
    } else {
        emit(carveProgressBase);
    }
}
void runCarveOnlyScan(DiskReader& reader,
                      FileSystemParser::FileRecordCallback onFileFound,
                      ProgressCallback onProgress,
                      std::atomic<bool>* isRunning,
                      std::vector<uint64_t>* badSectorOut,
                      ScanBounds bounds,
                      ScanTarget target,
                      ScanCheckpointCallback onCheckpoint) {
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    uint64_t totalSectors = bounds.active() ? bounds.sizeInSectors : reader.getDiskSize() / sectorSize;

    storePhaseName("carve_only");
    MonotonicMeter overall;
    if (target.resumeAtSector > 0) overall.tick(std::min<uint64_t>(totalSectors, target.resumeAtSector));

    auto carveProgress = [&](uint64_t current, uint64_t total) {
        uint64_t denom = total > 0 ? total : 1;
        storePhaseProgress(current, denom);
        const uint64_t capped = std::min<uint64_t>(current, denom);
        onProgress(overall.tick(mulDivU64(capped, totalSectors, denom)), totalSectors);
    };
    const CarveResumeCallback carveResume = [&](uint64_t resumeSector) {
        if (onCheckpoint) onCheckpoint(true, resumeSector);
    };

    VideoObservationCollector videoCollector;
    auto userOnFileFound = onFileFound;
    decltype(onFileFound) observingCallback = [&](const FileRecord& fr) {
        videoCollector.observe(fr);
        userOnFileFound(fr);
    };

    // A2: explicit range list so target.parallelCarve applies here as well.
    std::vector<SectorRange> carveOnlyRanges = prepareCarveRanges(reader, bounds, false);
    runCarveScanRanges(reader, observingCallback, carveProgress, isRunning, badSectorOut,
                       carveOnlyRanges, target.carveResumeSector,
                       target.parallelCarve, carveResume);
    if (isRunning && !(*isRunning)) return; // stopped mid-carve: keep the real position
    runVideoReconstructionPass(reader, videoCollector.candidates, videoCollector.mergedRefs(),
                               userOnFileFound, isRunning, &carveOnlyRanges);
    onProgress(overall.tick(totalSectors), totalSectors);
}

ScanCoordinator::ScanCoordinator() : isRunning(false) {}

ScanCoordinator::~ScanCoordinator() {
    stopScan();
}

namespace {
void joinNotSelf(std::thread& t) {
    if (!t.joinable()) return;
    if (t.get_id() == std::this_thread::get_id()) {
        t.detach();
        return;
    }
    t.join();
}
}

void ScanCoordinator::requestStop() {
    isRunning = false;
}

void ScanCoordinator::startScan(const std::string& drivePath, const std::string& scanType,
                               FileSystemParser::FileRecordCallback onFileFound,
                               ProgressCallback onProgress,
                               std::vector<uint64_t>* badSectorOut,
                               std::shared_ptr<VirtualVolume> raid,
                               FinishedCallback onFinished,
                               const DiskReader* fvekSource,
                               ScanTarget target,
                               ScanCheckpointCallback onCheckpoint) {
    stopScan();
    isRunning = true;

    scanThread = std::thread(&ScanCoordinator::scanWorker, this, drivePath, scanType,
                             onFileFound, onProgress, badSectorOut, std::move(raid),
                             std::move(onFinished), fvekSource, std::move(target),
                             std::move(onCheckpoint));
}

void ScanCoordinator::stopScan() {
    requestStop();
    joinNotSelf(scanThread);
}

void ScanCoordinator::scanWorker(std::string drivePath, std::string scanType,
                                FileSystemParser::FileRecordCallback onFileFound,
                                ProgressCallback onProgress,
                                std::vector<uint64_t>* badSectorOut,
                                std::shared_ptr<VirtualVolume> raid,
                                FinishedCallback onFinished,
                                const DiskReader* fvekSource,
                                ScanTarget target,
                                ScanCheckpointCallback onCheckpoint) {
    int status = 3;
    try {
        // Isolate all phase/progress updates for this scan inside this
        // coordinator's own ScanPhaseState via TLS so concurrent sessions can
        // never overwrite each other. Also clear legacy process globals at
        // scan start so single-scan legacy callers/tests see a clean reset.
        phaseState_.reset();
        g_scanPhase.store("metadata", std::memory_order_relaxed);
        g_phaseCurrent.store(0, std::memory_order_relaxed);
        g_phaseTotal.store(0, std::memory_order_relaxed);
        g_carveInitFailed.store(false, std::memory_order_relaxed);
        g_unallocatedUsedFallback.store(false, std::memory_order_relaxed);
        g_unallocatedMapUnread.store(false, std::memory_order_relaxed);
        ScopedScanPhaseState phaseScope(&phaseState_);
        DiskReader reader;
        bool opened = false;
        if (drivePath == "raid") {
            if (raid) {
                reader.setRaidBackend(std::move(raid));
                opened = true;
            }
        } else if (!target.imagePath.empty()) {
            opened = reader.attachEvidenceImage(target.imagePath);
        } else if (!target.volumePath.empty()) {
            if (isWin32VolumeDevicePath(target.volumePath)) {
                opened = reader.openVolumePath(target.volumePath);
            }
            target.partitionStartSector = -1;
            target.partitionSizeSectors = 0;
        } else {
            const auto idx = parseDriveIndex(drivePath);
            opened = idx.has_value() && reader.openDrive(*idx);
        }

        if (opened) {
            if (fvekSource) reader.copyXtsFvekFrom(*fvekSource);

            ScanBounds bounds = target.bounds();
            uint32_t sectorSize = reader.getSectorSize();
            if (sectorSize == 0) sectorSize = 512;
            uint64_t totalSectors = bounds.active() ? bounds.sizeInSectors : reader.getDiskSize() / sectorSize;

            if (scanType == "quick") {
                runQuickScan(reader, onFileFound, onProgress, &isRunning, badSectorOut, false, bounds);
                status = isRunning ? 1 : 2;
            } else if (scanType == "deep") {
                runDeepScan(reader, onFileFound, onProgress, &isRunning, badSectorOut, bounds, target, onCheckpoint);
                status = isRunning ? 1 : 2;
            } else if (scanType == "full_carve") {
                runFullCarveScan(reader, onFileFound, onProgress, &isRunning, badSectorOut, bounds, target, onCheckpoint);
                status = isRunning ? 1 : 2;
            } else if (scanType == "carve_only") {
                runCarveOnlyScan(reader, onFileFound, onProgress, &isRunning, badSectorOut, bounds, target, onCheckpoint);
                status = isRunning ? 1 : 2;
            } else {
                status = 3;
            }

            if (phaseState_.carveInitFailed.load(std::memory_order_relaxed)) status = 3;

            if (status == 1) {
                syncBadSectors(reader, badSectorOut);
                onProgress(totalSectors, totalSectors);
            } else if (status != 3) {
                syncBadSectors(reader, badSectorOut);
            }
        }
    } catch (const std::exception& e) {
        std::cerr << "[byteback] scanWorker exception: " << e.what() << std::endl;
        status = 3;
    } catch (...) {
        std::cerr << "[byteback] scanWorker unknown exception" << std::endl;
        status = 3;
    }
    try {
        if (onFinished) onFinished(status);
    } catch (const std::exception& e) {
        std::cerr << "[byteback] scan onFinished exception: " << e.what() << std::endl;
    } catch (...) {
        std::cerr << "[byteback] scan onFinished unknown exception" << std::endl;
    }
    isRunning = false;
}

} // namespace byteback
