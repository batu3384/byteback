#include "fs/unallocated_map.h"
#include "fs/ntfs_util.h"
#include "fs/vmfs_parser.h"
#include "byteback_db.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <vector>

namespace byteback {

std::atomic<bool> g_unallocatedUsedFallback{false};
std::atomic<bool> g_unallocatedMapUnread{false};

namespace {

void markUnallocatedMapUnread() {
    g_unallocatedMapUnread.store(true, std::memory_order_relaxed);
}

bool readMapBytes(DiskReader& reader, uint64_t off, uint32_t n, uint8_t* buf) {
    if (!readComplete(reader.readBytes(off, n, buf), n)) {
        markUnallocatedMapUnread();
        return false;
    }
    return true;
}

void pushRange(std::vector<SectorRange>& out, uint64_t start, uint64_t count) {
    if (count == 0) return;
    out.push_back({start, count});
}

void mergeSectorRangesInPlace(std::vector<SectorRange>& ranges) {
    if (ranges.empty()) return;
    std::sort(ranges.begin(), ranges.end(),
              [](const SectorRange& a, const SectorRange& b) { return a.start < b.start; });
    std::vector<SectorRange> merged;
    merged.reserve(ranges.size());
    SectorRange cur = ranges[0];
    for (size_t i = 1; i < ranges.size(); ++i) {
        const SectorRange& r = ranges[i];
        if (r.start <= cur.start + cur.count) {
            uint64_t end = std::max(cur.start + cur.count, r.start + r.count);
            cur.count = end - cur.start;
        } else {
            merged.push_back(cur);
            cur = r;
        }
    }
    merged.push_back(cur);
    ranges.swap(merged);
}

std::vector<FileRecord::DataRun> ntfsUnnamedDataRuns(const uint8_t* rec, uint32_t recordSize,
                                                     uint64_t volumeStartSector,
                                                     uint32_t sectorsPerCluster) {
    std::vector<FileRecord::DataRun> out;
    if (!rec || recordSize < 64) return out;
#pragma pack(push, 1)
    struct MFT_RecordHeader {
        char signature[4];
        uint16_t updateSequenceOffset;
        uint16_t updateSequenceSize;
        uint64_t logFileSequenceNumber;
        uint16_t sequenceNumber;
        uint16_t hardLinkCount;
        uint16_t firstAttributeOffset;
        uint16_t flags;
        uint32_t usedSize;
        uint32_t allocatedSize;
        uint64_t baseRecordReference;
        uint16_t nextAttributeId;
    };
    struct NTFS_AttributeHeader {
        uint32_t type;
        uint32_t length;
        uint8_t nonResidentFlag;
        uint8_t nameLength;
        uint16_t nameOffset;
        uint16_t flags;
        uint16_t attributeId;
    };
    struct NTFS_NonResidentHeader {
        uint64_t startingVCN;
        uint64_t lastVCN;
        uint16_t dataRunOffset;
        uint16_t compressionUnit;
        uint32_t padding;
        uint64_t allocatedSize;
        uint64_t realSize;
        uint64_t initializedSize;
    };
#pragma pack(pop)

    const auto* header = reinterpret_cast<const MFT_RecordHeader*>(rec);
    uint32_t attrOffset = header->firstAttributeOffset;
    while (attrOffset + sizeof(NTFS_AttributeHeader) <= recordSize) {
        const auto* attr = reinterpret_cast<const NTFS_AttributeHeader*>(rec + attrOffset);
        if (attr->type == ntfs::ATTR_END_MARKER || attr->length == 0) break;
        if (attr->type == ntfs::ATTR_DATA && attr->nonResidentFlag != 0 && attr->nameLength == 0) {
            if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_NonResidentHeader) > recordSize)
                break;
            const auto* nonRes = reinterpret_cast<const NTFS_NonResidentHeader*>(
                rec + attrOffset + sizeof(NTFS_AttributeHeader));
            size_t currentRunPos = attrOffset + nonRes->dataRunOffset;
            int64_t previousLcn = 0;
            const size_t attrLimit = std::min<size_t>(
                static_cast<size_t>(attrOffset) + attr->length, recordSize);
            while (currentRunPos < attrLimit) {
                uint8_t headerByte = rec[currentRunPos];
                if (headerByte == 0x00) break;
                uint8_t lenSize = headerByte & 0x0F;
                uint8_t offSize = (headerByte >> 4) & 0x0F;
                currentRunPos++;
                if (lenSize == 0 || lenSize > 8 || offSize > 8) break;
                if (currentRunPos + lenSize + offSize > attrLimit) break;
                uint64_t clusterCount = 0;
                for (int j = 0; j < lenSize; j++)
                    clusterCount |= static_cast<uint64_t>(rec[currentRunPos + j]) << (j * 8);
                currentRunPos += lenSize;
                bool sparse = (offSize == 0);
                int64_t lcnOffset = 0;
                if (!sparse) {
                    for (int j = 0; j < offSize; j++)
                        lcnOffset |= static_cast<int64_t>(static_cast<uint64_t>(rec[currentRunPos + j]) << (j * 8));
                    if (rec[currentRunPos + offSize - 1] & 0x80) {
                        for (int j = offSize; j < 8; j++)
                            lcnOffset |= static_cast<int64_t>(0xFFull << (j * 8));
                    }
                    if (previousLcn + lcnOffset < 0) break;
                    previousLcn += lcnOffset;
                }
                currentRunPos += offSize;
                FileRecord::DataRun run;
                run.startSector = sparse ? UINT64_MAX
                    : volumeStartSector + static_cast<uint64_t>(previousLcn) * sectorsPerCluster;
                run.sectorCount = clusterCount * sectorsPerCluster;
                if (!sparse && run.sectorCount > 0) out.push_back(run);
            }
            break;
        }
        if (attr->length < sizeof(NTFS_AttributeHeader)) break;
        if (static_cast<uint64_t>(attrOffset) + attr->length > recordSize) break;
        attrOffset += attr->length;
    }
    return out;
}

constexpr uint64_t kBitmapWindowBytes = 4ull << 20; // 4 MiB streaming window

bool readBytesFromRuns(DiskReader& reader, const std::vector<FileRecord::DataRun>& runs,
                       uint64_t offset, uint32_t size, uint8_t* out) {
    if (!out || size == 0) return false;
    uint32_t ss = reader.getSectorSize();
    if (ss == 0) ss = 512;
    uint64_t filled = 0;
    uint64_t wantOff = offset;
    for (const auto& run : runs) {
        if (run.startSector == UINT64_MAX) continue;
        const uint64_t runBytes = run.sectorCount * static_cast<uint64_t>(ss);
        if (wantOff >= runBytes) {
            wantOff -= runBytes;
            continue;
        }
        const uint64_t readOff = run.startSector * static_cast<uint64_t>(ss) + wantOff;
        const uint64_t avail = runBytes - wantOff;
        const uint32_t take = static_cast<uint32_t>(std::min<uint64_t>(size - filled, avail));
        if (!readMapBytes(reader, readOff, take, out + filled)) return false;
        filled += take;
        wantOff = 0;
        if (filled >= size) return true;
    }
    return filled >= size;
}

bool readNextFromRuns(DiskReader& reader, const std::vector<FileRecord::DataRun>& runs,
                      size_t& runIdx, uint64_t& runByteOff, uint32_t size, uint8_t* out) {
    if (!out || size == 0) return false;
    uint32_t ss = reader.getSectorSize();
    if (ss == 0) ss = 512;
    uint32_t filled = 0;
    while (filled < size && runIdx < runs.size()) {
        const auto& run = runs[runIdx];
        if (run.startSector == UINT64_MAX || run.sectorCount == 0) {
            ++runIdx;
            runByteOff = 0;
            continue;
        }
        const uint64_t runBytes = run.sectorCount * static_cast<uint64_t>(ss);
        if (runByteOff >= runBytes) {
            ++runIdx;
            runByteOff = 0;
            continue;
        }
        const uint64_t readOff = run.startSector * static_cast<uint64_t>(ss) + runByteOff;
        const uint64_t avail = runBytes - runByteOff;
        const uint32_t take = static_cast<uint32_t>(std::min<uint64_t>(size - filled, avail));
        if (!readMapBytes(reader, readOff, take, out + filled)) return false;
        filled += take;
        runByteOff += take;
        if (runByteOff >= runBytes) {
            ++runIdx;
            runByteOff = 0;
        }
    }
    return filled == size;
}

// Scan a contiguous bitmap chunk (LSB-first: bit 0 = clusterBase) and emit
// unallocated cluster runs mapped to sector ranges. Byte fast paths handle
// all-allocated (0xFF) and all-free (0x00) bytes without per-bit branching.
void scanBitmapChunk(const uint8_t* buf, uint64_t clustersInChunk, uint64_t clusterBase,
                     uint64_t baseDataSector, uint32_t sectorsPerCluster,
                     uint64_t& runStart, uint64_t& runClusters,
                     std::vector<SectorRange>& out) {
    const uint64_t fullBytes = clustersInChunk / 8ull;
    const uint64_t tailBits = clustersInChunk % 8ull;
    for (uint64_t byteIdx = 0; byteIdx < fullBytes; ++byteIdx) {
        const uint8_t b = buf[static_cast<size_t>(byteIdx)];
        if (b == 0xFFu) {
            if (runClusters > 0) {
                pushRange(out, baseDataSector + runStart * sectorsPerCluster,
                          runClusters * sectorsPerCluster);
                runClusters = 0;
                runStart = UINT64_MAX;
            }
        } else if (b == 0x00u) {
            if (runClusters == 0) runStart = clusterBase + byteIdx * 8ull;
            runClusters += 8ull;
        } else {
            const uint64_t byteClusterBase = clusterBase + byteIdx * 8ull;
            for (uint32_t bit = 0; bit < 8u; ++bit) {
                const bool allocated = (b & static_cast<uint8_t>(1u << bit)) != 0;
                if (!allocated) {
                    if (runClusters == 0) runStart = byteClusterBase + bit;
                    ++runClusters;
                } else if (runClusters > 0) {
                    pushRange(out, baseDataSector + runStart * sectorsPerCluster,
                              runClusters * sectorsPerCluster);
                    runClusters = 0;
                    runStart = UINT64_MAX;
                }
            }
        }
    }
    if (tailBits > 0) {
        const uint8_t b = buf[static_cast<size_t>(fullBytes)];
        const uint64_t tailClusterBase = clusterBase + fullBytes * 8ull;
        for (uint64_t bit = 0; bit < tailBits; ++bit) {
            const bool allocated = (b & static_cast<uint8_t>(1u << bit)) != 0;
            if (!allocated) {
                if (runClusters == 0) runStart = tailClusterBase + bit;
                ++runClusters;
            } else if (runClusters > 0) {
                pushRange(out, baseDataSector + runStart * sectorsPerCluster,
                          runClusters * sectorsPerCluster);
                runClusters = 0;
                runStart = UINT64_MAX;
            }
        }
    }
}

std::vector<SectorRange> buildNtfsUnallocated(DiskReader& reader, uint64_t volOffsetBytes,
                                              uint64_t volSizeBytes,
                                              bool* bitmapOkOut = nullptr) {
    if (bitmapOkOut) *bitmapOkOut = false;
    std::vector<SectorRange> out;
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    const uint64_t volumeStartSector = volOffsetBytes / sectorSize;

    std::vector<uint8_t> boot;
    uint32_t bps = sectorSize;
    uint32_t spc = 8;
    uint64_t mftLcn = 0;
    uint32_t recBytes = 1024;
    if (!ntfs::loadNtfsBoot(reader, volOffsetBytes, volSizeBytes, sectorSize, boot, bps, spc, mftLcn,
                            recBytes) ||
        mftLcn == 0) {
        return out;
    }

    // Convert NTFS cluster size (bps * spc) into reader sector units so 4Kn
    // disks (sectorSize=4096, bps=512, spc=8 -> 1) and 512e images of 4Kn
    // volumes (sectorSize=512, bps=4096, spc=1 -> 8) address exact sectors.
    const uint64_t clusterBytes = static_cast<uint64_t>(bps) * spc;
    if (clusterBytes == 0 || clusterBytes < sectorSize || (clusterBytes % sectorSize) != 0) {
        return out;
    }
    const uint32_t sectorsPerCluster = static_cast<uint32_t>(clusterBytes / sectorSize);
    const uint64_t volBytes = volSizeBytes > 0
        ? volSizeBytes
        : (reader.getDiskSize() > volOffsetBytes ? reader.getDiskSize() - volOffsetBytes : 0);
    const uint64_t totalClusters = volBytes / clusterBytes;
    if (totalClusters == 0) return out;

    auto loadMftRec0 = [&](uint64_t startCluster, std::vector<uint8_t>& rec0) {
        rec0.assign(recBytes, 0);
        const uint64_t off = volOffsetBytes + startCluster * clusterBytes;
        if (!readMapBytes(reader, off, recBytes, rec0.data())) return false;
        if (std::strncmp(reinterpret_cast<char*>(rec0.data()), "FILE", 4) != 0) return false;
        if (recBytes >= 8) {
            ntfs::applyUsaFixup(rec0.data(), recBytes, sectorSize,
                                ntfs::u16le(rec0.data() + 4), ntfs::u16le(rec0.data() + 6));
        }
        return true;
    };
    std::vector<uint8_t> rec0;
    std::vector<FileRecord::DataRun> mftRuns;
    if (loadMftRec0(mftLcn, rec0)) {
        mftRuns = ntfsUnnamedDataRuns(rec0.data(), recBytes, volumeStartSector, sectorsPerCluster);
    } else if (boot.size() >= 0x40) {
        uint64_t mirrLcn = 0;
        for (int i = 0; i < 8; ++i) mirrLcn |= static_cast<uint64_t>(boot[0x38 + i]) << (8 * i);
        if (mirrLcn > 0 && mirrLcn != mftLcn && loadMftRec0(mirrLcn, rec0))
            mftRuns = ntfsUnnamedDataRuns(rec0.data(), recBytes, volumeStartSector, sectorsPerCluster);
    }

    std::vector<uint8_t> rec(recBytes, 0);
    bool gotBitmapRec = false;
    if (!mftRuns.empty()) {
        gotBitmapRec = readBytesFromRuns(reader, mftRuns, 6ull * recBytes, recBytes, rec.data()) &&
                       std::strncmp(reinterpret_cast<char*>(rec.data()), "FILE", 4) == 0;
    }
    if (!gotBitmapRec) {
        const uint64_t bitmapOff = volOffsetBytes + mftLcn * clusterBytes + 6ull * recBytes;
        if (!readMapBytes(reader, bitmapOff, recBytes, rec.data())) return out;
        if (std::strncmp(reinterpret_cast<char*>(rec.data()), "FILE", 4) != 0) return out;
    }

    const auto* hdr = reinterpret_cast<const uint16_t*>(rec.data() + 4);
    uint16_t usaOff = hdr[0];
    uint16_t usaCnt = hdr[1];
    ntfs::applyUsaFixup(rec.data(), recBytes, sectorSize, usaOff, usaCnt);

    auto runs = ntfsUnnamedDataRuns(rec.data(), recBytes, volumeStartSector, sectorsPerCluster);
    if (!runs.empty()) {
        const uint64_t bitmapBytes = (totalClusters + 7ull) / 8ull;
        if (bitmapBytes == 0) return out;
        std::vector<uint8_t> win(
            static_cast<size_t>(std::min<uint64_t>(kBitmapWindowBytes, bitmapBytes)));
        uint64_t runStart = UINT64_MAX;
        uint64_t runClusters = 0;
        size_t runIdx = 0;
        uint64_t runByteOff = 0;
        uint64_t clusterIdx = 0;
        uint64_t remainingBytes = bitmapBytes;
        while (remainingBytes > 0) {
            const uint32_t chunk =
                static_cast<uint32_t>(std::min<uint64_t>(kBitmapWindowBytes, remainingBytes));
            if (!readNextFromRuns(reader, runs, runIdx, runByteOff, chunk, win.data())) {
                out.clear();
                return out;
            }
            const uint64_t clustersInChunk = std::min<uint64_t>(
                static_cast<uint64_t>(chunk) * 8ull, totalClusters - clusterIdx);
            scanBitmapChunk(win.data(), clustersInChunk, clusterIdx, volumeStartSector,
                            sectorsPerCluster, runStart, runClusters, out);
            clusterIdx += clustersInChunk;
            remainingBytes -= chunk;
        }
        if (runClusters > 0) {
            pushRange(out, volumeStartSector + runStart * sectorsPerCluster,
                      runClusters * sectorsPerCluster);
        }
        if (bitmapOkOut) *bitmapOkOut = true;
        mergeSectorRangesInPlace(out);
        return out;
    }

    // Resident $DATA fallback for tiny volumes.
    std::vector<uint8_t> bitmap;
    {
#pragma pack(push, 1)
        struct NTFS_AttributeHeader {
            uint32_t type;
            uint32_t length;
            uint8_t nonResidentFlag;
            uint8_t nameLength;
            uint16_t nameOffset;
            uint16_t flags;
            uint16_t attributeId;
        };
        struct NTFS_ResidentAttributeHeader {
            uint32_t valueLength;
            uint16_t valueOffset;
            uint8_t indexedFlag;
            uint8_t padding;
        };
#pragma pack(pop)
        const auto* mftHdr = reinterpret_cast<const uint8_t*>(rec.data());
        uint32_t attrOffset = *reinterpret_cast<const uint16_t*>(mftHdr + 20);
        while (attrOffset + sizeof(NTFS_AttributeHeader) <= recBytes) {
            const auto* attr = reinterpret_cast<const NTFS_AttributeHeader*>(rec.data() + attrOffset);
            if (attr->type == ntfs::ATTR_END_MARKER || attr->length == 0) break;
            if (attr->type == ntfs::ATTR_DATA && attr->nonResidentFlag == 0 && attr->nameLength == 0) {
                const auto* res = reinterpret_cast<const NTFS_ResidentAttributeHeader*>(
                    rec.data() + attrOffset + sizeof(NTFS_AttributeHeader));
                size_t valOff = attrOffset + res->valueOffset;
                size_t valLen = res->valueLength;
                if (valOff + valLen <= recBytes) {
                    bitmap.assign(rec.data() + valOff, rec.data() + valOff + valLen);
                }
                break;
            }
            if (attr->length < sizeof(NTFS_AttributeHeader)) break;
            attrOffset += attr->length;
        }
    }
    if (bitmap.empty()) return out;

    uint64_t runStart = UINT64_MAX;
    uint64_t runClusters = 0;
    const uint64_t coveredClusters = std::min<uint64_t>(
        totalClusters, static_cast<uint64_t>(bitmap.size()) * 8ull);
    // Missing bitmap bytes beyond bitmap.size() remain allocated, not free —
    // a short/padded $Bitmap must not look like a fully unused volume.
    scanBitmapChunk(bitmap.data(), coveredClusters, 0, volumeStartSector, sectorsPerCluster,
                    runStart, runClusters, out);
    if (runClusters > 0) {
        pushRange(out, volumeStartSector + runStart * sectorsPerCluster,
                  runClusters * sectorsPerCluster);
    }
    if (bitmapOkOut) *bitmapOkOut = true;
    mergeSectorRangesInPlace(out);
    return out;
}

#pragma pack(push, 1)
struct FAT_BPB {
    uint8_t  jmp[3];
    char     oemName[8];
    uint16_t bytesPerSector;
    uint8_t  sectorsPerCluster;
    uint16_t reservedSectorCount;
    uint8_t  numFATs;
    uint16_t rootEntryCount;
    uint16_t totalSectors16;
    uint8_t  media;
    uint16_t fatSize16;
    uint16_t sectorsPerTrack;
    uint16_t numHeads;
    uint32_t hiddenSectors;
    uint32_t totalSectors32;
    uint32_t fatSize32;
    uint16_t extFlags;
    uint16_t fsVersion;
    uint32_t rootCluster;
    uint16_t fsInfo;
    uint16_t bkBootSec;
    uint8_t  reserved[12];
    uint8_t  drvNum;
    uint8_t  reserved1;
    uint8_t  bootSig;
    uint32_t volId;
    char     volLab[11];
    char     filSysType[8];
};
#pragma pack(pop)

#pragma pack(push, 1)
struct ExFAT_BPB {
    uint8_t  jmp[3];
    char     oemName[8];
    uint8_t  reserved[53];
    uint64_t partitionOffset;
    uint64_t volumeLength;
    uint32_t fatOffset;
    uint32_t fatLength;
    uint32_t clusterHeapOffset;
    uint32_t clusterCount;
    uint32_t rootDirectoryCluster;
    uint32_t volumeSerialNumber;
    uint16_t fileSystemRevision;
    uint16_t volumeFlags;
    uint8_t  bytesPerSectorShift;
    uint8_t  sectorsPerClusterShift;
    uint8_t  numFats;
    uint8_t  driveSelect;
    uint8_t  percentInUse;
    uint8_t  reserved2[7];
};
#pragma pack(pop)

// CA-030: FAT tables are streamed through a sector-aligned sliding window.
// The old per-cluster path paid one heap allocation + one 512B read PER
// CLUSTER (30M clusters on an 8TB volume = 30M I/Os); the window costs one
// read per kFatWindowBytes. The window size stays a sector multiple so both
// the memory and physical backends accept the reads.
constexpr uint64_t kFatWindowBytes = 1u << 20;

struct FatWindow {
    DiskReader* reader = nullptr;
    uint64_t baseOffset = 0;   // byte offset of the FAT start on disk
    uint64_t tableBytes = 0;   // declared FAT size in bytes
    std::vector<uint8_t> buf;
    uint64_t bufStart = 0;     // table-relative offset of buf[0]
    uint64_t bufLen = 0;
    bool hadReadError = false;

    bool init(DiskReader& r, uint64_t fatBase, uint64_t fatBytes) {
        reader = &r;
        baseOffset = fatBase;
        tableBytes = fatBytes;
        hadReadError = false;
        if (fatBytes == 0) return false;
        buf.resize(static_cast<size_t>(std::min<uint64_t>(kFatWindowBytes, fatBytes)));
        return !buf.empty();
    }

    // Returns a pointer valid for at least `need` bytes at table offset `idx`, or
    // nullptr past the table end / on a read failure.
    const uint8_t* at(uint64_t idx, uint64_t need = 4) {
        if (!reader || idx >= tableBytes || need == 0 || need > tableBytes - idx) return nullptr;
        if (idx < bufStart || idx + need > bufStart + bufLen) {
            const uint64_t winStart = (idx / 512ull) * 512ull;
            const uint64_t len = std::min<uint64_t>(buf.size(), tableBytes - winStart);
            if (len < (idx - winStart) + need) return nullptr;
            if (!readMapBytes(*reader, baseOffset + winStart, static_cast<uint32_t>(len), buf.data())) {
                hadReadError = true;
                return nullptr;
            }
            bufStart = winStart;
            bufLen = len;
        }
        return buf.data() + (idx - bufStart);
    }
};

std::vector<SectorRange> buildExFatUnallocated(DiskReader& reader, uint64_t volOffsetBytes,
                                               uint64_t /*volSizeBytes*/,
                                               bool* bitmapOkOut = nullptr) {
    if (bitmapOkOut) *bitmapOkOut = false;
    std::vector<SectorRange> out;
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    const uint64_t partitionOffset = volOffsetBytes / sectorSize;

    std::vector<uint8_t> buffer(sectorSize);
    if (!readMapBytes(reader, volOffsetBytes, sectorSize, buffer.data())) return out;
    if (std::memcmp(buffer.data() + 3, "EXFAT   ", 8) != 0) return out;

    const auto* bpb = reinterpret_cast<const ExFAT_BPB*>(buffer.data());
    // CA-030: the shifts cross a trust boundary — 1u << 255 is UB before the
    // old bytesPerSector check ever ran.
    if (bpb->bytesPerSectorShift > 16 || bpb->sectorsPerClusterShift > 31) return out;
    const uint32_t bytesPerSector = 1u << bpb->bytesPerSectorShift;
    if (bytesPerSector != sectorSize) return out;
    const uint32_t sectorsPerCluster = 1u << bpb->sectorsPerClusterShift;
    if (bpb->clusterCount == 0 || bpb->clusterHeapOffset == 0) return out;

    const uint64_t fatStartSector = partitionOffset + bpb->fatOffset;
    const uint64_t dataStartSector = partitionOffset + bpb->clusterHeapOffset;
    const uint64_t clusterBytes = static_cast<uint64_t>(bytesPerSector) * sectorsPerCluster;
    const uint64_t lastCluster = static_cast<uint64_t>(bpb->clusterCount) + 1ull;

    FatWindow fat;
    const bool fatReady = fat.init(reader, fatStartSector * static_cast<uint64_t>(bytesPerSector),
                                   static_cast<uint64_t>(bpb->fatLength) * bytesPerSector);
    auto readFatEntry = [&](uint64_t cluster) -> uint32_t {
        if (!fatReady || cluster < 2) return 0xFFFFFFFFu;
        const uint8_t* p = fat.at(cluster * 4ull);
        if (!p) return 0xFFFFFFFFu;
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    };

    // Prefer the authoritative exFAT Allocation Bitmap (dentry 0x81 in root dir):
    // contiguous NoFatChain files have FAT[cluster] == 0 and are marked ONLY in
    // the Allocation Bitmap. Stream the bitmap in 4 MiB windows with uint64_t
    // offsets/lengths so multi-TB exFAT volumes (>64 MiB bitmap) never fall back
    // to FAT scanning. Fall back to FAT scan ONLY when 0x81 is genuinely absent.
    if (bpb->rootDirectoryCluster >= 2 && clusterBytes > 0 && clusterBytes <= (32ull << 20)) {
        std::vector<uint8_t> rootBuf(static_cast<size_t>(clusterBytes));
        const uint8_t activeFatFlag = static_cast<uint8_t>(bpb->volumeFlags & 0x0001u);
        uint32_t bmCluster = 0;
        uint64_t bmLen = 0;
        bool foundActiveBitmap = false;
        uint64_t curRootCluster = bpb->rootDirectoryCluster;
        for (int rootHop = 0; rootHop < 16 && curRootCluster >= 2 && curRootCluster <= lastCluster; ++rootHop) {
            const uint64_t rootOff =
                (dataStartSector + (curRootCluster - 2ull) * sectorsPerCluster) *
                static_cast<uint64_t>(bytesPerSector);
            if (!readMapBytes(reader, rootOff, static_cast<uint32_t>(clusterBytes), rootBuf.data())) {
                break;
            }
            bool hitEndOfDir = false;
            for (size_t off = 0; off + 32 <= rootBuf.size(); off += 32) {
                if (rootBuf[off] == 0x00) {
                    hitEndOfDir = true;
                    break;
                }
                if (rootBuf[off] == 0x81) {
                    const uint8_t bmFlags = rootBuf[off + 1];
                    const uint32_t candCluster =
                        static_cast<uint32_t>(rootBuf[off + 20]) |
                        (static_cast<uint32_t>(rootBuf[off + 21]) << 8) |
                        (static_cast<uint32_t>(rootBuf[off + 22]) << 16) |
                        (static_cast<uint32_t>(rootBuf[off + 23]) << 24);
                    uint64_t candLen = 0;
                    for (int k = 7; k >= 0; --k) candLen = (candLen << 8) | rootBuf[off + 24 + k];
                    const bool isActive = (bmFlags & 0x01u) == activeFatFlag;
                    if (bmCluster == 0 || isActive) {
                        bmCluster = candCluster;
                        bmLen = candLen;
                        if (isActive) {
                            foundActiveBitmap = true;
                            break;
                        }
                    }
                }
            }
            if (foundActiveBitmap || hitEndOfDir) break;
            const uint32_t nextRoot = readFatEntry(curRootCluster);
            if (nextRoot < 2 || nextRoot > lastCluster || nextRoot == curRootCluster) break;
            curRootCluster = nextRoot;
        }

        const uint64_t needBytes = (static_cast<uint64_t>(bpb->clusterCount) + 7ull) / 8ull;
        if (bmCluster >= 2 && bmCluster <= lastCluster && bmLen >= needBytes && needBytes > 0) {
            std::vector<uint8_t> win(
                static_cast<size_t>(std::min<uint64_t>(kBitmapWindowBytes, needBytes)));
            uint64_t runStart = UINT64_MAX;
            uint64_t runClusters = 0;
            uint64_t clusterIdx = 0;
            uint64_t remainingBytes = needBytes;

            // Follow the FAT chain if multi-cluster 0x81 is chained in FAT;
            // otherwise stream contiguously from bmCluster in 4 MiB windows.
            bool useFatChain = false;
            if (needBytes > clusterBytes && fatReady) {
                const uint32_t nextBm = readFatEntry(bmCluster);
                if (nextBm >= 2 && nextBm <= lastCluster && nextBm != bmCluster) {
                    useFatChain = true;
                }
            }

            bool ok = true;
            if (useFatChain) {
                uint64_t curCluster = bmCluster;
                const uint64_t maxClusters = (needBytes + clusterBytes - 1ull) / clusterBytes;
                uint64_t visited = 0;
                while (remainingBytes > 0 && curCluster >= 2 && curCluster <= lastCluster &&
                       visited < maxClusters) {
                    // Coalesce contiguous clusters up to kBitmapWindowBytes.
                    const uint64_t runFirst = curCluster;
                    uint64_t runBytes = 0;
                    while (runBytes < kBitmapWindowBytes && runBytes < remainingBytes &&
                           curCluster >= 2 && curCluster <= lastCluster && visited < maxClusters) {
                        const uint64_t take = std::min<uint64_t>(clusterBytes, remainingBytes - runBytes);
                        if (runBytes > 0 && runBytes + take > kBitmapWindowBytes) break;
                        runBytes += take;
                        ++visited;
                        if (runBytes >= remainingBytes) {
                            curCluster = 0xFFFFFFFFu;
                            break;
                        }
                        const uint32_t nextC = readFatEntry(curCluster);
                        if (nextC == curCluster + 1) {
                            curCluster = nextC;
                        } else {
                            curCluster = nextC;
                            break;
                        }
                    }
                    const uint64_t physOff =
                        (dataStartSector + (runFirst - 2ull) * sectorsPerCluster) *
                        static_cast<uint64_t>(bytesPerSector);
                    uint64_t offInRun = 0;
                    while (offInRun < runBytes) {
                        const uint32_t chunk = static_cast<uint32_t>(
                            std::min<uint64_t>(win.size(), runBytes - offInRun));
                        if (!readMapBytes(reader, physOff + offInRun, chunk, win.data())) {
                            ok = false;
                            break;
                        }
                        const uint64_t clustersInChunk = std::min<uint64_t>(
                            static_cast<uint64_t>(chunk) * 8ull,
                            static_cast<uint64_t>(bpb->clusterCount) - clusterIdx);
                        scanBitmapChunk(win.data(), clustersInChunk, clusterIdx, dataStartSector,
                                        sectorsPerCluster, runStart, runClusters, out);
                        clusterIdx += clustersInChunk;
                        offInRun += chunk;
                        remainingBytes -= chunk;
                    }
                    if (!ok) break;
                }
                if (remainingBytes > 0) ok = false;
            } else {
                const uint64_t bmBaseOff =
                    (dataStartSector + static_cast<uint64_t>(bmCluster - 2u) * sectorsPerCluster) *
                    static_cast<uint64_t>(bytesPerSector);
                uint64_t bmOffset = 0;
                while (remainingBytes > 0) {
                    const uint32_t chunk = static_cast<uint32_t>(
                        std::min<uint64_t>(kBitmapWindowBytes, remainingBytes));
                    if (!readMapBytes(reader, bmBaseOff + bmOffset, chunk, win.data())) {
                        ok = false;
                        break;
                    }
                    const uint64_t clustersInChunk = std::min<uint64_t>(
                        static_cast<uint64_t>(chunk) * 8ull,
                        static_cast<uint64_t>(bpb->clusterCount) - clusterIdx);
                    scanBitmapChunk(win.data(), clustersInChunk, clusterIdx, dataStartSector,
                                    sectorsPerCluster, runStart, runClusters, out);
                    clusterIdx += clustersInChunk;
                    bmOffset += chunk;
                    remainingBytes -= chunk;
                }
            }

            if (!ok) {
                // Authoritative 0x81 bitmap existed but could not be read cleanly:
                // never fall back to FAT scan (which marks NoFatChain live files free).
                out.clear();
                return out;
            }
            if (runClusters > 0) {
                pushRange(out, dataStartSector + runStart * sectorsPerCluster,
                          runClusters * sectorsPerCluster);
            }
            if (bitmapOkOut) *bitmapOkOut = true;
            mergeSectorRangesInPlace(out);
            return out;
        }
    }

    if (!fatReady) return out;
    uint64_t runStartCluster = 0;
    uint64_t runLen = 0;
    for (uint64_t cluster = 2; cluster <= lastCluster; ++cluster) {
        const uint32_t entry = readFatEntry(cluster);
        const bool free = (entry == 0);
        if (free) {
            if (runLen == 0) runStartCluster = cluster;
            runLen++;
        } else if (runLen > 0) {
            pushRange(out, dataStartSector + (runStartCluster - 2) * sectorsPerCluster,
                      runLen * sectorsPerCluster);
            runLen = 0;
        }
    }
    if (runLen > 0) {
        pushRange(out, dataStartSector + (runStartCluster - 2) * sectorsPerCluster,
                  runLen * sectorsPerCluster);
    }
    if (bitmapOkOut) *bitmapOkOut = !fat.hadReadError;
    mergeSectorRangesInPlace(out);
    return out;
}

#pragma pack(push, 1)
struct Ext4_SuperBlock {
    uint32_t s_inodes_count;
    uint32_t s_blocks_count_lo;
    uint32_t s_r_blocks_count_lo;
    uint32_t s_free_blocks_count_lo;
    uint32_t s_free_inodes_count;
    uint32_t s_first_data_block;
    uint32_t s_log_block_size;
    uint32_t s_log_cluster_size;
    uint32_t s_blocks_per_group;
    uint32_t s_clusters_per_group;
    uint32_t s_inodes_per_group;
    uint32_t s_mtime;
    uint32_t s_wtime;
    uint16_t s_mnt_count;
    uint16_t s_max_mnt_count;
    uint16_t s_magic;
    uint16_t s_state;
    uint16_t s_errors;
    uint16_t s_minor_rev_level;
    uint32_t s_lastcheck;
    uint32_t s_checkinterval;
    uint32_t s_creator_os;
    uint32_t s_rev_level;
    uint16_t s_def_resuid;
    uint16_t s_def_resgid;
    uint32_t s_first_ino;
    uint16_t s_inode_size;
    uint16_t s_block_group_nr;
    uint32_t s_feature_compat;
    uint32_t s_feature_incompat;
    uint32_t s_feature_ro_compat;
};
struct Ext4_GroupDesc {
    uint32_t bg_block_bitmap_lo;
    uint32_t bg_inode_bitmap_lo;
    uint32_t bg_inode_table_lo;
    uint16_t bg_free_blocks_count_lo;
    uint16_t bg_free_inodes_count_lo;
    uint16_t bg_used_dirs_count_lo;
    uint16_t bg_flags;
};
#pragma pack(pop)

bool ext4IsPowerOf(uint64_t v, uint64_t base) {
    if (v == 0) return false;
    while (v > 1) {
        if ((v % base) != 0) return false;
        v /= base;
    }
    return true;
}

// Linux fs/ext4/balloc.c ext4_bg_has_super(): determines whether block group
// `group` begins with a backup superblock (shifting a META_BG GDT block by +1).
bool ext4BgHasSuper(const uint8_t* sbBuf, uint32_t featureCompat, uint32_t featureRoCompat,
                    uint64_t group) {
    constexpr uint32_t kExt4FeatureCompatSparseSuper2 = 0x0200u;
    constexpr uint32_t kExt4FeatureRoCompatSparseSuper = 0x0001u;
    auto u32le = [](const uint8_t* p) -> uint32_t {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    };
    if ((featureCompat & kExt4FeatureCompatSparseSuper2) != 0) {
        const uint32_t b0 = u32le(sbBuf + 0x25C);
        const uint32_t b1 = u32le(sbBuf + 0x260);
        return (group == b0) || (b1 != 0 && group == b1);
    }
    if (group == 0) return true;
    if ((featureRoCompat & kExt4FeatureRoCompatSparseSuper) != 0) {
        return group == 1 || ext4IsPowerOf(group, 3) || ext4IsPowerOf(group, 5) ||
               ext4IsPowerOf(group, 7);
    }
    return true;
}

std::vector<SectorRange> buildExt4Unallocated(DiskReader& reader, uint64_t volOffsetBytes,
                                              uint64_t /*volSizeBytes*/,
                                              bool* bitmapOkOut = nullptr) {
    if (bitmapOkOut) *bitmapOkOut = false;
    std::vector<SectorRange> out;
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    std::vector<uint8_t> boot(sectorSize);
    if (!readMapBytes(reader, volOffsetBytes, sectorSize, boot.data())) return out;

    const uint64_t sbOff = volOffsetBytes + 1024;
    std::vector<uint8_t> sbBuf(1024);
    if (!readMapBytes(reader, sbOff, 1024, sbBuf.data())) {
        return out;
    }
    const auto* sb = reinterpret_cast<const Ext4_SuperBlock*>(sbBuf.data());
    if (sb->s_magic != 0xEF53 || sb->s_log_block_size > 6) return out;

    const uint32_t blockSize = 1024u << sb->s_log_block_size;
    if (blockSize == 0 || (blockSize % sectorSize) != 0) return out;
    const uint32_t sectorsPerBlock = blockSize / sectorSize;

    // Linux fs/ext4/ext4.h feature and group-descriptor flags:
    //   EXT4_BG_INODE_UNINIT = 0x0001, EXT4_BG_BLOCK_UNINIT = 0x0002,
    //   EXT4_BG_INODE_ZEROED = 0x0004 (inode table zeroed; block bitmap IS live!).
    constexpr uint32_t kExt4FeatureIncompatMetaBg = 0x0010u;
    constexpr uint32_t kExt4FeatureIncompat64Bit = 0x0080u;
    constexpr uint16_t kExt4BgBlockUninit = 0x0002u;
    const bool is64Bit = (sb->s_feature_incompat & kExt4FeatureIncompat64Bit) != 0;
    const bool hasMetaBg = (sb->s_feature_incompat & kExt4FeatureIncompatMetaBg) != 0;
    auto u16le = [](const uint8_t* p) -> uint16_t {
        return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
    };
    auto u32le = [](const uint8_t* p) -> uint32_t {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    };

    uint64_t blocksCount = sb->s_blocks_count_lo;
    uint32_t descSize = 32u;
    if (is64Bit) {
        // s_desc_size is at superblock offset 0xFE; s_blocks_count_hi at 0x150.
        const uint16_t rawDesc = u16le(sbBuf.data() + 0xFE);
        if (rawDesc >= 64u && rawDesc <= 1024u && (rawDesc % 32u) == 0) descSize = rawDesc;
        else descSize = 64u;
        blocksCount |= static_cast<uint64_t>(u32le(sbBuf.data() + 0x150)) << 32;
    }
    if (blocksCount == 0) return out;
    const uint32_t blocksPerGroup = sb->s_blocks_per_group ? sb->s_blocks_per_group : 8192;
    const uint32_t numGroups =
        static_cast<uint32_t>((blocksCount + blocksPerGroup - 1) / blocksPerGroup);
    const uint64_t gdtBlock = (blockSize == 1024u) ? 2ull
        : (sb->s_first_data_block ? static_cast<uint64_t>(sb->s_first_data_block) : 1ull);
    const uint32_t firstMetaBg = hasMetaBg ? u32le(sbBuf.data() + 0x104) : 0u;

    // Read GDT and block bitmaps in full blockSize (sector-aligned) chunks so
    // readSectors succeeds for both 512B and 4Kn sector sizes.
    const uint32_t descsPerBlock = blockSize / descSize;
    if (descsPerBlock == 0) return out;
    std::vector<uint8_t> gdtBlockBuf(blockSize);
    uint64_t cachedGdtPhysBlk = UINT64_MAX;
    bool cachedGdtOk = false;
    std::vector<uint8_t> bitmapBlockBuf(blockSize);
    bool sawAnyGroup = false;
    bool hadUnread = false;

    for (uint32_t g = 0; g < numGroups; ++g) {
        const uint64_t blkIdx = static_cast<uint64_t>(g) / descsPerBlock;
        const uint32_t inBlkOff = (g % descsPerBlock) * descSize;
        uint64_t gdtPhysBlock = gdtBlock + blkIdx;
        if (hasMetaBg && blkIdx >= firstMetaBg) {
            // Linux fs/ext4/super.c descriptor_loc(): META_BG places GDT block
            // `blkIdx` at the start of block group `blkIdx * descsPerBlock`,
            // offset by +1 when that group carries a backup superblock.
            const uint64_t metaBgFirstGroup = blkIdx * descsPerBlock;
            const uint64_t hasSuper =
                ext4BgHasSuper(sbBuf.data(), sb->s_feature_compat, sb->s_feature_ro_compat,
                               metaBgFirstGroup)
                    ? 1ull
                    : 0ull;
            gdtPhysBlock = static_cast<uint64_t>(sb->s_first_data_block) +
                           metaBgFirstGroup * blocksPerGroup + hasSuper;
        }
        if (gdtPhysBlock != cachedGdtPhysBlk) {
            cachedGdtPhysBlk = gdtPhysBlock;
            cachedGdtOk = readMapBytes(reader, volOffsetBytes + gdtPhysBlock * blockSize,
                                       blockSize, gdtBlockBuf.data());
        }
        if (!cachedGdtOk || inBlkOff + descSize > blockSize) {
            hadUnread = true;
            continue;
        }
        const uint64_t groupBlockStart =
            static_cast<uint64_t>(sb->s_first_data_block) + static_cast<uint64_t>(g) * blocksPerGroup;
        if (groupBlockStart >= blocksCount) break;
        const uint32_t blocksInGroup =
            static_cast<uint32_t>(std::min<uint64_t>(blocksPerGroup, blocksCount - groupBlockStart));

        const uint8_t* gd = gdtBlockBuf.data() + inBlkOff;
        const uint16_t bgFlags = u16le(gd + 18);
        if ((bgFlags & kExt4BgBlockUninit) != 0) {
            // EXT4_BG_BLOCK_UNINIT: block bitmap is uninitialized on disk and
            // holds no live allocations. Emit the entire group range without
            // reading the garbage bitmap sector.
            sawAnyGroup = true;
            pushRange(out, (volOffsetBytes / sectorSize) + groupBlockStart * sectorsPerBlock,
                      static_cast<uint64_t>(blocksInGroup) * sectorsPerBlock);
            continue;
        }

        uint64_t bitmapBlock = u32le(gd + 0);
        if (descSize >= 64u) {
            bitmapBlock |= static_cast<uint64_t>(u32le(gd + 32)) << 32;
        }
        if (bitmapBlock == 0) continue;

        const uint64_t bitmapOff = volOffsetBytes + bitmapBlock * blockSize;
        if (!readMapBytes(reader, bitmapOff, blockSize, bitmapBlockBuf.data())) {
            hadUnread = true;
            continue;
        }
        sawAnyGroup = true;

        uint64_t runStartBlock = UINT64_MAX;
        uint64_t runLen = 0;
        for (uint32_t b = 0; b < blocksInGroup; ++b) {
            const size_t byteIdx = b / 8;
            const uint8_t mask = static_cast<uint8_t>(1u << (b % 8));
            const bool allocated = byteIdx >= bitmapBlockBuf.size() || (bitmapBlockBuf[byteIdx] & mask);
            if (!allocated) {
                if (runLen == 0) runStartBlock = groupBlockStart + b;
                runLen++;
            } else if (runLen > 0) {
                const uint64_t absBlock = runStartBlock;
                pushRange(out, (volOffsetBytes / sectorSize) + absBlock * sectorsPerBlock,
                          runLen * sectorsPerBlock);
                runLen = 0;
                runStartBlock = UINT64_MAX;
            }
        }
        if (runLen > 0) {
            pushRange(out, (volOffsetBytes / sectorSize) + runStartBlock * sectorsPerBlock,
                      runLen * sectorsPerBlock);
        }
    }
    if (bitmapOkOut) *bitmapOkOut = sawAnyGroup && !hadUnread;
    mergeSectorRangesInPlace(out);
    return out;
}

std::vector<SectorRange> buildFatUnallocated(DiskReader& reader, uint64_t volOffsetBytes,
                                             uint64_t /*volSizeBytes*/,
                                             bool* bitmapOkOut = nullptr) {
    if (bitmapOkOut) *bitmapOkOut = false;
    std::vector<SectorRange> out;
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    const uint64_t partitionOffset = volOffsetBytes / sectorSize;

    std::vector<uint8_t> buffer(sectorSize);
    if (!readMapBytes(reader, volOffsetBytes, sectorSize, buffer.data())) return out;
    if (std::memcmp(buffer.data() + 3, "EXFAT   ", 8) == 0) return out;

    const auto* bpb = reinterpret_cast<const FAT_BPB*>(buffer.data());
    uint16_t bps = bpb->bytesPerSector;
    if (bps == 0 || (bps & (bps - 1)) != 0) return out;
    const uint32_t spc = bpb->sectorsPerCluster;
    // CA-030: a zero or non-power-of-two sectorsPerCluster is a corrupt BPB —
    // the old code divided by it unguarded below.
    if (spc == 0 || (spc & (spc - 1)) != 0) return out;

    const uint64_t rootDirSectors = ((uint64_t)bpb->rootEntryCount * 32 + (bps - 1)) / bps;
    const uint64_t fatSize = (bpb->fatSize16 != 0) ? bpb->fatSize16 : bpb->fatSize32;
    if (fatSize == 0 || bpb->numFATs == 0) return out;
    const uint64_t totalSectors = (bpb->totalSectors16 != 0) ? bpb->totalSectors16 : bpb->totalSectors32;
    // CA-030: compute the metadata span in u64. A hostile BPB (fatSize huge,
    // totalSectors small) made the u32 subtraction wrap to ~4G dataSectors and
    // the cluster loop spin ~536M times with a 512B read each — an effective
    // hang. metaSectors >= totalSectors means the BPB describes no data area
    // at all: honest "unusable BPB" -> empty map (the scan falls back to
    // whole-partition carving via the CA-022 policy in collectUnallocatedForScan).
    const uint64_t metaSectors =
        bpb->reservedSectorCount + (uint64_t)bpb->numFATs * fatSize + rootDirSectors;
    if (totalSectors == 0 || metaSectors >= totalSectors) {
        std::fprintf(stderr,
                     "[byteback] FAT BPB unusable: meta sectors (%llu) >= total sectors (%llu); "
                     "skipping FAT unallocated map\n",
                     static_cast<unsigned long long>(metaSectors),
                     static_cast<unsigned long long>(totalSectors));
        return out;
    }
    const uint64_t fatStartSector = partitionOffset + bpb->reservedSectorCount;
    const uint64_t dataStartSector = fatStartSector + (uint64_t)bpb->numFATs * fatSize + rootDirSectors;
    const uint64_t dataSectors = totalSectors - metaSectors;
    const uint64_t countOfClusters = dataSectors / spc;
    const uint64_t fatBytes = fatSize * bps;
    const int fatBits = (countOfClusters < 4085) ? 12 : (countOfClusters < 65525 ? 16 : 32);

    // CA-030: one sliding-window read per MiB instead of one read per cluster,
    // and every entry index is bounds-checked against the declared table size.
    FatWindow fat;
    if (!fat.init(reader, fatStartSector * bps, fatBytes)) return out;
    auto readFatEntry = [&](uint64_t cluster) -> uint32_t {
        if (cluster < 2) return 0xFFFFFFFF;
        uint64_t entryOffsetBytes = 0;
        if (fatBits == 12) {
            entryOffsetBytes = (cluster * 3) / 2;
        } else if (fatBits == 16) {
            entryOffsetBytes = cluster * 2;
        } else {
            entryOffsetBytes = cluster * 4;
        }
        const uint64_t entryNeed = (fatBits == 12 || fatBits == 16) ? 2u : 4u;
        const uint8_t* entBuf = fat.at(entryOffsetBytes, entryNeed);
        if (!entBuf) return 0xFFFFFFFF; // past the table / unreadable: allocated
        if (fatBits == 12) {
            uint16_t word = static_cast<uint16_t>(entBuf[0] | (entBuf[1] << 8));
            if (cluster & 1) word >>= 4;
            else word &= 0x0FFF;
            return word;
        }
        if (fatBits == 16) {
            return static_cast<uint32_t>(entBuf[0] | (entBuf[1] << 8));
        }
        return (static_cast<uint32_t>(entBuf[0]) | (static_cast<uint32_t>(entBuf[1]) << 8) |
                (static_cast<uint32_t>(entBuf[2]) << 16) | (static_cast<uint32_t>(entBuf[3]) << 24)) & 0x0FFFFFFFu;
    };

    uint64_t runStartCluster = 0;
    uint64_t runLen = 0;
    for (uint64_t cluster = 2; cluster < countOfClusters + 2; ++cluster) {
        uint32_t entry = readFatEntry(cluster);
        bool free = (entry == 0);
        if (free) {
            if (runLen == 0) runStartCluster = cluster;
            runLen++;
        } else if (runLen > 0) {
            pushRange(out, dataStartSector + (runStartCluster - 2) * spc, runLen * spc);
            runLen = 0;
        }
    }
    if (runLen > 0) {
        pushRange(out, dataStartSector + (runStartCluster - 2) * spc, runLen * spc);
    }
    if (bitmapOkOut) *bitmapOkOut = !fat.hadReadError;
    mergeSectorRangesInPlace(out);
    return out;
}

std::vector<SectorRange> buildVmfsUnallocated(DiskReader& reader, uint64_t volOffsetBytes,
                                              uint64_t volSizeBytes,
                                              bool* bitmapOkOut = nullptr) {
    if (bitmapOkOut) *bitmapOkOut = false;
    std::vector<SectorRange> out;
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    VmfsParser vmfs;
    if (!vmfs.open(reader, volOffsetBytes)) return out;
    std::vector<std::pair<uint64_t, uint64_t>> byteRuns;
    if (!vmfs.freeFileBlockRanges(volSizeBytes, byteRuns)) return out;
    for (const auto& [rel, len] : byteRuns) {
        if (len == 0 || rel > UINT64_MAX - volOffsetBytes) continue;
        const uint64_t absStart = volOffsetBytes + rel;
        const uint64_t startSector = absStart / sectorSize;
        const uint64_t endSector = (absStart + len + sectorSize - 1) / sectorSize;
        if (endSector > startSector) pushRange(out, startSector, endSector - startSector);
    }
    if (bitmapOkOut) *bitmapOkOut = true;
    mergeSectorRangesInPlace(out);
    return out;
}

bool hasUnallocatedBitmapBuilder(VolumeFsKind kind) {
    switch (kind) {
        case VolumeFsKind::Ntfs:
        case VolumeFsKind::Fat:
        case VolumeFsKind::ExFat:
        case VolumeFsKind::Ext4:
        case VolumeFsKind::Vmfs:
            return true;
        default:
            return false;
    }
}

std::vector<SectorRange> buildUnallocatedRangesWithStatus(DiskReader& reader, VolumeFsKind kind,
                                                          uint64_t volumeOffsetBytes,
                                                          uint64_t volumeSizeBytes,
                                                          bool& bitmapOk) {
    bitmapOk = false;
    switch (kind) {
        case VolumeFsKind::Ntfs:
            return buildNtfsUnallocated(reader, volumeOffsetBytes, volumeSizeBytes, &bitmapOk);
        case VolumeFsKind::Fat:
            return buildFatUnallocated(reader, volumeOffsetBytes, volumeSizeBytes, &bitmapOk);
        case VolumeFsKind::ExFat:
            return buildExFatUnallocated(reader, volumeOffsetBytes, volumeSizeBytes, &bitmapOk);
        case VolumeFsKind::Ext4:
            return buildExt4Unallocated(reader, volumeOffsetBytes, volumeSizeBytes, &bitmapOk);
        case VolumeFsKind::Vmfs:
            return buildVmfsUnallocated(reader, volumeOffsetBytes, volumeSizeBytes, &bitmapOk);
        case VolumeFsKind::Refs:
        case VolumeFsKind::Apfs:
        case VolumeFsKind::Hfs:
        case VolumeFsKind::Xfs:
        case VolumeFsKind::Btrfs:
        case VolumeFsKind::Zfs:
        case VolumeFsKind::Ufs:
        case VolumeFsKind::F2fs:
        case VolumeFsKind::Lvm:
        case VolumeFsKind::Luks:
        case VolumeFsKind::Spaces:
        case VolumeFsKind::Iso9660:
        case VolumeFsKind::Udf:
        case VolumeFsKind::Unknown:
        case VolumeFsKind::Unread:
            return {};
    }
    return {};
}

} // namespace

void mergeSectorRanges(std::vector<SectorRange>& ranges) {
    mergeSectorRangesInPlace(ranges);
}

std::vector<SectorRange> buildUnallocatedRanges(DiskReader& reader, VolumeFsKind kind,
                                                uint64_t volumeOffsetBytes,
                                                uint64_t volumeSizeBytes) {
    bool bitmapOk = false;
    return buildUnallocatedRangesWithStatus(reader, kind, volumeOffsetBytes, volumeSizeBytes,
                                            bitmapOk);
}

std::vector<SectorRange> collectUnallocatedForScan(DiskReader& reader,
                                                   int64_t partitionStartSector,
                                                   uint64_t partitionSizeSectors) {
    g_unallocatedUsedFallback.store(false, std::memory_order_relaxed);
    g_unallocatedMapUnread.store(false, std::memory_order_relaxed);
    std::vector<SectorRange> out;
    if (!reader.isOpen() && !reader.hasRaidBackend()) return out;

    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    std::vector<PartitionInfo> parts;
    bool fromPartitionTable = false;
    if (partitionStartSector >= 0 && partitionSizeSectors > 0) {
        PartitionInfo p;
        p.startSector = static_cast<uint64_t>(partitionStartSector);
        p.sizeInSectors = partitionSizeSectors;
        parts.push_back(p);
    } else {
        PartitionScanner scanner(&reader);
        parts = scanner.parseTables();
        if (!parts.empty()) {
            fromPartitionTable = true;
        } else {
            PartitionInfo whole;
            whole.startSector = 0;
            whole.sizeInSectors = reader.getDiskSize() / sectorSize;
            parts.push_back(whole);
        }
    }

    // Process every discovered partition independently so a supported FS on
    // Partition 1 (e.g., EFI FAT32) never hides an unsupported/CoW FS or
    // unreadable bitmap on Partition 2 (APFS, XFS, Btrfs, ZFS, ReFS, F2FS,
    // UFS, Unknown, or corrupt/unread bitmap).
    for (const auto& part : parts) {
        if (part.sizeInSectors == 0) continue;
        const uint64_t offsetBytes = part.startSector * static_cast<uint64_t>(sectorSize);
        const uint64_t sizeBytes = part.sizeInSectors * static_cast<uint64_t>(sectorSize);
        const VolumeFsKind kind = probeVolumeAt(reader, offsetBytes, sectorSize);
        if (hasUnallocatedBitmapBuilder(kind)) {
            bool bitmapOk = false;
            auto u = buildUnallocatedRangesWithStatus(reader, kind, offsetBytes, sizeBytes,
                                                      bitmapOk);
            if (!u.empty()) {
                out.insert(out.end(), u.begin(), u.end());
            } else if (!bitmapOk) {
                g_unallocatedUsedFallback.store(true, std::memory_order_relaxed);
                pushRange(out, part.startSector, part.sizeInSectors);
            }
        } else {
            g_unallocatedUsedFallback.store(true, std::memory_order_relaxed);
            pushRange(out, part.startSector, part.sizeInSectors);
        }
    }

    // Whole-disk table scan: append unpartitioned gaps (> 1 MiB) before,
    // between, and after partitions so data inside deleted partitions is carved.
    if (fromPartitionTable) {
        const uint64_t diskSectors = reader.getDiskSize() / sectorSize;
        const uint64_t oneMiBSectors = (1024ull * 1024ull) / sectorSize;
        std::vector<SectorRange> occupied;
        occupied.reserve(parts.size());
        for (const auto& part : parts) {
            if (part.sizeInSectors == 0 || part.startSector >= diskSectors) continue;
            const uint64_t avail = diskSectors - part.startSector;
            occupied.push_back({part.startSector, std::min<uint64_t>(part.sizeInSectors, avail)});
        }
        mergeSectorRangesInPlace(occupied);
        if (!occupied.empty()) {
            const uint64_t tableGuardSectors =
                (16384ull + 2ull * static_cast<uint64_t>(sectorSize) + sectorSize - 1ull) /
                sectorSize;
            if (occupied.front().start > tableGuardSectors) {
                const uint64_t preGap = occupied.front().start - tableGuardSectors;
                if (preGap > oneMiBSectors) {
                    pushRange(out, tableGuardSectors, preGap);
                }
            }
            for (size_t i = 0; i + 1 < occupied.size(); ++i) {
                const uint64_t endCur = occupied[i].start + occupied[i].count;
                const uint64_t startNext = occupied[i + 1].start;
                if (startNext > endCur) {
                    const uint64_t gap = startNext - endCur;
                    if (gap > oneMiBSectors) {
                        pushRange(out, endCur, gap);
                    }
                }
            }
            const uint64_t endLast = occupied.back().start + occupied.back().count;
            if (diskSectors > endLast) {
                const uint64_t tailGap = diskSectors - endLast;
                if (tailGap > oneMiBSectors) {
                    pushRange(out, endLast, tailGap);
                }
            }
        }
    }

    mergeSectorRangesInPlace(out);
    return out;
}

uint64_t totalSectorCount(const std::vector<SectorRange>& ranges) {
    uint64_t total = 0;
    for (const auto& r : ranges) total += r.count;
    return total;
}

} // namespace byteback
