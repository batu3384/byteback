#include "byteback_fs.h"
#include "fs/ntfs_util.h"
#include "fs/fat_chain.h"
#include <iostream>
#include <cstring>
#include <algorithm>
#include <vector>
#include <string>
#include <array>
#include <functional>
#include <map>
#include <unordered_map>
#include <unordered_set>

#pragma pack(push, 1)

// FAT12/16/32 Boot Sector (BPB)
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
    // FAT32 specific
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

struct FAT_DirEntry {
    uint8_t  name[11];
    uint8_t  attr;
    uint8_t  ntRes;
    uint8_t  crtTimeTenth;
    uint16_t crtTime;
    uint16_t crtDate;
    uint16_t lstAccDate;
    uint16_t fstClusHI;
    uint16_t wrtTime;
    uint16_t wrtDate;
    uint16_t fstClusLO;
    uint32_t fileSize;
};

struct FAT_LFNEntry {
    uint8_t  ord;
    uint16_t name1[5];
    uint8_t  attr; // 0x0F
    uint8_t  type; // 0x00
    uint8_t  chksum;
    uint16_t name2[6];
    uint16_t fstClusLO;
    uint16_t name3[2];
};

// exFAT Directory Entries
struct ExFAT_GenericEntry {
    uint8_t entryType;
    uint8_t data[31];
};

#pragma pack(pop)

namespace byteback {


namespace {

uint16_t fatLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t fatLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t fatLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

// Convert a byte span [byteOff, byteOff + byteLen) into a reader-sector DataRun.
// Preserves byteOffset and byteCount whenever bps != readerSecSize produces
// sub-sector starts or non-multiple lengths (e.g. 512B FAT clusters on 4Kn).
FileRecord::DataRun makeFatSectorRun(uint64_t byteOff, uint64_t byteLen, uint32_t readerSecSize) {
    if (readerSecSize == 0) readerSecSize = 512;
    FileRecord::DataRun r{};
    r.startSector = byteOff / readerSecSize;
    const uint64_t skip = byteOff % readerSecSize;
    const uint64_t need = byteLen + skip;
    r.sectorCount = (need + readerSecSize - 1) / readerSecSize;
    if (r.sectorCount == 0 && byteLen > 0) r.sectorCount = 1;
    if (skip > 0 || (byteLen % readerSecSize) != 0) {
        r.byteOffset = skip;
        r.byteCount = byteLen;
    }
    return r;
}

// MS exFAT Specification Section 6.3.3.2 EntrySetChecksum.
// For deleted entry sets (0x05/0x40/0x41), exFAT clears bit 7 on byte 0 of
// each 32-byte entry without recomputing SetChecksum; pass forceInUseBit=true
// to restore bit 7 when validating deleted sets.
uint16_t computeExfatSetChecksum(const uint8_t* entries, size_t byteLen, bool forceInUseBit) {
    uint16_t checksum = 0;
    for (size_t i = 0; i < byteLen; ++i) {
        if (i == 2 || i == 3) continue; // skip SetChecksum field in 0x85 entry
        uint8_t b = entries[i];
        if (forceInUseBit && (i % 32u) == 0u) b = static_cast<uint8_t>(b | 0x80u);
        checksum = static_cast<uint16_t>(((checksum & 1u) ? 0x8000u : 0u) + (checksum >> 1) + b);
    }
    return checksum;
}

// CA-002 fix: convert a FAT/exFAT cluster chain into reader-sector runs using
// exact byte offsets so bps != reader.getSectorSize() (e.g. 512B on 4Kn or
// 4K FAT on 512e) never shifts offsets by 8x.
std::vector<FileRecord::DataRun> buildRunsFromChain(
    DiskReader& reader, uint64_t fatStartBytes, uint32_t bytesPerSector,
    int fatBits, uint32_t firstCluster, uint64_t clusterBytes,
    uint64_t dataStartBytes, uint32_t readerSecSize, size_t maxClusters,
    bool* chainUnread = nullptr) {

    if (readerSecSize == 0) readerSecSize = 512;
    uint64_t cachedFatSec = UINT64_MAX;
    std::vector<uint8_t> sec(bytesPerSector);
    std::vector<uint8_t> nextSec(bytesPerSector);
    uint64_t cachedNextSec = UINT64_MAX;

    fat::FatEntryReader readEntry = [&](uint32_t cluster) -> uint32_t {
        if (bytesPerSector < 4) return fat::kFatUnread;
        const uint64_t byteOffset = (fatBits == 12) ? (static_cast<uint64_t>(cluster) * 3 / 2)
                                  : (fatBits == 16) ? (static_cast<uint64_t>(cluster) * 2)
                                                    : (static_cast<uint64_t>(cluster) * 4);
        const uint64_t fatSecIdx = byteOffset / bytesPerSector;
        const uint32_t off = static_cast<uint32_t>(byteOffset % bytesPerSector);
        if (fatBits >= 32 && off + 4 > bytesPerSector) return fat::kFatUnread;
        if (fatBits == 16 && off + 2 > bytesPerSector) return fat::kFatUnread;
        if (fatSecIdx != cachedFatSec) {
            auto res = reader.readBytes(fatStartBytes + fatSecIdx * bytesPerSector,
                                        bytesPerSector, sec.data());
            if (!readComplete(res, bytesPerSector)) {
                cachedFatSec = UINT64_MAX;
                return fat::kFatUnread;
            }
            cachedFatSec = fatSecIdx;
        }
        if (fatBits == 64) return fatLe32(sec.data() + off);
        if (fatBits == 32) return fatLe32(sec.data() + off) & 0x0FFFFFFFu;
        if (fatBits == 16) return fatLe16(sec.data() + off);
        // FAT12: a 12-bit entry can straddle the last byte of one sector and byte 0 of the next.
        uint8_t b0 = sec[off];
        uint8_t b1 = 0;
        if (off + 1 < bytesPerSector) {
            b1 = sec[off + 1];
        } else {
            if (fatSecIdx + 1 != cachedNextSec) {
                auto nextRes = reader.readBytes(fatStartBytes + (fatSecIdx + 1) * bytesPerSector,
                                                bytesPerSector, nextSec.data());
                if (!readComplete(nextRes, bytesPerSector)) {
                    cachedNextSec = UINT64_MAX;
                    return fat::kFatUnread;
                }
                cachedNextSec = fatSecIdx + 1;
            }
            b1 = nextSec[0];
        }
        const uint32_t v = static_cast<uint32_t>(b0) | (static_cast<uint32_t>(b1) << 8);
        return (cluster & 1u) ? (v >> 4) : (v & 0xFFFu);
    };

    bool unread = false;
    // Pass spc=1, dataStart=0 so ChainRun yields exact 0-based cluster indices,
    // allowing contiguous clusters to coalesce cleanly before reader-sector conversion.
    auto chain = fat::chainRuns(std::move(readEntry), fatBits, firstCluster,
                                1u, 0ull, maxClusters, &unread);
    if (chainUnread && unread) *chainUnread = true;

    std::vector<std::pair<uint64_t, uint64_t>> clusSpans;
    clusSpans.reserve(chain.size());
    for (const auto& c : chain) {
        if (!clusSpans.empty() && clusSpans.back().first + clusSpans.back().second == c.startSector) {
            clusSpans.back().second += c.sectorCount;
        } else {
            clusSpans.push_back({c.startSector, c.sectorCount});
        }
    }

    std::vector<FileRecord::DataRun> runs;
    runs.reserve(clusSpans.size());
    for (const auto& sp : clusSpans) {
        const uint64_t segByteOff = dataStartBytes + sp.first * clusterBytes;
        const uint64_t segBytes = sp.second * clusterBytes;
        runs.push_back(makeFatSectorRun(segByteOff, segBytes, readerSecSize));
    }
    return runs;
}

std::string fatExtension(const std::string& name) {
    size_t dot = name.find_last_of('.');
    if (dot == std::string::npos || dot + 1 >= name.size()) return "";
    return name.substr(dot + 1);
}

std::string fatCategoryForName(const std::string& name) {
    std::string ext = fatExtension(name);
    for (char& c : ext) c = static_cast<char>(::tolower(static_cast<unsigned char>(c)));
    if (ext.empty()) return "Other";
    auto in = [&](const char* list) {
        std::string l(list);
        size_t pos = 0;
        while (pos < l.size()) {
            size_t comma = l.find(',', pos);
            std::string item = l.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
            if (item == ext) return true;
            if (comma == std::string::npos) break;
            pos = comma + 1;
        }
        return false;
    };
    if (in("jpg,jpeg,png,gif,bmp,tif,tiff,webp,heic,heif,avif,svg,raf,jp2,cr2,cr3,nef,arw,dng,orf,rw2")) return "Image";
    if (in("mp4,avi,mkv,mov,flv,wmv,mpg,mpeg,3gp,webm,m4v")) return "Video";
    if (in("mp3,wav,flac,ogg,aac,wma,m4a,opus")) return "Audio";
    if (in("doc,docx,pdf,txt,xls,xlsx,ppt,pptx,rtf,odt,ods,odp,csv,md,json,xml,html,htm")) return "Document";
    if (in("zip,rar,7z,gz,bz2,xz,tar,iso,cab")) return "Archive";
    if (in("exe,dll,sys,elf,msi")) return "Executable";
    return "Other";
}

uint64_t fatRunBytes(const std::vector<FileRecord::DataRun>& runs, uint32_t readerSecSize) {
    if (readerSecSize == 0) readerSecSize = 512;
    uint64_t n = 0;
    for (const auto& r : runs) n += dataRunPayloadBytes(r, readerSecSize, r.byteOffset);
    return n;
}

uint32_t readFatEntry(DiskReader& reader, uint64_t fatStartBytes, uint32_t bytesPerSector,
                      int fatBits, uint32_t cluster) {
    if (cluster < 2 || bytesPerSector < 4) return 0;
    const uint64_t byteOffset = (fatBits == 12) ? (static_cast<uint64_t>(cluster) * 3 / 2)
                              : (fatBits == 16) ? (static_cast<uint64_t>(cluster) * 2)
                                                : (static_cast<uint64_t>(cluster) * 4);
    const uint64_t fatSecIdx = byteOffset / bytesPerSector;
    const uint32_t off = static_cast<uint32_t>(byteOffset % bytesPerSector);
    if (fatBits >= 32 && off + 4 > bytesPerSector) return fat::kFatUnread;
    if (fatBits == 16 && off + 2 > bytesPerSector) return fat::kFatUnread;
    std::vector<uint8_t> sec(bytesPerSector);
    auto res = reader.readBytes(fatStartBytes + fatSecIdx * bytesPerSector, bytesPerSector, sec.data());
    if (!readComplete(res, bytesPerSector)) return fat::kFatUnread;
    if (fatBits == 64) return fatLe32(sec.data() + off);
    if (fatBits == 32) return fatLe32(sec.data() + off) & 0x0FFFFFFFu;
    if (fatBits == 16) return fatLe16(sec.data() + off);
    uint8_t b0 = sec[off];
    uint8_t b1 = 0;
    if (off + 1 < bytesPerSector) {
        b1 = sec[off + 1];
    } else {
        std::vector<uint8_t> nextSec(bytesPerSector);
        auto nextRes = reader.readBytes(fatStartBytes + (fatSecIdx + 1) * bytesPerSector,
                                        bytesPerSector, nextSec.data());
        if (!readComplete(nextRes, bytesPerSector)) return fat::kFatUnread;
        b1 = nextSec[0];
    }
    const uint32_t v = static_cast<uint32_t>(b0) | (static_cast<uint32_t>(b1) << 8);
    return (cluster & 1u) ? (v >> 4) : (v & 0xFFFu);
}

bool fatFirstClusterFreed(uint32_t fatVal, int fatBits) {
    if (fatVal == fat::kFatUnread) return false;
    if (fatBits == 64) return fatVal == 0;
    if (fatBits == 32) return (fatVal & 0x0FFFFFFFu) == 0;
    if (fatBits == 16) return (fatVal & 0xFFFFu) == 0;
    return (fatVal & 0xFFFu) == 0;
}

void applyFatDeletedChainHint(FileRecord& fr, uint64_t fileSize, uint32_t readerSecSize, bool deleted) {
    if (!deleted || fileSize == 0) return;
    const uint64_t covered = fatRunBytes(fr.runs, readerSecSize);
    if (covered + readerSecSize < fileSize) {
        fr.confidence = std::min(fr.confidence, 35);
    }
}

void setRunsFromChain(FileRecord& fr, std::vector<FileRecord::DataRun> runs) {
    fr.runs = std::move(runs);
    if (fr.runs.empty()) return;
    fr.startSector = fr.runs.front().startSector;
    fr.startByteOffset = fr.runs.front().byteOffset;
    uint64_t end = fr.startSector;
    for (const auto& r : fr.runs) {
        const uint64_t runEnd = r.startSector + r.sectorCount;
        if (runEnd > end) end = runEnd;
    }
    fr.endSector = end;
}

bool clusterStartsNewFile(DiskReader& reader, uint64_t byteOff) {
    uint8_t hdr[8]{};
    auto res = reader.readBytes(byteOff, sizeof(hdr), hdr);
    if (ioUnread(res, sizeof(hdr))) return true;
    if (hdr[0] == 0xFF && hdr[1] == 0xD8) return true;
    if (hdr[0] == 0x89 && hdr[1] == 'P' && hdr[2] == 'N' && hdr[3] == 'G') return true;
    if (hdr[0] == 'P' && hdr[1] == 'K') return true;
    if (hdr[0] == '%' && hdr[1] == 'P' && hdr[2] == 'D' && hdr[3] == 'F') return true;
    return false;
}

bool applyBackupFatChain(FileRecord& fr, DiskReader& reader, uint64_t fatStartBytes,
                         uint64_t fatSizeBytes, uint8_t numFats, uint32_t bytesPerSector,
                         int fatBits, uint32_t firstCluster, uint64_t clusterBytes,
                         uint64_t dataStartBytes, uint32_t readerSecSize, uint64_t fileSize,
                         bool* unread) {
    if (numFats < 2 || fatSizeBytes == 0 || fileSize == 0) return false;
    for (uint8_t i = 1; i < numFats; ++i) {
        bool u = false;
        auto runs = buildRunsFromChain(reader,
                                       fatStartBytes + static_cast<uint64_t>(i) * fatSizeBytes,
                                       bytesPerSector, fatBits, firstCluster, clusterBytes,
                                       dataStartBytes, readerSecSize, 1u << 20, &u);
        if (fatRunBytes(runs, readerSecSize) < fileSize) continue;
        setRunsFromChain(fr, std::move(runs));
        if (u && unread) *unread = true;
        return true;
    }
    return false;
}

// Deleted dirent still names firstCluster + size; FAT often already 0. chainRuns
// then stops after one cluster. Contiguous undelete from the first cluster,
// stopping before a cluster that looks like a different file (JPEG SOI, etc)
// OR a cluster still ALLOCATED in the FAT or exFAT Allocation Bitmap.
void fillDeletedFatRuns(FileRecord& fr, DiskReader& reader, uint64_t fatStartBytes,
                        uint32_t firstCluster, uint64_t fileSize, uint64_t clusterBytes,
                        uint64_t dataStartBytes, uint32_t bytesPerSector, uint32_t readerSecSize,
                        int fatBits,
                        const std::function<bool(uint32_t)>& isBitmapAllocated = nullptr) {
    if (firstCluster < 2 || fileSize == 0 || clusterBytes == 0 || bytesPerSector == 0) return;
    uint64_t nClus = (fileSize + clusterBytes - 1) / clusterBytes;
    if (nClus == 0) nClus = 1;
    if (nClus > (1u << 20)) nClus = 1u << 20;
    if (isBitmapAllocated && isBitmapAllocated(firstCluster)) {
        fr.runs.clear();
        fr.confidence = std::min(fr.confidence, 25);
        return;
    }
    uint64_t keep = 1;
    for (uint64_t i = 1; i < nClus; ++i) {
        const uint32_t cl = firstCluster + static_cast<uint32_t>(i);
        if (isBitmapAllocated && isBitmapAllocated(cl)) break; // live cluster in bitmap
        const uint32_t fatVal = readFatEntry(reader, fatStartBytes, bytesPerSector, fatBits, cl);
        if (fatVal != fat::kFatUnread && fatVal != 0) break; // allocated to a live file
        const uint64_t byteOff = dataStartBytes + static_cast<uint64_t>(cl - 2) * clusterBytes;
        if (clusterStartsNewFile(reader, byteOff)) break;
        keep = i + 1;
    }
    const uint64_t startByteOff = dataStartBytes + static_cast<uint64_t>(firstCluster - 2) * clusterBytes;
    setRunsFromChain(fr, {makeFatSectorRun(startByteOff, keep * clusterBytes, readerSecSize)});
}

bool validFatShortNameChars(const uint8_t name[11], bool deleted) {
    const int start = deleted ? 1 : 0;
    bool anyNonSpace = false;
    for (int i = start; i < 11; ++i) {
        const uint8_t c = name[i];
        if (c == ' ') continue;
        if (c < 0x20 || c == 0x7F || c == '"' || c == '*' || c == '/' || c == ':' ||
            c == '<' || c == '>' || c == '?' || c == '\\' || c == '|') {
            return false;
        }
        anyNonSpace = true;
    }
    return anyNonSpace;
}

constexpr uint64_t kMaxOrphanScanClusters = 131072ull;
constexpr uint64_t kMaxOrphanScanBytes = 512ull * 1024 * 1024;
constexpr size_t kMaxOrphanFiles = 65536u;

} // namespace

FATParser::FATParser() {}
FATParser::~FATParser() {}

static std::string formatFATName(const uint8_t name[11]) {
    std::string s;
    for (int i = 0; i < 8; ++i) {
        if (name[i] == ' ' || name[i] == 0) break;
        s += static_cast<char>(name[i]);
    }
    std::string ext;
    for (int i = 8; i < 11; ++i) {
        if (name[i] == ' ' || name[i] == 0) break;
        ext += static_cast<char>(name[i]);
    }
    if (!ext.empty()) s += "." + ext;
    return s;
}

static std::string formatFatVolumeLabel(const uint8_t name[11]) {
    int n = 11;
    while (n > 0 && (name[n - 1] == ' ' || name[n - 1] == 0)) --n;
    if (n <= 0) return {};
    return std::string(reinterpret_cast<const char*>(name), static_cast<size_t>(n));
}

// VFAT short-name checksum (used to validate that a chain of LFN entries
// belongs to the following 8.3 entry). Algorithm per Microsoft FAT spec.
static uint8_t lfnChecksum(const uint8_t shortName[11]) {
    uint8_t sum = 0;
    for (int i = 0; i < 11; ++i) {
        sum = ((sum & 1) << 7) + (sum >> 1) + shortName[i];
    }
    return sum;
}

// Reassemble UTF-16 LFN fragments collected in reverse order into a UTF-8-ish
// string. We only emit the BMP subset that fits in a single byte (ASCII range
// and Latin-1); other code points are replaced with '?' to stay compatible with
// the existing ASCII-only pipeline. A full UTF-8 transcoder is on the roadmap
// (Faz 1, NTFS UTF-16 names).
static std::string lfnToString(const std::vector<uint16_t>& utf16) {
    size_t n = utf16.size();
    while (n > 0 && (utf16[n - 1] == 0 || utf16[n - 1] == 0xFFFF)) --n;
    if (n == 0) return {};
    return ntfs::utf16leToUtf8(utf16.data(), n);
}

struct LfnAcc {
    std::map<uint8_t, std::array<uint16_t, 13>> fragments;
    uint8_t checksumSeen = 0;
    std::vector<std::array<uint16_t, 13>> deletedSeq;

    void clear() {
        fragments.clear();
        deletedSeq.clear();
        checksumSeen = 0;
    }

    void add(const FAT_LFNEntry* lfn, bool deleted) {
        std::array<uint16_t, 13> chars{};
        for (int i = 0; i < 5; ++i) chars[i] = lfn->name1[i];
        for (int i = 0; i < 6; ++i) chars[5 + i] = lfn->name2[i];
        for (int i = 0; i < 2; ++i) chars[11 + i] = lfn->name3[i];
        if (deleted) {
            deletedSeq.push_back(chars);
            return;
        }
        fragments[lfn->ord & 0x3F] = chars;
        checksumSeen = lfn->chksum;
    }

    std::string resolve(const uint8_t shortName[11], bool deleted) const {
        if (!fragments.empty() && lfnChecksum(shortName) == checksumSeen) {
            std::vector<uint16_t> full;
            for (const auto& kv : fragments)
                for (uint16_t c : kv.second) full.push_back(c);
            std::string s = lfnToString(full);
            if (!s.empty()) return s;
        }
        if (deleted && !deletedSeq.empty()) {
            std::vector<uint16_t> full;
            for (auto it = deletedSeq.rbegin(); it != deletedSeq.rend(); ++it)
                for (uint16_t c : *it) full.push_back(c);
            return lfnToString(full);
        }
        return {};
    }
};

void emitFatVolumeLabel(FileSystemParser::FileRecordCallback& callback,
                        const uint8_t name[11], uint64_t startSector, int status) {
    std::string label = formatFatVolumeLabel(name);
    if (label.empty()) return;
    FileRecord fr;
    fr.id = -1;
    fr.name = std::move(label);
    fr.path = "/";
    fr.status = status;
    fr.confidence = 5;
    fr.category = "System";
    fr.source = "fat_vol_label";
    fr.startSector = startSector;
    fr.endSector = startSector + 1;
    callback(fr);
}

void emitFatDirUnread(FileSystemParser::FileRecordCallback& callback, uint64_t startSector) {
    FileRecord fr;
    fr.id = -1;
    fr.name = "FAT_DirectoryUnread";
    fr.path = "/fat-dir-unread/";
    fr.status = 0;
    fr.confidence = 20;
    fr.category = "System";
    fr.source = "fat_dir_unread";
    fr.startSector = startSector;
    fr.endSector = startSector + 1;
    callback(fr);
}

void emitFatChainUnread(FileSystemParser::FileRecordCallback& callback, uint64_t startSector) {
    FileRecord fr;
    fr.id = -1;
    fr.name = "FAT_ChainUnread";
    fr.path = "/fat-chain-unread/";
    fr.status = 0;
    fr.confidence = 20;
    fr.category = "System";
    fr.source = "fat_chain_unread";
    fr.startSector = startSector;
    fr.endSector = startSector + 1;
    callback(fr);
}

bool FATParser::scan(byteback::DiskReader& reader, FileSystemParser::FileRecordCallback callback, std::atomic<bool>* isRunning) {
    return scanAt(reader, callback, isRunning, 0);
}

bool FATParser::scanAt(byteback::DiskReader& reader, FileSystemParser::FileRecordCallback callback, std::atomic<bool>* isRunning,
                       uint64_t partitionOffsetBytes) {
    if (!reader.isOpen()) return false;

    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    std::vector<uint8_t> buffer(512);
    auto res = reader.readBytes(partitionOffsetBytes, 512, buffer.data());
    if (!readComplete(res, 512)) return false;

    auto looksExfat = [](const uint8_t* b) {
        return std::memcmp(b + 3, "EXFAT   ", 8) == 0;
    };
    bool isExfat = looksExfat(buffer.data());
    if (!isExfat) {
        const uint32_t probeStrides[3] = {sectorSize, 512u, 4096u};
        std::vector<uint8_t> backup(512);
        for (uint32_t stride : probeStrides) {
            const uint64_t backupByteOff = partitionOffsetBytes + 12ull * stride;
            if (readComplete(reader.readBytes(backupByteOff, 512, backup.data()), 512) &&
                looksExfat(backup.data())) {
                isExfat = true;
                break;
            }
        }
    }
    if (isExfat) {
        parseExFAT(reader, partitionOffsetBytes, callback, isRunning);
    } else {
        parseFAT(reader, partitionOffsetBytes, callback, isRunning);
    }
    return true;
}

void FATParser::parseFAT(byteback::DiskReader& reader, uint64_t partitionOffsetBytes, FileSystemParser::FileRecordCallback callback, std::atomic<bool>* isRunning) {
    uint32_t readerSecSize = reader.getSectorSize();
    if (readerSecSize == 0) readerSecSize = 512;
    std::vector<uint8_t> buffer(512);
    auto loadBpbAtBytes = [&](uint64_t absByteOff) {
        return readComplete(reader.readBytes(absByteOff, 512, buffer.data()), 512);
    };
    if (!loadBpbAtBytes(partitionOffsetBytes)) return;

    auto bpbOk = [&]() {
        const auto* b = reinterpret_cast<const FAT_BPB*>(buffer.data());
        const uint16_t bps = b->bytesPerSector;
        return bps >= 512 && bps <= 4096 && (bps & (bps - 1)) == 0 && b->sectorsPerCluster != 0;
    };
    if (!bpbOk()) {
        uint16_t backupSec = reinterpret_cast<const FAT_BPB*>(buffer.data())->bkBootSec;
        if (backupSec == 0 || backupSec > 256) backupSec = 6;
        bool restored = false;
        const uint32_t strides[3] = {512u, readerSecSize, 4096u};
        for (uint32_t stride : strides) {
            if (loadBpbAtBytes(partitionOffsetBytes + static_cast<uint64_t>(backupSec) * stride) &&
                bpbOk()) {
                restored = true;
                break;
            }
        }
        if (!restored) return;
    }

    FAT_BPB* bpb = reinterpret_cast<FAT_BPB*>(buffer.data());

    const uint16_t bps = bpb->bytesPerSector;
    if (bps < 512 || bps > 4096 || (bps & (bps - 1)) != 0) return;
    if (bpb->sectorsPerCluster == 0) return;

    const uint32_t rootDirSectors = ((bpb->rootEntryCount * 32u) + (bps - 1u)) / bps;
    const uint32_t fatSize = (bpb->fatSize16 != 0) ? bpb->fatSize16 : bpb->fatSize32;
    if (fatSize == 0) return;

    const uint64_t fatStartBytes = partitionOffsetBytes + static_cast<uint64_t>(bpb->reservedSectorCount) * bps;
    const uint64_t fatBytes = static_cast<uint64_t>(fatSize) * bps;
    const uint64_t rootDirStartBytes = fatStartBytes + static_cast<uint64_t>(bpb->numFATs) * fatBytes;
    const uint64_t rootDirBytes = static_cast<uint64_t>(rootDirSectors) * bps;
    const uint64_t dataStartBytes = rootDirStartBytes + rootDirBytes;
    const uint64_t clusterBytes = static_cast<uint64_t>(bpb->sectorsPerCluster) * bps;

    const uint64_t totalSectors = (bpb->totalSectors16 != 0) ? bpb->totalSectors16 : bpb->totalSectors32;
    const uint64_t overheadSectors = static_cast<uint64_t>(bpb->reservedSectorCount) +
                                     static_cast<uint64_t>(bpb->numFATs) * fatSize + rootDirSectors;
    if (totalSectors <= overheadSectors) return;
    const uint64_t dataSectors = totalSectors - overheadSectors;
    const uint64_t countOfClusters = dataSectors / bpb->sectorsPerCluster;

    const bool isFat32 = countOfClusters >= 65525;
    const int volumeFatBits = isFat32 ? 32 : ((countOfClusters < 4085) ? 12 : 16);
    const uint32_t eocFloor = (volumeFatBits == 32) ? 0x0FFFFFF8u
                            : (volumeFatBits == 16) ? 0xFFF8u : 0xFF8u;
    bool chainUnread = false;

    // {cluster, directory path} — path context rides with the cluster so
    // nested files emit real paths instead of a flattened "/".
    std::vector<std::pair<uint32_t, std::string>> dirClusters;
    if (isFat32) {
        dirClusters.push_back({bpb->rootCluster, ""});
    } else {
        // Parse FAT12/16 fixed root directory sequentially.
        std::vector<uint8_t> rootBuf(static_cast<size_t>(rootDirBytes));
        auto rootRes = reader.readBytes(rootDirStartBytes, static_cast<uint32_t>(rootDirBytes), rootBuf.data());
        if (!readComplete(rootRes, rootBuf.size())) {
            emitFatDirUnread(callback, rootDirStartBytes / readerSecSize);
            return;
        }

        LfnAcc lfn;

        for (uint32_t offset = 0; offset + 32 <= rootBuf.size(); offset += 32) {
            FAT_DirEntry* entry = reinterpret_cast<FAT_DirEntry*>(rootBuf.data() + offset);
            if (entry->name[0] == 0x00) break;

            bool deleted = (entry->name[0] == 0xE5);

            if (entry->attr == 0x0F) {
                lfn.add(reinterpret_cast<FAT_LFNEntry*>(entry), deleted);
                continue;
            }

            if ((entry->attr & 0x08) != 0 && (entry->attr & 0x10) == 0) {
                int volStatus = deleted ? 0 : 1;
                if (deleted) entry->name[0] = '_';
                emitFatVolumeLabel(callback, entry->name, rootDirStartBytes / readerSecSize, volStatus);
                lfn.clear();
                continue;
            }

            int status = 1;
            int confidence = 100;
            std::string lfnName = lfn.resolve(entry->name, deleted);
            if (deleted) {
                status = 0;
                confidence = 60;
                entry->name[0] = '_';
            }

            std::string name = lfnName.empty() ? formatFATName(entry->name) : lfnName;
            lfn.clear();

            // FAT12/16 root directory entries reserve fstClusHI; only FAT32 uses it.
            uint32_t firstCluster = static_cast<uint32_t>(entry->fstClusLO);
            if (entry->attr & 0x10) {
                if (name != "." && name != "..") dirClusters.push_back({firstCluster, "/" + name});
            } else {
                int fatBits = (countOfClusters < 4085) ? 12 : 16;
                bool thisUnread = false;
                const size_t needClusters = clusterBytes > 0
                    ? std::max<size_t>(65536u, static_cast<size_t>((static_cast<uint64_t>(entry->fileSize) + clusterBytes - 1) / clusterBytes) + 16u)
                    : 65536u;
                auto runs16 = buildRunsFromChain(reader, fatStartBytes, bps, fatBits,
                                                 firstCluster, clusterBytes,
                                                 dataStartBytes, readerSecSize, needClusters, &thisUnread);
                FileRecord fr;
                fr.id = -1;
                fr.parentId = 0;
                fr.name = name;
                fr.extension = fatExtension(name);
                fr.sizeBytes = entry->fileSize;
                if (!runs16.empty()) {
                    setRunsFromChain(fr, std::move(runs16));
                } else {
                    const uint64_t fallbackOff = dataStartBytes +
                        static_cast<uint64_t>(std::max<uint32_t>(firstCluster, 2u) - 2u) * clusterBytes;
                    const uint64_t needClus = clusterBytes > 0
                        ? (static_cast<uint64_t>(entry->fileSize) + clusterBytes - 1) / clusterBytes
                        : 0;
                    fr.startSector = fallbackOff / readerSecSize;
                    fr.startByteOffset = fallbackOff % readerSecSize;
                    fr.endSector = (fallbackOff + needClus * clusterBytes + readerSecSize - 1) / readerSecSize;
                }
                fr.path = "/" + name;
                fr.status = status;
                fr.confidence = confidence;
                if (deleted && fatRunBytes(fr.runs, readerSecSize) < entry->fileSize &&
                    fatFirstClusterFreed(readFatEntry(reader, fatStartBytes, bps, fatBits, firstCluster), fatBits)) {
                    if (!applyBackupFatChain(fr, reader, fatStartBytes, fatBytes, bpb->numFATs, bps,
                                             fatBits, firstCluster, clusterBytes,
                                             dataStartBytes, readerSecSize, entry->fileSize, &thisUnread)) {
                        fillDeletedFatRuns(fr, reader, fatStartBytes, firstCluster,
                                           entry->fileSize, clusterBytes,
                                           dataStartBytes, bps, readerSecSize, fatBits);
                    }
                }
                applyFatDeletedChainHint(fr, entry->fileSize, readerSecSize, deleted);
                if (thisUnread) {
                    chainUnread = true;
                    fr.confidence = std::min(fr.confidence, 35);
                }
                fr.category = fatCategoryForName(name);
                fr.source = "fat";
                fr.createdAt = fat::dosTimestampToUnix(entry->crtDate, entry->crtTime);
                fr.modifiedAt = fat::dosTimestampToUnix(entry->wrtDate, entry->wrtTime);
                callback(fr);
            }
        }
    }

    // Shared cached FAT reader for cluster-backed directories & orphan carving.
    bool dirUnread = false;
    std::unordered_map<uint64_t, std::vector<uint8_t>> fatSectorCache;
    auto readCachedFatSector = [&](uint64_t fatSecIdx, bool markUnread) -> const std::vector<uint8_t>* {
        auto cacheIt = fatSectorCache.find(fatSecIdx);
        if (cacheIt == fatSectorCache.end()) {
            if (fatSectorCache.size() >= 512) fatSectorCache.clear();
            std::vector<uint8_t> secBuf(bps);
            if (!readComplete(reader.readBytes(fatStartBytes + fatSecIdx * static_cast<uint64_t>(bps),
                                               bps, secBuf.data()), bps)) {
                if (markUnread) dirUnread = true;
                return nullptr;
            }
            cacheIt = fatSectorCache.emplace(fatSecIdx, std::move(secBuf)).first;
        }
        return &cacheIt->second;
    };
    auto getNextCluster = [&](uint32_t cluster, bool markUnread = true) -> uint32_t {
        if (cluster < 2) return eocFloor;
        const uint64_t fatOffset = (volumeFatBits == 12) ? (static_cast<uint64_t>(cluster) * 3 / 2)
                                 : (volumeFatBits == 16) ? (static_cast<uint64_t>(cluster) * 2)
                                                         : (static_cast<uint64_t>(cluster) * 4);
        const uint64_t fatSecIdx = fatOffset / bps;
        const uint32_t entOffset = static_cast<uint32_t>(fatOffset % bps);
        const auto* sec = readCachedFatSector(fatSecIdx, markUnread);
        if (!sec) return eocFloor;
        if (volumeFatBits == 32) {
            if (entOffset + 4 > bps) return eocFloor;
            return fatLe32(sec->data() + entOffset) & 0x0FFFFFFFu;
        }
        if (volumeFatBits == 16) {
            if (entOffset + 2 > bps) return eocFloor;
            return fatLe16(sec->data() + entOffset);
        }
        uint8_t b0 = (*sec)[entOffset];
        uint8_t b1 = 0;
        if (entOffset + 1 < bps) {
            b1 = (*sec)[entOffset + 1];
        } else {
            const auto* nextSec = readCachedFatSector(fatSecIdx + 1, markUnread);
            if (!nextSec) return eocFloor;
            b1 = (*nextSec)[0];
        }
        const uint32_t v = static_cast<uint32_t>(b0) | (static_cast<uint32_t>(b1) << 8);
        return (cluster & 1u) ? (v >> 4) : (v & 0xFFFu);
    };

    std::unordered_set<uint32_t> visitedDirs;
    const uint32_t bytesPerCluster = static_cast<uint32_t>(clusterBytes);
    if (!dirClusters.empty() && bytesPerCluster >= 32) {
        std::vector<uint8_t> clusterBuf(bytesPerCluster);
        LfnAcc lfn32;

        while (!dirClusters.empty()) {
            if (isRunning && !(*isRunning)) break;
            const auto [currentCluster, curPath] = dirClusters.back();
            dirClusters.pop_back();
            if (currentCluster < 2 || !visitedDirs.insert(currentCluster).second) continue;

            std::unordered_set<uint32_t> chainSeen;
            uint32_t clus = currentCluster;
            while (clus >= 2 && clus < eocFloor) {
                if (isRunning && !(*isRunning)) break;
                if (!chainSeen.insert(clus).second) break;
                visitedDirs.insert(clus);
                const uint64_t clusByteOff = dataStartBytes + static_cast<uint64_t>(clus - 2) * clusterBytes;
                auto clusRes = reader.readBytes(clusByteOff, bytesPerCluster, clusterBuf.data());
                if (!readComplete(clusRes, bytesPerCluster)) {
                    dirUnread = true;
                    clus = getNextCluster(clus);
                    continue;
                }

                for (uint32_t offset = 0; offset + 32 <= bytesPerCluster; offset += 32) {
                    FAT_DirEntry* entry = reinterpret_cast<FAT_DirEntry*>(clusterBuf.data() + offset);
                    if (entry->name[0] == 0x00) break;

                    bool deleted = (entry->name[0] == 0xE5);

                    if (entry->attr == 0x0F) {
                        lfn32.add(reinterpret_cast<FAT_LFNEntry*>(entry), deleted);
                        continue;
                    }

                    if ((entry->attr & 0x08) != 0 && (entry->attr & 0x10) == 0) {
                        int volStatus = deleted ? 0 : 1;
                        if (deleted) entry->name[0] = '_';
                        emitFatVolumeLabel(callback, entry->name, clusByteOff / readerSecSize, volStatus);
                        lfn32.clear();
                        continue;
                    }

                    int status = 1;
                    int confidence = 100;
                    std::string lfnName = lfn32.resolve(entry->name, deleted);
                    if (deleted) {
                        status = 0;
                        confidence = 60;
                        entry->name[0] = '_';
                    }

                    std::string name = lfnName.empty() ? formatFATName(entry->name) : lfnName;
                    lfn32.clear();

                    if (name == "." || name == "..") continue;

                    uint32_t firstCluster = isFat32
                        ? (entry->fstClusLO | (static_cast<uint32_t>(entry->fstClusHI) << 16))
                        : static_cast<uint32_t>(entry->fstClusLO);
                    if (entry->attr & 0x10) {
                        if (firstCluster >= 2) dirClusters.push_back({firstCluster, curPath + "/" + name});
                    } else {
                        bool thisUnread = false;
                        const size_t needClusters = clusterBytes > 0
                            ? std::min<size_t>(
                                  std::max<size_t>(65536u, static_cast<size_t>((static_cast<uint64_t>(entry->fileSize) + clusterBytes - 1) / clusterBytes) + 16u),
                                  std::max<size_t>(65536u, static_cast<size_t>(countOfClusters)))
                            : 65536u;
                        auto runs32 = buildRunsFromChain(reader, fatStartBytes, bps, volumeFatBits,
                                                         firstCluster, clusterBytes,
                                                         dataStartBytes, readerSecSize, needClusters, &thisUnread);
                        FileRecord fr;
                        fr.id = -1;
                        fr.parentId = 0;
                        fr.name = name;
                        fr.extension = fatExtension(name);
                        fr.sizeBytes = entry->fileSize;
                        if (!runs32.empty()) {
                            setRunsFromChain(fr, std::move(runs32));
                        } else {
                            const uint64_t fallbackOff = dataStartBytes +
                                static_cast<uint64_t>(std::max<uint32_t>(firstCluster, 2u) - 2u) * clusterBytes;
                            const uint64_t needClus = clusterBytes > 0
                                ? (static_cast<uint64_t>(entry->fileSize) + clusterBytes - 1) / clusterBytes
                                : 0;
                            fr.startSector = fallbackOff / readerSecSize;
                            fr.startByteOffset = fallbackOff % readerSecSize;
                            fr.endSector = (fallbackOff + needClus * clusterBytes + readerSecSize - 1) / readerSecSize;
                        }
                        fr.path = curPath + "/" + name;
                        fr.status = status;
                        fr.confidence = confidence;
                        if (deleted && fatRunBytes(fr.runs, readerSecSize) < entry->fileSize &&
                            fatFirstClusterFreed(readFatEntry(reader, fatStartBytes, bps, volumeFatBits, firstCluster), volumeFatBits)) {
                            if (!applyBackupFatChain(fr, reader, fatStartBytes, fatBytes, bpb->numFATs, bps,
                                                     volumeFatBits, firstCluster, clusterBytes,
                                                     dataStartBytes, readerSecSize, entry->fileSize, &thisUnread)) {
                                fillDeletedFatRuns(fr, reader, fatStartBytes, firstCluster,
                                                   entry->fileSize, clusterBytes,
                                                   dataStartBytes, bps, readerSecSize, volumeFatBits);
                            }
                        }
                        applyFatDeletedChainHint(fr, entry->fileSize, readerSecSize, deleted);
                        if (thisUnread) {
                            chainUnread = true;
                            fr.confidence = std::min(fr.confidence, 35);
                        }
                        fr.category = fatCategoryForName(name);
                        fr.source = "fat";
                        fr.createdAt = fat::dosTimestampToUnix(entry->crtDate, entry->crtTime);
                        fr.modifiedAt = fat::dosTimestampToUnix(entry->wrtDate, entry->wrtTime);
                        callback(fr);
                    }
                }

                clus = getNextCluster(clus);
            }
            lfn32.clear();
        }
        if (dirUnread) emitFatDirUnread(callback, dataStartBytes / readerSecSize);
    }

    // Quick-Format Orphan Subdirectory Carving (FAT32): bounded cluster-aligned
    // pass over unallocated data clusters detecting valid ".          " / "..         "
    // subdirectory headers and emitting recovered files under /OrphanDir_<cluster>/...
    if (isFat32 && bytesPerCluster >= 96 && countOfClusters > 0) {
        const uint64_t diskSize = reader.getDiskSize();
        const uint64_t maxDiskClus = (diskSize > dataStartBytes)
            ? (diskSize - dataStartBytes) / clusterBytes
            : countOfClusters;
        const uint64_t maxByBytes = kMaxOrphanScanBytes / clusterBytes;
        const uint64_t scanLimit = std::min<uint64_t>(
            std::min<uint64_t>(countOfClusters, maxDiskClus),
            std::min<uint64_t>(kMaxOrphanScanClusters, std::max<uint64_t>(1ull, maxByBytes)));
        const uint64_t chunkClusters = std::max<uint64_t>(1ull, (1ull << 20) / clusterBytes);
        std::vector<uint8_t> chunkBuf(static_cast<size_t>(chunkClusters * clusterBytes));
        size_t orphanEmitted = 0;

        for (uint64_t baseIdx = 0; baseIdx < scanLimit && orphanEmitted < kMaxOrphanFiles;
             baseIdx += chunkClusters) {
            if (isRunning && !(*isRunning)) break;
            const uint64_t takeClus = std::min<uint64_t>(chunkClusters, scanLimit - baseIdx);
            const uint32_t readLen = static_cast<uint32_t>(takeClus * clusterBytes);
            const uint64_t chunkOff = dataStartBytes + baseIdx * clusterBytes;
            if (!readComplete(reader.readBytes(chunkOff, readLen, chunkBuf.data()), readLen)) {
                continue;
            }
            for (uint64_t k = 0; k < takeClus && orphanEmitted < kMaxOrphanFiles; ++k) {
                const uint32_t clus = static_cast<uint32_t>(2ull + baseIdx + k);
                if (visitedDirs.count(clus)) continue;
                const uint8_t* cdata = chunkBuf.data() + static_cast<size_t>(k * clusterBytes);
                // Fast reject: check "." and ".." directory entries at offsets 0 and 32.
                if (std::memcmp(cdata, ".          ", 11) != 0) continue;
                if (std::memcmp(cdata + 32, "..         ", 11) != 0) continue;
                const auto* e0 = reinterpret_cast<const FAT_DirEntry*>(cdata);
                const auto* e1 = reinterpret_cast<const FAT_DirEntry*>(cdata + 32);
                if ((e0->attr & 0x10) == 0 || (e0->attr & 0x08) != 0 || e0->attr == 0x0F || e0->fileSize != 0) continue;
                if ((e1->attr & 0x10) == 0 || (e1->attr & 0x08) != 0 || e1->attr == 0x0F || e1->fileSize != 0) continue;
                const uint32_t dotClus = e0->fstClusLO | (static_cast<uint32_t>(e0->fstClusHI) << 16);
                const uint32_t dotDotClus = e1->fstClusLO | (static_cast<uint32_t>(e1->fstClusHI) << 16);
                if (dotClus < 2 || dotClus >= countOfClusters + 2) continue;
                if (dotDotClus >= countOfClusters + 2) continue;
                // Only carve unallocated clusters (FAT entry == 0).
                const uint32_t fatVal = getNextCluster(clus, false);
                if (fatVal != 0) continue;

                LfnAcc orphanLfn;
                const std::string dirPrefix = "/OrphanDir_" + std::to_string(clus);
                for (uint32_t offset = 64; offset + 32 <= bytesPerCluster && orphanEmitted < kMaxOrphanFiles;
                     offset += 32) {
                    FAT_DirEntry entCopy{};
                    std::memcpy(&entCopy, cdata + offset, sizeof(entCopy));
                    if (entCopy.name[0] == 0x00) break;
                    const bool deleted = (entCopy.name[0] == 0xE5);
                    if (entCopy.attr == 0x0F) {
                        orphanLfn.add(reinterpret_cast<const FAT_LFNEntry*>(&entCopy), deleted);
                        continue;
                    }
                    if ((entCopy.attr & 0xC0) != 0 || (entCopy.attr & 0x08) != 0) {
                        orphanLfn.clear();
                        continue;
                    }
                    if (!validFatShortNameChars(entCopy.name, deleted)) {
                        orphanLfn.clear();
                        continue;
                    }
                    std::string lfnName = orphanLfn.resolve(entCopy.name, deleted);
                    orphanLfn.clear();
                    if (deleted) entCopy.name[0] = '_';
                    std::string name = lfnName.empty() ? formatFATName(entCopy.name) : lfnName;
                    if (name.empty() || name == "." || name == "..") continue;
                    if (entCopy.attr & 0x10) continue; // subdirectory entry; its own cluster will be carved
                    const uint32_t firstCluster =
                        entCopy.fstClusLO | (static_cast<uint32_t>(entCopy.fstClusHI) << 16);
                    if (firstCluster >= countOfClusters + 2) continue;
                    if (entCopy.fileSize > 0 && firstCluster < 2) continue;

                    FileRecord fr;
                    fr.id = -1;
                    fr.parentId = 0;
                    fr.name = name;
                    fr.extension = fatExtension(name);
                    fr.sizeBytes = entCopy.fileSize;
                    fr.path = dirPrefix + "/" + name;
                    fr.status = 0;
                    fr.confidence = 55;
                    fr.category = fatCategoryForName(name);
                    fr.source = "fat_orphan_dir";
                    fr.createdAt = fat::dosTimestampToUnix(entCopy.crtDate, entCopy.crtTime);
                    fr.modifiedAt = fat::dosTimestampToUnix(entCopy.wrtDate, entCopy.wrtTime);
                    if (firstCluster >= 2 && entCopy.fileSize > 0) {
                        fillDeletedFatRuns(fr, reader, fatStartBytes, firstCluster,
                                           entCopy.fileSize, clusterBytes,
                                           dataStartBytes, bps, readerSecSize, volumeFatBits);
                        applyFatDeletedChainHint(fr, entCopy.fileSize, readerSecSize, true);
                    }
                    callback(fr);
                    ++orphanEmitted;
                }
            }
        }
    }

    if (chainUnread) emitFatChainUnread(callback, fatStartBytes / readerSecSize);
}

void FATParser::parseExFAT(byteback::DiskReader& reader, uint64_t partitionOffsetBytes, FileSystemParser::FileRecordCallback callback, std::atomic<bool>* isRunning) {
    uint32_t readerSecSize = reader.getSectorSize();
    if (readerSecSize == 0) readerSecSize = 512;
    std::vector<uint8_t> buffer(512);
    auto loadExfatBpbAtBytes = [&](uint64_t absByteOff) {
        return readComplete(reader.readBytes(absByteOff, 512, buffer.data()), 512) &&
               std::memcmp(buffer.data() + 3, "EXFAT   ", 8) == 0;
    };
    if (!loadExfatBpbAtBytes(partitionOffsetBytes)) {
        bool restored = false;
        const uint32_t strides[3] = {readerSecSize, 512u, 4096u};
        for (uint32_t stride : strides) {
            if (loadExfatBpbAtBytes(partitionOffsetBytes + 12ull * stride)) {
                restored = true;
                break;
            }
        }
        if (!restored) return;
    }

    ExFAT_BPB* bpb = reinterpret_cast<ExFAT_BPB*>(buffer.data());

    // Shift fields are attacker-controlled bytes; shifts >= 32 are UB and a
    // combined shift past ~25 makes clusterBuf absurdly large.
    if (bpb->bytesPerSectorShift < 9 || bpb->bytesPerSectorShift > 12 ||
        bpb->sectorsPerClusterShift > 25 ||
        bpb->bytesPerSectorShift + bpb->sectorsPerClusterShift > 25) {
        return;
    }

    const uint32_t bytesPerSector = 1u << bpb->bytesPerSectorShift;
    const uint32_t bytesPerCluster = bytesPerSector << bpb->sectorsPerClusterShift;
    const uint64_t clusterBytes = static_cast<uint64_t>(bytesPerCluster);

    const uint64_t fatStartBytes = partitionOffsetBytes + static_cast<uint64_t>(bpb->fatOffset) * bytesPerSector;
    const uint64_t fatBytes = static_cast<uint64_t>(bpb->fatLength) * bytesPerSector;
    const uint64_t dataStartBytes = partitionOffsetBytes + static_cast<uint64_t>(bpb->clusterHeapOffset) * bytesPerSector;
    bool dirUnread = false;
    bool chainUnread = false;

    std::unordered_map<uint64_t, std::vector<uint8_t>> fatCache;
    auto getNextCluster = [&](uint32_t cluster, bool markUnread = true) -> uint32_t {
        if (cluster < 2) return 0xFFFFFFFFu;
        const uint64_t fatOffset = static_cast<uint64_t>(cluster) * 4;
        const uint64_t fatSecIdx = fatOffset / bytesPerSector;
        const uint32_t entOffset = static_cast<uint32_t>(fatOffset % bytesPerSector);
        if (entOffset + 4 > bytesPerSector) return 0xFFFFFFFFu;
        auto it = fatCache.find(fatSecIdx);
        if (it == fatCache.end()) {
            if (fatCache.size() >= 512) fatCache.clear();
            std::vector<uint8_t> secBuf(bytesPerSector);
            if (!readComplete(reader.readBytes(fatStartBytes + fatSecIdx * bytesPerSector,
                                               bytesPerSector, secBuf.data()), bytesPerSector)) {
                if (markUnread) dirUnread = true;
                return 0xFFFFFFFFu;
            }
            it = fatCache.emplace(fatSecIdx, std::move(secBuf)).first;
        }
        return fatLe32(it->second.data() + entOffset);
    };

    // Pre-scan the root directory for the exFAT Allocation Bitmap (0x81) so
    // deleted NoFatChain files and orphan carving never swallow live clusters.
    std::vector<uint8_t> allocBitmap;
    {
        std::vector<uint8_t> rootProbe(bytesPerCluster);
        std::unordered_set<uint32_t> bmpRootSeen;
        uint32_t rclus = bpb->rootDirectoryCluster;
        bool foundBitmap = false;
        while (!foundBitmap && rclus >= 2 && rclus <= 0xFFFFFFF6u &&
               bmpRootSeen.size() < 256 && bmpRootSeen.insert(rclus).second) {
            const uint64_t cOff = dataStartBytes + static_cast<uint64_t>(rclus - 2) * clusterBytes;
            if (!readComplete(reader.readBytes(cOff, bytesPerCluster, rootProbe.data()), bytesPerCluster)) {
                break;
            }
            for (uint32_t off = 0; off + 32 <= bytesPerCluster; off += 32) {
                const uint8_t* e = rootProbe.data() + off;
                if (e[0] == 0x00) { foundBitmap = true; break; }
                if (e[0] == 0x81u && (e[1] & 0x01u) == 0u) {
                    const uint32_t bmpFirst = fatLe32(e + 20);
                    const uint64_t bmpLen = fatLe64(e + 24);
                    constexpr uint64_t kMaxBitmapBytes = 64ull * 1024 * 1024;
                    if (bmpFirst >= 2 && bmpLen > 0 && bmpLen <= kMaxBitmapBytes) {
                        allocBitmap.assign(static_cast<size_t>(bmpLen), 0);
                        uint64_t copied = 0;
                        uint32_t bc = bmpFirst;
                        std::unordered_set<uint32_t> bmpSeen;
                        while (copied < bmpLen && bc >= 2 && bc <= 0xFFFFFFF6u &&
                               bmpSeen.insert(bc).second) {
                            const uint32_t take = static_cast<uint32_t>(
                                std::min<uint64_t>(clusterBytes, bmpLen - copied));
                            const uint64_t bOff = dataStartBytes + static_cast<uint64_t>(bc - 2) * clusterBytes;
                            if (!readComplete(reader.readBytes(bOff, take,
                                                               allocBitmap.data() + static_cast<size_t>(copied)), take)) {
                                allocBitmap.clear();
                                break;
                            }
                            copied += take;
                            if (copied >= bmpLen) break;
                            const uint32_t nxt = getNextCluster(bc, false);
                            bc = (nxt >= 2 && nxt <= 0xFFFFFFF6u) ? nxt : (bc + 1u);
                        }
                    }
                    foundBitmap = true;
                    break;
                }
            }
            rclus = getNextCluster(rclus, false);
        }
    }

    auto isBitmapAllocated = [&](uint32_t clus) -> bool {
        if (allocBitmap.empty() || clus < 2) return false;
        const uint64_t idx = static_cast<uint64_t>(clus - 2);
        const size_t byteIdx = static_cast<size_t>(idx / 8u);
        if (byteIdx >= allocBitmap.size()) return false;
        return (allocBitmap[byteIdx] & (1u << (idx % 8u))) != 0;
    };

    struct DirJob {
        uint32_t cluster = 0;
        std::string path;
        bool noFatChain = false;
        uint64_t dataLength = 0;
    };
    std::vector<DirJob> dirJobs = {{ bpb->rootDirectoryCluster, "/", false, 0 }};
    std::vector<uint8_t> clusterBuf(bytesPerCluster);

    struct ExfatPending {
        bool active = false;
        bool isDir = false;
        bool inUse = true;
        bool noFatChain = false;
        uint8_t secondaryCount = 0;
        uint64_t created = 0;
        uint64_t modified = 0;
        uint32_t firstCluster = 0;
        uint64_t dataLength = 0;
        uint8_t nameLength = 0;
        uint16_t setChecksum = 0;
        bool haveStream = false;
        std::vector<uint16_t> name;
        std::vector<uint8_t> rawEntries;
    } pending;

    auto dosTimestampToUnix = [](uint16_t date, uint16_t time) -> int64_t {
        return fat::dosTimestampToUnix(date, time);
    };

    auto emitPending = [&](const std::string& currentPath) {
        if (!pending.active || pending.name.empty()) {
            pending = ExfatPending{};
            return;
        }
        std::string name = ntfs::utf16leToUtf8(pending.name.data(), pending.name.size());
        for (char& c : name) {
            unsigned char uc = static_cast<unsigned char>(c);
            if (uc < 0x20 || c == '/' || c == '\\' || c == ':') c = '_';
        }
        if (name.empty()) {
            pending = ExfatPending{};
            return;
        }

        bool checksumValid = false;
        if (pending.secondaryCount >= 2 &&
            pending.rawEntries.size() == static_cast<size_t>(1u + pending.secondaryCount) * 32u) {
            const uint16_t expectedChk = computeExfatSetChecksum(
                pending.rawEntries.data(), pending.rawEntries.size(), !pending.inUse);
            checksumValid = (expectedChk == pending.setChecksum);
        }

        if (pending.isDir) {
            if (pending.firstCluster >= 2) {
                std::string child = currentPath;
                if (child.empty() || child.back() != '/') child += '/';
                child += name;
                if (child.back() != '/') child += '/';
                dirJobs.push_back({pending.firstCluster, std::move(child), pending.noFatChain, pending.dataLength});
            }
        } else {
            bool thisUnread = false;
            std::vector<FileRecord::DataRun> runsex;
            const uint64_t needClus = (clusterBytes > 0 && pending.dataLength > 0)
                ? (pending.dataLength + clusterBytes - 1) / clusterBytes
                : 0;
            bool firstClusOverwritten = false;
            if (pending.noFatChain && pending.firstCluster >= 2 && needClus > 0) {
                const uint64_t maxAvail = (bpb->clusterCount > 0 && pending.firstCluster >= 2 &&
                                           pending.firstCluster - 2 < bpb->clusterCount)
                    ? static_cast<uint64_t>(bpb->clusterCount - (pending.firstCluster - 2))
                    : needClus;
                uint64_t clusCount = std::min<uint64_t>(needClus, maxAvail);
                if (!pending.inUse && !allocBitmap.empty()) {
                    // Deleted NoFatChain file: stop before any live cluster in Allocation Bitmap.
                    uint64_t safeClus = 0;
                    for (uint64_t i = 0; i < clusCount; ++i) {
                        const uint32_t cl = pending.firstCluster + static_cast<uint32_t>(i);
                        if (isBitmapAllocated(cl)) {
                            if (i == 0) firstClusOverwritten = true;
                            break;
                        }
                        safeClus = i + 1;
                    }
                    clusCount = safeClus;
                }
                if (clusCount > 0) {
                    const uint64_t segByteOff = dataStartBytes +
                        static_cast<uint64_t>(pending.firstCluster - 2) * clusterBytes;
                    runsex.push_back(makeFatSectorRun(segByteOff, clusCount * clusterBytes, readerSecSize));
                }
            } else {
                const size_t maxClus = std::max<size_t>(1u << 20, static_cast<size_t>(needClus) + 16u);
                // fatBits=64 selects exFAT's full 32-bit unmasked FAT entries (EOC >= 0xFFFFFFF8).
                runsex = buildRunsFromChain(reader, fatStartBytes, bytesPerSector, 64,
                                            pending.firstCluster, clusterBytes,
                                            dataStartBytes, readerSecSize, maxClus, &thisUnread);
            }
            FileRecord fr;
            fr.id = -1;
            fr.parentId = 0;
            fr.name = name;
            fr.extension = fatExtension(name);
            fr.sizeBytes = pending.dataLength;
            if (!runsex.empty()) {
                setRunsFromChain(fr, std::move(runsex));
            } else {
                const uint64_t fallbackOff = dataStartBytes +
                    static_cast<uint64_t>(std::max<uint32_t>(pending.firstCluster, 2u) - 2u) * clusterBytes;
                fr.startSector = fallbackOff / readerSecSize;
                fr.startByteOffset = fallbackOff % readerSecSize;
                fr.endSector = (fallbackOff + needClus * clusterBytes + readerSecSize - 1) / readerSecSize;
            }
            fr.path = currentPath;
            fr.status = pending.inUse ? 1 : 0;
            fr.confidence = pending.inUse ? (checksumValid ? 100 : 55) : (checksumValid ? 70 : 45);
            if (firstClusOverwritten) fr.confidence = std::min(fr.confidence, 25);
            if (!pending.inUse && !pending.noFatChain && fatRunBytes(fr.runs, readerSecSize) < pending.dataLength) {
                const uint32_t fatVal = getNextCluster(pending.firstCluster);
                if (fatVal == 0) {
                    if (!applyBackupFatChain(fr, reader, fatStartBytes, fatBytes, bpb->numFats,
                                             bytesPerSector, 64, pending.firstCluster, clusterBytes,
                                             dataStartBytes, readerSecSize, pending.dataLength, &thisUnread)) {
                        fillDeletedFatRuns(fr, reader, fatStartBytes, pending.firstCluster,
                                           pending.dataLength, clusterBytes, dataStartBytes,
                                           bytesPerSector, readerSecSize, 64, isBitmapAllocated);
                    }
                }
            }
            applyFatDeletedChainHint(fr, pending.dataLength, readerSecSize, !pending.inUse);
            if (thisUnread) {
                chainUnread = true;
                fr.confidence = std::min(fr.confidence, 35);
            }
            fr.category = fatCategoryForName(name);
            fr.source = "exfat";
            fr.createdAt = pending.created;
            fr.modifiedAt = pending.modified;
            callback(fr);
        }
        pending = ExfatPending{};
    };

    auto maybeEmitCompleteSet = [&](const std::string& currentPath) {
        if (pending.active && pending.haveStream && pending.nameLength > 0 &&
            pending.name.size() >= pending.nameLength) {
            emitPending(currentPath);
        }
    };

    std::unordered_set<uint32_t> visitedDirs;
    while (!dirJobs.empty()) {
        if (isRunning && !(*isRunning)) break;
        DirJob job = dirJobs.back();
        dirJobs.pop_back();
        if (!visitedDirs.insert(job.cluster).second) continue;
        const std::string currentPath = job.path;

        std::unordered_set<uint32_t> chainSeen;
        uint32_t clus = job.cluster;
        const uint64_t dirMaxClus = (job.noFatChain && clusterBytes > 0 && job.dataLength > 0)
            ? (job.dataLength + clusterBytes - 1) / clusterBytes
            : 0;
        uint64_t dirClusIdx = 0;
        while (clus >= 2 && clus <= 0xFFFFFFF6u) {
            if (isRunning && !(*isRunning)) break;
            if (!chainSeen.insert(clus).second) break;
            if (job.noFatChain && dirMaxClus > 0 && dirClusIdx >= dirMaxClus) break;
            visitedDirs.insert(clus);
            ++dirClusIdx;
            const uint64_t clusByteOff = dataStartBytes + static_cast<uint64_t>(clus - 2) * clusterBytes;
            auto clusRes = reader.readBytes(clusByteOff, bytesPerCluster, clusterBuf.data());
            if (!readComplete(clusRes, bytesPerCluster)) {
                dirUnread = true;
                clus = job.noFatChain ? (clus + 1) : getNextCluster(clus);
                continue;
            }

            for (uint32_t offset = 0; offset + 32 <= bytesPerCluster; offset += 32) {
                const uint8_t* e = clusterBuf.data() + offset;
                uint8_t type = e[0];

                if (type == 0x00) {
                    emitPending(currentPath);
                    offset = bytesPerCluster;
                    break;
                }

                uint8_t typeCode = type & 0x7F;
                bool inUse = (type & 0x80) != 0;

                if (typeCode == 0x03) {
                    uint8_t nch = e[1];
                    if (nch > 11) nch = 11;
                    if (nch > 0) {
                        std::vector<uint16_t> u(nch);
                        for (uint8_t i = 0; i < nch; ++i)
                            u[i] = fatLe16(e + 2 + i * 2);
                        const std::string label = ntfs::utf16leToUtf8(u.data(), nch);
                        if (!label.empty()) {
                            FileRecord fr;
                            fr.id = -1;
                            fr.name = label;
                            fr.path = "/";
                            fr.status = inUse ? 1 : 0;
                            fr.confidence = 5;
                            fr.category = "System";
                            fr.source = "exfat_vol_label";
                            callback(fr);
                        }
                    }
                    continue;
                }
                if (typeCode == 0x02 || (typeCode == 0x01 && !pending.active)) {
                    continue;
                }

                if (typeCode == 0x05) {
                    uint16_t newChk = fatLe16(e + 2);
                    emitPending(currentPath);
                    pending.active = true;
                    pending.inUse = inUse;
                    pending.secondaryCount = e[1];
                    pending.setChecksum = newChk;
                    pending.haveStream = false;
                    pending.name.clear();
                    pending.rawEntries.assign(e, e + 32);
                    uint16_t attr = fatLe16(e + 4);
                    pending.isDir = (attr & 0x10) != 0;
                    pending.created = dosTimestampToUnix(fatLe16(e + 8), fatLe16(e + 10));
                    pending.modified = dosTimestampToUnix(fatLe16(e + 12), fatLe16(e + 14));
                } else if (typeCode == 0x40 && pending.active &&
                           (!pending.haveStream || inUse == pending.inUse)) {
                    pending.noFatChain = (e[1] & 0x02) != 0;
                    pending.nameLength = e[3];
                    pending.firstCluster = fatLe32(e + 20);
                    pending.dataLength = fatLe64(e + 24);
                    pending.haveStream = true;
                    pending.rawEntries.insert(pending.rawEntries.end(), e, e + 32);
                    maybeEmitCompleteSet(currentPath);
                } else if (typeCode == 0x41 && pending.active) {
                    pending.rawEntries.insert(pending.rawEntries.end(), e, e + 32);
                    for (int i = 0; i < 15; ++i) {
                        if (pending.nameLength > 0 && pending.name.size() >= pending.nameLength) break;
                        uint16_t ch = fatLe16(e + 2 + i * 2);
                        if (ch == 0) break;
                        pending.name.push_back(ch);
                    }
                    maybeEmitCompleteSet(currentPath);
                }
            }
            clus = job.noFatChain ? (clus + 1) : getNextCluster(clus);
        }
        emitPending(currentPath);
    }

    // Quick-Format Orphan Subdirectory Carving (exFAT): bounded cluster-aligned
    // scan over unallocated data clusters detecting SetChecksum-valid 0x85/0xC0/0xC1
    // (or deleted 0x05/0x40/0x41) orphan directory clusters.
    if (bytesPerCluster >= 96) {
        const uint64_t diskSize = reader.getDiskSize();
        const uint64_t maxDiskClus = (diskSize > dataStartBytes)
            ? (diskSize - dataStartBytes) / clusterBytes
            : 0ull;
        const uint64_t totalClus = bpb->clusterCount > 0
            ? std::min<uint64_t>(bpb->clusterCount, maxDiskClus)
            : maxDiskClus;
        const uint64_t maxByBytes = kMaxOrphanScanBytes / clusterBytes;
        const uint64_t scanLimit = std::min<uint64_t>(
            totalClus, std::min<uint64_t>(kMaxOrphanScanClusters, std::max<uint64_t>(1ull, maxByBytes)));
        const uint64_t chunkClusters = std::max<uint64_t>(1ull, (1ull << 20) / clusterBytes);
        std::vector<uint8_t> chunkBuf(static_cast<size_t>(chunkClusters * clusterBytes));
        size_t orphanEmitted = 0;

        for (uint64_t baseIdx = 0; baseIdx < scanLimit && orphanEmitted < kMaxOrphanFiles;
             baseIdx += chunkClusters) {
            if (isRunning && !(*isRunning)) break;
            const uint64_t takeClus = std::min<uint64_t>(chunkClusters, scanLimit - baseIdx);
            const uint32_t readLen = static_cast<uint32_t>(takeClus * clusterBytes);
            const uint64_t chunkOff = dataStartBytes + baseIdx * clusterBytes;
            if (!readComplete(reader.readBytes(chunkOff, readLen, chunkBuf.data()), readLen)) {
                continue;
            }
            for (uint64_t k = 0; k < takeClus && orphanEmitted < kMaxOrphanFiles; ++k) {
                const uint32_t clus = static_cast<uint32_t>(2ull + baseIdx + k);
                if (visitedDirs.count(clus)) continue;
                if (isBitmapAllocated(clus)) continue;
                const uint8_t* cdata = chunkBuf.data() + static_cast<size_t>(k * clusterBytes);
                const uint8_t b0 = cdata[0];
                if (b0 != 0x85u && b0 != 0x05u && b0 != 0x81u && b0 != 0x82u &&
                    b0 != 0x83u && b0 != 0x03u) {
                    continue;
                }
                if (getNextCluster(clus, false) != 0) continue;

                const std::string dirPrefix = "/OrphanDir_" + std::to_string(clus);
                uint32_t off = 0;
                bool sawValidSet = false;
                while (off + 32 <= bytesPerCluster && orphanEmitted < kMaxOrphanFiles) {
                    const uint8_t* e = cdata + off;
                    const uint8_t t = e[0];
                    if (t == 0x00u) break;
                    if (t == 0x81u || t == 0x82u || t == 0x83u || t == 0x01u || t == 0x02u || t == 0x03u) {
                        off += 32;
                        continue;
                    }
                    if (t != 0x85u && t != 0x05u) {
                        if (!sawValidSet) break;
                        off += 32;
                        continue;
                    }
                    const bool inUse = (t == 0x85u);
                    const uint8_t secCount = e[1];
                    const uint32_t setBytes = static_cast<uint32_t>(1u + secCount) * 32u;
                    if (secCount < 2 || secCount > 18 || off + setBytes > bytesPerCluster) {
                        if (!sawValidSet) break;
                        off += 32;
                        continue;
                    }
                    const uint8_t expectedStreamType = inUse ? 0xC0u : 0x40u;
                    const uint8_t expectedNameType = inUse ? 0xC1u : 0x41u;
                    const uint8_t* stream = cdata + off + 32;
                    if (stream[0] != expectedStreamType) {
                        if (!sawValidSet) break;
                        off += 32;
                        continue;
                    }
                    bool namesMatchType = true;
                    for (uint8_t ni = 1; ni < secCount; ++ni) {
                        if (cdata[off + (1u + ni) * 32u] != expectedNameType) {
                            namesMatchType = false;
                            break;
                        }
                    }
                    if (!namesMatchType) {
                        if (!sawValidSet) break;
                        off += 32;
                        continue;
                    }
                    const uint16_t storedChk = fatLe16(e + 2);
                    const uint16_t calcChk = computeExfatSetChecksum(e, setBytes, !inUse);
                    if (calcChk != storedChk) {
                        if (!sawValidSet) break;
                        off += 32;
                        continue;
                    }

                    const uint8_t nameLen = stream[3];
                    const uint32_t firstClus = fatLe32(stream + 20);
                    const uint64_t validDataLen = fatLe64(stream + 8);
                    const uint64_t dataLen = fatLe64(stream + 24);
                    if (nameLen == 0 || nameLen > static_cast<uint32_t>(secCount - 1u) * 15u ||
                        validDataLen > dataLen ||
                        (firstClus != 0 && (firstClus < 2 || (bpb->clusterCount > 0 && firstClus - 2 >= bpb->clusterCount)))) {
                        off += setBytes;
                        continue;
                    }

                    std::vector<uint16_t> utf16;
                    utf16.reserve(nameLen);
                    for (uint8_t ni = 1; ni < secCount && utf16.size() < nameLen; ++ni) {
                        const uint8_t* ne = cdata + off + (1u + ni) * 32u;
                        for (int ci = 0; ci < 15 && utf16.size() < nameLen; ++ci) {
                            const uint16_t ch = fatLe16(ne + 2 + ci * 2);
                            if (ch == 0) break;
                            utf16.push_back(ch);
                        }
                    }
                    std::string name = ntfs::utf16leToUtf8(utf16.data(), utf16.size());
                    for (char& c : name) {
                        unsigned char uc = static_cast<unsigned char>(c);
                        if (uc < 0x20 || c == '/' || c == '\\' || c == ':') c = '_';
                    }
                    if (name.empty()) {
                        off += setBytes;
                        continue;
                    }
                    sawValidSet = true;
                    const uint16_t attr = fatLe16(e + 4);
                    if ((attr & 0x10u) == 0u) {
                        FileRecord fr;
                        fr.id = -1;
                        fr.parentId = 0;
                        fr.name = name;
                        fr.extension = fatExtension(name);
                        fr.sizeBytes = dataLen;
                        fr.path = dirPrefix + "/" + name;
                        fr.status = 0;
                        fr.confidence = 55;
                        fr.category = fatCategoryForName(name);
                        fr.source = "exfat_orphan_dir";
                        fr.createdAt = dosTimestampToUnix(fatLe16(e + 8), fatLe16(e + 10));
                        fr.modifiedAt = dosTimestampToUnix(fatLe16(e + 12), fatLe16(e + 14));
                        if (firstClus >= 2 && dataLen > 0) {
                            const uint64_t needClus = (dataLen + clusterBytes - 1) / clusterBytes;
                            const uint64_t maxAvail = (bpb->clusterCount > 0 && firstClus - 2 < bpb->clusterCount)
                                ? static_cast<uint64_t>(bpb->clusterCount - (firstClus - 2))
                                : needClus;
                            const uint64_t lim = std::min<uint64_t>(needClus, maxAvail);
                            uint64_t safeClus = 0;
                            for (uint64_t ci = 0; ci < lim; ++ci) {
                                const uint32_t c = firstClus + static_cast<uint32_t>(ci);
                                if (isBitmapAllocated(c)) break;
                                if (getNextCluster(c, false) != 0) break;
                                safeClus = ci + 1;
                            }
                            if (safeClus > 0) {
                                const uint64_t segByteOff = dataStartBytes +
                                    static_cast<uint64_t>(firstClus - 2) * clusterBytes;
                                setRunsFromChain(fr, {makeFatSectorRun(segByteOff, safeClus * clusterBytes, readerSecSize)});
                            }
                            applyFatDeletedChainHint(fr, dataLen, readerSecSize, true);
                        }
                        callback(fr);
                        ++orphanEmitted;
                    }
                    off += setBytes;
                }
            }
        }
    }

    if (dirUnread) emitFatDirUnread(callback, dataStartBytes / readerSecSize);
    if (chainUnread) emitFatChainUnread(callback, fatStartBytes / readerSecSize);
}

} // namespace byteback
