#include "byteback_fs.h"
#include "fs/ntfs_util.h"
#include "fs/fat_chain.h"
#include <iostream>
#include <cstring>
#include <algorithm>
#include <vector>
#include <string>
#include <array>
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
// CA-002 fix: convert a FAT/exFAT cluster chain into physical sector runs.
// The chain math (EOC/bad thresholds, cycle guard, sector mapping) lives in
// fs/fat_chain.cpp and is unit-tested; this adapter only reads FAT entries
// off the disk and translates run shapes.
std::vector<FileRecord::DataRun> buildRunsFromChain(
    DiskReader& reader, uint64_t fatStartSector, uint32_t bytesPerSector,
    int fatBits, uint32_t firstCluster, uint32_t sectorsPerCluster,
    uint64_t dataStartSector, size_t maxClusters, bool* chainUnread = nullptr) {

    // Cache the most recent FAT sector across cluster hops in this chain.
    uint64_t cachedFatSec = UINT64_MAX;
    std::vector<uint8_t> sec(bytesPerSector);
    std::vector<uint8_t> nextSec(bytesPerSector);
    uint64_t cachedNextSec = UINT64_MAX;

    fat::FatEntryReader readEntry = [&](uint32_t cluster) -> uint32_t {
        if (bytesPerSector < 4) return fat::kFatUnread;
        uint64_t byteOffset = (fatBits == 12) ? (uint64_t)cluster * 3 / 2
                          : (fatBits == 16) ? (uint64_t)cluster * 2
                          : (uint64_t)cluster * 4;
        uint64_t sector = fatStartSector + byteOffset / bytesPerSector;
        uint32_t off = (uint32_t)(byteOffset % bytesPerSector);
        if (fatBits >= 32 && off + 4 > bytesPerSector) return fat::kFatUnread;
        if (fatBits == 16 && off + 2 > bytesPerSector) return fat::kFatUnread;
        if (sector != cachedFatSec) {
            auto res = reader.readSectors(sector * bytesPerSector, bytesPerSector, sec.data());
            if (!readComplete(res, bytesPerSector)) {
                cachedFatSec = UINT64_MAX;
                return fat::kFatUnread;
            }
            cachedFatSec = sector;
        }
        if (fatBits == 64) return (uint32_t)sec[off] | ((uint32_t)sec[off+1] << 8) | ((uint32_t)sec[off+2] << 16) | ((uint32_t)sec[off+3] << 24);
        if (fatBits == 32) return ((uint32_t)sec[off] | ((uint32_t)sec[off+1] << 8) | ((uint32_t)sec[off+2] << 16) | ((uint32_t)sec[off+3] << 24)) & 0x0FFFFFFFu;
        if (fatBits == 16) return (uint32_t)((uint16_t)sec[off] | ((uint16_t)sec[off+1] << 8));
        // FAT12: a 12-bit entry can straddle the last byte of one sector and byte 0 of the next.
        uint8_t b0 = sec[off];
        uint8_t b1 = 0;
        if (off + 1 < bytesPerSector) {
            b1 = sec[off + 1];
        } else {
            if (sector + 1 != cachedNextSec) {
                auto nextRes = reader.readSectors((sector + 1) * bytesPerSector, bytesPerSector, nextSec.data());
                if (!readComplete(nextRes, bytesPerSector)) {
                    cachedNextSec = UINT64_MAX;
                    return fat::kFatUnread;
                }
                cachedNextSec = sector + 1;
            }
            b1 = nextSec[0];
        }
        uint32_t v = (uint32_t)b0 | ((uint32_t)b1 << 8);
        return (cluster & 1) ? (v >> 4) : (v & 0xFFF);
    };

    bool unread = false;
    auto chain = fat::chainRuns(std::move(readEntry), fatBits, firstCluster,
                                sectorsPerCluster, dataStartSector, maxClusters, &unread);
    if (chainUnread && unread) *chainUnread = true;
    std::vector<FileRecord::DataRun> runs;
    runs.reserve(chain.size());
    for (const auto& r : chain) {
        if (!runs.empty() && runs.back().startSector + runs.back().sectorCount == r.startSector) {
            runs.back().sectorCount += r.sectorCount;
        } else {
            runs.push_back({r.startSector, r.sectorCount});
        }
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

uint64_t fatRunBytes(const std::vector<FileRecord::DataRun>& runs, uint32_t bytesPerSector) {
    uint64_t n = 0;
    for (const auto& r : runs) n += r.sectorCount * bytesPerSector;
    return n;
}

uint32_t readFatEntry(DiskReader& reader, uint64_t fatStartSector, uint32_t bytesPerSector,
                      int fatBits, uint32_t cluster) {
    if (cluster < 2 || bytesPerSector < 4) return 0;
    uint64_t byteOffset = (fatBits == 12) ? (uint64_t)cluster * 3 / 2
                      : (fatBits == 16) ? (uint64_t)cluster * 2
                      : (uint64_t)cluster * 4;
    uint64_t sector = fatStartSector + byteOffset / bytesPerSector;
    uint32_t off = (uint32_t)(byteOffset % bytesPerSector);
    if (fatBits >= 32 && off + 4 > bytesPerSector) return fat::kFatUnread;
    if (fatBits == 16 && off + 2 > bytesPerSector) return fat::kFatUnread;
    std::vector<uint8_t> sec(bytesPerSector);
    auto res = reader.readSectors(sector * bytesPerSector, bytesPerSector, sec.data());
    if (!readComplete(res, bytesPerSector)) return fat::kFatUnread;
    if (fatBits == 64) return (uint32_t)sec[off] | ((uint32_t)sec[off+1] << 8) |
                              ((uint32_t)sec[off+2] << 16) | ((uint32_t)sec[off+3] << 24);
    if (fatBits == 32) return ((uint32_t)sec[off] | ((uint32_t)sec[off+1] << 8) |
                               ((uint32_t)sec[off+2] << 16) | ((uint32_t)sec[off+3] << 24)) & 0x0FFFFFFFu;
    if (fatBits == 16) return (uint32_t)((uint16_t)sec[off] | ((uint16_t)sec[off+1] << 8));
    uint8_t b0 = sec[off];
    uint8_t b1 = 0;
    if (off + 1 < bytesPerSector) {
        b1 = sec[off + 1];
    } else {
        std::vector<uint8_t> nextSec(bytesPerSector);
        auto nextRes = reader.readSectors((sector + 1) * bytesPerSector, bytesPerSector, nextSec.data());
        if (!readComplete(nextRes, bytesPerSector)) return fat::kFatUnread;
        b1 = nextSec[0];
    }
    uint32_t v = (uint32_t)b0 | ((uint32_t)b1 << 8);
    return (cluster & 1) ? (v >> 4) : (v & 0xFFF);
}

bool fatFirstClusterFreed(uint32_t fatVal, int fatBits) {
    if (fatVal == fat::kFatUnread) return false;
    if (fatBits == 32) return (fatVal & 0x0FFFFFFFu) == 0;
    if (fatBits == 16) return (fatVal & 0xFFFFu) == 0;
    return (fatVal & 0xFFFu) == 0;
}

void applyFatDeletedChainHint(FileRecord& fr, uint64_t fileSize, uint32_t bytesPerSector, bool deleted) {
    if (!deleted || fileSize == 0) return;
    const uint64_t covered = fatRunBytes(fr.runs, bytesPerSector);
    if (covered + bytesPerSector < fileSize) {
        fr.confidence = std::min(fr.confidence, 35);
    }
}

void setRunsFromChain(FileRecord& fr, std::vector<FileRecord::DataRun> runs) {
    fr.runs = std::move(runs);
    if (fr.runs.empty()) return;
    fr.startSector = fr.runs.front().startSector;
    uint64_t end = fr.startSector;
    for (const auto& r : fr.runs) {
        const uint64_t runEnd = r.startSector + r.sectorCount;
        if (runEnd > end) end = runEnd;
    }
    fr.endSector = end;
}

bool clusterStartsNewFile(DiskReader& reader, uint64_t startSector, uint32_t bytesPerSector) {
    if (bytesPerSector < 8) return false;
    std::vector<uint8_t> sec(bytesPerSector);
    auto res = reader.readSectors(startSector * bytesPerSector, bytesPerSector, sec.data());
    if (ioUnread(res, 8)) return true;
    if (sec[0] == 0xFF && sec[1] == 0xD8) return true;
    if (sec[0] == 0x89 && sec[1] == 'P' && sec[2] == 'N' && sec[3] == 'G') return true;
    if (sec[0] == 'P' && sec[1] == 'K') return true;
    if (sec[0] == '%' && sec[1] == 'P' && sec[2] == 'D' && sec[3] == 'F') return true;
    return false;
}

bool applyBackupFatChain(FileRecord& fr, DiskReader& reader, uint64_t fatStartSector,
                         uint32_t fatSizeSectors, uint8_t numFats, uint32_t bytesPerSector,
                         int fatBits, uint32_t firstCluster, uint32_t sectorsPerCluster,
                         uint64_t dataStartSector, uint64_t fileSize, bool* unread) {
    if (numFats < 2 || fatSizeSectors == 0 || fileSize == 0) return false;
    for (uint8_t i = 1; i < numFats; ++i) {
        bool u = false;
        auto runs = buildRunsFromChain(reader,
                                       fatStartSector + static_cast<uint64_t>(i) * fatSizeSectors,
                                       bytesPerSector, fatBits, firstCluster, sectorsPerCluster,
                                       dataStartSector, 1u << 20, &u);
        if (fatRunBytes(runs, bytesPerSector) < fileSize) continue;
        setRunsFromChain(fr, std::move(runs));
        if (u && unread) *unread = true;
        return true;
    }
    return false;
}

// Deleted dirent still names firstCluster + size; FAT often already 0. chainRuns
// then stops after one cluster. Contiguous undelete from the first cluster,
// but stop before a cluster that looks like a different file (JPEG SOI, etc)
// OR a cluster still ALLOCATED in the FAT — it belongs to a live file and
// gluing it in would mix another file's content into this recovery.
void fillDeletedFatRuns(FileRecord& fr, DiskReader& reader, uint64_t fatStartSector,
                        uint32_t firstCluster, uint64_t fileSize, uint32_t sectorsPerCluster,
                        uint64_t dataStartSector, uint32_t bytesPerSector, int fatBits) {
    if (firstCluster < 2 || fileSize == 0 || sectorsPerCluster == 0 || bytesPerSector == 0) return;
    const uint64_t clusterBytes = static_cast<uint64_t>(sectorsPerCluster) * bytesPerSector;
    uint64_t nClus = (fileSize + clusterBytes - 1) / clusterBytes;
    if (nClus == 0) nClus = 1;
    if (nClus > (1u << 20)) nClus = 1u << 20;
    uint64_t keep = 1;
    for (uint64_t i = 1; i < nClus; ++i) {
        const uint32_t cl = firstCluster + static_cast<uint32_t>(i);
        const uint32_t fatVal = readFatEntry(reader, fatStartSector, bytesPerSector, fatBits, cl);
        if (fatVal != fat::kFatUnread && fatVal != 0) break; // allocated to a live file
        const uint64_t sec = dataStartSector + static_cast<uint64_t>(cl - 2) * sectorsPerCluster;
        if (clusterStartsNewFile(reader, sec, bytesPerSector)) break;
        keep = i + 1;
    }
    const uint64_t startSec = dataStartSector + static_cast<uint64_t>(firstCluster - 2) * sectorsPerCluster;
    setRunsFromChain(fr, {{startSec, keep * sectorsPerCluster}});
}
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

    // The internal parseFAT/parseExFAT routines work in partition-relative
    // SECTOR units; convert the caller-supplied byte offset once here.
    uint64_t partitionOffset = partitionOffsetBytes / sectorSize;

    std::vector<uint8_t> buffer(sectorSize);

    auto res = reader.readSectors(partitionOffset * sectorSize, sectorSize, buffer.data());
    if (!readComplete(res, sectorSize)) return false;

    auto looksExfat = [](const uint8_t* b) {
        return std::memcmp(b + 3, "EXFAT   ", 8) == 0;
    };
    if (looksExfat(buffer.data())) {
        parseExFAT(reader, partitionOffset, callback, isRunning);
    } else {
        std::vector<uint8_t> backup(sectorSize);
        const uint64_t backupSec = partitionOffset + 12;
        if (readComplete(reader.readSectors(backupSec * sectorSize, sectorSize, backup.data()),
                         sectorSize) &&
            looksExfat(backup.data())) {
            parseExFAT(reader, partitionOffset, callback, isRunning);
        } else {
            parseFAT(reader, partitionOffset, callback, isRunning);
        }
    }
    return true;
}

void FATParser::parseFAT(byteback::DiskReader& reader, uint64_t partitionOffset, FileSystemParser::FileRecordCallback callback, std::atomic<bool>* isRunning) {
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    std::vector<uint8_t> buffer(sectorSize);
    auto loadBpb = [&](uint64_t absSector) {
        return readComplete(reader.readSectors(absSector * sectorSize, sectorSize, buffer.data()),
                            sectorSize);
    };
    if (!loadBpb(partitionOffset)) return;

    auto bpbOk = [&]() {
        const auto* b = reinterpret_cast<const FAT_BPB*>(buffer.data());
        const uint16_t bps = b->bytesPerSector;
        return bps != 0 && (bps & (bps - 1)) == 0 && b->sectorsPerCluster != 0;
    };
    if (!bpbOk()) {
        uint16_t backupSec = reinterpret_cast<const FAT_BPB*>(buffer.data())->bkBootSec;
        if (backupSec == 0 || backupSec > 256) backupSec = 6;
        if (backupSec == 0 || !loadBpb(partitionOffset + backupSec) || !bpbOk()) return;
    }

    FAT_BPB* bpb = reinterpret_cast<FAT_BPB*>(buffer.data());
    
    uint16_t bps = bpb->bytesPerSector;
    if (bps < 512 || bps > 4096 || (bps & (bps - 1)) != 0) return; // Invalid BPS
    if (bpb->sectorsPerCluster == 0) return; // div-by-zero on malformed BPB
    
    uint32_t rootDirSectors = ((bpb->rootEntryCount * 32) + (bps - 1)) / bps;
    uint32_t fatSize = (bpb->fatSize16 != 0) ? bpb->fatSize16 : bpb->fatSize32;
    if (fatSize == 0) return;
    
    uint64_t fatStartSector = partitionOffset + bpb->reservedSectorCount;
    uint64_t rootDirStartSector = fatStartSector + (static_cast<uint64_t>(bpb->numFATs) * fatSize);
    uint64_t dataStartSector = rootDirStartSector + rootDirSectors;
    
    uint64_t totalSectors = (bpb->totalSectors16 != 0) ? bpb->totalSectors16 : bpb->totalSectors32;
    uint64_t overheadSectors = static_cast<uint64_t>(bpb->reservedSectorCount) +
                               static_cast<uint64_t>(bpb->numFATs) * fatSize + rootDirSectors;
    if (totalSectors <= overheadSectors) return;
    uint64_t dataSectors = totalSectors - overheadSectors;
    uint64_t countOfClusters = dataSectors / bpb->sectorsPerCluster;
    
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
        // Parse FAT16 root dir sequentially. Long File Name (LFN) entries
        // precede their 8.3 short entry in reverse ordinal order; we buffer
        // them and validate via checksum when the short entry arrives.
        std::vector<uint8_t> rootBuf(rootDirSectors * bps);
        auto rootRes = reader.readSectors(rootDirStartSector * bps, rootDirSectors * bps, rootBuf.data());
        if (!readComplete(rootRes, rootBuf.size())) {
            emitFatDirUnread(callback, rootDirStartSector);
            return;
        }

        // LFN accumulation state. Indexed by ordinal so fragments reassemble in
        // forward order regardless of how many 13-char segments were needed.
        LfnAcc lfn;

        for (uint32_t offset = 0; offset < rootBuf.size(); offset += 32) {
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
                emitFatVolumeLabel(callback, entry->name, rootDirStartSector, volStatus);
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
                // CA-002: emit real sector runs from the FAT chain instead of
                // leaking the raw cluster number into startSector.
                int fatBits = (countOfClusters < 4085) ? 12 : 16;
                bool thisUnread = false;
                const uint64_t clusterBytes = static_cast<uint64_t>(bps) * bpb->sectorsPerCluster;
                const size_t needClusters = clusterBytes > 0
                    ? std::max<size_t>(65536u, static_cast<size_t>((static_cast<uint64_t>(entry->fileSize) + clusterBytes - 1) / clusterBytes) + 16u)
                    : 65536u;
                auto runs16 = buildRunsFromChain(reader, fatStartSector, bps, fatBits,
                                                 firstCluster, bpb->sectorsPerCluster,
                                                 dataStartSector, needClusters, &thisUnread);
                FileRecord fr;
                fr.id = -1; // Will be set by DB
                fr.parentId = 0;
                fr.name = name;
                fr.extension = fatExtension(name);
                fr.sizeBytes = entry->fileSize;
                fr.startSector = runs16.empty()
                    ? dataStartSector + static_cast<uint64_t>(std::max<uint32_t>(firstCluster, 2) - 2) * bpb->sectorsPerCluster
                    : runs16.front().startSector;
                const uint64_t needClus = clusterBytes > 0
                    ? (static_cast<uint64_t>(entry->fileSize) + clusterBytes - 1) / clusterBytes
                    : 0;
                fr.endSector = fr.startSector + needClus * bpb->sectorsPerCluster;
                fr.runs = std::move(runs16);
                fr.path = "/" + name;
                fr.status = status;
                fr.confidence = confidence;
                if (deleted && fatRunBytes(fr.runs, bps) < entry->fileSize &&
                    fatFirstClusterFreed(readFatEntry(reader, fatStartSector, bps, fatBits, firstCluster), fatBits)) {
                    if (!applyBackupFatChain(fr, reader, fatStartSector, fatSize, bpb->numFATs, bps,
                                             fatBits, firstCluster, bpb->sectorsPerCluster,
                                             dataStartSector, entry->fileSize, &thisUnread)) {
                        fillDeletedFatRuns(fr, reader, fatStartSector, firstCluster,
                                           entry->fileSize, bpb->sectorsPerCluster,
                                           dataStartSector, bps, fatBits);
                    }
                }
                applyFatDeletedChainHint(fr, entry->fileSize, bps, deleted);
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
    
    // Traverse cluster-backed directories for FAT12, FAT16 subdirectories, and FAT32.
    if (!dirClusters.empty()) {
        bool dirUnread = false;
        // Cache recently read FAT sectors (up to 512 sectors = 256 KiB) to avoid
        // repeated 512B disk reads on every cluster hop.
        std::unordered_map<uint64_t, std::vector<uint8_t>> fatSectorCache;
        auto readCachedFatSector = [&](uint64_t fatSector) -> const std::vector<uint8_t>* {
            auto cacheIt = fatSectorCache.find(fatSector);
            if (cacheIt == fatSectorCache.end()) {
                if (fatSectorCache.size() >= 512) fatSectorCache.clear();
                std::vector<uint8_t> secBuf(bps);
                if (!readComplete(reader.readSectors(fatSector * static_cast<uint64_t>(bps), bps, secBuf.data()), bps)) {
                    dirUnread = true;
                    return nullptr;
                }
                cacheIt = fatSectorCache.emplace(fatSector, std::move(secBuf)).first;
            }
            return &cacheIt->second;
        };
        auto getNextCluster = [&](uint32_t cluster) -> uint32_t {
            if (cluster < 2) return eocFloor;
            const uint64_t fatOffset = (volumeFatBits == 12) ? (static_cast<uint64_t>(cluster) * 3 / 2)
                                     : (volumeFatBits == 16) ? (static_cast<uint64_t>(cluster) * 2)
                                                             : (static_cast<uint64_t>(cluster) * 4);
            const uint64_t fatSector = fatStartSector + (fatOffset / bps);
            const uint32_t entOffset = static_cast<uint32_t>(fatOffset % bps);
            const auto* sec = readCachedFatSector(fatSector);
            if (!sec) return eocFloor;
            if (volumeFatBits == 32) {
                if (entOffset + 4 > bps) return eocFloor;
                uint32_t next = 0;
                std::memcpy(&next, sec->data() + entOffset, sizeof(next));
                return next & 0x0FFFFFFFu;
            }
            if (volumeFatBits == 16) {
                if (entOffset + 2 > bps) return eocFloor;
                return static_cast<uint32_t>((*sec)[entOffset]) |
                       (static_cast<uint32_t>((*sec)[entOffset + 1]) << 8);
            }
            uint8_t b0 = (*sec)[entOffset];
            uint8_t b1 = 0;
            if (entOffset + 1 < bps) {
                b1 = (*sec)[entOffset + 1];
            } else {
                const auto* nextSec = readCachedFatSector(fatSector + 1);
                if (!nextSec) return eocFloor;
                b1 = (*nextSec)[0];
            }
            const uint32_t v = static_cast<uint32_t>(b0) | (static_cast<uint32_t>(b1) << 8);
            return (cluster & 1u) ? (v >> 4) : (v & 0xFFFu);
        };
        
        uint32_t bytesPerCluster = bpb->sectorsPerCluster * bps;
        std::vector<uint8_t> clusterBuf(bytesPerCluster);

        // LFN fragments can span cluster boundaries within a single directory,
        // so the accumulation state lives outside the per-cluster loop.
        LfnAcc lfn32;

        // A cyclic FAT chain (corrupt/deliberate) must not loop this walk
        // forever: remember the clusters of the chain we are already in, and
        // never enter a directory cluster we processed before.
        std::unordered_set<uint32_t> visitedDirs;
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
                uint64_t sec = dataStartSector + static_cast<uint64_t>(clus - 2) * bpb->sectorsPerCluster;
                auto clusRes = reader.readSectors(sec * static_cast<uint64_t>(bps), bytesPerCluster, clusterBuf.data());
                if (!readComplete(clusRes, bytesPerCluster)) {
                    dirUnread = true;
                    clus = getNextCluster(clus);
                    continue;
                }

                for (uint32_t offset = 0; offset < bytesPerCluster; offset += 32) {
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
                        emitFatVolumeLabel(callback, entry->name, sec, volStatus);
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
                        const uint64_t clusterBytes = static_cast<uint64_t>(bps) * bpb->sectorsPerCluster;
                        const size_t needClusters = clusterBytes > 0
                            ? std::min<size_t>(
                                  std::max<size_t>(65536u, static_cast<size_t>((static_cast<uint64_t>(entry->fileSize) + clusterBytes - 1) / clusterBytes) + 16u),
                                  std::max<size_t>(65536u, static_cast<size_t>(countOfClusters)))
                            : 65536u;
                        auto runs32 = buildRunsFromChain(reader, fatStartSector, bps, volumeFatBits,
                                                         firstCluster, bpb->sectorsPerCluster,
                                                         dataStartSector, needClusters, &thisUnread);
                        FileRecord fr;
                        fr.id = -1;
                        fr.parentId = 0;
                        fr.name = name;
                        fr.extension = fatExtension(name);
                        fr.sizeBytes = entry->fileSize;
                        fr.startSector = runs32.empty()
                            ? dataStartSector + static_cast<uint64_t>(std::max<uint32_t>(firstCluster, 2) - 2) * bpb->sectorsPerCluster
                            : runs32.front().startSector;
                        const uint64_t needClus = clusterBytes > 0
                            ? (static_cast<uint64_t>(entry->fileSize) + clusterBytes - 1) / clusterBytes
                            : 0;
                        fr.endSector = fr.startSector + needClus * bpb->sectorsPerCluster;
                        fr.runs = std::move(runs32);
                        fr.path = curPath + "/" + name;
                        fr.status = status;
                        fr.confidence = confidence;
                        if (deleted && fatRunBytes(fr.runs, bps) < entry->fileSize &&
                            fatFirstClusterFreed(readFatEntry(reader, fatStartSector, bps, volumeFatBits, firstCluster), volumeFatBits)) {
                            if (!applyBackupFatChain(fr, reader, fatStartSector, fatSize, bpb->numFATs, bps,
                                                     volumeFatBits, firstCluster, bpb->sectorsPerCluster,
                                                     dataStartSector, entry->fileSize, &thisUnread)) {
                                fillDeletedFatRuns(fr, reader, fatStartSector, firstCluster,
                                                   entry->fileSize, bpb->sectorsPerCluster,
                                                   dataStartSector, bps, volumeFatBits);
                            }
                        }
                        applyFatDeletedChainHint(fr, entry->fileSize, bps, deleted);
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
            // A directory boundary invalidates any half-collected LFN chain.
            lfn32.clear();
        }
        if (dirUnread) emitFatDirUnread(callback, dataStartSector);
    }
    if (chainUnread) emitFatChainUnread(callback, fatStartSector);
}

void FATParser::parseExFAT(byteback::DiskReader& reader, uint64_t partitionOffset, FileSystemParser::FileRecordCallback callback, std::atomic<bool>* isRunning) {
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    std::vector<uint8_t> buffer(sectorSize);
    auto loadExfatBpb = [&](uint64_t absSector) {
        return readComplete(reader.readSectors(absSector * sectorSize, sectorSize, buffer.data()),
                            sectorSize);
    };
    if (!loadExfatBpb(partitionOffset) || std::memcmp(buffer.data() + 3, "EXFAT   ", 8) != 0) {
        if (!loadExfatBpb(partitionOffset + 12) ||
            std::memcmp(buffer.data() + 3, "EXFAT   ", 8) != 0) {
            return;
        }
    }

    ExFAT_BPB* bpb = reinterpret_cast<ExFAT_BPB*>(buffer.data());

    // Shift fields are attacker-controlled bytes; shifts >= 32 are UB and a
    // combined shift past ~25 makes clusterBuf absurdly large.
    if (bpb->bytesPerSectorShift < 9 || bpb->bytesPerSectorShift > 12 ||
        bpb->sectorsPerClusterShift > 25 ||
        bpb->bytesPerSectorShift + bpb->sectorsPerClusterShift > 25) {
        return;
    }

    uint32_t bytesPerSector = 1u << bpb->bytesPerSectorShift;
    uint32_t bytesPerCluster = bytesPerSector << bpb->sectorsPerClusterShift;

    uint64_t fatStartSector = partitionOffset + bpb->fatOffset;
    uint64_t dataStartSector = partitionOffset + bpb->clusterHeapOffset;
    bool dirUnread = false;
    bool chainUnread = false;

    auto getNextCluster = [&](uint32_t cluster) -> uint32_t {
        if (cluster < 2) return 0xFFFFFFFF;
        uint64_t fatOffset = static_cast<uint64_t>(cluster) * 4;
        uint64_t fatSector = fatStartSector + (fatOffset / bytesPerSector);
        uint32_t entOffset = static_cast<uint32_t>(fatOffset % bytesPerSector);

        std::vector<uint8_t> secBuf(bytesPerSector);
        if (!readComplete(reader.readSectors(fatSector * bytesPerSector, bytesPerSector, secBuf.data()),
                          bytesPerSector)) {
            dirUnread = true;
            return 0xFFFFFFFF;
        }

        return *reinterpret_cast<uint32_t*>(secBuf.data() + entOffset);
    };
    
    struct DirJob {
        uint32_t cluster = 0;
        std::string path;
        bool noFatChain = false;
        uint64_t dataLength = 0;
    };
    std::vector<DirJob> dirJobs = {{ bpb->rootDirectoryCluster, "/", false, 0 }};
    std::vector<uint8_t> clusterBuf(bytesPerCluster);

    // exFAT entry-set state: match members by SetChecksum (offset 2) so unrelated
    // deleted/allocated entries between fragments do not break reassembly.
    struct ExfatPending {
        bool active = false;
        bool isDir = false;
        bool inUse = true;
        bool noFatChain = false;
        uint64_t created = 0;
        uint64_t modified = 0;
        uint32_t firstCluster = 0;
        uint64_t dataLength = 0;
        uint8_t nameLength = 0;
        uint16_t setChecksum = 0;
        bool haveStream = false;
        std::vector<uint16_t> name;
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
        // sanitize: strip separators/control chars (same policy as NTFS names)
        for (char& c : name) {
            unsigned char uc = static_cast<unsigned char>(c);
            if (uc < 0x20 || c == '/' || c == '\\' || c == ':') c = '_';
        }
        if (name.empty()) {
            pending = ExfatPending{};
            return;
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
            const uint32_t spc = (1u << bpb->sectorsPerClusterShift);
            std::vector<FileRecord::DataRun> runsex;
            const uint64_t needClus = (bytesPerCluster > 0 && pending.dataLength > 0)
                ? (pending.dataLength + bytesPerCluster - 1) / bytesPerCluster
                : 0;
            if (pending.noFatChain && pending.firstCluster >= 2 && needClus > 0) {
                const uint64_t maxAvail = (bpb->clusterCount > 0 && pending.firstCluster >= 2 &&
                                           pending.firstCluster - 2 < bpb->clusterCount)
                    ? static_cast<uint64_t>(bpb->clusterCount - (pending.firstCluster - 2))
                    : needClus;
                const uint64_t clusCount = std::min<uint64_t>(needClus, maxAvail);
                if (clusCount > 0) {
                    FileRecord::DataRun r;
                    r.startSector = dataStartSector + static_cast<uint64_t>(pending.firstCluster - 2) * spc;
                    r.sectorCount = clusCount * spc;
                    runsex.push_back(r);
                }
            } else {
                const size_t maxClus = std::max<size_t>(1u << 20, static_cast<size_t>(needClus) + 16u);
                // fatBits=64 selects exFAT's full 32-bit unmasked FAT entries (EOC >= 0xFFFFFFF8).
                runsex = buildRunsFromChain(reader, fatStartSector, bytesPerSector, 64,
                                            pending.firstCluster, spc,
                                            dataStartSector, maxClus, &thisUnread);
            }
            FileRecord fr;
            fr.id = -1;
            fr.parentId = 0;
            fr.name = name;
            fr.extension = fatExtension(name);
            fr.sizeBytes = pending.dataLength;
            fr.startSector = runsex.empty()
                ? dataStartSector + static_cast<uint64_t>(std::max<uint32_t>(pending.firstCluster, 2) - 2) * spc
                : runsex.front().startSector;
            fr.endSector = fr.startSector + needClus * spc;
            fr.runs = std::move(runsex);
            fr.path = currentPath;
            fr.status = pending.inUse ? 1 : 0;
            fr.confidence = pending.inUse ? 100 : 70;
            if (!pending.inUse && !pending.noFatChain && fatRunBytes(fr.runs, bytesPerSector) < pending.dataLength) {
                const uint32_t fatVal = getNextCluster(pending.firstCluster);
                if (fatVal == 0) {
                    if (!applyBackupFatChain(fr, reader, fatStartSector, bpb->fatLength, bpb->numFats,
                                             bytesPerSector, 32, pending.firstCluster, spc,
                                             dataStartSector, pending.dataLength, &thisUnread)) {
                        fillDeletedFatRuns(fr, reader, fatStartSector, pending.firstCluster,
                                           pending.dataLength, spc, dataStartSector,
                                           bytesPerSector, 32);
                    }
                }
            }
            applyFatDeletedChainHint(fr, pending.dataLength, bytesPerSector, !pending.inUse);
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

    // Same cyclic-chain guards as the FAT32 walk: a corrupt FAT that loops a
    // directory chain (or two directories pointing at each other) must not
    // spin this loop forever.
    std::unordered_set<uint32_t> visitedDirs;
    while (!dirJobs.empty()) {
        DirJob job = dirJobs.back();
        dirJobs.pop_back();
        if (!visitedDirs.insert(job.cluster).second) continue;
        const std::string currentPath = job.path;

        std::unordered_set<uint32_t> chainSeen;
        uint32_t clus = job.cluster;
        const uint64_t dirMaxClus = (job.noFatChain && bytesPerCluster > 0 && job.dataLength > 0)
            ? (job.dataLength + bytesPerCluster - 1) / bytesPerCluster
            : 0;
        uint64_t dirClusIdx = 0;
        while (clus >= 2 && clus <= 0xFFFFFFF6) {
            if (!chainSeen.insert(clus).second) break;
            if (job.noFatChain && dirMaxClus > 0 && dirClusIdx >= dirMaxClus) break;
            ++dirClusIdx;
            uint64_t sec = dataStartSector + static_cast<uint64_t>(clus - 2) * (1ull << bpb->sectorsPerClusterShift);
            auto clusRes = reader.readSectors(sec * bytesPerSector, bytesPerCluster, clusterBuf.data());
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

                // Allocation bitmap (0x81/0x01), up-case table (0x82/0x02).
                if (typeCode == 0x03) {
                    uint8_t nch = e[1];
                    if (nch > 11) nch = 11;
                    if (nch > 0) {
                        std::vector<uint16_t> u(nch);
                        for (uint8_t i = 0; i < nch; ++i)
                            u[i] = static_cast<uint16_t>(e[2 + i * 2]) |
                                   (static_cast<uint16_t>(e[3 + i * 2]) << 8);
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
                    uint16_t newChk = static_cast<uint16_t>(e[2]) | (static_cast<uint16_t>(e[3]) << 8);
                    emitPending(currentPath);
                    pending.active = true;
                    pending.inUse = inUse;
                    pending.setChecksum = newChk;
                    pending.haveStream = false;
                    pending.name.clear();
                    uint16_t attr = static_cast<uint16_t>(e[4]) | (static_cast<uint16_t>(e[5]) << 8);
                    pending.isDir = (attr & 0x10) != 0;
                    pending.created = dosTimestampToUnix(
                        static_cast<uint16_t>(e[8]) | (static_cast<uint16_t>(e[9]) << 8),
                        static_cast<uint16_t>(e[10]) | (static_cast<uint16_t>(e[11]) << 8));
                    pending.modified = dosTimestampToUnix(
                        static_cast<uint16_t>(e[12]) | (static_cast<uint16_t>(e[13]) << 8),
                        static_cast<uint16_t>(e[14]) | (static_cast<uint16_t>(e[15]) << 8));
                } else if (typeCode == 0x40 && pending.active &&
                           (!pending.haveStream || inUse == pending.inUse)) {
                    // File Stream Extension dentry (0xC0 in-use / 0x40 deleted).
                    // GeneralSecondaryFlags is byte 1 (bit 1 = NoFatChain),
                    // FileNameLength is byte 3, FirstCluster 20..23, DataLength
                    // (LE64) 24..31.
                    pending.noFatChain = (e[1] & 0x02) != 0;
                    pending.nameLength = e[3];
                    pending.firstCluster = static_cast<uint32_t>(e[20]) |
                                           (static_cast<uint32_t>(e[21]) << 8) |
                                           (static_cast<uint32_t>(e[22]) << 16) |
                                           (static_cast<uint32_t>(e[23]) << 24);
                    uint64_t len = 0;
                    for (int i = 7; i >= 0; --i) len = (len << 8) | e[24 + i];
                    pending.dataLength = len;
                    pending.haveStream = true;
                    maybeEmitCompleteSet(currentPath);
                } else if (typeCode == 0x41 && pending.active) {
                    // File Name dentry (0xC1/0x41): 15 UTF-16LE chars at byte 2.
                    for (int i = 0; i < 15; ++i) {
                        if (pending.nameLength > 0 && pending.name.size() >= pending.nameLength) break;
                        uint16_t ch = static_cast<uint16_t>(e[2 + i * 2]) |
                                      (static_cast<uint16_t>(e[3 + i * 2]) << 8);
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
    if (dirUnread) emitFatDirUnread(callback, dataStartSector);
    if (chainUnread) emitFatChainUnread(callback, fatStartSector);
}

} // namespace byteback
