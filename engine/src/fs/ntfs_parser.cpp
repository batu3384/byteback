#include "byteback_fs.h"
#include "byteback_memory.h"
#include "fs/ntfs_util.h"
#include "fs/ntfs_logfile.h"
#include "fs/ntfs_path_rebuild.h"
#include "fs/ntfs_recycle.h"
#include "fs/ntfs_thumbcache.h"
#include "fs/ntfs_wof.h"
#include "fs/ntfs_efs_dedup.h"
#include "fs/unallocated_map.h"
#include <iostream>
#include <cstring>
#include <string>
#include <vector>
#include <future>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>

namespace byteback {

namespace {
int64_t persistMftRef(uint64_t ref) {
    return ref <= static_cast<uint64_t>(INT64_MAX) ? static_cast<int64_t>(ref) : static_cast<int64_t>(-1);
}
}

NTFSParser::NTFSParser() {}
NTFSParser::~NTFSParser() {}

#pragma pack(push, 1)
struct MFT_RecordHeader {
    char signature[4]; // "FILE"
    uint16_t updateSequenceOffset;
    uint16_t updateSequenceSize;
    uint64_t logFileSequenceNumber;
    uint16_t sequenceNumber;
    uint16_t hardLinkCount;
    uint16_t firstAttributeOffset;
    uint16_t flags; // 0x01 = In Use, 0x02 = Directory
    uint32_t usedSize;
    uint32_t allocatedSize;
    uint64_t baseRecordReference;
    uint16_t nextAttributeId;
    uint16_t padding2A;
    uint32_t mftRecordNumber; // NTFS 3.1+ when updateSequenceOffset >= 0x30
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

struct NTFS_ResidentAttributeHeader {
    uint32_t valueLength;
    uint16_t valueOffset;
    uint8_t indexedFlag;
    uint8_t padding;
};

struct NTFS_FileNameAttribute {
    uint64_t parentDirectory;
    uint64_t creationTime;
    uint64_t changeTime;
    uint64_t mftChangeTime;
    uint64_t accessTime;
    uint64_t allocatedSize;
    uint64_t realSize;
    uint32_t flags;
    uint32_t er;
    uint8_t nameLength;
    uint8_t nameType;
    uint16_t name[1]; // UTF-16 LE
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

namespace {
// Sanitize a decoded UTF-8 filename for safe storage/display. Path separators,
// control chars and reserved NTFS characters are replaced with '_' while
// preserving legitimate non-ASCII bytes (Turkish, CJK, etc.). Runs over UTF-8
// so it never splits a multibyte sequence: it only touches bytes < 0x80 that
// are explicitly forbidden, leaving all >= 0x80 (continuation / lead) intact.
std::string sanitizeUtf8Name(std::string name) {
    for (char& c : name) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (uc < 0x20) { c = '_'; continue; }                  // control chars
        switch (c) {
            case '/': case '\\': case ':': case '*': case '?':
            case '"': case '<': case '>': case '|':
                c = '_';
                break;
            default:
                break;
        }
    }
    return name;
}

// Decode an NTFS $FILE_NAME attribute's UTF-16LE name into a sanitized UTF-8
// std::string, returning empty if the bounds look unsafe. Lives below the
// packed struct definitions so NTFS_FileNameAttribute is complete.
std::string decodeNtfsName(const NTFS_FileNameAttribute* fnAttr, size_t availableBytes) {
    size_t headerOff = offsetof(NTFS_FileNameAttribute, name);
    if (availableBytes < headerOff) return {};
    size_t nameBytes = static_cast<size_t>(fnAttr->nameLength) * sizeof(uint16_t);
    if (nameBytes == 0 || nameBytes > availableBytes - headerOff) return {};
    std::string raw = ntfs::utf16leToUtf8(fnAttr->name, fnAttr->nameLength);
    return sanitizeUtf8Name(raw);
}

// CA-010 fix: derive the category from the extension instead of labelling
// every NTFS record "Document". Keeps the ResultsView category filters and
// report statistics honest for MFT-sourced files.
std::string categoryForName(const std::string& name) {
    size_t dot = name.find_last_of('.');
    std::string ext = (dot != std::string::npos && dot + 1 < name.size())
                      ? name.substr(dot + 1) : "";
    for (char& c : ext) c = static_cast<char>(::tolower(static_cast<unsigned char>(c)));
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
    if (in("jpg,jpeg,png,gif,bmp,tiff,webp,heic,heif,avif,svg,raf,jp2,cr3")) return "Image";
    if (in("mp4,avi,mkv,mov,flv,wmv,mpg,mpeg,3gp,webm,m4v")) return "Video";
    if (in("mp3,wav,flac,ogg,aac,wma,m4a,opus")) return "Audio";
    if (in("doc,docx,pdf,txt,xls,xlsx,ppt,pptx,rtf,odt")) return "Document";
    if (in("zip,rar,7z,gz,tar,iso,cab")) return "Archive";
    if (in("exe,dll,sys,elf")) return "Executable";
    return "Other";
}
} // namespace

bool NTFSParser::scan(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning) {
    return scanAt(reader, callback, isRunning, 0, 0, true);
}

// Safe single-entry NTFS data-run decoder (validates lenSize/offSize <= 8,
// avoids signed-shift UB, rejects negative LCN wraparound and multiplication overflow).
bool decodeNextNtfsRun(const uint8_t* rec, size_t limit, size_t& pos,
                       int64_t& previousLcn, uint64_t volumeStartSector,
                       uint32_t sectorsPerCluster, FileRecord::DataRun& outRun,
                       bool& outSparse) {
    if (pos >= limit) return false;
    const uint8_t headerByte = rec[pos];
    if (headerByte == 0x00) return false;
    const uint8_t lenSize = headerByte & 0x0F;
    const uint8_t offSize = (headerByte >> 4) & 0x0F;
    ++pos;
    if (lenSize == 0 || lenSize > 8 || offSize > 8) return false;
    if (pos + lenSize + offSize > limit) return false;

    uint64_t clusterCount = 0;
    for (int j = 0; j < lenSize; ++j)
        clusterCount |= static_cast<uint64_t>(rec[pos + j]) << (j * 8);
    pos += lenSize;

    outSparse = (offSize == 0);
    if (!outSparse) {
        uint64_t rawOff = 0;
        for (int j = 0; j < offSize; ++j)
            rawOff |= static_cast<uint64_t>(rec[pos + j]) << (j * 8);
        if (offSize < 8 && (rec[pos + offSize - 1] & 0x80u) != 0) {
            rawOff |= ~((1ULL << (offSize * 8)) - 1ULL);
        }
        const int64_t lcnOffset = static_cast<int64_t>(rawOff);
        if ((lcnOffset > 0 && previousLcn > INT64_MAX - lcnOffset) ||
            (lcnOffset < 0 && previousLcn < INT64_MIN - lcnOffset)) {
            return false;
        }
        previousLcn += lcnOffset;
        if (previousLcn < 0) return false;
        pos += offSize;
    }

    if (sectorsPerCluster == 0 || clusterCount > UINT64_MAX / sectorsPerCluster) return false;
    outRun.sectorCount = clusterCount * sectorsPerCluster;
    if (outSparse) {
        outRun.startSector = UINT64_MAX;
    } else {
        const uint64_t uLcn = static_cast<uint64_t>(previousLcn);
        if (uLcn > UINT64_MAX / sectorsPerCluster) return false;
        const uint64_t relSec = uLcn * sectorsPerCluster;
        if (volumeStartSector > UINT64_MAX - relSec) return false;
        outRun.startSector = volumeStartSector + relSec;
    }
    return true;
}

// Compact interval set replacing per-sector unordered_set<uint64_t> (eliminates
// 20+ GiB OOM on real multi-hundred-GB NTFS volumes).
struct SectorIntervalSet {
    std::vector<std::pair<uint64_t, uint64_t>> ranges; // [start, end)
    bool sorted = false;

    void add(uint64_t start, uint64_t count) {
        if (count == 0 || start == UINT64_MAX) return;
        const uint64_t end = (start > UINT64_MAX - count) ? UINT64_MAX : (start + count);
        ranges.emplace_back(start, end);
        sorted = false;
    }

    void finalize() {
        if (sorted) return;
        std::sort(ranges.begin(), ranges.end());
        size_t w = 0;
        for (const auto& iv : ranges) {
            if (w == 0 || iv.first > ranges[w - 1].second) {
                ranges[w++] = iv;
            } else if (iv.second > ranges[w - 1].second) {
                ranges[w - 1].second = iv.second;
            }
        }
        ranges.resize(w);
        sorted = true;
    }

    bool contains(uint64_t sec) const {
        if (ranges.empty()) return false;
        auto it = std::upper_bound(
            ranges.begin(), ranges.end(), sec,
            [](uint64_t val, const std::pair<uint64_t, uint64_t>& iv) { return val < iv.first; });
        if (it == ranges.begin()) return false;
        --it;
        return sec >= it->first && sec < it->second;
    }
};

std::vector<FileRecord::DataRun> unnamedDataRunsFromRecord(
    const uint8_t* rec, uint32_t recordSize,
    uint64_t volumeStartSector, uint32_t sectorsPerCluster) {
    std::vector<FileRecord::DataRun> out;
    if (!rec || recordSize < 64) return out;
    const auto* header = reinterpret_cast<const MFT_RecordHeader*>(rec);
    uint32_t attrOffset = header->firstAttributeOffset;
    while (attrOffset + sizeof(NTFS_AttributeHeader) <= recordSize) {
        const auto* attr = reinterpret_cast<const NTFS_AttributeHeader*>(rec + attrOffset);
        if (attr->type == ntfs::ATTR_END_MARKER || attr->length == 0) break;
        if (attr->type == ntfs::ATTR_DATA && attr->nonResidentFlag != 0 && attr->nameLength == 0) {
            if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_NonResidentHeader) > recordSize)
                break;
            // Length must fit inside the record, or attrOffset += length can wrap
            // uint32 and cycle the loop forever on a crafted record.
            if (static_cast<uint64_t>(attrOffset) + attr->length > recordSize) break;
            const auto* nonRes = reinterpret_cast<const NTFS_NonResidentHeader*>(
                rec + attrOffset + sizeof(NTFS_AttributeHeader));
            size_t currentRunPos = attrOffset + nonRes->dataRunOffset;
            const size_t attrLimit = std::min<size_t>(attrOffset + attr->length, recordSize);
            int64_t previousLcn = 0;
            FileRecord::DataRun run;
            bool sparse = false;
            while (decodeNextNtfsRun(rec, attrLimit, currentRunPos, previousLcn,
                                     volumeStartSector, sectorsPerCluster, run, sparse)) {
                if (!sparse && run.sectorCount > 0) out.push_back(run);
            }
            break;
        }
        if (attr->length < sizeof(NTFS_AttributeHeader)) break;
        if (static_cast<uint64_t>(attrOffset) + attr->length > recordSize) break; // no uint32 wrap
        attrOffset += attr->length;
    }
    return out;
}

// ---------------------------------------------------------------------------
// FAZ 1.1: shared MFT record parser. Both passes call this function:
//   - Pass-1 uses the path-index fields (name/parent/flags), the $INDEX_ROOT
//     hints and the $UsnJrnl:$J ADS entries, and stores no file data.
//   - Pass-2 re-parses the same record bytes (re-read from disk) and uses the
//     full result to assemble the emitted FileRecord — the resident $DATA is
//     extracted here from the single record that is in memory (C4).
// Field semantics are byte-identical to the pre-refactor in-line parse.
// ---------------------------------------------------------------------------
void harvestAttrListEntries(const uint8_t* p, size_t n, std::vector<uint64_t>& refs) {
    size_t pos = 0;
    while (pos + 26 <= n && refs.size() < 4096) {
        const uint32_t eType = ntfs::u32le(p + pos);
        const uint16_t eLen = ntfs::u16le(p + pos + 4);
        const uint8_t eNameLen = p[pos + 6];
        if (eLen < 26 || pos + eLen > n) break;
        const uint64_t eRef = ntfs::u64le(p + pos + 16) & 0x0000FFFFFFFFFFFFULL;
        if ((eType == ntfs::ATTR_DATA || eType == ntfs::ATTR_EA ||
             eType == ntfs::ATTR_REPARSE_POINT ||
             eType == ntfs::ATTR_LOGGED_UTILITY_STREAM) &&
            eRef != 0 && eNameLen < 255) {
            if (std::find(refs.begin(), refs.end(), eRef) == refs.end())
                refs.push_back(eRef);
        }
        if (eLen == 0) break;
        pos += eLen;
    }
}

namespace {

struct ParsedMftAds {
    std::string streamName;
    uint64_t size = 0;
    std::vector<FileRecord::DataRun> runs;
    uint64_t startSector = 0;
    std::vector<uint8_t> residentData;
};

struct ParsedMftRecord {
    // Raw record header facts.
    uint8_t flags = 0;            // MFT_RecordHeader::flags (0x01 in-use, 0x02 dir)
    bool usaOk = false;
    // Assembled view (same values the pre-refactor pass built per record).
    std::string filename;
    uint64_t fileSize = 0;
    uint64_t parentMft = 0;
    std::vector<FileRecord::DataRun> dataRuns;
    uint64_t finalStartSector = 0;
    uint64_t finalEndSector = 0;
    int64_t createdAt = 0;
    int64_t modifiedAt = 0;
    bool dataCompressed = false;
    uint32_t compressionUnitBytes = 0;
    uint64_t dataStartingVcn = 0;
    bool mainStreamResident = false;
    std::vector<uint8_t> residentBytes;
    std::vector<ParsedMftAds> adsEntries;
    std::vector<ntfs::IndexNameHint> i30Hints;
    std::vector<FileRecord::DataRun> i30AllocRuns;
    uint32_t i30RecordSize = 0;
    uint64_t baseMft = 0;
    std::vector<uint64_t> attrListDataRefs;
    std::vector<FileRecord::DataRun> attrListRuns;
    std::string reparsePrintName;
    std::vector<FileRecord::DataRun> reparseRuns;
    std::vector<ParsedMftAds> eaEntries;
    std::vector<FileRecord::DataRun> eaRuns;
    bool dataEfs = false;
    ntfs::WofReparseInfo wofInfo;
    ntfs::DedupReparseInfo dedupInfo;
    std::vector<uint8_t> efsMetaBytes;
    std::vector<FileRecord::DataRun> efsMetaRuns;
    std::string objectIdGuid;
    std::string volumeName;
};

static std::string toHexBytes(const uint8_t* p, size_t n) {
    static const char* kHex = "0123456789abcdef";
    std::string out(n * 2, '0');
    for (size_t i = 0; i < n; ++i) {
        out[i * 2] = kHex[p[i] >> 4];
        out[i * 2 + 1] = kHex[p[i] & 0xFu];
    }
    return out;
}

static std::string guidStringFromBytes(const uint8_t* p, size_t n) {
    if (!p || n < 16) return {};
    char buf[37];
    std::snprintf(buf, sizeof(buf),
        "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
        p[3], p[2], p[1], p[0], p[5], p[4], p[7], p[6],
        p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]);
    return std::string(buf, 36);
}

std::string reparsePrintNameFromValue(const uint8_t* p, size_t n) {
    if (!p || n < 16) return {};
    const uint32_t tag = ntfs::u32le(p);
    uint16_t printOff = 0;
    uint16_t printLen = 0;
    size_t pathBase = 0;
    if (tag == 0xA000000C && n >= 20) {
        printOff = ntfs::u16le(p + 12);
        printLen = ntfs::u16le(p + 14);
        pathBase = 20;
    } else if (tag == 0xA0000003) {
        printOff = ntfs::u16le(p + 12);
        printLen = ntfs::u16le(p + 14);
        pathBase = 16;
    } else {
        return {};
    }
    if (printLen == 0 || (printLen & 1u) != 0) return {};
    const size_t start = pathBase + printOff;
    if (start + printLen > n) return {};
    const auto* units = reinterpret_cast<const uint16_t*>(p + start);
    return ntfs::utf16leToUtf8(units, printLen / 2);
}

void harvestEaEntries(const uint8_t* p, size_t n, std::vector<ParsedMftAds>& out) {
    size_t pos = 0;
    while (pos + 8 <= n && out.size() < 16) {
        const uint32_t next = ntfs::u32le(p + pos);
        const uint8_t nameLen = p[pos + 5];
        const uint16_t valLen = ntfs::u16le(p + pos + 6);
        const size_t nameOff = pos + 8;
        const size_t valOff = nameOff + static_cast<size_t>(nameLen) + 1;
        if (valOff + valLen > n) break;
        if (nameLen > 0) {
            ParsedMftAds ea;
            ea.streamName.assign(reinterpret_cast<const char*>(p + nameOff), nameLen);
            ea.size = valLen;
            if (valLen > 0) ea.residentData.assign(p + valOff, p + valOff + valLen);
            out.push_back(std::move(ea));
        }
        if (next == 0) break;
        if (next < 8 || pos + next > n) break;
        pos += next;
    }
}

bool attrNameEquals(const uint8_t* rec, uint32_t recordSize, uint32_t attrOffset,
                    const NTFS_AttributeHeader* attr, const char* ascii) {
    if (!rec || !attr || !ascii) return false;
    const size_t n = std::strlen(ascii);
    if (static_cast<size_t>(attr->nameLength) != n) return false;
    const size_t namePos = static_cast<size_t>(attrOffset) + attr->nameOffset;
    if (namePos + n * sizeof(uint16_t) > recordSize) return false;
    const auto* units = reinterpret_cast<const uint16_t*>(rec + namePos);
    for (size_t i = 0; i < n; ++i) {
        if (units[i] != static_cast<unsigned char>(ascii[i])) return false;
    }
    return true;
}

void parseMftRecord(uint8_t* rec, uint32_t recordSize, uint32_t sectorSize,
                    uint64_t volumeStartSector, uint32_t sectorsPerCluster,
                    ParsedMftRecord& out) {
    auto* header = reinterpret_cast<MFT_RecordHeader*>(rec);
    out.flags = static_cast<uint8_t>(header->flags);
    out.baseMft = header->baseRecordReference & 0x0000FFFFFFFFFFFFULL;

    // Apply the NTFS Update Sequence Array (USA) fixup before any attribute
    // parsing: NTFS overwrites the last two bytes of each sector in a
    // multi-sector record with a sequence number and stores the originals in
    // the USA. A failed fixup (partial overwrite / stale slack) does not skip
    // the record — we parse on a best-effort basis and lower confidence
    // instead.
    out.usaOk = ntfs::applyUsaFixup(rec, recordSize, sectorSize,
                                    header->updateSequenceOffset,
                                    header->updateSequenceSize);

    // Alternate Data Streams (ADS): a record may carry several $DATA
    // attributes; only the unnamed one is the file's main content. Named
    // $DATA streams (e.g. Zone.Identifier) are collected here and reported as
    // separate recoverable records using the "filename:streamname" convention.
    bool mainStreamResident = false;
    std::vector<uint8_t> residentBytes;
    bool dataCompressed = false;
    bool nameFound = false;
    uint64_t fileSize = header->usedSize;
    uint64_t fileParentMftId = 0;
    int64_t createdAt = 0;
    int64_t modifiedAt = 0;
    std::vector<FileRecord::DataRun> dataRuns;
    uint64_t finalStartSector = 0;
    uint64_t finalEndSector = 0;

    uint32_t attrOffset = header->firstAttributeOffset;
    while (attrOffset + sizeof(NTFS_AttributeHeader) <= recordSize) {
        NTFS_AttributeHeader* attr = reinterpret_cast<NTFS_AttributeHeader*>(rec + attrOffset);
        if (attr->type == ntfs::ATTR_END_MARKER || attr->length == 0) break; // End of attributes or corrupt

        // $FILE_NAME attribute (0x30). A record may carry multiple
        // (POSIX / Win32 long / DOS 8.3). Prefer the long name; fall
        // back to DOS only if nothing else was captured.
        if (attr->type == ntfs::ATTR_FILE_NAME && attr->nonResidentFlag == 0) {
            if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_ResidentAttributeHeader) <= recordSize) {
                NTFS_ResidentAttributeHeader* resAttr = reinterpret_cast<NTFS_ResidentAttributeHeader*>(rec + attrOffset + sizeof(NTFS_AttributeHeader));

                size_t nameStructOffset = attrOffset + resAttr->valueOffset;
                if (nameStructOffset + offsetof(NTFS_FileNameAttribute, name) <= recordSize) {
                    NTFS_FileNameAttribute* fnAttr = reinterpret_cast<NTFS_FileNameAttribute*>(rec + nameStructOffset);

                    size_t available = recordSize - nameStructOffset;
                    if (fnAttr->nameLength > 0 && fnAttr->nameLength < 255) {
                        std::string decoded = decodeNtfsName(fnAttr, available);
                        if (!decoded.empty()) {
                            // Prefer a long (Win32) name over DOS 8.3
                            // unless we have no name yet.
                            uint8_t nt = fnAttr->nameType;
                            bool prefer = (nt == ntfs::NAME_TYPE_POSIX || nt == ntfs::NAME_TYPE_LONG || !nameFound);
                            if (prefer) {
                                out.filename = decoded;
                                fileSize = fnAttr->realSize;
                                fileParentMftId = fnAttr->parentDirectory & 0x0000FFFFFFFFFFFFULL;
                                // $FILE_NAME carries its own MACB set;
                                // use modification time for the store.
                                modifiedAt = ntfs::filetimeToUnix(fnAttr->changeTime);
                                if (createdAt == 0) createdAt = ntfs::filetimeToUnix(fnAttr->creationTime);
                                nameFound = true;
                            }
                        }
                    }
                }
            }
        }

        // $STANDARD_INFORMATION (0x10) — authoritative timestamps.
        // Overrides the $FILE_NAME times when present (the SI attr
        // is what Explorer / forensic tools report).
        if (attr->type == ntfs::ATTR_STANDARD_INFORMATION && attr->nonResidentFlag == 0) {
            if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_ResidentAttributeHeader) <= recordSize) {
                NTFS_ResidentAttributeHeader* resAttr = reinterpret_cast<NTFS_ResidentAttributeHeader*>(rec + attrOffset + sizeof(NTFS_AttributeHeader));
                size_t siOff = attrOffset + resAttr->valueOffset;
                // SI is at least 48 bytes (creation, modified, mft-change, access).
                if (siOff + 4 * sizeof(uint64_t) <= recordSize) {
                    uint64_t createdRaw = 0, modifiedRaw = 0;
                    std::memcpy(&createdRaw, rec + siOff, sizeof(createdRaw));
                    std::memcpy(&modifiedRaw, rec + siOff + sizeof(uint64_t), sizeof(modifiedRaw));
                    createdAt  = ntfs::filetimeToUnix(createdRaw);
                    modifiedAt = ntfs::filetimeToUnix(modifiedRaw);
                }
                if (siOff + 36 <= recordSize) {
                    const uint32_t fileAttrs = ntfs::u32le(rec + siOff + 32);
                    if (fileAttrs & 0x4000u) out.dataEfs = true;
                }
            }
        }

        if (attr->type == ntfs::ATTR_ATTRIBUTE_LIST && attr->nonResidentFlag == 0) {
            if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_ResidentAttributeHeader) <=
                recordSize) {
                auto* resAttr = reinterpret_cast<NTFS_ResidentAttributeHeader*>(
                    rec + attrOffset + sizeof(NTFS_AttributeHeader));
                const size_t valOff = static_cast<size_t>(attrOffset) + resAttr->valueOffset;
                const size_t valLen = resAttr->valueLength;
                if (valLen > 0 && valOff + valLen <= recordSize)
                    harvestAttrListEntries(rec + valOff, valLen, out.attrListDataRefs);
            }
        }

        if (attr->type == ntfs::ATTR_ATTRIBUTE_LIST && attr->nonResidentFlag != 0) {
            if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_NonResidentHeader) <=
                recordSize) {
                auto* nonRes = reinterpret_cast<NTFS_NonResidentHeader*>(
                    rec + attrOffset + sizeof(NTFS_AttributeHeader));
                size_t currentRunPos = attrOffset + nonRes->dataRunOffset;
                const size_t attrLimit = std::min<size_t>(attrOffset + attr->length, recordSize);
                int64_t previousLcn = 0;
                FileRecord::DataRun run;
                bool sparse = false;
                while (out.attrListRuns.size() < 8 &&
                       decodeNextNtfsRun(rec, attrLimit, currentRunPos, previousLcn,
                                         volumeStartSector, sectorsPerCluster, run, sparse)) {
                    if (!sparse && run.sectorCount > 0) out.attrListRuns.push_back(run);
                }
            }
        }

        if (attr->type == ntfs::ATTR_VOLUME_NAME && attr->nonResidentFlag == 0) {
            if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_ResidentAttributeHeader) <=
                recordSize) {
                const auto* resAttr = reinterpret_cast<const NTFS_ResidentAttributeHeader*>(
                    rec + attrOffset + sizeof(NTFS_AttributeHeader));
                const size_t valOff = static_cast<size_t>(attrOffset) + resAttr->valueOffset;
                const size_t valLen = resAttr->valueLength;
                if (valLen >= 2 && (valLen & 1u) == 0 && valOff + valLen <= recordSize &&
                    valLen / 2 <= 128) {
                    const auto* units = reinterpret_cast<const uint16_t*>(rec + valOff);
                    out.volumeName = ntfs::utf16leToUtf8(units, valLen / 2);
                }
            }
        }

        if (attr->type == ntfs::ATTR_OBJECT_ID && attr->nonResidentFlag == 0) {
            if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_ResidentAttributeHeader) <=
                recordSize) {
                const auto* resAttr = reinterpret_cast<const NTFS_ResidentAttributeHeader*>(
                    rec + attrOffset + sizeof(NTFS_AttributeHeader));
                const size_t valOff = static_cast<size_t>(attrOffset) + resAttr->valueOffset;
                const size_t valLen = resAttr->valueLength;
                if (valLen >= 16 && valOff + 16 <= recordSize)
                    out.objectIdGuid = guidStringFromBytes(rec + valOff, valLen);
            }
        }

        if (attr->type == ntfs::ATTR_REPARSE_POINT && attr->nonResidentFlag == 0) {
            if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_ResidentAttributeHeader) <=
                recordSize) {
                const auto* resAttr = reinterpret_cast<const NTFS_ResidentAttributeHeader*>(
                    rec + attrOffset + sizeof(NTFS_AttributeHeader));
                const size_t valOff = static_cast<size_t>(attrOffset) + resAttr->valueOffset;
                const size_t valLen = resAttr->valueLength;
                if (valLen > 0 && valOff + valLen <= recordSize) {
                    out.reparsePrintName = reparsePrintNameFromValue(rec + valOff, valLen);
                    const auto wof = ntfs::parseWofReparsePoint(rec + valOff, valLen);
                    if (wof.valid) out.wofInfo = wof;
                    const auto ded = ntfs::parseDedupReparsePoint(rec + valOff, valLen);
                    if (ded.valid) out.dedupInfo = ded;
                }
            }
        }

        if (attr->type == ntfs::ATTR_REPARSE_POINT && attr->nonResidentFlag != 0) {
            if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_NonResidentHeader) <=
                recordSize) {
                auto* nonRes = reinterpret_cast<NTFS_NonResidentHeader*>(
                    rec + attrOffset + sizeof(NTFS_AttributeHeader));
                size_t currentRunPos = attrOffset + nonRes->dataRunOffset;
                const size_t attrLimit = std::min<size_t>(attrOffset + attr->length, recordSize);
                int64_t previousLcn = 0;
                FileRecord::DataRun run;
                bool sparse = false;
                while (out.reparseRuns.size() < 8 &&
                       decodeNextNtfsRun(rec, attrLimit, currentRunPos, previousLcn,
                                         volumeStartSector, sectorsPerCluster, run, sparse)) {
                    if (!sparse && run.sectorCount > 0) out.reparseRuns.push_back(run);
                }
            }
        }

        if (attr->type == ntfs::ATTR_EA && attr->nonResidentFlag == 0) {
            if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_ResidentAttributeHeader) <=
                recordSize) {
                const auto* resAttr = reinterpret_cast<const NTFS_ResidentAttributeHeader*>(
                    rec + attrOffset + sizeof(NTFS_AttributeHeader));
                const size_t valOff = static_cast<size_t>(attrOffset) + resAttr->valueOffset;
                const size_t valLen = resAttr->valueLength;
                if (valLen > 0 && valOff + valLen <= recordSize) {
                    harvestEaEntries(rec + valOff, valLen, out.eaEntries);
                }
            }
        }

        if (attr->type == ntfs::ATTR_EA && attr->nonResidentFlag != 0) {
            if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_NonResidentHeader) <=
                recordSize) {
                auto* nonRes = reinterpret_cast<NTFS_NonResidentHeader*>(
                    rec + attrOffset + sizeof(NTFS_AttributeHeader));
                size_t currentRunPos = attrOffset + nonRes->dataRunOffset;
                const size_t attrLimit = std::min<size_t>(attrOffset + attr->length, recordSize);
                int64_t previousLcn = 0;
                FileRecord::DataRun run;
                bool sparse = false;
                while (out.eaRuns.size() < 8 &&
                       decodeNextNtfsRun(rec, attrLimit, currentRunPos, previousLcn,
                                         volumeStartSector, sectorsPerCluster, run, sparse)) {
                    if (!sparse && run.sectorCount > 0) out.eaRuns.push_back(run);
                }
            }
        }

        if (attr->type == ntfs::ATTR_DATA) {
            if ((attr->flags & 0x4000u) != 0 && attr->nameLength == 0) out.dataEfs = true;
            // Determine whether this is the unnamed main $DATA or
            // a named Alternate Data Stream. attr->nameOffset is
            // relative to the attribute start; the name is UTF-16LE.
            bool isAds = (attr->nameLength > 0);
            std::string adsName;
            if (isAds) {
                size_t namePos = attrOffset + attr->nameOffset;
                if (namePos + static_cast<size_t>(attr->nameLength) * sizeof(uint16_t) <= recordSize) {
                    const uint16_t* nameUnits = reinterpret_cast<const uint16_t*>(rec + namePos);
                    adsName = sanitizeUtf8Name(ntfs::utf16leToUtf8(nameUnits, attr->nameLength));
                }
            }

            if (attr->nonResidentFlag == 0) {
                if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_ResidentAttributeHeader) <= recordSize) {
                    NTFS_ResidentAttributeHeader* resAttr = reinterpret_cast<NTFS_ResidentAttributeHeader*>(rec + attrOffset + sizeof(NTFS_AttributeHeader));
                    std::vector<uint8_t> inlineBytes;
                    const size_t valOff = static_cast<size_t>(attrOffset) + resAttr->valueOffset;
                    const size_t valLen = resAttr->valueLength;
                    if (valLen > 0 && valOff + valLen <= recordSize) {
                        inlineBytes.assign(rec + valOff, rec + valOff + valLen);
                    }
                    if (isAds) {
                        ParsedMftAds ads;
                        ads.streamName = std::move(adsName);
                        ads.size = resAttr->valueLength;
                        ads.residentData = std::move(inlineBytes);
                        out.adsEntries.push_back(std::move(ads));
                    } else {
                        fileSize = resAttr->valueLength;
                        dataRuns.clear();
                        mainStreamResident = resAttr->valueLength > 0;
                        residentBytes = std::move(inlineBytes);
                    }
                }
            } else {
                if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_NonResidentHeader) <= recordSize) {
                    NTFS_NonResidentHeader* nonResAttr = reinterpret_cast<NTFS_NonResidentHeader*>(rec + attrOffset + sizeof(NTFS_AttributeHeader));

                    // Parse the data runs into a local list so an
                    // ADS does not clobber the main stream's runs.
                    uint16_t runOffset = nonResAttr->dataRunOffset;
                    size_t currentRunPos = attrOffset + runOffset;
                    int64_t previousLcn = 0;
                    std::vector<FileRecord::DataRun> localRuns;
                    uint64_t localStart = UINT64_MAX;
                    const size_t attrLimit = std::min<size_t>(attrOffset + attr->length, recordSize);
                    FileRecord::DataRun run;
                    bool sparse = false;
                    while (decodeNextNtfsRun(rec, attrLimit, currentRunPos, previousLcn,
                                             volumeStartSector, sectorsPerCluster, run, sparse)) {
                        localRuns.push_back(run);
                        if (!sparse && localStart == UINT64_MAX) {
                            localStart = run.startSector;
                        }
                    }

                    // Only ATTRIBUTE_FLAG_COMPRESSED (0x0001) indicates LZNT1 compression;
                    // uncompressed sparse files also carry compressionUnit != 0.
                    if (!isAds && (attr->flags & 0x0001u) != 0 && nonResAttr->compressionUnit != 0) {
                        dataCompressed = true;
                        const uint16_t cuShift = std::min<uint16_t>(nonResAttr->compressionUnit, 8);
                        out.compressionUnitBytes = static_cast<uint32_t>(
                            static_cast<uint64_t>(sectorsPerCluster) * sectorSize * (1ull << cuShift));
                    }
                    if (isAds) {
                        ParsedMftAds ads;
                        ads.streamName = std::move(adsName);
                        ads.size = nonResAttr->realSize;
                        ads.runs = std::move(localRuns);
                        ads.startSector = (localStart != UINT64_MAX) ? localStart : 0;
                        out.adsEntries.push_back(std::move(ads));
                    } else {
                        if (nonResAttr->startingVCN == 0 || fileSize == 0) {
                            fileSize = nonResAttr->realSize;
                        }
                        if (dataRuns.empty()) {
                            out.dataStartingVcn = nonResAttr->startingVCN;
                            dataRuns = std::move(localRuns);
                            finalStartSector = (localStart != UINT64_MAX) ? localStart : 0;
                        } else {
                            dataRuns.insert(dataRuns.end(), localRuns.begin(), localRuns.end());
                            if (finalStartSector == 0 && localStart != UINT64_MAX) finalStartSector = localStart;
                        }
                        finalEndSector = dataRuns.empty() ? 0
                            : (dataRuns.back().startSector == UINT64_MAX ? 0 : dataRuns.back().startSector + dataRuns.back().sectorCount);
                    }
                }
            }
        }

        if (attr->type == ntfs::ATTR_LOGGED_UTILITY_STREAM &&
            attrNameEquals(rec, recordSize, attrOffset, attr, "$EFS")) {
            out.dataEfs = true;
            if (attr->nonResidentFlag == 0) {
                if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_ResidentAttributeHeader) <=
                    recordSize) {
                    const auto* resAttr = reinterpret_cast<const NTFS_ResidentAttributeHeader*>(
                        rec + attrOffset + sizeof(NTFS_AttributeHeader));
                    const size_t valOff = static_cast<size_t>(attrOffset) + resAttr->valueOffset;
                    const size_t valLen = resAttr->valueLength;
                    if (valLen > 0 && valLen <= 16384 && valOff + valLen <= recordSize) {
                        out.efsMetaBytes.assign(rec + valOff, rec + valOff + valLen);
                    }
                }
            } else if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_NonResidentHeader) <=
                       recordSize) {
                auto* nonRes = reinterpret_cast<NTFS_NonResidentHeader*>(
                    rec + attrOffset + sizeof(NTFS_AttributeHeader));
                size_t currentRunPos = attrOffset + nonRes->dataRunOffset;
                const size_t attrLimit = std::min<size_t>(attrOffset + attr->length, recordSize);
                int64_t previousLcn = 0;
                FileRecord::DataRun run;
                bool sparse = false;
                while (out.efsMetaRuns.size() < 8 &&
                       decodeNextNtfsRun(rec, attrLimit, currentRunPos, previousLcn,
                                         volumeStartSector, sectorsPerCluster, run, sparse)) {
                    if (!sparse && run.sectorCount > 0) out.efsMetaRuns.push_back(run);
                }
            }
        }

        if (attr->type == ntfs::ATTR_INDEX_ROOT && attr->nonResidentFlag == 0) {
            if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_ResidentAttributeHeader) <= recordSize) {
                auto* resAttr = reinterpret_cast<NTFS_ResidentAttributeHeader*>(
                    rec + attrOffset + sizeof(NTFS_AttributeHeader));
                const size_t valOff = static_cast<size_t>(attrOffset) + resAttr->valueOffset;
                const size_t valLen = resAttr->valueLength;
                if (valLen > 0 && valOff + valLen <= recordSize) {
                    auto hints = ntfs::parseIndexRoot(rec + valOff, valLen);
                    out.i30Hints.insert(out.i30Hints.end(), hints.begin(), hints.end());
                    const uint32_t bsz = ntfs::indexRootBlockSize(rec + valOff, valLen);
                    if (bsz) out.i30RecordSize = bsz;
                }
            }
        }

        if (attr->type == ntfs::ATTR_INDEX_ALLOCATION && attr->nonResidentFlag != 0
            && attrNameEquals(rec, recordSize, attrOffset, attr, "$I30")) {
            if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_NonResidentHeader) <= recordSize) {
                auto* nonResAttr = reinterpret_cast<NTFS_NonResidentHeader*>(
                    rec + attrOffset + sizeof(NTFS_AttributeHeader));
                size_t currentRunPos = attrOffset + nonResAttr->dataRunOffset;
                const size_t attrLimit = std::min<size_t>(attrOffset + attr->length, recordSize);
                int64_t previousLcn = 0;
                FileRecord::DataRun run;
                bool sparse = false;
                while (decodeNextNtfsRun(rec, attrLimit, currentRunPos, previousLcn,
                                         volumeStartSector, sectorsPerCluster, run, sparse)) {
                    if (!sparse && run.sectorCount > 0) out.i30AllocRuns.push_back(run);
                }
            }
        }

        // Corrupt attribute: too short to hold a header, or long
        // enough to wrap uint32 attrOffset back into the record
        // (attrOffset += length cycles forever otherwise).
        if (attr->length < sizeof(NTFS_AttributeHeader)) break;
        if (static_cast<uint64_t>(attrOffset) + attr->length > recordSize) break;
        attrOffset += attr->length;
    }

    out.fileSize = fileSize;
    out.parentMft = fileParentMftId;
    out.dataRuns = std::move(dataRuns);
    out.finalStartSector = finalStartSector;
    out.finalEndSector = finalEndSector;
    out.createdAt = createdAt;
    out.modifiedAt = modifiedAt;
    out.dataCompressed = dataCompressed;
    out.mainStreamResident = mainStreamResident;
    out.residentBytes = std::move(residentBytes);
}

} // namespace

bool NTFSParser::scanAt(DiskReader& reader, FileRecordCallback callback, std::atomic<bool>* isRunning,
                        uint64_t partitionOffsetBytes, uint64_t partitionSizeBytes, bool carveOrphanMft) {
    if (!reader.isOpen() && !reader.hasRaidBackend()) return false;

    uint64_t diskSize = reader.getDiskSize();
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    const uint64_t volumeStartSector = partitionOffsetBytes / sectorSize;
    bool mftUnread = false;
    auto emitMftUnread = [&]() {
        FileRecord fr{};
        fr.id = -1;
        fr.name = "Ntfs_MftUnread";
        fr.path = kNtfsMftUnreadPath;
        fr.status = 0;
        fr.confidence = 20;
        fr.category = "System";
        fr.source = kNtfsMftUnreadSource;
        callback(fr);
    };

    uint32_t sectorsPerCluster = 8;
    uint64_t mftStartCluster = 0;
    uint32_t mftRecordBytes = 1024;
    std::vector<uint8_t> bootSector;
    uint32_t bootBps = sectorSize;
    uint32_t bootRecBytes = 1024;
    uint64_t lcn = 0;
    uint32_t spc = 8;
    bool primaryUnread = false;
    if (ntfs::loadNtfsBoot(reader, partitionOffsetBytes, partitionSizeBytes, sectorSize, bootSector,
                           bootBps, spc, lcn, bootRecBytes, &primaryUnread)) {
        // Convert NTFS cluster size (bootBps * spc) into reader sector units.
        const uint64_t clusterBytes = static_cast<uint64_t>(bootBps) * spc;
        sectorsPerCluster = (clusterBytes >= sectorSize && (clusterBytes % sectorSize) == 0)
            ? static_cast<uint32_t>(clusterBytes / sectorSize)
            : spc;
        mftStartCluster = lcn;
        mftRecordBytes = bootRecBytes;
    } else if (primaryUnread) {
        mftUnread = true;
    } else if (!bootSector.empty()) {
        sectorsPerCluster = bootSector[0x0D];
        if (sectorsPerCluster == 0) sectorsPerCluster = 8;
    }
    const uint64_t clusterBytes = static_cast<uint64_t>(bootBps) * spc;

    uint64_t scanEndSector = diskSize / sectorSize;
    if (partitionSizeBytes > 0) {
        scanEndSector = std::min(scanEndSector, volumeStartSector + partitionSizeBytes / sectorSize);
    }

    struct ScanRange { uint64_t startSector; uint64_t sectorCount; };
    struct MftByteRange { uint64_t startByte; uint64_t countBytes; };
    std::vector<ScanRange> ranges;
    std::vector<MftByteRange> mftByteRanges;
    if (mftStartCluster > 0) {
        auto collectUnnamedDataSegments = [&](const uint8_t* rec, uint32_t recSize,
                                              std::vector<std::pair<uint64_t, std::vector<FileRecord::DataRun>>>& segs) {
            if (!rec || recSize < 64) return;
            const auto* hdr = reinterpret_cast<const MFT_RecordHeader*>(rec);
            uint32_t attrOffset = hdr->firstAttributeOffset;
            while (attrOffset + sizeof(NTFS_AttributeHeader) <= recSize) {
                const auto* attr = reinterpret_cast<const NTFS_AttributeHeader*>(rec + attrOffset);
                if (attr->type == ntfs::ATTR_END_MARKER || attr->length == 0) break;
                if (attr->length < sizeof(NTFS_AttributeHeader)) break;
                if (static_cast<uint64_t>(attrOffset) + attr->length > recSize) break;
                if (attr->type == ntfs::ATTR_DATA && attr->nonResidentFlag != 0 && attr->nameLength == 0) {
                    if (attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_NonResidentHeader) <= recSize) {
                        const auto* nonRes = reinterpret_cast<const NTFS_NonResidentHeader*>(
                            rec + attrOffset + sizeof(NTFS_AttributeHeader));
                        size_t curPos = attrOffset + nonRes->dataRunOffset;
                        const size_t attrLimit = std::min<size_t>(attrOffset + attr->length, recSize);
                        int64_t prevLcn = 0;
                        FileRecord::DataRun run;
                        bool sparse = false;
                        std::vector<FileRecord::DataRun> local;
                        while (decodeNextNtfsRun(rec, attrLimit, curPos, prevLcn,
                                                 volumeStartSector, sectorsPerCluster, run, sparse)) {
                            if (!sparse && run.sectorCount > 0) local.push_back(run);
                        }
                        if (!local.empty()) segs.emplace_back(nonRes->startingVCN, std::move(local));
                    }
                }
                attrOffset += attr->length;
            }
        };

        auto collectAttrListDataRefs = [&](const uint8_t* rec, uint32_t recSize,
                                           std::vector<uint64_t>& extRefs) {
            if (!rec || recSize < 64) return;
            const auto* hdr = reinterpret_cast<const MFT_RecordHeader*>(rec);
            uint32_t attrOffset = hdr->firstAttributeOffset;
            auto harvestMftDataRefs = [&](const uint8_t* p, size_t n) {
                size_t pos = 0;
                while (pos + 26 <= n && extRefs.size() < 4096) {
                    const uint32_t eType = ntfs::u32le(p + pos);
                    const uint16_t eLen = ntfs::u16le(p + pos + 4);
                    const uint8_t eNameLen = p[pos + 6];
                    if (eLen < 26 || pos + eLen > n) break;
                    const uint64_t eRef = ntfs::u64le(p + pos + 16) & 0x0000FFFFFFFFFFFFULL;
                    if (eType == ntfs::ATTR_DATA && eNameLen == 0 && eRef != 0) {
                        if (std::find(extRefs.begin(), extRefs.end(), eRef) == extRefs.end())
                            extRefs.push_back(eRef);
                    }
                    pos += eLen;
                }
            };
            while (attrOffset + sizeof(NTFS_AttributeHeader) <= recSize) {
                const auto* attr = reinterpret_cast<const NTFS_AttributeHeader*>(rec + attrOffset);
                if (attr->type == ntfs::ATTR_END_MARKER || attr->length == 0) break;
                if (attr->length < sizeof(NTFS_AttributeHeader)) break;
                if (static_cast<uint64_t>(attrOffset) + attr->length > recSize) break;
                if (attr->type == ntfs::ATTR_ATTRIBUTE_LIST) {
                    if (attr->nonResidentFlag == 0 &&
                        attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_ResidentAttributeHeader) <= recSize) {
                        const auto* resAttr = reinterpret_cast<const NTFS_ResidentAttributeHeader*>(
                            rec + attrOffset + sizeof(NTFS_AttributeHeader));
                        const size_t valOff = static_cast<size_t>(attrOffset) + resAttr->valueOffset;
                        const size_t valLen = resAttr->valueLength;
                        if (valLen > 0 && valOff + valLen <= recSize) {
                            harvestMftDataRefs(rec + valOff, valLen);
                        }
                    } else if (attr->nonResidentFlag != 0 &&
                               attrOffset + sizeof(NTFS_AttributeHeader) + sizeof(NTFS_NonResidentHeader) <= recSize) {
                        const auto* nonRes = reinterpret_cast<const NTFS_NonResidentHeader*>(
                            rec + attrOffset + sizeof(NTFS_AttributeHeader));
                        size_t curPos = attrOffset + nonRes->dataRunOffset;
                        const size_t attrLimit = std::min<size_t>(attrOffset + attr->length, recSize);
                        int64_t prevLcn = 0;
                        FileRecord::DataRun run;
                        bool sparse = false;
                        constexpr uint32_t kMaxRec0AttrList = 64u * 1024u;
                        std::vector<uint8_t> alBlob;
                        while (alBlob.size() < kMaxRec0AttrList &&
                               decodeNextNtfsRun(rec, attrLimit, curPos, prevLcn,
                                                 volumeStartSector, sectorsPerCluster, run, sparse)) {
                            if (sparse || run.sectorCount == 0 || run.sectorCount > UINT64_MAX / sectorSize) continue;
                            const uint64_t want = std::min<uint64_t>(
                                run.sectorCount * static_cast<uint64_t>(sectorSize),
                                kMaxRec0AttrList - alBlob.size());
                            const size_t base = alBlob.size();
                            alBlob.resize(base + static_cast<size_t>(want));
                            if (!readComplete(reader.readSectors(run.startSector * sectorSize,
                                                                 static_cast<uint32_t>(want),
                                                                 alBlob.data() + base),
                                              want)) {
                                alBlob.resize(base);
                                break;
                            }
                        }
                        if (!alBlob.empty()) harvestMftDataRefs(alBlob.data(), alBlob.size());
                    }
                }
                attrOffset += attr->length;
            }
        };

        auto loadRunsFromRec0 = [&](uint64_t startCluster, bool* unread) {
            std::vector<uint8_t> rec0(mftRecordBytes, 0);
            uint64_t rec0Off = partitionOffsetBytes +
                               startCluster * clusterBytes;
            if (!readComplete(reader.readBytes(rec0Off, mftRecordBytes, rec0.data()), mftRecordBytes)) {
                if (unread) *unread = true;
                return false;
            }
            if (std::strncmp(reinterpret_cast<char*>(rec0.data()), "FILE", 4) != 0) return false;
            if (mftRecordBytes >= 8) {
                ntfs::applyUsaFixup(rec0.data(), mftRecordBytes, sectorSize,
                                    ntfs::u16le(rec0.data() + 4), ntfs::u16le(rec0.data() + 6));
            }
            std::vector<std::pair<uint64_t, std::vector<FileRecord::DataRun>>> vcnSegs;
            collectUnnamedDataSegments(rec0.data(), mftRecordBytes, vcnSegs);

            // Support Record 0 $ATTRIBUTE_LIST when $MFT itself is heavily fragmented
            // and spills its $DATA runs into extension MFT records.
            std::vector<uint64_t> extRefs;
            collectAttrListDataRefs(rec0.data(), mftRecordBytes, extRefs);
            if (!extRefs.empty()) {
                std::unordered_set<uint64_t> loadedRefs;
                loadedRefs.insert(0);
                for (int passIdx = 0; passIdx < 16; ++passIdx) {
                    std::stable_sort(vcnSegs.begin(), vcnSegs.end(),
                                     [](const auto& a, const auto& b) { return a.first < b.first; });
                    bool progress = false;
                    for (uint64_t extRef : extRefs) {
                        if (loadedRefs.count(extRef)) continue;
                        const uint64_t targetByte = extRef * static_cast<uint64_t>(mftRecordBytes);
                        // Map targetByte through the $MFT runs discovered so far.
                        uint64_t acc = 0;
                        uint64_t absOff = UINT64_MAX;
                        for (const auto& seg : vcnSegs) {
                            for (const auto& r : seg.second) {
                                const uint64_t rb = r.sectorCount * static_cast<uint64_t>(sectorSize);
                                if (targetByte >= acc && targetByte + mftRecordBytes <= acc + rb) {
                                    absOff = r.startSector * static_cast<uint64_t>(sectorSize) +
                                             (targetByte - acc);
                                    break;
                                }
                                acc += rb;
                            }
                            if (absOff != UINT64_MAX) break;
                        }
                        if (absOff == UINT64_MAX && vcnSegs.empty()) {
                            // Bootstrap fallback when rec0 has no inline $DATA runs at all:
                            // extension record sits near the start of $MFT.
                            absOff = rec0Off + targetByte;
                        }
                        if (absOff == UINT64_MAX) continue;
                        std::vector<uint8_t> extRec(mftRecordBytes, 0);
                        if (!readComplete(reader.readBytes(absOff, mftRecordBytes, extRec.data()),
                                          mftRecordBytes)) {
                            mftUnread = true;
                            loadedRefs.insert(extRef);
                            continue;
                        }
                        loadedRefs.insert(extRef);
                        if (std::memcmp(extRec.data(), "FILE", 4) != 0) continue;
                        if (mftRecordBytes >= 8) {
                            ntfs::applyUsaFixup(extRec.data(), mftRecordBytes, sectorSize,
                                                ntfs::u16le(extRec.data() + 4),
                                                ntfs::u16le(extRec.data() + 6));
                        }
                        const size_t before = vcnSegs.size();
                        collectUnnamedDataSegments(extRec.data(), mftRecordBytes, vcnSegs);
                        if (vcnSegs.size() > before) progress = true;
                    }
                    if (!progress) break;
                }
            }

            std::stable_sort(vcnSegs.begin(), vcnSegs.end(),
                             [](const auto& a, const auto& b) { return a.first < b.first; });
            std::unordered_set<uint64_t> seenVcn;
            for (const auto& seg : vcnSegs) {
                if (!seenVcn.insert(seg.first).second) continue;
                for (const auto& r : seg.second) {
                    if (r.startSector != UINT64_MAX && r.sectorCount > 0) {
                        ranges.push_back({r.startSector, r.sectorCount});
                        mftByteRanges.push_back({r.startSector * sectorSize, r.sectorCount * sectorSize});
                    }
                }
            }
            return !ranges.empty();
        };
        bool rec0Unread = false;
        if (!loadRunsFromRec0(mftStartCluster, &rec0Unread)) {
            if (rec0Unread) mftUnread = true;
            if (bootSector.size() >= 0x40) {
                const uint64_t mirrLcn = ntfs::u64le(bootSector.data() + 0x38);
                if (mirrLcn > 0 && mirrLcn != mftStartCluster) loadRunsFromRec0(mirrLcn, nullptr);
            }
        }
        if (ranges.empty()) {
            uint64_t mftSec = volumeStartSector + mftStartCluster * sectorsPerCluster;
            uint64_t secCount = (1024ull * mftRecordBytes + sectorSize - 1) / sectorSize;
            ranges.push_back({mftSec, secCount});
            mftByteRanges.push_back({mftSec * sectorSize, mftRecordBytes * 1024});
        }
    }

    std::vector<ScanRange> orphanRanges;
    if (carveOrphanMft) {
        uint64_t full = scanEndSector > volumeStartSector ? scanEndSector - volumeStartSector : 0;
        if (full > 0) orphanRanges.push_back({volumeStartSector, full});
    }

    // We will scan in 4MB chunks for MFT records (RAW MFT Carving)
    const uint32_t chunkSectors = (4 * 1024 * 1024) / sectorSize;
    const uint32_t chunkSize = chunkSectors * sectorSize;
    auto poolBufA = MemoryPool::getInstance().acquireBuffer(chunkSize);
    auto* currentBuf = poolBufA.get();

    // FAZ 1.1 (B1/B2): Pass-1 builds ONLY the compact MftIndex. The previous
    // design pushed a full TempFile (FileRecord + resident $DATA blob) per
    // record here and accumulated gigabytes on multi-million-record volumes.
    std::unordered_map<uint64_t, MftEntry> mftEntries;
    ntfs::MftIndex mftIndex;
    // Data runs of $Extend\$UsnJrnl:$J captured while carving (see the USN
    // post-pass). Populated only when the journal attribute survives.
    std::vector<FileRecord::DataRun> usnJournalRuns;
    std::vector<std::vector<uint8_t>> usnJournalInline;
    struct I30AllocStream {
        std::vector<FileRecord::DataRun> runs;
        uint32_t recBytes = 4096;
    };
    std::vector<I30AllocStream> i30Allocs;
    SectorIntervalSet ownedMftDataSectors;

    auto mftRecFromAbsByte = [&](uint64_t absByte) -> uint64_t {
        uint64_t acc = 0;
        for (const auto& br : mftByteRanges) {
            if (absByte >= br.startByte && absByte < br.startByte + br.countBytes)
                return (acc + (absByte - br.startByte)) / mftRecordBytes;
            acc += br.countBytes;
        }
        return UINT64_MAX;
    };

    std::vector<ntfs::IndexNameHint> i30Hints;
    uint64_t mftBytes = 0;
    for (const auto& br : mftByteRanges) mftBytes += br.countBytes;
    const uint64_t estimatedMftRecords = std::max<uint64_t>(1,
        mftRecordBytes > 0 ? mftBytes / mftRecordBytes : 1);
    uint64_t recordsProcessed = 0;
    // Mirrors the legacy foundCount sequence (main record + its ADS children),
    // so fallback "UnknownFile_N.bin" names fed into the path index keep their
    // pre-refactor values.
    uint64_t pass1NameSeq = 0;

    struct ScanPass { std::vector<ScanRange> ranges; bool orphan; };
    std::vector<ScanPass> passes;
    if (!ranges.empty()) passes.push_back({ranges, false});
    if (!orphanRanges.empty()) passes.push_back({orphanRanges, true});
    if (passes.empty()) {
        if (mftUnread) emitMftUnread();
        return true;
    }

    for (const auto& pass : passes) {
    for (const auto& rg : pass.ranges) {
    if (rg.sectorCount == 0) continue;
    const uint64_t rangeEnd = rg.startSector + rg.sectorCount;
    for (uint64_t sector = rg.startSector; sector < rangeEnd; sector += chunkSectors) {
        if (isRunning && !(*isRunning)) break;

        uint64_t remain = rangeEnd - sector;
        uint32_t thisSectors = static_cast<uint32_t>(std::min<uint64_t>(chunkSectors, remain));
        struct SubRead { uint64_t sec; uint32_t sectors; };
        std::vector<SubRead> subReads{{sector, thisSectors}};
        const uint32_t step = pass.orphan ? sectorSize : mftRecordBytes;
        while (!subReads.empty()) {
            if (isRunning && !(*isRunning)) break;
            const auto sub = subReads.back();
            subReads.pop_back();
            const uint32_t wantBytes = sub.sectors * sectorSize;
            auto res = reader.readSectors(sub.sec * sectorSize, wantBytes, currentBuf->data());
            const bool incomplete = !res.success || res.paddedZeros || res.bytesRead < wantBytes;
            if (incomplete && sub.sectors > 1) {
                const uint32_t half = sub.sectors / 2;
                subReads.push_back({sub.sec + half, sub.sectors - half});
                subReads.push_back({sub.sec, half});
                continue;
            }
            if (!res.success || res.bytesRead < 1024) {
                mftUnread = true;
                continue;
            }
            if (res.paddedZeros || res.bytesRead < wantBytes) mftUnread = true;

        for (uint32_t i = 0; i + 1024 <= res.bytesRead; i += step) {
            MFT_RecordHeader* header = reinterpret_cast<MFT_RecordHeader*>(currentBuf->data() + i);

            // Look for "FILE" signature
            if (std::strncmp(header->signature, "FILE", 4) == 0 && header->firstAttributeOffset > 0 && header->firstAttributeOffset < 1024) {

                uint32_t recordSize = header->allocatedSize;
                if (recordSize < 1024 || recordSize > 4096 || i + recordSize > res.bytesRead) {
                    recordSize = 1024; // Fallback for corrupt headers
                }

                // Work on a private copy: the USA fixup mutates the record and
                // the scan buffer is shared/read-only.
                std::vector<uint8_t> recordBuf(currentBuf->data() + i,
                                               currentBuf->data() + i + recordSize);

                ParsedMftRecord parsed;
                parsed.filename = "UnknownFile_" + std::to_string(pass1NameSeq) + ".bin";
                parseMftRecord(recordBuf.data(), recordSize, sectorSize,
                               volumeStartSector, sectorsPerCluster, parsed);
                const bool isDirectory = parsed.flags & ntfs::RECORD_FLAG_DIRECTORY;
                const bool inUse = parsed.flags & ntfs::RECORD_FLAG_IN_USE;

                // Slack / INDX names stay off the MFT map so reuse cannot
                // overwrite the live FILE name.
                i30Hints.insert(i30Hints.end(), parsed.i30Hints.begin(), parsed.i30Hints.end());

                // $UsnJrnl's journal data lives in an ADS named ":$J". Capture
                // its runs so the post-pass can parse USN records into
                // timeline events. Captured exactly once (Pass-1 only).
                for (const auto& ads : parsed.adsEntries) {
                    if (ads.streamName == "$J") {
                        if (!ads.runs.empty()) {
                            usnJournalRuns.insert(usnJournalRuns.end(),
                                                  ads.runs.begin(), ads.runs.end());
                        } else if (!ads.residentData.empty()) {
                            usnJournalInline.push_back(ads.residentData);
                        }
                    }
                }

                const uint64_t absByte = sub.sec * sectorSize + i;
                // CA-032: resolve the MFT record number in BOTH passes. The
                // orphan pass re-scans the live MFT zone, so every record the
                // main pass indexed must be skipped here or it would emit a
                // second time.
                const uint64_t mftRecFromPos = mftRecFromAbsByte(absByte);
                if (pass.orphan && mftRecFromPos != UINT64_MAX && mftEntries.count(mftRecFromPos)) continue;

                // NTFS 3.1+ stores the record's own 32-bit MFT record number at +0x2C
                // when updateSequenceOffset >= 0x30. Reading it for orphan FILE records
                // lets them link cleanly into mftIndex (path rebuild) and $ATTRIBUTE_LIST
                // extension lookups without colliding with live MFT entries.
                uint64_t mftRec = mftRecFromPos;
                bool mftRecFromHeader = false;
                if (mftRec == UINT64_MAX && recordSize >= 0x30) {
                    const auto* fixedHdr = reinterpret_cast<const MFT_RecordHeader*>(recordBuf.data());
                    if (fixedHdr->updateSequenceOffset >= 0x30 && fixedHdr->mftRecordNumber > 0) {
                        mftRec = fixedHdr->mftRecordNumber;
                        mftRecFromHeader = true;
                    }
                }

                uint64_t key = UINT64_MAX;
                if (mftRec != UINT64_MAX && (!mftRecFromHeader || !mftEntries.count(mftRec))) {
                    key = mftRec;
                    mftIndex.putFileRecord(mftRec, parsed.parentMft, parsed.filename,
                                           inUse, isDirectory);
                } else {
                    key = absByte | kOrphanEntryKeyBit;
                }
                if (mftEntries.count(key)) continue; // duplicate sighting: first wins

                if (!parsed.i30AllocRuns.empty()) {
                    I30AllocStream stream;
                    stream.runs = parsed.i30AllocRuns;
                    stream.recBytes = parsed.i30RecordSize ? parsed.i30RecordSize : 4096u;
                    i30Allocs.push_back(std::move(stream));
                }
                auto takeDataRuns = [&](const std::vector<FileRecord::DataRun>& runs) {
                    for (const auto& run : runs) {
                        ownedMftDataSectors.add(run.startSector, run.sectorCount);
                    }
                };
                takeDataRuns(parsed.dataRuns);
                for (const auto& ads : parsed.adsEntries) takeDataRuns(ads.runs);

                MftEntry entry;
                entry.byteOffset = absByte;
                entry.byteLen = recordSize;
                entry.mftRef = mftRec;
                entry.flags = parsed.flags;
                mftEntries.emplace(key, std::move(entry));

                pass1NameSeq += 1 + parsed.adsEntries.size();

                if (!pass.orphan) {
                    ++recordsProcessed;
                    if (recordsProcessed == 1 || (recordsProcessed & 4095u) == 0 ||
                        recordsProcessed == estimatedMftRecords) {
                        FileRecord progressTick{};
                        progressTick.id = -1;
                        progressTick.startSector = recordsProcessed;
                        progressTick.sizeBytes = estimatedMftRecords;
                        callback(progressTick);
                    }
                }
            }
        }
        }
    }
    }
    }
    if (recordsProcessed > 0) {
        FileRecord progressTick{};
        progressTick.id = -1;
        progressTick.startSector = recordsProcessed;
        progressTick.sizeBytes = estimatedMftRecords;
        callback(progressTick);
    }

    // Post-processing: LogFile hints + USN deleted refs are collected BEFORE
    // Pass-2 emits, so every streamed record gets the same boosts the old
    // buffered loop applied.
    NtfsLogHintCollector logHints;
    scanNtfsLogFileHints(reader, partitionOffsetBytes,
                         [&](const FileRecord& fr) {
                             if (fr.source == "ntfs_logfile_restart" ||
                                 fr.source == kNtfsLogfileUnreadSource) callback(fr);
                         },
                         isRunning, &logHints);

    std::unordered_set<uint64_t> usnDeletedRefs;
    bool usnUnread = false;
    auto readUsnChunk = [&](uint64_t byteOff, uint32_t take, uint8_t* buf) -> uint32_t {
        auto res = reader.readSectors(byteOff, take, buf);
        if (!res.success || res.bytesRead == 0) {
            usnUnread = true;
            return 0;
        }
        uint32_t walk = static_cast<uint32_t>(std::min<uint64_t>(res.bytesRead, take));
        if (res.paddedZeros || walk < take) usnUnread = true;
        return walk;
    };
    if (!usnJournalRuns.empty() || !usnJournalInline.empty()) {
        const uint32_t kUsnChunk = 1u << 20;
        std::vector<uint8_t> buf(kUsnChunk);
        for (const auto& run : usnJournalRuns) {
            if (isRunning && !(*isRunning)) break;
            if (run.startSector == UINT64_MAX) continue;
            uint64_t runBytes = static_cast<uint64_t>(run.sectorCount) * sectorSize;
            uint64_t pos = 0;
            while (pos < runBytes) {
                if (isRunning && !(*isRunning)) break;
                uint32_t take = static_cast<uint32_t>(std::min<uint64_t>(kUsnChunk, runBytes - pos));
                uint32_t walk = readUsnChunk(run.startSector * sectorSize + pos, take, buf.data());
                if (walk == 0) {
                    pos += take;
                    continue;
                }
                ntfs::harvestUsnDeletedMftRefs(buf.data(), walk, usnDeletedRefs);
                pos += take;
            }
        }
        for (const auto& blob : usnJournalInline) {
            if (isRunning && !(*isRunning)) break;
            ntfs::harvestUsnDeletedMftRefs(blob.data(), blob.size(), usnDeletedRefs);
        }
    }

    // Walk allocated $INDEX_ALLOCATION ($I30) B-tree streams in batched 1 MiB
    // windows BEFORE Pass-2 and wire $I30 / INDX slack hints into mftIndex so
    // Pass-2 path rebuild recovers paths through wiped/reused parent directories.
    bool i30Unread = false;
    for (const auto& stream : i30Allocs) {
        if (isRunning && !(*isRunning)) break;
        uint32_t recBytes = stream.recBytes ? stream.recBytes : 4096u;
        if (recBytes < 512 || recBytes > 65536) recBytes = 4096;
        if (sectorSize == 0 || recBytes % sectorSize != 0) continue;
        const uint32_t batchRecs = std::max<uint32_t>(1u, (1024u * 1024u) / recBytes);
        const uint32_t batchBytes = batchRecs * recBytes;
        std::vector<uint8_t> win(batchBytes);
        for (const auto& run : stream.runs) {
            if (isRunning && !(*isRunning)) break;
            if (run.startSector == UINT64_MAX || run.sectorCount == 0) continue;
            const uint64_t runBytes = static_cast<uint64_t>(run.sectorCount) * sectorSize;
            uint64_t pos = 0;
            while (pos + recBytes <= runBytes) {
                if (isRunning && !(*isRunning)) break;
                const uint64_t availRecs = (runBytes - pos) / recBytes;
                const uint32_t nRecs = static_cast<uint32_t>(
                    std::min<uint64_t>(static_cast<uint64_t>(batchRecs), availRecs));
                const uint32_t wantBytes = nRecs * recBytes;
                if (!readComplete(reader.readSectors(run.startSector * sectorSize + pos, wantBytes, win.data()), wantBytes)) {
                    i30Unread = true;
                    for (uint32_t k = 0; k < nRecs; ++k) {
                        if (isRunning && !(*isRunning)) break;
                        const uint64_t recOff = run.startSector * sectorSize + pos + static_cast<uint64_t>(k) * recBytes;
                        if (!readComplete(reader.readSectors(recOff, recBytes, win.data()), recBytes)) {
                            i30Unread = true;
                            continue;
                        }
                        auto hints = ntfs::parseIndxRecord(win.data(), recBytes, sectorSize);
                        i30Hints.insert(i30Hints.end(), hints.begin(), hints.end());
                    }
                } else {
                    for (uint32_t k = 0; k < nRecs; ++k) {
                        uint8_t* recPtr = win.data() + static_cast<size_t>(k) * recBytes;
                        auto hints = ntfs::parseIndxRecord(recPtr, recBytes, sectorSize);
                        i30Hints.insert(i30Hints.end(), hints.begin(), hints.end());
                    }
                }
                pos += wantBytes;
            }
        }
    }
    for (const auto& h : i30Hints) {
        mftIndex.putIndxHint(h.childMft, h.parentMft, h.name);
    }

    // ------------------------------------------------------------------
    // FAZ 1.1 (C1-C5): Pass-2 streaming emit. Walk the compact index in a
    // deterministic (key/ino-sorted) order, re-read each record's bytes, and
    // stream the assembled FileRecord to the callback with the exact
    // pre-refactor emit semantics (path, confidence, status, runs,
    // startSector). Memory holds ONE record at a time — never the volume.
    // ------------------------------------------------------------------
    std::vector<uint64_t> emitOrder;
    emitOrder.reserve(mftEntries.size());
    for (const auto& kv : mftEntries) emitOrder.push_back(kv.first);
    std::sort(emitOrder.begin(), emitOrder.end());

    // C2: entries handled by Pass-2 (or intentionally routed to the recycle
    // flush) are marked here; the K1 orphan sweep afterwards emits anything
    // the Pass-2 walk could not re-read, so no indexed record is ever lost.
    // Indexed by position in emitOrder — a bit per entry instead of a node
    // per entry (2M records: ~250 KB instead of ~80 MB of set nodes).
    std::vector<bool> visited(emitOrder.size(), false);

    int64_t emitId = 0;              // legacy foundCount continuation
    int64_t thumbcacheId = 900000;
    constexpr int64_t kOrphanSweepIdBase = 600000; // distinct from i30(800k)/thumb(900k)
    int64_t orphanSweepCount = 0;

    struct RecycleCandidate {
        FileRecord fr;
        size_t orderIndex = 0;
        std::vector<FileRecord> adsChildren;
    };
    std::vector<RecycleCandidate> recycleCandidates;
    auto isRecycleName = [](const std::string& name) {
        char kind = 0;
        std::string id;
        return ntfs::recyclePairKey(name, kind, id);
    };

    std::vector<uint8_t> recBuf; // reused single-record read buffer

    // Per-record post-processing, verbatim from the pre-refactor tempFiles
    // loop: path rebuild, $LogFile boost, USN delete boost.
    auto applyRecordBoosts = [&](FileRecord& fr, uint64_t mftRef) {
        fr.path = mftIndex.rebuildPath(mftRef, fr.name, static_cast<uint64_t>(fr.parentId));
        uint64_t logMft = UINT64_MAX;
        std::string logName;
        const bool byName = logHints.findByName(fr.name, &logMft);
        const bool byRef = !byName && mftRef != UINT64_MAX &&
                           logHints.findByMftRef(mftRef, &logName);
        if (byName || byRef) {
            fr.confidence = std::min(100, fr.confidence + 12);
            if (fr.source == "ntfs_mft") fr.source = "ntfs_mft_logfile";
            if (byRef && fr.name.empty()) fr.name = logName;
            if (logMft != UINT64_MAX && mftRef == UINT64_MAX) mftRef = logMft;
        }
        if (mftRef != UINT64_MAX && fr.status == 0 &&
            usnDeletedRefs.count(mftRef)) {
            ntfs::applyUsnMftDeleteBoost(fr, mftRef, usnDeletedRefs);
        }
    };

    auto emitWithThumbcache = [&](const FileRecord& fr) {
        callback(fr);
        if (isRunning && !(*isRunning)) return;
        if (fr.source != "ntfs_thumbcache" && !fr.name.empty()) {
            ntfs::emitThumbcacheThumbnails(reader, fr, thumbcacheId, callback, isRunning);
        }
    };

    // Buffered 4 MiB sequential read-ahead cache for Pass-2 MFT record reads:
    // avoids 1M+ per-record ReadFile syscalls on large Windows NTFS volumes while
    // falling back to exact readBytes on bad/unaligned edge reads (and keeping
    // per-record reads on tiny volumes < 64 records).
    constexpr uint32_t kPass2WinBytes = 4u << 20;
    const bool usePass2Win = emitOrder.size() >= 64;
    std::vector<uint8_t> pass2Win;
    uint64_t pass2WinStart = UINT64_MAX;
    uint32_t pass2WinLen = 0;

    for (size_t visitIdx = 0; visitIdx < emitOrder.size(); ++visitIdx) {
        if (isRunning && !(*isRunning)) break; // C5: cancel at every block boundary
        const MftEntry& entry = mftEntries[emitOrder[visitIdx]];

        recBuf.resize(entry.byteLen);
        bool gotRecord = false;
        if (usePass2Win && pass2WinStart != UINT64_MAX && entry.byteOffset >= pass2WinStart &&
            entry.byteOffset - pass2WinStart + entry.byteLen <= pass2WinLen) {
            std::memcpy(recBuf.data(), pass2Win.data() + (entry.byteOffset - pass2WinStart), entry.byteLen);
            gotRecord = true;
        } else if (usePass2Win && entry.byteLen <= kPass2WinBytes && entry.byteOffset < diskSize) {
            const uint64_t alignedStart = (entry.byteOffset / sectorSize) * sectorSize;
            const uint32_t want = static_cast<uint32_t>(
                std::min<uint64_t>(kPass2WinBytes, diskSize - alignedStart));
            if (want >= entry.byteLen + (entry.byteOffset - alignedStart)) {
                pass2Win.resize(want);
                const auto wres = reader.readBytes(alignedStart, want, pass2Win.data());
                if (wres.success && wres.bytesRead >= (entry.byteOffset - alignedStart) + entry.byteLen &&
                    !wres.paddedZeros) {
                    pass2WinStart = alignedStart;
                    pass2WinLen = static_cast<uint32_t>(wres.bytesRead);
                    std::memcpy(recBuf.data(), pass2Win.data() + (entry.byteOffset - pass2WinStart), entry.byteLen);
                    gotRecord = true;
                }
            }
        }
        if (!gotRecord) {
            const auto res = reader.readBytes(entry.byteOffset, entry.byteLen, recBuf.data());
            if (!res.success || res.bytesRead < entry.byteLen || res.paddedZeros) {
                mftUnread = true;
                continue; // K1 sweep covers it
            }
        }

        ParsedMftRecord parsed;
        parsed.filename = "UnknownFile_" + std::to_string(emitId) + ".bin";
        parseMftRecord(recBuf.data(), entry.byteLen, sectorSize,
                       volumeStartSector, sectorsPerCluster, parsed);
        if (parsed.baseMft != 0) {
            visited[visitIdx] = true;
            continue;
        }
        if (parsed.attrListDataRefs.empty() && !parsed.attrListRuns.empty()) {
            constexpr uint32_t kMaxList = 64 * 1024;
            std::vector<uint8_t> blob;
            for (const auto& run : parsed.attrListRuns) {
                if (run.startSector == UINT64_MAX || run.sectorCount == 0 ||
                    run.sectorCount > UINT64_MAX / sectorSize ||
                    run.startSector > UINT64_MAX / sectorSize) continue;
                uint64_t want = static_cast<uint64_t>(run.sectorCount) * sectorSize;
                if (blob.size() >= kMaxList) break;
                if (want > kMaxList - blob.size()) want = kMaxList - blob.size();
                const size_t old = blob.size();
                blob.resize(old + static_cast<size_t>(want));
                const auto listRes = reader.readSectors(run.startSector * sectorSize,
                                                        static_cast<uint32_t>(want), blob.data() + old);
                if (!listRes.success || listRes.paddedZeros || listRes.bytesRead < want) {
                    mftUnread = true;
                    blob.resize(old);
                    break;
                }
            }
            harvestAttrListEntries(blob.data(), blob.size(), parsed.attrListDataRefs);
        }
        if (parsed.eaEntries.empty() && !parsed.eaRuns.empty()) {
            constexpr uint32_t kMaxEa = 64 * 1024;
            std::vector<uint8_t> blob;
            for (const auto& run : parsed.eaRuns) {
                if (run.startSector == UINT64_MAX || run.sectorCount == 0 ||
                    run.sectorCount > UINT64_MAX / sectorSize ||
                    run.startSector > UINT64_MAX / sectorSize) continue;
                uint64_t want = static_cast<uint64_t>(run.sectorCount) * sectorSize;
                if (blob.size() >= kMaxEa) break;
                if (want > kMaxEa - blob.size()) want = kMaxEa - blob.size();
                const size_t old = blob.size();
                blob.resize(old + static_cast<size_t>(want));
                const auto eaRes = reader.readSectors(run.startSector * sectorSize,
                                                      static_cast<uint32_t>(want), blob.data() + old);
                if (!eaRes.success || eaRes.paddedZeros || eaRes.bytesRead < want) {
                    mftUnread = true;
                    blob.resize(old);
                    break;
                }
            }
            harvestEaEntries(blob.data(), blob.size(), parsed.eaEntries);
        }
        auto applyNonResidentReparse = [&](const std::vector<FileRecord::DataRun>& rpRuns) {
            constexpr uint32_t kMaxRp = 64 * 1024;
            std::vector<uint8_t> blob;
            for (const auto& run : rpRuns) {
                if (run.startSector == UINT64_MAX || run.sectorCount == 0 ||
                    run.sectorCount > UINT64_MAX / sectorSize ||
                    run.startSector > UINT64_MAX / sectorSize) continue;
                uint64_t want = static_cast<uint64_t>(run.sectorCount) * sectorSize;
                if (blob.size() >= kMaxRp) break;
                if (want > kMaxRp - blob.size()) want = kMaxRp - blob.size();
                const size_t old = blob.size();
                blob.resize(old + static_cast<size_t>(want));
                const auto rpRes = reader.readSectors(run.startSector * sectorSize,
                                                      static_cast<uint32_t>(want), blob.data() + old);
                if (!rpRes.success || rpRes.paddedZeros || rpRes.bytesRead < want) {
                    mftUnread = true;
                    blob.resize(old);
                    break;
                }
            }
            if (!blob.empty()) {
                if (parsed.reparsePrintName.empty())
                    parsed.reparsePrintName = reparsePrintNameFromValue(blob.data(), blob.size());
                if (!parsed.wofInfo.valid) {
                    const auto wof = ntfs::parseWofReparsePoint(blob.data(), blob.size());
                    if (wof.valid) parsed.wofInfo = wof;
                }
                if (!parsed.dedupInfo.valid) {
                    const auto ded = ntfs::parseDedupReparsePoint(blob.data(), blob.size());
                    if (ded.valid) parsed.dedupInfo = ded;
                }
            }
        };
        if (parsed.reparsePrintName.empty() && !parsed.wofInfo.valid && !parsed.dedupInfo.valid &&
            !parsed.reparseRuns.empty()) {
            applyNonResidentReparse(parsed.reparseRuns);
        }
        if (!parsed.attrListDataRefs.empty()) {
            struct VcnRuns {
                uint64_t vcn;
                std::vector<FileRecord::DataRun> runs;
            };
            std::vector<VcnRuns> mergedRuns;
            if (!parsed.dataRuns.empty()) {
                mergedRuns.push_back({parsed.dataStartingVcn, parsed.dataRuns});
            }
            for (uint64_t extRef : parsed.attrListDataRefs) {
                if (extRef == entry.mftRef) continue;
                auto it = mftEntries.find(extRef);
                if (it == mftEntries.end()) continue;
                const MftEntry& ext = it->second;
                if (ext.byteLen < 64) continue;
                std::vector<uint8_t> extBuf(ext.byteLen);
                const auto extRes = reader.readBytes(ext.byteOffset, ext.byteLen, extBuf.data());
                if (!extRes.success || extRes.bytesRead < ext.byteLen || extRes.paddedZeros) {
                    mftUnread = true;
                    continue;
                }
                ParsedMftRecord extParsed;
                parseMftRecord(extBuf.data(), ext.byteLen, sectorSize,
                               volumeStartSector, sectorsPerCluster, extParsed);
                if (parsed.fileSize == 0 && extParsed.fileSize > 0) parsed.fileSize = extParsed.fileSize;
                if (!extParsed.dataRuns.empty()) {
                    mergedRuns.push_back({extParsed.dataStartingVcn, std::move(extParsed.dataRuns)});
                    if (extParsed.dataCompressed) {
                        parsed.dataCompressed = true;
                        if (parsed.compressionUnitBytes == 0)
                            parsed.compressionUnitBytes = extParsed.compressionUnitBytes;
                    }
                } else if (parsed.residentBytes.empty() && !extParsed.residentBytes.empty()) {
                    parsed.mainStreamResident = extParsed.mainStreamResident;
                    parsed.residentBytes = std::move(extParsed.residentBytes);
                }
                for (auto& ads : extParsed.adsEntries) {
                    if (parsed.adsEntries.size() >= 64) break;
                    parsed.adsEntries.push_back(std::move(ads));
                }
                for (auto& ea : extParsed.eaEntries) {
                    if (parsed.eaEntries.size() >= 64) break;
                    parsed.eaEntries.push_back(std::move(ea));
                }
                if (parsed.reparsePrintName.empty() && !extParsed.reparsePrintName.empty())
                    parsed.reparsePrintName = std::move(extParsed.reparsePrintName);
                if (!parsed.wofInfo.valid && extParsed.wofInfo.valid)
                    parsed.wofInfo = extParsed.wofInfo;
                if (!parsed.dedupInfo.valid && extParsed.dedupInfo.valid)
                    parsed.dedupInfo = std::move(extParsed.dedupInfo);
                if (parsed.reparsePrintName.empty() && !parsed.wofInfo.valid &&
                    !parsed.dedupInfo.valid && !extParsed.reparseRuns.empty()) {
                    applyNonResidentReparse(extParsed.reparseRuns);
                }
                if (extParsed.dataEfs) parsed.dataEfs = true;
                if (parsed.efsMetaBytes.empty() && !extParsed.efsMetaBytes.empty())
                    parsed.efsMetaBytes = std::move(extParsed.efsMetaBytes);
                if (parsed.efsMetaRuns.empty() && !extParsed.efsMetaRuns.empty())
                    parsed.efsMetaRuns = std::move(extParsed.efsMetaRuns);
            }
            if (!mergedRuns.empty()) {
                std::stable_sort(mergedRuns.begin(), mergedRuns.end(),
                                 [](const VcnRuns& a, const VcnRuns& b) { return a.vcn < b.vcn; });
                parsed.dataRuns.clear();
                parsed.finalStartSector = 0;
                for (auto& mr : mergedRuns) {
                    for (auto& r : mr.runs) {
                        if (parsed.finalStartSector == 0 && r.startSector != UINT64_MAX)
                            parsed.finalStartSector = r.startSector;
                        parsed.dataRuns.push_back(r);
                    }
                }
                parsed.finalEndSector = parsed.dataRuns.empty() ? 0
                    : (parsed.dataRuns.back().startSector == UINT64_MAX
                           ? 0
                           : parsed.dataRuns.back().startSector + parsed.dataRuns.back().sectorCount);
            }
        }

        // We found a valid file record — assemble the FileRecord with the
        // pre-refactor field semantics.
        FileRecord fr;
        fr.id = emitId++;
        fr.parentId = static_cast<int64_t>(parsed.parentMft);
        fr.mftRef = persistMftRef(entry.mftRef);
        fr.name = parsed.filename;

        size_t dotPos = fr.name.find_last_of('.');
        fr.extension = (dotPos != std::string::npos) ? fr.name.substr(dotPos + 1) : "";
        fr.path = "/Recovered/" + fr.name; // Temp path, fixed by applyRecordBoosts
        fr.sizeBytes = parsed.fileSize;
        fr.startSector = parsed.dataRuns.empty()
            ? entry.byteOffset / sectorSize
            : parsed.finalStartSector;
        fr.endSector = parsed.dataRuns.empty()
            ? fr.startSector + (entry.byteLen / sectorSize)
            : parsed.finalEndSector;
        fr.runs = parsed.dataRuns;
        fr.status = (parsed.flags & ntfs::RECORD_FLAG_IN_USE) ? 1 : 0; // 1 = Allocated, 0 = Deleted
        const bool isDirectory = parsed.flags & ntfs::RECORD_FLAG_DIRECTORY;
        fr.confidence = ntfs::scoreMftConfidence(
            fr.status != 0, parsed.usaOk, isDirectory, fr.sizeBytes, !parsed.dataRuns.empty(),
            parsed.mainStreamResident);
        // Directories are reported as a distinct category so the UI can
        // render a folder tree; they carry no recoverable $DATA payload.
        fr.category = isDirectory ? "Folder" : categoryForName(fr.name);
        fr.source = parsed.dataEfs ? "ntfs_efs"
            : (parsed.wofInfo.valid ? "ntfs_wof"
            : (parsed.dedupInfo.valid ? "ntfs_dedup"
            : (parsed.reparsePrintName.empty() ? "ntfs_mft" : "ntfs_reparse")));
        fr.compressed = parsed.dataCompressed;
        fr.compressionUnitBytes = parsed.compressionUnitBytes;
        fr.residentData = parsed.residentBytes;
        if (parsed.wofInfo.valid) {
            // Wire WOF CompactOS WofCompressedData ADS payload onto the main FileRecord
            // so RecoveryEngine transparently decompresses XPRESS4K/8K/16K/LZX on recovery.
            for (const auto& ads : parsed.adsEntries) {
                if (ads.streamName == "WofCompressedData") {
                    fr.runs = ads.runs;
                    fr.residentData = ads.residentData;
                    if (!ads.runs.empty()) {
                        fr.startSector = ads.startSector;
                        fr.endSector = ads.runs.back().startSector == UINT64_MAX
                            ? ads.startSector
                            : ads.runs.back().startSector + ads.runs.back().sectorCount;
                    }
                    const uint64_t compSz = ads.size > 0 ? ads.size
                        : static_cast<uint64_t>(ads.residentData.size());
                    fr.reconstructJson =
                        "{\"ntfs_wof\":" + std::to_string(static_cast<uint32_t>(parsed.wofInfo.algorithm)) +
                        ",\"uncompressedSize\":" + std::to_string(fr.sizeBytes) +
                        ",\"compressedSize\":" + std::to_string(compSz) + "}";
                    break;
                }
            }
        } else if (parsed.dataEfs) {
            std::vector<uint8_t> efsBuf = parsed.efsMetaBytes;
            if (efsBuf.empty() && !parsed.efsMetaRuns.empty()) {
                for (const auto& r : parsed.efsMetaRuns) {
                    if (efsBuf.size() >= 16384u) break;
                    const uint64_t want = std::min<uint64_t>(
                        r.sectorCount * static_cast<uint64_t>(sectorSize),
                        16384u - efsBuf.size());
                    if (want == 0) break;
                    const size_t base = efsBuf.size();
                    efsBuf.resize(base + static_cast<size_t>(want));
                    if (!reader.readBytes(r.startSector * sectorSize, static_cast<uint32_t>(want),
                                          efsBuf.data() + base).success) {
                        efsBuf.resize(base);
                        break;
                    }
                }
            }
            if (!efsBuf.empty() && efsBuf.size() <= 16384u) {
                fr.reconstructJson = "{\"ntfs_efs\":\"" + toHexBytes(efsBuf.data(), efsBuf.size()) + "\"}";
            }
        } else if (parsed.dedupInfo.valid) {
            if (fr.sizeBytes == 0 && parsed.dedupInfo.logicalFileSize > 0) {
                fr.sizeBytes = parsed.dedupInfo.logicalFileSize;
            }
            std::string json = "{\"ntfs_dedup\":{\"containerId\":" +
                std::to_string(parsed.dedupInfo.containerId) +
                ",\"streamMapOff\":" + std::to_string(parsed.dedupInfo.streamMapOffset) +
                ",\"streamMapLen\":" + std::to_string(parsed.dedupInfo.streamMapLength) +
                ",\"partOff\":" + std::to_string(partitionOffsetBytes);
            if (!parsed.dedupInfo.inlineStreamMap.empty() && parsed.dedupInfo.inlineStreamMap.size() <= 8192u) {
                json += ",\"inlineHex\":\"" +
                    toHexBytes(parsed.dedupInfo.inlineStreamMap.data(), parsed.dedupInfo.inlineStreamMap.size()) + "\"";
            }
            json += "}}";
            fr.reconstructJson = std::move(json);
        }
        if (fr.residentData.empty() && !parsed.reparsePrintName.empty()) {
            fr.residentData.assign(parsed.reparsePrintName.begin(), parsed.reparsePrintName.end());
            if (fr.sizeBytes == 0) fr.sizeBytes = fr.residentData.size();
        }
        fr.createdAt = parsed.createdAt;
        fr.modifiedAt = parsed.modifiedAt;

        // Emit one record per Alternate Data Stream so each named stream is
        // independently recoverable. Reuses the parent record's metadata and
        // overrides name/size/runs. Resident (tiny) ADS streams have no data
        // runs and are reported with the MFT record's own sector. Built from
        // the PRE-boost parent (legacy semantics: the ADS confidence base is
        // the raw score minus 5, then its own boosts apply).
        std::vector<FileRecord> adsChildren;
        for (const auto& ads : parsed.adsEntries) {
            FileRecord adsFr = fr;
            adsFr.id = emitId++;
            adsFr.name = parsed.filename + ":" + (ads.streamName.empty() ? "stream" : ads.streamName);
            adsFr.extension = ads.streamName;
            adsFr.sizeBytes = ads.size;
            adsFr.runs = ads.runs;
            adsFr.residentData = ads.residentData;
            adsFr.startSector = ads.runs.empty()
                ? (entry.byteOffset / sectorSize)
                : ads.startSector;
            adsFr.endSector = adsFr.startSector;
            adsFr.source = "ntfs_ads";
            adsFr.confidence = std::max(0, fr.confidence - 5);
            applyRecordBoosts(adsFr, entry.mftRef);
            adsChildren.push_back(std::move(adsFr));
        }
        for (const auto& ea : parsed.eaEntries) {
            FileRecord eaFr = fr;
            eaFr.id = emitId++;
            eaFr.name = parsed.filename + ":ea:" + (ea.streamName.empty() ? "ea" : ea.streamName);
            eaFr.extension = ea.streamName;
            eaFr.sizeBytes = ea.size;
            eaFr.runs = ea.runs;
            eaFr.residentData = ea.residentData;
            eaFr.startSector = entry.byteOffset / sectorSize;
            eaFr.endSector = eaFr.startSector;
            eaFr.source = "ntfs_ea";
            eaFr.confidence = std::max(0, fr.confidence - 5);
            applyRecordBoosts(eaFr, entry.mftRef);
            adsChildren.push_back(std::move(eaFr));
        }
        if (!parsed.objectIdGuid.empty()) {
            FileRecord oidFr = fr;
            oidFr.id = emitId++;
            oidFr.name = parsed.filename + ":objectid";
            oidFr.extension = "objectid";
            oidFr.sizeBytes = parsed.objectIdGuid.size();
            oidFr.runs.clear();
            oidFr.residentData.assign(parsed.objectIdGuid.begin(), parsed.objectIdGuid.end());
            oidFr.startSector = entry.byteOffset / sectorSize;
            oidFr.endSector = oidFr.startSector;
            oidFr.source = "ntfs_object_id";
            oidFr.confidence = 5;
            applyRecordBoosts(oidFr, entry.mftRef);
            adsChildren.push_back(std::move(oidFr));
        }
        if (!parsed.volumeName.empty()) {
            FileRecord volFr = fr;
            volFr.id = emitId++;
            volFr.name = parsed.volumeName;
            volFr.extension.clear();
            volFr.sizeBytes = parsed.volumeName.size();
            volFr.runs.clear();
            volFr.residentData.assign(parsed.volumeName.begin(), parsed.volumeName.end());
            volFr.startSector = entry.byteOffset / sectorSize;
            volFr.endSector = volFr.startSector;
            volFr.source = "ntfs_vol_name";
            volFr.confidence = 5;
            volFr.category = "System";
            applyRecordBoosts(volFr, entry.mftRef);
            adsChildren.push_back(std::move(volFr));
        }

        applyRecordBoosts(fr, entry.mftRef);

        // $I/$R records pair ACROSS records (Recycle Bin). They are buffered
        // and resolved after the walk — the set is tiny next to the volume.
        if (isRecycleName(fr.name)) {
            RecycleCandidate rc;
            rc.fr = std::move(fr);
            rc.orderIndex = visitIdx;
            rc.adsChildren = std::move(adsChildren);
            recycleCandidates.push_back(std::move(rc));
            visited[visitIdx] = true; // handled by the flush (or suppressed as $I-meta)
            continue;
        }

        emitWithThumbcache(fr);
        visited[visitIdx] = true;
        for (const auto& adsFr : adsChildren) {
            if (isRunning && !(*isRunning)) break;
            if (isRecycleName(adsFr.name)) {
                RecycleCandidate rc;
                rc.fr = adsFr;
                rc.orderIndex = visitIdx;
                recycleCandidates.push_back(std::move(rc));
                continue;
            }
            emitWithThumbcache(adsFr);
        }
    }

    // Recycle flush: pair $I metadata with $R content, then emit. $I rows that
    // paired are suppressed (source ntfs_recycle_meta) — the pre-refactor
    // emission loop skipped them identically.
    ntfs::applyRecycleBinRecords(recycleCandidates);
    for (auto& rc : recycleCandidates) {
        if (isRunning && !(*isRunning)) break;
        if (rc.fr.source == "ntfs_recycle_meta") continue;
        emitWithThumbcache(rc.fr);
        for (const auto& adsFr : rc.adsChildren) {
            if (isRunning && !(*isRunning)) break;
            emitWithThumbcache(adsFr);
        }
    }
    recycleCandidates.clear();

    // ------------------------------------------------------------------
    // K1 orphan sweep (C3): every MftIndex entry Pass-2 could not handle
    // (unreadable sector, failed re-read) is emitted here as a nameless
    // orphan record. This is the structural no-loss guarantee: emitted
    // records + suppressed recycle-meta == indexed entries. Deterministic
    // order (ino-sorted, same walk as Pass-2).
    // ------------------------------------------------------------------
    for (size_t visitIdx = 0; visitIdx < emitOrder.size(); ++visitIdx) {
        if (isRunning && !(*isRunning)) break;
        if (visited[visitIdx]) continue;
        const MftEntry& entry = mftEntries[emitOrder[visitIdx]];
        const bool inUse = entry.flags & ntfs::RECORD_FLAG_IN_USE;
        const bool isDirectory = entry.flags & ntfs::RECORD_FLAG_DIRECTORY;
        FileRecord fr;
        fr.id = kOrphanSweepIdBase + (orphanSweepCount++);
        fr.parentId = -1;
        fr.mftRef = persistMftRef(entry.mftRef);
        fr.name = "";     // the directory walk never produced a name
        fr.path = "/";
        fr.sizeBytes = 0;
        fr.startSector = entry.byteOffset / sectorSize;
        fr.endSector = fr.startSector;
        fr.status = inUse ? 1 : 0;
        fr.confidence = ntfs::scoreMftConfidence(inUse, /*usaOk=*/false, isDirectory,
                                                 /*sizeBytes=*/0, /*hasDataRuns=*/false,
                                                 /*hasResidentPayload=*/false);
        fr.category = "Other";
        fr.source = "orphan";
        callback(fr);
    }

    ownedMftDataSectors.finalize();
    SectorIntervalSet ownedI30;
    for (const auto& stream : i30Allocs) {
        for (const auto& run : stream.runs) {
            ownedI30.add(run.startSector, run.sectorCount);
        }
    }
    ownedI30.finalize();

    std::vector<ntfs::IndexNameHint> unallocI30Hints;
    std::vector<SectorRange> unallocWalk;
    uint32_t recBytes = 4096;
    if (bootSector.size() >= 0x45) {
        const int8_t rawIdx = static_cast<int8_t>(bootSector[0x44]);
        if (rawIdx < 0 && -rawIdx <= 16) {
            recBytes = 1u << static_cast<uint32_t>(-rawIdx);
        } else if (rawIdx > 0) {
            const uint64_t prod = static_cast<uint64_t>(rawIdx) * static_cast<uint64_t>(clusterBytes);
            recBytes = prod <= 65536ull ? static_cast<uint32_t>(prod) : 4096u;
        }
    }
    if (recBytes < 512 || recBytes > 65536) recBytes = 4096;
    const uint32_t recSectors = (sectorSize != 0 && recBytes % sectorSize == 0)
        ? recBytes / sectorSize : 0;

    std::unordered_set<std::string> i30Seen;
    int64_t i30Id = 800000;
    auto emitI30Hint = [&](const ntfs::IndexNameHint& h, const char* source) -> bool {
        if (h.name.empty() || h.childMft == 0) return false;
        // Check mftEntries (real FILE records) rather than mftIndex.hasRecord()
        // so putIndxHint() enriches directory path reconstruction without
        // suppressing emission of INDX-only recovered filenames.
        const bool unseen = (mftEntries.count(h.childMft) == 0);
        const bool reuse = !unseen && mftIndex.recordName(h.childMft) != h.name;
        if (!unseen && !reuse) return false;
        const std::string key = std::to_string(h.childMft) + "\n" + h.name;
        if (!i30Seen.insert(key).second) return false;
        FileRecord fr{};
        fr.id = i30Id++;
        fr.parentId = static_cast<int64_t>(h.parentMft);
        fr.mftRef = persistMftRef(h.childMft);
        fr.name = h.name;
        fr.path = mftIndex.rebuildPath(h.childMft, h.name, h.parentMft);
        fr.status = 0;
        fr.source = source;
        fr.confidence = 35;
        fr.category = categoryForName(h.name);
        callback(fr);
        return true;
    };
    auto nameExt = [](const std::string& name) {
        const size_t dot = name.find_last_of('.');
        if (dot == std::string::npos || dot + 1 >= name.size()) return std::string{};
        std::string ext = name.substr(dot + 1);
        for (char& c : ext) c = static_cast<char>(::tolower(static_cast<unsigned char>(c)));
        return ext;
    };
    auto sectorOwned = [&](uint64_t s) {
        return ownedI30.contains(s) || ownedMftDataSectors.contains(s);
    };
    std::vector<uint8_t> i30HeadBuf(sectorSize);
    std::vector<uint8_t> i30FullBuf;
    auto tryI30CarveBind = [&](const ntfs::IndexNameHint& h) {
        // ponytail: JPEG/PNG/PDF/ZIP + FILE_NAME size + nearby unalloc; no BGC.
        constexpr uint64_t kNearbyClusters = 64;
        constexpr uint64_t kMaxBytes = 16ull << 20;
        const std::string ext = nameExt(h.name);
        const bool isJpg = (ext == "jpg" || ext == "jpeg");
        const bool isPng = (ext == "png");
        const bool isPdf = (ext == "pdf");
        const bool isZip = (ext == "zip");
        if ((!isJpg && !isPng && !isPdf && !isZip) ||
            h.realSize < 8 || h.realSize > kMaxBytes) return;
        if (recSectors == 0 || sectorSize == 0 || unallocWalk.empty()) return;
        const uint64_t needSectors = (h.realSize + sectorSize - 1) / sectorSize;
        if (needSectors == 0) return;
        const uint64_t originClus = h.indxStartSector / recSectors;
        const uint64_t minClus = originClus > kNearbyClusters ? originClus - kNearbyClusters : 0;
        const uint64_t maxClus = originClus + kNearbyClusters;
        const uint64_t minSec = minClus * recSectors;
        const uint64_t maxSec = (maxClus < UINT64_MAX / recSectors - 1)
            ? (maxClus + 1) * recSectors
            : UINT64_MAX;
        uint64_t foundStart = UINT64_MAX;
        int hits = 0;
        auto consider = [&](uint64_t startSec) {
            if (isRunning && !(*isRunning)) return;
            if (sectorOwned(startSec)) return;
            const uint64_t clus = startSec / recSectors;
            const uint64_t dist = clus > originClus ? clus - originClus : originClus - clus;
            if (dist > kNearbyClusters) return;
            for (uint64_t i = 0; i < needSectors; ++i) {
                if (sectorOwned(startSec + i)) return;
            }
            // Fast 1-sector magic header check before reading up to 16 MiB.
            if (!readComplete(reader.readSectors(startSec * sectorSize, sectorSize, i30HeadBuf.data()), sectorSize))
                return;
            const uint8_t* hp = i30HeadBuf.data();
            if (isJpg) {
                if (hp[0] != 0xFF || hp[1] != 0xD8) return;
            } else if (isPng) {
                static const uint8_t sig[8] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
                if (h.realSize < 24 || std::memcmp(hp, sig, 8) != 0) return;
            } else if (isZip) {
                if (hp[0] != 'P' || hp[1] != 'K' || hp[2] != 0x03 || hp[3] != 0x04) return;
            } else if (isPdf) {
                if (std::memcmp(hp, "%PDF-", 5) != 0) return;
            }

            const uint8_t* p = hp;
            const size_t n = static_cast<size_t>(h.realSize);
            if (needSectors > 1) {
                const uint32_t take = static_cast<uint32_t>(needSectors * sectorSize);
                if (i30FullBuf.size() < take) i30FullBuf.resize(take);
                if (!readComplete(reader.readSectors(startSec * sectorSize, take, i30FullBuf.data()), take))
                    return;
                p = i30FullBuf.data();
            } else if (h.realSize > i30HeadBuf.size()) {
                return;
            }
            bool ok = false;
            if (isJpg) {
                ok = p[0] == 0xFF && p[1] == 0xD8 && p[n - 2] == 0xFF && p[n - 1] == 0xD9;
            } else if (isPng && n >= 24) {
                static const uint8_t sig[8] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
                ok = std::memcmp(p, sig, 8) == 0 && std::memcmp(p + n - 8, "IEND", 4) == 0;
            } else if (isZip && n >= 8) {
                if (p[0] == 'P' && p[1] == 'K' && p[2] == 0x03 && p[3] == 0x04) {
                    const size_t tail = n > 64 ? n - 64 : 0;
                    for (size_t i = tail; i + 4 <= n; ++i) {
                        if (p[i] == 'P' && p[i + 1] == 'K' && p[i + 2] == 0x05 && p[i + 3] == 0x06) {
                            ok = true;
                            break;
                        }
                    }
                }
            } else if (isPdf && n >= 8) {
                if (std::memcmp(p, "%PDF-", 5) == 0) {
                    const size_t tail = n > 16 ? n - 16 : 0;
                    for (size_t i = tail; i + 5 <= n; ++i) {
                        if (p[i] == '%' && p[i + 1] == '%' && p[i + 2] == 'E' &&
                            p[i + 3] == 'O' && p[i + 4] == 'F') {
                            ok = true;
                            break;
                        }
                    }
                }
            }
            if (!ok) return;
            ++hits;
            foundStart = startSec;
        };
        // Binary search sorted unallocWalk to visit only ranges overlapping [minSec, maxSec).
        auto it = std::lower_bound(
            unallocWalk.begin(), unallocWalk.end(), minSec,
            [](const SectorRange& r, uint64_t target) { return r.start + r.count <= target; });
        for (; it != unallocWalk.end(); ++it) {
            const auto& r = *it;
            if (r.start >= maxSec) break;
            if (recSectors == 0 || r.count < recSectors) continue;
            uint64_t s = std::max<uint64_t>(r.start, minSec);
            if (s % recSectors) s += recSectors - (s % recSectors);
            const uint64_t end = std::min<uint64_t>(r.start + r.count, maxSec);
            for (; s + recSectors <= end; s += recSectors) {
                if (isRunning && !(*isRunning)) break;
                consider(s);
                if (hits > 1) break;
            }
            if (hits > 1) break;
        }
        if (hits != 1 || foundStart == UINT64_MAX) return;
        FileRecord fr{};
        fr.id = i30Id++;
        fr.parentId = static_cast<int64_t>(h.parentMft);
        fr.mftRef = persistMftRef(h.childMft);
        fr.name = h.name;
        fr.path = mftIndex.rebuildPath(h.childMft, h.name, h.parentMft);
        fr.status = 0;
        fr.source = "ntfs_i30_carve";
        fr.confidence = 70;
        fr.category = categoryForName(h.name);
        fr.sizeBytes = h.realSize;
        fr.startSector = foundStart;
        fr.endSector = foundStart + needSectors;
        fr.runs.push_back({foundStart, needSectors});
        callback(fr);
    };

    auto flushUnallocBatch = [&]() {
        for (const auto& h : unallocI30Hints) {
            if (isRunning && !(*isRunning)) break;
            if (emitI30Hint(h, "ntfs_i30_unalloc")) tryI30CarveBind(h);
        }
        unallocI30Hints.clear();
    };

    if (recSectors != 0) {
        // Stream ALL unallocated ranges in bounded 1 MiB sequential windows (no 64 MiB cap),
        // wiring every discovered INDX entry into mftIndex and flushing hints in bounded batches.
        const uint32_t batchRecs = std::max<uint32_t>(1u, (1024u * 1024u) / recBytes);
        std::vector<uint8_t> batchBuf(static_cast<size_t>(batchRecs) * recBytes);
        constexpr size_t kMaxBufferedHints = 16384u;

        uint64_t volBytes = partitionSizeBytes;
        if (volBytes == 0 && scanEndSector > volumeStartSector)
            volBytes = (scanEndSector - volumeStartSector) * sectorSize;
        auto unallocRanges = buildUnallocatedRanges(reader, VolumeFsKind::Ntfs,
                                                    partitionOffsetBytes, volBytes);
        if (!unallocRanges.empty()) {
            unallocWalk = std::move(unallocRanges);
            std::sort(unallocWalk.begin(), unallocWalk.end(),
                      [](const SectorRange& a, const SectorRange& b) { return a.start < b.start; });
        } else {
            uint64_t volSectors = scanEndSector > volumeStartSector
                ? scanEndSector - volumeStartSector : 0;
            if (volSectors > 0) unallocWalk.push_back({volumeStartSector, volSectors});
        }

        auto walkRange = [&](uint64_t start, uint64_t count) {
            if (recSectors == 0 || count < recSectors) return;
            uint64_t s = start;
            if (s % recSectors) s += recSectors - (s % recSectors);
            const uint64_t end = start + count;
            while (s + recSectors <= end) {
                if (isRunning && !(*isRunning)) break;
                const uint64_t availRecs = (end - s) / recSectors;
                const uint32_t nRecs = static_cast<uint32_t>(
                    std::min<uint64_t>(static_cast<uint64_t>(batchRecs), availRecs));
                const uint32_t wantBytes = nRecs * recBytes;
                const auto res = reader.readSectors(s * sectorSize, wantBytes, batchBuf.data());
                if (!readComplete(res, wantBytes)) {
                    i30Unread = true;
                    for (uint32_t k = 0; k < nRecs; ++k) {
                        if (isRunning && !(*isRunning)) break;
                        const uint64_t sec = s + static_cast<uint64_t>(k) * recSectors;
                        if (ownedI30.contains(sec)) continue;
                        if (!readComplete(reader.readSectors(sec * sectorSize, recBytes, batchBuf.data()), recBytes)) {
                            i30Unread = true;
                            continue;
                        }
                        if (std::memcmp(batchBuf.data(), "INDX", 4) != 0) continue;
                        auto hints = ntfs::parseIndxRecord(batchBuf.data(), recBytes, sectorSize);
                        for (auto& h : hints) {
                            h.indxStartSector = sec;
                            mftIndex.putIndxHint(h.childMft, h.parentMft, h.name);
                            unallocI30Hints.push_back(std::move(h));
                        }
                    }
                } else {
                    for (uint32_t k = 0; k < nRecs; ++k) {
                        const uint64_t sec = s + static_cast<uint64_t>(k) * recSectors;
                        if (ownedI30.contains(sec)) continue;
                        uint8_t* recPtr = batchBuf.data() + static_cast<size_t>(k) * recBytes;
                        if (std::memcmp(recPtr, "INDX", 4) != 0) continue;
                        auto hints = ntfs::parseIndxRecord(recPtr, recBytes, sectorSize);
                        for (auto& h : hints) {
                            h.indxStartSector = sec;
                            mftIndex.putIndxHint(h.childMft, h.parentMft, h.name);
                            unallocI30Hints.push_back(std::move(h));
                        }
                    }
                }
                if (unallocI30Hints.size() >= kMaxBufferedHints) {
                    flushUnallocBatch();
                }
                s += static_cast<uint64_t>(nRecs) * recSectors;
            }
        };

        for (const auto& r : unallocWalk) {
            if (isRunning && !(*isRunning)) break;
            walkRange(r.start, r.count);
        }
    }

    for (const auto& h : i30Hints) emitI30Hint(h, "ntfs_i30");
    flushUnallocBatch();

    if (i30Unread) {
        FileRecord fr{};
        fr.id = -1;
        fr.name = "Ntfs_I30Unread";
        fr.path = "/ntfs-i30-unread/";
        fr.status = 0;
        fr.confidence = 20;
        fr.category = "System";
        fr.source = "ntfs_i30_unread";
        callback(fr);
    }

    // ---- USN journal pass ----
    // Read the captured $UsnJrnl:$J runs and parse every v2/v3 record into a
    // timeline event (source="usn_journal"). The reason flags travel in
    // fr.status-encoded form: the store decodes CREATE/DELETE/RENAME for the
    // timeline UI. Records are validated structurally by parseUsnRecord, so
    // slack garbage at the tail of the journal is skipped rather than
    // poisoning the timeline.
    for (const auto& run : usnJournalRuns) {
        if (isRunning && !(*isRunning)) break;
        if (run.startSector == UINT64_MAX) continue; // sparse run

        const uint32_t kUsnChunk = 1u << 20; // 1 MiB
        std::vector<uint8_t> buf(kUsnChunk);
        uint64_t runBytes = static_cast<uint64_t>(run.sectorCount) * sectorSize;
        uint64_t pos = 0;

        while (pos < runBytes) {
            if (isRunning && !(*isRunning)) break;
            uint32_t take = static_cast<uint32_t>(std::min<uint64_t>(kUsnChunk, runBytes - pos));
            uint32_t walk = readUsnChunk(run.startSector * sectorSize + pos, take, buf.data());
            if (walk == 0) {
                pos += take;
                continue;
            }

            size_t off = 0;
            while (off + 64 <= walk) {
                ntfs::UsnRecord usn;
                if (!ntfs::parseUsnRecord(buf.data() + off, walk - off, usn)) {
                    // Records are 8-byte aligned; step forward on a bad slot.
                    off += 8;
                    continue;
                }
                uint32_t recLen = static_cast<uint32_t>(buf[off]) |
                                  (static_cast<uint32_t>(buf[off + 1]) << 8) |
                                  (static_cast<uint32_t>(buf[off + 2]) << 16) |
                                  (static_cast<uint32_t>(buf[off + 3]) << 24);
                if (recLen < 64 || recLen > walk - off) break; // paranoia: parser guarantees >= 60

                FileRecord fr;
                fr.id = -1;                       // not a scannable file
                fr.parentId = static_cast<int64_t>(usn.fileReference & 0x0000FFFFFFFFFFFFULL);
                fr.mftRef = persistMftRef(static_cast<uint64_t>(fr.parentId));
                fr.name = usn.name;
                fr.extension = "";
                fr.path = "usn";                  // timeline marker
                fr.sizeBytes = 0;
                fr.startSector = (run.startSector * sectorSize + pos + off) / sectorSize;
                fr.endSector = fr.startSector;
                fr.status = static_cast<int>(usn.reasonFlags); // reason bits
                fr.confidence = 90;
                fr.category = "Timeline";
                fr.source = "usn_journal";
                fr.createdAt = usn.timestamp;
                fr.modifiedAt = usn.timestamp;
                callback(fr);

                off += recLen;
            }
            pos += take;
        }
    }

    if (mftUnread) emitMftUnread();
    if (usnUnread) {
        FileRecord fr{};
        fr.id = -1;
        fr.name = "Ntfs_UsnUnread";
        fr.path = kUsnUnreadPath;
        fr.status = 0;
        fr.confidence = 20;
        fr.category = "System";
        fr.source = kUsnUnreadSource;
        callback(fr);
    }

    return true;
}

} // namespace byteback
