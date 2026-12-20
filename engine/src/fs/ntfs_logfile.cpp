#include "fs/ntfs_logfile.h"
#include "fs/ntfs_util.h"
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>

namespace byteback {

namespace {

// Real Windows NTFS LFS operation codes (NTFS_LOG_OPERATION).
constexpr uint16_t kOpInitializeFileRecordSegment = 0x02;
constexpr uint16_t kOpWriteEndOfFileRecordSegment = 0x04;
constexpr uint16_t kOpCreateAttribute             = 0x05;
constexpr uint16_t kOpDeleteAttribute             = 0x06;
constexpr uint16_t kOpUpdateResidentValue         = 0x07;
constexpr uint16_t kOpAddIndexEntryRoot           = 0x0C;
constexpr uint16_t kOpDeleteIndexEntryRoot        = 0x0D;
constexpr uint16_t kOpAddIndexEntryAllocation     = 0x0E;
constexpr uint16_t kOpDeleteIndexEntryAllocation  = 0x0F;
constexpr uint16_t kOpWriteEndOfIndexBuffer       = 0x10;

// LFS_RECORD_HEADER::RecordType values.
constexpr uint32_t kLfsRecordTypeClientRecord  = 1;
constexpr uint32_t kLfsRecordTypeClientRestart = 2;

// LFS_RECORD_PAGE_HEADER::Flags bit 0 = a log record ends on this page.
constexpr uint32_t kLfsPageFlagRecordEnd = 0x00000001u;

// LFS_RECORD_HEADER::Flags bit 0 = record spans multiple RCRD pages.
constexpr uint16_t kLfsRecordFlagMultiPage = 0x0001u;

constexpr size_t kLfsRestartPageHeaderSize = 40;
constexpr size_t kLfsRecordPageHeaderSize  = 40;
constexpr size_t kLfsRecordHeaderSize      = 48;
constexpr size_t kNtfsLogRecordHeaderSize  = 40;
constexpr uint32_t kMaxClientDataLength    = 65536u;
constexpr uint32_t kDefaultLfsPageSize     = 4096u;
constexpr uint32_t kStreamWindowBytes      = 1024u * 1024u; // 1 MiB bounded streaming window
constexpr uint64_t kMaxLogFileScanBytes    = 256ull * 1024ull * 1024ull;

size_t align8(size_t v) {
    return (v + 7u) & ~static_cast<size_t>(7u);
}

bool isPowerOfTwo(uint32_t v) {
    return v != 0 && (v & (v - 1u)) == 0;
}

bool isValidLogFilename(const std::string& name) {
    if (name.empty() || name.size() > 255) return false;
    if (name == "." || name == "..") return false;
    if (name[0] == '$') return false; // skip NTFS metafiles ($MFT, $LogFile, etc.)
    for (unsigned char c : name) {
        if (c < 0x20u) return false;
        if (c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|') {
            return false;
        }
    }
    return true;
}

bool parseFileNameValue(const uint8_t* fn, size_t fnLen, std::string& nameOut,
                        uint64_t* parentOut = nullptr) {
    // NTFS $FILE_NAME structure:
    //   +0  parentDirectory (u64)
    //   +8  creationTime (u64)
    //   +16 changeTime (u64)
    //   +24 mftChangeTime (u64)
    //   +32 accessTime (u64)
    //   +40 allocatedSize (u64)
    //   +48 realSize (u64)
    //   +56 flags (u32)
    //   +60 reparseValue (u32)
    //   +64 nameLength (u8, in UTF-16 code units)
    //   +65 nameType (u8: 0=POSIX, 1=Win32, 2=DOS, 3=Win32&DOS)
    //   +66 name[nameLength] (UTF-16LE)
    if (!fn || fnLen < 68) return false;
    const uint8_t nameLen = fn[64];
    const uint8_t nameType = fn[65];
    if (nameLen == 0 || nameType > 3u) return false;
    if (static_cast<size_t>(66u) + static_cast<size_t>(nameLen) * 2u > fnLen) return false;

    const auto* units = reinterpret_cast<const uint16_t*>(fn + 66);
    for (size_t i = 0; i < nameLen; ++i) {
        const uint16_t ch = static_cast<uint16_t>(fn[66 + i * 2]) |
                            (static_cast<uint16_t>(fn[66 + i * 2 + 1]) << 8);
        if (ch == 0 || ch < 0x20u || ch == 0xFFFDu) return false;
    }
    std::string decoded = ntfs::utf16leToUtf8(units, nameLen);
    if (!isValidLogFilename(decoded)) return false;
    if (parentOut) *parentOut = ntfs::u64le(fn) & 0x0000FFFFFFFFFFFFULL;
    nameOut = std::move(decoded);
    return true;
}

void emitFilenameHint(const std::string& name, int confidence,
                      FileSystemParser::FileRecordCallback& callback,
                      std::unordered_set<std::string>& seen,
                      NtfsLogHintCollector* collector,
                      uint64_t mftRef) {
    if (!isValidLogFilename(name)) return;
    if (collector) {
        collector->add(name, mftRef);
        seen.insert(name);
        return;
    }
    if (!seen.insert(name).second) return;

    FileRecord fr;
    fr.id = -1;
    fr.name = name;
    fr.path = "/$LogFile";
    fr.sizeBytes = 0;
    fr.status = 3;
    fr.confidence = confidence;
    fr.category = "Document";
    fr.source = "ntfs_logfile";
    if (mftRef != UINT64_MAX && mftRef <= static_cast<uint64_t>(INT64_MAX)) {
        fr.mftRef = static_cast<int64_t>(mftRef);
    }
    callback(fr);
}

void extractIndexEntryHints(const uint8_t* data, size_t len, int confidence,
                            FileSystemParser::FileRecordCallback& callback,
                            std::unordered_set<std::string>& seen,
                            NtfsLogHintCollector* collector) {
    size_t pos = 0;
    while (pos + 16 <= len) {
        const uint8_t* e = data + pos;
        const uint16_t entryLen = ntfs::u16le(e + 8);
        const uint16_t keyLen = ntfs::u16le(e + 10);
        const uint16_t eFlags = ntfs::u16le(e + 12);
        if (eFlags & 0x02u) break; // INDEX_ENTRY_END
        if (entryLen < 16 || pos + entryLen > len) break;
        if (keyLen >= 68 && static_cast<size_t>(16u) + keyLen <= entryLen) {
            std::string name;
            if (parseFileNameValue(e + 16, keyLen, name)) {
                const uint64_t ref = ntfs::u64le(e) & 0x0000FFFFFFFFFFFFULL;
                const uint64_t mftRef = (ref > 0 && ref < 0x0000FFFFFFFFFFFFULL) ? ref : UINT64_MAX;
                emitFilenameHint(name, confidence, callback, seen, collector, mftRef);
            }
        }
        pos += entryLen;
    }
}

void extractAttrStreamHints(const uint8_t* data, size_t len, uint64_t mftRef, int confidence,
                            FileSystemParser::FileRecordCallback& callback,
                            std::unordered_set<std::string>& seen,
                            NtfsLogHintCollector* collector) {
    size_t pos = 0;
    while (pos + 24 <= len) {
        const uint32_t attrType = ntfs::u32le(data + pos);
        const uint32_t attrLen = ntfs::u32le(data + pos + 4);
        if (attrType == ntfs::ATTR_END_MARKER || attrLen < 24 || pos + attrLen > len) break;
        const uint8_t nonRes = data[pos + 8];
        if (attrType == ntfs::ATTR_FILE_NAME && nonRes == 0) {
            const uint32_t valLen = ntfs::u32le(data + pos + 16);
            const uint16_t valOff = ntfs::u16le(data + pos + 20);
            if (valOff >= 24 && valLen >= 68 &&
                static_cast<size_t>(valOff) + valLen <= attrLen) {
                std::string name;
                if (parseFileNameValue(data + pos + valOff, valLen, name)) {
                    emitFilenameHint(name, confidence, callback, seen, collector, mftRef);
                }
            }
        }
        pos += attrLen;
    }
}

void extractLogOpPayload(uint16_t op, const uint8_t* payload, size_t payloadLen,
                         uint64_t mftRefFromVcn, uint16_t attrOffset, int confidence,
                         FileSystemParser::FileRecordCallback& callback,
                         std::unordered_set<std::string>& seen,
                         NtfsLogHintCollector* collector) {
    if (!payload || payloadLen == 0) return;

    switch (op) {
        case kOpAddIndexEntryRoot:
        case kOpDeleteIndexEntryRoot:
        case kOpAddIndexEntryAllocation:
        case kOpDeleteIndexEntryAllocation:
        case kOpWriteEndOfIndexBuffer:
            extractIndexEntryHints(payload, payloadLen, confidence, callback, seen, collector);
            break;

        case kOpCreateAttribute:
        case kOpDeleteAttribute:
        case kOpWriteEndOfFileRecordSegment:
            extractAttrStreamHints(payload, payloadLen, mftRefFromVcn, confidence,
                                   callback, seen, collector);
            break;

        case kOpInitializeFileRecordSegment: {
            if (payloadLen >= 0x38 && std::memcmp(payload, "FILE", 4) == 0) {
                uint64_t ref = mftRefFromVcn;
                const uint16_t usaOff = ntfs::u16le(payload + 4);
                if (usaOff >= 0x30 && payloadLen >= 0x30) {
                    const uint32_t hdrRecNo = ntfs::u32le(payload + 0x2C);
                    if (hdrRecNo > 0) ref = hdrRecNo;
                }
                const uint16_t firstAttr = ntfs::u16le(payload + 0x14);
                if (firstAttr >= 0x30 && firstAttr < payloadLen) {
                    extractAttrStreamHints(payload + firstAttr, payloadLen - firstAttr,
                                           ref, confidence, callback, seen, collector);
                }
            }
            break;
        }

        case kOpUpdateResidentValue: {
            if (attrOffset == 0 && payloadLen >= 68) {
                std::string name;
                uint64_t parent = 0;
                if (parseFileNameValue(payload, payloadLen, name, &parent) && parent > 0) {
                    emitFilenameHint(name, confidence, callback, seen, collector, mftRefFromVcn);
                }
            }
            break;
        }

        default:
            break;
    }
}

void processNtfsClientRecord(const uint8_t* clientData, size_t clientLen,
                             uint64_t clusterBytes, uint32_t mftRecordBytes,
                             FileSystemParser::FileRecordCallback& callback,
                             std::unordered_set<std::string>& seen,
                             NtfsLogHintCollector* collector) {
    // Real 40-byte NTFS_LOG_RECORD_HEADER:
    //   +0x00 u16 RedoOperation
    //   +0x02 u16 UndoOperation
    //   +0x04 u16 RedoOffset
    //   +0x06 u16 RedoLength
    //   +0x08 u16 UndoOffset
    //   +0x0A u16 UndoLength
    //   +0x0C u16 TargetAttribute
    //   +0x0E u16 LcnsToFollow
    //   +0x10 u16 RecordOffset
    //   +0x12 u16 AttributeOffset
    //   +0x14 u16 MftClusterIndex (ClusterBlockOffset in 512B blocks within TargetVcn)
    //   +0x16 u16 Reserved
    //   +0x18 u64 TargetVcn
    //   +0x20 u64 TargetLcn (first LCN in LcnsForPage)
    if (!clientData || clientLen < kNtfsLogRecordHeaderSize) return;

    const uint16_t redoOp = ntfs::u16le(clientData + 0x00);
    const uint16_t undoOp = ntfs::u16le(clientData + 0x02);
    const uint16_t redoOff = ntfs::u16le(clientData + 0x04);
    const uint16_t redoLen = ntfs::u16le(clientData + 0x06);
    const uint16_t undoOff = ntfs::u16le(clientData + 0x08);
    const uint16_t undoLen = ntfs::u16le(clientData + 0x0A);
    const uint16_t attrOff = ntfs::u16le(clientData + 0x12);
    const uint16_t mftClusterIdx = ntfs::u16le(clientData + 0x14);
    const uint64_t targetVcn = ntfs::u64le(clientData + 0x18);

    // Compute real MFT record number from TargetVcn + MftClusterIndex:
    //   MftByteOffset = TargetVcn * clusterBytes + MftClusterIndex * 512
    //   mftRef        = MftByteOffset / mftRecordBytes
    uint64_t mftRefFromVcn = UINT64_MAX;
    if (clusterBytes > 0 && mftRecordBytes >= 512 &&
        static_cast<uint64_t>(mftClusterIdx) * 512ull < clusterBytes) {
        if (targetVcn <= (UINT64_MAX - static_cast<uint64_t>(mftClusterIdx) * 512ull) / clusterBytes) {
            const uint64_t byteOff = targetVcn * clusterBytes +
                                     static_cast<uint64_t>(mftClusterIdx) * 512ull;
            const uint64_t ref = byteOff / mftRecordBytes;
            if (ref > 0 && ref < 0x0000FFFFFFFFFFFFULL) {
                mftRefFromVcn = ref;
            }
        }
    }

    // Parse Redo payload (if present and in bounds).
    if (redoLen > 0 && redoOff >= 0x20 &&
        static_cast<size_t>(redoOff) + redoLen <= clientLen) {
        extractLogOpPayload(redoOp, clientData + redoOff, redoLen,
                            mftRefFromVcn, attrOff, 68, callback, seen, collector);
    }

    // Parse Undo payload (if present and in bounds — carries deleted $FILE_NAME / INDX entries).
    if (undoLen > 0 && undoOff >= 0x20 &&
        static_cast<size_t>(undoOff) + undoLen <= clientLen) {
        extractLogOpPayload(undoOp, clientData + undoOff, undoLen,
                            mftRefFromVcn, attrOff, 64, callback, seen, collector);
    }
}

struct PendingMultiPageRecord {
    bool active = false;
    uint32_t recordType = 0;
    uint32_t expectedLen = 0;
    std::vector<uint8_t> data;

    void reset() {
        active = false;
        recordType = 0;
        expectedLen = 0;
        data.clear();
    }
};

void processRcrdPage(uint8_t* page, size_t pageSize, uint16_t defaultDataOffset,
                     uint64_t clusterBytes, uint32_t mftRecordBytes,
                     PendingMultiPageRecord& pending,
                     FileSystemParser::FileRecordCallback& callback,
                     std::unordered_set<std::string>& seen,
                     std::atomic<bool>* isRunning,
                     NtfsLogHintCollector* collector) {
    if (!page || pageSize < 512 || (pageSize % 512) != 0) return;
    if (std::memcmp(page, "RCRD", 4) != 0) {
        pending.reset();
        return;
    }

    // Real 40-byte LFS_RECORD_PAGE_HEADER:
    //   +0x00 char[4]  "RCRD"
    //   +0x04 u16      UsaOffset (typically 0x28 = 40)
    //   +0x06 u16      UsaCount (pageSize / 512 + 1)
    //   +0x08 u64      LastLsnOrFileOffset
    //   +0x10 u32      Flags (bit 0 = LOG_PAGE_LOG_RECORD_END)
    //   +0x14 u16      PageCount
    //   +0x16 u16      PagePosition
    //   +0x18 u16      NextRecordOffset
    //   +0x1A u16      WordAlign
    //   +0x1C u32      DWordAlign
    //   +0x20 u64      LastEndLsn
    //   +0x28 u16[]    USA array
    const uint16_t usaOffset = ntfs::u16le(page + 4);
    const uint16_t usaCount = ntfs::u16le(page + 6);
    if (usaOffset < kLfsRecordPageHeaderSize || usaCount < 2) {
        pending.reset();
        return;
    }
    if (!ntfs::applyUsaFixup(page, pageSize, 512, usaOffset, usaCount)) {
        // Corrupt or torn RCRD page: reject cleanly.
        pending.reset();
        return;
    }

    const size_t usaEndAligned = align8(static_cast<size_t>(usaOffset) +
                                        static_cast<size_t>(usaCount) * 2u);
    const size_t dataStart = std::max<size_t>(usaEndAligned, defaultDataOffset);
    if (dataStart >= pageSize) {
        pending.reset();
        return;
    }

    const uint64_t lastLsn = ntfs::u64le(page + 0x08);
    const uint32_t pageFlags = ntfs::u32le(page + 0x10);
    const uint16_t nextRecOff = ntfs::u16le(page + 0x18);
    const uint64_t lastEndLsn = ntfs::u64le(page + 0x20);

    size_t pos = dataStart;

    // If a multi-page record from the previous RCRD page is in progress, consume its continuation.
    if (pending.active) {
        const size_t need = pending.expectedLen - pending.data.size();
        const size_t avail = pageSize - pos;
        const size_t take = std::min<size_t>(need, avail);
        pending.data.insert(pending.data.end(), page + pos, page + pos + take);
        if (pending.data.size() >= pending.expectedLen) {
            if (pending.recordType == kLfsRecordTypeClientRecord) {
                processNtfsClientRecord(pending.data.data(), pending.data.size(),
                                        clusterBytes, mftRecordBytes,
                                        callback, seen, collector);
            }
            pos = align8(pos + take);
            pending.reset();
        } else {
            // Still needs more pages; entire page was consumed.
            return;
        }
    }

    const bool hasValidNextRec = ((pageFlags & kLfsPageFlagRecordEnd) != 0) &&
                                 (nextRecOff >= dataStart && nextRecOff <= pageSize);

    while (pos + kLfsRecordHeaderSize <= pageSize) {
        if (isRunning && !(*isRunning)) break;

        // Real 48-byte LFS_RECORD_HEADER:
        //   +0x00 u64 ThisLsn
        //   +0x08 u64 ClientPreviousLsn
        //   +0x10 u64 ClientUndoNextLsn
        //   +0x18 u32 ClientDataLength
        //   +0x1C u32 ClientId
        //   +0x20 u32 RecordType (1 = LfsClientRecord, 2 = LfsClientRestart)
        //   +0x24 u32 TransactionId
        //   +0x28 u16 Flags (0x0001 = MultiPage)
        const uint8_t* rec = page + pos;
        const uint64_t thisLsn = ntfs::u64le(rec + 0x00);
        const uint32_t clientDataLen = ntfs::u32le(rec + 0x18);
        const uint32_t recordType = ntfs::u32le(rec + 0x20);
        const uint16_t recFlags = ntfs::u16le(rec + 0x28);

        if (thisLsn == 0 || clientDataLen == 0 || clientDataLen > kMaxClientDataLength) break;
        if (recordType != kLfsRecordTypeClientRecord &&
            recordType != kLfsRecordTypeClientRestart) {
            break;
        }

        const size_t payloadStart = pos + kLfsRecordHeaderSize;
        if (payloadStart + clientDataLen <= pageSize) {
            // Complete single-page record.
            if (hasValidNextRec && pos >= nextRecOff) {
                // Past the end of live records on this page (unused/wraparound tail).
                break;
            }
            if (recordType == kLfsRecordTypeClientRecord) {
                processNtfsClientRecord(page + payloadStart, clientDataLen,
                                        clusterBytes, mftRecordBytes,
                                        callback, seen, collector);
            }
            pos = align8(payloadStart + clientDataLen);
            if (hasValidNextRec && pos >= nextRecOff && lastLsn == lastEndLsn) {
                break;
            }
        } else {
            // Record extends beyond this RCRD page onto the next page.
            if ((recFlags & kLfsRecordFlagMultiPage) != 0 ||
                (hasValidNextRec && pos == nextRecOff && lastLsn != lastEndLsn)) {
                pending.active = true;
                pending.recordType = recordType;
                pending.expectedLen = clientDataLen;
                pending.data.assign(page + payloadStart, page + pageSize);
            }
            break;
        }
    }
}

bool decodeLogDataRuns(const uint8_t* rec, size_t limit, size_t pos,
                       uint64_t volumeStartSector, uint32_t readerSpc,
                       std::vector<FileRecord::DataRun>& outRuns) {
    int64_t previousLcn = 0;
    while (pos < limit) {
        const uint8_t headerByte = rec[pos];
        if (headerByte == 0x00) break;
        const uint8_t lenSize = headerByte & 0x0Fu;
        const uint8_t offSize = (headerByte >> 4) & 0x0Fu;
        ++pos;
        if (lenSize == 0 || lenSize > 8 || offSize > 8) return false;
        if (pos + lenSize + offSize > limit) return false;

        uint64_t clusterCount = 0;
        for (int j = 0; j < lenSize; ++j)
            clusterCount |= static_cast<uint64_t>(rec[pos + j]) << (j * 8);
        pos += lenSize;

        const bool sparse = (offSize == 0);
        if (!sparse) {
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

        if (readerSpc == 0 || clusterCount > UINT64_MAX / readerSpc) return false;
        FileRecord::DataRun run{};
        run.sectorCount = clusterCount * readerSpc;
        if (sparse) {
            run.startSector = UINT64_MAX;
        } else {
            const uint64_t uLcn = static_cast<uint64_t>(previousLcn);
            if (uLcn > UINT64_MAX / readerSpc) return false;
            const uint64_t relSec = uLcn * readerSpc;
            if (volumeStartSector > UINT64_MAX - relSec) return false;
            run.startSector = volumeStartSector + relSec;
        }
        outRuns.push_back(run);
    }
    return !outRuns.empty();
}

struct LogStreamSource {
    bool isResident = false;
    std::vector<uint8_t> resident;
    std::vector<FileRecord::DataRun> runs;
    uint64_t totalBytes = 0;
    uint32_t sectorSize = 512;

    // Sequential cursor state for bounded 1 MiB window reads.
    uint64_t logicalPos = 0;
    size_t runIdx = 0;
    uint64_t offsetInRun = 0;

    // Read up to `want` bytes from the stream into `dst`. Returns bytes produced.
    // Sets `*unreadOut = true` if any disk read was incomplete or failed.
    size_t readNext(DiskReader& reader, uint8_t* dst, size_t want, bool& unreadOut) {
        if (logicalPos >= totalBytes || want == 0) return 0;
        const size_t limit = static_cast<size_t>(
            std::min<uint64_t>(want, totalBytes - logicalPos));
        if (isResident) {
            const size_t avail = resident.size() > logicalPos
                ? static_cast<size_t>(std::min<uint64_t>(limit, resident.size() - logicalPos))
                : 0u;
            if (avail > 0) std::memcpy(dst, resident.data() + logicalPos, avail);
            logicalPos += avail;
            return avail;
        }

        size_t copied = 0;
        while (copied < limit && runIdx < runs.size()) {
            const auto& run = runs[runIdx];
            if (run.sectorCount > UINT64_MAX / sectorSize) {
                ++runIdx;
                offsetInRun = 0;
                continue;
            }
            const uint64_t runBytes = run.sectorCount * static_cast<uint64_t>(sectorSize);
            if (offsetInRun >= runBytes) {
                ++runIdx;
                offsetInRun = 0;
                continue;
            }
            const uint64_t take = std::min<uint64_t>(limit - copied, runBytes - offsetInRun);
            if (run.startSector == UINT64_MAX) {
                std::memset(dst + copied, 0, static_cast<size_t>(take));
            } else {
                const uint64_t byteOff = run.startSector * static_cast<uint64_t>(sectorSize) + offsetInRun;
                if (!readComplete(reader.readBytes(byteOff, static_cast<uint32_t>(take), dst + copied),
                                  static_cast<uint32_t>(take))) {
                    unreadOut = true;
                    std::memset(dst + copied, 0, static_cast<size_t>(take));
                }
            }
            copied += static_cast<size_t>(take);
            offsetInRun += take;
            logicalPos += take;
            if (offsetInRun >= runBytes) {
                ++runIdx;
                offsetInRun = 0;
            }
        }
        return copied;
    }
};

bool locateLogDataSource(const uint8_t* mftRec, uint32_t mftSize,
                         uint64_t volumeStartSector, uint32_t sectorSize, uint32_t readerSpc,
                         LogStreamSource& src, bool& foundUnnamed) {
    foundUnnamed = false;
    src = LogStreamSource{};
    src.sectorSize = sectorSize;
    if (!mftRec || mftSize < 64) return false;

    const uint16_t attrOff = ntfs::u16le(mftRec + 0x14);
    if (attrOff < 0x38 || attrOff >= mftSize) return false;

    for (uint32_t pos = attrOff; pos + 24 <= mftSize; ) {
        const uint32_t attrType = ntfs::u32le(mftRec + pos);
        const uint32_t attrLen = ntfs::u32le(mftRec + pos + 4);
        if (attrType == ntfs::ATTR_END_MARKER || attrLen < 24 || pos + attrLen > mftSize) break;
        const uint8_t nonRes = mftRec[pos + 8];
        const uint8_t nameLen = mftRec[pos + 9];

        if (attrType == ntfs::ATTR_DATA && nameLen == 0) {
            foundUnnamed = true;
            if (nonRes == 0) {
                const uint32_t vLen = ntfs::u32le(mftRec + pos + 16);
                const uint16_t vOff = ntfs::u16le(mftRec + pos + 20);
                if (vOff >= 24 && vLen > 0 && pos + vOff + vLen <= mftSize) {
                    const uint32_t take = static_cast<uint32_t>(
                        std::min<uint64_t>(vLen, kMaxLogFileScanBytes));
                    src.isResident = true;
                    src.resident.assign(mftRec + pos + vOff, mftRec + pos + vOff + take);
                    src.totalBytes = take;
                    return true;
                }
                return false;
            }
            if (pos + 64 <= mftSize) {
                const uint16_t runOffset = ntfs::u16le(mftRec + pos + 0x20);
                const uint64_t realSize = ntfs::u64le(mftRec + pos + 0x30);
                if (runOffset >= 0x40 && pos + runOffset < pos + attrLen) {
                    if (decodeLogDataRuns(mftRec, pos + attrLen, pos + runOffset,
                                          volumeStartSector, readerSpc, src.runs)) {
                        uint64_t span = 0;
                        for (const auto& r : src.runs) {
                            if (r.sectorCount > UINT64_MAX / sectorSize) continue;
                            const uint64_t rb = r.sectorCount * static_cast<uint64_t>(sectorSize);
                            span = (span > UINT64_MAX - rb) ? UINT64_MAX : (span + rb);
                        }
                        uint64_t limit = (realSize > 0) ? std::min<uint64_t>(realSize, span) : span;
                        src.totalBytes = std::min<uint64_t>(limit, kMaxLogFileScanBytes);
                        return src.totalBytes > 0;
                    }
                }
            }
            return false;
        }
        pos += attrLen;
    }
    return false;
}

} // namespace

bool parseLfsRestartPage(uint8_t* page, size_t pageLen, LfsRestartInfo& out) {
    out = LfsRestartInfo{};
    if (!page || pageLen < 512 || (pageLen % 512) != 0) return false;
    if (std::memcmp(page, "RSTR", 4) != 0 && std::memcmp(page, "CHKD", 4) != 0) return false;

    const uint16_t usaOffset = ntfs::u16le(page + 0x04);
    const uint16_t usaCount = ntfs::u16le(page + 0x06);
    if (usaOffset < 0x1E || usaCount < 2) return false;
    if (!ntfs::applyUsaFixup(page, pageLen, 512, usaOffset, usaCount)) return false;

    const uint64_t chkdskLsn = ntfs::u64le(page + 0x08);
    const uint32_t sysPageSize = ntfs::u32le(page + 0x10);
    const uint32_t logPageSize = ntfs::u32le(page + 0x14);
    const uint16_t restartOffset = ntfs::u16le(page + 0x18);
    const int16_t minorVer = static_cast<int16_t>(ntfs::u16le(page + 0x1A));
    const int16_t majorVer = static_cast<int16_t>(ntfs::u16le(page + 0x1C));

    if (logPageSize != 0 && (!isPowerOfTwo(logPageSize) || logPageSize < 512 || logPageSize > 65536)) {
        return false;
    }
    if (sysPageSize != 0 && (!isPowerOfTwo(sysPageSize) || sysPageSize < 512 || sysPageSize > 65536)) {
        return false;
    }
    if (restartOffset < kLfsRestartPageHeaderSize || restartOffset + 0x28u > pageLen) {
        return false;
    }

    const uint64_t currentLsn = ntfs::u64le(page + restartOffset + 0x00);
    const uint16_t dataOffset = ntfs::u16le(page + restartOffset + 0x26);
    const uint32_t effLogPage = logPageSize ? logPageSize : kDefaultLfsPageSize;

    out.valid = true;
    out.currentLsn = (currentLsn != 0) ? currentLsn : chkdskLsn;
    out.systemPageSize = sysPageSize ? sysPageSize : kDefaultLfsPageSize;
    out.logPageSize = effLogPage;
    out.logPageDataOffset = (dataOffset >= 0x40 && dataOffset < effLogPage) ? dataOffset : 0x40;
    out.majorVersion = majorVer;
    out.minorVersion = minorVer;
    return true;
}

std::string NtfsLogHintCollector::lowerKey(const std::string& name) {
    std::string out = name;
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

void NtfsLogHintCollector::add(const std::string& name, uint64_t mftRef) {
    if (name.size() < 2) return;
    auto key = lowerKey(name);
    auto it = byLowerName_.find(key);
    if (it == byLowerName_.end() || mftRef != UINT64_MAX) {
        byLowerName_[key] = NtfsLogHint{name, mftRef};
    }
    if (mftRef != UINT64_MAX) {
        byMftRef_[mftRef] = name;
    }
}

bool NtfsLogHintCollector::findByName(const std::string& name, uint64_t* mftRefOut) const {
    auto it = byLowerName_.find(lowerKey(name));
    if (it == byLowerName_.end()) return false;
    if (mftRefOut) *mftRefOut = it->second.mftRef;
    return true;
}

bool NtfsLogHintCollector::findByMftRef(uint64_t mftRef, std::string* nameOut) const {
    if (mftRef == UINT64_MAX) return false;
    auto it = byMftRef_.find(mftRef);
    if (it == byMftRef_.end()) return false;
    if (nameOut) *nameOut = it->second;
    return true;
}

void scanNtfsLogFileHints(DiskReader& reader, uint64_t partitionOffsetBytes,
                          FileSystemParser::FileRecordCallback callback,
                          std::atomic<bool>* isRunning,
                          NtfsLogHintCollector* collector) {
    if (!reader.isOpen() && !reader.hasRaidBackend()) return;
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    const uint64_t volumeStartSector = partitionOffsetBytes / sectorSize;

    auto emitUnread = [&]() {
        FileRecord fr;
        fr.id = -1;
        fr.name = "Ntfs_LogfileUnread";
        fr.path = kNtfsLogfileUnreadPath;
        fr.status = 0;
        fr.confidence = 20;
        fr.category = "System";
        fr.source = kNtfsLogfileUnreadSource;
        callback(fr);
    };

    std::vector<uint8_t> boot;
    uint32_t bps = sectorSize;
    uint32_t spc = 8;
    uint64_t mftLcn = 0;
    uint32_t mftSize = 1024;
    bool primaryUnread = false;
    if (!ntfs::loadNtfsBoot(reader, partitionOffsetBytes, 0, sectorSize, boot, bps,
                            spc, mftLcn, mftSize, &primaryUnread)) {
        if (primaryUnread) emitUnread();
        return;
    }
    if (boot.size() < 512 || boot[510] != 0x55 || boot[511] != 0xAA) return;
    if (mftSize < 1024 || mftLcn == 0) return;

    const uint64_t clusterBytes = static_cast<uint64_t>(bps) * spc;
    const uint32_t readerSpc = (clusterBytes >= sectorSize && (clusterBytes % sectorSize) == 0)
        ? static_cast<uint32_t>(clusterBytes / sectorSize)
        : spc;
    const uint64_t mftOffset = partitionOffsetBytes + mftLcn * clusterBytes;
    const uint64_t logRecordOffset = mftOffset + 2ull * mftSize;

    std::vector<uint8_t> mftRec(mftSize);
    if (!readComplete(reader.readBytes(logRecordOffset, mftSize, mftRec.data()), mftSize)) {
        emitUnread();
        return;
    }
    if (std::memcmp(mftRec.data(), "FILE", 4) != 0) return;
    if (mftSize >= 8) {
        ntfs::applyUsaFixup(mftRec.data(), mftSize, sectorSize,
                            ntfs::u16le(mftRec.data() + 4), ntfs::u16le(mftRec.data() + 6));
    }

    LogStreamSource stream;
    bool foundUnnamed = false;
    if (!locateLogDataSource(mftRec.data(), mftSize, volumeStartSector, sectorSize, readerSpc,
                             stream, foundUnnamed)) {
        if (foundUnnamed) {
            emitUnread();
        }
        return;
    }

    // Stream $LogFile in bounded 1 MiB windows (never allocating 256 MiB in one vector).
    std::vector<uint8_t> windowBuf(kStreamWindowBytes);
    std::vector<uint8_t> carry;
    bool unread = false;
    uint32_t logPageSize = kDefaultLfsPageSize;
    uint16_t logPageDataOffset = 0x40;
    bool haveRestart = false;
    uint64_t bestRestartLsn = 0;
    uint64_t pageIndex = 0;

    std::unordered_set<std::string> seen;
    PendingMultiPageRecord pending;

    while (stream.logicalPos < stream.totalBytes) {
        if (isRunning && !(*isRunning)) break;

        const size_t carryLen = carry.size();
        if (carryLen > 0) {
            std::memcpy(windowBuf.data(), carry.data(), carryLen);
            carry.clear();
        }
        const size_t room = kStreamWindowBytes - carryLen;
        const size_t got = stream.readNext(reader, windowBuf.data() + carryLen, room, unread);
        const size_t totalAvail = carryLen + got;
        if (totalAvail == 0) break;

        // On the very first window, inspect the first page for RSTR to discover logPageSize.
        if (pageIndex == 0 && totalAvail >= 512 &&
            (std::memcmp(windowBuf.data(), "RSTR", 4) == 0 ||
             std::memcmp(windowBuf.data(), "CHKD", 4) == 0)) {
            const uint32_t candLogSz = ntfs::u32le(windowBuf.data() + 0x14);
            if (isPowerOfTwo(candLogSz) && candLogSz >= 512 && candLogSz <= 65536) {
                logPageSize = candLogSz;
            }
        }

        size_t offset = 0;
        while (offset + logPageSize <= totalAvail) {
            if (isRunning && !(*isRunning)) break;
            uint8_t* page = windowBuf.data() + offset;

            if (pageIndex < 2 &&
                (std::memcmp(page, "RSTR", 4) == 0 || std::memcmp(page, "CHKD", 4) == 0)) {
                LfsRestartInfo rinfo;
                if (parseLfsRestartPage(page, logPageSize, rinfo)) {
                    if (!haveRestart || rinfo.currentLsn >= bestRestartLsn) {
                        haveRestart = true;
                        bestRestartLsn = rinfo.currentLsn;
                        logPageDataOffset = rinfo.logPageDataOffset;
                    }
                }
            } else if (std::memcmp(page, "RCRD", 4) == 0) {
                processRcrdPage(page, logPageSize, logPageDataOffset, clusterBytes, mftSize,
                                pending, callback, seen, isRunning, collector);
            } else {
                pending.reset();
            }

            offset += logPageSize;
            ++pageIndex;
        }

        if (offset < totalAvail) {
            carry.assign(windowBuf.data() + offset, windowBuf.data() + totalAvail);
        }
        if (got == 0) break;
    }

    if (haveRestart) {
        FileRecord fr;
        fr.id = -1;
        fr.name = "[NTFS] $LogFile restart LSN=" + std::to_string(bestRestartLsn);
        fr.path = "/$LogFile";
        fr.status = 1;
        fr.confidence = 90;
        fr.category = "System";
        fr.source = "ntfs_logfile_restart";
        callback(fr);
    }

    if (unread) emitUnread();
}

} // namespace byteback
