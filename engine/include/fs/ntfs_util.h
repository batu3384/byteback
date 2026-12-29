#pragma once

// NTFS parsing helpers shared between the MFT carving parser, the journal
// parsers (UsnJrnl / LogFile) and the index (INDX) walker. Centralising these
// keeps the byte-level details (USA fixup, FILETIME conversion, UTF-16LE ->
// UTF-8) consistent and unit-testable.

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>
#include "byteback_db.h"
#include "byteback_io.h"

namespace byteback {
namespace ntfs {

// Attribute type constants (NTFS $MFT attribute table).
constexpr uint32_t ATTR_STANDARD_INFORMATION = 0x10;
constexpr uint32_t ATTR_ATTRIBUTE_LIST       = 0x20;
constexpr uint32_t ATTR_FILE_NAME            = 0x30;
constexpr uint32_t ATTR_OBJECT_ID            = 0x40;
constexpr uint32_t ATTR_SECURITY_DESCRIPTOR  = 0x50;
constexpr uint32_t ATTR_VOLUME_NAME          = 0x60;
constexpr uint32_t ATTR_VOLUME_INFORMATION   = 0x70;
constexpr uint32_t ATTR_DATA                 = 0x80;
constexpr uint32_t ATTR_INDEX_ROOT           = 0x90;
constexpr uint32_t ATTR_INDEX_ALLOCATION     = 0xA0;
constexpr uint32_t ATTR_INDEX_BITMAP         = 0xB0;
constexpr uint32_t ATTR_REPARSE_POINT        = 0xC0;
constexpr uint32_t ATTR_EA_INFORMATION       = 0xD0;
constexpr uint32_t ATTR_EA                   = 0xE0;
constexpr uint32_t ATTR_LOGGED_UTILITY_STREAM= 0x100;
constexpr uint32_t ATTR_END_MARKER           = 0xFFFFFFFF;

// MFT record flags.
constexpr uint16_t RECORD_FLAG_IN_USE    = 0x01;
constexpr uint16_t RECORD_FLAG_DIRECTORY = 0x02;

// $FILE_NAME name-type flags.
constexpr uint8_t NAME_TYPE_POSIX     = 0x00;
constexpr uint8_t NAME_TYPE_LONG      = 0x01; // Win32 (long, mixed case)
constexpr uint8_t NAME_TYPE_SHORT     = 0x02; // DOS 8.3
constexpr uint8_t NAME_TYPE_LONG_SHORT = 0x03; // Both (valid long + short pair)

// FILETIME epoch is 1601-01-01, 11644473600 seconds before Unix epoch (1970).
constexpr uint64_t FILETIME_UNIX_EPOCH_OFFSET_100NS = 116444736000000000ULL;
constexpr uint64_t FILETIME_TICKS_PER_SECOND        = 10000000ULL;

// Convert a Windows FILETIME (uint64, 100ns ticks since 1601) to Unix epoch
// seconds. Returns 0 for empty/invalid/underflow values so callers can store
// "unknown" without branching on negative numbers. Resolution is intentionally
// seconds (the forensic store uses second-resolution timestamps); sub-second
// precision is dropped.
inline int64_t filetimeToUnix(uint64_t filetime) {
    if (filetime == 0 || filetime < FILETIME_UNIX_EPOCH_OFFSET_100NS) return 0;
    return static_cast<int64_t>((filetime - FILETIME_UNIX_EPOCH_OFFSET_100NS) /
                                FILETIME_TICKS_PER_SECOND);
}

// Decode a UTF-16LE code unit run into UTF-8. Surrogate pairs are handled so
// non-BMP characters (emoji, rare scripts) survive intact; malformed sequences
// are replaced with U+FFFD (replacement char) rather than truncating the name.
//
// This replaces the previous ASCII-only decoder that mangled every non-ASCII
// filename (Turkish ç/ğ/ş/ı, CJK, Cyrillic, etc.) into underscores.
inline std::string utf16leToUtf8(const uint16_t* units, size_t count) {
    if (!units || count == 0) return {};

    std::string out;
    out.reserve(count * 2); // most BMP text averages ~2 UTF-8 bytes/codepoint

    auto appendUtf8 = [&out](uint32_t cp) {
        if (cp <= 0x7F) {
            out += static_cast<char>(cp);
        } else if (cp <= 0x7FF) {
            out += static_cast<char>(0xC0 | (cp >> 6));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else if (cp <= 0xFFFF) {
            out += static_cast<char>(0xE0 | (cp >> 12));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | (cp >> 18));
            out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
    };

    const auto* rawBytes = reinterpret_cast<const uint8_t*>(units);
    auto readUnit = [rawBytes](size_t idx) -> uint16_t {
        uint16_t v = 0;
        std::memcpy(&v, rawBytes + idx * 2, sizeof(v));
        return v;
    };
    for (size_t i = 0; i < count; ++i) {
        uint16_t u = readUnit(i);
        if (u == 0) break; // NT name strings are NUL-terminated

        // High surrogate -> expect a low surrogate next.
        if (u >= 0xD800 && u <= 0xDBFF) {
            if (i + 1 < count) {
                uint16_t lo = readUnit(i + 1);
                if (lo >= 0xDC00 && lo <= 0xDFFF) {
                    uint32_t cp = 0x10000 +
                                  ((static_cast<uint32_t>(u) - 0xD800) << 10) +
                                  (static_cast<uint32_t>(lo) - 0xDC00);
                    appendUtf8(cp);
                    ++i;
                    continue;
                }
            }
            appendUtf8(0xFFFD); // dangling high surrogate
            continue;
        }
        // Unexpected low surrogate without preceding high.
        if (u >= 0xDC00 && u <= 0xDFFF) {
            appendUtf8(0xFFFD);
            continue;
        }
        appendUtf8(u);
    }
    return out;
}

// Apply the NTFS Update Sequence Array (USA) fixup to a sector-straddling
// record (FILE / INDX). Before flushing a record to disk, NTFS overwrites the
// last two bytes of each constituent sector with a running sequence number and
// stores the original bytes in the USA. Readers must restore those originals
// before parsing, otherwise attribute offsets that land on sector boundaries
// will read garbage.
//
// record:           pointer to the start of the record ("FILE"/"INDX" sig).
// recordSize:       total record length in bytes (typically 1024 or 4096).
// sectorSize:       physical sector size (512 or 4096).
// usaOffset:        offset to the USA from record start (from the record header).
// usaCount:         number of entries in the USA INCLUDING the 2-byte sequence
//                   number at usa[0] (i.e. equal to number_of_sectors + 1).
//
// Returns true if the fixup applied cleanly and the sequence number matched
// every sector's trailing bytes. Returns false on any mismatch — callers may
// still parse the record but should treat attribute reads crossing a sector
// boundary with suspicion.
inline bool applyUsaFixup(uint8_t* record, size_t recordSize, size_t sectorSize,
                          uint16_t usaOffset, uint16_t usaCount) {
    if (!record || recordSize == 0 || sectorSize == 0) return false;
    if (usaCount < 2) return false; // need seq + >=1 entry
    // NTFS USA (Update Sequence Array) stride is always 512 bytes by spec
    // (USA_SECTOR_SIZE), even on 4Kn (4096-byte) physical disks.
    constexpr size_t kUsaStride = 512;
    if (usaCount - 1 > recordSize / kUsaStride) return false;

    if (static_cast<size_t>(usaOffset) + sizeof(uint16_t) * usaCount > recordSize) return false;

    uint16_t seq = 0;
    std::memcpy(&seq, record + usaOffset, sizeof(seq));

    for (uint16_t i = 1; i < usaCount; ++i) {
        size_t sectorEnd = static_cast<size_t>(i) * kUsaStride - sizeof(uint16_t);
        if (sectorEnd + sizeof(uint16_t) > recordSize) return false;

        uint16_t tail = 0;
        std::memcpy(&tail, record + sectorEnd, sizeof(tail));
        if (tail != seq) {
            return false;
        }
        uint16_t saved = 0;
        std::memcpy(&saved, record + usaOffset + static_cast<size_t>(i) * sizeof(uint16_t), sizeof(saved));
        std::memcpy(record + sectorEnd, &saved, sizeof(saved));
    }
    return true;
}

// Decompress an LZNT1 stream (the algorithm NTFS uses for compressed files).
//
// LZNT1 is a chunked LZ77 variant. A stream is a sequence of chunks, each
// preceded by a 2-byte little-endian header:
//   - bit 15 set   -> the chunk is compressed; payload size = (header & 0x0FFF) + 1
//   - bit 15 clear -> literal chunk; copy (header & 0x0FFF) + 1 bytes verbatim
//   - header == 0  -> end-of-stream marker
//
// Inside a compressed chunk the payload is a sequence of (flag byte, 8 tokens).
// Flag bit clear = literal byte; bit set = 16-bit back-reference token. The
// split between length and displacement inside a token depends on how far into
// the chunk we have already decompressed: the displacement field grows (and the
// length field shrinks) as the output position advances past each power of two,
// starting at 16. This matches RtlDecompressBufferEx on Windows.
//
// Returns the number of bytes written to dst, or -1 on malformed input. Output
// is capped at dstCapacity; a partial decompression is still returned (not -1)
// as long as the stream was structurally valid — callers decide whether the
// truncated result is useful.
inline int lznt1Decompress(const uint8_t* src, size_t srcSize,
                            uint8_t* dst, size_t dstCapacity) {
    if (!src || !dst) return -1;
    size_t sp = 0, dp = 0;

    while (sp + 1 < srcSize) {
        uint16_t hdr = static_cast<uint16_t>(src[sp]) |
                       (static_cast<uint16_t>(src[sp + 1]) << 8);
        sp += 2;
        if (hdr == 0) break; // end-of-stream marker

        size_t chunkLen = (hdr & 0x0FFF) + 1;
        if (sp + chunkLen > srcSize) return -1; // truncated chunk

        if (!(hdr & 0x8000)) {
            // Uncompressed chunk: literal copy, capping writes to dstCapacity while
            // advancing dp by full chunkLen without underflowing (dstCapacity - dp).
            if (dp < dstCapacity) {
                size_t copy = std::min<size_t>(chunkLen, dstCapacity - dp);
                std::memmove(dst + dp, src + sp, copy);
            }
            dp += chunkLen;
            sp += chunkLen;
            continue;
        }

        // Compressed chunk.
        const size_t chunkEnd = sp + chunkLen;
        const size_t chunkBase = dp; // output position at chunk start

        while (sp < chunkEnd) {
            uint8_t flags = src[sp++];
            for (int bit = 0; bit < 8 && sp < chunkEnd; ++bit) {
                if (!(flags & (1u << bit))) {
                    // Literal byte.
                    if (dp < dstCapacity) dst[dp] = src[sp];
                    ++dp;
                    ++sp;
                    continue;
                }

                // Back-reference token (2 bytes LE).
                if (sp + 1 >= chunkEnd) return -1;
                uint16_t token = static_cast<uint16_t>(src[sp]) |
                                 (static_cast<uint16_t>(src[sp + 1]) << 8);
                sp += 2;

                // The displacement field width grows with output position, but
                // the boundary is computed from (pos - 1), per MS-XCA 2.5
                // ("iterator = uncompressed_data_block_offset - 1; while
                // iterator >= 0x10: shift++"). Halving pos itself instead of
                // pos - 1 yields one bit too many at exact power-of-two
                // positions (16, 512, 1024, 2048, ...) and rejects genuine
                // ntdll!RtlCompressBuffer streams.
                size_t posInChunk = dp - chunkBase;
                size_t iter = posInChunk > 0 ? posInChunk - 1 : 0;
                int dispBits = 4;
                while (iter >= 0x10) { ++dispBits; iter >>= 1; }
                // Guard: displacement field must fit in 16 bits with room for length.
                if (dispBits > 12) return -1;

                int lenBits = 16 - dispBits;
                size_t length = 3 + (token & ((1u << lenBits) - 1));
                size_t displacement = (token >> lenBits) + 1;

                if (displacement > dp - chunkBase) return -1; // would read before chunk start

                // Copy byte-by-byte (matches may overlap — LZ77 style).
                for (size_t k = 0; k < length; ++k) {
                    if (dp < dstCapacity) dst[dp] = dst[dp - displacement];
                    ++dp;
                }
            }
        }
    }
    return static_cast<int>(dp);
}

// Parsed USN (Update Sequence Number) journal record. These live in
// $Extend\$UsnJrnl:$J and record per-file change events (create, rename,
// delete, data extend, security change, ...). For forensic purposes they are
// a second source of truth about deleted files: even after the MFT entry is
// reused, the USN record that logged the deletion often survives in the
// journal's slack. We carve them structurally from raw sectors.
struct UsnRecord {
    uint64_t fileReference;      // MFT reference of the affected file
    uint64_t parentFileReference;
    uint64_t usn;                // monotonic journal sequence number
    int64_t  timestamp;          // Unix seconds (converted from FILETIME)
    uint32_t reasonFlags;        // bitmask of USN_REASON_* (what changed)
    uint32_t fileAttributes;     // FILE_ATTRIBUTE_* (directory, hidden, ...)
    std::string name;            // UTF-8 file name at the time of the event
};

// USN_REASON_* bit flags (subset). Presence of these in reasonFlags tells the
// forensic story: a CREATE followed later by a DELETE on the same MFT
// reference is a strong deleted-file signal.
constexpr uint32_t USN_REASON_FILE_CREATE          = 0x00000001;
constexpr uint32_t USN_REASON_FILE_DELETE          = 0x00000002;
constexpr uint32_t USN_REASON_DATA_OVERWRITE       = 0x00000004;
constexpr uint32_t USN_REASON_DATA_EXTEND          = 0x00000008;
constexpr uint32_t USN_REASON_DATA_TRUNCATION      = 0x00000010;
constexpr uint32_t USN_REASON_RENAME_OLD_NAME      = 0x00010000;
constexpr uint32_t USN_REASON_RENAME_NEW_NAME      = 0x00020000;

// Try to parse a USN v2/v3 record at the given byte offset within a buffer.
// Returns true and fills `out` on success; returns false if the bytes do not
// form a plausible record (bad version, impossible length, name out of bounds).
// `available` is the number of bytes from `data` to the buffer end — used for
// every bounds check so a malformed record cannot read past the buffer.
inline bool parseUsnRecord(const uint8_t* data, size_t available, UsnRecord& out) {
    if (!data || available < 60) return false; // minimum v2 record header

    uint32_t recordLength = static_cast<uint32_t>(data[0]) |
                            (static_cast<uint32_t>(data[1]) << 8) |
                            (static_cast<uint32_t>(data[2]) << 16) |
                            (static_cast<uint32_t>(data[3]) << 24);
    // recordLength includes padding to align the next record (typically to 8).
    if (recordLength < 60 || recordLength > 65536) return false;
    if (recordLength > available) return false; // truncated

    uint16_t majorVersion = static_cast<uint16_t>(data[4]) | (static_cast<uint16_t>(data[5]) << 8);
    if (majorVersion != 2 && majorVersion != 3) return false;
    const size_t minHeader = (majorVersion == 3) ? 76u : 60u;
    if (recordLength < minHeader || available < minHeader) return false;

    auto readU64 = [&](size_t off) -> uint64_t {
        return static_cast<uint64_t>(data[off]) |
               (static_cast<uint64_t>(data[off + 1]) << 8) |
               (static_cast<uint64_t>(data[off + 2]) << 16) |
               (static_cast<uint64_t>(data[off + 3]) << 24) |
               (static_cast<uint64_t>(data[off + 4]) << 32) |
               (static_cast<uint64_t>(data[off + 5]) << 40) |
               (static_cast<uint64_t>(data[off + 6]) << 48) |
               (static_cast<uint64_t>(data[off + 7]) << 56);
    };
    auto readU32 = [&](size_t off) -> uint32_t {
        return static_cast<uint32_t>(data[off]) |
               (static_cast<uint32_t>(data[off + 1]) << 8) |
               (static_cast<uint32_t>(data[off + 2]) << 16) |
               (static_cast<uint32_t>(data[off + 3]) << 24);
    };
    auto readU16 = [&](size_t off) -> uint16_t {
        return static_cast<uint16_t>(data[off]) | (static_cast<uint16_t>(data[off + 1]) << 8);
    };

    uint16_t nameLen = 0;
    uint16_t nameOff = 0;
    if (majorVersion == 3) {
        // USN_RECORD_V3: 128-bit file refs (low 64 bits carry NTFS MFT ref).
        out.fileReference = readU64(8);
        out.parentFileReference = readU64(24);
        out.usn = readU64(40);
        out.timestamp = filetimeToUnix(readU64(48));
        out.reasonFlags = readU32(56);
        out.fileAttributes = readU32(68);
        nameLen = readU16(72);
        nameOff = readU16(74);
    } else {
        // USN_RECORD_V2: 64-bit file refs.
        out.fileReference = readU64(8);
        out.parentFileReference = readU64(16);
        out.usn = readU64(24);
        out.timestamp = filetimeToUnix(readU64(32));
        out.reasonFlags = readU32(40);
        out.fileAttributes = readU32(52);
        nameLen = readU16(56);
        nameOff = readU16(58);
    }
    if (nameLen == 0 || nameOff < minHeader) { out.name.clear(); return true; }
    if (static_cast<size_t>(nameOff) + nameLen > recordLength) return false;

    size_t nameUnits = nameLen / sizeof(uint16_t);
    const uint16_t* namePtr = reinterpret_cast<const uint16_t*>(data + nameOff);
    out.name = utf16leToUtf8(namePtr, nameUnits);
    return true;
}

// Scan a $J journal chunk for DELETE events; inserts lower 48 bits of MFT ref.
inline void harvestUsnDeletedMftRefs(const uint8_t* data, size_t len,
                                     std::unordered_set<uint64_t>& out) {
    if (!data || len < 64) return;
    size_t off = 0;
    while (off + 64 <= len) {
        UsnRecord usn;
        if (!parseUsnRecord(data + off, len - off, usn)) {
            off += 8;
            continue;
        }
        const uint32_t recLen =
            static_cast<uint32_t>(data[off]) |
            (static_cast<uint32_t>(data[off + 1]) << 8) |
            (static_cast<uint32_t>(data[off + 2]) << 16) |
            (static_cast<uint32_t>(data[off + 3]) << 24);
        if (recLen < 64) break;
        if (usn.reasonFlags & USN_REASON_FILE_DELETE) {
            out.insert(usn.fileReference & 0x0000FFFFFFFFFFFFULL);
        }
        off += recLen;
    }
}

// Cross-check deleted MFT rows against harvested USN DELETE refs.
inline void applyUsnMftDeleteBoost(FileRecord& fr, uint64_t mftRecord,
                                   const std::unordered_set<uint64_t>& deletedRefs) {
    if (mftRecord == UINT64_MAX || fr.status != 0) return;
    if (!deletedRefs.count(mftRecord)) return;
    fr.confidence = std::min(100, fr.confidence + 15);
    if (fr.source == "ntfs_mft" || fr.source == "ntfs_mft_logfile") {
        fr.source = "ntfs_mft_usn";
    }
}

// Score an MFT-sourced file record for the Results UI. Allocated records
// start at 100 (minus USA damage). Deleted records start lower and gain
// confidence only when recoverable payload survives (data runs or resident
// bytes). USN DELETE cross-check can boost deleted rows via applyUsnMftDeleteBoost.
inline int scoreMftConfidence(bool inUse, bool usaOk, bool isDirectory,
                              uint64_t sizeBytes, bool hasDataRuns,
                              bool hasResidentPayload) {
    int score;
    if (inUse) {
        score = 100;
        if (!usaOk) score -= 25;
        return score < 0 ? 0 : score;
    }
    score = 45;
    if (hasDataRuns && sizeBytes > 0) score += 35;
    else if (hasResidentPayload && sizeBytes > 0) score += 25;
    else if (sizeBytes > 0) score += 10;
    if (isDirectory) score -= 10;
    if (!usaOk) score -= 20;
    if (score < 0) return 0;
    if (score > 95) return 95;
    return score;
}

// Boot sector $MFT location. recBytes is 512..4096. mftLcn 0 means unknown.
inline bool parseNtfsBoot(const uint8_t* boot, size_t n, uint32_t& bytesPerSector,
                          uint32_t& sectorsPerCluster, uint64_t& mftLcn, uint32_t& recBytes) {
    if (!boot || n < 0x48) return false;
    if (std::memcmp(boot + 3, "NTFS    ", 8) != 0) return false;
    bytesPerSector = static_cast<uint32_t>(boot[0x0B] | (boot[0x0C] << 8));
    if (bytesPerSector != 512 && bytesPerSector != 1024 && bytesPerSector != 2048 &&
        bytesPerSector != 4096) {
        bytesPerSector = 512;
    }
    sectorsPerCluster = boot[0x0D];
    if (sectorsPerCluster == 0) sectorsPerCluster = 8;
    mftLcn = 0;
    for (int i = 0; i < 8; ++i) mftLcn |= static_cast<uint64_t>(boot[0x30 + i]) << (8 * i);
    const int8_t cpr = static_cast<int8_t>(boot[0x40]);
    const uint32_t clusterBytes = bytesPerSector * sectorsPerCluster;
    if (cpr < 0) recBytes = 1u << static_cast<unsigned>(-cpr);
    else if (cpr > 0) recBytes = static_cast<uint32_t>(cpr) * clusterBytes;
    else recBytes = 1024;
    if (recBytes < 512 || recBytes > 4096) recBytes = 1024;
    return true;
}

// Primary boot at partition start; Microsoft backup copy is the last sector.
inline bool loadNtfsBoot(DiskReader& reader, uint64_t partitionOffsetBytes,
                         uint64_t partitionSizeBytes, uint32_t sectorSize,
                         std::vector<uint8_t>& boot, uint32_t& bytesPerSector,
                         uint32_t& sectorsPerCluster, uint64_t& mftLcn, uint32_t& recBytes,
                         bool* primaryUnread = nullptr) {
    if (sectorSize == 0) sectorSize = 512;
    boot.assign(sectorSize, 0);
    bytesPerSector = sectorSize;
    sectorsPerCluster = 8;
    mftLcn = 0;
    recBytes = 1024;
    const bool primaryRead = readComplete(
        reader.readSectors(partitionOffsetBytes, sectorSize, boot.data()), sectorSize);
    if (primaryUnread) *primaryUnread = !primaryRead;
    if (primaryRead && parseNtfsBoot(boot.data(), boot.size(), bytesPerSector, sectorsPerCluster,
                                     mftLcn, recBytes)) {
        return true;
    }
    uint64_t volBytes = partitionSizeBytes != 0 ? partitionSizeBytes : reader.getDiskSize();
    if (volBytes < static_cast<uint64_t>(sectorSize) * 2) return false;
    const uint64_t backupOff = partitionOffsetBytes + volBytes - sectorSize;
    if (backupOff <= partitionOffsetBytes) return false;
    std::vector<uint8_t> backup(sectorSize, 0);
    if (!readComplete(reader.readSectors(backupOff, sectorSize, backup.data()), sectorSize)) {
        return false;
    }
    if (!parseNtfsBoot(backup.data(), backup.size(), bytesPerSector, sectorsPerCluster, mftLcn,
                       recBytes)) {
        return false;
    }
    boot.swap(backup);
    return true;
}

// Resident $INDEX_ROOT ($I30) FILE_NAME entry. Live window vs slack after used.
struct IndexNameHint {
    uint64_t childMft = 0;
    uint64_t parentMft = 0;
    std::string name;
    bool fromSlack = false;
    uint64_t realSize = 0;
    uint64_t indxStartSector = 0;
};

inline uint32_t u32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
inline uint16_t u16le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}
inline uint64_t u64le(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

inline void harvestIndexEntry(const uint8_t* entry, size_t avail, bool slack,
                              std::vector<IndexNameHint>& out) {
    if (avail < 16) return;
    const uint16_t entryLen = u16le(entry + 8);
    const uint16_t keyLen = u16le(entry + 10);
    const uint16_t flags = u16le(entry + 12);
    if (flags & 0x02) return;
    if (entryLen < 16 || entryLen > avail) return;
    if (keyLen < 66 || static_cast<size_t>(16) + keyLen > entryLen) return;
    const uint8_t* fn = entry + 16;
    const uint8_t nameLen = fn[64];
    if (nameLen == 0 || nameLen > 255) return;
    if (static_cast<size_t>(66) + static_cast<size_t>(nameLen) * 2 > keyLen) return;
    const auto* units = reinterpret_cast<const uint16_t*>(fn + 66);
    std::string name = utf16leToUtf8(units, nameLen);
    if (name.empty()) return;
    IndexNameHint h;
    h.childMft = u64le(entry) & 0x0000FFFFFFFFFFFFULL;
    h.parentMft = u64le(fn) & 0x0000FFFFFFFFFFFFULL;
    h.name = std::move(name);
    h.fromSlack = slack;
    h.realSize = u64le(fn + 48);
    if (h.childMft == 0) return;
    out.push_back(std::move(h));
}

inline void parseIndexHeader(const uint8_t* hdr, size_t hdrSpan, std::vector<IndexNameHint>& out) {
    if (!hdr || hdrSpan < 16) return;
    const uint32_t first = u32le(hdr + 0);
    const uint32_t used = u32le(hdr + 4);
    uint32_t alloc = u32le(hdr + 8);
    if (first < 16 || used < first || used > hdrSpan) return;
    uint32_t off = first;
    while (off + 16 <= used) {
        const uint8_t* e = hdr + off;
        const uint16_t elen = u16le(e + 8);
        if (elen < 16) break;
        harvestIndexEntry(e, used - off, false, out);
        if (u16le(e + 12) & 0x02) break;
        off += elen;
    }
    if (alloc < used) alloc = used;
    if (alloc > hdrSpan) alloc = static_cast<uint32_t>(hdrSpan);
    off = used;
    while (off + 16 <= alloc) {
        const uint8_t* e = hdr + off;
        const uint16_t elen = u16le(e + 8);
        if (elen < 16 || off + elen > alloc) {
            off += 8;
            continue;
        }
        harvestIndexEntry(e, alloc - off, true, out);
        off += elen;
    }
}

inline std::vector<IndexNameHint> parseIndexRoot(const uint8_t* data, size_t n) {
    std::vector<IndexNameHint> out;
    if (!data || n < 32) return out;
    if (u32le(data) != ATTR_FILE_NAME) return out;
    parseIndexHeader(data + 16, n - 16, out);
    return out;
}

inline uint32_t indexRootBlockSize(const uint8_t* data, size_t n) {
    if (!data || n < 12) return 0;
    if (u32le(data) != ATTR_FILE_NAME) return 0;
    const uint32_t sz = u32le(data + 8);
    if (sz < 512 || sz > 65536) return 0;
    return sz;
}

// $INDEX_ALLOCATION INDX record. USA is applied in place (same as FILE).
inline std::vector<IndexNameHint> parseIndxRecord(uint8_t* rec, size_t n, size_t sectorSize) {
    std::vector<IndexNameHint> out;
    if (!rec || n < 0x40 || sectorSize == 0) return out;
    if (std::memcmp(rec, "INDX", 4) != 0) return out;
    applyUsaFixup(rec, n, sectorSize, u16le(rec + 4), u16le(rec + 6));
    parseIndexHeader(rec + 0x18, n - 0x18, out);
    return out;
}

} // namespace ntfs

std::vector<FileRecord::DataRun> unnamedDataRunsFromRecord(
    const uint8_t* rec, uint32_t recordSize,
    uint64_t volumeStartSector, uint32_t sectorsPerCluster);

// $UsnJrnl:$J I/O failed or zero-padded. Not a clean/empty journal.
inline constexpr const char* kUsnUnreadPath = "/usn-unread/";
inline constexpr const char* kUsnUnreadSource = "usn_unread";

// MFT chunk/boot I/O failed. One bad sector must not drop a 4 MiB window
// as “those files do not exist”.
inline constexpr const char* kNtfsMftUnreadPath = "/ntfs-mft-unread/";
inline constexpr const char* kNtfsMftUnreadSource = "ntfs_mft_unread";

} // namespace byteback
