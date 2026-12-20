#include "fs/ntfs_efs_dedup.h"
#include "fs/ntfs_wof.h"
#include "fs/ntfs_util.h"
#include "crypto/byteback_aes.h"
#include "recovery/path_util.h"
#include "zlib.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <mutex>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>
#include <ncrypt.h>
#endif

namespace byteback {
namespace ntfs {

namespace {

uint16_t rdLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t rdLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

void buildEfsSectorIv(uint64_t sectorByteOffset, uint8_t iv[16]) {
    // Microsoft NTFS EFS AES-256-CBC IV derivation for 512-byte block at sectorByteOffset:
    // Fixed 128-bit base constant XORed with 64-bit little-endian file byte offset.
    static constexpr uint64_t kEfsIvLo = 0x5816657BE9161312ULL;
    static constexpr uint64_t kEfsIvHi = 0x1989ADBE44918961ULL;
    const uint64_t lo = kEfsIvLo + sectorByteOffset;
    const uint64_t hi = kEfsIvHi + sectorByteOffset;
    for (int i = 0; i < 8; ++i) {
        iv[i]     = static_cast<uint8_t>((lo >> (8 * i)) & 0xFFu);
        iv[8 + i] = static_cast<uint8_t>((hi >> (8 * i)) & 0xFFu);
    }
}

void parseEfsFieldArray(const uint8_t* base, size_t totalLen, uint32_t arrayOff,
                        std::vector<EfsDdfEntry>& out) {
    if (arrayOff == 0 || static_cast<size_t>(arrayOff) + 4 > totalLen) return;
    const uint32_t count = rdLe32(base + arrayOff);
    if (count == 0 || count > 64) return;
    size_t pos = static_cast<size_t>(arrayOff) + 4;
    for (uint32_t i = 0; i < count && pos + 20 <= totalLen; ++i) {
        const uint32_t entryLen = rdLe32(base + pos);
        if (entryLen < 20 || pos + entryLen > totalLen) break;
        const uint32_t credOff = rdLe32(base + pos + 4);
        const uint32_t fekLen = rdLe32(base + pos + 8);
        const uint32_t fekOff = rdLe32(base + pos + 12);
        EfsDdfEntry e;
        e.algorithmId = 0x6610u; // default CALG_AES_256
        if (fekLen >= 16 && fekLen <= 1024 &&
            fekOff <= entryLen && fekLen <= entryLen - fekOff) {
            e.encryptedFek.assign(base + pos + fekOff, base + pos + fekOff + fekLen);
        }
        if (credOff >= 16 && credOff <= entryLen && 24u <= entryLen - credOff) {
            const uint8_t* cred = base + pos + credOff;
            const uint32_t certOff = rdLe32(cred + 12);
            const uint64_t certBase = static_cast<uint64_t>(credOff) + static_cast<uint64_t>(certOff);
            if (certOff > 0 && certBase <= entryLen && 24ull <= static_cast<uint64_t>(entryLen) - certBase) {
                const uint8_t* cert = cred + certOff;
                const uint32_t hashLen = rdLe32(cert + 4);
                const uint32_t hashOff = rdLe32(cert + 8);
                const uint64_t hashBase = certBase + static_cast<uint64_t>(hashOff);
                if (hashLen == 20 && hashBase <= entryLen &&
                    static_cast<uint64_t>(hashLen) <= static_cast<uint64_t>(entryLen) - hashBase) {
                    e.certThumbprintSha1.assign(cert + hashOff, cert + hashOff + hashLen);
                }
            }
        }
        if (!e.encryptedFek.empty()) out.push_back(std::move(e));
        pos += entryLen;
    }
}

void scrubBytes(void* p, size_t n) {
    if (!p || n == 0) return;
    volatile uint8_t* vp = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) vp[i] = 0;
}

std::string bytesToHex16(const uint8_t* p) {
    static const char* kHex = "0123456789abcdef";
    std::string out(32, '0');
    for (int i = 0; i < 16; ++i) {
        const uint8_t b = p[i];
        out[static_cast<size_t>(i * 2)] = kHex[b >> 4];
        out[static_cast<size_t>(i * 2 + 1)] = kHex[b & 0xFu];
    }
    return out;
}

std::mutex g_efsMutex;
std::vector<uint8_t> g_efsPfxBytes;
std::string g_efsPfxPassword;

} // namespace

DedupReparseInfo parseDedupReparsePoint(const uint8_t* data, size_t len) {
    DedupReparseInfo info;
    if (!data || len < 24) return info;
    const uint32_t tag = rdLe32(data);
    if (tag != kReparseTagDedup) return info;
    const uint16_t dataLen = rdLe16(data + 4);
    if (dataLen < 16 || 8u + dataLen > len) return info;

    const uint8_t* body = data + 8;
    // Real Windows Server 2012/2016/2019/2022 IO_REPARSE_TAG_DEDUP TLV format:
    //   +0 u16 version (0x0102 = v2, 0x0103 = v3), +2 u16 flags,
    //   +4 u32 dataLen/headerSize, +8 u32 tlvCount (or magic/reserved),
    //   followed by [u16 type, u16 reserved, u32 entryLen, payload...] TLV entries.
    const uint16_t ver16 = rdLe16(body + 0);
    if ((ver16 == 0x0102u || ver16 == 0x0103u) && dataLen >= 20) {
        info.version = ver16;
        info.flags = rdLe16(body + 2);
        const uint32_t tlvStart = rdLe32(body + 4);
        const uint32_t tlvCount = rdLe32(body + 8);
        size_t pos = (tlvStart >= 12 && tlvStart < dataLen) ? static_cast<size_t>(tlvStart) : 12u;
        uint32_t parsed = 0;
        while (pos + 8 <= dataLen && parsed < std::min<uint32_t>(tlvCount ? tlvCount : 64u, 64u)) {
            const uint16_t tType = rdLe16(body + pos);
            const uint32_t tLen = rdLe32(body + pos + 4);
            if (tLen < 8 || pos + tLen > dataLen) break;
            const uint8_t* tv = body + pos + 8;
            const size_t tvLen = tLen - 8u;
            if (tType == 0x0001u && tvLen >= 16) {
                info.volumeIdHex = bytesToHex16(tv);
            } else if (tType == 0x0002u && tvLen >= 20) {
                info.containerId = rdLe64(tv + 0);
                info.streamMapOffset = rdLe64(tv + 8);
                info.streamMapLength = rdLe32(tv + 16);
            } else if (tType == 0x0003u && tvLen >= 8) {
                info.logicalFileSize = rdLe64(tv);
            } else if (tType == 0x0004u && tvLen >= 16) {
                info.inlineStreamMap.assign(tv, tv + tvLen);
            }
            pos += tLen;
            ++parsed;
        }
        info.valid = (info.containerId != 0 || info.streamMapLength != 0 || !info.inlineStreamMap.empty());
        return info;
    }

    // Legacy fixed v1..v4 struct layout (kept for compatibility).
    if (dataLen < 32) return info;
    info.version = rdLe32(body + 0);
    info.flags = rdLe32(body + 4);
    info.containerId = rdLe64(body + 8);
    info.streamMapOffset = rdLe64(body + 16);
    info.streamMapLength = rdLe32(body + 24);
    if (dataLen >= 48) {
        info.volumeIdHex = bytesToHex16(body + 32);
    }
    info.valid = (info.version >= 1u && info.version <= 4u);
    return info;
}

DedupContainerHeader parseDedupContainerHeader(const uint8_t* data, size_t len) {
    DedupContainerHeader hdr;
    // Windows Server Dedup chunk-store container (.ccc) header page: "BCHP" or "Cthr"/"CTHR".
    if (!data || len < 64) return hdr;
    const bool isBchp = std::memcmp(data, "BCHP", 4) == 0;
    const bool isCthr = std::memcmp(data, "Cthr", 4) == 0 || std::memcmp(data, "CTHR", 4) == 0;
    if (!isBchp && !isCthr) return hdr;
    hdr.version = rdLe32(data + 4);
    hdr.containerId = rdLe64(data + 8);
    hdr.dataOffset = rdLe64(data + 16);
    hdr.entryCount = rdLe32(data + 24);
    if (isCthr && hdr.dataOffset == 0) hdr.dataOffset = 64u;
    hdr.valid = (hdr.version >= 1u && hdr.version <= 4u && hdr.dataOffset >= 64u);
    return hdr;
}

DedupChunkHeader parseDedupChunkHeader(const uint8_t* data, size_t len) {
    DedupChunkHeader hdr;
    if (!data || len < 24) return hdr;
    if (std::memcmp(data, "CKHR", 4) != 0 && std::memcmp(data, "Ckhr", 4) != 0) return hdr;
    hdr.headerSize = rdLe32(data + 4);
    hdr.compressedSize = rdLe32(data + 8);
    hdr.uncompressedSize = rdLe32(data + 12);
    hdr.flags = rdLe32(data + 16);
    hdr.crc32 = rdLe32(data + 20);
    if (hdr.headerSize >= 32u && len >= 32u) {
        hdr.chunkId = rdLe64(data + 24);
    }
    constexpr uint32_t kMaxChunkBytes = 16u << 20;
    hdr.valid = (hdr.headerSize >= 24u && hdr.headerSize <= 1024u &&
                 hdr.uncompressedSize > 0u && hdr.uncompressedSize <= kMaxChunkBytes &&
                 hdr.compressedSize <= kMaxChunkBytes);
    return hdr;
}

namespace {

bool inflateZlibExact(const uint8_t* src, size_t srcLen, uint8_t* dst, size_t dstLen) {
    if (!src || !dst || srcLen == 0 || dstLen == 0) return false;
    auto tryWindow = [&](int windowBits) -> bool {
        z_stream zs{};
        zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(src));
        zs.avail_in = static_cast<uInt>(srcLen);
        zs.next_out = reinterpret_cast<Bytef*>(dst);
        zs.avail_out = static_cast<uInt>(dstLen);
        if (inflateInit2(&zs, windowBits) != Z_OK) return false;
        const int rc = inflate(&zs, Z_FINISH);
        const uLong produced = zs.total_out;
        inflateEnd(&zs);
        return (rc == Z_STREAM_END || rc == Z_OK) && produced == dstLen;
    };
    if (tryWindow(MAX_WBITS)) return true;
    return tryWindow(-MAX_WBITS);
}

bool endsWithCcc(const std::string& name) {
    if (name.size() < 4) return false;
    const size_t n = name.size();
    return name[n - 4] == '.' &&
           std::tolower(static_cast<unsigned char>(name[n - 3])) == 'c' &&
           std::tolower(static_cast<unsigned char>(name[n - 2])) == 'c' &&
           std::tolower(static_cast<unsigned char>(name[n - 1])) == 'c';
}

uint64_t parseContainerIdFromName(const std::string& name) {
    // Windows Server .ccc names look like "00000001.00000000.ccc" (hex container id before first '.').
    const size_t dot = name.find('.');
    if (dot == std::string::npos || dot == 0 || dot > 16) return 0;
    uint64_t v = 0;
    for (size_t i = 0; i < dot; ++i) {
        const char c = name[i];
        int d = -1;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return 0;
        v = (v << 4) | static_cast<uint64_t>(d);
    }
    return v;
}

bool decodeDedupNtfsRuns(const uint8_t* rec, size_t limit, size_t pos,
                         uint64_t volumeStartSector, uint32_t readerSpc,
                         std::vector<FileRecord::DataRun>& outRuns) {
    int64_t prevLcn = 0;
    while (pos < limit) {
        const uint8_t hdr = rec[pos];
        if (hdr == 0) break;
        const uint8_t lenSz = hdr & 0x0Fu;
        const uint8_t offSz = (hdr >> 4) & 0x0Fu;
        ++pos;
        if (lenSz == 0 || lenSz > 8 || offSz > 8 || pos + lenSz + offSz > limit) return false;
        uint64_t clusters = 0;
        for (int j = 0; j < lenSz; ++j)
            clusters |= static_cast<uint64_t>(rec[pos + j]) << (8 * j);
        pos += lenSz;
        const bool sparse = (offSz == 0);
        if (!sparse) {
            uint64_t raw = 0;
            for (int j = 0; j < offSz; ++j)
                raw |= static_cast<uint64_t>(rec[pos + j]) << (8 * j);
            if (offSz < 8 && (rec[pos + offSz - 1] & 0x80u) != 0)
                raw |= ~((1ULL << (offSz * 8)) - 1ULL);
            const int64_t delta = static_cast<int64_t>(raw);
            if ((delta > 0 && prevLcn > INT64_MAX - delta) ||
                (delta < 0 && prevLcn < INT64_MIN - delta)) return false;
            prevLcn += delta;
            if (prevLcn < 0) return false;
            pos += offSz;
        }
        if (readerSpc == 0 || clusters > UINT64_MAX / readerSpc) return false;
        FileRecord::DataRun r{};
        r.sectorCount = clusters * readerSpc;
        if (sparse) {
            r.startSector = UINT64_MAX;
        } else {
            const uint64_t uLcn = static_cast<uint64_t>(prevLcn);
            if (uLcn > UINT64_MAX / readerSpc) return false;
            const uint64_t relSec = uLcn * readerSpc;
            if (volumeStartSector > UINT64_MAX - relSec) return false;
            r.startSector = volumeStartSector + relSec;
        }
        outRuns.push_back(r);
    }
    return !outRuns.empty();
}

} // namespace

bool decompressDedupChunk(const uint8_t* src, size_t srcLen,
                          uint32_t uncompressedSize, uint32_t flags,
                          std::vector<uint8_t>& out) {
    out.clear();
    if (!src || srcLen == 0) return false;

    const uint8_t* payload = src;
    size_t payloadLen = srcLen;
    uint32_t targetUncomp = uncompressedSize;
    uint32_t compFlags = flags;

    if (srcLen >= 24 && (std::memcmp(src, "CKHR", 4) == 0 || std::memcmp(src, "Ckhr", 4) == 0)) {
        const auto hdr = parseDedupChunkHeader(src, srcLen);
        if (!hdr.valid || hdr.headerSize > srcLen || hdr.compressedSize > srcLen - hdr.headerSize) {
            return false;
        }
        payload = src + hdr.headerSize;
        payloadLen = hdr.compressedSize;
        targetUncomp = hdr.uncompressedSize;
        compFlags = hdr.flags;
    }

    constexpr uint32_t kMaxChunkBytes = 16u << 20;
    if (targetUncomp == 0 || targetUncomp > kMaxChunkBytes) return false;

    const uint32_t codec = compFlags & 0x0Fu;
    if (codec == static_cast<uint32_t>(DedupCompression::None)) {
        if (payloadLen < targetUncomp) return false;
        out.assign(payload, payload + targetUncomp);
        return true;
    }

    out.assign(targetUncomp, 0);
    if (codec == static_cast<uint32_t>(DedupCompression::Zlib)) {
        if (inflateZlibExact(payload, payloadLen, out.data(), targetUncomp)) return true;
        if (payloadLen == targetUncomp) {
            std::memcpy(out.data(), payload, targetUncomp);
            return true;
        }
        out.clear();
        return false;
    }

    if (codec == static_cast<uint32_t>(DedupCompression::Xpress)) {
        if (xpressHuffmanDecompress(payload, payloadLen, out.data(), targetUncomp)) return true;
        // Fallback: some Windows Server builds store zlib or LZNT1 under flag bit 0x01.
        if (payloadLen >= 2 && payload[0] == 0x78 &&
            inflateZlibExact(payload, payloadLen, out.data(), targetUncomp)) {
            return true;
        }
        if (lznt1Decompress(payload, payloadLen, out.data(), targetUncomp) ==
            static_cast<int>(targetUncomp)) {
            return true;
        }
        if (payloadLen == targetUncomp) {
            std::memcpy(out.data(), payload, targetUncomp);
            return true;
        }
        out.clear();
        return false;
    }

    if (codec == static_cast<uint32_t>(DedupCompression::Lznt1)) {
        if (lznt1Decompress(payload, payloadLen, out.data(), targetUncomp) ==
            static_cast<int>(targetUncomp)) {
            return true;
        }
        if (payloadLen == targetUncomp) {
            std::memcpy(out.data(), payload, targetUncomp);
            return true;
        }
        out.clear();
        return false;
    }

    out.clear();
    return false;
}

bool readBytesFromRuns(DiskReader& reader, const std::vector<FileRecord::DataRun>& runs,
                       uint64_t offsetInFile, uint32_t length, uint8_t* out) {
    if (!out) return false;
    if (length == 0) return true;
    const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512u;

    uint64_t skip = offsetInFile;
    uint32_t filled = 0;
    for (const auto& run : runs) {
        if (filled >= length) break;
        const uint64_t runBytes = run.byteCount > 0
            ? run.byteCount
            : (run.sectorCount <= UINT64_MAX / ss ? run.sectorCount * static_cast<uint64_t>(ss) : 0ull);
        if (runBytes == 0) continue;
        if (skip >= runBytes) {
            skip -= runBytes;
            continue;
        }
        const uint32_t take = static_cast<uint32_t>(
            std::min<uint64_t>(length - filled, runBytes - skip));
        if (run.startSector == UINT64_MAX) {
            std::memset(out + filled, 0, take);
        } else {
            if (run.startSector > UINT64_MAX / ss) return false;
            const uint64_t baseOff = run.startSector * static_cast<uint64_t>(ss);
            if (skip > UINT64_MAX - baseOff) return false;
            const auto rr = reader.readBytes(baseOff + skip, take, out + filled);
            if (!readComplete(rr, take)) return false;
        }
        filled += take;
        skip = 0;
    }
    return filled == length;
}

bool readAndDecompressDedupChunk(DiskReader& reader, const DedupContainerSource& container,
                                 const DedupChunkRef& ref, std::vector<uint8_t>& out) {
    out.clear();
    auto readSlice = [&](uint64_t off, uint32_t len, uint8_t* dst) -> bool {
        if (!container.resident.empty()) {
            if (off > container.resident.size() || len > container.resident.size() - off) return false;
            std::memcpy(dst, container.resident.data() + static_cast<size_t>(off), len);
            return true;
        }
        if (container.runs.empty()) return false;
        return readBytesFromRuns(reader, container.runs, off, len, dst);
    };

    // Peek 24 bytes at offsetInContainer to detect real MS-DEDUP "CKHR"/"Ckhr" chunk framing.
    uint8_t peek[24]{};
    if (readSlice(ref.offsetInContainer, 24u, peek) &&
        (std::memcmp(peek, "CKHR", 4) == 0 || std::memcmp(peek, "Ckhr", 4) == 0)) {
        const auto hdr = parseDedupChunkHeader(peek, sizeof(peek));
        if (!hdr.valid) return false;
        if (hdr.compressedSize == 0) return false;
        std::vector<uint8_t> payload(hdr.compressedSize);
        if (!readSlice(ref.offsetInContainer + hdr.headerSize, hdr.compressedSize, payload.data())) {
            return false;
        }
        return decompressDedupChunk(payload.data(), payload.size(),
                                    hdr.uncompressedSize, hdr.flags, out);
    }

    const uint32_t readLen = ref.compressedSize > 0 ? ref.compressedSize : ref.uncompressedSize;
    if (readLen == 0 || readLen > (16u << 20)) return false;
    std::vector<uint8_t> raw(readLen);
    if (!readSlice(ref.offsetInContainer, readLen, raw.data())) return false;
    return decompressDedupChunk(raw.data(), raw.size(), ref.uncompressedSize, ref.flags, out);
}

bool collectNtfsDedupContainers(DiskReader& reader, uint64_t partitionOffsetBytes,
                                std::vector<DedupContainerSource>& out) {
    out.clear();
    if (!reader.isOpen() && !reader.hasRaidBackend()) return false;
    const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512u;

    std::vector<uint8_t> boot;
    uint32_t bps = ss;
    uint32_t spc = 8;
    uint64_t mftLcn = 0;
    uint32_t recBytes = 1024;
    if (!loadNtfsBoot(reader, partitionOffsetBytes, 0, ss, boot, bps, spc, mftLcn, recBytes)) {
        // Standalone raw .ccc container image fallback (e.g. unit test / extracted container).
        uint8_t hdrBytes[64]{};
        if (readComplete(reader.readBytes(partitionOffsetBytes, 64u, hdrBytes), 64u)) {
            const auto hdr = parseDedupContainerHeader(hdrBytes, sizeof(hdrBytes));
            if (hdr.valid) {
                const uint64_t diskSz = reader.getDiskSize();
                const uint64_t span = diskSz > partitionOffsetBytes ? diskSz - partitionOffsetBytes : 0;
                if (span >= 64u) {
                    DedupContainerSource src;
                    src.containerId = hdr.containerId;
                    FileRecord::DataRun r{};
                    r.startSector = partitionOffsetBytes / ss;
                    r.sectorCount = (span + ss - 1) / ss;
                    r.byteCount = span;
                    src.runs.push_back(r);
                    out.push_back(std::move(src));
                    return true;
                }
            }
        }
        return false;
    }

    const uint64_t clusterBytes = static_cast<uint64_t>(bps) * spc;
    const uint32_t readerSpc = (clusterBytes >= ss && (clusterBytes % ss) == 0)
        ? static_cast<uint32_t>(clusterBytes / ss) : spc;
    const uint64_t volumeStartSector = partitionOffsetBytes / ss;
    if (mftLcn == 0 || recBytes < 512 || recBytes > 4096) return false;

    auto readMftRuns = [&](uint64_t startLcn) -> std::vector<FileRecord::DataRun> {
        std::vector<uint8_t> rec0(recBytes, 0);
        const uint64_t rec0Off = partitionOffsetBytes + startLcn * clusterBytes;
        if (!readComplete(reader.readBytes(rec0Off, recBytes, rec0.data()), recBytes)) return {};
        if (std::memcmp(rec0.data(), "FILE", 4) != 0) return {};
        applyUsaFixup(rec0.data(), recBytes, ss, u16le(rec0.data() + 4), u16le(rec0.data() + 6));
        return unnamedDataRunsFromRecord(rec0.data(), recBytes, volumeStartSector, readerSpc);
    };

    std::vector<FileRecord::DataRun> mftRuns = readMftRuns(mftLcn);
    if (mftRuns.empty() && boot.size() >= 0x40) {
        const uint64_t mirrLcn = u64le(boot.data() + 0x38);
        if (mirrLcn > 0 && mirrLcn != mftLcn) mftRuns = readMftRuns(mirrLcn);
    }
    if (mftRuns.empty()) return false;

    // Stream through $MFT runs in bounded 1 MiB windows looking for *.ccc container records.
    constexpr uint32_t kWinBytes = 1024u * 1024u;
    std::vector<uint8_t> win(kWinBytes);

    auto readRecordByRef = [&](uint64_t ref, std::vector<uint8_t>& recOut) -> bool {
        recOut.assign(recBytes, 0);
        return readBytesFromRuns(reader, mftRuns, ref * static_cast<uint64_t>(recBytes),
                                 recBytes, recOut.data());
    };

    auto parseExtData = [&](uint64_t ref, std::vector<std::pair<uint64_t, std::vector<FileRecord::DataRun>>>& segs) {
        std::vector<uint8_t> extRec;
        if (!readRecordByRef(ref, extRec)) return;
        if (std::memcmp(extRec.data(), "FILE", 4) != 0) return;
        applyUsaFixup(extRec.data(), recBytes, ss, u16le(extRec.data() + 4), u16le(extRec.data() + 6));
        uint32_t attrOff = u16le(extRec.data() + 0x14);
        while (attrOff + 24 <= recBytes) {
            const uint32_t type = u32le(extRec.data() + attrOff);
            const uint32_t len = u32le(extRec.data() + attrOff + 4);
            if (type == ATTR_END_MARKER || len < 24 || attrOff + len > recBytes) break;
            if (type == ATTR_DATA && extRec[attrOff + 8] != 0 && extRec[attrOff + 9] == 0 &&
                attrOff + 64 <= recBytes) {
                const uint64_t vcn = u64le(extRec.data() + attrOff + 16);
                const uint16_t runOff = u16le(extRec.data() + attrOff + 0x20);
                std::vector<FileRecord::DataRun> local;
                if (runOff >= 0x40 && attrOff + runOff < attrOff + len &&
                    decodeDedupNtfsRuns(extRec.data(), attrOff + len, attrOff + runOff,
                                        volumeStartSector, readerSpc, local)) {
                    segs.emplace_back(vcn, std::move(local));
                }
            }
            attrOff += len;
        }
    };

    uint64_t mftTotalBytes = 0;
    for (const auto& r : mftRuns) {
        if (r.sectorCount <= UINT64_MAX / ss) mftTotalBytes += r.sectorCount * static_cast<uint64_t>(ss);
    }

    for (uint64_t pos = 0; pos + recBytes <= mftTotalBytes; ) {
        const uint32_t chunk = static_cast<uint32_t>(
            std::min<uint64_t>(kWinBytes, ((mftTotalBytes - pos) / recBytes) * recBytes));
        if (chunk < recBytes) break;
        if (!readBytesFromRuns(reader, mftRuns, pos, chunk, win.data())) {
            pos += chunk;
            continue;
        }
        for (uint32_t off = 0; off + recBytes <= chunk; off += recBytes) {
            uint8_t* rec = win.data() + off;
            if (std::memcmp(rec, "FILE", 4) != 0) continue;
            if ((u64le(rec + 0x20) & 0x0000FFFFFFFFFFFFULL) != 0) continue; // skip extension records
            applyUsaFixup(rec, recBytes, ss, u16le(rec + 4), u16le(rec + 6));

            uint32_t attrOff = u16le(rec + 0x14);
            std::string name;
            std::vector<std::pair<uint64_t, std::vector<FileRecord::DataRun>>> dataSegs;
            std::vector<uint8_t> resident;
            std::vector<uint64_t> attrListRefs;
            std::vector<FileRecord::DataRun> attrListRuns;

            while (attrOff + 24 <= recBytes) {
                const uint32_t type = u32le(rec + attrOff);
                const uint32_t len = u32le(rec + attrOff + 4);
                if (type == ATTR_END_MARKER || len < 24 || attrOff + len > recBytes) break;
                const uint8_t nonRes = rec[attrOff + 8];
                const uint8_t nameLen = rec[attrOff + 9];

                if (type == ATTR_FILE_NAME && nonRes == 0) {
                    const uint32_t vLen = u32le(rec + attrOff + 16);
                    const uint16_t vOff = u16le(rec + attrOff + 20);
                    if (vOff >= 24 && vLen >= 68 && attrOff + vOff + vLen <= recBytes) {
                        const uint8_t* fn = rec + attrOff + vOff;
                        const uint8_t nChars = fn[64];
                        const uint8_t nType = fn[65];
                        if (nChars > 0 && static_cast<size_t>(66u) + nChars * 2u <= vLen) {
                            std::string cand = utf16leToUtf8(
                                reinterpret_cast<const uint16_t*>(fn + 66), nChars);
                            if (name.empty() || nType == NAME_TYPE_LONG || nType == NAME_TYPE_POSIX) {
                                name = std::move(cand);
                            }
                        }
                    }
                } else if (type == ATTR_DATA && nameLen == 0) {
                    if (nonRes == 0) {
                        const uint32_t vLen = u32le(rec + attrOff + 16);
                        const uint16_t vOff = u16le(rec + attrOff + 20);
                        if (vOff >= 24 && vLen > 0 && attrOff + vOff + vLen <= recBytes) {
                            resident.assign(rec + attrOff + vOff, rec + attrOff + vOff + vLen);
                        }
                    } else if (attrOff + 64 <= recBytes) {
                        const uint64_t vcn = u64le(rec + attrOff + 16);
                        const uint16_t runOff = u16le(rec + attrOff + 0x20);
                        std::vector<FileRecord::DataRun> local;
                        if (runOff >= 0x40 && attrOff + runOff < attrOff + len &&
                            decodeDedupNtfsRuns(rec, attrOff + len, attrOff + runOff,
                                                volumeStartSector, readerSpc, local)) {
                            dataSegs.emplace_back(vcn, std::move(local));
                        }
                    }
                } else if (type == ATTR_ATTRIBUTE_LIST) {
                    auto harvestList = [&](const uint8_t* lp, size_t ln) {
                        size_t p = 0;
                        while (p + 26 <= ln && attrListRefs.size() < 256) {
                            const uint32_t et = u32le(lp + p);
                            const uint16_t el = u16le(lp + p + 4);
                            const uint8_t enl = lp[p + 6];
                            if (el < 26 || p + el > ln) break;
                            const uint64_t er = u64le(lp + p + 16) & 0x0000FFFFFFFFFFFFULL;
                            if (et == ATTR_DATA && enl == 0 && er != 0 &&
                                std::find(attrListRefs.begin(), attrListRefs.end(), er) == attrListRefs.end()) {
                                attrListRefs.push_back(er);
                            }
                            p += el;
                        }
                    };
                    if (nonRes == 0) {
                        const uint32_t vLen = u32le(rec + attrOff + 16);
                        const uint16_t vOff = u16le(rec + attrOff + 20);
                        if (vOff >= 24 && vLen > 0 && attrOff + vOff + vLen <= recBytes)
                            harvestList(rec + attrOff + vOff, vLen);
                    } else if (attrOff + 64 <= recBytes) {
                        const uint16_t runOff = u16le(rec + attrOff + 0x20);
                        if (runOff >= 0x40 && attrOff + runOff < attrOff + len) {
                            decodeDedupNtfsRuns(rec, attrOff + len, attrOff + runOff,
                                                volumeStartSector, readerSpc, attrListRuns);
                        }
                    }
                }
                attrOff += len;
            }

            if (!endsWithCcc(name)) continue;

            if (!attrListRuns.empty() && attrListRefs.empty()) {
                std::vector<uint8_t> alBuf(std::min<uint64_t>(65536ull,
                    attrListRuns[0].sectorCount * static_cast<uint64_t>(ss)));
                if (!alBuf.empty() && readBytesFromRuns(reader, attrListRuns, 0,
                                                        static_cast<uint32_t>(alBuf.size()), alBuf.data())) {
                    size_t p = 0;
                    while (p + 26 <= alBuf.size() && attrListRefs.size() < 256) {
                        const uint32_t et = u32le(alBuf.data() + p);
                        const uint16_t el = u16le(alBuf.data() + p + 4);
                        const uint8_t enl = alBuf[p + 6];
                        if (el < 26 || p + el > alBuf.size()) break;
                        const uint64_t er = u64le(alBuf.data() + p + 16) & 0x0000FFFFFFFFFFFFULL;
                        if (et == ATTR_DATA && enl == 0 && er != 0 &&
                            std::find(attrListRefs.begin(), attrListRefs.end(), er) == attrListRefs.end()) {
                            attrListRefs.push_back(er);
                        }
                        p += el;
                    }
                }
            }
            const uint64_t selfRef = (pos + off) / recBytes;
            for (uint64_t er : attrListRefs) {
                if (er != selfRef) parseExtData(er, dataSegs);
            }

            DedupContainerSource src;
            src.resident = std::move(resident);
            if (!dataSegs.empty()) {
                std::stable_sort(dataSegs.begin(), dataSegs.end(),
                                 [](const auto& a, const auto& b) { return a.first < b.first; });
                for (auto& seg : dataSegs) {
                    src.runs.insert(src.runs.end(), seg.second.begin(), seg.second.end());
                }
            }
            if (src.runs.empty() && src.resident.empty()) continue;

            uint8_t hdrBytes[64]{};
            bool haveHdr = false;
            if (src.resident.size() >= 64u) {
                std::memcpy(hdrBytes, src.resident.data(), 64u);
                haveHdr = true;
            } else if (!src.runs.empty()) {
                haveHdr = readBytesFromRuns(reader, src.runs, 0, 64u, hdrBytes);
            }
            if (haveHdr) {
                const auto hdr = parseDedupContainerHeader(hdrBytes, sizeof(hdrBytes));
                if (hdr.valid) src.containerId = hdr.containerId;
            }
            if (src.containerId == 0) src.containerId = parseContainerIdFromName(name);
            out.push_back(std::move(src));
        }
        pos += chunk;
    }
    return !out.empty();
}

bool reconstructDedupFileStreaming(DiskReader& reader,
                                   const std::vector<DedupChunkRef>& chunks,
                                   const std::vector<DedupContainerSource>& containers,
                                   uint64_t logicalSize,
                                   const std::function<bool(const uint8_t*, size_t)>& sink) {
    if (chunks.empty() || containers.empty() || !sink) return false;
    uint64_t written = 0;
    std::vector<uint8_t> chunkPlain;
    for (const auto& ch : chunks) {
        if (logicalSize > 0 && written >= logicalSize) break;
        const DedupContainerSource* match = nullptr;
        for (const auto& c : containers) {
            if (c.containerId == ch.containerId && ch.containerId != 0) {
                match = &c;
                break;
            }
        }
        if (!match && (ch.containerId == 0 || containers.size() == 1u)) {
            match = &containers[0];
        }
        if (!match) return false;
        if (!readAndDecompressDedupChunk(reader, *match, ch, chunkPlain)) return false;
        if (chunkPlain.empty()) return false;
        const uint64_t emitLen = (logicalSize > 0)
            ? std::min<uint64_t>(chunkPlain.size(), logicalSize - written)
            : static_cast<uint64_t>(chunkPlain.size());
        if (emitLen > 0 && !sink(chunkPlain.data(), static_cast<size_t>(emitLen))) return false;
        written += emitLen;
    }
    return written > 0 || logicalSize == 0;
}

bool parseDedupStreamMap(const uint8_t* data, size_t len, std::vector<DedupChunkRef>& out) {
    out.clear();
    if (!data || len < 24) return false;
    // Real Windows Server Dedup stream-map header ("STMP") or legacy "DDSM":
    //   "STMP": +0 magic(4), +4 version(u32), +8 entryCount(u32), +12 headerSize(u32, >=16),
    //           followed by 32-byte chunk descriptors (containerId, offset, compSz, uncompSz, flags, crc).
    //   "DDSM": +0 magic(4), +4 entryCount(u32), +8 reserved(8), followed by 32-byte descriptors.
    size_t entriesOff = 16u;
    uint32_t count = 0;
    if (std::memcmp(data, "STMP", 4) == 0) {
        const uint32_t hdrSz = rdLe32(data + 12);
        count = rdLe32(data + 8);
        entriesOff = (hdrSz >= 16u) ? static_cast<size_t>(hdrSz) : 16u;
    } else if (std::memcmp(data, "DDSM", 4) == 0 || rdLe32(data + 0) <= 4u) {
        count = rdLe32(data + 4);
        entriesOff = 16u;
    } else {
        return false;
    }
    if (count == 0 || count > 65536u || entriesOff > len ||
        static_cast<size_t>(count) * 32u > len - entriesOff) {
        return false;
    }
    out.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t* e = data + entriesOff + static_cast<size_t>(i) * 32u;
        DedupChunkRef ref;
        ref.containerId = rdLe64(e + 0);
        ref.offsetInContainer = rdLe64(e + 8);
        ref.compressedSize = rdLe32(e + 16);
        ref.uncompressedSize = rdLe32(e + 20);
        ref.flags = rdLe32(e + 24);
        if (ref.uncompressedSize == 0) return false;
        out.push_back(ref);
    }
    return !out.empty();
}

EfsMetadata parseEfsMetadata(const uint8_t* data, size_t len) {
    EfsMetadata meta;
    // Standard NTFS $EFS header is >= 0x6C bytes:
    //   +0x00 u32 length, +0x18 u32 version (2 or 3), +0x44 u32 ddfOffset, +0x48 u32 drfOffset
    if (!data || len < 0x50) return meta;
    const uint32_t totalLen = rdLe32(data + 0);
    if (totalLen < 0x50 || totalLen > len) return meta;
    meta.version = rdLe32(data + 0x18);
    if (meta.version < 1u || meta.version > 5u) return meta;
    const uint32_t ddfOff = rdLe32(data + 0x44);
    const uint32_t drfOff = rdLe32(data + 0x48);
    parseEfsFieldArray(data, totalLen, ddfOff, meta.ddfEntries);
    parseEfsFieldArray(data, totalLen, drfOff, meta.drfEntries);
    meta.valid = !meta.ddfEntries.empty() || !meta.drfEntries.empty();
    return meta;
}

static bool cryptEfsAes256StreamImpl(const uint8_t fek[32], uint64_t startByteOffset,
                                     const uint8_t* in, uint8_t* out, size_t len, bool encrypt) {
    if (!fek || !in || !out || len == 0 || (len % 16) != 0) return false;
    constexpr size_t kBlock = 512u;
    size_t pos = 0;
    while (pos < len) {
        const size_t chunk = std::min<size_t>(kBlock, len - pos);
        if ((chunk % 16) != 0) return false;
        uint8_t iv[16]{};
        buildEfsSectorIv(startByteOffset + pos, iv);
        if (!crypto::aesCbcCrypt(fek, 32, iv, in + pos, out + pos, chunk, encrypt)) return false;
        pos += chunk;
    }
    return true;
}

bool decryptEfsAes256Stream(const uint8_t fek[32], uint64_t startByteOffset,
                            const uint8_t* in, uint8_t* out, size_t len) {
    return cryptEfsAes256StreamImpl(fek, startByteOffset, in, out, len, false);
}

bool encryptEfsAes256Stream(const uint8_t fek[32], uint64_t startByteOffset,
                            const uint8_t* in, uint8_t* out, size_t len) {
    return cryptEfsAes256StreamImpl(fek, startByteOffset, in, out, len, true);
}

bool decryptEfsAes256File(const uint8_t fek[32], const uint8_t* cipherBytes, size_t cipherLen,
                          uint64_t realSize, std::vector<uint8_t>& plainOut) {
    plainOut.clear();
    if (!fek || !cipherBytes) return false;
    if (realSize == 0) return true;
    const size_t alignedNeed = static_cast<size_t>(((realSize + 15ull) / 16ull) * 16ull);
    if (cipherLen < alignedNeed) return false;
    plainOut.resize(alignedNeed, 0);
    if (!decryptEfsAes256Stream(fek, 0, cipherBytes, plainOut.data(), alignedNeed)) {
        scrubBytes(plainOut.data(), plainOut.size());
        plainOut.clear();
        return false;
    }
    plainOut.resize(static_cast<size_t>(realSize));
    return true;
}

bool setGlobalEfsPfx(const std::string& pfxPath, const std::string& password) {
    if (pfxPath.empty()) {
        clearGlobalEfsPfx();
        return true;
    }
    std::ifstream f(utf8Path(pfxPath), std::ios::binary | std::ios::ate);
    if (!f) return false;
    const auto sz = f.tellg();
    if (sz <= 0 || static_cast<uint64_t>(sz) > (4ull << 20)) return false;
    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> bytes(static_cast<size_t>(sz));
    if (!f.read(reinterpret_cast<char*>(bytes.data()), sz)) return false;
#ifdef _WIN32
    CRYPT_DATA_BLOB blob{};
    blob.cbData = static_cast<DWORD>(bytes.size());
    blob.pbData = bytes.data();
    std::wstring wpwd;
    if (!password.empty()) {
        int wl = MultiByteToWideChar(CP_UTF8, 0, password.c_str(), -1, nullptr, 0);
        if (wl > 0) {
            wpwd.resize(static_cast<size_t>(wl));
            MultiByteToWideChar(CP_UTF8, 0, password.c_str(), -1, wpwd.data(), wl);
        }
    }
    HCERTSTORE store = PFXImportCertStore(&blob, wpwd.empty() ? nullptr : wpwd.c_str(),
                                          CRYPT_EXPORTABLE | PKCS12_NO_PERSIST_KEY);
    if (!store && wpwd.empty()) {
        store = PFXImportCertStore(&blob, L"", CRYPT_EXPORTABLE | PKCS12_NO_PERSIST_KEY);
    }
    if (!wpwd.empty()) scrubBytes(wpwd.data(), wpwd.size() * sizeof(wchar_t));
    if (!store) {
        scrubBytes(bytes.data(), bytes.size());
        return false;
    }
    CertCloseStore(store, 0);
#endif
    std::lock_guard<std::mutex> lk(g_efsMutex);
    scrubBytes(g_efsPfxBytes.data(), g_efsPfxBytes.size());
    if (!g_efsPfxPassword.empty()) scrubBytes(&g_efsPfxPassword[0], g_efsPfxPassword.size());
    g_efsPfxBytes = std::move(bytes);
    g_efsPfxPassword = password;
    return true;
}

void clearGlobalEfsPfx() {
    std::lock_guard<std::mutex> lk(g_efsMutex);
    scrubBytes(g_efsPfxBytes.data(), g_efsPfxBytes.size());
    g_efsPfxBytes.clear();
    if (!g_efsPfxPassword.empty()) scrubBytes(&g_efsPfxPassword[0], g_efsPfxPassword.size());
    g_efsPfxPassword.clear();
}

bool hasGlobalEfsPfx() {
    std::lock_guard<std::mutex> lk(g_efsMutex);
    return !g_efsPfxBytes.empty();
}

bool unwrapEfsFekWithGlobalPfx(const EfsMetadata& meta, std::vector<uint8_t>& fekOut) {
    fekOut.clear();
    if (!meta.valid) return false;
    std::vector<uint8_t> pfx;
    std::string pwd;
    {
        std::lock_guard<std::mutex> lk(g_efsMutex);
        if (g_efsPfxBytes.empty()) return false;
        pfx = g_efsPfxBytes;
        pwd = g_efsPfxPassword;
    }
#ifdef _WIN32
    CRYPT_DATA_BLOB blob{};
    blob.cbData = static_cast<DWORD>(pfx.size());
    blob.pbData = pfx.data();
    std::wstring wpwd;
    if (!pwd.empty()) {
        int wl = MultiByteToWideChar(CP_UTF8, 0, pwd.c_str(), -1, nullptr, 0);
        if (wl > 0) {
            wpwd.resize(static_cast<size_t>(wl));
            MultiByteToWideChar(CP_UTF8, 0, pwd.c_str(), -1, wpwd.data(), wl);
        }
    }
    HCERTSTORE store = PFXImportCertStore(&blob, wpwd.empty() ? nullptr : wpwd.c_str(),
                                          CRYPT_EXPORTABLE | PKCS12_NO_PERSIST_KEY);
    if (!store && wpwd.empty()) {
        store = PFXImportCertStore(&blob, L"", CRYPT_EXPORTABLE | PKCS12_NO_PERSIST_KEY);
    }
    if (!wpwd.empty()) scrubBytes(wpwd.data(), wpwd.size() * sizeof(wchar_t));
    if (!pwd.empty()) scrubBytes(&pwd[0], pwd.size());
    scrubBytes(pfx.data(), pfx.size());
    if (!store) return false;

    auto certMatchesThumbprint = [](PCCERT_CONTEXT cert, const std::vector<uint8_t>& want) -> bool {
        if (want.size() != 20) return false;
        uint8_t sha1[20]{};
        DWORD cb = sizeof(sha1);
        if (!CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, sha1, &cb) || cb != 20) {
            return false;
        }
        return std::memcmp(sha1, want.data(), 20) == 0;
    };

    auto tryCertWithEntry = [&](PCCERT_CONTEXT cert, const EfsDdfEntry& entry) -> bool {
        HCRYPTPROV_OR_NCRYPT_KEY_HANDLE keyHandle = 0;
        DWORD keySpec = 0;
        BOOL callerFree = FALSE;
        if (!CryptAcquireCertificatePrivateKey(
                cert, CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
                nullptr, &keyHandle, &keySpec, &callerFree)) {
            return false;
        }
        std::vector<uint8_t> plain(entry.encryptedFek.size());
        DWORD outLen = static_cast<DWORD>(plain.size());
        bool ok = false;
        if (keySpec == CERT_NCRYPT_KEY_SPEC) {
            // Windows EFS RSA blobs are little-endian; NCrypt expects big-endian
            std::vector<uint8_t> be(entry.encryptedFek.rbegin(), entry.encryptedFek.rend());
            if (NCryptDecrypt(keyHandle, be.data(), static_cast<DWORD>(be.size()),
                              nullptr, plain.data(), static_cast<DWORD>(plain.size()),
                              &outLen, NCRYPT_PAD_PKCS1_FLAG) == ERROR_SUCCESS) {
                ok = true;
            }
            scrubBytes(be.data(), be.size());
            if (callerFree) NCryptFreeObject(keyHandle);
        } else {
            // Legacy CryptoAPI: keyHandle is an HCRYPTPROV, not an HCRYPTKEY.
            HCRYPTKEY hUserKey = 0;
            const DWORD resolvedSpec = (keySpec == AT_SIGNATURE || keySpec == AT_KEYEXCHANGE)
                                           ? keySpec
                                           : AT_KEYEXCHANGE;
            if (CryptGetUserKey(static_cast<HCRYPTPROV>(keyHandle), resolvedSpec, &hUserKey)) {
                std::memcpy(plain.data(), entry.encryptedFek.data(), entry.encryptedFek.size());
                if (CryptDecrypt(hUserKey, 0, TRUE, 0, plain.data(), &outLen)) {
                    ok = true;
                }
                CryptDestroyKey(hUserKey);
            }
            if (callerFree) CryptReleaseContext(static_cast<HCRYPTPROV>(keyHandle), 0);
        }
        if (ok && outLen >= 32) {
            // EFS_KEY_DATA: keyLen(u32) + entropy(u32) + algId(u32) + reserved(u32) + keyBytes
            if (outLen >= 16 + 32 && rdLe32(plain.data()) == 32u) {
                fekOut.assign(plain.begin() + 16, plain.begin() + 48);
            } else {
                fekOut.assign(plain.begin(), plain.begin() + 32);
            }
            scrubBytes(plain.data(), plain.size());
            return true;
        }
        scrubBytes(plain.data(), plain.size());
        return false;
    };

    auto tryEntries = [&](const std::vector<EfsDdfEntry>& entries) -> bool {
        for (const auto& entry : entries) {
            if (entry.encryptedFek.empty()) continue;
            // Pass 1: try matching SHA-1 thumbprint certificate first.
            if (entry.certThumbprintSha1.size() == 20) {
                PCCERT_CONTEXT cert = nullptr;
                while ((cert = CertEnumCertificatesInStore(store, cert)) != nullptr) {
                    if (certMatchesThumbprint(cert, entry.certThumbprintSha1) &&
                        tryCertWithEntry(cert, entry)) {
                        CertFreeCertificateContext(cert);
                        return true;
                    }
                }
            }
            // Pass 2: fallback to any remaining private-key certificate in store.
            PCCERT_CONTEXT cert = nullptr;
            while ((cert = CertEnumCertificatesInStore(store, cert)) != nullptr) {
                if (tryCertWithEntry(cert, entry)) {
                    CertFreeCertificateContext(cert);
                    return true;
                }
            }
        }
        return false;
    };

    const bool ok = tryEntries(meta.ddfEntries) || tryEntries(meta.drfEntries);
    CertCloseStore(store, 0);
    return ok;
#else
    if (!pwd.empty()) scrubBytes(&pwd[0], pwd.size());
    scrubBytes(pfx.data(), pfx.size());
    return false;
#endif
}

} // namespace ntfs
} // namespace byteback
