#include "imager/ewf_reader.h"

#include "crypto/byteback_md5.h"
#include "zlib.h"

#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <cstring>

namespace byteback {

namespace {

// Standard EnCase EWF-E01 constants.
constexpr size_t kEwf1FileHeaderSize = 13;
constexpr size_t kEwf1SectionDescSize = 76;
constexpr size_t kEwf1VolumeDataSize = 1052;
constexpr size_t kEwf1TableHeaderSize = 24;
constexpr size_t kEwf1Error2HeaderSize = 520;
constexpr size_t kEwf1HashDataSize = 36;
constexpr size_t kEwf1DigestDataSize = 80;
constexpr uint32_t kEwf1ChunkCompressedFlag = 0x80000000u;
constexpr uint64_t kMaxChunkBytes = 64ull << 20;

// Legacy pre-v2.1 Byteback EWF constants (read-only fallback).
constexpr size_t kLegacyFileHeaderSize = 76;
constexpr size_t kLegacySectionHeaderSize = 40;
constexpr size_t kLegacySectionFlagsOffset = 32;

const uint8_t kEvfSig[8] = {'E', 'V', 'F', 0x09, 0x0D, 0x0A, 0xFF, 0x00};

uint16_t rdU16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t rdU32(const uint8_t* p) {
    uint32_t v = 0;
    for (int i = 3; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

uint64_t rdU64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

uint32_t calcAdler32(const uint8_t* data, size_t len) {
    uLong a = ::adler32(0L, Z_NULL, 0); // Initial Adler-32 value = 1.
    size_t off = 0;
    while (off < len) {
        const uInt step = static_cast<uInt>(std::min<size_t>(len - off, 0x40000000u));
        a = ::adler32(a, data + off, step);
        off += step;
    }
    return static_cast<uint32_t>(a);
}

std::string formatMd5Hex(const uint8_t digest[16]) {
    static const char kHex[] = "0123456789abcdef";
    char hex[33];
    for (int i = 0; i < 16; ++i) {
        hex[i * 2] = kHex[digest[i] >> 4];
        hex[i * 2 + 1] = kHex[digest[i] & 0x0Fu];
    }
    hex[32] = '\0';
    return std::string(hex);
}

bool readExact(ByteSource& src, uint64_t off, uint8_t* buf, size_t len, std::string& err) {
    if (len == 0) return true;
    if (!src.read(off, buf, len)) {
        err = src.lastError().empty() ? "read failed" : src.lastError();
        return false;
    }
    return true;
}

// Standard zlib inflate (windowBits = 15): verifies zlib header + Adler-32.
bool inflateChunkZlib(const uint8_t* in, size_t inLen,
                      uint8_t* out, size_t outCap, size_t& outProduced) {
    outProduced = 0;
    z_stream zs{};
    if (inflateInit(&zs) != Z_OK) return false;
    zs.next_in = const_cast<Bytef*>(in);
    zs.avail_in = static_cast<uInt>(inLen);
    zs.next_out = out;
    zs.avail_out = static_cast<uInt>(outCap);
    const int rc = inflate(&zs, Z_FINISH);
    outProduced = outCap - zs.avail_out;
    inflateEnd(&zs);
    return rc == Z_STREAM_END;
}

// Legacy pre-v2.1 raw-deflate inflate (windowBits = -15).
bool inflateChunkRaw(const uint8_t* in, size_t inLen, uint8_t* out, size_t outLen) {
    z_stream zs{};
    if (inflateInit2_(&zs, -15, ZLIB_VERSION, static_cast<int>(sizeof(zs))) != Z_OK) {
        return false;
    }
    zs.next_in = const_cast<Bytef*>(in);
    zs.avail_in = static_cast<uInt>(inLen);
    zs.next_out = out;
    zs.avail_out = static_cast<uInt>(outLen);
    const int rc = inflate(&zs, Z_FINISH);
    inflateEnd(&zs);
    return rc == Z_STREAM_END && zs.avail_out == 0;
}

} // namespace

std::string ewfSegmentPath(const std::string& destPath, int number) {
    std::string base = destPath;
    const size_t slash = base.find_last_of("\\/");
    const size_t dot = base.find_last_of('.');
    if (dot != std::string::npos && (slash == std::string::npos || dot > slash)) {
        base = base.substr(0, dot);
    }
    if (number <= 99) {
        char buf[8];
        std::snprintf(buf, sizeof(buf), ".E%02d", number);
        return base + buf;
    }
    const int k = number - 100;
    const char first = static_cast<char>('E' + (k / (26 * 26)));
    const int rem = k % (26 * 26);
    const char a = static_cast<char>('A' + (rem / 26));
    const char b = static_cast<char>('A' + (rem % 26));
    std::string ext = ".";
    ext.push_back(first);
    ext.push_back(a);
    ext.push_back(b);
    return base + ext;
}

EwfReader::EwfReader() = default;
EwfReader::~EwfReader() { close(); }

void EwfReader::close() {
    segmentSources_.clear();
    chunks_.clear();
    cachedChunkIdx_ = UINT64_MAX;
    cachedChunkData_.clear();
    legacySegments_.clear();
    legacyMode_ = false;
    bytesPerSector_ = 0;
    sectorsPerChunk_ = 0;
    imageBytes_ = 0;
    md5Hex_.clear();
    acquiryErrors_.clear();
    basePath_.clear();
}

bool EwfReader::open(const std::string& pathOrUrl, std::string& err) {
    close();
    basePath_ = pathOrUrl;

    std::unique_ptr<ByteSource> firstSrc;
    if (isHttpUrl(pathOrUrl)) {
        firstSrc = openHttpByteSource(pathOrUrl, err);
    } else {
        firstSrc = openFileByteSource(pathOrUrl, err);
    }
    if (!firstSrc) return false;

    if (firstSrc->size() < kEwf1FileHeaderSize) {
        err = "not an EWF file";
        return false;
    }
    uint8_t fh[kEwf1FileHeaderSize]{};
    if (!readExact(*firstSrc, 0, fh, sizeof(fh), err)) return false;
    if (std::memcmp(fh, kEvfSig, 8) != 0) {
        err = "not an EWF file";
        return false;
    }

    // Standard EnCase EWF-E01: 13-byte header has fields_start == 0x01 and
    // fields_end == 0x0000. Legacy pre-v2.1 Byteback EWF has u32(76) at byte 8.
    if (fh[8] == 0x01u && fh[11] == 0x00u && fh[12] == 0x00u) {
        legacyMode_ = false;
        if (!parseAllSegmentsEwf1(pathOrUrl, std::move(firstSrc), err)) {
            close();
            return false;
        }
        return true;
    }

    if (firstSrc->size() >= kLegacyFileHeaderSize && rdU32(fh + 8) == kLegacyFileHeaderSize) {
        legacyMode_ = true;
        if (!parseAllSegmentsLegacy(pathOrUrl, std::move(firstSrc), err)) {
            close();
            return false;
        }
        return true;
    }

    err = "unrecognized EWF file header";
    return false;
}

// ===========================================================================
// Standard EnCase EWF-E01 (13B file header + 76B Adler-32-verified sections)
// ===========================================================================

bool EwfReader::parseSegmentEwf1(ByteSource& src,
                                 size_t segIndex,
                                 uint16_t expectedSegNum,
                                 bool firstSegment,
                                 bool& hasNextOut,
                                 std::string& err) {
    hasNextOut = false;
    const uint64_t fileSize = src.size();
    if (fileSize < kEwf1FileHeaderSize) {
        err = "EWF segment truncated";
        return false;
    }
    uint8_t fh[kEwf1FileHeaderSize]{};
    if (!readExact(src, 0, fh, sizeof(fh), err)) return false;
    if (std::memcmp(fh, kEvfSig, 8) != 0 || fh[8] != 0x01u ||
        fh[11] != 0x00u || fh[12] != 0x00u) {
        err = "invalid EWF segment file header";
        return false;
    }
    const uint16_t segNum = rdU16(fh + 9);
    if (segNum != expectedSegNum) {
        err = "unexpected EWF segment number";
        return false;
    }

    uint64_t off = kEwf1FileHeaderSize;
    bool sawAnySectors = false;
    bool hasPendingSectors = false;
    uint64_t pendingSectorsDataStart = 0;
    uint64_t pendingSectorsDataEnd = 0;
    bool tableParsedForPendingSectors = false;

    while (off + kEwf1SectionDescSize <= fileSize) {
        uint8_t desc[kEwf1SectionDescSize]{};
        if (!readExact(src, off, desc, sizeof(desc), err)) return false;

        const uint32_t storedAdler = rdU32(desc + 72);
        if (calcAdler32(desc, 72) != storedAdler) {
            err = "corrupt EWF section descriptor Adler-32";
            return false;
        }

        char type[17] = {0};
        std::memcpy(type, desc, 16);
        const uint64_t nextOff = rdU64(desc + 16);
        uint64_t secSize = rdU64(desc + 24);

        if (std::strcmp(type, "done") == 0) {
            if (nextOff != off || (secSize != kEwf1SectionDescSize && secSize != 0)) {
                err = "invalid EWF done section";
                return false;
            }
            hasNextOut = false;
            break;
        }
        if (std::strcmp(type, "next") == 0) {
            if (nextOff != off || (secSize != kEwf1SectionDescSize && secSize != 0)) {
                err = "invalid EWF next section";
                return false;
            }
            hasNextOut = true;
            break;
        }

        if (secSize == 0 && nextOff > off) {
            secSize = nextOff - off;
        }
        if (secSize < kEwf1SectionDescSize || secSize > fileSize - off) {
            err = "invalid EWF section size";
            return false;
        }
        if (nextOff != off + secSize) {
            err = "invalid EWF section next_offset";
            return false;
        }

        const uint64_t dataOff = off + kEwf1SectionDescSize;
        const uint64_t dataSize = secSize - kEwf1SectionDescSize;

        if (std::strcmp(type, "volume") == 0 || std::strcmp(type, "disk") == 0 ||
            std::strcmp(type, "data") == 0) {
            if (dataSize < kEwf1VolumeDataSize) {
                err = "truncated EWF volume section";
                return false;
            }
            uint8_t vol[kEwf1VolumeDataSize]{};
            if (!readExact(src, dataOff, vol, sizeof(vol), err)) return false;
            if (calcAdler32(vol, 1048) != rdU32(vol + 1048)) {
                err = "corrupt EWF volume section Adler-32";
                return false;
            }
            if (firstSegment || bytesPerSector_ == 0) {
                const uint32_t spc = rdU32(vol + 8);
                const uint32_t bps = rdU32(vol + 12);
                const uint64_t sectors = rdU64(vol + 16);
                if (bps == 0 || spc == 0 || sectors > UINT64_MAX / bps ||
                    static_cast<uint64_t>(spc) * bps > kMaxChunkBytes) {
                    err = "invalid EWF volume geometry";
                    return false;
                }
                bytesPerSector_ = bps;
                sectorsPerChunk_ = spc;
                imageBytes_ = sectors * bps;
            }
        } else if (std::strcmp(type, "sectors") == 0) {
            hasPendingSectors = true;
            pendingSectorsDataStart = dataOff;
            pendingSectorsDataEnd = off + secSize;
            tableParsedForPendingSectors = false;
            sawAnySectors = true;
        } else if (std::strcmp(type, "table") == 0 || std::strcmp(type, "table2") == 0) {
            if (dataSize < kEwf1TableHeaderSize || dataSize > (128ull << 20)) {
                err = "invalid EWF table section size";
                return false;
            }
            std::vector<uint8_t> tbl(static_cast<size_t>(dataSize));
            if (!readExact(src, dataOff, tbl.data(), tbl.size(), err)) return false;

            if (calcAdler32(tbl.data(), 20) != rdU32(tbl.data() + 20)) {
                err = "corrupt EWF table header Adler-32";
                return false;
            }
            const uint32_t entryCount = rdU32(tbl.data() + 0);
            const uint64_t baseOffset = rdU64(tbl.data() + 8);

            if (entryCount > 0) {
                const uint64_t entriesBytes = static_cast<uint64_t>(entryCount) * 4ull;
                if (entriesBytes > dataSize - kEwf1TableHeaderSize ||
                    dataSize - kEwf1TableHeaderSize - entriesBytes < 4ull) {
                    err = "EWF table entry count exceeds section size";
                    return false;
                }
                const uint32_t expectEntriesAdler =
                    rdU32(tbl.data() + kEwf1TableHeaderSize + entriesBytes);
                if (calcAdler32(tbl.data() + kEwf1TableHeaderSize,
                                static_cast<size_t>(entriesBytes)) != expectEntriesAdler) {
                    err = "corrupt EWF table entries Adler-32";
                    return false;
                }
            } else if (dataSize >= kEwf1TableHeaderSize + 4) {
                if (calcAdler32(nullptr, 0) != rdU32(tbl.data() + kEwf1TableHeaderSize)) {
                    err = "corrupt EWF empty table Adler-32";
                    return false;
                }
            }

            if (!tableParsedForPendingSectors) {
                if (entryCount > 0) {
                    if (!hasPendingSectors) {
                        err = "EWF table without preceding sectors section";
                        return false;
                    }
                    chunks_.reserve(chunks_.size() + entryCount);
                    for (uint32_t i = 0; i < entryCount; ++i) {
                        const uint32_t rawEntry =
                            rdU32(tbl.data() + kEwf1TableHeaderSize + static_cast<size_t>(i) * 4);
                        const bool isComp = (rawEntry & kEwf1ChunkCompressedFlag) != 0;
                        const uint64_t relOff = rawEntry & ~kEwf1ChunkCompressedFlag;
                        if (relOff > UINT64_MAX - baseOffset) {
                            err = "EWF table offset overflow";
                            return false;
                        }
                        const uint64_t absOff = baseOffset + relOff;
                        if (absOff < pendingSectorsDataStart || absOff >= pendingSectorsDataEnd) {
                            err = "EWF chunk offset outside sectors section";
                            return false;
                        }
                        uint64_t nextAbsOff = pendingSectorsDataEnd;
                        if (i + 1 < entryCount) {
                            const uint32_t nextRaw =
                                rdU32(tbl.data() + kEwf1TableHeaderSize +
                                      static_cast<size_t>(i + 1) * 4);
                            const uint64_t nextRel = nextRaw & ~kEwf1ChunkCompressedFlag;
                            if (nextRel > UINT64_MAX - baseOffset) {
                                err = "EWF table next offset overflow";
                                return false;
                            }
                            nextAbsOff = baseOffset + nextRel;
                        }
                        if (nextAbsOff < absOff || nextAbsOff > pendingSectorsDataEnd ||
                            nextAbsOff - absOff > kMaxChunkBytes + 4096ull) {
                            err = "invalid EWF chunk extent";
                            return false;
                        }
                        Ewf1ChunkLoc loc;
                        loc.segmentIdx = segIndex;
                        loc.fileOffset = absOff;
                        loc.storedSize = static_cast<uint32_t>(nextAbsOff - absOff);
                        loc.compressed = isComp;
                        chunks_.push_back(loc);
                    }
                }
                tableParsedForPendingSectors = true;
            }
        } else if (std::strcmp(type, "error2") == 0) {
            if (dataSize < kEwf1Error2HeaderSize || dataSize > (64ull << 20)) {
                err = "invalid EWF error2 section size";
                return false;
            }
            std::vector<uint8_t> ed(static_cast<size_t>(dataSize));
            if (!readExact(src, dataOff, ed.data(), ed.size(), err)) return false;
            if (calcAdler32(ed.data(), 516) != rdU32(ed.data() + 516)) {
                err = "corrupt EWF error2 header Adler-32";
                return false;
            }
            const uint32_t count = rdU32(ed.data());
            if (count > 0 &&
                static_cast<uint64_t>(count) <= (dataSize - kEwf1Error2HeaderSize) / 8ull &&
                kEwf1Error2HeaderSize + 8ull * count + 4ull <= dataSize) {
                const uint64_t entriesBytes = 8ull * count;
                const uint32_t storedEntriesAdler =
                    rdU32(ed.data() + kEwf1Error2HeaderSize + entriesBytes);
                if (calcAdler32(ed.data() + kEwf1Error2HeaderSize,
                                static_cast<size_t>(entriesBytes)) != storedEntriesAdler) {
                    err = "corrupt EWF error2 entries Adler-32";
                    return false;
                }
                for (uint32_t i = 0; i < count; ++i) {
                    const uint8_t* e = ed.data() + kEwf1Error2HeaderSize + 8ull * i;
                    acquiryErrors_.emplace_back(rdU32(e), rdU32(e + 4));
                }
            }
        } else if (std::strcmp(type, "hash") == 0) {
            if (dataSize < kEwf1HashDataSize) {
                err = "truncated EWF hash section";
                return false;
            }
            uint8_t hd[kEwf1HashDataSize]{};
            if (!readExact(src, dataOff, hd, sizeof(hd), err)) return false;
            if (calcAdler32(hd, 32) != rdU32(hd + 32)) {
                err = "corrupt EWF hash section Adler-32";
                return false;
            }
            md5Hex_ = formatMd5Hex(hd);
        } else if (std::strcmp(type, "digest") == 0) {
            if (dataSize < kEwf1DigestDataSize) {
                err = "truncated EWF digest section";
                return false;
            }
            uint8_t dd[kEwf1DigestDataSize]{};
            if (!readExact(src, dataOff, dd, sizeof(dd), err)) return false;
            if (calcAdler32(dd, 76) != rdU32(dd + 76)) {
                err = "corrupt EWF digest section Adler-32";
                return false;
            }
            md5Hex_ = formatMd5Hex(dd);
        }

        off = nextOff;
    }

    if (!sawAnySectors) {
        err = "missing sectors section";
        return false;
    }
    if (firstSegment && bytesPerSector_ == 0) {
        err = "missing volume geometry";
        return false;
    }
    return true;
}

bool EwfReader::parseAllSegmentsEwf1(const std::string& firstPath,
                                     std::unique_ptr<ByteSource> firstSrc,
                                     std::string& err) {
    uint16_t segNum = 1;
    std::unique_ptr<ByteSource> curSrc = std::move(firstSrc);

    while (true) {
        const size_t segIdx = segmentSources_.size();
        segmentSources_.push_back(std::move(curSrc));
        bool hasNext = false;
        if (!parseSegmentEwf1(*segmentSources_[segIdx], segIdx, segNum, segNum == 1, hasNext, err)) {
            return false;
        }
        if (!hasNext) break;
        if (segNum == 65535u) {
            err = "EWF segment count exceeds limit";
            return false;
        }
        ++segNum;
        const std::string nextPath = ewfSegmentPath(firstPath, segNum);
        if (isHttpUrl(firstPath)) {
            curSrc = openHttpByteSource(nextPath, err);
        } else {
            curSrc = openFileByteSource(nextPath, err);
        }
        if (!curSrc) return false;
    }

    if (imageBytes_ == 0 && bytesPerSector_ > 0 && sectorsPerChunk_ > 0) {
        imageBytes_ = static_cast<uint64_t>(chunks_.size()) * sectorsPerChunk_ * bytesPerSector_;
    }
    return true;
}

bool EwfReader::decodeChunkEwf1(uint64_t chunkIdx, std::string& err) const {
    if (chunkIdx >= chunks_.size()) {
        err = "chunk index out of range";
        return false;
    }
    const Ewf1ChunkLoc& loc = chunks_[static_cast<size_t>(chunkIdx)];
    if (loc.segmentIdx >= segmentSources_.size()) {
        err = "invalid chunk segment index";
        return false;
    }
    const uint64_t chunkBytes =
        static_cast<uint64_t>(sectorsPerChunk_ ? sectorsPerChunk_ : 128) * bytesPerSector_;
    const uint64_t chunkStartImg = chunkIdx * chunkBytes;
    if (chunkStartImg >= imageBytes_) {
        err = "chunk index past image end";
        return false;
    }
    const uint64_t maxPlain = std::min<uint64_t>(chunkBytes, imageBytes_ - chunkStartImg);

    std::vector<uint8_t> raw(loc.storedSize);
    if (!readExact(*segmentSources_[loc.segmentIdx], loc.fileOffset, raw.data(), raw.size(), err)) {
        return false;
    }

    if (loc.compressed) {
        cachedChunkData_.assign(static_cast<size_t>(chunkBytes), 0);
        size_t produced = 0;
        if (!inflateChunkZlib(raw.data(), raw.size(),
                              cachedChunkData_.data(), cachedChunkData_.size(), produced)) {
            err = "EWF chunk zlib decompression failed";
            cachedChunkData_.clear();
            cachedChunkIdx_ = UINT64_MAX;
            return false;
        }
        if (chunkIdx + 1 < chunks_.size() && produced != static_cast<size_t>(chunkBytes)) {
            err = "EWF compressed chunk size mismatch";
            cachedChunkData_.clear();
            cachedChunkIdx_ = UINT64_MAX;
            return false;
        }
        cachedChunkData_.resize(std::min<size_t>(produced, static_cast<size_t>(maxPlain)));
    } else {
        if (raw.size() < 4) {
            err = "EWF uncompressed chunk missing Adler-32";
            cachedChunkData_.clear();
            cachedChunkIdx_ = UINT64_MAX;
            return false;
        }
        const size_t plainLen = raw.size() - 4;
        if (plainLen > static_cast<size_t>(chunkBytes)) {
            err = "EWF uncompressed chunk exceeds chunk size";
            cachedChunkData_.clear();
            cachedChunkIdx_ = UINT64_MAX;
            return false;
        }
        const uint32_t storedAdler = rdU32(raw.data() + plainLen);
        if (calcAdler32(raw.data(), plainLen) != storedAdler) {
            err = "EWF uncompressed chunk Adler-32 mismatch";
            cachedChunkData_.clear();
            cachedChunkIdx_ = UINT64_MAX;
            return false;
        }
        if (chunkIdx + 1 < chunks_.size() && plainLen != static_cast<size_t>(chunkBytes)) {
            err = "EWF uncompressed chunk size mismatch";
            cachedChunkData_.clear();
            cachedChunkIdx_ = UINT64_MAX;
            return false;
        }
        const size_t validLen = std::min<size_t>(plainLen, static_cast<size_t>(maxPlain));
        cachedChunkData_.assign(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(validLen));
    }

    cachedChunkIdx_ = chunkIdx;
    return true;
}

bool EwfReader::readEwf1(uint64_t offsetBytes, uint8_t* buf, size_t len, std::string& err) {
    const uint64_t chunkBytes =
        static_cast<uint64_t>(sectorsPerChunk_ ? sectorsPerChunk_ : 128) * bytesPerSector_;
    size_t done = 0;
    while (done < len) {
        const uint64_t pos = offsetBytes + done;
        const uint64_t chunkIdx = pos / chunkBytes;
        if (chunkIdx >= chunks_.size()) {
            err = "offset outside segment map";
            return false;
        }
        if (cachedChunkIdx_ != chunkIdx) {
            if (!decodeChunkEwf1(chunkIdx, err)) return false;
        }
        const uint64_t inChunk = pos - chunkIdx * chunkBytes;
        if (inChunk >= cachedChunkData_.size()) {
            err = "offset past written chunk data";
            return false;
        }
        const size_t avail = static_cast<size_t>(cachedChunkData_.size() - inChunk);
        const size_t take = std::min<size_t>(len - done, avail);
        std::memcpy(buf + done, cachedChunkData_.data() + inChunk, take);
        done += take;
    }
    return true;
}

// ===========================================================================
// Legacy pre-v2.1 Byteback EWF fallback (read-only compatibility: 76B+40B)
// ===========================================================================

bool EwfReader::parseSegmentLegacy(ByteSource& src,
                                   bool firstSegment,
                                   LegacySegmentMap& out,
                                   std::string& err) {
    std::vector<uint8_t> fh(kLegacyFileHeaderSize);
    if (!readExact(src, 0, fh.data(), fh.size(), err)) return false;
    if (std::memcmp(fh.data(), kEvfSig, 8) != 0) {
        err = "not an EWF file";
        return false;
    }

    uint64_t off = kLegacyFileHeaderSize;
    const uint64_t fileSize = src.size();
    bool sawSectors = false;

    while (off + kLegacySectionHeaderSize <= fileSize) {
        std::vector<uint8_t> sh(kLegacySectionHeaderSize);
        if (!readExact(src, off, sh.data(), sh.size(), err)) return false;
        char type[17] = {0};
        std::memcpy(type, sh.data(), 16);
        const uint64_t secSize = rdU64(sh.data() + 24);
        if (secSize < kLegacySectionHeaderSize || secSize > fileSize - off) {
            err = "invalid section size";
            return false;
        }

        if (std::strcmp(type, "disk") == 0 && firstSegment) {
            std::vector<uint8_t> vol(104);
            if (!readExact(src, off + kLegacySectionHeaderSize, vol.data(), vol.size(), err)) {
                return false;
            }
            const uint32_t bps = rdU32(vol.data() + 8);
            const uint64_t sectors = rdU64(vol.data() + 12);
            const uint32_t spc = rdU32(vol.data() + 4);
            if (bps == 0 || sectors > UINT64_MAX / bps ||
                static_cast<uint64_t>(spc) * bps > kMaxChunkBytes) {
                err = "invalid volume geometry";
                return false;
            }
            bytesPerSector_ = bps;
            sectorsPerChunk_ = spc;
            imageBytes_ = sectors * bps;
        } else if (std::strcmp(type, "sectors") == 0) {
            out.sectorsDataOffset = off + kLegacySectionHeaderSize;
            out.sectorsDataBytes = secSize - kLegacySectionHeaderSize;
            out.chunkCompression = sh[kLegacySectionFlagsOffset];
            sawSectors = true;
        } else if (std::strcmp(type, "table") == 0) {
            const uint64_t tableBytes = secSize - kLegacySectionHeaderSize;
            if (tableBytes >= 8 && tableBytes % 4 == 0 && tableBytes <= (128ull << 20)) {
                std::vector<uint8_t> tbl(static_cast<size_t>(tableBytes));
                if (!readExact(src, off + kLegacySectionHeaderSize, tbl.data(), tbl.size(), err)) {
                    return false;
                }
                size_t entries = tbl.size() / 4;
                while (entries > 1 && rdU32(tbl.data() + (entries - 1) * 4) == 0) --entries;
                out.chunkTable.clear();
                if (entries >= 2) {
                    out.chunkTable.reserve(entries - 1);
                    for (size_t i = 0; i + 1 < entries; ++i) {
                        out.chunkTable.push_back(rdU32(tbl.data() + i * 4));
                    }
                }
            }
        } else if (std::strcmp(type, "error") == 0) {
            const uint64_t errBytes = secSize - kLegacySectionHeaderSize;
            if (errBytes <= (64ull << 20)) {
                std::vector<uint8_t> ed(static_cast<size_t>(errBytes));
                if (!readExact(src, off + kLegacySectionHeaderSize, ed.data(), ed.size(), err)) {
                    return false;
                }
                if (ed.size() >= 4) {
                    const uint32_t count = rdU32(ed.data());
                    if (static_cast<uint64_t>(count) <= (ed.size() - 4) / 16ull) {
                        for (uint32_t i = 0; i < count; ++i) {
                            const uint8_t* e = ed.data() + 4 + 16ull * i;
                            acquiryErrors_.emplace_back(rdU64(e), rdU64(e + 8));
                        }
                    }
                }
            }
        } else if (std::strcmp(type, "digest") == 0) {
            uint8_t digest[16]{};
            if (!readExact(src, off + kLegacySectionHeaderSize, digest, sizeof(digest), err)) {
                return false;
            }
            md5Hex_ = formatMd5Hex(digest);
        } else if (std::strcmp(type, "done") == 0) {
            break;
        }
        off += secSize;
    }

    if (!sawSectors) {
        err = "missing sectors section";
        return false;
    }
    if (firstSegment && bytesPerSector_ == 0) {
        err = "missing disk geometry";
        return false;
    }
    return true;
}

bool EwfReader::parseAllSegmentsLegacy(const std::string& firstPath,
                                       std::unique_ptr<ByteSource> firstSrc,
                                       std::string& err) {
    std::vector<uint8_t> fh(kLegacyFileHeaderSize);
    if (!readExact(*firstSrc, 0, fh.data(), fh.size(), err)) return false;
    const uint16_t totalSegs = static_cast<uint16_t>(rdU32(fh.data() + 0x12) & 0xFFFFu);
    if (totalSegs == 0) {
        err = "invalid segment count";
        return false;
    }

    uint64_t imageCursor = 0;
    for (uint16_t seg = 1; seg <= totalSegs; ++seg) {
        LegacySegmentMap sm;
        if (seg == 1) {
            sm.source = std::move(firstSrc);
        } else {
            const std::string path = ewfSegmentPath(firstPath, seg);
            if (isHttpUrl(firstPath)) {
                sm.source = openHttpByteSource(path, err);
            } else {
                sm.source = openFileByteSource(path, err);
            }
            if (!sm.source) return false;
        }
        sm.imageBaseOffset = imageCursor;
        if (!parseSegmentLegacy(*sm.source, seg == 1, sm, err)) return false;
        if (sm.chunkCompression) {
            const uint64_t chunkBytes =
                static_cast<uint64_t>(sectorsPerChunk_ ? sectorsPerChunk_ : 128) * bytesPerSector_;
            imageCursor += static_cast<uint64_t>(sm.chunkTable.size()) * chunkBytes;
        } else {
            imageCursor += sm.sectorsDataBytes;
        }
        legacySegments_.push_back(std::move(sm));
    }

    if (imageBytes_ == 0) imageBytes_ = imageCursor;
    return true;
}

bool EwfReader::inflateChunkLegacy(LegacySegmentMap& seg, uint64_t idx, std::string& err) const {
    const uint64_t chunkBytes =
        static_cast<uint64_t>(sectorsPerChunk_ ? sectorsPerChunk_ : 128) * bytesPerSector_;
    if (idx >= seg.chunkTable.size()) {
        err = "chunk index out of range";
        return false;
    }
    const uint64_t remaining =
        imageBytes_ > seg.imageBaseOffset ? imageBytes_ - seg.imageBaseOffset : 0;
    const uint64_t offsetInSeg = idx * chunkBytes;
    if (offsetInSeg >= remaining) {
        err = "chunk index past image end";
        return false;
    }
    const uint64_t expectedPlain = std::min<uint64_t>(chunkBytes, remaining - offsetInSeg);

    const uint64_t compOff = seg.chunkTable[static_cast<size_t>(idx)];
    const uint64_t compEnd = idx + 1 < seg.chunkTable.size()
                                 ? seg.chunkTable[static_cast<size_t>(idx + 1)]
                                 : seg.sectorsDataBytes;
    if (compEnd < compOff || compEnd > seg.sectorsDataBytes) {
        err = "invalid chunk extent";
        return false;
    }
    const size_t compLen = static_cast<size_t>(compEnd - compOff);
    std::vector<uint8_t> comp(compLen);
    if (!readExact(*seg.source, seg.sectorsDataOffset + compOff, comp.data(), comp.size(), err)) {
        return false;
    }

    seg.cachedData.assign(static_cast<size_t>(expectedPlain), 0);
    if (!inflateChunkRaw(comp.data(), comp.size(), seg.cachedData.data(), seg.cachedData.size())) {
        err = "chunk decompression failed";
        seg.cachedData.clear();
        seg.cachedChunk = UINT64_MAX;
        return false;
    }
    seg.cachedChunk = idx;
    return true;
}

bool EwfReader::readLegacy(uint64_t offsetBytes, uint8_t* buf, size_t len, std::string& err) {
    size_t done = 0;
    while (done < len) {
        const uint64_t pos = offsetBytes + done;
        LegacySegmentMap* seg = nullptr;
        for (auto& s : legacySegments_) {
            const uint64_t segImageEnd =
                s.chunkCompression
                    ? std::min<uint64_t>(
                          imageBytes_,
                          s.imageBaseOffset +
                              static_cast<uint64_t>(s.chunkTable.size()) *
                                  (sectorsPerChunk_ ? sectorsPerChunk_ : 128) * bytesPerSector_)
                    : s.imageBaseOffset + s.sectorsDataBytes;
            if (pos >= s.imageBaseOffset && pos < segImageEnd) {
                seg = &s;
                break;
            }
        }
        if (!seg) {
            err = "offset outside segment map";
            return false;
        }
        const uint64_t local = pos - seg->imageBaseOffset;

        if (seg->chunkCompression == 0) {
            const size_t take = static_cast<size_t>(
                std::min<uint64_t>(len - done, seg->sectorsDataBytes - local));
            if (!seg->source->read(seg->sectorsDataOffset + local, buf + done, take)) {
                err = seg->source->lastError();
                return false;
            }
            done += take;
            continue;
        }

        const uint64_t chunkBytes =
            static_cast<uint64_t>(sectorsPerChunk_ ? sectorsPerChunk_ : 128) * bytesPerSector_;
        const uint64_t chunkIdx = local / chunkBytes;
        if (seg->cachedChunk != chunkIdx) {
            if (!inflateChunkLegacy(*seg, chunkIdx, err)) return false;
        }
        const uint64_t inChunk = local - chunkIdx * chunkBytes;
        const size_t avail = static_cast<size_t>(seg->cachedData.size() - inChunk);
        const size_t take = std::min<size_t>(len - done, avail);
        std::memcpy(buf + done, seg->cachedData.data() + inChunk, take);
        done += take;
    }
    return true;
}

bool EwfReader::read(uint64_t offsetBytes, uint8_t* buf, size_t len, std::string& err) {
    if (!isOpen() || !buf) {
        err = "ewf not open";
        return false;
    }
    if (offsetBytes > imageBytes_ || len > imageBytes_ - offsetBytes) {
        err = "read past image end";
        return false;
    }
    if (len == 0) return true;
    return legacyMode_ ? readLegacy(offsetBytes, buf, len, err)
                       : readEwf1(offsetBytes, buf, len, err);
}

bool EwfReader::verifyDigest() {
    if (!isOpen() || md5Hex_.empty()) return false;

    crypto::Md5 ctx;
    std::vector<uint8_t> buf(static_cast<size_t>(std::min<uint64_t>(imageBytes_, 1u << 20)));
    if (buf.empty()) return false;

    uint64_t off = 0;
    while (off < imageBytes_) {
        const size_t take = static_cast<size_t>(std::min<uint64_t>(buf.size(), imageBytes_ - off));
        std::string err;
        if (!read(off, buf.data(), take, err)) return false;
        ctx.update(buf.data(), take);
        off += take;
    }

    const std::string got = ctx.finalHex();
    if (got.size() != md5Hex_.size()) return false;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < got.size(); ++i) {
        diff |= static_cast<uint8_t>(got[i] ^ md5Hex_[i]);
    }
    return diff == 0;
}

} // namespace byteback
