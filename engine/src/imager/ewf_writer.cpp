// EnCase EWF-E01 (libewf-compatible) multi-segment writer — see imager/ewf_writer.h.
#include "imager/ewf_writer.h"
#include "recovery/path_util.h"

#include "zlib.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>

namespace byteback {

namespace {

constexpr size_t kFileHeaderSize = 13;
constexpr size_t kSectionDescriptorSize = 76;
constexpr size_t kVolumeDataSize = 1052;
constexpr size_t kTableHeaderSize = 24;
constexpr size_t kError2HeaderSize = 520;
constexpr size_t kHashDataSize = 36;
constexpr uint64_t kMaxTableOffset = 0x7FFFFFFFull;
constexpr uint64_t kDefaultMaxSectorsBytes = 0x7FFF0000ull;
constexpr uint32_t kChunkCompressedFlag = 0x80000000u;

void putLe16(uint8_t* p, uint16_t x) {
    p[0] = static_cast<uint8_t>(x & 0xFFu);
    p[1] = static_cast<uint8_t>((x >> 8) & 0xFFu);
}

void putLe32(uint8_t* p, uint32_t x) {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>((x >> (8 * i)) & 0xFFu);
}

void putLe64(uint8_t* p, uint64_t x) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((x >> (8 * i)) & 0xFFu);
}

void appendLe32(std::vector<uint8_t>& v, uint32_t x) {
    for (int i = 0; i < 4; ++i) v.push_back(static_cast<uint8_t>((x >> (8 * i)) & 0xFFu));
}

void appendLe64(std::vector<uint8_t>& v, uint64_t x) {
    for (int i = 0; i < 8; ++i) v.push_back(static_cast<uint8_t>((x >> (8 * i)) & 0xFFu));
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

bool zlibCompress(const uint8_t* in, size_t inLen, int level, std::vector<uint8_t>& out) {
    uLongf bound = ::compressBound(static_cast<uLong>(inLen));
    out.resize(static_cast<size_t>(bound));
    if (::compress2(out.data(), &bound, in, static_cast<uLong>(inLen), level) != Z_OK) {
        out.clear();
        return false;
    }
    out.resize(static_cast<size_t>(bound));
    return true;
}

std::string sanitizeHeaderValue(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '\t' || c == '\r' || c == '\n' || c == '\0') {
            out.push_back(' ');
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::string formatEwfTimestampUtc() {
    const std::time_t now = std::time(nullptr);
    std::tm tmUtc{};
#ifdef _WIN32
    if (gmtime_s(&tmUtc, &now) != 0) return "1970 1 1 0 0 0";
#else
    if (gmtime_r(&now, &tmUtc) == nullptr) return "1970 1 1 0 0 0";
#endif
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%d %d %d %d %d %d",
                  tmUtc.tm_year + 1900, tmUtc.tm_mon + 1, tmUtc.tm_mday,
                  tmUtc.tm_hour, tmUtc.tm_min, tmUtc.tm_sec);
    return buf;
}

void generateEwfGuid(const std::string& destPath, uint64_t totalSectors,
                     uint32_t bytesPerSector, uint8_t guid[16]) {
    static std::atomic<uint64_t> counter{1};
    const uint64_t seq = counter.fetch_add(1, std::memory_order_relaxed);
    const uint64_t nowNs = static_cast<uint64_t>(
        std::chrono::high_resolution_clock::now().time_since_epoch().count());
    crypto::Md5 h;
    h.update(reinterpret_cast<const uint8_t*>(destPath.data()), destPath.size());
    uint8_t meta[28]{};
    putLe64(meta + 0, totalSectors);
    putLe32(meta + 8, bytesPerSector);
    putLe64(meta + 12, nowNs);
    putLe64(meta + 20, seq);
    h.update(meta, sizeof(meta));
    h.finalRaw(guid);
    // RFC 4122 version 4 / variant 1 UUID bits.
    guid[6] = static_cast<uint8_t>((guid[6] & 0x0Fu) | 0x40u);
    guid[8] = static_cast<uint8_t>((guid[8] & 0x3Fu) | 0x80u);
}

bool currentPos(std::fstream& f, uint64_t& posOut) {
    const std::streampos sp = f.tellp();
    if (sp < 0) return false;
    posOut = static_cast<uint64_t>(sp);
    return true;
}

} // namespace

EwfWriter::EwfWriter() = default;

EwfWriter::~EwfWriter() {
    if (outFile_.is_open()) outFile_.close();
}

bool EwfWriter::writeSectionDescriptor(const char* type,
                                       uint64_t nextOffset,
                                       uint64_t sectionSize) {
    uint8_t desc[kSectionDescriptorSize];
    std::memset(desc, 0, sizeof(desc));
    const size_t tlen = std::min<size_t>(15, std::strlen(type));
    std::memcpy(desc, type, tlen);
    putLe64(desc + 16, nextOffset);
    putLe64(desc + 24, sectionSize);
    // Bytes 32..71 are 40 zero padding bytes.
    putLe32(desc + 72, calcAdler32(desc, 72));
    outFile_.write(reinterpret_cast<const char*>(desc), sizeof(desc));
    return outFile_.good();
}

std::string EwfWriter::segmentPathFor(int number) const {
    std::string base = destPath_;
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

bool EwfWriter::startSegment(int number, bool first) {
    if (number < 1 || number > 65535) return false;
    const std::string path = segmentPathFor(number);
    outFile_.open(utf8Path(path),
                  std::ios::binary | std::ios::in | std::ios::out | std::ios::trunc);
    if (!outFile_.is_open()) return false;
    segmentNumber_ = number;
    segmentPaths_.push_back(path);
    chunkEntries_.clear();
    currentChunkBytes_ = 0;

    // 13-byte EnCase EWF-E01 File Header:
    //   0..7 : EVF\x09\x0d\x0a\xff\x00
    //   8    : 0x01 (fields start)
    //   9..10: segment_number (1-based uint16_t LE)
    //   11..12: 0x0000 (fields end)
    uint8_t fh[kFileHeaderSize]{};
    static const uint8_t kSig[8] = {'E', 'V', 'F', 0x09, 0x0D, 0x0A, 0xFF, 0x00};
    std::memcpy(fh, kSig, 8);
    fh[8] = 0x01u;
    putLe16(fh + 9, static_cast<uint16_t>(number));
    putLe16(fh + 11, 0u);
    outFile_.write(reinterpret_cast<const char*>(fh), sizeof(fh));
    if (!outFile_.good()) return false;

    if (first) {
        // `header` section: zlib-compressed (windowBits=15) EnCase header text.
        const std::string ts = formatEwfTimestampUtc();
#if defined(_WIN32)
        const char* osName = "Windows";
#elif defined(__APPLE__)
        const char* osName = "macOS";
#else
        const char* osName = "POSIX";
#endif
        const std::string descVal = opts_.notes.empty() ? opts_.serial : opts_.notes;
        std::string hdrText = "1\r\nmain\r\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\r\n";
        hdrText += sanitizeHeaderValue(opts_.caseNumber) + "\t";
        hdrText += sanitizeHeaderValue(opts_.evidenceNumber) + "\t";
        hdrText += sanitizeHeaderValue(descVal) + "\t";
        hdrText += sanitizeHeaderValue(opts_.examiner) + "\t";
        hdrText += sanitizeHeaderValue(opts_.notes) + "\t";
        hdrText += "Byteback 2.1\t";
        hdrText += osName;
        hdrText += "\t" + ts + "\t" + ts + "\t0\r\n\r\n";

        std::vector<uint8_t> hdrComp;
        if (!zlibCompress(reinterpret_cast<const uint8_t*>(hdrText.data()),
                          hdrText.size(), Z_DEFAULT_COMPRESSION, hdrComp)) {
            return false;
        }
        uint64_t hdrOff = 0;
        if (!currentPos(outFile_, hdrOff)) return false;
        const uint64_t hdrSecSize = kSectionDescriptorSize + hdrComp.size();
        if (!writeSectionDescriptor("header", hdrOff + hdrSecSize, hdrSecSize)) return false;
        outFile_.write(reinterpret_cast<const char*>(hdrComp.data()),
                       static_cast<std::streamsize>(hdrComp.size()));
        if (!outFile_.good()) return false;

        // `volume` section: 1052 bytes data (+ 76B descriptor = 1128 bytes).
        const uint64_t chunkCount64 =
            (totalSectors_ + opts_.sectorsPerChunk - 1) / opts_.sectorsPerChunk;
        const uint32_t chunkCount = chunkCount64 > 0xFFFFFFFFull
                                        ? 0xFFFFFFFFu
                                        : static_cast<uint32_t>(chunkCount64);
        uint8_t vol[kVolumeDataSize]{};
        vol[0] = 0x01u; // media_type = fixed disk
        putLe32(vol + 4, chunkCount);
        putLe32(vol + 8, opts_.sectorsPerChunk);
        putLe32(vol + 12, bytesPerSector_);
        putLe64(vol + 16, totalSectors_);
        // Offsets 24..35: CHS cylinders/heads/sectors = 0
        vol[36] = 0x01u; // media_flags = image
        uint8_t compFlag = 0x00u;
        if (opts_.compression >= 6) compFlag = 0x02u;      // best
        else if (opts_.compression >= 1) compFlag = 0x01u; // fast/good
        vol[52] = compFlag;
        putLe32(vol + 56, 1u); // error_granularity = 1 sector
        std::memcpy(vol + 64, volumeGuid_, 16);
        // Trailing Adler-32 over first 1048 bytes of volume data.
        putLe32(vol + 1048, calcAdler32(vol, 1048));

        uint64_t volOff = 0;
        if (!currentPos(outFile_, volOff)) return false;
        const uint64_t volSecSize = kSectionDescriptorSize + kVolumeDataSize;
        if (!writeSectionDescriptor("volume", volOff + volSecSize, volSecSize)) return false;
        outFile_.write(reinterpret_cast<const char*>(vol), sizeof(vol));
        if (!outFile_.good()) return false;
    }

    // Reserve 76-byte `sectors` section descriptor; patched on closeSegment().
    if (!currentPos(outFile_, sectorsSectionOffset_)) return false;
    sectorsDataStart_ = sectorsSectionOffset_ + kSectionDescriptorSize;
    uint8_t placeholder[kSectionDescriptorSize]{};
    outFile_.write(reinterpret_cast<const char*>(placeholder), sizeof(placeholder));
    return outFile_.good();
}

bool EwfWriter::flushChunk() {
    if (pendingChunk_.empty()) return true;

    std::vector<uint8_t> payload;
    bool isCompressed = false;

    if (opts_.compression > 0) {
        const int level = static_cast<int>(std::min<uint32_t>(opts_.compression, 9u));
        std::vector<uint8_t> comp;
        if (zlibCompress(pendingChunk_.data(), pendingChunk_.size(), level, comp) &&
            comp.size() < pendingChunk_.size()) {
            payload = std::move(comp);
            isCompressed = true;
        }
    }
    if (!isCompressed) {
        // Uncompressed chunk (or compression did not shrink): raw chunk bytes
        // followed immediately by 4-byte LE Adler-32 over the raw bytes.
        const uint32_t chunkAdler = calcAdler32(pendingChunk_.data(), pendingChunk_.size());
        payload.reserve(pendingChunk_.size() + 4);
        payload.insert(payload.end(), pendingChunk_.begin(), pendingChunk_.end());
        appendLe32(payload, chunkAdler);
    }

    // Clear staged plaintext BEFORE any segment rotation so closeSegment()
    // called inside rotateSegment() does not re-enter flushChunk().
    pendingChunk_.clear();

    if (currentChunkBytes_ > 0 &&
        (currentChunkBytes_ + payload.size() > maxSectorsSectionBytes_ ||
         currentChunkBytes_ + payload.size() > kMaxTableOffset)) {
        if (!rotateSegment()) return false;
    }
    if (currentChunkBytes_ > kMaxTableOffset) return false;

    const uint32_t entry = static_cast<uint32_t>(currentChunkBytes_) |
                           (isCompressed ? kChunkCompressedFlag : 0u);
    chunkEntries_.push_back(entry);

    outFile_.write(reinterpret_cast<const char*>(payload.data()),
                   static_cast<std::streamsize>(payload.size()));
    if (!outFile_.good()) return false;
    currentChunkBytes_ += payload.size();
    return true;
}

bool EwfWriter::closeSegment(bool isFinal, bool isAbort) {
    if (!outFile_.is_open()) return false;

    if (!flushChunk()) return false;

    const uint64_t sectorsSecSize = kSectionDescriptorSize + currentChunkBytes_;

    // Build `table` payload (and identical `table2` mirror):
    //   24-byte table header:
    //     [0..3]   u32 entry_count
    //     [4..7]   u32 0
    //     [8..15]  u64 base_offset (= sectorsDataStart_)
    //     [16..19] u32 0
    //     [20..23] u32 adler32(1, hdr, 20)
    //   entry_count * u32 entries (offset relative to base_offset | bit-31 comp flag)
    //   u32 entries_adler32 = adler32(1, entries, entry_count * 4)
    const uint32_t entryCount = static_cast<uint32_t>(chunkEntries_.size());
    std::vector<uint8_t> tableData;
    tableData.reserve(kTableHeaderSize + static_cast<size_t>(entryCount) * 4 + 4);
    uint8_t thdr[kTableHeaderSize]{};
    putLe32(thdr + 0, entryCount);
    putLe32(thdr + 4, 0u);
    putLe64(thdr + 8, sectorsDataStart_);
    putLe32(thdr + 16, 0u);
    putLe32(thdr + 20, calcAdler32(thdr, 20));
    tableData.insert(tableData.end(), thdr, thdr + kTableHeaderSize);
    for (uint32_t e : chunkEntries_) appendLe32(tableData, e);
    const uint32_t entriesAdler =
        calcAdler32(entryCount ? tableData.data() + kTableHeaderSize : nullptr,
                    static_cast<size_t>(entryCount) * 4);
    appendLe32(tableData, entriesAdler);

    const uint64_t tblSecSize = kSectionDescriptorSize + tableData.size();

    // `table` section
    uint64_t tblOff = 0;
    if (!currentPos(outFile_, tblOff)) return false;
    if (!writeSectionDescriptor("table", tblOff + tblSecSize, tblSecSize)) return false;
    outFile_.write(reinterpret_cast<const char*>(tableData.data()),
                   static_cast<std::streamsize>(tableData.size()));
    if (!outFile_.good()) return false;

    // `table2` mirror section
    uint64_t tbl2Off = 0;
    if (!currentPos(outFile_, tbl2Off)) return false;
    if (!writeSectionDescriptor("table2", tbl2Off + tblSecSize, tblSecSize)) return false;
    outFile_.write(reinterpret_cast<const char*>(tableData.data()),
                   static_cast<std::streamsize>(tableData.size()));
    if (!outFile_.good()) return false;

    if (isFinal) {
        // Optional `error2` acquiry-error section ahead of `hash`:
        //   520B header: u32 count, 512B zeros, u32 adler32(1, hdr, 516)
        //   count * {u32 firstSector, u32 sectorCount}
        //   u32 entries_adler32 = adler32(1, entries, count * 8)
        if (!acquiryErrors_.empty()) {
            const uint32_t errCount = static_cast<uint32_t>(acquiryErrors_.size());
            std::vector<uint8_t> errData;
            errData.reserve(kError2HeaderSize + static_cast<size_t>(errCount) * 8 + 4);
            uint8_t ehdr[kError2HeaderSize]{};
            putLe32(ehdr + 0, errCount);
            putLe32(ehdr + 516, calcAdler32(ehdr, 516));
            errData.insert(errData.end(), ehdr, ehdr + kError2HeaderSize);
            for (const auto& [start, count] : acquiryErrors_) {
                appendLe32(errData, static_cast<uint32_t>(std::min<uint64_t>(start, 0xFFFFFFFFull)));
                appendLe32(errData, static_cast<uint32_t>(std::min<uint64_t>(count, 0xFFFFFFFFull)));
            }
            const uint32_t errEntriesAdler = calcAdler32(
                errData.data() + kError2HeaderSize, static_cast<size_t>(errCount) * 8);
            appendLe32(errData, errEntriesAdler);

            uint64_t errOff = 0;
            if (!currentPos(outFile_, errOff)) return false;
            const uint64_t errSecSize = kSectionDescriptorSize + errData.size();
            if (!writeSectionDescriptor("error2", errOff + errSecSize, errSecSize)) return false;
            outFile_.write(reinterpret_cast<const char*>(errData.data()),
                           static_cast<std::streamsize>(errData.size()));
            if (!outFile_.good()) return false;
        }

        // `hash` section: 16B raw MD5 + 16B zeros + 4B Adler-32 over first 32B.
        uint8_t digest[16]{};
        imageMd5_.finalRaw(digest);
        static const char kHex[] = "0123456789abcdef";
        char hex[33];
        for (int i = 0; i < 16; ++i) {
            hex[i * 2] = kHex[digest[i] >> 4];
            hex[i * 2 + 1] = kHex[digest[i] & 0x0Fu];
        }
        hex[32] = '\0';
        finishedMd5Hex_ = hex;

        uint8_t hashData[kHashDataSize]{};
        std::memcpy(hashData, digest, 16);
        // Bytes 16..31 are zeros.
        putLe32(hashData + 32, calcAdler32(hashData, 32));

        uint64_t hashOff = 0;
        if (!currentPos(outFile_, hashOff)) return false;
        const uint64_t hashSecSize = kSectionDescriptorSize + kHashDataSize;
        if (!writeSectionDescriptor("hash", hashOff + hashSecSize, hashSecSize)) return false;
        outFile_.write(reinterpret_cast<const char*>(hashData), sizeof(hashData));
        if (!outFile_.good()) return false;

        // `done` section: next_offset == self_offset, section_size == 76.
        uint64_t doneOff = 0;
        if (!currentPos(outFile_, doneOff)) return false;
        if (!writeSectionDescriptor("done", doneOff, kSectionDescriptorSize)) return false;
    } else if (!isAbort) {
        // Non-final rotated segment terminates with `next` section:
        // next_offset == self_offset, section_size == 76.
        uint64_t nextOff = 0;
        if (!currentPos(outFile_, nextOff)) return false;
        if (!writeSectionDescriptor("next", nextOff, kSectionDescriptorSize)) return false;
    }

    // Patch the `sectors` section descriptor with its final size & Adler-32.
    uint64_t endPos = 0;
    if (!currentPos(outFile_, endPos)) return false;
    outFile_.seekp(static_cast<std::streamoff>(sectorsSectionOffset_), std::ios::beg);
    if (!writeSectionDescriptor("sectors", sectorsSectionOffset_ + sectorsSecSize, sectorsSecSize)) {
        return false;
    }
    outFile_.seekp(static_cast<std::streamoff>(endPos), std::ios::beg);
    outFile_.flush();
    const bool ok = outFile_.good();
    outFile_.close();
    return ok;
}

bool EwfWriter::rotateSegment() {
    if (!closeSegment(/*isFinal=*/false, /*isAbort=*/false)) return false;
    return startSegment(segmentNumber_ + 1, /*first=*/false);
}

bool EwfWriter::open(const std::string& destPath,
                     uint64_t totalSectors,
                     uint32_t bytesPerSector,
                     const EwfOptions& opts) {
    if (outFile_.is_open()) return false;
    if (bytesPerSector == 0 || opts.sectorsPerChunk == 0) return false;
    if (maxSectorsSectionBytes_ < 4096 || maxSectorsSectionBytes_ > kDefaultMaxSectorsBytes) {
        maxSectorsSectionBytes_ = kDefaultMaxSectorsBytes;
    }

    destPath_ = destPath;
    opts_ = opts;
    bytesPerSector_ = bytesPerSector;
    totalSectors_ = totalSectors;
    bytesWritten_ = 0;
    currentChunkBytes_ = 0;
    sectorsSectionOffset_ = 0;
    sectorsDataStart_ = 0;
    pendingChunk_.clear();
    chunkEntries_.clear();
    segmentPaths_.clear();
    imageMd5_ = crypto::Md5();
    finishedMd5Hex_.clear();
    generateEwfGuid(destPath_, totalSectors_, bytesPerSector_, volumeGuid_);
    return startSegment(1, /*first=*/true);
}

bool EwfWriter::write(const uint8_t* data, size_t length) {
    if (!outFile_.is_open() || length % bytesPerSector_ != 0) return false;
    if (length == 0) return true;
    if (!data) return false;

    const size_t chunkBytes = static_cast<size_t>(opts_.sectorsPerChunk) * bytesPerSector_;
    size_t pos = 0;
    while (pos < length) {
        const size_t space = chunkBytes - pendingChunk_.size();
        const size_t take = std::min<size_t>(space, length - pos);
        // MD5 digest is always over the uncompressed image bytes.
        imageMd5_.update(data + pos, take);
        pendingChunk_.insert(pendingChunk_.end(), data + pos, data + pos + take);
        bytesWritten_ += take;
        pos += take;
        if (pendingChunk_.size() == chunkBytes) {
            if (!flushChunk()) return false;
        }
    }
    return true;
}

bool EwfWriter::finish() {
    if (!outFile_.is_open() && segmentPaths_.empty()) return false;
    if (outFile_.is_open() && !closeSegment(/*isFinal=*/true, /*isAbort=*/false)) return false;
    return true;
}

bool EwfWriter::abort() {
    if (!outFile_.is_open() && segmentPaths_.empty()) return false;
    if (outFile_.is_open() && !closeSegment(/*isFinal=*/false, /*isAbort=*/true)) return false;
    return true;
}

} // namespace byteback
