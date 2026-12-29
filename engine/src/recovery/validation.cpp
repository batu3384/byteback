#include "recovery/validation.h"
#include "recovery/path_util.h"
#include "scan/discovery_sources.h"
#include "fs/refs_integrity.h"
#include "carver/file_validators.h"
#include "carver/structural_parsers.h"
#include "recovery/media_repair.h"
#include "byteback_io.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <new>
#include <vector>

namespace byteback {

namespace {

constexpr std::streamoff kMaxRepairFileBytes = 128ll * 1024ll * 1024ll;

uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint64_t readBe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | static_cast<uint64_t>(p[i]);
    return v;
}

bool isPrintableFourCC(const uint8_t* p) {
    for (int i = 0; i < 4; ++i) {
        if (p[i] < 0x20 || p[i] > 0x7E) return false;
    }
    return true;
}

bool isIsobmffExt(const std::string& ext) {
    return ext == "mp4" || ext == "mov" || ext == "m4v" || ext == "m4a" ||
           ext == "qt" || ext == "3gp" || ext == "heic" || ext == "avif" ||
           ext == "cr3" || ext == "braw";
}

bool isZipExt(const std::string& ext) {
    return ext == "zip" || ext == "docx" || ext == "xlsx" || ext == "pptx" ||
           ext == "odt" || ext == "ods" || ext == "odp" || ext == "epub" ||
           ext == "jar";
}

int validateZipStream(std::ifstream& in, uint64_t fileSize,
                      const uint8_t* head, size_t headLen,
                      const uint8_t* tail, size_t tailLen) {
    if (!head || headLen < 4 || fileSize < 4) return 0;
    if (head[0] != 'P' || head[1] != 'K' || head[2] != 0x03 || head[3] != 0x04) return 0;
    if (!tail || tailLen == 0) return carver::validateZip(head, headLen);

    const uint64_t tailStart = fileSize - static_cast<uint64_t>(tailLen);
    bool sawCentral = false;
    bool sawTruncEocd = false;
    for (size_t i = 0; i + 4 <= tailLen; ++i) {
        if (tail[i] == 'P' && tail[i + 1] == 'K') {
            if (tail[i + 2] == 0x01 && tail[i + 3] == 0x02) sawCentral = true;
            if (tail[i + 2] == 0x05 && tail[i + 3] == 0x06 && i + 22 > tailLen) sawTruncEocd = true;
        }
    }

    const auto eocd = carver::detail::locateZipEocd(tail, tailLen);
    if (!eocd.found) {
        if (sawTruncEocd && sawCentral) return 70;
        if (sawTruncEocd) return 50;
        if (sawCentral) return 60;
        return 30;
    }

    const uint64_t absCdEndLimit = tailStart + static_cast<uint64_t>(eocd.cdEndLimit);
    if (eocd.cdSize < 46ull || eocd.cdOffset > absCdEndLimit ||
        eocd.cdSize > absCdEndLimit - eocd.cdOffset) {
        return sawCentral ? 65 : 55;
    }

    auto readAt = [&](uint64_t offset, uint8_t* dst, size_t len) -> bool {
        if (offset > fileSize || len > fileSize - offset) return false;
        if (offset + len <= headLen) {
            std::memcpy(dst, head + static_cast<size_t>(offset), len);
            return true;
        }
        if (offset >= tailStart && offset + len <= fileSize) {
            std::memcpy(dst, tail + static_cast<size_t>(offset - tailStart), len);
            return true;
        }
        in.clear();
        if (!in.seekg(static_cast<std::streamoff>(offset), std::ios::beg)) return false;
        in.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(len));
        return static_cast<size_t>(in.gcount()) == len;
    };

    const uint64_t cdReadLen = std::min<uint64_t>(eocd.cdSize, uint64_t{4u << 20});
    std::vector<uint8_t> cdBuf(static_cast<size_t>(cdReadLen));
    if (!readAt(eocd.cdOffset, cdBuf.data(), cdBuf.size())) return 55;
    if (cdBuf.size() < 46 || cdBuf[0] != 'P' || cdBuf[1] != 'K' ||
        cdBuf[2] != 0x01 || cdBuf[3] != 0x02) {
        return sawCentral ? 65 : 55;
    }

    size_t pos = 0;
    size_t walked = 0;
    while (pos + 46 <= cdBuf.size() && walked < 256) {
        if (cdBuf[pos] != 'P' || cdBuf[pos + 1] != 'K' ||
            cdBuf[pos + 2] != 0x01 || cdBuf[pos + 3] != 0x02) {
            return 65;
        }
        const uint16_t nameLen = static_cast<uint16_t>(carver::readLe(cdBuf.data() + pos + 28, 2));
        const uint16_t extraLen = static_cast<uint16_t>(carver::readLe(cdBuf.data() + pos + 30, 2));
        const uint16_t commentLen = static_cast<uint16_t>(carver::readLe(cdBuf.data() + pos + 32, 2));
        const uint32_t localOff32 = carver::readLe(cdBuf.data() + pos + 42, 4);
        const size_t step = 46u + nameLen + extraLen + commentLen;
        if (pos + step > cdBuf.size()) {
            if (cdReadLen < eocd.cdSize && walked > 0) break;
            return 65;
        }
        if (localOff32 != 0xFFFFFFFFu && walked < 32) {
            uint8_t sig[4]{};
            if (!readAt(static_cast<uint64_t>(localOff32), sig, 4) ||
                sig[0] != 'P' || sig[1] != 'K' || sig[2] != 0x03 || sig[3] != 0x04) {
                return 65;
            }
        }
        pos += step;
        ++walked;
    }
    return walked > 0 ? 95 : 65;
}

int validatePdfStream(std::ifstream& in, uint64_t fileSize,
                      const uint8_t* head, size_t headLen,
                      const uint8_t* tail, size_t tailLen) {
    if (!head || headLen < 8 || fileSize < 8) return 0;
    if (std::memcmp(head, "%PDF-", 5) != 0) return 0;
    if (head[5] < '0' || head[5] > '9') return 20;
    if (!tail || tailLen == 0) return carver::validatePdf(head, headLen);

    bool sawObj = false;
    for (size_t i = 0; i + 3 < headLen; ++i) {
        if (head[i] == 'o' && head[i + 1] == 'b' && head[i + 2] == 'j') {
            sawObj = true;
            break;
        }
    }
    if (!sawObj) {
        for (size_t i = 0; i + 3 < tailLen; ++i) {
            if (tail[i] == 'o' && tail[i + 1] == 'b' && tail[i + 2] == 'j') {
                sawObj = true;
                break;
            }
        }
    }

    size_t eofPos = tailLen;
    size_t sxPos = tailLen;
    uint64_t xrefOff64 = 0;
    bool sawEof = false;
    const size_t eofScan = tailLen > 2048 ? tailLen - 2048 : 0;
    for (size_t i = eofScan; i + 5 <= tailLen; ++i) {
        if (std::memcmp(tail + i, "%%EOF", 5) == 0) {
            sawEof = true;
            break;
        }
    }
    if (!sawObj && !sawEof) return 25;
    if (!sawEof) return 55;
    if (!sawObj) return 50;

    if (!carver::detail::parsePdfTailStartxref(tail, tailLen, eofPos, sxPos, xrefOff64)) {
        return 70;
    }
    if (xrefOff64 >= fileSize) return 65;

    uint8_t probe[64]{};
    const size_t want = static_cast<size_t>(std::min<uint64_t>(sizeof(probe), fileSize - xrefOff64));
    if (want < 4) return 65;
    in.clear();
    if (!in.seekg(static_cast<std::streamoff>(xrefOff64), std::ios::beg)) return 65;
    in.read(reinterpret_cast<char*>(probe), static_cast<std::streamsize>(want));
    const size_t got = static_cast<size_t>(in.gcount());
    if (got < 4) return 65;
    if (carver::detail::isPdfXrefTableAt(probe, got, 0) ||
        carver::detail::isPdfObjectHeaderAt(probe, got, 0)) {
        return 92;
    }
    return 65;
}

bool isTiffRawExt(const std::string& ext) {
    return ext == "tif" || ext == "tiff" || ext == "dng" || ext == "nef" ||
           ext == "arw" || ext == "orf" || ext == "rw2" || ext == "cr2";
}

bool containsPngIend(const uint8_t* data, size_t size) {
    static const uint8_t kIendChunk[12] = {
        0x00, 0x00, 0x00, 0x00, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82
    };
    if (!data || size < sizeof(kIendChunk)) return false;
    for (size_t i = size - sizeof(kIendChunk); ; --i) {
        if (std::memcmp(data + i, kIendChunk, sizeof(kIendChunk)) == 0) return true;
        if (i == 0) break;
    }
    return false;
}

bool hasBoxInSlice(const uint8_t* data, size_t size, const char fourcc[4]) {
    if (!data || size < 8) return false;
    for (size_t i = size - 8; ; --i) {
        if (std::memcmp(data + i + 4, fourcc, 4) == 0) {
            uint64_t boxSize = readBe32(data + i);
            uint64_t hdrSize = 8;
            if (boxSize == 1) {
                if (i + 16 <= size) {
                    boxSize = readBe64(data + i + 8);
                    hdrSize = 16;
                } else {
                    boxSize = 0;
                }
            }
            if (boxSize >= hdrSize && boxSize <= static_cast<uint64_t>(size - i)) {
                return true;
            }
        }
        if (i == 0) break;
    }
    return false;
}

int scoreIsobmffFlags(const std::string& ext, bool hasFtyp, bool hasWideOpener,
                      bool hasMoov, bool hasMeta, bool hasMdat, bool mdatTruncated) {
    bool openerOk = hasFtyp;
    if (ext == "braw") openerOk = hasFtyp || (hasWideOpener && hasMdat);
    else if (ext == "mov" || ext == "qt") openerOk = hasFtyp || hasWideOpener || hasMoov;
    if (!openerOk) return 0;

    if (ext == "heic" || ext == "avif") {
        if (hasMeta || hasMoov) return mdatTruncated ? 50 : 90;
        return 40;
    }
    // MP4/MOV/M4V/M4A/QT/3GP/CR3/BRAW require a valid moov atom (head or tail).
    if (hasMoov) {
        if (mdatTruncated) return 50;
        return hasMdat ? 90 : 80;
    }
    return 45; // truncated / moov-less video must score < 60
}

int validateIsobmffBuffer(const std::string& ext, const uint8_t* data, size_t size) {
    if (!data || size < 8) return 0;
    bool hasFtyp = false;
    bool hasWideOpener = false;
    bool hasMoov = false;
    bool hasMeta = false;
    bool hasMdat = false;
    bool mdatTruncated = false;

    size_t off = 0;
    for (int boxes = 0; boxes < 4096 && off + 8 <= size; ++boxes) {
        if (!isPrintableFourCC(data + off + 4)) break;
        uint64_t boxSize = readBe32(data + off);
        uint64_t hdrSize = 8;
        if (boxSize == 1) {
            if (off + 16 > size) break;
            boxSize = readBe64(data + off + 8);
            hdrSize = 16;
        } else if (boxSize == 0) {
            boxSize = static_cast<uint64_t>(size - off);
        }
        if (boxSize < hdrSize) break;
        const bool truncated = boxSize > static_cast<uint64_t>(size - off);
        const char* type = reinterpret_cast<const char*>(data + off + 4);
        if (std::memcmp(type, "ftyp", 4) == 0) hasFtyp = true;
        else if (off == 0 && std::memcmp(type, "wide", 4) == 0) hasWideOpener = true;
        else if (std::memcmp(type, "moov", 4) == 0 && !truncated) hasMoov = true;
        else if (std::memcmp(type, "meta", 4) == 0 && !truncated) hasMeta = true;
        else if (std::memcmp(type, "mdat", 4) == 0) {
            hasMdat = true;
            if (truncated) mdatTruncated = true;
        }
        if (truncated) break;
        off += static_cast<size_t>(boxSize);
    }

    const size_t tailScan = std::min<size_t>(size, 65536u);
    if (!hasMoov && hasBoxInSlice(data + (size - tailScan), tailScan, "moov")) hasMoov = true;
    if (!hasMeta && (ext == "heic" || ext == "avif") &&
        hasBoxInSlice(data + (size - tailScan), tailScan, "meta")) {
        hasMeta = true;
    }

    return scoreIsobmffFlags(ext, hasFtyp, hasWideOpener, hasMoov, hasMeta, hasMdat, mdatTruncated);
}

int validateIsobmffStream(std::ifstream& in, uint64_t fileSize, const std::string& ext,
                          const uint8_t* head, size_t headLen,
                          const uint8_t* tail, size_t tailLen) {
    if (!head || headLen < 8 || fileSize < 8) return 0;
    bool hasFtyp = false;
    bool hasWideOpener = false;
    bool hasMoov = false;
    bool hasMeta = false;
    bool hasMdat = false;
    bool mdatTruncated = false;

    auto readAt = [&](uint64_t offset, uint8_t* dst, size_t len) -> bool {
        if (offset > fileSize || len > fileSize - offset) return false;
        if (offset + len <= headLen) {
            std::memcpy(dst, head + static_cast<size_t>(offset), len);
            return true;
        }
        in.clear();
        if (!in.seekg(static_cast<std::streamoff>(offset), std::ios::beg)) return false;
        in.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(len));
        return static_cast<size_t>(in.gcount()) == len;
    };

    uint64_t off = 0;
    uint8_t hdr[16];
    for (int boxes = 0; boxes < 4096 && off + 8 <= fileSize; ++boxes) {
        if (!readAt(off, hdr, 8)) break;
        if (!isPrintableFourCC(hdr + 4)) break;
        uint64_t boxSize = readBe32(hdr);
        uint64_t hdrSize = 8;
        if (boxSize == 1) {
            if (!readAt(off, hdr, 16)) break;
            boxSize = readBe64(hdr + 8);
            hdrSize = 16;
        } else if (boxSize == 0) {
            boxSize = fileSize - off;
        }
        if (boxSize < hdrSize) break;
        const bool truncated = boxSize > (fileSize - off);
        const char* type = reinterpret_cast<const char*>(hdr + 4);
        if (std::memcmp(type, "ftyp", 4) == 0) hasFtyp = true;
        else if (off == 0 && std::memcmp(type, "wide", 4) == 0) hasWideOpener = true;
        else if (std::memcmp(type, "moov", 4) == 0 && !truncated) hasMoov = true;
        else if (std::memcmp(type, "meta", 4) == 0 && !truncated) hasMeta = true;
        else if (std::memcmp(type, "mdat", 4) == 0) {
            hasMdat = true;
            if (truncated) mdatTruncated = true;
        }
        if (truncated) break;
        off += boxSize;
    }

    // Tail sample fallback (e.g. unaligned box chain with valid moov/meta in tail).
    if (!hasMoov && tail && tailLen >= 8 && hasBoxInSlice(tail, tailLen, "moov")) hasMoov = true;
    if (!hasMeta && (ext == "heic" || ext == "avif") &&
        tail && tailLen >= 8 && hasBoxInSlice(tail, tailLen, "meta")) {
        hasMeta = true;
    }

    return scoreIsobmffFlags(ext, hasFtyp, hasWideOpener, hasMoov, hasMeta, hasMdat, mdatTruncated);
}

bool bufferHasMoovAtom(const uint8_t* data, size_t size) {
    if (!data || size < 16) return false;
    size_t off = 0;
    for (int boxes = 0; boxes < 4096 && off + 8 <= size; ++boxes) {
        if (!isPrintableFourCC(data + off + 4)) break;
        uint64_t boxSize = readBe32(data + off);
        uint64_t hdrSize = 8;
        if (boxSize == 1) {
            if (off + 16 > size) break;
            boxSize = readBe64(data + off + 8);
            hdrSize = 16;
        } else if (boxSize == 0) {
            boxSize = static_cast<uint64_t>(size - off);
        }
        if (boxSize < hdrSize) break;
        const bool truncated = boxSize > static_cast<uint64_t>(size - off);
        if (std::memcmp(data + off + 4, "moov", 4) == 0 && !truncated) return true;
        if (truncated) break;
        off += static_cast<size_t>(boxSize);
    }
    const size_t tailScan = std::min<size_t>(size, 65536u);
    return hasBoxInSlice(data + (size - tailScan), tailScan, "moov");
}

int dispatchValidator(const std::string& ext, const uint8_t* data, size_t size) {
    using namespace carver;
    if (ext == "jpg" || ext == "jpeg") return validateJpeg(data, size);
    if (ext == "png") {
        const int score = validatePng(data, size);
        if (score >= 60 && !containsPngIend(data, size)) return 45;
        return score;
    }
    if (ext == "zip" || ext == "docx" || ext == "xlsx" || ext == "pptx" ||
        ext == "odt" || ext == "ods" || ext == "odp" || ext == "epub" ||
        ext == "jar") return validateZip(data, size);
    if (ext == "pdf") return validatePdf(data, size);
    if (ext == "gz" || ext == "gzip" || ext == "tgz") return validateGzip(data, size);
    if (ext == "riff") return validateRiff(data, size);
    if (ext == "bmp") return validateBmp(data, size);
    if (ext == "ts") return validateMpegTs(data, size);
    if (ext == "sqlite") return validateSqlite(data, size);
    if (ext == "db") {
        // Non-SQLite .db files (e.g. Windows Thumbs.db OLE2, thumbcache_*.db) must not fail as corrupt SQLite.
        if (data && size >= 16 && std::memcmp(data, "SQLite format 3\0", 16) == 0) {
            return validateSqlite(data, size);
        }
        return -1;
    }
    if (isIsobmffExt(ext)) return validateIsobmffBuffer(ext, data, size);
    return -1; // no structural validator — do not fail on unknown types
}

bool isCarveSource(const std::string& source) {
    return source == "carver" || source == "carver_bgc";
}

bool isMetadataRecoverSource(const std::string& source) {
    if (source.empty() || isCarveSource(source)) return false;
    if (isDiscoverySourceName(source)) return false;
    return true;
}

bool hasStructuralValidator(const std::string& ext) {
    return ext == "jpg" || ext == "jpeg" || ext == "png" || ext == "zip" ||
           ext == "docx" || ext == "xlsx" || ext == "pptx" || ext == "odt" ||
           ext == "ods" || ext == "odp" || ext == "epub" || ext == "jar" ||
           ext == "pdf" || ext == "gz" || ext == "gzip" || ext == "tgz" ||
           ext == "riff" || ext == "bmp" || ext == "ts" || ext == "sqlite" ||
           ext == "db" || isIsobmffExt(ext);
}

bool needsTailSample(const std::string& ext) {
    return ext == "zip" || ext == "docx" || ext == "xlsx" || ext == "pptx" ||
           ext == "odt" || ext == "ods" || ext == "odp" || ext == "epub" ||
           ext == "jar" || ext == "pdf" || ext == "png" || isIsobmffExt(ext);
}

void checkSizeConsistency(RecoveryResult& result, const FileRecord& record) {
    if (record.sizeBytes == 0 || result.bytesRecovered == 0) return;
    if (result.bytesRecovered >= record.sizeBytes) return;

    const uint64_t pct = (result.bytesRecovered * 100) / record.sizeBytes;
    const std::string partial = "partial recovery: " + std::to_string(result.bytesRecovered) +
                                " / " + std::to_string(record.sizeBytes) + " bytes";
    if (result.validationError.empty()) result.validationError = partial;
    else result.validationError += "; " + partial;
    if (result.validationScore < 0 || static_cast<uint64_t>(result.validationScore) > pct) {
        result.validationScore = static_cast<int>(pct);
    }

    // Deleted metadata hits with truncated payload must not report success.
    if (record.status == 0 && isMetadataRecoverSource(record.source) && pct < 90) {
        result.success = false;
        if (result.error.empty()) result.error = partial;
    }
}

void validateRecoveredStructure(RecoveryResult& result, const FileRecord& record) {
    const std::string& path = result.repairedPath.empty() ? result.destPath : result.repairedPath;
    const std::string ext = extensionFromRecord(record);
    if (!hasStructuralValidator(ext)) {
        std::error_code ec;
        const auto sz = std::filesystem::file_size(utf8Path(path), ec);
        if (ec) {
            result.validationScore = 0;
            result.validationError = "could not reopen recovered file";
            return;
        }
        if (sz == 0 && record.sizeBytes > 0) {
            result.validationScore = 0;
            result.validationError = "empty recovered file";
            result.success = false;
        }
        return;
    }

    std::ifstream in(utf8Path(path), std::ios::binary);
    if (!in) {
        result.validationScore = 0;
        result.validationError = "could not reopen recovered file";
        return;
    }

    constexpr size_t kMax = 1 << 20;
    std::vector<uint8_t> buf(kMax);
    in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(kMax));
    size_t n = static_cast<size_t>(in.gcount());
    if (n == 0) {
        result.validationScore = 0;
        result.validationError = "empty recovered file";
        result.success = false;
        return;
    }

    // ZIP EOCD / PDF %%EOF / PNG IEND / ISOBMFF tail moov live at the file end.
    // First-1-MiB-only used to fail intact archives/videos or falsely pass
    // truncated files larger than the head window.
    std::vector<uint8_t> tail;
    uint64_t totalFileSize = n;
    if (needsTailSample(ext)) {
        in.clear();
        in.seekg(0, std::ios::end);
        const std::streamoff endPos = in.tellg();
        if (endPos > 0) totalFileSize = static_cast<uint64_t>(endPos);
        if (endPos > static_cast<std::streamoff>(n)) {
            constexpr std::streamoff kTail = 64 * 1024;
            const std::streamoff tailOff = endPos > kTail ? endPos - kTail : 0;
            in.clear();
            if (in.seekg(tailOff)) {
                const size_t tailCap = static_cast<size_t>(endPos - tailOff);
                tail.resize(tailCap);
                in.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(tailCap));
                const size_t tn = static_cast<size_t>(in.gcount());
                tail.resize(tn);
            }
        }
    }

    int score = 0;
    if (ext == "png") {
        const int headScore = carver::validatePng(buf.data(), n);
        if (headScore < 60) {
            score = headScore;
        } else {
            const bool hasIend = containsPngIend(buf.data(), n) ||
                                 (!tail.empty() && containsPngIend(tail.data(), tail.size()));
            score = hasIend ? std::max<int>(headScore, 98) : 45;
        }
    } else if (isIsobmffExt(ext)) {
        score = validateIsobmffStream(in, totalFileSize, ext, buf.data(), n,
                                      tail.empty() ? nullptr : tail.data(), tail.size());
    } else if (isZipExt(ext) && !tail.empty()) {
        score = validateZipStream(in, totalFileSize, buf.data(), n, tail.data(), tail.size());
    } else if (ext == "pdf" && !tail.empty()) {
        score = validatePdfStream(in, totalFileSize, buf.data(), n, tail.data(), tail.size());
    } else {
        if (!tail.empty()) {
            buf.resize(n + tail.size());
            std::memcpy(buf.data() + n, tail.data(), tail.size());
            n += tail.size();
        }
        score = validateCarvedBuffer(ext, buf.data(), n);
    }

    result.validationScore = score;
    if (score >= 0 && score < 60) {
        result.validationError = result.validationError.empty()
                                     ? "structure validation failed"
                                     : result.validationError + "; structure validation failed";
        result.success = false;
    }
}

} // namespace

std::string extensionFromRecord(const FileRecord& record) {
    if (!record.extension.empty()) {
        std::string ext = record.extension;
        if (!ext.empty() && ext[0] == '.') ext.erase(ext.begin());
        std::transform(ext.begin(), ext.end(), ext.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (!ext.empty()) return ext;
    }
    auto dot = record.name.find_last_of('.');
    if (dot == std::string::npos || dot + 1 >= record.name.size()) return {};
    std::string ext = record.name.substr(dot + 1);
    std::transform(ext.begin(), ext.end(), ext.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return ext;
}

int validateCarvedBuffer(const std::string& ext, const uint8_t* data, size_t size) {
    if (!data || size == 0) return 0;
    const int score = dispatchValidator(ext, data, size);
    return score < 0 ? 0 : score;
}

bool writeRepairedSidecar(RecoveryResult& result, const std::vector<uint8_t>& buf) {
    const auto dest = utf8Path(result.destPath);
    const std::string name = pathToUtf8(dest.stem()) + "_repaired" + pathToUtf8(dest.extension());
    const std::string path = uniqueDestPath(pathToUtf8(dest.parent_path()), name);
    if (path.empty()) return false;
    std::ofstream out(utf8Path(path), std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
    if (!out) return false;
    result.repairedPath = path;
    return true;
}

bool readFileForRepair(const std::string& path, std::vector<uint8_t>& buf) {
    if (path.empty()) return false;
    std::ifstream in(utf8Path(path), std::ios::binary | std::ios::ate);
    if (!in) return false;
    const std::streamoff sz = in.tellg();
    // 128 MiB cap keeps repair memory transient for one file;
    // larger media is left bit-exact even when the user opted in.
    if (sz <= 0 || sz > kMaxRepairFileBytes) return false;
    const size_t n = static_cast<size_t>(sz);
    in.seekg(0);
    try {
        buf.resize(n);
    } catch (const std::bad_alloc&) {
        buf.clear();
        return false;
    }
    in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(n));
    return static_cast<size_t>(in.gcount()) == n;
}

// Read the whole recovered file, run the phase-1C repair pass and, when the
// pass produced a repaired byte stream, write it as a _repaired sidecar.
// destPath always keeps the recovered bytes (forensic default).
void repairWith(RecoveryResult& result, const FileRecord& record,
                const char* extA, const char* extB,
                repair::RepairOutcome (*fn)(const uint8_t*, size_t)) {
    const std::string ext = extensionFromRecord(record);
    if (ext != extA && (!extB || ext != extB)) return;
    std::vector<uint8_t> buf;
    if (!readFileForRepair(result.destPath, buf)) return;
    repair::RepairOutcome outcome = fn(buf.data(), buf.size());
    if (!outcome.repaired || outcome.data.empty()) return;
    writeRepairedSidecar(result, outcome.data);
}

void maybeRepairJpegOnDisk(RecoveryResult& result, const FileRecord& record) {
    repairWith(result, record, "jpg", "jpeg", &repair::repairJpeg);
}

void maybeRepairPngOnDisk(RecoveryResult& result, const FileRecord& record) {
    repairWith(result, record, "png", nullptr, &repair::repairPng);
}

void maybeRepairTiffRawOnDisk(RecoveryResult& result, const FileRecord& record) {
    const std::string ext = extensionFromRecord(record);
    if (!isTiffRawExt(ext)) return;
    std::vector<uint8_t> buf;
    if (!readFileForRepair(result.destPath, buf)) return;
    repair::RepairOutcome outcome = repair::repairTiffRaw(buf.data(), buf.size());
    if (!outcome.repaired || outcome.data.empty()) return;
    writeRepairedSidecar(result, outcome.data);
}

void maybeRepairExtendedMediaOnDisk(RecoveryResult& result, const FileRecord& record) {
    const std::string ext = extensionFromRecord(record);
    repair::RepairOutcome (*fn)(const uint8_t*, size_t) = nullptr;
    if (ext == "cr3") fn = &repair::repairCr3;
    else if (ext == "heic" || ext == "heif" || ext == "avif") fn = &repair::repairHeic;
    else if (ext == "webp") fn = &repair::repairWebp;
    else if (ext == "avi") fn = &repair::repairAvi;
    else if (ext == "mkv" || ext == "webm") fn = &repair::repairMkv;
    else if (ext == "wav") fn = &repair::repairWav;
    else if (ext == "flac") fn = &repair::repairFlac;
    else if (ext == "mp3") fn = &repair::repairMp3;
    if (!fn) return;
    std::vector<uint8_t> buf;
    if (!readFileForRepair(result.destPath, buf)) return;
    repair::RepairOutcome outcome = fn(buf.data(), buf.size());
    if (!outcome.repaired || outcome.data.empty()) return;
    writeRepairedSidecar(result, outcome.data);
}

void maybeRepairMp4OnDisk(RecoveryResult& result, const FileRecord& record) {
    const std::string ext = extensionFromRecord(record);
    if (ext != "mp4" && ext != "mov" && ext != "m4v" && ext != "braw" &&
        ext != "insv" && ext != "ts" && ext != "mts" && ext != "m2ts") {
        return;
    }
    const auto srcPath = utf8Path(result.destPath);
    if (ext == "mp4" || ext == "mov" || ext == "m4v" || ext == "braw" || ext == "insv") {
        // Streaming top-level box check: skip standard finalized non-fragmented MP4s
        // even when moov lives at the end of a multi-gigabyte file.
        std::error_code sec;
        const uint64_t fsz = std::filesystem::file_size(srcPath, sec);
        std::ifstream f(srcPath, std::ios::binary);
        if (!sec && fsz >= 16 && f) {
            uint64_t pos = 0;
            bool sawMoov = false;
            bool sawMoof = false;
            bool mdatTruncated = false;
            int boxes = 0;
            uint8_t hdr[16]{};
            while (pos + 8 <= fsz && boxes < 4096) {
                ++boxes;
                const size_t want = static_cast<size_t>(std::min<uint64_t>(16ull, fsz - pos));
                f.seekg(static_cast<std::streamoff>(pos), std::ios::beg);
                if (!f || !f.read(reinterpret_cast<char*>(hdr), static_cast<std::streamsize>(want))) break;
                uint64_t bsz = (static_cast<uint64_t>(hdr[0]) << 24) |
                               (static_cast<uint64_t>(hdr[1]) << 16) |
                               (static_cast<uint64_t>(hdr[2]) << 8) |
                               static_cast<uint64_t>(hdr[3]);
                uint64_t hlen = 8;
                if (bsz == 1ull) {
                    if (want < 16) { mdatTruncated = true; break; }
                    bsz = 0;
                    for (int k = 0; k < 8; ++k) bsz = (bsz << 8) | static_cast<uint64_t>(hdr[8 + k]);
                    hlen = 16;
                } else if (bsz == 0ull) {
                    if (std::memcmp(hdr + 4, "mdat", 4) == 0) mdatTruncated = true;
                    bsz = fsz - pos;
                }
                if (bsz < hlen || pos + bsz > fsz) {
                    if (std::memcmp(hdr + 4, "mdat", 4) == 0) mdatTruncated = true;
                    break;
                }
                if (std::memcmp(hdr + 4, "moov", 4) == 0) sawMoov = true;
                else if (std::memcmp(hdr + 4, "moof", 4) == 0) sawMoof = true;
                pos += bsz;
            }
            if (sawMoov && !sawMoof && !mdatTruncated) return;
        }
    }
    const std::string outExt = (ext == "ts" || ext == "mts" || ext == "m2ts")
                                   ? ".mp4"
                                   : pathToUtf8(srcPath.extension());
    const std::string targetName = pathToUtf8(srcPath.stem()) + "_repaired" + outExt;
    const std::string targetUtf8 = uniqueDestPath(pathToUtf8(srcPath.parent_path()), targetName);
    if (targetUtf8.empty()) return;

    const std::string sidecarTmp = result.destPath + ".repaired.tmp";
    const auto tmpPath = utf8Path(sidecarTmp);
    repair::MediaRepairReport rep;
    std::string err;
    if (repair::repairMediaFile(srcPath, {}, tmpPath, rep, err) && rep.repaired) {
        const auto target = utf8Path(targetUtf8);
        std::error_code ec;
        std::filesystem::rename(tmpPath, target, ec);
        if (!ec) {
            result.repairedPath = targetUtf8;
        } else {
            std::filesystem::remove(tmpPath, ec);
        }
    } else {
        std::error_code ec;
        std::filesystem::remove(tmpPath, ec);
    }
}

void maybeRebuildPdfXrefOnDisk(RecoveryResult& result, const FileRecord& record) {
    if (extensionFromRecord(record) != "pdf") return;
    std::vector<uint8_t> buf;
    if (!readFileForRepair(result.destPath, buf)) return;
    if (!carver::rebuildMissingPdfXref(buf)) return;
    writeRepairedSidecar(result, buf);
}

void maybeRebuildZipDirectoryOnDisk(RecoveryResult& result, const FileRecord& record) {
    const std::string ext = extensionFromRecord(record);
    if (ext != "zip" && ext != "docx" && ext != "xlsx" && ext != "pptx" &&
        ext != "odt" && ext != "ods" && ext != "odp" && ext != "epub" && ext != "jar") {
        return;
    }
    std::vector<uint8_t> buf;
    if (!readFileForRepair(result.destPath, buf)) return;
    if (!carver::rebuildMissingZipDirectory(buf)) return;
    writeRepairedSidecar(result, buf);
}

void applyPostRecoveryValidation(RecoveryResult& result, const FileRecord& record,
                                    bool repairEnabled) {
    if (!result.success || result.destPath.empty()) return;

    if (repairEnabled) {
        maybeRepairJpegOnDisk(result, record);
        maybeRepairPngOnDisk(result, record);
        maybeRepairTiffRawOnDisk(result, record);
        maybeRepairExtendedMediaOnDisk(result, record);
        maybeRepairMp4OnDisk(result, record);
        maybeRebuildPdfXrefOnDisk(result, record);
        maybeRebuildZipDirectoryOnDisk(result, record);
    }

    checkSizeConsistency(result, record);

    if (record.source == "refs" && record.integrityChecksum != 0 && !record.residentData.empty()) {
        const uint64_t got = refsCrc64Ecma(record.residentData.data(), record.residentData.size());
        if (got != record.integrityChecksum) {
            result.validationScore = 15;
            result.validationError = "ReFS integrity checksum mismatch";
            result.success = false;
            return;
        }
        result.validationScore = 90;
        return;
    }

    if (isCarveSource(record.source) || isMetadataRecoverSource(record.source)) {
        validateRecoveredStructure(result, record);
    }
}

} // namespace byteback
