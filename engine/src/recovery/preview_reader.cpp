#include "recovery/preview_reader.h"
#include "byteback_memory.h"
#include "carver/file_validators.h"
#include "carver/avc_utils.h"
#include "crypto/byteback_aes.h"
#include "zlib.h"
#include <algorithm>
#include <cctype>
#include <cstring>

namespace byteback {

namespace {

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

struct BitReader {
    const uint8_t* data = nullptr;
    size_t size = 0;
    size_t bitPos = 0;

    bool getBit() {
        if (bitPos >= size * 8) return false;
        const size_t byteIdx = bitPos / 8;
        const int bitIdx = 7 - static_cast<int>(bitPos % 8);
        ++bitPos;
        return ((data[byteIdx] >> bitIdx) & 1) != 0;
    }

    uint32_t readUe() {
        int zeros = 0;
        while (!getBit() && zeros < 31) ++zeros;
        if (zeros == 0) return 0;
        uint32_t val = 1;
        for (int i = 0; i < zeros; ++i) val = (val << 1) | (getBit() ? 1u : 0u);
        return val - 1;
    }
};

bool looksLikeBmp(const uint8_t* data, size_t size) {
    if (size < 14 || data[0] != 'B' || data[1] != 'M') return false;
    const uint32_t bfSize = readLe32(data + 2);
    const uint32_t bfOffBits = readLe32(data + 10);
    if (bfOffBits < 14 || bfOffBits > 1024 * 1024) return false;
    if (bfSize > 0 && bfSize < bfOffBits) return false;
    if (size >= 18) {
        const uint32_t dib = readLe32(data + 14);
        if (dib != 12 && dib != 40 && dib != 108 && dib != 124) return false;
    }
    return true;
}

std::string sniffMime(const uint8_t* data, size_t size) {
    if (!data || size < 3) return {};
    if (size >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) return "image/jpeg";
    if (size >= 8 && data[0] == 0x89 && data[1] == 'P' && data[2] == 'N' && data[3] == 'G' &&
        data[4] == 0x0D && data[5] == 0x0A && data[6] == 0x1A && data[7] == 0x0A) {
        return "image/png";
    }
    if (size >= 6 && data[0] == 'G' && data[1] == 'I' && data[2] == 'F' && data[3] == '8' &&
        (data[4] == '7' || data[4] == '9') && data[5] == 'a') {
        return "image/gif";
    }
    if (size >= 12 && data[0] == 'R' && data[1] == 'I' && data[2] == 'F' && data[3] == 'F' &&
        data[8] == 'W' && data[9] == 'E' && data[10] == 'B' && data[11] == 'P') {
        return "image/webp";
    }
    if (size >= 12 && data[0] == 'R' && data[1] == 'I' && data[2] == 'F' && data[3] == 'F' &&
        data[8] == 'W' && data[9] == 'A' && data[10] == 'V' && data[11] == 'E') {
        return "audio/wav";
    }
    if (size >= 3 && data[0] == 'I' && data[1] == 'D' && data[2] == '3') return "audio/mpeg";
    if (size >= 4 && data[0] == 'O' && data[1] == 'g' && data[2] == 'g' && data[3] == 'S') {
        return "audio/ogg";
    }
    if (size >= 12 && data[4] == 'f' && data[5] == 't' && data[6] == 'y' && data[7] == 'p') {
        if (std::memcmp(data + 8, "heic", 4) == 0 || std::memcmp(data + 8, "heix", 4) == 0 ||
            std::memcmp(data + 8, "hevc", 4) == 0 || std::memcmp(data + 8, "mif1", 4) == 0 ||
            std::memcmp(data + 8, "msf1", 4) == 0) {
            return "image/heic";
        }
        if (std::memcmp(data + 8, "avif", 4) == 0 || std::memcmp(data + 8, "avis", 4) == 0) {
            return "image/avif";
        }
    }
    if (looksLikeBmp(data, size)) return "image/bmp";
    if (size >= 4 && data[0] == '%' && data[1] == 'P' && data[2] == 'D' && data[3] == 'F') {
        return "application/pdf";
    }
    if (size >= 4 &&
        ((data[0] == 'I' && data[1] == 'I' && data[2] == 0x2A && data[3] == 0x00) ||
         (data[0] == 'M' && data[1] == 'M' && data[2] == 0x00 && data[3] == 0x2A))) {
        return "image/tiff";
    }
    return {};
}

std::string extensionOf(const FileRecord& record) {
    auto dot = record.name.find_last_of('.');
    if (dot == std::string::npos) return {};
    std::string e = record.name.substr(dot + 1);
    std::transform(e.begin(), e.end(), e.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return e;
}

bool looksLikeBinaryContainer(const uint8_t* data, size_t size) {
    if (!data || size < 4) return false;
    if (size >= 8 && std::memcmp(data + 4, "ftyp", 4) == 0) return true;
    if (std::memcmp(data, "RIFF", 4) == 0) return true;
    if (data[0] == 0x1a && data[1] == 0x45 && data[2] == 0xdf && data[3] == 0xa3) return true;
    if (data[0] == 'P' && data[1] == 'K') return true;
    if (data[0] == 'M' && data[1] == 'Z') return true;
    return false;
}

std::string kindFromMime(const std::string& mime) {
    if (mime.rfind("image/", 0) == 0) return "image";
    if (mime.rfind("audio/", 0) == 0) return "audio";
    if (mime == "application/pdf") return "pdf";
    return "binary";
}

std::string kindFromExtension(const std::string& ext) {
    if (ext == "jpg" || ext == "jpeg" || ext == "png" || ext == "gif" || ext == "webp" ||
        ext == "bmp" || ext == "ico" || ext == "tif" || ext == "tiff" ||
        ext == "heic" || ext == "heif" || ext == "avif") {
        return "image";
    }
    if (ext == "pdf") return "pdf";
    if (ext == "txt" || ext == "log" || ext == "csv" || ext == "json" || ext == "xml" ||
        ext == "md" || ext == "html" || ext == "htm") {
        return "text";
    }
    return {};
}

void classifyPreview(const FileRecord& record, const uint8_t* data, size_t size,
                     std::string& kind, std::string& mime) {
    kind.clear();
    mime.clear();

    mime = sniffMime(data, size);
    if (!mime.empty()) {
        kind = kindFromMime(mime);
        return;
    }

    const std::string ext = extensionOf(record);
    // Extension claims BMP but magic failed — do not pretend it is an image.
    if (ext == "bmp") {
        kind = "binary";
        return;
    }

    kind = kindFromExtension(ext);
    if (!kind.empty()) {
        if (kind == "image") {
            // Extension-only: name a real MIME or refuse image claim (no fake image/png).
            if (ext == "jpg" || ext == "jpeg") mime = "image/jpeg";
            else if (ext == "png") mime = "image/png";
            else if (ext == "gif") mime = "image/gif";
            else if (ext == "webp") mime = "image/webp";
            else if (ext == "ico") mime = "image/x-icon";
            else {
                kind = "binary";
                mime.clear();
            }
        }
        return;
    }

    if (size > 0) {
        if (looksLikeBinaryContainer(data, size)) {
            kind = "binary";
            return;
        }
        size_t printable = 0;
        size_t sample = std::min(size, size_t{512});
        for (size_t i = 0; i < sample; ++i) {
            unsigned char c = data[i];
            if (c == 9 || c == 10 || c == 13 || (c >= 32 && c < 127)) ++printable;
        }
        if (printable * 100 / sample >= 85) {
            kind = "text";
            mime = "text/plain";
            return;
        }
    }
    kind = "binary";
}

bool isVideoRecord(const FileRecord& record) {
    if (record.category == "Video") return true;
    const std::string ext = extensionOf(record);
    return ext == "avi" || ext == "mp4" || ext == "mov" || ext == "mkv" || ext == "webm" ||
           ext == "mpg" || ext == "mpeg" || ext == "m4v" || ext == "3gp" || ext == "ts";
}

// ponytail: MJPEG-in-AVI / MP4 covr / mdat IDR sniff; no H.264 decode.
bool findEmbeddedJpeg(const uint8_t* data, size_t size, size_t& outOff, size_t& outLen) {
    if (!data || size < 4) return false;
    const size_t limit = std::min(size, size_t{512 * 1024});
    for (size_t i = 0; i + 4 < limit; ++i) {
        if (data[i] != 0xFF || data[i + 1] != 0xD8 || data[i + 2] != 0xFF) continue;
        for (size_t j = i + 4; j + 1 < limit; ++j) {
            if (data[j] == 0xFF && data[j + 1] == 0xD9) {
                const size_t len = j + 2 - i;
                if (byteback::carver::validateJpeg(data + i, len) >= 50) {
                    outOff = i;
                    outLen = len;
                    return true;
                }
                break;
            }
        }
    }
    return false;
}

bool isMp4LikePrefix(const uint8_t* data, size_t size) {
    return size >= 12 && std::memcmp(data + 4, "ftyp", 4) == 0;
}

bool isMkvLikePrefix(const uint8_t* data, size_t size) {
    return size >= 4 && data[0] == 0x1a && data[1] == 0x45 && data[2] == 0xdf && data[3] == 0xa3;
}

bool applyEmbeddedJpegSlice(FilePreviewResult& out, const std::vector<uint8_t>& buf, size_t off, size_t len) {
    if (off + len > buf.size()) return false;
    out.data.assign(buf.begin() + static_cast<std::ptrdiff_t>(off),
                    buf.begin() + static_cast<std::ptrdiff_t>(off + len));
    out.kind = "image";
    out.mime = "image/jpeg";
    return true;
}

bool tryImagePayload(const uint8_t* payload, size_t len, std::vector<uint8_t>& imgOut, std::string& mimeOut) {
    if (!payload || len < 4) return false;
    for (size_t skip : {0u, 8u, 12u, 16u}) {
        if (skip + 4 >= len) continue;
        const uint8_t* p = payload + skip;
        const size_t n = len - skip;
        if (n >= 3 && p[0] == 0xFF && p[1] == 0xD8 && p[2] == 0xFF) {
            size_t off = 0;
            size_t jlen = 0;
            if (!findEmbeddedJpeg(p, n, off, jlen)) continue;
            imgOut.assign(p + off, p + off + jlen);
            mimeOut = "image/jpeg";
            return true;
        }
        if (n >= 8 && p[0] == 0x89 && p[1] == 'P' && p[2] == 'N' && p[3] == 'G') {
            imgOut.assign(p, p + n);
            mimeOut = "image/png";
            return true;
        }
    }
    return false;
}

bool extractMp4CoverImage(const uint8_t* data, size_t size, std::vector<uint8_t>& imgOut,
                          std::string& mimeOut, int depth = 0) {
    if (depth >= 32) return false;
    size_t pos = 0;
    while (pos + 8 <= size) {
        uint64_t atomSize = readBe32(data + pos);
        const char* type = reinterpret_cast<const char*>(data + pos + 4);
        uint64_t header = 8;
        if (atomSize == 1) {
            if (pos + 16 > size) break;
            atomSize = 0;
            for (int i = 0; i < 8; ++i) atomSize = (atomSize << 8) | data[pos + 8 + i];
            header = 16;
        } else if (atomSize == 0) {
            atomSize = size - pos;
        }
        if (atomSize < header || atomSize > size - pos) break;
        const uint8_t* payload = data + pos + static_cast<size_t>(header);
        const size_t payloadLen = static_cast<size_t>(atomSize - header);

        if (std::memcmp(type, "data", 4) == 0 || std::memcmp(type, "covr", 4) == 0 ||
            std::memcmp(type, "thmb", 4) == 0) {
            if (tryImagePayload(payload, payloadLen, imgOut, mimeOut)) return true;
        }

        const bool container = std::memcmp(type, "moov", 4) == 0 || std::memcmp(type, "udta", 4) == 0 ||
                               std::memcmp(type, "meta", 4) == 0 || std::memcmp(type, "ilst", 4) == 0 ||
                               std::memcmp(type, "trak", 4) == 0;
        if (container && payloadLen >= 8) {
            if (extractMp4CoverImage(payload, payloadLen, imgOut, mimeOut, depth + 1)) return true;
        }

        if (atomSize == 0) break;
        pos += static_cast<size_t>(atomSize);
    }
    return false;
}


struct Mp4AvcHint {
    bool hasIdr = false;
    bool hasSps = false;
    uint64_t idrOff = 0;
    uint32_t width = 0;
    uint32_t height = 0;
};

bool sniffMp4MdatAvc(const uint8_t* data, size_t size, Mp4AvcHint& hint) {
    size_t pos = 0;
    while (pos + 8 <= size) {
        uint64_t atomSize = readBe32(data + pos);
        const char* type = reinterpret_cast<const char*>(data + pos + 4);
        uint64_t header = 8;
        if (atomSize == 1) {
            if (pos + 16 > size) break;
            atomSize = 0;
            for (int i = 0; i < 8; ++i) atomSize = (atomSize << 8) | data[pos + 8 + i];
            header = 16;
        } else if (atomSize == 0) {
            atomSize = size - pos;
        }
        if (atomSize < header || atomSize > size - pos) break;

        if (std::memcmp(type, "mdat", 4) == 0) {
            const uint8_t* mdat = data + pos + static_cast<size_t>(header);
            const size_t mlen = static_cast<size_t>(atomSize - header);
            const uint8_t* lastSps = nullptr;
            size_t lastSpsLen = 0;
            size_t i = 0;
            while (i + 4 < mlen) {
                const uint32_t n = readBe32(mdat + i);
                i += 4;
                if (n == 0 || i + n > mlen) break;
                if (n >= 1) {
                    const uint8_t nalType = mdat[i] & 0x1F;
                    if (nalType == 7 && n >= 4) {
                        lastSps = mdat + i;
                        lastSpsLen = n;
                        hint.hasSps = true;
                        carver::parseAvcSpsDimensions(lastSps, lastSpsLen, hint.width, hint.height);
                    } else if (nalType == 5) {
                        hint.hasIdr = true;
                        hint.idrOff = pos + header + i;
                        if (lastSps && hint.width == 0) {
                            carver::parseAvcSpsDimensions(lastSps, lastSpsLen, hint.width, hint.height);
                        }
                        return true;
                    }
                }
                i += n;
            }
            return hint.hasSps;
        }

        if (atomSize == 0) break;
        pos += static_cast<size_t>(atomSize);
    }
    return false;
}

// CA-052: machine note codes — the renderer localizes them (i18n "note.*"
// keys); the detail tail stays numeric and locale-independent.
std::string formatMp4AvcNote(const Mp4AvcHint& hint) {
    if (!hint.hasIdr && !hint.hasSps) return {};
    std::string detail;
    if (hint.hasIdr) detail += "@ +" + std::to_string(hint.idrOff);
    if (hint.width > 0 && hint.height > 0) {
        if (!detail.empty()) detail += " ";
        detail += std::to_string(hint.width) + "x" + std::to_string(hint.height);
    } else if (hint.hasSps) {
        if (!detail.empty()) detail += " ";
        detail += "SPS";
    }
    std::string note = hint.hasIdr ? "video.h264.idr_frame" : "video.h264.sps_only";
    if (!detail.empty()) note += ":" + detail;
    return note;
}

void tryVideoFramePreview(DiskReader& reader, const FileRecord& record, FilePreviewResult& out) {
    if (out.data.empty() || !isVideoRecord(record) || out.kind == "image") return;

    const std::string ext = extensionOf(record);

    if (isMp4LikePrefix(out.data.data(), out.data.size())) {
        std::vector<uint8_t> cover;
        std::string coverMime;
        if (extractMp4CoverImage(out.data.data(), out.data.size(), cover, coverMime)) {
            out.data = std::move(cover);
            out.kind = "image";
            out.mime = coverMime;
            return;
        }

        Mp4AvcHint hint;
        if (sniffMp4MdatAvc(out.data.data(), out.data.size(), hint)) {
            out.note = formatMp4AvcNote(hint);
        }
    }

    if (isMkvLikePrefix(out.data.data(), out.data.size()) || ext == "mkv" || ext == "webm") {
        std::vector<uint8_t> head;
        if (readRecordPrefix(reader, record, head, kVideoHeadMaxBytes)) {
            size_t off = 0;
            size_t len = 0;
            if (findEmbeddedJpeg(head.data(), head.size(), off, len) &&
                applyEmbeddedJpegSlice(out, head, off, len)) {
                return;
            }
        }
    }

    size_t off = 0;
    size_t len = 0;
    if (!findEmbeddedJpeg(out.data.data(), out.data.size(), off, len)) return;
    applyEmbeddedJpegSlice(out, out.data, off, len);
}


} // namespace

bool readRecordPrefix(DiskReader& reader, const FileRecord& record, std::vector<uint8_t>& out,
                      size_t maxBytes) {
    out.clear();
    if (maxBytes == 0) return false;

    if (!record.residentData.empty()) {
        size_t n = std::min(maxBytes, record.residentData.size());
        if (record.sizeBytes > 0) n = std::min(n, static_cast<size_t>(record.sizeBytes));
        out.assign(record.residentData.begin(), record.residentData.begin() + n);
        return true;
    }

    if (!reader.isOpen() && !reader.hasRaidBackend()) return false;

    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    uint64_t want = maxBytes;
    if (record.sizeBytes > 0) want = std::min(want, record.sizeBytes);

    auto appendFromRuns = [&](const std::vector<FileRecord::DataRun>& runs) -> bool {
        uint64_t filled = 0;
        bool firstRun = true;
        for (const auto& run : runs) {
            if (filled >= want) break;
            if (run.startSector == UINT64_MAX) {
                firstRun = false;
                uint64_t gap = static_cast<uint64_t>(run.sectorCount) * sectorSize;
                uint64_t take = std::min(gap, want - filled);
                out.insert(out.end(), take, 0);
                filled += take;
                continue;
            }
            uint64_t runStartBytes = run.startSector * sectorSize + run.byteOffset;
            uint64_t runBytes = run.byteCount > 0
                ? run.byteCount
                : static_cast<uint64_t>(run.sectorCount) * sectorSize;
            // BGC/carve records start startByteOffset bytes into the first
            // run (same skip recoverFile applies) or the preview shows the
            // sector-floor garbage the validated stitch does not contain.
            if (firstRun && record.startByteOffset > 0 && run.byteOffset == 0) {
                const uint64_t skip = std::min<uint64_t>(record.startByteOffset, runBytes);
                runStartBytes += skip;
                runBytes -= skip;
            }
            firstRun = false;
            uint64_t take = std::min(runBytes, want - filled);
            if (take == 0) continue;
            // FileVault2: the XTS unit is 512 bytes, so the read rounds up to
            // the unit boundary (still inside the extent — its byte length is
            // a 512 multiple) before decryption; only `take` bytes surface.
            uint64_t readLen = take;
            if (run.apfsCryptoId != 0)
                readLen = std::min(runBytes, (take + 511) / 512 * 512);
            std::vector<uint8_t> buf(static_cast<size_t>(readLen));
            // readBytes: byte-exact starts (mid-sector carves) included.
            auto res = reader.readBytes(runStartBytes, static_cast<uint32_t>(readLen), buf.data());
            if (!res.success || res.bytesRead == 0) return false;
            if (run.apfsCryptoId != 0) {
                if (const uint8_t* vek = reader.apfsVek()) {
                    // APFS runs are extent-aligned (byteOffset stays 0), so the
                    // first read unit's tweak is the extent's crypto_id.
                    uint64_t uno = run.apfsCryptoId;
                    const size_t units = static_cast<size_t>(res.bytesRead) / 512;
                    for (size_t k = 0; k < units; ++k, ++uno) {
                        uint8_t tweak[16] = {};
                        for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(uno >> (8 * i));
                        crypto::xtsAes128Crypt(vek, tweak, buf.data() + k * 512,
                                               buf.data() + k * 512, 512, false);
                    }
                }
            }
            size_t copy = std::min(static_cast<size_t>(take), static_cast<size_t>(res.bytesRead));
            out.insert(out.end(), buf.begin(), buf.begin() + copy);
            filled += copy;
        }
        return filled > 0;
    };

    if (!record.runs.empty()) {
        return appendFromRuns(record.runs);
    }

    if (record.startSector > 0 || record.sizeBytes > 0) {
        // Carved records: byte-exact start = sector floor + startByteOffset.
        uint64_t start = record.startSector * sectorSize + record.startByteOffset;
        uint32_t readSize = static_cast<uint32_t>(((want + sectorSize - 1) / sectorSize) * sectorSize);
        std::vector<uint8_t> buf(readSize);
        auto res = reader.readBytes(start, readSize, buf.data());
        if (!res.success || res.bytesRead == 0) return false;
        size_t copy = std::min(static_cast<size_t>(want), static_cast<size_t>(res.bytesRead));
        out.assign(buf.begin(), buf.begin() + copy);
        return true;
    }

    return false;
}

bool isRawCameraOrTiff(const std::string& ext, const uint8_t* data, size_t size) {
    if (ext == "cr2" || ext == "nef" || ext == "arw" || ext == "dng" || ext == "orf" ||
        ext == "rw2" || ext == "raf" || ext == "cr3" || ext == "tif" || ext == "tiff") {
        return true;
    }
    if (data && size >= 4) {
        if ((data[0] == 'I' && data[1] == 'I' && (data[2] == 0x2A || data[2] == 'R' || data[2] == 'U')) ||
            (data[0] == 'M' && data[1] == 'M' && data[2] == 0x00 && data[3] == 0x2A)) {
            return true;
        }
    }
    return false;
}

bool isOfficeZipExt(const std::string& ext) {
    return ext == "docx" || ext == "xlsx" || ext == "pptx" ||
           ext == "odt" || ext == "ods" || ext == "odp";
}

bool inflateRawDeflate(const uint8_t* src, size_t srcLen, std::string& out, size_t maxOut) {
    z_stream zs{};
    zs.next_in = const_cast<Bytef*>(src);
    zs.avail_in = static_cast<uInt>(std::min<size_t>(srcLen, 0x7FFFFFFFu));
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) return false;
    out.clear();
    uint8_t buf[4096];
    int ret = Z_OK;
    while (ret == Z_OK && out.size() < maxOut) {
        zs.next_out = buf;
        zs.avail_out = sizeof(buf);
        ret = inflate(&zs, Z_NO_FLUSH);
        const size_t produced = sizeof(buf) - zs.avail_out;
        const size_t take = std::min<size_t>(produced, maxOut - out.size());
        out.append(reinterpret_cast<const char*>(buf), take);
        if (ret == Z_STREAM_END) break;
        if (zs.avail_in == 0 && ret == Z_OK) break;
    }
    inflateEnd(&zs);
    return !out.empty();
}

std::string stripXmlToPlainText(const std::string& xml, size_t maxChars) {
    std::string text;
    text.reserve(std::min<size_t>(xml.size() / 2, maxChars));
    bool inTag = false;
    bool needSpace = false;
    for (size_t i = 0; i < xml.size() && text.size() < maxChars; ++i) {
        const char c = xml[i];
        if (c == '<') {
            inTag = true;
            if (i + 3 < xml.size() &&
                ((xml[i + 1] == '/' && (xml[i + 2] == 'w' || xml[i + 2] == 't' || xml[i + 2] == 'a' || xml[i + 2] == 'p')) ||
                 (xml[i + 1] == 'w' && xml[i + 2] == ':' && xml[i + 3] == 'p'))) {
                if (!text.empty() && text.back() != '\n') text.push_back('\n');
                needSpace = false;
            } else {
                needSpace = true;
            }
            continue;
        }
        if (c == '>') { inTag = false; continue; }
        if (inTag) continue;
        if (c == '&') {
            if (xml.compare(i, 5, "&amp;") == 0) { text.push_back('&'); i += 4; continue; }
            if (xml.compare(i, 4, "&lt;") == 0) { text.push_back('<'); i += 3; continue; }
            if (xml.compare(i, 4, "&gt;") == 0) { text.push_back('>'); i += 3; continue; }
            if (xml.compare(i, 6, "&quot;") == 0) { text.push_back('"'); i += 5; continue; }
            if (xml.compare(i, 6, "&apos;") == 0) { text.push_back('\''); i += 5; continue; }
        }
        if (c == '\r') continue;
        if (needSpace && !text.empty() && text.back() != '\n' && text.back() != ' ' && c != ' ' && c != '\n') {
            text.push_back(' ');
        }
        needSpace = false;
        text.push_back(c);
    }
    return text;
}

bool tryOfficeXmlTextPreview(DiskReader& reader, const FileRecord& record,
                             const std::string& ext, FilePreviewResult& out) {
    if (!isOfficeZipExt(ext)) return false;
    if (out.data.size() < 30 || out.data[0] != 'P' || out.data[1] != 'K' ||
        out.data[2] != 0x03 || out.data[3] != 0x04) {
        return false;
    }
    std::vector<uint8_t> zipHead;
    const std::vector<uint8_t>* buf = &out.data;
    if (record.sizeBytes > out.data.size() &&
        readRecordPrefix(reader, record, zipHead, 512 * 1024)) {
        buf = &zipHead;
    }
    const uint8_t* d = buf->data();
    const size_t sz = buf->size();
    const char* target = "word/document.xml";
    if (ext == "xlsx") target = "xl/sharedStrings.xml";
    else if (ext == "pptx") target = "ppt/slides/slide1.xml";
    else if (ext == "odt" || ext == "ods" || ext == "odp") target = "content.xml";
    const size_t targetLen = std::strlen(target);

    size_t pos = 0;
    for (int entries = 0; entries < 256 && pos + 30 <= sz; ++entries) {
        if (d[pos] != 'P' || d[pos + 1] != 'K' || d[pos + 2] != 0x03 || d[pos + 3] != 0x04) break;
        const uint16_t flags = static_cast<uint16_t>(d[pos + 6] | (d[pos + 7] << 8));
        const uint16_t method = static_cast<uint16_t>(d[pos + 8] | (d[pos + 9] << 8));
        const uint32_t compSize = readLe32(d + pos + 18);
        const uint16_t nameLen = static_cast<uint16_t>(d[pos + 26] | (d[pos + 27] << 8));
        const uint16_t extraLen = static_cast<uint16_t>(d[pos + 28] | (d[pos + 29] << 8));
        const size_t dataOff = pos + 30 + nameLen + extraLen;
        if (dataOff > sz) break;
        const bool match = (nameLen == targetLen &&
                            std::memcmp(d + pos + 30, target, targetLen) == 0);
        if (match) {
            const size_t avail = sz - dataOff;
            const size_t feed = (compSize > 0 && compSize <= avail) ? compSize : avail;
            std::string xml;
            if (method == 0) {
                xml.assign(reinterpret_cast<const char*>(d + dataOff), std::min<size_t>(feed, 256 * 1024));
            } else if (method == 8) {
                inflateRawDeflate(d + dataOff, feed, xml, 256 * 1024);
            }
            std::string plain = stripXmlToPlainText(xml, 32 * 1024);
            if (!plain.empty()) {
                out.data.assign(plain.begin(), plain.end());
                out.kind = "text";
                out.mime = "text/plain";
                return true;
            }
            return false;
        }
        if ((flags & 0x08u) != 0 && compSize == 0) {
            // Data descriptor used: scan forward for next local file header signature.
            size_t next = dataOff;
            bool foundNext = false;
            for (; next + 4 <= sz; ++next) {
                if (d[next] == 'P' && d[next + 1] == 'K' && d[next + 2] == 0x03 && d[next + 3] == 0x04) {
                    foundNext = true;
                    break;
                }
            }
            if (!foundNext) break;
            pos = next;
        } else {
            if (compSize > sz - dataOff) break;
            pos = dataOff + compSize;
        }
    }
    return false;
}

FilePreviewResult readFilePreview(DiskReader& reader, const FileRecord& record, size_t maxBytes) {
    FilePreviewResult out;
    const size_t initialCap = std::min<size_t>(maxBytes ? maxBytes : kPreviewMaxBytes, kPreviewMaxBytes);
    if (!readRecordPrefix(reader, record, out.data, initialCap)) {
        out.error = "could not read preview bytes";
        return out;
    }
    out.success = true;
    classifyPreview(record, out.data.data(), out.data.size(), out.kind, out.mime);

    const std::string ext = extensionOf(record);
    // High-resolution image preview when caller supplies a larger buffer (up to 4 MiB).
    if (out.kind == "image" && maxBytes > out.data.size() &&
        (record.sizeBytes == 0 || record.sizeBytes > out.data.size())) {
        const size_t fullCap = std::min<size_t>(maxBytes, kImagePreviewMaxBytes);
        std::vector<uint8_t> larger;
        if (readRecordPrefix(reader, record, larger, fullCap) && larger.size() > out.data.size()) {
            out.data = std::move(larger);
        }
    }

    // Camera RAW / TIFF embedded JPEG thumbnail extraction (CR2, NEF, ARW, DNG, ORF, RW2, RAF, CR3).
    // If no embedded JPEG exists in a TIFF/RAW container, preserve the raw container bytes as
    // image/tiff so Windows WIC (with Raw Image Extension) can decode it directly.
    if (isRawCameraOrTiff(ext, out.data.data(), out.data.size())) {
        std::vector<uint8_t> rawHead;
        const std::vector<uint8_t>* buf = &out.data;
        if (record.sizeBytes > out.data.size() &&
            readRecordPrefix(reader, record, rawHead, 1024 * 1024)) {
            buf = &rawHead;
        }
        size_t off = 0, len = 0;
        if (findEmbeddedJpeg(buf->data(), buf->size(), off, len)) {
            applyEmbeddedJpegSlice(out, *buf, off, len);
        } else if (out.kind != "image") {
            out.kind = "image";
            out.mime = "image/tiff";
            if (maxBytes > out.data.size() && record.sizeBytes > out.data.size()) {
                std::vector<uint8_t> fullRaw;
                const size_t fullCap = std::min<size_t>(maxBytes, kImagePreviewMaxBytes);
                if (readRecordPrefix(reader, record, fullRaw, fullCap) && fullRaw.size() > out.data.size()) {
                    out.data = std::move(fullRaw);
                }
            }
        }
    }

    // Office Open XML / ODF document text extraction (DOCX, XLSX, PPTX, ODT/ODS/ODP).
    if (out.kind != "image" && out.kind != "text") {
        tryOfficeXmlTextPreview(reader, record, ext, out);
    }

    // Legacy OLE2 Compound Binary File (CFBF) FAT/MiniFAT stream reader (.doc, .xls, .ppt)
    // with full Unicode UTF-16LE and Turkish CP1254/CP1252 text decoding.
    if (out.kind != "image" && out.kind != "text" &&
        (ext == "doc" || ext == "xls" || ext == "ppt") &&
        out.data.size() >= 512 &&
        out.data[0] == 0xD0 && out.data[1] == 0xCF && out.data[2] == 0x11 && out.data[3] == 0xE0 &&
        out.data[4] == 0xA1 && out.data[5] == 0xB1 && out.data[6] == 0x1A && out.data[7] == 0xE1) {
        std::vector<uint8_t> oleBuf;
        const std::vector<uint8_t>* buf = &out.data;
        if (record.sizeBytes > out.data.size() &&
            readRecordPrefix(reader, record, oleBuf, 1024 * 1024)) {
            buf = &oleBuf;
        }
        const uint8_t* p = buf->data();
        const size_t n = buf->size();
        auto rd16 = [](const uint8_t* q) -> uint16_t { return static_cast<uint16_t>(q[0] | (q[1] << 8)); };
        const uint16_t secShift = rd16(p + 30);
        const size_t secSize = (secShift == 9 || secShift == 12) ? (size_t{1} << secShift) : 512u;
        const uint32_t dirStart = readLe32(p + 48);
        const uint32_t miniCutoff = readLe32(p + 56);
        const uint32_t miniFatStart = readLe32(p + 60);

        // Build FAT table from DIFAT[0..108] in header.
        std::vector<uint32_t> fat;
        for (size_t di = 0; di < 109; ++di) {
            const uint32_t fsec = readLe32(p + 76 + di * 4);
            if (fsec >= 0xFFFFFFFCu) break;
            const uint64_t off = (static_cast<uint64_t>(fsec) + 1ull) * secSize;
            if (off + secSize > n) break;
            for (size_t k = 0; k + 4 <= secSize; k += 4) {
                fat.push_back(readLe32(p + off + k));
            }
        }
        auto readFatChain = [&](uint32_t startSec, size_t maxLen) -> std::vector<uint8_t> {
            std::vector<uint8_t> res;
            uint32_t cur = startSec;
            for (size_t hops = 0; hops < 4096 && cur < 0xFFFFFFFCu && res.size() < maxLen; ++hops) {
                const uint64_t off = (static_cast<uint64_t>(cur) + 1ull) * secSize;
                if (off + secSize > n) break;
                const size_t take = std::min<size_t>(secSize, maxLen - res.size());
                res.insert(res.end(), p + off, p + off + take);
                if (cur >= fat.size()) break;
                cur = fat[cur];
            }
            return res;
        };

        // Walk OLE2 directory stream to locate primary document payload stream + mini-stream.
        std::vector<uint8_t> dirData = readFatChain(dirStart, 128 * 1024);
        std::vector<uint8_t> miniStream;
        std::vector<uint32_t> miniFat;
        if (miniFatStart < 0xFFFFFFFCu) {
            const auto mfRaw = readFatChain(miniFatStart, 64 * 1024);
            for (size_t k = 0; k + 4 <= mfRaw.size(); k += 4) miniFat.push_back(readLe32(mfRaw.data() + k));
        }

        std::vector<uint8_t> targetStream;
        for (size_t off = 0; off + 128 <= dirData.size(); off += 128) {
            const uint8_t objType = dirData[off + 66];
            const uint16_t nameLen = std::min<uint16_t>(rd16(dirData.data() + off + 64), 64);
            std::string entryName;
            for (uint16_t k = 0; k + 1 < nameLen; k += 2) {
                const uint16_t ch = rd16(dirData.data() + off + k);
                if (ch == 0) break;
                if (ch < 128) entryName.push_back(static_cast<char>(ch));
            }
            const uint32_t stSec = readLe32(dirData.data() + off + 116);
            const uint32_t stSize = readLe32(dirData.data() + off + 120);
            if (objType == 5) { // Root Entry holds Mini-Stream container
                miniStream = readFatChain(stSec, std::min<size_t>(stSize, 256 * 1024));
                continue;
            }
            if (objType != 2) continue; // stream only
            const bool isDocStream = (entryName == "WordDocument" || entryName == "Workbook" ||
                                      entryName == "Book" || entryName == "PowerPoint Document");
            if (!isDocStream || stSize == 0) continue;
            const size_t wantSz = std::min<size_t>(stSize, 256 * 1024);
            if (stSize < miniCutoff && !miniStream.empty() && !miniFat.empty()) {
                uint32_t cur = stSec;
                for (size_t hops = 0; hops < 4096 && cur < 0xFFFFFFFCu && targetStream.size() < wantSz; ++hops) {
                    const size_t moff = static_cast<size_t>(cur) * 64u;
                    if (moff + 64u > miniStream.size()) break;
                    const size_t take = std::min<size_t>(64u, wantSz - targetStream.size());
                    targetStream.insert(targetStream.end(), miniStream.begin() + moff, miniStream.begin() + moff + take);
                    if (cur >= miniFat.size()) break;
                    cur = miniFat[cur];
                }
            } else {
                targetStream = readFatChain(stSec, wantSz);
            }
            if (!targetStream.empty()) break;
        }

        const uint8_t* sp = targetStream.empty() ? (p + std::min<size_t>(512, n)) : targetStream.data();
        const size_t sn = targetStream.empty() ? (n > 512 ? n - 512 : 0) : targetStream.size();

        auto appendUtf8 = [](std::string& dst, uint32_t cp) {
            if (cp < 0x80u) {
                dst.push_back(static_cast<char>(cp));
            } else if (cp < 0x800u) {
                dst.push_back(static_cast<char>(0xC0u | (cp >> 6)));
                dst.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            } else {
                dst.push_back(static_cast<char>(0xE0u | (cp >> 12)));
                dst.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                dst.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            }
        };
        auto cp1254ToUnicode = [](uint8_t b) -> uint32_t {
            switch (b) {
            case 0xD0: return 0x011E; // Ğ
            case 0xDD: return 0x0130; // İ
            case 0xDE: return 0x015E; // Ş
            case 0xF0: return 0x011F; // ğ
            case 0xFD: return 0x0131; // ı
            case 0xFE: return 0x015F; // ş
            default:   return b;      // Latin-1 subset (Ç, Ö, Ü, ç, ö, ü match Unicode directly)
            }
        };
        auto isPrintableUnicode = [](uint16_t u) -> bool {
            if (u == '\t' || u == '\r' || u == '\n') return true;
            if (u >= 0x20 && u < 0x7F) return true;
            if (u >= 0x00A0 && u <= 0x024F) return true; // Latin-1 + Latin Extended-A/B (Turkish/European)
            return false;
        };

        std::string extracted;
        extracted.reserve(4096);
        // Pass 1: UTF-16LE Unicode runs (full BMP Latin/Turkish support).
        for (size_t i = 0; i + 1 < sn && extracted.size() < 12288; ) {
            const uint16_t u0 = rd16(sp + i);
            if (isPrintableUnicode(u0) && u0 >= 0x20) {
                std::string run;
                size_t chars = 0;
                size_t j = i;
                while (j + 1 < sn && chars < 512) {
                    const uint16_t u = rd16(sp + j);
                    if (!isPrintableUnicode(u)) break;
                    appendUtf8(run, u == '\r' ? '\n' : u);
                    ++chars;
                    j += 2;
                }
                if (chars >= 5 &&
                    run.find("Root Entry") == std::string::npos &&
                    run.find("WordDocument") == std::string::npos &&
                    run.find("SummaryInformation") == std::string::npos) {
                    if (!extracted.empty() && extracted.back() != '\n') extracted.push_back('\n');
                    extracted += run;
                }
                i = (j > i) ? j : (i + 2);
            } else {
                ++i;
            }
        }
        // Pass 2: Fallback CP1254/CP1252 single-byte runs for older 8-bit Word/Excel streams.
        if (extracted.size() < 24) {
            for (size_t i = 0; i < sn && extracted.size() < 12288; ) {
                const uint8_t b0 = sp[i];
                if ((b0 >= 0x20 && b0 < 0x7F) || b0 >= 0xC0) {
                    std::string run;
                    size_t chars = 0;
                    size_t j = i;
                    while (j < sn && chars < 512) {
                        const uint8_t b = sp[j];
                        if (b == '\t' || b == '\r' || b == '\n' || (b >= 0x20 && b < 0x7F) || b >= 0xC0) {
                            appendUtf8(run, b == '\r' ? '\n' : cp1254ToUnicode(b));
                            ++chars;
                            ++j;
                        } else {
                            break;
                        }
                    }
                    if (chars >= 8) {
                        if (!extracted.empty() && extracted.back() != '\n') extracted.push_back('\n');
                        extracted += run;
                    }
                    i = (j > i) ? j : (i + 1);
                } else {
                    ++i;
                }
            }
        }
        if (extracted.size() >= 10) {
            out.data.assign(extracted.begin(), extracted.end());
            out.kind = "text";
            out.mime = "text/plain";
        }
    }

    // Archive content listing preview (ZIP, JAR, APK, EPUB, TAR, 7z).
    if (out.kind != "image" && out.kind != "text" && !isOfficeZipExt(ext)) {
        auto fmtBytes = [](uint64_t b) -> std::string {
            if (b >= 1024ull * 1024ull) return std::to_string(b / (1024ull * 1024ull)) + " MB";
            if (b >= 1024ull) return std::to_string(b / 1024ull) + " KB";
            return std::to_string(b) + " B";
        };
        if (out.data.size() >= 30 && out.data[0] == 'P' && out.data[1] == 'K' &&
            out.data[2] == 0x03 && out.data[3] == 0x04) {
            std::vector<uint8_t> zbuf;
            const std::vector<uint8_t>* buf = &out.data;
            if (record.sizeBytes > out.data.size() && readRecordPrefix(reader, record, zbuf, 512 * 1024)) {
                buf = &zbuf;
            }
            const uint8_t* d = buf->data();
            const size_t sz = buf->size();
            std::string listing;
            size_t pos = 0;
            int count = 0;
            while (count < 150 && pos + 30 <= sz) {
                if (d[pos] != 'P' || d[pos + 1] != 'K' || d[pos + 2] != 0x03 || d[pos + 3] != 0x04) break;
                const uint16_t flags = static_cast<uint16_t>(d[pos + 6] | (d[pos + 7] << 8));
                const uint32_t compSz = readLe32(d + pos + 18);
                const uint32_t uncompSz = readLe32(d + pos + 22);
                const uint16_t nameLen = static_cast<uint16_t>(d[pos + 26] | (d[pos + 27] << 8));
                const uint16_t extraLen = static_cast<uint16_t>(d[pos + 28] | (d[pos + 29] << 8));
                const size_t dataOff = pos + 30 + nameLen + extraLen;
                if (dataOff > sz) break;
                std::string fname(reinterpret_cast<const char*>(d + pos + 30), nameLen);
                listing += "  " + fname + "  (" + fmtBytes(uncompSz) + ")\n";
                ++count;
                if ((flags & 0x08u) != 0 && compSz == 0) {
                    size_t next = dataOff;
                    bool foundNext = false;
                    for (; next + 4 <= sz; ++next) {
                        if (d[next] == 'P' && d[next + 1] == 'K' && d[next + 2] == 0x03 && d[next + 3] == 0x04) {
                            foundNext = true; break;
                        }
                    }
                    if (!foundNext) break;
                    pos = next;
                } else {
                    if (compSz > sz - dataOff) break;
                    pos = dataOff + compSz;
                }
            }
            if (count > 0) {
                const std::string header = "ZIP Archive (" + std::to_string(count) + " entries shown):\n" + listing;
                out.data.assign(header.begin(), header.end());
                out.kind = "text";
                out.mime = "text/plain";
            }
        } else if (out.data.size() >= 512 && std::memcmp(out.data.data() + 257, "ustar", 5) == 0) {
            std::vector<uint8_t> tbuf;
            const std::vector<uint8_t>* buf = &out.data;
            if (record.sizeBytes > out.data.size() && readRecordPrefix(reader, record, tbuf, 512 * 1024)) {
                buf = &tbuf;
            }
            const uint8_t* d = buf->data();
            const size_t sz = buf->size();
            std::string listing;
            size_t pos = 0;
            int count = 0;
            while (count < 150 && pos + 512 <= sz) {
                if (d[pos] == 0) break;
                size_t nlen = 0;
                while (nlen < 100 && d[pos + nlen] != 0) ++nlen;
                std::string fname(reinterpret_cast<const char*>(d + pos), nlen);
                uint64_t fsz = 0;
                for (size_t k = 124; k < 136 && d[pos + k] != 0; ++k) {
                    if (d[pos + k] >= '0' && d[pos + k] <= '7') fsz = (fsz << 3) | static_cast<uint64_t>(d[pos + k] - '0');
                }
                listing += "  " + fname + "  (" + fmtBytes(fsz) + ")\n";
                ++count;
                const uint64_t step = 512ull + ((fsz + 511ull) & ~511ull);
                if (step > sz - pos) break;
                pos += static_cast<size_t>(step);
            }
            if (count > 0) {
                const std::string header = "TAR Archive (" + std::to_string(count) + " entries shown):\n" + listing;
                out.data.assign(header.begin(), header.end());
                out.kind = "text";
                out.mime = "text/plain";
            }
        } else if (out.data.size() >= 32 &&
                   out.data[0] == 0x37 && out.data[1] == 0x7A && out.data[2] == 0xBC &&
                   out.data[3] == 0xAF && out.data[4] == 0x27 && out.data[5] == 0x1C) {
            const uint8_t maj = out.data[6], min = out.data[7];
            uint64_t nextHdrOff = 0, nextHdrSz = 0;
            for (int k = 0; k < 8; ++k) {
                nextHdrOff |= static_cast<uint64_t>(out.data[12 + k]) << (8 * k);
                nextHdrSz |= static_cast<uint64_t>(out.data[20 + k]) << (8 * k);
            }
            const std::string info = "7-Zip Archive v" + std::to_string(maj) + "." + std::to_string(min) +
                                     "\nPacked streams: " + fmtBytes(nextHdrOff) +
                                     "\nHeader metadata: " + fmtBytes(nextHdrSz) +
                                     "\nTotal file size: " + fmtBytes(record.sizeBytes);
            out.data.assign(info.begin(), info.end());
            out.kind = "text";
            out.mime = "text/plain";
        }
    }

    tryVideoFramePreview(reader, record, out);
    return out;
}

} // namespace byteback
