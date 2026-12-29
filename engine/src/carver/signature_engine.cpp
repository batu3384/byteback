#include "byteback_carver.h"
#include "byteback_memory.h"
#include "carver/file_validators.h"
#include "carver/structural_parsers.h"
#include "carver/content_classifier.h"
#include "carver/embedded_metadata.h"
#include "crypto/byteback_md5.h"
#include "io/simd_scan.h"
#include "recovery/path_util.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#include <exception>
#include <limits>
#include <cctype>
#include <cstring>

namespace byteback {

namespace {
// Dispatch a carved buffer to the right Fast Object Validator based on the
// signature's extension. Returns the validator's [0,100] confidence, or 55
// when no structural validator exists (header/footer alone is not certainty).
int dispatchValidator(const std::string& ext, const uint8_t* data, size_t size) {
    using namespace byteback::carver;
    if (ext == "jpg" || ext == "jpeg") return validateJpeg(data, size);
    if (ext == "png")                   return validatePng(data, size);
    if (ext == "zip" || ext == "docx" || ext == "xlsx" || ext == "pptx" ||
        ext == "odt" || ext == "ods" || ext == "odp" || ext == "epub" ||
        ext == "jar")                   return validateZip(data, size);
    if (ext == "pdf")                   return validatePdf(data, size);
    if (ext == "gz" || ext == "gzip" || ext == "tgz") return validateGzip(data, size);
    if (ext == "riff")                  return validateRiff(data, size);
    if (ext == "bmp")                   return validateBmp(data, size);
    if (ext == "ts")                    return validateMpegTs(data, size);
    if (ext == "sqlite" ||
        (ext == "db" && data && size >= 16 && std::memcmp(data, "SQLite format 3\0", 16) == 0))
        return carver::validateSqlite(data, size);
    if (ext == "mp4" || ext == "mov" || ext == "m4v" || ext == "m4a" ||
        ext == "qt" || ext == "3gp" || ext == "heic" || ext == "heif" ||
        ext == "f4v" || ext == "3ga" ||
        ext == "avif" || ext == "cr3" || ext == "braw")   return carver::validateMp4(data, size);
    return 55; // no structural validator — header/footer only, not "almost certain"
}

bool isZipFamilyExt(const std::string& ext) {
    return ext == "zip" || ext == "docx" || ext == "xlsx" || ext == "pptx" ||
           ext == "odt" || ext == "ods" || ext == "odp" || ext == "epub" || ext == "jar";
}

bool isMp4FamilyExt(const std::string& ext) {
    return ext == "mp4" || ext == "mov" || ext == "m4v" || ext == "m4a" ||
           ext == "qt" || ext == "3gp" || ext == "heic" || ext == "heif" ||
           ext == "f4v" || ext == "3ga" ||
           ext == "avif" || ext == "cr3" || ext == "braw";
// BRAW uses the same ISOBMFF box walk even though it has no ftyp.
}

// Under CA-001, footerless signatures only ever emit when a structural parser
// bounds their size. Signatures without one would only open phantom carves,
// pin the resume checkpoint near sector 0, and trigger wasted 1 MiB seeks.
bool hasStructuralSizeParser(const std::string& ext) {
    return isZipFamilyExt(ext) || isMp4FamilyExt(ext) ||
           ext == "bmp" || ext == "riff" || ext == "sqlite" || ext == "db" ||
           ext == "rtf" ||
           ext == "tiff" || ext == "cr2" || ext == "orf" || ext == "rw2" ||
           ext == "ts" || ext == "7z" || ext == "cab" ||
           ext == "mkv" || ext == "webm" || ext == "ogg" || ext == "mp3" ||
           ext == "x3f" ||
           ext == "doc" || ext == "xls" || ext == "ppt" || ext == "msg" ||
           ext == "rar" || ext == "gz" || ext == "bz2" || ext == "xz" || ext == "zst" ||
           ext == "psd" || ext == "psb" || ext == "exe" || ext == "dll" || ext == "elf" ||
           ext == "pcap" || ext == "pcapng" || ext == "evtx" ||
           ext == "aiff" || ext == "mid" || ext == "woff" || ext == "woff2" ||
           ext == "flv" || ext == "wmv" ||
           ext == "raf" || ext == "ico" || ext == "icns" || ext == "dpx" ||
           ext == "ttf" || ext == "otf" || ext == "ttc" || ext == "mxf" || ext == "mlv" ||
           ext == "lha" || ext == "jxl" ||
           ext == "glb" || ext == "pst" || ext == "ost" || ext == "blend" ||
           ext == "dds" || ext == "hiv" || ext == "regf" || ext == "lz4" ||
           ext == "rf64" || ext == "dsf" || ext == "pf" ||
           ext == "flac" || ext == "caf" || ext == "flp" ||
           ext == "wv" || ext == "ape" || ext == "mpc" ||
           ext == "dcm" || ext == "au" || ext == "swf" || ext == "cur" ||
           carver::hasExtendedStructuralParser(ext);
}

// Fast O(1) zero-IO in-RAM pre-filter run on bytes already sitting in the
// 4 MiB chunk buffer BEFORE allocating a 1 MiB probeBuf or issuing any extra
// disk reads. Returns false ONLY when the available prefix deterministically
// proves the candidate cannot pass structural validation (eliminating 15.5x
// "BM" I/O amplification and weak-magic probe thrashing on random/high-entropy
// regions). When avail is too short to inspect header fields (near chunk edge),
// returns true so real boundary-straddling files are never dropped.
bool fastInBufferPrefilter(const std::string& ext, const uint8_t* data, size_t avail, uint64_t maxAvail) {
    if (!data || avail == 0 || maxAvail == 0) return false;
    auto le16 = [](const uint8_t* p) -> uint16_t {
        return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
    };
    auto le32 = [](const uint8_t* p) -> uint32_t {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    };
    auto le64 = [](const uint8_t* p) -> uint64_t {
        uint64_t v = 0;
        for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
        return v;
    };
    auto be16 = [](const uint8_t* p) -> uint16_t {
        return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
    };

    if (ext == "bmp") {
        if (maxAvail < 26) return false;
        if (avail < 18) return true;
        if (data[0] != 'B' || data[1] != 'M') return false;
        const uint32_t bfSize = le32(data + 2);
        const uint32_t bfOffBits = le32(data + 10);
        if (bfOffBits < 14 || bfOffBits > 1024u * 1024u) return false;
        if (bfSize < 26 || bfSize < bfOffBits || bfSize > maxAvail) return false;
        const uint32_t dib = le32(data + 14);
        if (dib != 12 && dib != 40 && dib != 108 && dib != 124) return false;
        if (dib == 12 && avail >= 26) {
            const uint16_t w = le16(data + 18);
            const uint16_t h = le16(data + 20);
            const uint16_t planes = le16(data + 22);
            const uint16_t bpp = le16(data + 24);
            if (w == 0 || h == 0 || planes != 1) return false;
            if (bpp != 1 && bpp != 4 && bpp != 8 && bpp != 24) return false;
        } else if (dib >= 40 && avail >= 30) {
            const int32_t w = static_cast<int32_t>(le32(data + 18));
            const int32_t h = static_cast<int32_t>(le32(data + 22));
            if (w == 0 || h == 0 || w < -65535 || w > 65535 || h < -65535 || h > 65535) return false;
            const uint16_t planes = le16(data + 26);
            const uint16_t bpp = le16(data + 28);
            if (planes != 1) return false;
            if (bpp != 1 && bpp != 2 && bpp != 4 && bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32) return false;
        }
        return carver::validateBmp(data, std::min<size_t>(avail, size_t{64})) >= 50;
    }
    if (ext == "ac3" || ext == "eac3") {
        if (avail < 6) return true;
        if (data[0] != 0x0B || data[1] != 0x77) return false;
        const uint8_t bsid = (data[5] >> 3) & 0x1Fu;
        uint32_t fsz = 0;
        if (bsid <= 10) {
            const uint8_t fscod = (data[4] >> 6) & 3u;
            const uint8_t fcod = data[4] & 0x3Fu;
            if (fscod >= 3 || fcod >= 38) return false;
            static const uint16_t kWords[3][38] = {
                {64,64,80,80,96,96,112,112,128,128,160,160,192,192,224,224,256,256,320,320,384,384,448,448,512,512,640,640,768,768,896,896,1024,1024,1152,1152,1280,1280},
                {69,70,87,88,104,105,121,122,139,140,174,175,208,209,243,244,278,279,348,349,417,418,487,488,557,558,696,697,835,836,975,976,1114,1115,1253,1254,1393,1394},
                {96,96,120,120,144,144,168,168,192,192,240,240,288,288,336,336,384,384,480,480,576,576,672,672,768,768,960,960,1152,1152,1344,1344,1536,1536,1728,1728,1920,1920}
            };
            fsz = static_cast<uint32_t>(kWords[fscod][fcod]) * 2u;
        } else if (bsid <= 16) {
            const uint32_t words = ((static_cast<uint32_t>(data[2] & 0x07u) << 8) | data[3]) + 1u;
            if (words < 4) return false;
            fsz = words * 2u;
        } else {
            return false;
        }
        if (fsz < 8 || fsz > maxAvail) return false;
        if (avail >= static_cast<size_t>(fsz) + 2u) {
            if (data[fsz] != 0x0B || data[fsz + 1] != 0x77) return false;
        }
        return true;
    }
    if (ext == "ts" || ext == "m2t" || ext == "m2ts") {
        if (avail >= 389) {
            const bool ts188 = (data[0] == 0x47 && data[188] == 0x47);
            const bool ts192 = (data[4] == 0x47 && data[196] == 0x47);
            if (!ts188 && !ts192) return false;
        }
        return true;
    }
    if (ext == "riff") {
        if (avail < 12) return true;
        if (std::memcmp(data, "RIFF", 4) != 0) return false;
        const uint32_t csz = le32(data + 4);
        if (csz < 4 || 8ull + csz > maxAvail) return false;
        for (int i = 8; i < 12; ++i) {
            if (data[i] < 0x20 || data[i] > 0x7E) return false;
        }
        return true;
    }
    if (ext == "gz") {
        if (avail < 10) return true;
        if (data[0] != 0x1F || data[1] != 0x8B || data[2] != 0x08 || (data[3] & 0xE0u) != 0) return false;
        return true;
    }
    if (ext == "bz2") {
        if (avail < 10) return true;
        if (data[0] != 'B' || data[1] != 'Z' || data[2] != 'h' || data[3] < '1' || data[3] > '9') return false;
        static const uint8_t kBlk[6] = {0x31, 0x41, 0x59, 0x26, 0x53, 0x59};
        static const uint8_t kEos[6] = {0x17, 0x72, 0x45, 0x38, 0x50, 0x90};
        if (std::memcmp(data + 4, kBlk, 6) != 0 && std::memcmp(data + 4, kEos, 6) != 0) return false;
        return true;
    }
    if (ext == "mp3") {
        if (avail < 10) return true;
        if (data[0] == 'I' && data[1] == 'D' && data[2] == '3') {
            if (data[3] > 4 || data[4] != 0) return false;
            if (((data[6] | data[7] | data[8] | data[9]) & 0x80u) != 0) return false;
        }
        return true;
    }
    if (ext == "ico" || ext == "cur") {
        if (avail < 22) return true;
        const uint16_t res = le16(data);
        const uint16_t typ = le16(data + 2);
        const uint16_t cnt = le16(data + 4);
        if (res != 0 || (typ != 1 && typ != 2) || cnt == 0 || cnt > 256) return false;
        const uint32_t isz = le32(data + 14);
        const uint32_t iof = le32(data + 18);
        if (isz == 0 || iof < 6u + static_cast<uint32_t>(cnt) * 16u ||
            static_cast<uint64_t>(iof) + isz > maxAvail) return false;
        return true;
    }
    if (ext == "ttf" || ext == "otf") {
        if (avail < 12) return true;
        const uint16_t nt = be16(data + 4);
        if (nt == 0 || nt > 64 || 12ull + static_cast<uint64_t>(nt) * 16ull > maxAvail) return false;
        return true;
    }
    if (ext == "pcx") {
        if (avail < 128) return true;
        if (data[0] != 0x0A || data[2] != 1) return false;
        const uint8_t bpp = data[3];
        const uint8_t planes = data[65];
        if ((bpp != 1 && bpp != 2 && bpp != 4 && bpp != 8) || (planes != 1 && planes != 3 && planes != 4)) return false;
        if (le16(data + 8) < le16(data + 4) || le16(data + 10) < le16(data + 6)) return false;
        return true;
    }
    if (ext == "rtf") {
        if (avail < 6) return true;
        if (std::memcmp(data, "{\\rtf", 5) != 0) return false;
        return true;
    }
    if (ext == "kdbx") {
        if (avail < 12) return true;
        if (le32(data) != 0x9AA2D903u) return false;
        const uint32_t sig2 = le32(data + 4);
        if (sig2 != 0xB54BFB67u && sig2 != 0xB54BFB66u) return false;
        const uint16_t maj = le16(data + 10);
        if (maj < 2 || maj > 4) return false;
        return true;
    }
    if (ext == "tar" || ext == "cbt") {
        if (avail < 512) return true;
        if (std::memcmp(data + 257, "ustar", 5) != 0) return false;
        uint32_t stored = 0;
        bool hasDigit = false;
        for (size_t i = 148; i < 156; ++i) {
            if (data[i] == ' ' || data[i] == 0) { if (hasDigit) break; continue; }
            if (data[i] < '0' || data[i] > '7') return false;
            stored = (stored << 3) | static_cast<uint32_t>(data[i] - '0');
            hasDigit = true;
        }
        if (!hasDigit) return false;
        uint32_t sum = 0;
        for (size_t i = 0; i < 512; ++i) sum += (i >= 148 && i < 156) ? static_cast<uint32_t>(' ') : data[i];
        return sum == stored;
    }
    if (ext == "edb") {
        if (avail < 240) return true;
        if (le32(data + 4) != 0x89ABCDEFu) return false;
        const uint32_t pgSz = le32(data + 236);
        if (pgSz != 0 && pgSz != 4096 && pgSz != 8192 && pgSz != 16384 && pgSz != 32768) return false;
        return true;
    }
    if (ext == "pkl") {
        if (avail < 12) return true;
        if (data[0] != 0x80 || (data[1] != 4 && data[1] != 5) || data[2] != 0x95) return false;
        const uint64_t flen = le64(data + 3);
        if (flen == 0 || flen > maxAvail - 11ull) return false;
        return true;
    }
    return true;
}

// Bounded-targeted parse for formats whose size derives from headers beyond
// the probe window (mp4 boxes, MKV Segment vint, OGG page walk).
bool applyBoundedTargetedParse(const std::string& ext, DiskReader& reader, uint64_t carveStartOffset,
                               const uint8_t* probe, size_t probeSize, uint64_t maxSize,
                               uint64_t& actualSize, std::string& effExt, int& confidence,
                               bool& bounded) {
    auto readAt = [&reader](uint64_t off, uint32_t len, uint8_t* out) {
        auto res = reader.readBytes(off, len, out);
        return res.success && res.bytesRead >= len;
    };
    carver::StructuralParseResult pr;
    if (isMp4FamilyExt(ext)) {
        pr = carver::parseIsobmffBounded(probe, probeSize, carveStartOffset, maxSize, readAt);
    } else if (ext == "mkv" || ext == "webm") {
        pr = carver::parseMkvBounded(probe, probeSize, carveStartOffset, maxSize, readAt);
    } else if (ext == "ogg") {
        pr = carver::parseOggBounded(probe, probeSize, carveStartOffset, maxSize, readAt);
    } else if (ext == "mp3") {
        pr = carver::parseMp3Bounded(probe, probeSize, carveStartOffset, maxSize, readAt);
    } else if (ext == "x3f") {
        pr = carver::parseX3fBounded(probe, probeSize, carveStartOffset, maxSize, readAt);
    } else if (ext == "rar") {
        pr = carver::parseRarBounded(probe, probeSize, carveStartOffset, maxSize, readAt);
    } else if (ext == "zst") {
        pr = carver::parseZstdBounded(probe, probeSize, carveStartOffset, maxSize, readAt);
    } else if (ext == "psd" || ext == "psb") {
        pr = carver::parsePsdBounded(probe, probeSize, carveStartOffset, maxSize, readAt);
    } else if (ext == "flv") {
        pr = carver::parseFlvBounded(probe, probeSize, carveStartOffset, maxSize, readAt);
    } else if (ext == "wmv") {
        pr = carver::parseAsfBounded(probe, probeSize, carveStartOffset, maxSize, readAt);
    } else if (ext == "mxf") {
        pr = carver::parseMxfBounded(probe, probeSize, carveStartOffset, maxSize, readAt);
    } else if (ext == "mlv") {
        pr = carver::parseMlvBounded(probe, probeSize, carveStartOffset, maxSize, readAt);
    } else if (ext == "jxl") {
        pr = carver::parseJxlBounded(probe, probeSize, carveStartOffset, maxSize, readAt);
    } else {
        return false;
    }
    if (!pr.valid) return true; // handled: no bound available (dormant)
    if (pr.size > 0 && pr.size <= maxSize) {
        actualSize = pr.size;
        bounded = true;
    }
    if (!pr.extension.empty()) effExt = pr.extension;
    if (pr.confidence > confidence) confidence = pr.confidence;
    return true;
}

void applyStructuralRefinementStreaming(const std::string& ext, const uint8_t* data, size_t size,
                                        uint64_t maxDiskBytes, const carver::BoundedReadFn& readAt,
                                        uint64_t& actualSize, std::string& effExt, int& confidence,
                                        bool* bounded = nullptr) {
    carver::StructuralParseResult pr;
    if (isZipFamilyExt(ext)) pr = carver::parseZipFamily(data, size);
    else if (ext == "sqlite" ||
             (ext == "db" && data && size >= 16 && std::memcmp(data, "SQLite format 3\0", 16) == 0))
        pr = carver::parseSqliteDb(data, size);
    else if (isMp4FamilyExt(ext)) pr = carver::parseMp4Mov(data, size);
    else if (ext == "rtf") pr = carver::parseRtfBounded(data, size, maxDiskBytes, readAt);
    // CA-038: ORF/RW2 are TIFF-IFD structures with a variant magic; parseTiff
    // accepts both variant magics, giving these carves a real size bound (an
    // unbounded candidate would be dropped as a phantom by the CA-001 policy).
    else if (ext == "tiff" || ext == "cr2" || ext == "orf" || ext == "rw2")
        pr = carver::parseTiff(data, size);
    else if (ext == "riff") pr = carver::parseRiff(data, size);
    else if (ext == "ts" || ext == "m2t" || ext == "m2ts")
        pr = carver::parseMpegTsStreaming(data, size, maxDiskBytes, readAt);
    else if (ext == "7z") pr = carver::parseSevenZip(data, size);
    else if (ext == "cab") pr = carver::parseCab(data, size);
    else if (ext == "doc" || ext == "xls" || ext == "ppt" || ext == "msg")
        pr = carver::parseOle2(data, size);
    else if (ext == "rar") pr = carver::parseRarBounded(data, size, 0, size, nullptr);
    else if (ext == "gz") pr = carver::parseGzipStreaming(data, size, maxDiskBytes, readAt);
    else if (ext == "bz2") pr = carver::parseBz2Streaming(data, size, maxDiskBytes, readAt);
    else if (ext == "xz") pr = carver::parseXzStreaming(data, size, maxDiskBytes, readAt);
    else if (ext == "zst") pr = carver::parseZstdBounded(data, size, 0, size, nullptr);
    else if (ext == "psd" || ext == "psb") pr = carver::parsePsdBounded(data, size, 0, size, nullptr);
    else if (ext == "exe" || ext == "dll") pr = carver::parsePe(data, size);
    else if (ext == "elf") pr = carver::parseElf(data, size);
    else if (ext == "pcap") pr = carver::parsePcapStreaming(data, size, maxDiskBytes, readAt);
    else if (ext == "pcapng") pr = carver::parsePcapngStreaming(data, size, maxDiskBytes, readAt);
    else if (ext == "evtx") pr = carver::parseEvtx(data, size);
    else if (ext == "aiff") pr = carver::parseAiff(data, size);
    else if (ext == "mid") pr = carver::parseMidiStreaming(data, size, maxDiskBytes, readAt);
    else if (ext == "woff" || ext == "woff2") pr = carver::parseWoff(data, size);
    else if (ext == "flv") pr = carver::parseFlvBounded(data, size, 0, size, nullptr);
    else if (ext == "wmv") pr = carver::parseAsfBounded(data, size, 0, size, nullptr);
    else if (ext == "mp3") pr = carver::parseMp3Bounded(data, size, 0, size, nullptr);
    else if (ext == "x3f") pr = carver::parseX3fBounded(data, size, 0, size, nullptr);
    else if (ext == "raf") pr = carver::parseRaf(data, size);
    else if (ext == "ico") pr = carver::parseIco(data, size);
    else if (ext == "icns") pr = carver::parseIcns(data, size);
    else if (ext == "dpx") pr = carver::parseDpx(data, size);
    else if (ext == "ttf" || ext == "otf" || ext == "ttc") pr = carver::parseSfnt(data, size);
    else if (ext == "lha") pr = carver::parseLhaStreaming(data, size, maxDiskBytes, readAt);
    else if (ext == "jxl") pr = carver::parseJxlBounded(data, size, 0, size, nullptr);
    else if (ext == "glb") pr = carver::parseGlb(data, size);
    else if (ext == "pst" || ext == "ost") pr = carver::parsePst(data, size);
    else if (ext == "blend") pr = carver::parseBlend(data, size);
    else if (ext == "dds") pr = carver::parseDds(data, size);
    else if (ext == "hiv" || ext == "regf") pr = carver::parseRegf(data, size);
    else if (ext == "lz4") pr = carver::parseLz4(data, size);
    else if (ext == "rf64") pr = carver::parseRf64(data, size);
    else if (ext == "dsf") pr = carver::parseDsf(data, size);
    else if (ext == "pf") pr = carver::parsePrefetch(data, size);
    else if (ext == "flac") pr = carver::parseFlacStreaming(data, size, maxDiskBytes, readAt);
    else if (ext == "caf") pr = carver::parseCafStreaming(data, size, maxDiskBytes, readAt);
    else if (ext == "flp") pr = carver::parseFlpStreaming(data, size, maxDiskBytes, readAt);
    else if (ext == "wv") pr = carver::parseWavpack(data, size);
    else if (ext == "ape") pr = carver::parseApe(data, size);
    else if (ext == "mpc") pr = carver::parseMpc(data, size);
    else if (ext == "dcm") pr = carver::parseDicom(data, size);
    else if (ext == "au") pr = carver::parseAu(data, size);
    else if (ext == "swf") pr = carver::parseSwf(data, size);
    else if (ext == "cur") pr = carver::parseIco(data, size);
    else if (carver::hasExtendedStructuralParser(ext))
        pr = carver::parseExtendedFormatStreaming(ext, data, size, maxDiskBytes, readAt);
    else return;

    if (!pr.valid) return;
    if (pr.size > 0 && pr.size <= actualSize) {
        actualSize = pr.size;
        if (bounded) *bounded = true;
    }
    if (!pr.extension.empty()) effExt = pr.extension;
    if (pr.confidence > confidence) confidence = pr.confidence;
}

void applyStructuralRefinement(const std::string& ext, const uint8_t* data, size_t size,
                               uint64_t& actualSize, std::string& effExt, int& confidence,
                               bool* bounded = nullptr) {
    applyStructuralRefinementStreaming(ext, data, size, size, nullptr, actualSize, effExt, confidence, bounded);
}

// Weak BM magic: drop clear FPs; demote shaky hits to .bin.
bool refineBmpCarve(const uint8_t* data, size_t size, std::string& filename,
                    std::string& effExt, uint64_t& actualSize, int& confidence,
                    bool* bounded = nullptr) {
    if (effExt != "bmp") return true;
    const int score = (data && size) ? carver::validateBmp(data, size) : 0;
    confidence = score;
    if (score < 50) return false;
    if (data && size >= 6) {
        const uint32_t bfSize = static_cast<uint32_t>(data[2]) | (static_cast<uint32_t>(data[3]) << 8) |
                                (static_cast<uint32_t>(data[4]) << 16) | (static_cast<uint32_t>(data[5]) << 24);
        if (bfSize >= 14 && bfSize <= actualSize) {
            actualSize = bfSize;
            if (bounded) *bounded = true;
        }
    }
    if (score < 70) {
        const auto dot = filename.find_last_of('.');
        if (dot != std::string::npos) filename = filename.substr(0, dot) + ".bin";
        else filename += ".bin";
        effExt = "bin";
    }
    return true;
}

// P0-6 content dedup: MD5 of the first 64 KB of the probe, CLAMPED to
// actualSize — probes are sector-aligned reads and can extend past the file
// end; two identical files must hash equal at any offset or alignment.
void stampContentHash(FileRecord& fr, const uint8_t* probe, size_t probeLen, uint64_t actualSize) {
    if (!probe || probeLen == 0 || actualSize == 0) return;
    const size_t n = std::min<size_t>({probeLen, size_t{64 * 1024}, static_cast<size_t>(actualSize)});
    crypto::Md5 ch;
    ch.update(probe, n);
    fr.contentHash = ch.finalHex();
}

// Carve records store EXIF in modifiedAt; UI labels as EXIF not FS date.
void stampCarveExif(FileRecord& fr, const std::string& effExt, DiskReader& reader,
                    uint64_t startOff, uint64_t fileSize, const uint8_t* cached, size_t cachedLen) {
    if (effExt != "jpg" && effExt != "jpeg") return;
    int64_t t = 0;
    if (cached && cachedLen > 0) {
        t = carver::extractJpegExifUnix(cached, std::min<size_t>(cachedLen, size_t{65536}));
    }
    if (t <= 0 && fileSize > 0) {
        uint32_t ss = reader.getSectorSize();
        if (ss == 0) ss = 512;
        uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(fileSize, 65536));
        want = ((want + ss - 1) / ss) * ss;
        if (want == 0) want = 512;
        std::vector<uint8_t> head(want);
        // CA-004: startOff is byte-exact and may sit mid-sector; readBytes
        // handles the alignment instead of rejecting the read.
        if (reader.readBytes(startOff, want, head.data()).success) {
            t = carver::extractJpegExifUnix(head.data(), std::min<size_t>(static_cast<size_t>(want), static_cast<size_t>(fileSize)));
        }
    }
    if (t > 0) fr.modifiedAt = t;
}

// Clamp a probe so the read never crosses the disk end. Byte-exact: readBytes
// handles mid-sector starts internally.
uint32_t clampProbeToDisk(uint64_t probe, uint64_t startOffset, uint64_t diskSize) {
    if (diskSize > startOffset) probe = std::min<uint64_t>(probe, diskSize - startOffset);
    return static_cast<uint32_t>(probe);
}

// Same, rounded DOWN to a sector multiple: raw-file and physical backends
// reject the aligned overread readBytes performs, which used to silently drop
// every candidate expiring near the image end.
uint32_t clampProbeSectorsToDisk(uint64_t probe, uint64_t startOffset, uint64_t diskSize,
                                 uint32_t sectorSize) {
    return (clampProbeToDisk(probe, startOffset, diskSize) / sectorSize) * sectorSize;
}

// Expire / disk-end carves without a footer match: validate before emit.
// CA-001 policy: the size must be bounded by a structural parser (zip EOCD,
// mp4 atoms, TIFF strips, RIFF chunk size, ...). Candidates still sitting at
// the signature's maxSize are phantom records — the garbage generator — and
// are dropped regardless of validator score.
bool refineExpiredCarve(const FileSignature& sig, DiskReader* reader, uint64_t carveStartOffset,
                        const uint8_t* data, size_t probeSize,
                        std::string& filename, std::string& effExt, uint64_t& actualSize,
                        int& confidence) {
    const uint64_t unboundedSize = actualSize;
    bool bounded = false;
    if (!refineBmpCarve(data, probeSize, filename, effExt, actualSize, confidence, &bounded)) return false;

    const int vScore = (data && probeSize) ? dispatchValidator(effExt, data, probeSize) : 0;
    if (vScore > 0) confidence = vScore;
    else if (sig.footer.empty()) confidence = 55; // ponytail: header-only ceiling, not 70

    const std::string origExt = effExt;
    if (reader) {
        // CA-018/CA-022: targeted reads + streaming refinement — files >1 MiB
        // bound accurately up to unboundedSize instead of clamping to 1 MiB.
        if (applyBoundedTargetedParse(effExt, *reader, carveStartOffset, data, probeSize,
                                      unboundedSize, actualSize, effExt, confidence, bounded)) {
            // handled (bounded or dormant)
        } else {
            carver::BoundedReadFn readAt = [reader, carveStartOffset, unboundedSize](
                                               uint64_t relOff, uint32_t len, uint8_t* out) -> bool {
                if (len == 0) return true;
                if (relOff > unboundedSize || len > unboundedSize - relOff) return false;
                auto res = reader->readBytes(carveStartOffset + relOff, len, out);
                return res.success && res.bytesRead >= len;
            };
            applyStructuralRefinementStreaming(effExt, data, probeSize, unboundedSize, readAt,
                                               actualSize, effExt, confidence, &bounded);
        }
    } else {
        applyStructuralRefinementStreaming(effExt, data, probeSize, probeSize, nullptr,
                                           actualSize, effExt, confidence, &bounded);
    }

    if (effExt == "riff" && data && probeSize >= 12) {
        if (const char* sub = carver::detectRiffSubtype(data, probeSize)) {
            effExt = sub;
            const int rs = dispatchValidator(effExt, data, probeSize);
            if (rs > confidence) confidence = rs;
        }
    }

    if (!effExt.empty() && effExt != origExt) {
        const auto dot = filename.find_last_of('.');
        if (dot != std::string::npos) filename = filename.substr(0, dot) + "." + effExt;
        else filename += "." + effExt;
    }

    if (!data || probeSize == 0) return false;
    if (!bounded || actualSize == 0) return false; // size never bounded -> phantom

    if (sig.footer.empty()) {
        if (vScore > 0 && vScore < 50) return false;
    } else if (vScore > 0 && vScore < 45) {
        return false;
    }
    return true;
}
} // namespace

CarvingEngine::CarvingEngine() {}
CarvingEngine::~CarvingEngine() {}

std::vector<uint8_t> CarvingEngine::hexToBytes(const std::string& hex) {
    std::vector<uint8_t> bytes;
    for (size_t i = 0; i < hex.length(); i += 2) {
        if (i + 1 >= hex.length()) break;
        std::string byteString = hex.substr(i, 2);
        uint8_t byte = (uint8_t)strtol(byteString.c_str(), nullptr, 16);
        bytes.push_back(byte);
    }
    return bytes;
}

namespace {

constexpr size_t kMaxSigJsonFileBytes = 4u * 1024u * 1024u; // 4 MiB cap
constexpr size_t kMaxOverlaySignatures = 2048u;
constexpr size_t kMaxResourceSignatures = 4096u;
constexpr size_t kMaxPatternBytesCap = 64u;

bool isValidHexString(const std::string& hex) {
    if ((hex.size() & 1u) != 0) return false;
    for (unsigned char c : hex) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}

// Linear-time JSON parser for signature catalogs & overlays: handles optional
// UTF-8 BOM, arbitrary field order, optional "offset"/"headerOffset", and
// strict size/pattern caps so hostile overlays cannot OOM the AC DFA.
bool appendSignaturesFromJson(std::vector<FileSignature>& signatures,
                              const std::string& jsonPath,
                              const std::function<std::vector<uint8_t>(const std::string&)>& hexToBytes,
                              bool isOverlay = false) {
    try {
        std::ifstream file(utf8Path(jsonPath), std::ios::binary | std::ios::ate);
        if (!file.is_open()) return false;
        const std::streamoff rawSize = file.tellg();
        if (rawSize <= 0 || static_cast<uint64_t>(rawSize) > kMaxSigJsonFileBytes) return false;
        file.seekg(0, std::ios::beg);
        std::string content(static_cast<size_t>(rawSize), '\0');
        if (!file.read(&content[0], rawSize)) return false;

        size_t pos = 0;
        const size_t len = content.size();
        // Skip optional UTF-8 BOM
        if (len >= 3 && static_cast<uint8_t>(content[0]) == 0xEF &&
            static_cast<uint8_t>(content[1]) == 0xBB &&
            static_cast<uint8_t>(content[2]) == 0xBF) {
            pos = 3;
        }

        auto skipWs = [&]() {
            while (pos < len) {
                const unsigned char c = static_cast<unsigned char>(content[pos]);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') ++pos;
                else break;
            }
        };
        auto parseString = [&](std::string& out) -> bool {
            skipWs();
            if (pos >= len || content[pos] != '"') return false;
            ++pos;
            out.clear();
            while (pos < len) {
                char c = content[pos++];
                if (c == '"') return true;
                if (c == '\\') {
                    if (pos >= len) return false;
                    char e = content[pos++];
                    switch (e) {
                        case '"': case '\\': case '/': out.push_back(e); break;
                        case 'b': out.push_back('\b'); break;
                        case 'f': out.push_back('\f'); break;
                        case 'n': out.push_back('\n'); break;
                        case 'r': out.push_back('\r'); break;
                        case 't': out.push_back('\t'); break;
                        case 'u':
                            if (pos + 4 > len) return false;
                            pos += 4;
                            out.push_back('?');
                            break;
                        default: return false;
                    }
                } else {
                    out.push_back(c);
                }
            }
            return false;
        };
        auto parseUint64 = [&](uint64_t& out) -> bool {
            skipWs();
            if (pos >= len || content[pos] < '0' || content[pos] > '9') return false;
            uint64_t v = 0;
            while (pos < len && content[pos] >= '0' && content[pos] <= '9') {
                const uint64_t d = static_cast<uint64_t>(content[pos++] - '0');
                if (v > (std::numeric_limits<uint64_t>::max() - d) / 10ull) return false;
                v = v * 10ull + d;
            }
            out = v;
            return true;
        };
        std::function<bool(int)> skipValue = [&](int depth) -> bool {
            if (depth > 16) return false;
            skipWs();
            if (pos >= len) return false;
            const char c = content[pos];
            if (c == '"') {
                std::string dummy;
                return parseString(dummy);
            }
            if (c == '{') {
                ++pos;
                skipWs();
                if (pos < len && content[pos] == '}') { ++pos; return true; }
                while (pos < len) {
                    std::string k;
                    if (!parseString(k)) return false;
                    skipWs();
                    if (pos >= len || content[pos] != ':') return false;
                    ++pos;
                    if (!skipValue(depth + 1)) return false;
                    skipWs();
                    if (pos < len && content[pos] == ',') { ++pos; continue; }
                    if (pos < len && content[pos] == '}') { ++pos; return true; }
                    return false;
                }
                return false;
            }
            if (c == '[') {
                ++pos;
                skipWs();
                if (pos < len && content[pos] == ']') { ++pos; return true; }
                while (pos < len) {
                    if (!skipValue(depth + 1)) return false;
                    skipWs();
                    if (pos < len && content[pos] == ',') { ++pos; continue; }
                    if (pos < len && content[pos] == ']') { ++pos; return true; }
                    return false;
                }
                return false;
            }
            if (c == '-' || (c >= '0' && c <= '9')) {
                if (c == '-') ++pos;
                while (pos < len && ((content[pos] >= '0' && content[pos] <= '9') ||
                                     content[pos] == '.' || content[pos] == 'e' ||
                                     content[pos] == 'E' || content[pos] == '+' || content[pos] == '-')) {
                    ++pos;
                }
                return true;
            }
            if (pos + 4 <= len && content.compare(pos, 4, "true") == 0) { pos += 4; return true; }
            if (pos + 5 <= len && content.compare(pos, 5, "false") == 0) { pos += 5; return true; }
            if (pos + 4 <= len && content.compare(pos, 4, "null") == 0) { pos += 4; return true; }
            return false;
        };

        skipWs();
        if (pos >= len || content[pos] != '[') return false;
        ++pos;
        skipWs();
        if (pos < len && content[pos] == ']') return false; // empty array

        const size_t maxSigs = isOverlay ? kMaxOverlaySignatures : kMaxResourceSignatures;
        std::vector<FileSignature> parsed;
        while (pos < len) {
            skipWs();
            if (pos >= len || content[pos] != '{') return false;
            ++pos;
            FileSignature s;
            std::string headerHex, footerHex;
            bool hasFmt = false, hasExt = false, hasCat = false, hasHdr = false, hasMax = false;
            skipWs();
            if (pos < len && content[pos] == '}') return false;
            while (pos < len) {
                std::string key;
                if (!parseString(key)) return false;
                skipWs();
                if (pos >= len || content[pos] != ':') return false;
                ++pos;
                if (key == "format") {
                    if (!parseString(s.format)) return false;
                    hasFmt = !s.format.empty();
                } else if (key == "extension") {
                    if (!parseString(s.extension)) return false;
                    hasExt = !s.extension.empty();
                } else if (key == "category") {
                    if (!parseString(s.category)) return false;
                    hasCat = !s.category.empty();
                } else if (key == "header") {
                    if (!parseString(headerHex)) return false;
                    hasHdr = true;
                } else if (key == "footer") {
                    if (!parseString(footerHex)) return false;
                } else if (key == "max_size" || key == "maxSize") {
                    if (!parseUint64(s.maxSize)) return false;
                    hasMax = true;
                } else if (key == "offset" || key == "headerOffset") {
                    uint64_t offVal = 0;
                    if (!parseUint64(offVal) || offVal > 65536ull) return false;
                    s.headerOffset = static_cast<uint32_t>(offVal);
                } else {
                    if (!skipValue(0)) return false;
                }
                skipWs();
                if (pos < len && content[pos] == ',') { ++pos; continue; }
                if (pos < len && content[pos] == '}') { ++pos; break; }
                return false;
            }
            if (!hasFmt || !hasExt || !hasCat || !hasHdr || !hasMax) return false;
            if (!isValidHexString(headerHex) || !isValidHexString(footerHex)) return false;
            if (headerHex.empty() || headerHex.size() > kMaxPatternBytesCap * 2u) return false;
            if (footerHex.size() > kMaxPatternBytesCap * 2u) return false;
            if (s.maxSize == 0) return false;
            s.header = hexToBytes(headerHex);
            s.footer = hexToBytes(footerHex);
            if (s.header.empty() || s.header.size() > kMaxPatternBytesCap || s.footer.size() > kMaxPatternBytesCap) {
                return false;
            }
            if (parsed.size() >= maxSigs) return false;
            parsed.push_back(std::move(s));

            skipWs();
            if (pos < len && content[pos] == ',') { ++pos; continue; }
            if (pos < len && content[pos] == ']') { ++pos; break; }
            return false;
        }
        skipWs();
        if (pos != len || parsed.empty()) return false;

        for (auto& s : parsed) {
            s.id = static_cast<int>(signatures.size());
            signatures.push_back(std::move(s));
        }
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

void loadEmbeddedSignatures(std::vector<FileSignature>& signatures) {
    auto addSig = [&](const std::string& fmt, const std::string& ext, const std::string& cat,
                      const std::vector<uint8_t>& head, const std::vector<uint8_t>& foot, uint64_t maxS) {
        FileSignature s;
        s.id = static_cast<int>(signatures.size());
        s.format = fmt;
        s.extension = ext;
        s.category = cat;
        s.header = head;
        s.footer = foot;
        s.maxSize = maxS;
        signatures.push_back(s);
    };

    // ============================================================
    // Images
    // ============================================================
    addSig("JPEG Image", ".jpg", "Image", {0xFF, 0xD8, 0xFF}, {0xFF, 0xD9}, 256 * 1024 * 1024);
    addSig("PNG Image", ".png", "Image", {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, {0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82}, 256 * 1024 * 1024);
    addSig("GIF Image", ".gif", "Image", {0x47, 0x49, 0x46, 0x38}, {0x00, 0x3B}, 64 * 1024 * 1024);
    // BM alone is too weak; expire-path validateBmp rejects / demotes FPs.
    addSig("BMP Image", ".bmp", "Image", {0x42, 0x4D}, {}, 50 * 1024 * 1024);
    // CA-006: specific RAW before generic TIFF — same-offset dedup keeps the
    // first match, so the 10-byte CR2 magic must precede the 4-byte TIFF one.
    addSig("Canon CR2 RAW", ".cr2", "Image", {0x49, 0x49, 0x2A, 0x00, 0x10, 0x00, 0x00, 0x00, 0x43, 0x52}, {}, 50 * 1024 * 1024);
    addSig("TIFF Image (LE)", ".tiff", "Image", {0x49, 0x49, 0x2A, 0x00}, {}, 100 * 1024 * 1024);
    addSig("TIFF Image (BE)", ".tiff", "Image", {0x4D, 0x4D, 0x00, 0x2A}, {}, 100 * 1024 * 1024);
    // BigTIFF variant magic 0x2B: 64-bit offsets/counts, parsed by the
    // BigTIFF branch of parseTiff. BigTIFF exists for files past 4 GiB.
    addSig("BigTIFF Image (LE)", ".tiff", "Image", {0x49, 0x49, 0x2B, 0x00}, {}, 8ULL * 1024 * 1024 * 1024);
    addSig("BigTIFF Image (BE)", ".tiff", "Image", {0x4D, 0x4D, 0x00, 0x2B}, {}, 8ULL * 1024 * 1024 * 1024);
    // CA-006: single RIFF-container signature. The subtype (WEBP/AVI/WAVE)
    // lives at bytes 8..11 and is resolved by validateRiff at emit time —
    // the old trio of same-magic signatures triple-reported every RIFF file.
    addSig("RIFF Container", ".riff", "Container", {0x52, 0x49, 0x46, 0x46}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("HEIC Image", ".heic", "Image", {0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x68, 0x65, 0x69, 0x63}, {}, 256 * 1024 * 1024);

    // ============================================================
    // Documents
    // ============================================================
    addSig("PDF Document", ".pdf", "Document", {0x25, 0x50, 0x44, 0x46, 0x2D}, {0x25, 0x25, 0x45, 0x4F, 0x46}, 100 * 1024 * 1024);
    // RTF uses balanced-brace structural parser (parseRtfBounded); the old
    // 1-byte '}' footer truncated every document at the first inner group.
    addSig("RTF Document", ".rtf", "Document", {0x7B, 0x5C, 0x72, 0x74, 0x66, 0x31}, {}, 20 * 1024 * 1024);
    addSig("MS Office (OLE2)", ".doc", "Document", {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, {}, 100 * 1024 * 1024);
    // CA-002: doc/xls/ppt/msi/msg all share the OLE2 magic above; JSON entries
    // per product were removed (same-offset dedup kept whichever loaded first,
    // mislabeling the rest). Text-magic "signatures" (Markdown/XML/HTML/LaTeX/
    // SVG/MBOX/EXE MZ/...) are gone entirely — they matched ordinary text and
    // opened maxSize-sized phantom carves, which is what flooded results.

    // ============================================================
    // Video
    // ============================================================
    // Generic ftyp catch for brands not listed in appendFtypMediaSignatures
    // (which run first and win the same-offset dedup).
    addSig("MP4 Video", ".mp4", "Video", {0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("MKV/WebM Video", ".mkv", "Video", {0x1A, 0x45, 0xDF, 0xA3}, {}, 4ULL * 1024 * 1024 * 1024);
    addSig("MPEG Video", ".mpg", "Video", {0x00, 0x00, 0x01, 0xBA}, {0x00, 0x00, 0x01, 0xB9}, 2ULL * 1024 * 1024 * 1024);
    addSig("FLV Video", ".flv", "Video", {0x46, 0x4C, 0x56, 0x01}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("ASF Video (WMV)", ".wmv", "Video", {0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("3GP Video", ".3gp", "Video", {0x00, 0x00, 0x00, 0x14, 0x66, 0x74, 0x79, 0x70, 0x33, 0x67, 0x70}, {}, 1ULL * 1024 * 1024 * 1024);
    addSig("MPEG-TS", ".ts", "Video", {0x47, 0x40, 0x00}, {}, 4ULL * 1024 * 1024 * 1024);
    addSig("SWF Flash", ".swf", "Video", {0x46, 0x57, 0x53}, {}, 100 * 1024 * 1024);

    // ============================================================
    // Audio
    // ============================================================
    addSig("MP3 Audio", ".mp3", "Audio", {0x49, 0x44, 0x33}, {}, 128 * 1024 * 1024);
    addSig("FLAC Audio", ".flac", "Audio", {0x66, 0x4C, 0x61, 0x43}, {}, 100 * 1024 * 1024);
    addSig("Core Audio CAF", ".caf", "Audio", {0x63, 0x61, 0x66, 0x66}, {}, 4ULL * 1024 * 1024 * 1024);
    addSig("FL Studio Project", ".flp", "Audio", {0x46, 0x4C, 0x68, 0x64}, {}, 500 * 1024 * 1024);
    addSig("OGG Audio", ".ogg", "Audio", {0x4F, 0x67, 0x67, 0x53}, {}, 100 * 1024 * 1024);
    addSig("MIDI Audio", ".mid", "Audio", {0x4D, 0x54, 0x68, 0x64}, {}, 5 * 1024 * 1024);
    addSig("AIFF Audio", ".aiff", "Audio", {0x46, 0x4F, 0x52, 0x4D}, {}, 100 * 1024 * 1024);
    addSig("APE Audio", ".ape", "Audio", {0x4D, 0x41, 0x43, 0x20}, {}, 100 * 1024 * 1024);
    addSig("WavPack Audio", ".wv", "Audio", {0x77, 0x76, 0x70, 0x6B}, {}, 100 * 1024 * 1024);
    addSig("Musepack MPC", ".mpc", "Audio", {0x4D, 0x50, 0x2B, 0x05}, {}, 50 * 1024 * 1024);

    // ============================================================
    // Archives
    // ============================================================
    addSig("ZIP/DOCX/XLSX", ".zip", "Archive", {0x50, 0x4B, 0x03, 0x04}, {0x50, 0x4B, 0x05, 0x06}, 500 * 1024 * 1024);
    addSig("RAR Archive", ".rar", "Archive", {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00}, {}, 500 * 1024 * 1024);
    addSig("RAR Archive v5", ".rar", "Archive", {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00}, {}, 500 * 1024 * 1024);
    addSig("7-Zip Archive", ".7z", "Archive", {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}, {}, 500 * 1024 * 1024);
    addSig("GZIP Archive", ".gz", "Archive", {0x1F, 0x8B, 0x08}, {}, 100 * 1024 * 1024);
    addSig("BZIP2 Archive", ".bz2", "Archive", {0x42, 0x5A, 0x68}, {}, 100 * 1024 * 1024);
    addSig("XZ Archive", ".xz", "Archive", {0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00}, {}, 500 * 1024 * 1024);
    addSig("ZSTD Archive", ".zst", "Archive", {0x28, 0xB5, 0x2F, 0xFD}, {}, 500 * 1024 * 1024);
    addSig("LZ4 Archive", ".lz4", "Archive", {0x04, 0x22, 0x4D, 0x18}, {}, 500 * 1024 * 1024);
    addSig("CAB Archive", ".cab", "Archive", {0x4D, 0x53, 0x43, 0x46}, {}, 500 * 1024 * 1024);

    // ============================================================
    // Databases & Email
    // ============================================================
    addSig("SQLite Database", ".sqlite", "Database", {0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00}, {}, 1ULL * 1024 * 1024 * 1024);
    addSig("PST/OST Email Data", ".pst", "Email", {0x21, 0x42, 0x44, 0x4E}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("MS Access DB", ".mdb", "Database", {0x00, 0x01, 0x00, 0x00, 0x53, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64, 0x20, 0x4A, 0x65, 0x74}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("MS Access 2007+", ".accdb", "Database", {0x00, 0x01, 0x00, 0x00, 0x53, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64, 0x20, 0x41, 0x43, 0x45}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("Windows Shortcut", ".lnk", "System", {0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00}, {}, 1 * 1024 * 1024);

    // ============================================================
    // System & Forensics
    // ============================================================
    addSig("NTFS MFT Record", ".mft", "System", {0x46, 0x49, 0x4C, 0x45, 0x30}, {}, 1024); // MFT FILE0 record is typically 1024 bytes
    addSig("Windows EDB", ".edb", "Database", {0xEF, 0xCD, 0xAB, 0x89}, {}, 500 * 1024 * 1024);
    signatures.back().headerOffset = 4;
    addSig("Thumbcache DB", ".db", "Database", {0x56, 0x65, 0x72, 0x35, 0x46, 0x69, 0x6C}, {}, 512 * 1024 * 1024);
    addSig("Windows Prefetch", ".pf", "Misc", {0x4D, 0x41, 0x4D, 0x04}, {}, 1024 * 1024); // MAMx (Win10/11)
    addSig("Windows Prefetch v26", ".pf", "Misc", {0x1A, 0x00, 0x00, 0x00, 0x53, 0x43, 0x43, 0x41}, {}, 1024 * 1024);
    addSig("Windows Prefetch v30", ".pf", "Misc", {0x1E, 0x00, 0x00, 0x00, 0x53, 0x43, 0x43, 0x41}, {}, 1024 * 1024);
    addSig("Windows Prefetch v31", ".pf", "Misc", {0x1F, 0x00, 0x00, 0x00, 0x53, 0x43, 0x43, 0x41}, {}, 1024 * 1024);
    addSig("Windows Prefetch v23", ".pf", "Misc", {0x17, 0x00, 0x00, 0x00, 0x53, 0x43, 0x43, 0x41}, {}, 1024 * 1024);
    addSig("Windows Prefetch v17", ".pf", "Misc", {0x11, 0x00, 0x00, 0x00, 0x53, 0x43, 0x43, 0x41}, {}, 1024 * 1024);

    // Real EVTX magic is "ElfFile\0" (the old "elif" matched every Python file).
    addSig("EVTX Log", ".evtx", "Misc", {0x45, 0x6C, 0x66, 0x46, 0x69, 0x6C, 0x65, 0x00}, {}, 100 * 1024 * 1024);

    // ============================================================
    // Disk Images & Virtualization
    // ============================================================
    addSig("VHD Disk Image", ".vhd", "DiskImage", {0x63, 0x6F, 0x6E, 0x65, 0x63, 0x74, 0x69, 0x78}, {}, 100ULL * 1024 * 1024 * 1024);
    addSig("VMDK Disk Image", ".vmdk", "DiskImage", {0x4B, 0x44, 0x4D, 0x56}, {}, 100ULL * 1024 * 1024 * 1024);
    addSig("QCOW2 Disk Image", ".qcow2", "DiskImage", {0x51, 0x46, 0x49, 0xFB}, {}, 100ULL * 1024 * 1024 * 1024);
    addSig("VDI VirtualBox", ".vdi", "DiskImage", {0x3C, 0x3C, 0x3C, 0x20}, {}, 100ULL * 1024 * 1024 * 1024);

    // ============================================================
    // Fonts
    // ============================================================
    addSig("TrueType Font", ".ttf", "Font", {0x00, 0x01, 0x00, 0x00, 0x00}, {}, 10 * 1024 * 1024);
    addSig("OpenType Font", ".otf", "Font", {0x4F, 0x54, 0x54, 0x4F}, {}, 10 * 1024 * 1024);
    addSig("WOFF Font", ".woff", "Font", {0x77, 0x4F, 0x46, 0x46}, {}, 10 * 1024 * 1024);
    addSig("WOFF2 Font", ".woff2", "Font", {0x77, 0x4F, 0x46, 0x32}, {}, 10 * 1024 * 1024);

    // ============================================================
    // Misc & forensic artifacts
    // ============================================================
    addSig("PCap Network", ".pcap", "Network", {0xD4, 0xC3, 0xB2, 0xA1}, {}, 1ULL * 1024 * 1024 * 1024);
    addSig("PCap-ng Network", ".pcapng", "Network", {0x0A, 0x0D, 0x0D, 0x0A}, {}, 1ULL * 1024 * 1024 * 1024);
    addSig("Fuji RAF RAW", ".raf", "Image", {0x46, 0x55, 0x4A, 0x49, 0x46, 0x49, 0x4C, 0x4D, 0x43, 0x43, 0x44, 0x2D, 0x52, 0x41, 0x57, 0x20}, {}, 100 * 1024 * 1024);
    // CA-038: ORF/RW2 are TIFF-IFD with a variant magic (parseTiff). X3F
    // bounds via SECd at EOF-4 (parseX3fBounded). NEF/ARW/DNG: generic TIFF
    // magic; parseTiff Make/DNGVersion retags .nef/.arw/.dng.
    addSig("Olympus ORF RAW (IIRO)", ".orf", "Image", {0x49, 0x49, 0x52, 0x4F}, {}, 128 * 1024 * 1024);
    addSig("Olympus ORF RAW (IIRS)", ".orf", "Image", {0x49, 0x49, 0x52, 0x53}, {}, 128 * 1024 * 1024);
    addSig("Panasonic RW2 RAW", ".rw2", "Image", {0x49, 0x49, 0x55, 0x00}, {}, 128 * 1024 * 1024);
    // X3F: FOVb + SECd directory at EOF-4 (parseX3fBounded). Unboundable
    // candidates still drop under CA-001.
    addSig("Sigma X3F RAW", ".x3f", "Image", {0x46, 0x4F, 0x56, 0x62}, {}, 128 * 1024 * 1024);
    addSig("JPEG2000 JP2", ".jp2", "Image", {0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D, 0x0A, 0x87, 0x0A}, {}, 50 * 1024 * 1024);
    addSig("Apple Sparse Image", ".sparseimage", "DiskImage", {0xE8, 0x5D, 0x9B, 0x53, 0x2D, 0x29, 0x2D, 0x21}, {}, 100 * 1024 * 1024);
    addSig("KeePass KDBX", ".kdbx", "Document", {0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5}, {}, 50 * 1024 * 1024);
    addSig("OneNote Package", ".one", "Document", {0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD9, 0xA7, 0x4D}, {}, 500 * 1024 * 1024);
    addSig("Adobe InDesign", ".indd", "Document", {0x06, 0x06, 0xED, 0xFD, 0xD5, 0x06, 0xE2, 0x17}, {}, 500 * 1024 * 1024);
    addSig("Blender Blend", ".blend", "Document", {0x42, 0x4C, 0x45, 0x4E, 0x44, 0x45, 0x52}, {}, 500 * 1024 * 1024);

    // ============================================================
    // Audit gap-fill: common forensic targets that had no signature
    // ============================================================
    addSig("Photoshop PSD", ".psd", "Image", {0x38, 0x42, 0x50, 0x53}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("Photoshop PSB", ".psb", "Image", {0x38, 0x42, 0x50, 0x42}, {}, 8ULL * 1024 * 1024 * 1024);
    // PE/EXE: "MZ" alone is a 2-byte micro-header; the standard linker
    // DOS stub begins MZ 90 00 03 — real binaries only, no text matches.
    addSig("Windows PE/EXE", ".exe", "Executable", {0x4D, 0x5A, 0x90, 0x00, 0x03}, {}, 512ULL * 1024 * 1024);
    // ISO 9660: PVD = 0x01 + "CD001" at 0x8000 — carving starts at the
    // descriptor, so the 32 KiB system area is lost but the image mounts.
    addSig("ISO 9660 CD Image", ".iso", "DiskImage", {0x01, 0x43, 0x44, 0x30, 0x30, 0x31}, {}, 8ULL * 1024 * 1024 * 1024);
    addSig("AutoCAD DWG", ".dwg", "Document", {0x41, 0x43, 0x31, 0x30}, {}, 500ULL * 1024 * 1024);
    addSig("PostScript/EPS", ".eps", "Document", {0x25, 0x21, 0x50, 0x53, 0x2D, 0x41, 0x64, 0x6F, 0x62, 0x65}, {0x25, 0x25, 0x45, 0x4F, 0x46}, 100 * 1024 * 1024);
    addSig("Windows Icon", ".ico", "Image", {0x00, 0x00, 0x01, 0x00}, {}, 10 * 1024 * 1024);
    // Same directory layout as ICO with type 2; parseIco accepts both and
    // retags the extension from the type field.
    addSig("Windows Cursor", ".cur", "Image", {0x00, 0x00, 0x02, 0x00}, {}, 10 * 1024 * 1024);
    addSig("WebAssembly", ".wasm", "Executable", {0x00, 0x61, 0x73, 0x6D}, {}, 100 * 1024 * 1024);
    addSig("Compiled Help CHM", ".chm", "Document", {0x49, 0x54, 0x53, 0x46}, {}, 200 * 1024 * 1024);

    // --- Executables / bytecode -------------------------------------------------
    addSig("ELF Executable", ".elf", "Executable", {0x7F, 0x45, 0x4C, 0x46}, {}, 512ULL * 1024 * 1024);
    addSig("Mach-O 32 LE", ".macho", "Executable", {0xCE, 0xFA, 0xED, 0xFE}, {}, 256 * 1024 * 1024);
    addSig("Mach-O 64 LE", ".macho", "Executable", {0xCF, 0xFA, 0xED, 0xFE}, {}, 256 * 1024 * 1024);
    addSig("Mach-O 32 BE", ".macho", "Executable", {0xFE, 0xED, 0xFA, 0xCE}, {}, 256 * 1024 * 1024);
    addSig("Mach-O 64 BE", ".macho", "Executable", {0xFE, 0xED, 0xFA, 0xCF}, {}, 256 * 1024 * 1024);
    // 0xCAFE BABE is shared by Java class AND Mach-O fat — emitted once as .class.
    addSig("Java Class", ".class", "Executable", {0xCA, 0xFE, 0xBA, 0xBE}, {}, 50 * 1024 * 1024);
    addSig("Android DEX", ".dex", "Executable", {0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00}, {}, 200 * 1024 * 1024);
    addSig("Python Bytecode 2.x", ".pyc", "Executable", {0x42, 0x0D, 0x0D, 0x0A}, {}, 20 * 1024 * 1024);
    addSig("Python Bytecode 3.4-3.7", ".pyc", "Executable", {0x55, 0x0D, 0x0D, 0x0A}, {}, 20 * 1024 * 1024);
    addSig("Python Bytecode 3.8+", ".pyc", "Executable", {0x6F, 0x0D, 0x0D, 0x0A}, {}, 20 * 1024 * 1024);
    addSig("Lua Bytecode", ".luac", "Executable", {0x1B, 0x4C, 0x75, 0x61}, {}, 20 * 1024 * 1024);
    addSig("Erlang BEAM", ".beam", "Executable", {0x46, 0x4F, 0x52, 0x31}, {}, 50 * 1024 * 1024);
    addSig("NSIS Installer", ".exe", "Executable", {0xEF, 0xBE, 0xAD, 0xDE, 0x4E, 0x75, 0x6C, 0x6C, 0x73, 0x6F, 0x66, 0x74, 0x49, 0x6E, 0x73, 0x74}, {}, 2ULL * 1024 * 1024 * 1024);

    // --- Archives / filesystems-in-a-file ---------------------------------------
    addSig("Windows WIM Image", ".wim", "Archive", {0x4D, 0x53, 0x57, 0x49, 0x4D}, {}, 20ULL * 1024 * 1024 * 1024);
    addSig("LHA Archive lh5", ".lha", "Archive", {0x2D, 0x6C, 0x68, 0x35, 0x2D}, {}, 100 * 1024 * 1024);
    addSig("LHA Archive lh6", ".lha", "Archive", {0x2D, 0x6C, 0x68, 0x36, 0x2D}, {}, 100 * 1024 * 1024);
    addSig("LHA Archive lh0", ".lha", "Archive", {0x2D, 0x6C, 0x68, 0x30, 0x2D}, {}, 100 * 1024 * 1024);
    addSig("StuffIt SIT", ".sit", "Archive", {0x53, 0x49, 0x54, 0x21}, {}, 500 * 1024 * 1024);
    addSig("cpio newc", ".cpio", "Archive", {0x30, 0x37, 0x30, 0x37, 0x30, 0x31}, {}, 1ULL * 1024 * 1024 * 1024);
    addSig("LZFSE Compressed", ".lzfse", "Archive", {0x62, 0x76, 0x78, 0x32}, {}, 500 * 1024 * 1024);
    addSig("SquashFS BE", ".sqfs", "DiskImage", {0x73, 0x71, 0x73, 0x68}, {}, 20ULL * 1024 * 1024 * 1024);
    addSig("CramFS", ".cramfs", "DiskImage", {0x45, 0x3D, 0xCD, 0x28}, {}, 4ULL * 1024 * 1024 * 1024);
    addSig("UBIFS Image", ".ubi", "DiskImage", {0x31, 0x18, 0x10, 0x06}, {}, 20ULL * 1024 * 1024 * 1024);
    addSig("Android Sparse Img", ".img", "DiskImage", {0x3A, 0xFF, 0x26, 0xED}, {}, 20ULL * 1024 * 1024 * 1024);
    addSig("Android Boot Img", ".img", "DiskImage", {0x41, 0x4E, 0x44, 0x52, 0x4F, 0x49, 0x44, 0x21}, {}, 512 * 1024 * 1024);
    addSig("CHD MAME Image", ".chd", "DiskImage", {0x4D, 0x43, 0x6F, 0x6D, 0x70, 0x72, 0x48, 0x44}, {}, 20ULL * 1024 * 1024 * 1024);
    addSig("CISO PSP Image", ".cso", "DiskImage", {0x43, 0x49, 0x53, 0x4F}, {}, 10ULL * 1024 * 1024 * 1024);
    addSig("WBFS Wii Image", ".wbfs", "DiskImage", {0x57, 0x42, 0x46, 0x53}, {}, 20ULL * 1024 * 1024 * 1024);
    addSig("Dolphin RVZ Image", ".rvz", "DiskImage", {0x52, 0x56, 0x5A, 0x01}, {}, 20ULL * 1024 * 1024 * 1024);
    addSig("PS3 PKG Package", ".pkg", "Archive", {0x7F, 0x50, 0x4B, 0x47}, {}, 20ULL * 1024 * 1024 * 1024);
    addSig("Doom IWAD", ".wad", "Misc", {0x49, 0x57, 0x41, 0x44}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("Doom PWAD", ".wad", "Misc", {0x50, 0x57, 0x41, 0x44}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("Quake BSP", ".bsp", "Misc", {0x49, 0x42, 0x53, 0x50}, {}, 512 * 1024 * 1024);
    addSig("UF2 Firmware", ".uf2", "Misc", {0x55, 0x46, 0x32, 0x0A}, {}, 64 * 1024 * 1024);
    addSig("PS3 PUP Update", ".pup", "Misc", {0x53, 0x43, 0x45, 0x00}, {}, 2ULL * 1024 * 1024 * 1024);

    // --- Media -------------------------------------------------------------------
    addSig("MXF Video", ".mxf", "Video", {0x06, 0x0E, 0x2B, 0x34, 0x02, 0x05, 0x01, 0x01, 0x0D, 0x01, 0x02}, {}, 8ULL * 1024 * 1024 * 1024);
    addSig("Magic Lantern MLV", ".mlv", "Video", {0x4D, 0x4C, 0x56, 0x49}, {}, 8ULL * 1024 * 1024 * 1024);
    addSig("Blackmagic BRAW", ".braw", "Video", {0x00, 0x00, 0x00, 0x08, 0x77, 0x69, 0x64, 0x65}, {}, 8ULL * 1024 * 1024 * 1024);
    addSig("RED Camera R3D", ".r3d", "Video", {0x52, 0x45, 0x44, 0x32}, {}, 20ULL * 1024 * 1024 * 1024);
    signatures.back().headerOffset = 4;
    addSig("DPX Frame", ".dpx", "Video", {0x53, 0x44, 0x50, 0x58}, {}, 100 * 1024 * 1024);
    addSig("DPX Frame BE", ".dpx", "Video", {0x58, 0x50, 0x44, 0x53}, {}, 100 * 1024 * 1024);
    addSig("DSD DSF Audio", ".dsf", "Audio", {0x44, 0x53, 0x44, 0x20}, {}, 4ULL * 1024 * 1024 * 1024);
    addSig("RF64 WAV", ".wav", "Audio", {0x52, 0x46, 0x36, 0x34}, {}, 8ULL * 1024 * 1024 * 1024);
    addSig("RIFX WAV BE", ".wav", "Audio", {0x52, 0x49, 0x46, 0x58}, {}, 4ULL * 1024 * 1024 * 1024);
    addSig("W64 Sonic Foundry", ".w64", "Audio", {0x72, 0x69, 0x66, 0x66}, {}, 4ULL * 1024 * 1024 * 1024);
    addSig("Musepack SV8", ".mpc", "Audio", {0x4D, 0x50, 0x43, 0x4B}, {}, 512 * 1024 * 1024);
    addSig("DTS Audio", ".dts", "Audio", {0x7F, 0xFE, 0x80, 0x01}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("Impulse Tracker", ".it", "Audio", {0x49, 0x4D, 0x50, 0x4D}, {}, 100 * 1024 * 1024);
    addSig("SID Tune PSID", ".sid", "Audio", {0x50, 0x53, 0x49, 0x44}, {}, 10 * 1024 * 1024);
    addSig("SID Tune RSID", ".sid", "Audio", {0x52, 0x53, 0x49, 0x44}, {}, 10 * 1024 * 1024);
    addSig("VGM Audio", ".vgm", "Audio", {0x56, 0x67, 0x6D, 0x20}, {}, 100 * 1024 * 1024);
    addSig("SNES SPC", ".spc", "Audio", {0x53, 0x4E, 0x45, 0x53, 0x2D, 0x53, 0x50, 0x43}, {}, 10 * 1024 * 1024);

    // --- Images -------------------------------------------------------------------
    addSig("QOI Image", ".qoi", "Image", {0x71, 0x6F, 0x69, 0x66}, {}, 500 * 1024 * 1024);
    addSig("Khronos KTX2", ".ktx2", "Image", {0xAB, 0x4B, 0x54, 0x58, 0x20, 0x32, 0x30, 0xBB, 0x0D, 0x0A, 0x1A, 0x0A}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("Khronos KTX", ".ktx", "Image", {0xAB, 0x4B, 0x54, 0x58, 0x20, 0x31, 0x31, 0xBB, 0x0D, 0x0A, 0x1A, 0x0A}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("DirectDraw DDS", ".dds", "Image", {0x44, 0x44, 0x53, 0x20}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("glTF Binary GLB", ".glb", "Document", {0x67, 0x6C, 0x54, 0x46}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("RF64 Broadcast Wave", ".rf64", "Audio", {0x52, 0x46, 0x36, 0x34, 0xFF, 0xFF, 0xFF, 0xFF, 0x57, 0x41, 0x56, 0x45}, {}, 20ULL * 1024 * 1024 * 1024);
    addSig("Registry Hive", ".hiv", "System", {0x72, 0x65, 0x67, 0x66}, {}, 2ULL * 1024 * 1024 * 1024);

    addSig("JPEG-XL Container", ".jxl", "Image", {0x00, 0x00, 0x00, 0x0C, 0x4A, 0x58, 0x4C, 0x20, 0x0D, 0x0A, 0x87, 0x0A}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("Apple ICNS Icon", ".icns", "Image", {0x69, 0x63, 0x6E, 0x73}, {}, 100 * 1024 * 1024);
    addSig("PCX Image v5", ".pcx", "Image", {0x0A, 0x05, 0x01}, {}, 100 * 1024 * 1024);
    addSig("PCX Image v2.8", ".pcx", "Image", {0x0A, 0x02, 0x01}, {}, 100 * 1024 * 1024);
    addSig("DjVu Document", ".djvu", "Document", {0x41, 0x54, 0x26, 0x54, 0x46, 0x4F, 0x52, 0x4D}, {}, 500 * 1024 * 1024);
    addSig("Microsoft LIT", ".lit", "Document", {0x49, 0x54, 0x4F, 0x4C, 0x49, 0x54, 0x4C, 0x53}, {}, 500 * 1024 * 1024);
    addSig("AutoCAD DWF", ".dwf", "Document", {0x28, 0x44, 0x57, 0x46, 0x20}, {}, 500 * 1024 * 1024);
    addSig("Finale Score", ".mus", "Document", {0x45, 0x4E, 0x49, 0x47, 0x4D, 0x41}, {}, 100 * 1024 * 1024);
    addSig("Sibelius Score", ".sib", "Document", {0x0F, 0x53, 0x49, 0x42, 0x45, 0x4C, 0x49, 0x55, 0x53}, {}, 100 * 1024 * 1024);
    addSig("FBX 3D Binary", ".fbx", "Document", {0x4B, 0x61, 0x79, 0x64, 0x61, 0x72, 0x61, 0x20, 0x46, 0x42, 0x58, 0x20, 0x42, 0x69, 0x6E, 0x61, 0x72, 0x79, 0x20, 0x20}, {}, 2ULL * 1024 * 1024 * 1024);
    addSig("TrueType Collection", ".ttc", "Font", {0x74, 0x74, 0x63, 0x66}, {}, 100 * 1024 * 1024);
    addSig("Berkeley DB", ".db", "Database", {0x00, 0x05, 0x31, 0x62}, {}, 10ULL * 1024 * 1024 * 1024);
    addSig("SQLite WAL", ".wal", "Database", {0x37, 0x7F, 0x06, 0x82}, {}, 10ULL * 1024 * 1024 * 1024);
    addSig("SQLite WAL v2", ".wal", "Database", {0x37, 0x7F, 0x06, 0x83}, {}, 10ULL * 1024 * 1024 * 1024);
    addSig("Snoop Capture", ".snoop", "Network", {0x73, 0x6E, 0x6F, 0x6F, 0x70, 0x00}, {}, 1ULL * 1024 * 1024 * 1024);
    addSig("PCap BE", ".pcap", "Network", {0xA1, 0xB2, 0xC3, 0xD4}, {}, 1ULL * 1024 * 1024 * 1024);
    // Nanosecond-resolution pcap magics (same header layout, ts in ns).
    addSig("PCap ns LE", ".pcap", "Network", {0x4D, 0x3C, 0xB2, 0xA1}, {}, 1ULL * 1024 * 1024 * 1024);
    addSig("PCap ns BE", ".pcap", "Network", {0xA1, 0xB2, 0x3C, 0x4D}, {}, 1ULL * 1024 * 1024 * 1024);

    // --- Forensic artifacts ---------------------------------------------------------
    addSig("EWF2 Ex01 Image", ".ex01", "DiskImage", {0x4C, 0x56, 0x46, 0x09, 0x0D, 0x0A, 0xFF, 0x00}, {}, 4ULL * 1024 * 1024 * 1024 * 1024);
    addSig("LUKS Volume", ".luks", "System", {0x4C, 0x55, 0x4B, 0x53, 0xBA, 0xBE}, {}, 64 * 1024);
    addSig("BitLocker FVE", ".fve", "System", {0x2D, 0x46, 0x56, 0x45, 0x2D}, {}, 64 * 1024);
    addSig("Hibernation File", ".sys", "System", {0x68, 0x69, 0x62, 0x72}, {}, 64ULL * 1024 * 1024 * 1024);
    addSig("Hibernation HIBR", ".sys", "System", {0x48, 0x49, 0x42, 0x52}, {}, 64ULL * 1024 * 1024 * 1024);
    addSig("Windows Minidump", ".dmp", "System", {0x4D, 0x44, 0x4D, 0x50}, {}, 10ULL * 1024 * 1024 * 1024);
    addSig("Windows Full Dump", ".dmp", "System", {0x50, 0x41, 0x47, 0x45, 0x44, 0x55, 0x4D, 0x50}, {}, 64ULL * 1024 * 1024 * 1024);
    addSig("Windows Full Dump 64", ".kdmp", "System", {0x50, 0x41, 0x47, 0x45, 0x44, 0x55, 0x36, 0x34}, {}, 64ULL * 1024 * 1024 * 1024);
    addSig("VMware Suspend", ".vmss", "System", {0xD2, 0xBE, 0xD2, 0xBE}, {}, 64ULL * 1024 * 1024 * 1024);
    addSig("NTFS INDX Record", ".indx", "System", {0x49, 0x4E, 0x44, 0x58}, {}, 64 * 1024);
    addSig("NTFS LogFile RCRD", ".rcrd", "System", {0x52, 0x43, 0x52, 0x44}, {}, 64 * 1024);
    addSig("NTFS LogFile RSTR", ".rstr", "System", {0x52, 0x53, 0x54, 0x52}, {}, 64 * 1024);
    addSig("IE index.dat", ".dat", "System", {0x43, 0x6C, 0x69, 0x65, 0x6E, 0x74, 0x20, 0x55, 0x72, 0x6C, 0x43, 0x61, 0x63, 0x68, 0x65}, {}, 1ULL * 1024 * 1024 * 1024);
    addSig("Android Backup", ".ab", "Archive", {0x41, 0x4E, 0x44, 0x52, 0x4F, 0x49, 0x44, 0x20, 0x42, 0x41, 0x43, 0x4B, 0x55, 0x50}, {}, 20ULL * 1024 * 1024 * 1024);
    addSig("Apple Binary Plist", ".plist", "System", {0x62, 0x70, 0x6C, 0x69, 0x73, 0x74}, {}, 100 * 1024 * 1024);
    addSig("Apple DS_Store", ".ds_store", "System", {0x00, 0x00, 0x00, 0x01, 0x42, 0x75, 0x64, 0x31}, {}, 10 * 1024 * 1024);
    addSig("Apple Keychain", ".keychain", "System", {0x6B, 0x79, 0x63, 0x68}, {}, 1ULL * 1024 * 1024 * 1024);
    addSig("AppleDouble File", ".ad", "System", {0x00, 0x05, 0x16, 0x07}, {}, 100 * 1024 * 1024);
    addSig("macOS FSEvents", ".fsevents", "System", {0x31, 0x53, 0x4C, 0x44}, {}, 100 * 1024 * 1024);
    addSig("macOS FSEvents v2", ".fsevents", "System", {0x32, 0x53, 0x4C, 0x44}, {}, 100 * 1024 * 1024);
    addSig("Chrome CRX", ".crx", "Archive", {0x43, 0x72, 0x32, 0x34}, {}, 500 * 1024 * 1024);
    addSig("Firefox mozlz4", ".mozlz4", "Archive", {0x6D, 0x6F, 0x7A, 0x4C, 0x7A, 0x34, 0x30}, {}, 100 * 1024 * 1024);
}

void appendFtypMediaSignatures(std::vector<FileSignature>& signatures) {
    struct BrandRow {
        const char* fmt;
        const char* ext;
        const char* cat;
        const char* brand; // 4-char major brand
        uint32_t boxSize;
        uint64_t maxS;
    };
    static const BrandRow rows[] = {
        {"HEIF heif", ".heif", "Image", "heif", 0x18, 256u << 20},
        {"HEIF mif1", ".heif", "Image", "mif1", 0x18, 256u << 20},
        {"HEIC hevc", ".heic", "Image", "hevc", 0x18, 256u << 20},
        {"HEIC heix", ".heic", "Image", "heix", 0x18, 256u << 20},
        {"HEIC hev1", ".heic", "Image", "hev1", 0x18, 256u << 20},
        {"HEIC msf1", ".heic", "Image", "msf1", 0x18, 256u << 20},
        {"AVIF avif", ".avif", "Image", "avif", 0x20, 256u << 20},
        {"AVIF avis", ".avif", "Image", "avis", 0x20, 256u << 20},
        {"MP4 isom", ".mp4", "Video", "isom", 0x18, 4ULL << 30},
        {"MP4 iso2", ".mp4", "Video", "iso2", 0x18, 4ULL << 30},
        {"MP4 mp41", ".mp4", "Video", "mp41", 0x18, 4ULL << 30},
        {"MP4 mp42", ".mp4", "Video", "mp42", 0x18, 4ULL << 30},
        {"MP4 avc1", ".mp4", "Video", "avc1", 0x18, 4ULL << 30},
        {"MP4 ndas", ".mp4", "Video", "ndas", 0x18, 4ULL << 30},
        {"MP4 dash", ".mp4", "Video", "dash", 0x18, 4ULL << 30},
        {"M4V video", ".m4v", "Video", "M4V ", 0x1C, 4ULL << 30},
        {"M4A audio", ".m4a", "Audio", "M4A ", 0x1C, 256u << 20},
        {"3GP 3gp4", ".3gp", "Video", "3gp4", 0x18, 2ULL << 30},
        {"3GP 3gp5", ".3gp", "Video", "3gp5", 0x18, 2ULL << 30},
        {"3GP 3ga", ".3ga", "Audio", "3ga ", 0x18, 256u << 20},
        {"MOV qt  ", ".mov", "Video", "qt  ", 0x14, 4ULL << 30},
        {"F4V flash", ".f4v", "Video", "f4v ", 0x18, 4ULL << 30},
        {"CR3 Canon", ".cr3", "Image", "crx ", 0x18, 256u << 20},
    };
    // ftyp length varies with the compatible-brand count (8 + 8 + 4*n).
    // Cameras and muxers emit anywhere from 2 to 7 brands; matching only the
    // row's canonical length misses real files (e.g. a 4-brand isom file has
    // len 0x20). Emit every plausible length per brand — duplicates collapse
    // in the dedup window and the bounded parse re-derives the true brand.
    for (const auto& r : rows) {
        for (uint32_t boxLen = 0x14; boxLen <= 0x30; boxLen += 4) {
            FileSignature s;
            s.id = static_cast<int>(signatures.size());
            s.format = r.fmt;
            s.extension = r.ext;
            s.category = r.cat;
            s.maxSize = r.maxS;
            s.header.resize(12);
            s.header[0] = static_cast<uint8_t>((boxLen >> 24) & 0xFF);
            s.header[1] = static_cast<uint8_t>((boxLen >> 16) & 0xFF);
            s.header[2] = static_cast<uint8_t>((boxLen >> 8) & 0xFF);
            s.header[3] = static_cast<uint8_t>(boxLen & 0xFF);
            s.header[4] = 'f';
            s.header[5] = 't';
            s.header[6] = 'y';
            s.header[7] = 'p';
            for (int i = 0; i < 4; ++i) s.header[8 + i] = static_cast<uint8_t>(r.brand[i]);
            signatures.push_back(s);
        }
    }
}

static std::mutex g_resourceSignatureMutex;
static std::vector<FileSignature> g_resourceSignatures;

// P0-3: optional user signature overlay — a JSON file in the resource
// signature format, loaded on top of the built-ins for every scan.
static std::string g_signatureOverlayPath;

} // namespace

int CarvingEngine::setResourceSignatureDir(const std::string& dir) {
    std::vector<FileSignature> loaded;
    if (!dir.empty()) {
        const auto path = utf8Path(dir);
        if (!path.is_absolute()) return -1;
        CarvingEngine hexer;
        const auto hexFn = [&hexer](const std::string& hex) { return hexer.hexToBytes(hex); };
        for (const char* name : {"signatures-extended.json", "signatures-supplement.json"}) {
            if (!appendSignaturesFromJson(loaded, pathToUtf8(path / name), hexFn)) return -1;
        }
        const auto proPath = path / "signatures-pro.json";
        std::error_code ec;
        if (std::filesystem::exists(proPath, ec)) {
            if (!appendSignaturesFromJson(loaded, pathToUtf8(proPath), hexFn)) return -1;
        }
    }
    const auto count = static_cast<int>(loaded.size());
    std::lock_guard<std::mutex> lock(g_resourceSignatureMutex);
    g_resourceSignatures = std::move(loaded);
    return count;
}

bool CarvingEngine::setSignatureOverlay(const std::string& path) {
    if (path.empty()) {
        std::lock_guard<std::mutex> lock(g_resourceSignatureMutex);
        g_signatureOverlayPath.clear();
        return true;
    }
    CarvingEngine hexer;
    std::vector<FileSignature> probe;
    auto hexFn = [&hexer](const std::string& hex) { return hexer.hexToBytes(hex); };
    if (!appendSignaturesFromJson(probe, path, hexFn, /*isOverlay=*/true)) return false;
    std::lock_guard<std::mutex> lock(g_resourceSignatureMutex);
    g_signatureOverlayPath = path;
    return true;
}

size_t CarvingEngine::activeSignatureCount() const {
    size_t active = 0;
    for (const auto& sig : signatures) {
        std::string ext = sig.extension.empty() ? "" : sig.extension.substr(1);
        std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        if (!sig.footer.empty() || hasStructuralSizeParser(ext)) ++active;
    }
    return active;
}

size_t CarvingEngine::activeUniqueExtensionCount() const {
    std::set<std::string> exts;
    for (const auto& sig : signatures) {
        std::string ext = sig.extension.empty() ? "" : sig.extension.substr(1);
        std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        if (ext.empty()) continue;
        if (!sig.footer.empty() || hasStructuralSizeParser(ext)) exts.insert(ext);
    }
    return exts.size();
}

size_t CarvingEngine::dormantSignatureCount() const {
    return signatures.size() - activeSignatureCount();
}

size_t CarvingEngine::globalSignatureCount() {
    CarvingEngine engine;
    return engine.loadSignatures("") ? engine.signatureCount() : 0;
}

void CarvingEngine::globalSignatureStats(size_t& totalOut, size_t& activeOut, size_t& uniqueExtOut) {
    CarvingEngine engine;
    if (!engine.loadSignatures("")) {
        totalOut = activeOut = uniqueExtOut = 0;
        return;
    }
    totalOut = engine.signatureCount();
    activeOut = engine.activeSignatureCount();
    uniqueExtOut = engine.activeUniqueExtensionCount();
}

bool CarvingEngine::loadSignatures(const std::string& jsonPath) {
    signatures.clear();
    // Brand-precise ftyp signatures first: same-offset dedup keeps the first
    // match, so listed brands must precede the generic MP4 entries below.
    appendFtypMediaSignatures(signatures);
    loadEmbeddedSignatures(signatures);

    auto hexFn = [this](const std::string& hex) { return hexToBytes(hex); };
    if (!jsonPath.empty()) appendSignaturesFromJson(signatures, jsonPath, hexFn);
    std::string overlayPath;
    {
        std::lock_guard<std::mutex> lock(g_resourceSignatureMutex);
        signatures.insert(signatures.end(), g_resourceSignatures.begin(), g_resourceSignatures.end());
        overlayPath = g_signatureOverlayPath;
    }
    if (!overlayPath.empty()) {
        if (!appendSignaturesFromJson(signatures, overlayPath, hexFn, /*isOverlay=*/true)) {
            std::cerr << "[byteback] signature overlay missing or unparseable: "
                      << overlayPath << std::endl;
        }
    }

    for (size_t i = 0; i < signatures.size(); ++i) signatures[i].id = static_cast<int>(i);

    // Format-fixed magic offsets: a few magics are DEFINED at a nonzero file
    // offset, so the byte pattern means nothing anywhere else. Entries without
    // an explicit "offset" inherit the format's fixed one.
    for (auto& sig : signatures) {
        if (sig.headerOffset != 0) continue;
        std::string ext = sig.extension.empty() ? "" : sig.extension.substr(1);
        std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        const auto& h = sig.header;
        if (h.size() == 4 && std::memcmp(h.data(), "DICM", 4) == 0) {
            sig.headerOffset = 128;
        } else if (h.size() == 5 && h[0] == 0x2D && h[1] == 0x6C &&
                   (h[2] == 'h' || h[2] == 'j') && h[4] == 0x2D &&
                   ((h[3] >= '0' && h[3] <= '7') || h[3] == 'd')) {
            // "-lh0-".."-lh7-", "-lhd-", "-ljN-" method ids.
            sig.headerOffset = 2;
        } else if ((ext == "tar" || ext == "cbt") && h.size() >= 5 && std::memcmp(h.data(), "ustar", 5) == 0) {
            sig.headerOffset = 257;
        } else if (ext == "edb" && h.size() == 4 && h[0] == 0xEF && h[1] == 0xCD && h[2] == 0xAB && h[3] == 0x89) {
            sig.headerOffset = 4;
        } else if (ext == "ace" && h.size() == 7 && std::memcmp(h.data(), "**ACE**", 7) == 0) {
            sig.headerOffset = 7;
        } else if ((ext == "mobi" || ext == "prc") && h.size() == 8 &&
                   (std::memcmp(h.data(), "BOOKMOBI", 8) == 0 || std::memcmp(h.data(), "TEXtREAd", 8) == 0)) {
            sig.headerOffset = 60;
        } else if (ext == "s3m" && h.size() == 4 && std::memcmp(h.data(), "SCRM", 4) == 0) {
            sig.headerOffset = 44;
        } else if (ext == "mod" && h.size() == 4 && std::memcmp(h.data(), "M.K.", 4) == 0) {
            sig.headerOffset = 1080;
        } else if (ext == "mrc" && h.size() == 4 && std::memcmp(h.data(), "MAP ", 4) == 0) {
            sig.headerOffset = 208;
        } else if (ext == "nro" && h.size() == 4 && std::memcmp(h.data(), "NRO0", 4) == 0) {
            sig.headerOffset = 16;
        } else if (ext == "sdb" && h.size() == 4 && std::memcmp(h.data(), "sdbf", 4) == 0) {
            sig.headerOffset = 8;
        } else if (ext == "tflite" && h.size() == 4 && std::memcmp(h.data(), "TFL3", 4) == 0) {
            sig.headerOffset = 4;
        } else if (ext == "r3d" && h.size() == 4 &&
                   (std::memcmp(h.data(), "RED1", 4) == 0 || std::memcmp(h.data(), "RED2", 4) == 0)) {
            sig.headerOffset = 4;
        } else if (ext == "nds" && h.size() == 8 && h[0] == 0x24 && h[1] == 0xFF && h[2] == 0xAE && h[3] == 0x51) {
            sig.headerOffset = 192;
        } else if (ext == "fit" && h.size() == 4 && std::memcmp(h.data(), ".FIT", 4) == 0) {
            sig.headerOffset = 8;
        }
    }

    buildAhoCorasick();
    return !signatures.empty();
}

void CarvingEngine::buildAhoCorasick() {
    acNodes.clear();
    acNext_.clear();
    acNext16_.clear();
    zeroSinkState_ = -1;
    acNodes.emplace_back(); // root node at index 0
    maxPatternBytes_ = 64;

    // Add patterns to the trie. Footerless signatures without a structural size
    // parser are kept in `signatures` for reporting, but skipped in the trie so
    // they never open phantom carves or pin the resume checkpoint.
    for (const auto& sig : signatures) {
        std::string ext = sig.extension.empty() ? "" : sig.extension.substr(1);
        std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        if (sig.footer.empty() && !hasStructuralSizeParser(ext)) continue;

        maxPatternBytes_ = std::max(maxPatternBytes_, static_cast<uint32_t>(sig.header.size()));
        maxPatternBytes_ = std::max(maxPatternBytes_, static_cast<uint32_t>(sig.footer.size()));
        if (!sig.header.empty()) {
            int current = 0;
            for (uint8_t byte : sig.header) {
                if (acNodes[current].children.find(byte) == acNodes[current].children.end()) {
                    acNodes[current].children[byte] = (int)acNodes.size();
                    acNodes.emplace_back();
                }
                current = acNodes[current].children[byte];
            }
            acNodes[current].headerMatches.push_back(sig.id);
        }

        if (!sig.footer.empty()) {
            int current = 0;
            for (uint8_t byte : sig.footer) {
                if (acNodes[current].children.find(byte) == acNodes[current].children.end()) {
                    acNodes[current].children[byte] = (int)acNodes.size();
                    acNodes.emplace_back();
                }
                current = acNodes[current].children[byte];
            }
            acNodes[current].footerMatches.push_back(sig.id);
        }
    }

    // Build failure links using BFS
    std::queue<int> q;
    for (auto const& [byte, child] : acNodes[0].children) {
        acNodes[child].fail = 0;
        q.push(child);
    }

    while (!q.empty()) {
        int current = q.front();
        q.pop();

        for (auto const& [byte, child] : acNodes[current].children) {
            int failState = acNodes[current].fail;
            while (failState != 0 && acNodes[failState].children.find(byte) == acNodes[failState].children.end()) {
                failState = acNodes[failState].fail;
            }

            if (acNodes[failState].children.find(byte) != acNodes[failState].children.end()) {
                acNodes[child].fail = acNodes[failState].children[byte];
            } else {
                acNodes[child].fail = 0;
            }

            // Merge matches from the fail node
            acNodes[child].headerMatches.insert(
                acNodes[child].headerMatches.end(),
                acNodes[acNodes[child].fail].headerMatches.begin(),
                acNodes[acNodes[child].fail].headerMatches.end()
            );
            acNodes[child].footerMatches.insert(
                acNodes[child].footerMatches.end(),
                acNodes[acNodes[child].fail].footerMatches.begin(),
                acNodes[acNodes[child].fail].footerMatches.end()
            );

            q.push(child);
        }
    }

    // CA-023: compile the full transition function. The hot scan loop used to
    // walk fail links with two std::map lookups per non-matching byte
    // (~8M map finds per 4MB chunk); a flat [state][256] table removes that
    // as the scan bottleneck.
    const size_t stateCount = acNodes.size();
    acNext_.assign(stateCount * 256, 0);
    for (int c = 0; c < 256; ++c) {
        auto it = acNodes[0].children.find(static_cast<uint8_t>(c));
        acNext_[c] = (it != acNodes[0].children.end()) ? it->second : 0;
    }
    std::queue<int> order;
    for (auto const& [byte, child] : acNodes[0].children) order.push(child);
    std::vector<bool> visited(stateCount, false);
    while (!order.empty()) {
        const int s = order.front();
        order.pop();
        if (s <= 0 || s >= static_cast<int>(stateCount) || visited[s]) continue;
        visited[s] = true;
        const int fail = acNodes[s].fail;
        for (int c = 0; c < 256; ++c) {
            auto it = acNodes[s].children.find(static_cast<uint8_t>(c));
            const int next = (it != acNodes[s].children.end())
                                 ? it->second
                                 : acNext_[static_cast<size_t>(fail) * 256 + c];
            acNext_[static_cast<size_t>(s) * 256 + c] = next;
            if (it != acNodes[s].children.end()) order.push(it->second);
        }
    }

    // Find the steady-state reached under repeated 0x00 bytes so all-zero
    // disk regions can be skipped 64/4096 bytes at a time without losing state.
    int z = 0;
    for (uint32_t step = 0; step <= maxPatternBytes_ + 2; ++step) {
        z = acNext_[static_cast<size_t>(z) * 256 + 0];
    }
    if (acNext_[static_cast<size_t>(z) * 256 + 0] == z &&
        acNodes[z].headerMatches.empty() && acNodes[z].footerMatches.empty()) {
        zeroSinkState_ = z;
    }

    // Build compact L2-resident uint16_t transition table with bit 15 = hasMatch,
    // and release the redundant 32-bit acNext_ table (~3.12 MiB saved per engine).
    if (stateCount < 32768) {
        acNext16_.resize(stateCount * 256);
        for (size_t idx = 0; idx < acNext_.size(); ++idx) {
            const int next = acNext_[idx];
            const bool hasMatch = !acNodes[next].headerMatches.empty() || !acNodes[next].footerMatches.empty();
            acNext16_[idx] = static_cast<uint16_t>(next) | (hasMatch ? static_cast<uint16_t>(0x8000u) : 0u);
        }
        acNext_.clear();
        acNext_.shrink_to_fit();
    }
}

bool CarvingEngine::scan(DiskReader& reader, FileSystemParser::FileRecordCallback callback, std::atomic<bool>* isRunning) {
    if (!reader.isOpen() || signatures.empty() || acNodes.empty()) return false;
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    uint64_t maxSector = reader.getDiskSize() / sectorSize;
    return scanRange(reader, 0, maxSector, callback, isRunning);
}

bool CarvingEngine::scanRange(DiskReader& reader, uint64_t firstSector, uint64_t lastSector,
                              FileSystemParser::FileRecordCallback callback, std::atomic<bool>* isRunning) {
    if (!reader.isOpen() || signatures.empty() || acNodes.empty()) return false;
    if (lastSector <= firstSector) return false;

    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    const uint64_t rangeEndSector = std::min<uint64_t>(lastSector, reader.getDiskSize() / sectorSize);
    if (rangeEndSector <= firstSector) return false;

    const uint64_t totalSectors = rangeEndSector - firstSector;
    unsigned workers = carveWorkers_;
    if (workers == 0) {
        const unsigned hw = std::thread::hardware_concurrency();
        workers = std::min<unsigned>(4u, std::max<unsigned>(1u, hw));
    }

    // Banded parallel carving: each worker owns emissions starting in
    // [bandStart, bandEnd) on its own cloned DiskReader, and extends past
    // bandEnd only while an open carve straddles the boundary (zero truncation,
    // zero duplicates). Falls back to sequential if cloning is unsupported or
    // the range is smaller than 2 chunks.
    bool ok = true;
    const uint64_t minBandSectors = 8192ull; // 4 MiB per band
    if (workers > 1 && reader.supportsParallelScan() && totalSectors >= minBandSectors * 2ull) {
        const unsigned bandCount = static_cast<unsigned>(
            std::min<uint64_t>(workers, totalSectors / minBandSectors));
        std::vector<std::unique_ptr<DiskReader>> clones;
        clones.reserve(bandCount);
        bool allCloned = true;
        for (unsigned w = 0; w < bandCount; ++w) {
            auto c = reader.clone();
            if (!c) { allCloned = false; break; }
            clones.push_back(std::move(c));
        }

        if (allCloned && clones.size() == bandCount) {
            std::vector<uint64_t> bandStart(bandCount);
            std::vector<uint64_t> bandEnd(bandCount);
            std::vector<uint64_t> bandSafe(bandCount);
            std::vector<uint64_t> bandScanned(bandCount, 0);
            const uint64_t baseStep = totalSectors / bandCount;
            const uint64_t rem = totalSectors % bandCount;
            uint64_t cur = firstSector;
            for (unsigned w = 0; w < bandCount; ++w) {
                bandStart[w] = cur;
                cur += baseStep + (w < rem ? 1ull : 0ull);
                bandEnd[w] = cur;
                bandSafe[w] = bandStart[w];
            }

            std::atomic<int> sharedBgc{bgcBudget_};
            std::atomic<bool> localRunning{true};
            std::atomic<bool> anyOk{true};
            std::mutex cbMu;
            std::exception_ptr firstEx;
            std::vector<std::thread> threads;
            threads.reserve(bandCount);

            for (unsigned w = 0; w < bandCount; ++w) {
                threads.emplace_back([&, w]() {
                    try {
                        auto bandCb = [&](const FileRecord& fr) {
                            std::lock_guard<std::mutex> lock(cbMu);
                            if (firstEx) return;
                            if (fr.id == -1 && fr.name.empty()) {
                                const uint64_t clampedStart = std::min<uint64_t>(fr.startSector, bandEnd[w]);
                                const uint64_t doneHere = clampedStart > bandStart[w]
                                    ? (clampedStart - bandStart[w]) : 0ull;
                                if (doneHere > bandScanned[w]) bandScanned[w] = doneHere;
                                const uint64_t clampedSafe = std::min<uint64_t>(fr.endSector, bandEnd[w]);
                                if (clampedSafe > bandSafe[w]) bandSafe[w] = clampedSafe;

                                uint64_t totalDone = 0;
                                uint64_t minSafe = rangeEndSector;
                                for (unsigned k = 0; k < bandCount; ++k) {
                                    totalDone += bandScanned[k];
                                    minSafe = std::min<uint64_t>(minSafe, bandSafe[k]);
                                }
                                FileRecord agg;
                                agg.id = -1;
                                agg.startSector = std::min<uint64_t>(rangeEndSector, firstSector + totalDone);
                                agg.endSector = minSafe;
                                callback(agg);
                                return;
                            }
                            callback(fr);
                        };
                        std::atomic<bool>* runFlag = isRunning ? isRunning : &localRunning;
                        const bool wok = scanRangeSingle(*clones[w], bandStart[w], rangeEndSector,
                                                         bandCb, runFlag,
                                                         bandStart[w], bandEnd[w], &sharedBgc);
                        if (!wok) anyOk.store(false);
                        if (!runFlag || runFlag->load()) {
                            std::lock_guard<std::mutex> lock(cbMu);
                            bandScanned[w] = bandEnd[w] - bandStart[w];
                            bandSafe[w] = bandEnd[w];
                        }
                    } catch (...) {
                        std::lock_guard<std::mutex> lock(cbMu);
                        if (!firstEx) firstEx = std::current_exception();
                        localRunning.store(false);
                    }
                });
            }

            for (auto& t : threads) {
                if (t.joinable()) t.join();
            }
            for (const auto& c : clones) {
                if (c) reader.mergeBadSectorTelemetryFrom(*c);
            }
            bgcBudget_ = sharedBgc.load();
            if (firstEx) std::rethrow_exception(firstEx);
            ok = anyOk.load();
        } else {
            ok = scanRangeSingle(reader, firstSector, rangeEndSector, callback, isRunning, 0, 0, nullptr);
        }
    } else {
        ok = scanRangeSingle(reader, firstSector, rangeEndSector, callback, isRunning, 0, 0, nullptr);
    }

    if (isRunning && !(*isRunning)) return ok; // cancelled: the range end was not reached
    FileRecord done;
    done.id = -1;
    done.startSector = rangeEndSector;
    done.endSector = rangeEndSector;
    callback(done);
    return ok;
}

bool CarvingEngine::scanRangeSingle(DiskReader& reader, uint64_t firstSector, uint64_t lastSector,
                                    FileSystemParser::FileRecordCallback callback,
                                    std::atomic<bool>* isRunning,
                                    uint64_t emitFirstSector, uint64_t emitLastSector,
                                    std::atomic<int>* bgcBudget) {
    if (!reader.isOpen() || signatures.empty() || acNodes.empty()) return false;
    if (lastSector <= firstSector) return false;

    uint64_t diskSize = reader.getDiskSize();
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    const bool banded = (emitLastSector > emitFirstSector);
    auto emit = [&](const FileRecord& fr) {
        if (banded && fr.id >= 0) {
            if (fr.startSector < emitFirstSector || fr.startSector >= emitLastSector) return;
        }
        callback(fr);
    };
    
    const uint32_t chunkSectors = 8192; // 4MB chunks
    const uint32_t chunkSize = chunkSectors * sectorSize;
    auto poolBufA = MemoryPool::getInstance().acquireBuffer(chunkSize);
    auto* currentBuf = poolBufA.get();
    
    uint64_t rangeEndSector = std::min<uint64_t>(lastSector, diskSize / sectorSize);
    int foundCount = 0;
    bool unreadEmitted = false;
    uint64_t lastChunkBase = 0;
    uint32_t lastChunkLen = 0;
    
    int currentState = 0;
    // CA-034: active carves live in a startOffset-ordered map with a
    // per-signature start index. The old plain vector forced a full scan per
    // header/footer hit — with a hostile image (magic every 512B) that is
    // O(n^2) over tens of thousands of carves. The map preserves the vector's
    // startOffset iteration order, so close/prune/flush semantics are
    // unchanged; the windowed lookups below never scan the whole set.
    std::map<uint64_t, ActiveCarve> activeCarves;
    std::map<int, std::set<uint64_t>> startsBySig;
    // Min-heap of {endOffsetLimit, startOffset} for O(log k) expiration pruning.
    using ExpiryKey = std::pair<uint64_t, uint64_t>;
    std::priority_queue<ExpiryKey, std::vector<ExpiryKey>, std::greater<ExpiryKey>> expiryHeap;
    std::vector<uint64_t> pendingFooterless;
    // Reusable per-worker scratch buffers so hot footer hits avoid per-hit
    // multi-MB heap allocations and std::set deep copies.
    std::vector<uint8_t> footerScratch;
    std::vector<uint64_t> footerCloseOffsets;
    auto eraseCarve = [&](std::map<uint64_t, ActiveCarve>::iterator it)
        -> std::map<uint64_t, ActiveCarve>::iterator {
        const auto s = startsBySig.find(it->second.sigId);
        if (s != startsBySig.end()) {
            s->second.erase(it->first);
            if (s->second.empty()) startsBySig.erase(s);
        }
        return activeCarves.erase(it);
    };

    // Zero-IO in-RAM resolver: inspects bytes already inside the 4 MiB chunk
    // buffer with fastInBufferPrefilter BEFORE ever allocating a 1 MiB
    // probeBuf or calling reader.readBytes(). Reuses the in-RAM slice directly
    // when it covers the needed prefix; falls back to disk read only for
    // candidates starting outside the current chunk or straddling its tail.
    auto resolveCarveWithWindow = [&](ActiveCarve& ac, const uint8_t* winData,
                                      uint64_t winBase, uint32_t winLen) -> bool {
        const auto& sig = signatures[ac.sigId];
        std::string effExt = sig.extension.empty() ? "" : sig.extension.substr(1);
        std::transform(effExt.begin(), effExt.end(), effExt.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        const uint64_t rangeEndByte = std::min<uint64_t>(diskSize, rangeEndSector * sectorSize);
        const uint64_t maxAvail = rangeEndByte > ac.startOffset ? (rangeEndByte - ac.startOffset) : 0ull;
        if (maxAvail == 0) return false;
        uint64_t actualSize = std::min<uint64_t>(sig.maxSize, maxAvail);
        int confidence = sig.footer.empty() ? 55 : 70;

        const uint64_t wantPrefix = std::min<uint64_t>(actualSize, uint64_t{1u << 20});
        const uint8_t* probePtr = nullptr;
        size_t probeLen = 0;
        std::vector<uint8_t> probeBuf;

        const bool inWindow = (winData != nullptr && winLen > 0 &&
                               ac.startOffset >= winBase &&
                               ac.startOffset < winBase + winLen);
        if (inWindow) {
            const size_t inWinOffset = static_cast<size_t>(ac.startOffset - winBase);
            const size_t inWinAvail = static_cast<size_t>(winLen) - inWinOffset;
            const uint8_t* inWinPtr = winData + inWinOffset;
            if (!fastInBufferPrefilter(effExt, inWinPtr, inWinAvail, actualSize)) {
                return false; // Rejected with ZERO extra disk reads & ZERO allocations
            }
            if (inWinAvail >= wantPrefix) {
                probePtr = inWinPtr;
                probeLen = static_cast<size_t>(wantPrefix);
            }
        }

        if (!probePtr) {
            uint32_t probe = clampProbeSectorsToDisk(wantPrefix, ac.startOffset, diskSize, sectorSize);
            if (probe == 0) probe = clampProbeToDisk(wantPrefix, ac.startOffset, diskSize);
            if (probe == 0) return false;
            probeBuf.resize(probe);
            if (!reader.readBytes(ac.startOffset, probe, probeBuf.data()).success) return false;
            if (!fastInBufferPrefilter(effExt, probeBuf.data(), probeBuf.size(), actualSize)) {
                return false;
            }
            probePtr = probeBuf.data();
            probeLen = probeBuf.size();
        }

        std::string name = ac.filename;
        if (!refineExpiredCarve(sig, &reader, ac.startOffset, probePtr, probeLen,
                                name, effExt, actualSize, confidence)) {
            return false;
        }
        ac.filename = name;

        FileRecord fr;
        fr.id = 0;
        fr.parentId = 0;
        fr.name = ac.filename;
        fr.extension = effExt;
        fr.path = "/recovered_raw/" + fr.name;
        fr.sizeBytes = actualSize;
        fr.startSector = ac.startSector;
        fr.startByteOffset = ac.startOffset % sectorSize;
        stampContentHash(fr, probePtr, probeLen, actualSize);
        fr.endSector = (ac.startOffset + actualSize + sectorSize - 1) / sectorSize;
        fr.status = 0;
        fr.confidence = confidence;
        fr.category = refineCarveCategory(probePtr, probeLen, effExt, sig.category);
        fr.source = "carver";
        fr.createdAt = 0;
        fr.modifiedAt = 0;
        stampCarveExif(fr, effExt, reader, ac.startOffset, actualSize, probePtr, probeLen);
        emit(fr);
        return true;
    };

    bool bandDone = false;
    for (uint64_t sector = firstSector; sector < rangeEndSector && !bandDone; ) {
        if (isRunning && !(*isRunning)) break;
        uint64_t sectorsToRead = std::min<uint64_t>(chunkSectors, rangeEndSector - sector);
        if (banded && sector >= emitLastSector && activeCarves.empty()) {
            const uint64_t marginSectors =
                (static_cast<uint64_t>(maxPatternBytes_) + 4096ull + sectorSize - 1ull) / sectorSize;
            const uint64_t stopSector = std::min<uint64_t>(rangeEndSector, emitLastSector + marginSectors);
            if (sector >= stopSector) break;
            sectorsToRead = std::min<uint64_t>(sectorsToRead, stopSector - sector);
        }
        const uint64_t stepSectors = sectorsToRead;

        // CA-007: clamp the read to the range end — reads past the disk end
        // fail on physical drives, which silently skipped the last <=4MB of
        // every range. On failure, halve down to single sectors so one bad
        // sector no longer blinds the whole 4MB chunk; the reader's bad-sector
        // telemetry records the failures. Sub-reads are processed in disk
        // order, so automaton state and active carves stay continuous.
        struct SubRead { uint64_t sector; uint32_t sectors; };
        std::vector<SubRead> subReads{{sector, static_cast<uint32_t>(sectorsToRead)}};
        while (!subReads.empty()) {
        // CA-007's retry stack can fan one chunk into thousands of
        // single-sector reads on a degraded region; cancel must not wait for
        // the whole fan-out, only for the current sub-read.
        if (isRunning && !(*isRunning)) break;
        const auto sub = subReads.back();
        subReads.pop_back();
        const uint32_t wantBytes = sub.sectors * sectorSize;
        auto res = reader.readSectors(sub.sector * sectorSize, wantBytes, currentBuf->data());
        if ((!res.success || res.bytesRead < wantBytes) && sub.sectors > 1) {
            const uint32_t half = sub.sectors / 2;
            subReads.push_back({sub.sector + half, sub.sectors - half});
            subReads.push_back({sub.sector, half});
            continue;
        }
        if (ioUnread(res, wantBytes)) {
            currentState = 0; // Do not stitch bytes across an unreadable gap.
            if (!unreadEmitted) {
                unreadEmitted = true;
                FileRecord fr;
                fr.id = -1;
                fr.parentId = -1;
                fr.name = "Carver_Unread";
                fr.path = kCarverUnreadPath;
                fr.source = kCarverUnreadSource;
                fr.category = "System";
                fr.status = 0;
                fr.confidence = 20;
                fr.startSector = sub.sector;
                fr.endSector = sub.sector + 1;
                emit(fr);
            }
            continue;
        }

        uint64_t baseOffset = sub.sector * sectorSize;
        const uint8_t* chunkData = currentBuf->data();
        const uint32_t chunkLen = res.bytesRead;
        lastChunkBase = baseOffset;
        lastChunkLen = chunkLen;
        const bool useCompact = !acNext16_.empty();
        const uint16_t* next16 = useCompact ? acNext16_.data() : nullptr;
        const int* next32 = useCompact ? nullptr : acNext_.data();

        for (uint32_t i = 0; i < chunkLen; ++i) {
            if (currentState == zeroSinkState_) {
                if (i + 4096 <= chunkLen && simd::isAllZeroBlock(chunkData + i, 4096)) {
                    i += 4095;
                    continue;
                }
                if (i + 64 <= chunkLen && simd::isAllZeroBlock(chunkData + i, 64)) {
                    i += 63;
                    continue;
                }
            }
            const uint8_t byte = chunkData[i];
            if (useCompact) {
                const uint16_t raw = next16[static_cast<size_t>(currentState) * 256 + byte];
                currentState = static_cast<int>(raw & 0x7FFFu);
                if ((raw & 0x8000u) == 0) continue;
            } else {
                currentState = next32[static_cast<size_t>(currentState) * 256 + byte];
                if (acNodes[currentState].headerMatches.empty() &&
                    acNodes[currentState].footerMatches.empty()) {
                    continue;
                }
            }

            uint64_t currentAbsoluteOffset = baseOffset + i;

            // Handle Header Matches
            for (int sigId : acNodes[currentState].headerMatches) {
                const auto& sig = signatures[sigId];

                // The magic ends at the cursor; the file starts
                // headerOffset bytes BEFORE the magic's first byte (DICOM's
                // "DICM" at file offset 128). A hit too close to byte 0
                // cannot be a real file start — the magic would straddle
                // off-disk bytes.
                const uint64_t backtrack = static_cast<uint64_t>(sig.header.size()) + sig.headerOffset;
                if (currentAbsoluteOffset + 1 < backtrack) continue;
                const uint64_t thisStart = currentAbsoluteOffset + 1 - backtrack;
                const uint64_t thisStartSector = thisStart / sectorSize;
                if (banded && (thisStartSector < emitFirstSector || thisStartSector >= emitLastSector)) {
                    continue;
                }

                // Zero-IO inline reject for 2-byte high-frequency sync magics
                // (BM, AC-3) directly on chunkData before touching activeCarves.
                if (sig.footer.empty() && sig.headerOffset == 0 && sig.header.size() <= 3 &&
                    thisStart >= baseOffset && thisStart < baseOffset + chunkLen) {
                    const size_t offInChunk = static_cast<size_t>(thisStart - baseOffset);
                    const size_t availInChunk = static_cast<size_t>(chunkLen) - offInChunk;
                    const uint64_t rangeEndByte = std::min<uint64_t>(diskSize, rangeEndSector * sectorSize);
                    const uint64_t maxAv = rangeEndByte > thisStart
                        ? std::min<uint64_t>(sig.maxSize, rangeEndByte - thisStart) : 0ull;
                    if (sig.extension == ".bmp" && availInChunk >= 30) {
                        if (!fastInBufferPrefilter("bmp", chunkData + offInChunk, availInChunk, maxAv)) {
                            continue;
                        }
                    } else if ((sig.extension == ".ac3" || sig.extension == ".eac3") && availInChunk >= 6) {
                        if (!fastInBufferPrefilter("ac3", chunkData + offInChunk, availInChunk, maxAv)) {
                            continue;
                        }
                    }
                }

                // Avoid duplicates for the same signature that overlap. Both
                // checks can only ever match carves opened within a bounded
                // window behind the cursor, so the index makes each a
                // window-sized walk instead of a whole-collection scan.
                bool alreadyActive = false;
                {
                    const uint64_t winFrom =
                        currentAbsoluteOffset >= 4096 ? currentAbsoluteOffset - 4095 : 0;
                    for (auto w = activeCarves.lower_bound(winFrom);
                         w != activeCarves.end() && w->first <= currentAbsoluteOffset; ++w) {
                        if (w->second.sigId == sigId) {
                            alreadyActive = true;
                            break;
                        }
                    }
                }

                // CA-006: signatures that share the exact same start offset must
                // not open a duplicate carve; however, when a longer more-specific
                // prefix arrives later at the exact same start (e.g. 10B CR2 over 4B
                // TIFF, or 12B isom/cr3 over 8B MP4), upgrade the active carve.
                if (!alreadyActive) {
                    auto existing = activeCarves.find(thisStart);
                    if (existing != activeCarves.end()) {
                        const auto& existingSig = signatures[existing->second.sigId];
                        if (sig.header.size() > existingSig.header.size()) {
                            eraseCarve(existing);
                        } else {
                            alreadyActive = true;
                        }
                    }
                }

                if (!alreadyActive) {
                    ActiveCarve ac;
                    ac.sigId = sigId;
                    ac.startOffset = thisStart;
                    ac.startSector = thisStartSector;
                    ac.endOffsetLimit = ac.startOffset + sig.maxSize;
                    ac.filename = "carved_" + std::to_string(foundCount++) + "_" + std::to_string(ac.startSector) + sig.extension;
                    const uint64_t acStart = ac.startOffset;
                    const uint64_t acEnd = ac.endOffsetLimit;
                    activeCarves.emplace(acStart, std::move(ac));
                    startsBySig[sigId].insert(acStart);
                    if (sig.footer.empty()) {
                        pendingFooterless.push_back(acStart);
                    } else {
                        expiryHeap.emplace(acEnd, acStart);
                    }
                }
            }
            
            // Handle Footer Matches
            for (int sigId : acNodes[currentState].footerMatches) {
                const auto& sig = signatures[sigId];

                // Find matching active carves in startOffset order without
                // deep-copying the red-black tree on every footer hit.
                auto sigIt = startsBySig.find(sigId);
                if (sigIt == startsBySig.end()) continue;
                footerCloseOffsets.clear();
                for (uint64_t startOffset : sigIt->second) {
                    auto it = activeCarves.find(startOffset);
                    if (it == activeCarves.end()) continue;
                    ActiveCarve& carve = it->second;
                    {
                        uint64_t fileEndOffset = currentAbsoluteOffset + 1; // End of footer
                        std::string ext = sig.extension.empty() ? "" : sig.extension.substr(1);
                        if (isZipFamilyExt(ext) && fileEndOffset + 18 <= diskSize) {
                            // ZIP EOCD footer PK\x05\x06 is followed by 18 fixed bytes + commentLen.
                            uint8_t eocdTail[18]{};
                            bool gotTail = false;
                            if (fileEndOffset >= baseOffset &&
                                fileEndOffset + sizeof(eocdTail) <= baseOffset + chunkLen) {
                                std::memcpy(eocdTail,
                                            chunkData + static_cast<size_t>(fileEndOffset - baseOffset),
                                            sizeof(eocdTail));
                                gotTail = true;
                            } else {
                                auto tailRes = reader.readBytes(fileEndOffset, sizeof(eocdTail), eocdTail);
                                gotTail = tailRes.success && tailRes.bytesRead == sizeof(eocdTail);
                            }
                            if (gotTail) {
                                const uint16_t commentLen = static_cast<uint16_t>(
                                    eocdTail[16] | (static_cast<uint16_t>(eocdTail[17]) << 8));
                                const uint64_t extended = fileEndOffset + 18ull + commentLen;
                                fileEndOffset = std::min<uint64_t>(extended, std::min<uint64_t>(carve.endOffsetLimit, diskSize));
                            }
                        }
                        if (fileEndOffset <= carve.endOffsetLimit) {
                            uint64_t actualSize = fileEndOffset - carve.startOffset;

                            // Fast Object Validation: reuse in-chunk RAM bytes
                            // directly when the candidate fits inside the 4 MiB
                            // chunk (zero extra I/O & zero alloc); fall back to
                            // one read into reusable footerScratch when straddling.
                            int confidence = 70; // header+footer baseline
                            bool bgcRescued = false;
                            BgcResult bgc{};
                            const uint8_t* validPtr = nullptr;
                            size_t validLen = 0;
                            if (actualSize > 0 && actualSize <= (16u << 20)) {
                                const bool fullInChunk =
                                    (carve.startOffset >= baseOffset &&
                                     carve.startOffset <= baseOffset + chunkLen &&
                                     actualSize <= (baseOffset + chunkLen) - carve.startOffset);
                                if (fullInChunk) {
                                    validPtr = chunkData + static_cast<size_t>(carve.startOffset - baseOffset);
                                    validLen = static_cast<size_t>(actualSize);
                                } else {
                                    uint32_t alignedSize = ((static_cast<uint32_t>(actualSize) + sectorSize - 1) / sectorSize) * sectorSize;
                                    if (footerScratch.size() < alignedSize) footerScratch.resize(alignedSize);
                                    auto rres = reader.readBytes(carve.startOffset, alignedSize, footerScratch.data());
                                    if (rres.success && rres.bytesRead >= actualSize) {
                                        validPtr = footerScratch.data();
                                        validLen = static_cast<size_t>(actualSize);
                                    }
                                }
                                if (validPtr != nullptr) {
                                    confidence = dispatchValidator(ext, validPtr, validLen);
                                    // EXIF thumbnail guard: a smartphone/DSLR JPEG carries an embedded
                                    // APP1/APP2 thumbnail ending in FF D9 before the main image's SOS marker.
                                    // validateJpeg returns < 60 (!sawSos) on that inner FF D9 — keep valid
                                    // JPEGs alive within realistic thumbnail bounds, but immediately drop
                                    // random false-positive FF D8 FF hits so they do not re-read up to 16 MiB
                                    // on every subsequent FF D9.
                                    if ((ext == "jpg" || ext == "jpeg") && confidence < 60 &&
                                        fileEndOffset < carve.endOffsetLimit) {
                                        const bool validJpegMarker =
                                            (validLen >= 4 && validPtr[3] >= 0xC0u && validPtr[3] != 0xFFu);
                                        if (validJpegMarker && carve.jpegInnerEoiSkips < 4 &&
                                            actualSize <= (2u << 20)) {
                                            ++carve.jpegInnerEoiSkips;
                                            continue;
                                        }
                                        footerCloseOffsets.push_back(startOffset);
                                        continue;
                                    }
                                    if (actualSize > 4096 && confidence >= 40 && confidence < 85 &&
                                        (bgcBudget ? bgcBudget->load() : bgcBudget_) > 0) {
                                        bool acquired = false;
                                        if (bgcBudget) {
                                            acquired = bgcBudgetTryAcquire(*bgcBudget);
                                        } else if (bgcBudget_ > 0) {
                                            --bgcBudget_;
                                            acquired = true;
                                        }
                                        if (acquired) {
                                            bgc = bifragmentedGapCarve(
                                                validPtr, validLen,
                                                0, validLen,
                                                validLen / 4,
                                                [&ext](const uint8_t* d, size_t n) {
                                                    return dispatchValidator(ext, d, n);
                                                },
                                                sectorSize, /*attemptBudget=*/8192, isRunning);
                                            if (!bgc.found) {
                                                bgc = triFragmentedGapCarve(
                                                    validPtr, validLen,
                                                    0, validLen,
                                                    validLen / 4,
                                                    [&ext](const uint8_t* d, size_t n) {
                                                        return dispatchValidator(ext, d, n);
                                                    },
                                                    sectorSize, /*attemptBudget=*/8192, isRunning);
                                            }
                                            bgcRescued = bgc.found;
                                        }
                                    }
                                }
                            }

                            // Reuse the already-validated slice (in-chunk or
                            // footerScratch) for structural refinement, RIFF
                            // subtype detection, content hashing, and EXIF
                            // stamping instead of re-reading from disk 2x more.
                            std::string effExt = ext;
                            std::string effName = carve.filename;
                            std::vector<uint8_t> probeBuf;
                            const uint8_t* probePtr = validPtr;
                            size_t probeLen = validPtr ? std::min<size_t>(validLen, size_t{1u << 20}) : 0;

                            if (isZipFamilyExt(effExt) || effExt == "sqlite" || effExt == "db" ||
                                isMp4FamilyExt(effExt) || effExt == "mkv" || effExt == "webm" ||
                                effExt == "ogg" || effExt == "mp3") {
                                if (!probePtr) {
                                    uint32_t probe = static_cast<uint32_t>(std::min<uint64_t>(actualSize, 1u << 20));
                                    probe = ((probe + sectorSize - 1) / sectorSize) * sectorSize;
                                    if (probe > 0) {
                                        probeBuf.resize(probe);
                                        if (reader.readBytes(carve.startOffset, probe, probeBuf.data()).success) {
                                            probePtr = probeBuf.data();
                                            probeLen = probeBuf.size();
                                        } else {
                                            probeBuf.clear();
                                        }
                                    }
                                }
                                if (probePtr && probeLen > 0) {
                                    // CA-018/CA-022: targeted reads beat the 1MB probe clamp.
                                    // NB: maxSize==actualSize here on purpose — the footer already
                                    // fixed the exact size; the walk may only refine within it.
                                    bool footerBounded = false;
                                    if (!applyBoundedTargetedParse(effExt, reader, carve.startOffset,
                                                                   probePtr, probeLen,
                                                                   actualSize, actualSize, effExt, confidence,
                                                                   footerBounded)) {
                                        // CA-003: actualSize can exceed the 1MB probe; never
                                        // hand the parser a size larger than the buffer.
                                        applyStructuralRefinement(effExt, probePtr,
                                                                  static_cast<size_t>(std::min<uint64_t>(actualSize, probeLen)),
                                                                  actualSize, effExt, confidence);
                                    }
                                }
                                auto dot = effName.find_last_of('.');
                                if (dot != std::string::npos) effName = effName.substr(0, dot);
                                effName += std::string(".") + effExt;
                            }
                            if (ext == "riff") {
                                const uint8_t* hdrPtr = (probePtr && probeLen >= 512) ? probePtr : nullptr;
                                std::vector<uint8_t> hdrBuf;
                                if (!hdrPtr) {
                                    uint32_t hdrAligned = ((512u + sectorSize - 1) / sectorSize) * sectorSize;
                                    hdrBuf.resize(hdrAligned);
                                    if (reader.readBytes(carve.startOffset, hdrAligned, hdrBuf.data()).success) {
                                        hdrPtr = hdrBuf.data();
                                    }
                                }
                                if (hdrPtr) {
                                    if (const char* sub = byteback::carver::detectRiffSubtype(hdrPtr, 512)) {
                                        effExt = sub;
                                        auto dot = effName.find_last_of('.');
                                        if (dot != std::string::npos) effName = effName.substr(0, dot);
                                        effName += std::string(".") + sub;
                                    }
                                }
                            }
                            // P0-6: fetch a 64 KB prefix only if neither validPtr
                            // nor bounded-parse probeBuf already populated probePtr.
                            if (!probePtr && actualSize > 0) {
                                const uint32_t hashProbe = clampProbeToDisk(
                                    std::min<uint64_t>(actualSize, 64 * 1024),
                                    carve.startOffset, diskSize);
                                if (hashProbe > 0) {
                                    probeBuf.resize(hashProbe);
                                    if (reader.readBytes(carve.startOffset, hashProbe, probeBuf.data()).success) {
                                        probePtr = probeBuf.data();
                                        probeLen = probeBuf.size();
                                    } else {
                                        // Raw/physical backends reject the aligned
                                        // overread of a partial final sector: retry
                                        // sector-rounded so tail carves still hash.
                                        probeBuf.clear();
                                        const uint32_t aligned = (hashProbe / sectorSize) * sectorSize;
                                        if (aligned > 0) {
                                            probeBuf.resize(aligned);
                                            if (reader.readBytes(carve.startOffset, aligned, probeBuf.data()).success) {
                                                probePtr = probeBuf.data();
                                                probeLen = probeBuf.size();
                                            } else {
                                                probeBuf.clear();
                                            }
                                        }
                                    }
                                }
                            }
                            if (bgcRescued) {
                                const uint64_t totalGaps = static_cast<uint64_t>(bgc.gapLen) + bgc.gap2Len;
                                if (totalGaps >= actualSize) {
                                    footerCloseOffsets.push_back(startOffset);
                                    continue;
                                }
                                std::string effExtBgc = effExt;
                                std::string effNameBgc = effName; // already subtype-resolved above
                                FileRecord fr;
                                fr.id = 0;
                                fr.parentId = 0;
                                fr.name = effNameBgc;
                                fr.extension = effExtBgc;
                                fr.path = "/recovered_raw/" + fr.name;
                                fr.sizeBytes = actualSize - totalGaps;
                                fr.startSector = carve.startSector;
                                fr.startByteOffset = carve.startOffset % sectorSize;
                                fr.endSector = (fileEndOffset + sectorSize - 1) / sectorSize;
                                const uint64_t leadOff = carve.startOffset % sectorSize;
                                fr.runs.push_back({carve.startOffset / sectorSize,
                                                   (leadOff + bgc.frag1Len + sectorSize - 1) / sectorSize,
                                                   bgc.frag1Len,
                                                   leadOff});
                                const uint64_t frag2Start = carve.startOffset + bgc.frag1Len + bgc.gapLen;
                                const uint64_t f2Off = frag2Start % sectorSize;
                                if (bgc.frag2Len > 0 || bgc.gap2Len > 0) {
                                    const uint64_t used2 = static_cast<uint64_t>(bgc.frag1Len) + bgc.gapLen +
                                                           bgc.frag2Len + bgc.gap2Len;
                                    const uint64_t f3Len = actualSize > used2 ? actualSize - used2 : 0;
                                    fr.runs.push_back({frag2Start / sectorSize,
                                                       (f2Off + bgc.frag2Len + sectorSize - 1) / sectorSize,
                                                       bgc.frag2Len,
                                                       f2Off});
                                    if (f3Len > 0) {
                                        const uint64_t frag3Start = frag2Start + bgc.frag2Len + bgc.gap2Len;
                                        const uint64_t f3Off = frag3Start % sectorSize;
                                        fr.runs.push_back({frag3Start / sectorSize,
                                                           (f3Off + f3Len + sectorSize - 1) / sectorSize,
                                                           f3Len,
                                                           f3Off});
                                    }
                                } else {
                                    const uint64_t used1 = static_cast<uint64_t>(bgc.frag1Len) + bgc.gapLen;
                                    const uint64_t f2Len = actualSize > used1 ? actualSize - used1 : 0;
                                    if (f2Len > 0) {
                                        fr.runs.push_back({frag2Start / sectorSize,
                                                           (f2Off + f2Len + sectorSize - 1) / sectorSize,
                                                           f2Len,
                                                           f2Off});
                                    }
                                }
                                fr.status = 0;
                                fr.confidence = 88; // BGC-validated reassembly
                                fr.category = sig.category;
                                fr.source = "carver_bgc";
                                fr.createdAt = 0;
                                fr.modifiedAt = 0;
                                // P0-6 invariant: every emit site carries a content
                                // hash. ponytail: the prefix spans frag1 and (when
                                // the gap sits below 64 KiB) gap bytes, so equal
                                // reassemblies over different gap junk hash apart —
                                // a dedup miss, never a false duplicate.
                                stampContentHash(fr, probePtr, probeLen, fr.sizeBytes);
                                stampCarveExif(fr, effExtBgc, reader, carve.startOffset, fr.sizeBytes, probePtr, probeLen);

                                emit(fr);

                                footerCloseOffsets.push_back(startOffset);
                                continue;
                            }

                            FileRecord fr;
                            fr.id = 0;
                            fr.parentId = 0;
                            fr.name = effName;
                            fr.extension = effExt;
                            fr.path = "/recovered_raw/" + fr.name;
                            fr.sizeBytes = actualSize;
                            fr.startSector = carve.startSector;
                            fr.startByteOffset = carve.startOffset % sectorSize;
                            stampContentHash(fr, probePtr, probeLen, actualSize);
                            fr.endSector = (fileEndOffset + sectorSize - 1) / sectorSize;
                            fr.status = 0;
                            fr.confidence = confidence;
                            fr.category = sig.category;
                            fr.source = "carver";
                            fr.createdAt = 0;
                            fr.modifiedAt = 0;
                            stampCarveExif(fr, effExt, reader, carve.startOffset, actualSize, probePtr, probeLen);
                            
                            emit(fr);
                            
                            footerCloseOffsets.push_back(startOffset);
                            continue;
                        }
                    }
                }
                for (uint64_t closedStart : footerCloseOffsets) {
                    auto cit = activeCarves.find(closedStart);
                    if (cit != activeCarves.end()) eraseCarve(cit);
                }
            }
        }
        
        // Resolve expired header+footer carves (O(log k) via min-heap) and
        // footerless candidates outside the 512B dedup tail so footerless files
        // never pin the resume checkpoint for gigabytes.
        uint64_t currentOffsetEndOfChunk = baseOffset + res.bytesRead;
        auto resolveAndErase = [&](std::map<uint64_t, ActiveCarve>::iterator it) {
            resolveCarveWithWindow(it->second, chunkData, baseOffset, chunkLen);
            eraseCarve(it);
        };

        while (!expiryHeap.empty() && expiryHeap.top().first < currentOffsetEndOfChunk) {
            const uint64_t startOff = expiryHeap.top().second;
            expiryHeap.pop();
            auto it = activeCarves.find(startOff);
            if (it != activeCarves.end()) {
                resolveAndErase(it);
            }
        }
        if (!pendingFooterless.empty()) {
            std::vector<uint64_t> keep;
            for (uint64_t startOff : pendingFooterless) {
                auto it = activeCarves.find(startOff);
                if (it == activeCarves.end()) continue;
                if (startOff + 512 >= currentOffsetEndOfChunk) {
                    keep.push_back(startOff);
                    continue;
                }
                resolveAndErase(it);
            }
            pendingFooterless = std::move(keep);
        }
        
        FileRecord progressTick;
        progressTick.id = -1;
        progressTick.startSector = sub.sector + sub.sectors;
        // endSector = safe resume point: a scan restarted there misses nothing.
        // An open carve, or a header straddling this boundary, must be re-read.
        uint64_t safeSector = sub.sector + sub.sectors;
        if (currentState != 0 && safeSector > firstSector) --safeSector;
        if (!activeCarves.empty()) safeSector = std::min<uint64_t>(safeSector, activeCarves.begin()->second.startSector);
        progressTick.endSector = safeSector;
        emit(progressTick);

        if (banded && activeCarves.empty() &&
            currentOffsetEndOfChunk >= emitLastSector * sectorSize + static_cast<uint64_t>(maxPatternBytes_) + 4096ull) {
            bandDone = true;
            break;
        }
        } // sub-reads
        sector += stepSectors;
    }

    // Process remaining active carves when disk ends (reusing last in-RAM chunk window).
    const uint8_t* tailWinData = (lastChunkLen > 0) ? currentBuf->data() : nullptr;
    for (auto& [startOffset, ac] : activeCarves) {
        (void)startOffset;
        resolveCarveWithWindow(ac, tailWinData, lastChunkBase, lastChunkLen);
    }

    return true;
}

} // namespace byteback
