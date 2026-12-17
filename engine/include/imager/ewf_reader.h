#pragma once

#include "io/byte_source.h"
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace byteback {

// Read EnCase EWF-E01 (libewf-compatible) images (local path or http(s) URL),
// with automatic read-only fallback for legacy pre-v2.1 Byteback 76B+40B EWF
// containers.
//
// Standard EWF-E01 support:
//   - 13-byte EVF file header + 76-byte Adler-32-verified section descriptors
//   - `volume`/`disk`/`data` 1052-byte Adler-32-verified geometry
//   - `sectors` + `table`/`table2` (24B header with base_offset + Adler-32,
//     per-chunk bit-31 zlib flag, entries Adler-32; supports multiple
//     sectors/table groups per segment)
//   - Standard zlib (windowBits=15) compressed chunks and raw+Adler-32
//     uncompressed chunks
//   - `error2` acquiry-error runs, `hash`/`digest` MD5, multi-segment
//     `.E01`..`.E99`..`.EAA` chaining via `next`/`done`
std::string ewfSegmentPath(const std::string& firstPath, int number);

class EwfReader {
public:
    EwfReader();
    ~EwfReader();

    bool open(const std::string& pathOrUrl, std::string& err);
    void close();

    bool isOpen() const { return bytesPerSector_ > 0 && imageBytes_ > 0; }
    uint64_t imageBytes() const { return imageBytes_; }
    uint32_t bytesPerSector() const { return bytesPerSector_; }
    uint64_t totalSectors() const {
        return bytesPerSector_ ? imageBytes_ / bytesPerSector_ : 0;
    }
    std::string md5Hex() const { return md5Hex_; }

    bool read(uint64_t offsetBytes, uint8_t* buf, size_t len, std::string& err);

    // Verify the stored MD5 digest by hashing the image data during a full
    // sequential read and comparing in constant time. Returns false when no
    // digest is stored (aborted acquisitions), on any read failure, or on a
    // mismatch.
    bool verifyDigest();

    // Acquisition read-error runs from the "error2" (or legacy "error")
    // section, as {startSector, sectorCount} pairs. Empty when absent.
    const std::vector<std::pair<uint64_t, uint64_t>>& acquiryErrors() const {
        return acquiryErrors_;
    }

private:
    // Standard EnCase EWF-E01 chunk index entry.
    struct Ewf1ChunkLoc {
        size_t segmentIdx = 0;
        uint64_t fileOffset = 0;
        uint32_t storedSize = 0;
        bool compressed = false;
    };

    // Legacy pre-v2.1 Byteback 76B+40B segment state (read-only fallback).
    struct LegacySegmentMap {
        std::unique_ptr<ByteSource> source;
        uint64_t sectorsDataOffset = 0;
        uint64_t sectorsDataBytes = 0;
        uint64_t imageBaseOffset = 0;
        uint8_t chunkCompression = 0;
        std::vector<uint32_t> chunkTable;
        mutable uint64_t cachedChunk = UINT64_MAX;
        mutable std::vector<uint8_t> cachedData;
    };

    bool parseAllSegmentsEwf1(const std::string& firstPath,
                              std::unique_ptr<ByteSource> firstSrc,
                              std::string& err);
    bool parseSegmentEwf1(ByteSource& src,
                          size_t segIndex,
                          uint16_t expectedSegNum,
                          bool firstSegment,
                          bool& hasNextOut,
                          std::string& err);
    bool decodeChunkEwf1(uint64_t chunkIdx, std::string& err) const;
    bool readEwf1(uint64_t offsetBytes, uint8_t* buf, size_t len, std::string& err);

    bool parseAllSegmentsLegacy(const std::string& firstPath,
                                std::unique_ptr<ByteSource> firstSrc,
                                std::string& err);
    bool parseSegmentLegacy(ByteSource& src,
                            bool firstSegment,
                            LegacySegmentMap& out,
                            std::string& err);
    bool inflateChunkLegacy(LegacySegmentMap& seg, uint64_t idx, std::string& err) const;
    bool readLegacy(uint64_t offsetBytes, uint8_t* buf, size_t len, std::string& err);

    uint32_t bytesPerSector_ = 0;
    uint32_t sectorsPerChunk_ = 0;
    uint64_t imageBytes_ = 0;
    std::string md5Hex_;
    std::vector<std::pair<uint64_t, uint64_t>> acquiryErrors_;
    std::string basePath_;

    bool legacyMode_ = false;
    // Standard EWF-E01 state.
    std::vector<std::unique_ptr<ByteSource>> segmentSources_;
    std::vector<Ewf1ChunkLoc> chunks_;
    mutable uint64_t cachedChunkIdx_ = UINT64_MAX;
    mutable std::vector<uint8_t> cachedChunkData_;
    // Legacy pre-v2.1 fallback state.
    std::vector<LegacySegmentMap> legacySegments_;
};

} // namespace byteback
