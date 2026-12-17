#pragma once

// EWF (Expert Witness Format, EnCase EWF-E01 / libewf) forensic image writer —
// produces standard EnCase EWF-E01 containers interoperable with libewf,
// EnCase, FTK, X-Ways, and Autopsy:
//   - 13-byte EVF file header (8B signature, 0x01, u16 segment_number, u16 0)
//   - 76-byte Adler-32-verified section descriptors
//   - Segment 1: zlib-compressed EnCase `header` text + 1052-byte `volume`
//   - Per-segment `sectors`, `table`, and `table2` mirror (24B table header
//     with base_offset + Adler-32, per-chunk bit-31 compression flag, trailing
//     entries Adler-32). Compressed chunks use standard zlib (windowBits=15);
//     uncompressed chunks (or chunks that did not shrink) store raw data plus
//     a trailing 4-byte LE Adler-32 checksum.
//   - Final segment: optional `error2` acquiry-error section, 36-byte `hash`
//     (16B raw MD5 + 16B zeros + Adler-32), and `done` section. Non-final
//     segments terminate with a `next` section (.E01 -> .E02 -> ... -> .EAA).

#include "crypto/byteback_md5.h"
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

namespace byteback {

struct EwfOptions {
    // 128 sectors * 512 B = 64 KiB per chunk — matches the libewf default.
    uint32_t sectorsPerChunk = 128;
    std::string caseNumber = "case1";
    std::string evidenceNumber = "evidence1";
    std::string examiner = "Byteback";
    std::string notes;
    // Serial string embedded in the header section.
    std::string serial = "BYTEBACK01";
    // 0 = store chunks uncompressed (raw + trailing Adler-32);
    // 1 = fastest zlib .. 9 = best zlib. Values are clamped to [0, 9].
    uint32_t compression = 0;
};

class EwfWriter {
public:
    EwfWriter();
    ~EwfWriter();

    // Prepare the destination file and write the fixed header sections.
    // destPath is the .E01 path; bytesPerSector is typically 512.
    bool open(const std::string& destPath,
              uint64_t totalSectors,
              uint32_t bytesPerSector,
              const EwfOptions& opts = EwfOptions());

    // Append sector-aligned image data. Length must be a multiple of
    // bytesPerSector; the caller feeds data in any convenient block sizes
    // (the writer repacks it into chunks internally).
    bool write(const uint8_t* data, size_t length);

    // Emit the table/table2/(error2)/hash/done sections and close the file.
    bool finish();

    // Cancelled acquisition: close the current segment with its tables so the
    // partial image stays readable, but deliberately omit the hash/done/next
    // sections — a truncated copy must never carry a checksum that presents
    // it as complete. md5Hex() stays empty after abort().
    bool abort();

    bool isOpen() const { return outFile_.is_open(); }
    // MD5 over the image data (hex). Populated by finish(); empty before.
    std::string md5Hex() const { return finishedMd5Hex_; }
    uint64_t bytesWritten() const { return bytesWritten_; }
    // Test hook: rotate before the 31-bit EWF table offset ceiling.
    // Default 0x7FFF0000 (~2 GiB - 64 KiB).
    void setMaxSectorsSectionBytes(uint64_t n) { maxSectorsSectionBytes_ = n; }
    int segmentCount() const { return static_cast<int>(segmentPaths_.size()); }

    // Read-failed sector runs observed during acquisition
    // {startSector, sectorCount}. Written as the "error2" section by finish().
    void setAcquiryErrors(std::vector<std::pair<uint64_t, uint64_t>> errors) {
        acquiryErrors_ = std::move(errors);
    }

private:
    bool writeSectionDescriptor(const char* type, uint64_t nextOffset, uint64_t sectionSize);
    bool flushChunk();
    bool startSegment(int number, bool first);
    bool closeSegment(bool isFinal, bool isAbort);
    bool rotateSegment();
    std::string segmentPathFor(int number) const;

    std::fstream outFile_;
    EwfOptions opts_;
    uint32_t bytesPerSector_ = 512;
    uint64_t totalSectors_ = 0;
    uint64_t bytesWritten_ = 0;          // image bytes fed via write()
    std::string finishedMd5Hex_;         // set by finish()
    // Table entries for the current segment: bits 0..30 = offset relative to
    // sectorsDataStart_, bit 31 (0x80000000) = 1 iff chunk is zlib-compressed.
    std::vector<uint32_t> chunkEntries_;

    crypto::Md5 imageMd5_;
    uint64_t sectorsSectionOffset_ = 0;  // file offset of current `sectors` descriptor
    uint64_t sectorsDataStart_ = 0;      // file offset where chunk data begins (+76)
    uint64_t currentChunkBytes_ = 0;     // bytes written into current `sectors` payload
    uint64_t maxSectorsSectionBytes_ = 0x7FFF0000ull;
    std::string destPath_;
    int segmentNumber_ = 1;
    std::vector<std::string> segmentPaths_;
    uint8_t volumeGuid_[16]{};

    // Staged plaintext of the chunk currently being assembled.
    std::vector<uint8_t> pendingChunk_;
    // Acquisition read errors, emitted as the "error2" section on finish().
    std::vector<std::pair<uint64_t, uint64_t>> acquiryErrors_;
};

} // namespace byteback
