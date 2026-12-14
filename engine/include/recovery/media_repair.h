#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace byteback {
namespace repair {

// Phase 1C: best-effort repair of truncated/stripped JPEG and PNG media.
// Every repair is opt-in at recovery time and reported separately so the
// default bit-for-bit forensic output is never altered silently.

enum class RepairKind {
    None = 0,
    JpegEoiAppended,      // scan data survived intact, only FF D9 was missing
    JpegTablesGrafted,    // standard Annex K DQT/DHT injected (MJPEG-style streams)
    JpegScanTruncated,    // garbage/zero tail cut at the last restart marker + EOI
    PngIdatFixed,         // truncated final IDAT length+CRC rewritten
    PngIendAppended,      // missing IEND appended (possibly after an IDAT fix)
    JpegDonorTablesGrafted, // camera-sibling DQT/DHT/SOF transplanted from healthy reference photo
    RawIfdRepaired,       // TIFF/CR2/NEF/ARW/DNG IFD strip/tile counts clamped & tail terminated
    Mp4Rebuilt,           // moovless MP4/MOV/BRAW/INSV rebuilt using inline/reference codec profile
};

struct RepairOutcome {
    bool repaired = false;
    RepairKind kind = RepairKind::None;
    std::vector<uint8_t> data; // the repaired file bytes (only when repaired)
};

// JPEG: inject missing DQT/DHT tables (standard ITU T.81 Annex K), truncate
// a corrupt scan tail at the last valid restart marker, ensure FF D9.
// Input must begin with FF D8. Unrecoverable input yields repaired=false.
RepairOutcome repairJpeg(const uint8_t* data, size_t size);

// JPEG with sibling reference photo from the same camera: transplants the
// donor camera's exact DQT/DHT quantization/Huffman tables when missing.
RepairOutcome repairJpegWithReference(const uint8_t* data, size_t size,
                                      const uint8_t* refData, size_t refSize);

// PNG: validate the chunk chain (CRC32 per chunk), rewrite a truncated final
// IDAT with correct length+CRC and append IEND when missing.
RepairOutcome repairPng(const uint8_t* data, size_t size);

// TIFF / Camera RAW (DNG, CR2, NEF, ARW, ORF, RW2): clamps out-of-bounds
// strip/tile byte counts and terminates corrupt next-IFD links so RAW
// processors can decode surviving image strips.
RepairOutcome repairTiffRaw(const uint8_t* data, size_t size);

// Standalone MP4/MOV/BRAW/INSV video repair using an optional healthy
// reference recording from the same camera to supply missing moov/codec config.
RepairOutcome repairMp4WithReference(const uint8_t* data, size_t size,
                                     const uint8_t* refData, size_t refSize);

} // namespace repair
} // namespace byteback
