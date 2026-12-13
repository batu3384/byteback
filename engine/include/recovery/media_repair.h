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

// PNG: validate the chunk chain (CRC32 per chunk), rewrite a truncated final
// IDAT with correct length+CRC and append IEND when missing.
RepairOutcome repairPng(const uint8_t* data, size_t size);

} // namespace repair
} // namespace byteback
