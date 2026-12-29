#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace byteback {
namespace repair {

// Best-effort repair of damaged/truncated photos, RAW images, videos, and audio.
// Every repair is opt-in at recovery time and reported separately so the
// default bit-for-bit forensic output is never altered silently.

enum class RepairKind {
    None = 0,
    JpegEoiAppended,        // scan data survived intact, only FF D9 was missing
    JpegTablesGrafted,      // standard Annex K DQT/DHT injected (MJPEG-style streams)
    JpegScanTruncated,      // garbage/zero tail cut at the last restart marker + EOI
    PngIdatFixed,           // truncated final IDAT length+CRC rewritten
    PngIendAppended,        // missing IEND appended (possibly after an IDAT fix)
    JpegDonorTablesGrafted, // camera-sibling DQT/DHT/SOF transplanted from healthy reference photo
    RawIfdRepaired,         // TIFF/BigTIFF/CR2/NEF/ARW/DNG/ORF/RW2 IFD bounds repaired
    Mp4Rebuilt,             // moovless/unfinalized MP4/MOV/BRAW/INSV rebuilt
    JpegRstSliceResynced,   // corrupt RST interval bypassed to recover trailing JPEG strips
    JpegDonorHeaderRebuilt, // damaged/missing SOF/header replaced from same-camera reference
    Cr3Repaired,            // Canon CR3 ISOBMFF mdat/box bounds or embedded preview recovered
    HeicRepaired,           // HEIC/AVIF ISOBMFF mdat/iloc item bounds repaired
    WebpRepaired,           // WebP RIFF/VP8 chunk size and padding repaired
    Fmp4Rebuilt,            // Fragmented MP4 (moof/mdat) consolidated into standard MP4
    AnnexBRemuxed,          // Raw Annex-B H.264/H.265 or MPEG-TS/AVCHD remuxed to MP4
    AviRebuilt,             // AVI RIFF/movi sizes fixed and idx1 index rebuilt
    MkvRepaired,            // MKV/WebM EBML Segment/Cluster boundary repaired
    WavRepaired,            // WAV/BWF RIFF/data sizes aligned to blockAlign
    FlacRepaired,           // FLAC STREAMINFO total_samples recomputed & tail cleaned
    Mp3Repaired,            // MP3 ID3/frame chain resynced and truncated tail trimmed
};

struct RepairOutcome {
    bool repaired = false;
    RepairKind kind = RepairKind::None;
    std::vector<uint8_t> data; // the repaired file bytes (only when repaired)
};

struct MediaRepairReport {
    bool repaired = false;
    bool alreadyIntact = false;
    RepairKind kind = RepairKind::None;
    std::string format;
    std::string codec;
    uint32_t width = 0;
    uint32_t height = 0;
    uint64_t framesRecovered = 0;
    uint64_t keyframes = 0;
    uint64_t audioSamples = 0;
    double durationSec = 0.0;
    bool hasAudio = false;
    bool hasBFrameSync = false;
    bool usedReference = false;
    uint64_t inputBytes = 0;
    uint64_t outputBytes = 0;
    std::string summary;
};

// Human-readable short label for a RepairKind.
const char* repairKindLabel(RepairKind kind);

// JPEG: inject missing DQT/DHT tables (standard ITU T.81 Annex K), resync past
// corrupt DRI/RST intervals or truncate corrupt tail, ensure FF D9.
RepairOutcome repairJpeg(const uint8_t* data, size_t size);

// JPEG with sibling reference photo from the same camera: transplants donor
// DQT/DHT tables or rebuilds a destroyed header/SOF when scan data survives.
RepairOutcome repairJpegWithReference(const uint8_t* data, size_t size,
                                      const uint8_t* refData, size_t refSize);

// PNG: validate the chunk chain (CRC32 per chunk), rewrite a truncated final
// IDAT with correct length+CRC and append IEND when missing.
RepairOutcome repairPng(const uint8_t* data, size_t size);

// TIFF / BigTIFF / Camera RAW (DNG, CR2, NEF, ARW, ORF, RW2): clamps
// out-of-bounds strip/tile byte counts and terminates corrupt next-IFD links.
RepairOutcome repairTiffRaw(const uint8_t* data, size_t size);

// Canon CR3 (ISOBMFF crx) repair: clamps truncated mdat/box bounds or extracts
// surviving high-res embedded JPEG preview when moov is lost.
RepairOutcome repairCr3(const uint8_t* data, size_t size);

// HEIC / AVIF (ISOBMFF heic/mif1/avif) repair: clamps truncated mdat and iloc bounds.
RepairOutcome repairHeic(const uint8_t* data, size_t size);

// WebP (RIFF...WEBP) repair: fixes truncated RIFF and final VP8/VP8L/VP8X chunk sizes.
RepairOutcome repairWebp(const uint8_t* data, size_t size);

// Standalone MP4/MOV/BRAW/INSV/fMP4/Annex-B/MPEG-TS video repair using an
// optional healthy reference recording from the same camera.
RepairOutcome repairMp4WithReference(const uint8_t* data, size_t size,
                                     const uint8_t* refData, size_t refSize);

// Container & audio repair routines (implemented in media_repair_containers.cpp).
RepairOutcome repairAvi(const uint8_t* data, size_t size);
RepairOutcome repairMkv(const uint8_t* data, size_t size);
RepairOutcome repairWav(const uint8_t* data, size_t size);
RepairOutcome repairFlac(const uint8_t* data, size_t size);
RepairOutcome repairMp3(const uint8_t* data, size_t size);

// Full streaming file-to-file repair supporting up to 64 GiB 4K/8K videos and
// all supported photo/RAW/video/audio containers with a structured report.
bool repairMediaFile(const std::filesystem::path& corruptPath,
                     const std::filesystem::path& referencePath,
                     const std::filesystem::path& outputPath,
                     MediaRepairReport& reportOut,
                     std::string& errorOut);

} // namespace repair
} // namespace byteback
