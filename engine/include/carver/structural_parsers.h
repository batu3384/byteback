#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

namespace byteback {
namespace carver {

struct StructuralParseResult {
    bool valid = false;
    uint64_t size = 0;
    std::string extension; // refined subtype, e.g. docx
    int confidence = 0;    // [0,100]
};

// ZIP / OOXML / JAR: EOCD scan + Office subtype sniff.
StructuralParseResult parseZipFamily(const uint8_t* data, size_t size);

// SQLite DB: header page size + page count -> bounded size.
StructuralParseResult parseSqliteDb(const uint8_t* data, size_t size);

// MP4/MOV: ftyp + atom walk; optional tail moov search.
StructuralParseResult parseMp4Mov(const uint8_t* data, size_t size);

// CA-018: ISOBMFF box walk with targeted reads. Only 8/16-byte box headers
// are needed to bound the file; headers beyond the probe window are fetched
// through readAt so a 2GB movie is no longer clamped to the 1MB probe.
// readAt(offset, len, out) must return false on failure. Sizes are relative
// to the carve start (probeAbsOffset).
using BoxHeaderReader = std::function<bool(uint64_t offset, uint32_t len, uint8_t* out)>;
StructuralParseResult parseIsobmffBounded(const uint8_t* probe, size_t probeSize,
                                          uint64_t probeAbsOffset, uint64_t maxBytes,
                                          const BoxHeaderReader& readAt);

// Matroska/WebM: EBML header + Segment vint size bounds the file exactly
// from the first few dozen bytes. Unknown-size Segments are unboundable.
StructuralParseResult parseMkvBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt);

// OGG: walk 27-byte page headers (via readAt beyond the probe) until the EOS
// flag or a broken capture — the walk end bounds the file.
StructuralParseResult parseOggBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt);

// MP3: skip ID3v2, then walk MPEG audio frame headers (sync + version/layer/
// bitrate/sampling tables) until an invalid frame. Requires a consistent
// run before accepting; a lone 4-byte sync is not evidence.
StructuralParseResult parseMp3Bounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt);

// X3F (Sigma/Foveon): last 4 bytes point at SECd; bound is directory +
// entries + the tail pointer. Targeted readAt fetches the tail when the
// probe is only the FOVb header. Unboundable without SECd.
StructuralParseResult parseX3fBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt);

// OGG page CRC-32 (poly 0x04c11db7, init 0, unreflected). Exposed so tests
// can build valid pages; parseOggBounded rejects pages whose checksum
// (computed with the field zeroed) does not match.
uint32_t oggCrc32(const uint8_t* data, size_t len);


// Fujifilm RAF: big-endian container; JPEG/meta/CFA offset+length triples at
// fixed positions 0x54/0x5C/0x64 bound the file exactly.
StructuralParseResult parseRaf(const uint8_t* data, size_t size);

// Magic Lantern MLV: "MLVI" file header then length-prefixed blocks
// (type[4] + size u32le + timestamp u64). Walked via readAt.
StructuralParseResult parseMlvBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt);

// MXF (SMPTE 377): header partition pack key, then KLV walk
// (16-byte key + BER length) until the stream breaks.
StructuralParseResult parseMxfBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt);

// LHA/LHZ level-0/1 headers carry packed size; JPEG XL container walks boxes.
StructuralParseResult parseLha(const uint8_t* data, size_t size);
StructuralParseResult parseJxlBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt);
// Windows ICO / Apple ICNS / DPX frame / sfnt (TTF/OTF): small self-bounding headers.
StructuralParseResult parseIco(const uint8_t* data, size_t size);
StructuralParseResult parseIcns(const uint8_t* data, size_t size);
StructuralParseResult parseDpx(const uint8_t* data, size_t size);
StructuralParseResult parseSfnt(const uint8_t* data, size_t size);

// TIFF family (incl. CR2): IFD0 chain walk; StripOffsets+StripByteCounts
// bound the exact file end. Invalid or unbounded -> not carveable.
StructuralParseResult parseTiff(const uint8_t* data, size_t size);

// RIFF container: declared chunk size at bytes 4..7 bounds the file.
StructuralParseResult parseRiff(const uint8_t* data, size_t size);

// MPEG-TS: packet sync walk at 188/192-byte stride until sync is lost.
StructuralParseResult parseMpegTs(const uint8_t* data, size_t size);

// 7-Zip: StartHeader carries NextHeaderOffset/Size -> exact total size.
StructuralParseResult parseSevenZip(const uint8_t* data, size_t size);

// CAB: cbCabinet at offset 8 bounds the file.
StructuralParseResult parseCab(const uint8_t* data, size_t size);

// MS Office OLE2 Compound Binary (.doc/.xls/.ppt/.msg): FAT + directory walk.
StructuralParseResult parseOle2(const uint8_t* data, size_t size);

// RAR v4 & v5: block-header walk to ENDARC (or valid block chain end).
StructuralParseResult parseRarBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt);

// GZIP: zlib inflate stream-end exact bound (supports concatenated members).
StructuralParseResult parseGzip(const uint8_t* data, size_t size);

// BZIP2: validates BZh[1-9] + block magic, locates 48-bit EOS magic + CRC.
StructuralParseResult parseBz2(const uint8_t* data, size_t size);

// XZ: verifies Stream Header + CRC-verified Stream Footer ("YZ").
StructuralParseResult parseXz(const uint8_t* data, size_t size);

// ZSTD: walks frame header + block headers (no decompression) to exact frame end.
StructuralParseResult parseZstdBounded(const uint8_t* probe, size_t probeSize,
                                       uint64_t probeAbsOffset, uint64_t maxBytes,
                                       const BoxHeaderReader& readAt);

// Photoshop PSD / PSB: walks Color Mode, Image Resources, Layer/Mask, Image Data.
StructuralParseResult parsePsdBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt);

// Windows PE (.exe/.dll): validates MZ+PE headers and max raw section/cert end.
StructuralParseResult parsePe(const uint8_t* data, size_t size);

// Linux ELF: validates ELF32/ELF64 header and max program/section end.
StructuralParseResult parseElf(const uint8_t* data, size_t size);

// PCAP / PCAPNG: walks packet / block headers to exact capture end.
StructuralParseResult parsePcap(const uint8_t* data, size_t size);
StructuralParseResult parsePcapng(const uint8_t* data, size_t size);

// Windows Event Log (.evtx): ElfFile header + numberOfChunks * 64 KiB.
StructuralParseResult parseEvtx(const uint8_t* data, size_t size);

// AIFF / MIDI / WOFF / WOFF2 / FLV / ASF(WMV) exact container bounds.
StructuralParseResult parseAiff(const uint8_t* data, size_t size);
StructuralParseResult parseMidi(const uint8_t* data, size_t size);
StructuralParseResult parseWoff(const uint8_t* data, size_t size);
StructuralParseResult parseFlvBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt);
StructuralParseResult parseAsfBounded(const uint8_t* probe, size_t probeSize,
                                      uint64_t probeAbsOffset, uint64_t maxBytes,
                                      const BoxHeaderReader& readAt);

inline int validateSqlite(const uint8_t* data, size_t size) {
    return parseSqliteDb(data, size).confidence;
}

inline int validateMp4(const uint8_t* data, size_t size) {
    return parseMp4Mov(data, size).confidence;
}

// Phase 1A batch: small self-bounding formats.
// GLB (glTF binary): total length at byte 8. PST/OST: ibFileEof at 0xB8.
// BLEND: block chain walk to ENDB. DDS: header + mip chain size math.
// REGF: hbin chain walk. LZ4 frame: block walk to EndMark. RF64: ds64 riff
// size. DSF: file size field. Windows Prefetch: file size at 12 with a
// known-version gate.
StructuralParseResult parseGlb(const uint8_t* data, size_t size);
StructuralParseResult parsePst(const uint8_t* data, size_t size);
StructuralParseResult parseBlend(const uint8_t* data, size_t size);
StructuralParseResult parseDds(const uint8_t* data, size_t size);
StructuralParseResult parseRegf(const uint8_t* data, size_t size);
StructuralParseResult parseLz4(const uint8_t* data, size_t size);
StructuralParseResult parseRf64(const uint8_t* data, size_t size);
StructuralParseResult parseDsf(const uint8_t* data, size_t size);
StructuralParseResult parsePrefetch(const uint8_t* data, size_t size);

// FLAC metadata + frame-sync walk, CAF chunk walk, FLP two-chunk bound.
StructuralParseResult parseFlac(const uint8_t* data, size_t size);
StructuralParseResult parseCaf(const uint8_t* data, size_t size);
StructuralParseResult parseFlp(const uint8_t* data, size_t size);

// WavPack block chain, Monkey's Audio descriptor sizes, Musepack SV8 packets.
StructuralParseResult parseWavpack(const uint8_t* data, size_t size);
StructuralParseResult parseApe(const uint8_t* data, size_t size);
StructuralParseResult parseMpc(const uint8_t* data, size_t size);

// DICOM explicit-VR element walk (handles encapsulated pixel data items),
// AU/Sun audio fixed header, SWF length field / CWS inflate end.
StructuralParseResult parseDicom(const uint8_t* data, size_t size);
StructuralParseResult parseAu(const uint8_t* data, size_t size);
StructuralParseResult parseSwf(const uint8_t* data, size_t size);

// Extended structural parser dispatch for container/self-describing formats
// (IFF/FORM, W64, bplist, WASM, Mach-O, Java class, DEX, AR/DEB, CPIO, RPM,
// SquashFS, CramFS, WIM, CHM/LIT, LNK, Minidump, EXR, QOI, KTX/KTX2, MRW,
// R3D, DWG, FBX, WAD, BSP, SHP, FIT, HDF5, NetCDF, GRIB, Snappy, RealMedia,
// Snoop, VGM, SPC, CRX, MozLZ4, SQLite WAL, TTA, Jet/ESE DB, KDBX, virtual
// disk/forensic images, and length-prefixed binary formats).
bool hasExtendedStructuralParser(const std::string& ext);
StructuralParseResult parseExtendedFormat(const std::string& ext, const uint8_t* data, size_t size);

// Phase J companion structural parsers for 195+ open binary, scientific, media,
// archive, 3D, database, font, and system formats.
bool hasProFormatParser(const std::string& ext);
StructuralParseResult parseProFormat(const std::string& ext, const uint8_t* data, size_t size);

} // namespace carver
} // namespace byteback

