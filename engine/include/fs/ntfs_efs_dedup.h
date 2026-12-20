#pragma once

#include "byteback_db.h"
#include "byteback_io.h"
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace byteback {
namespace ntfs {

// Windows Server Data Deduplication reparse tag (IO_REPARSE_TAG_DEDUP).
constexpr uint32_t kReparseTagDedup = 0x80000013u;

struct DedupReparseInfo {
    bool valid = false;
    uint32_t version = 0;
    uint32_t flags = 0;
    uint64_t containerId = 0;
    uint64_t streamMapOffset = 0;
    uint32_t streamMapLength = 0;
    uint64_t logicalFileSize = 0;
    std::string volumeIdHex;
    std::vector<uint8_t> inlineStreamMap; // populated when Dedup v2/v3 embeds stream map inline
};

struct DedupChunkRef {
    uint64_t containerId = 0;
    uint64_t offsetInContainer = 0;
    uint32_t compressedSize = 0;
    uint32_t uncompressedSize = 0;
    uint32_t flags = 0; // bit 0x01 = compressed (MS-XCA / LZNT1 / Zlib)
};

struct DedupContainerHeader {
    bool valid = false;
    uint32_t version = 0;
    uint64_t containerId = 0;
    uint64_t dataOffset = 0;
    uint32_t entryCount = 0;
};

enum class DedupCompression : uint32_t {
    None   = 0, // raw uncompressed chunk
    Xpress = 1, // MS-XCA XPRESS Huffman
    Zlib   = 2, // RFC 1950 zlib / raw deflate
    Lznt1  = 3, // NTFS LZNT1
};

// Windows Server Data Deduplication .ccc container chunk header ("CKHR" / "Ckhr").
struct DedupChunkHeader {
    bool valid = false;
    uint32_t headerSize = 0;
    uint32_t compressedSize = 0;
    uint32_t uncompressedSize = 0;
    uint32_t flags = 0; // low nibble = DedupCompression
    uint32_t crc32 = 0;
    uint64_t chunkId = 0;
};

// Backing storage for a discovered .ccc container file (supports multi-run extents).
struct DedupContainerSource {
    uint64_t containerId = 0;
    std::vector<FileRecord::DataRun> runs;
    std::vector<uint8_t> resident;
};

// Parse an NTFS $REPARSE_POINT (0xC0) value for IO_REPARSE_TAG_DEDUP (0x80000013),
// supporting real Windows Server 2012/2016/2019/2022 TLV v2/v3 and legacy v1 layouts.
DedupReparseInfo parseDedupReparsePoint(const uint8_t* data, size_t len);

// Parse a Windows Server Dedup container header page ("BCHP" or "Cthr" magic).
DedupContainerHeader parseDedupContainerHeader(const uint8_t* data, size_t len);

// Parse a Windows Server Dedup stream-map ("STMP" real on-disk layout or "DDSM" compat).
bool parseDedupStreamMap(const uint8_t* data, size_t len, std::vector<DedupChunkRef>& out);

// Parse a Windows Server Dedup .ccc chunk record header ("CKHR" / "Ckhr").
DedupChunkHeader parseDedupChunkHeader(const uint8_t* data, size_t len);

// Decompress a Dedup chunk (with optional leading "CKHR" header) supporting
// uncompressed, XPRESS Huffman, ZLIB/deflate, and LZNT1 payloads.
bool decompressDedupChunk(const uint8_t* src, size_t srcLen,
                          uint32_t uncompressedSize, uint32_t flags,
                          std::vector<uint8_t>& out);

// Read `length` bytes starting at logical `offsetInFile` across a multi-run file.
bool readBytesFromRuns(DiskReader& reader, const std::vector<FileRecord::DataRun>& runs,
                       uint64_t offsetInFile, uint32_t length, uint8_t* out);

// Read and decompress one DedupChunkRef from a matching .ccc container source.
bool readAndDecompressDedupChunk(DiskReader& reader, const DedupContainerSource& container,
                                 const DedupChunkRef& ref, std::vector<uint8_t>& out);

// Discover .ccc container files on an NTFS volume at `partitionOffsetBytes`
// (or a standalone raw BCHP/Cthr container image).
bool collectNtfsDedupContainers(DiskReader& reader, uint64_t partitionOffsetBytes,
                                std::vector<DedupContainerSource>& out);

// Stream-reconstruct a deduplicated file chunk-by-chunk through `sink`.
bool reconstructDedupFileStreaming(DiskReader& reader,
                                   const std::vector<DedupChunkRef>& chunks,
                                   const std::vector<DedupContainerSource>& containers,
                                   uint64_t logicalSize,
                                   const std::function<bool(const uint8_t*, size_t)>& sink);

// --- NTFS EFS ($LOGGED_UTILITY_STREAM 0x100 named "$EFS") -------------------

struct EfsDdfEntry {
    uint32_t algorithmId = 0; // 0x6610 = CALG_AES_256, 0x6603 = 3DES, 0x6604 = DESX
    std::vector<uint8_t> certThumbprintSha1;
    std::vector<uint8_t> encryptedFek;
};

struct EfsMetadata {
    bool valid = false;
    uint32_t version = 0;
    std::vector<EfsDdfEntry> ddfEntries; // Data Decryption Fields (user keys)
    std::vector<EfsDdfEntry> drfEntries; // Data Recovery Fields (recovery agent keys)
};

// Parse a Windows NTFS $EFS ($LOGGED_UTILITY_STREAM) attribute payload.
EfsMetadata parseEfsMetadata(const uint8_t* data, size_t len);

// Decrypt an NTFS EFS-encrypted 512-byte-blocked file stream using a recovered
// 32-byte AES-256 FEK (Windows EFS AES-256-CBC with per-sector IV derivation).
bool decryptEfsAes256Stream(const uint8_t fek[32], uint64_t startByteOffset,
                            const uint8_t* in, uint8_t* out, size_t len);

// Encrypt helper for unit tests / round-trip verification.
bool encryptEfsAes256Stream(const uint8_t fek[32], uint64_t startByteOffset,
                            const uint8_t* in, uint8_t* out, size_t len);

// Decrypt an NTFS EFS-encrypted file payload of exact logical size `realSize`
// (handles non-16-byte-aligned files by decrypting full 512B/16B CBC blocks and trimming).
bool decryptEfsAes256File(const uint8_t fek[32], const uint8_t* cipherBytes, size_t cipherLen,
                          uint64_t realSize, std::vector<uint8_t>& plainOut);

// Load a user's .PFX/.P12 certificate + password into the process-wide EFS key
// store (Windows CryptoAPI PFXImportCertStore) so EFS FEKs can be unwrapped.
bool setGlobalEfsPfx(const std::string& pfxPath, const std::string& password);
void clearGlobalEfsPfx();
bool hasGlobalEfsPfx();

// Attempt to unwrap a 32-byte AES-256 FEK from parsed $EFS metadata using the
// currently loaded PFX certificate private key (Windows CryptoAPI/CNG).
bool unwrapEfsFekWithGlobalPfx(const EfsMetadata& meta, std::vector<uint8_t>& fekOut);

} // namespace ntfs
} // namespace byteback
