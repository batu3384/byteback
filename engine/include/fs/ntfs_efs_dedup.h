#pragma once

#include <cstddef>
#include <cstdint>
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

// Parse an NTFS $REPARSE_POINT (0xC0) value for IO_REPARSE_TAG_DEDUP (0x80000013),
// supporting real Windows Server 2012/2016/2019/2022 TLV v2/v3 and legacy v1 layouts.
DedupReparseInfo parseDedupReparsePoint(const uint8_t* data, size_t len);

// Parse a Windows Server Dedup container header page ("BCHP" magic).
DedupContainerHeader parseDedupContainerHeader(const uint8_t* data, size_t len);

// Parse a Windows Server Dedup stream-map ("STMP" real on-disk layout or "DDSM" compat).
bool parseDedupStreamMap(const uint8_t* data, size_t len, std::vector<DedupChunkRef>& out);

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
