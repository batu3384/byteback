#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace byteback {
namespace ntfs {

// Windows Overlay Filter (WOF) CompactOS reparse tag (IO_REPARSE_TAG_WOF).
constexpr uint32_t kReparseTagWof = 0x80000017u;

enum class WofAlgorithm : uint32_t {
    Xpress4K  = 0, // 4 KiB XPRESS Huffman chunks
    Lzx       = 1, // 32 KiB LZX chunks
    Xpress8K  = 2, // 8 KiB XPRESS Huffman chunks
    Xpress16K = 3, // 16 KiB XPRESS Huffman chunks
    Unknown   = 0xFFFFFFFFu,
};

struct WofReparseInfo {
    bool valid = false;
    uint32_t wofVersion = 0;
    uint32_t wofProvider = 0;       // 2 = WOF_PROVIDER_FILE (CompactOS)
    uint32_t fileProviderVersion = 0;
    WofAlgorithm algorithm = WofAlgorithm::Unknown;
};

// Parse an NTFS $REPARSE_POINT (0xC0) value for IO_REPARSE_TAG_WOF (0x80000017).
WofReparseInfo parseWofReparsePoint(const uint8_t* data, size_t len);

// Chunk size in bytes for each WOF CompactOS algorithm (4K / 8K / 16K / 32K).
uint32_t wofChunkSize(WofAlgorithm alg);

// Pure C++ MS-XCA XPRESS Huffman decompressor (RFC/MS-XCA §2.2).
// Works on all platforms; handles both raw and Huffman-encoded chunks.
bool xpressHuffmanDecompress(const uint8_t* src, size_t srcLen,
                             uint8_t* dst, size_t dstLen);

// Pure C++ WIM/WOF CompactOS LZX-32K chunk decompressor (32 KiB sliding window,
// verbatim/aligned/uncompressed block types, delta pre-tree Huffman).
bool lzx32kDecompress(const uint8_t* src, size_t srcLen,
                      uint8_t* dst, size_t dstLen);

// Decompress a full WOF `WofCompressedData` alternate data stream given the
// uncompressed file size and WOF algorithm (handles XPRESS4K/8K/16K & LZX).
bool decompressWofStream(const uint8_t* wofData, size_t wofLen,
                         uint64_t uncompressedSize, WofAlgorithm alg,
                         std::vector<uint8_t>& out);

} // namespace ntfs
} // namespace byteback
