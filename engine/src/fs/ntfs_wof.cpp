#include "fs/ntfs_wof.h"

#include <algorithm>
#include <array>
#include <cstring>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace byteback {
namespace ntfs {

namespace {

uint16_t rdLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t rdLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

#ifdef _WIN32
// Native Windows ntdll RtlDecompressBufferEx fallback (used for LZX 32K chunks
// and as fast-path validation for XPRESS_HUFF on Windows 8/10/11).
bool winRtlDecompress(uint16_t format, const uint8_t* src, size_t srcLen,
                      uint8_t* dst, size_t dstLen) {
    using RtlGetCompressionWorkSpaceSizeFn = LONG(NTAPI*)(USHORT, PULONG, PULONG);
    using RtlDecompressBufferExFn = LONG(NTAPI*)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, PVOID);
    static HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    static auto getWs = ntdll
        ? reinterpret_cast<RtlGetCompressionWorkSpaceSizeFn>(
              GetProcAddress(ntdll, "RtlGetCompressionWorkSpaceSize"))
        : nullptr;
    static auto decomp = ntdll
        ? reinterpret_cast<RtlDecompressBufferExFn>(
              GetProcAddress(ntdll, "RtlDecompressBufferEx"))
        : nullptr;
    if (!getWs || !decomp) return false;
    ULONG wsComp = 0, wsFrag = 0;
    if (getWs(format, &wsComp, &wsFrag) != 0) return false;
    std::vector<uint8_t> ws(wsFrag ? wsFrag : 65536u);
    ULONG finalSz = 0;
    const LONG st = decomp(format, dst, static_cast<ULONG>(dstLen),
                           const_cast<PUCHAR>(src), static_cast<ULONG>(srcLen),
                           &finalSz, ws.data());
    return st == 0 && finalSz == dstLen;
}
#endif

} // namespace

WofReparseInfo parseWofReparsePoint(const uint8_t* data, size_t len) {
    WofReparseInfo info;
    // Reparse header (8B) + WOF_EXTERNAL_INFO (8B) + FILE_PROVIDER_EXTERNAL_INFO_V1 (8B) = 24 bytes
    if (!data || len < 24) return info;
    const uint32_t tag = rdLe32(data);
    if (tag != kReparseTagWof) return info;
    const uint16_t dataLen = rdLe16(data + 4);
    if (dataLen < 16 || 8u + dataLen > len) return info;
    info.wofVersion = rdLe32(data + 8);
    info.wofProvider = rdLe32(data + 12);
    info.fileProviderVersion = rdLe32(data + 16);
    const uint32_t alg = rdLe32(data + 20);
    if (info.wofVersion == 1u && info.wofProvider == 2u && info.fileProviderVersion == 1u && alg <= 3u) {
        info.algorithm = static_cast<WofAlgorithm>(alg);
        info.valid = true;
    }
    return info;
}

uint32_t wofChunkSize(WofAlgorithm alg) {
    switch (alg) {
        case WofAlgorithm::Xpress4K:  return 4096u;
        case WofAlgorithm::Xpress8K:  return 8192u;
        case WofAlgorithm::Xpress16K: return 16384u;
        case WofAlgorithm::Lzx:       return 32768u;
        default:                      return 0u;
    }
}

namespace {

bool xpressHuffmanDecompressPure(const uint8_t* src, size_t srcLen,
                                 uint8_t* dst, size_t dstLen) {
    if (!src || !dst || dstLen == 0) return false;
    if (srcLen < 256) return false;

    // 1) Read 512 4-bit code lengths (0..15) from first 256 bytes.
    uint8_t codeLen[512]{};
    uint32_t count[16]{};
    for (int i = 0; i < 256; ++i) {
        const uint8_t lo = src[i] & 0x0Fu;
        const uint8_t hi = (src[i] >> 4) & 0x0Fu;
        codeLen[i * 2] = lo;
        codeLen[i * 2 + 1] = hi;
        if (lo) ++count[lo];
        if (hi) ++count[hi];
    }

    // 2) Build 15-bit canonical Huffman decode lookup table (32,768 entries).
    // Verify Kraft sum == 2^15 (or <= 2^15 for single-symbol edge case).
    uint32_t nextCode[16]{};
    uint32_t code = 0;
    for (int bits = 1; bits <= 15; ++bits) {
        code = (code + count[bits - 1]) << 1;
        nextCode[bits] = code;
    }
    std::vector<uint16_t> symTable(32768, 0xFFFFu);
    std::vector<uint8_t> lenTable(32768, 0);
    for (int sym = 0; sym < 512; ++sym) {
        const uint8_t l = codeLen[sym];
        if (l == 0) continue;
        const uint32_t c = nextCode[l]++;
        const uint32_t base = c << (15 - l);
        const uint32_t span = 1u << (15 - l);
        if (base + span > 32768u) return false;
        for (uint32_t j = 0; j < span; ++j) {
            symTable[base + j] = static_cast<uint16_t>(sym);
            lenTable[base + j] = l;
        }
    }

    // 3) MS-XCA bitstream reader: primed with two 16-bit LE words.
    size_t inPos = 256;
    if (inPos + 4 > srcLen) return false;
    uint32_t bitBuf = (static_cast<uint32_t>(rdLe16(src + inPos)) << 16) |
                      static_cast<uint32_t>(rdLe16(src + inPos + 2));
    inPos += 4;
    int bitsAvail = 16; // low 16 bits are preloaded reserve
    bool bitEof = false;

    auto consumeBits = [&](int n) -> bool {
        if (n < 0 || n > 16) return false;
        bitBuf <<= n;
        bitsAvail -= n;
        if (bitsAvail < 0) {
            if (inPos + 2 <= srcLen) {
                const uint32_t w = rdLe16(src + inPos);
                inPos += 2;
                bitBuf |= w << (-bitsAvail);
                bitsAvail += 16;
            } else if (inPos < srcLen) {
                const uint32_t w = src[inPos++];
                bitBuf |= w << (-bitsAvail);
                bitsAvail += 8;
            } else {
                // Allow draining the already-buffered 16 bits, but flag overrun if more consumed.
                if (bitsAvail < -16) {
                    bitEof = true;
                    return false;
                }
                bitsAvail += 16;
                bitEof = true;
            }
        }
        return true;
    };

    auto readBits = [&](int n, uint32_t& valOut) -> bool {
        if (n == 0) { valOut = 0; return true; }
        valOut = bitBuf >> (32 - n);
        return consumeBits(n);
    };

    size_t outPos = 0;
    while (outPos < dstLen) {
        const uint32_t idx = bitBuf >> 17; // top 15 bits
        const uint16_t sym = symTable[idx];
        const uint8_t l = lenTable[idx];
        if (l == 0 || sym == 0xFFFFu) return false;
        if (!consumeBits(l)) return false;

        if (sym < 256u) {
            dst[outPos++] = static_cast<uint8_t>(sym);
        } else {
            if (sym == 256u) {
                if (outPos == dstLen || (bitEof && inPos >= srcLen)) break;
                // In MS-XCA §2.2, symbol 256 can also be an offset-1, len-3 match if not at EOF.
                if (outPos == 0) return false;
            }
            const uint32_t s = sym - 256u;
            uint32_t matchLen = s & 0x0Fu;
            const uint32_t offLog = (s >> 4) & 0x0Fu;
            if (matchLen == 15u) {
                if (inPos >= srcLen) return false;
                uint32_t extra = src[inPos++];
                if (extra == 255u) {
                    if (inPos + 2 > srcLen) return false;
                    extra = rdLe16(src + inPos);
                    inPos += 2;
                    if (extra < 15u) return false;
                    matchLen = extra;
                } else {
                    matchLen = 15u + extra;
                }
            }
            matchLen += 3u;
            uint32_t extraOff = 0;
            if (!readBits(static_cast<int>(offLog), extraOff)) return false;
            const uint32_t matchOff = (1u << offLog) + extraOff;
            if (matchOff == 0 || matchOff > outPos) return false;
            if (outPos + matchLen > dstLen) return false;
            for (uint32_t k = 0; k < matchLen; ++k) {
                dst[outPos] = dst[outPos - matchOff];
                ++outPos;
            }
        }
    }
    return outPos == dstLen;
}

} // namespace

// MS-XCA §2.2 XPRESS Huffman decompression (512-symbol canonical Huffman tree,
// 256-byte nibble table followed by 16-bit LE bit-buffer stream).
bool xpressHuffmanDecompress(const uint8_t* src, size_t srcLen,
                             uint8_t* dst, size_t dstLen) {
    if (xpressHuffmanDecompressPure(src, srcLen, dst, dstLen)) return true;
#ifdef _WIN32
    return winRtlDecompress(4u /* COMPRESSION_FORMAT_XPRESS_HUFF */, src, srcLen, dst, dstLen);
#else
    return false;
#endif
}

// Pure C++ WIM/WOF CompactOS LZX-32K chunk decompressor (32 KiB window, 30 pos slots).
bool lzx32kDecompress(const uint8_t* src, size_t srcLen,
                      uint8_t* dst, size_t dstLen) {
    if (!src || !dst || dstLen == 0 || dstLen > 32768u || srcLen == 0) return false;

    // 16-bit LE MSB-first bitstream reader matching WIM/WOF LZX specification.
    struct BitReader {
        const uint8_t* data;
        size_t len;
        size_t pos = 0;
        uint32_t buf = 0;
        int avail = 0;

        void ensure(int need) {
            while (avail < need && pos + 2 <= len) {
                const uint32_t w = rdLe16(data + pos);
                pos += 2;
                buf |= w << (16 - avail);
                avail += 16;
            }
            if (avail < need && pos < len) {
                const uint32_t b = data[pos++];
                buf |= b << (24 - avail);
                avail += 8;
            }
        }
        bool readBits(int n, uint32_t& out) {
            if (n == 0) { out = 0; return true; }
            if (n > 16) return false;
            ensure(n);
            if (avail < n) return false;
            out = buf >> (32 - n);
            buf <<= n;
            avail -= n;
            return true;
        }
        uint32_t peek(int n) {
            ensure(n);
            return buf >> (32 - n);
        }
        bool skip(int n) {
            if (avail < n) return false;
            buf <<= n;
            avail -= n;
            return true;
        }
        bool alignToWordForUncompressed() {
            // Uncompressed LZX block aligns to next 16-bit word boundary.
            // If exact boundary with 0 bits buffered, consume 16 zero-pad bits if needed?
            // Per MS-PATCH/wimlib: skip (avail & 15) if non-zero; else skip 16 if avail >= 16.
            const int rem = avail & 15;
            if (rem > 0) {
                buf <<= rem;
                avail -= rem;
            }
            // Rewind any whole buffered 16-bit words back to byte cursor so raw bytes follow immediately.
            while (avail >= 16 && pos >= 2) {
                pos -= 2;
                avail -= 16;
            }
            buf = 0;
            avail = 0;
            return true;
        }
    };

    struct HuffTable {
        enum { kMaxBits = 16 };
        uint32_t count[kMaxBits + 1]{};
        uint32_t firstCode[kMaxBits + 1]{};
        uint32_t firstSym[kMaxBits + 1]{};
        std::vector<uint16_t> sortedSyms;
        bool valid = false;

        bool build(const uint8_t* lens, size_t numSyms) {
            std::memset(count, 0, sizeof(count));
            size_t totalUsed = 0;
            for (size_t i = 0; i < numSyms; ++i) {
                if (lens[i] > kMaxBits) return false;
                if (lens[i] > 0) { ++count[lens[i]]; ++totalUsed; }
            }
            if (totalUsed == 0) {
                valid = false;
                return true; // allowed for unused tree
            }
            uint32_t code = 0;
            uint32_t symOff = 0;
            uint32_t kraft = 0;
            for (int b = 1; b <= kMaxBits; ++b) {
                code = (code + count[b - 1]) << 1;
                firstCode[b] = code;
                firstSym[b] = symOff;
                symOff += count[b];
                kraft += count[b] << (kMaxBits - b);
            }
            if (kraft > (1u << kMaxBits)) return false;
            sortedSyms.assign(totalUsed, 0);
            uint32_t curOff[kMaxBits + 1]{};
            for (int b = 1; b <= kMaxBits; ++b) curOff[b] = firstSym[b];
            for (size_t i = 0; i < numSyms; ++i) {
                if (lens[i] > 0) sortedSyms[curOff[lens[i]]++] = static_cast<uint16_t>(i);
            }
            valid = true;
            return true;
        }

        bool decode(BitReader& br, uint16_t& symOut) const {
            if (!valid) return false;
            br.ensure(kMaxBits);
            uint32_t code = 0;
            for (int b = 1; b <= kMaxBits; ++b) {
                uint32_t bit = 0;
                if (!br.readBits(1, bit)) return false;
                code = (code << 1) | bit;
                if (count[b] > 0 && code >= firstCode[b] && code - firstCode[b] < count[b]) {
                    symOut = sortedSyms[firstSym[b] + (code - firstCode[b])];
                    return true;
                }
            }
            return false;
        }
    };

    auto readLengthRange = [](BitReader& br, uint8_t* lens, size_t first, size_t last) -> bool {
        uint8_t preLens[20]{};
        for (int i = 0; i < 20; ++i) {
            uint32_t v = 0;
            if (!br.readBits(4, v)) return false;
            preLens[i] = static_cast<uint8_t>(v);
        }
        HuffTable pre;
        if (!pre.build(preLens, 20) || !pre.valid) return false;

        size_t i = first;
        while (i < last) {
            uint16_t sym = 0;
            if (!pre.decode(br, sym)) return false;
            if (sym == 17u) {
                uint32_t extra = 0;
                if (!br.readBits(4, extra)) return false;
                const size_t run = 4u + extra;
                if (i + run > last) return false;
                for (size_t k = 0; k < run; ++k) lens[i++] = 0;
            } else if (sym == 18u) {
                uint32_t extra = 0;
                if (!br.readBits(5, extra)) return false;
                const size_t run = 20u + extra;
                if (i + run > last) return false;
                for (size_t k = 0; k < run; ++k) lens[i++] = 0;
            } else if (sym == 19u) {
                uint32_t extra = 0;
                if (!br.readBits(1, extra)) return false;
                const size_t run = 4u + extra;
                if (i + run > last) return false;
                uint16_t valSym = 0;
                if (!pre.decode(br, valSym) || valSym > 16u) return false;
                const uint8_t newLen = static_cast<uint8_t>((lens[i] + 17u - valSym) % 17u);
                for (size_t k = 0; k < run; ++k) lens[i++] = newLen;
            } else if (sym <= 16u) {
                lens[i] = static_cast<uint8_t>((lens[i] + 17u - sym) % 17u);
                ++i;
            } else {
                return false;
            }
        }
        return true;
    };

    // LZX position slot base & extra-bits tables for 32 KiB window (30 slots).
    constexpr size_t kPosSlots = 30;
    constexpr size_t kMainSyms = 256 + kPosSlots * 8; // 496
    constexpr size_t kLenSyms = 249;
    uint32_t posBase[kPosSlots]{};
    uint8_t posExtra[kPosSlots]{};
    {
        uint32_t base = 0;
        for (size_t s = 0; s < kPosSlots; ++s) {
            posExtra[s] = (s < 4) ? 0u : static_cast<uint8_t>((s / 2) - 1);
            posBase[s] = base;
            base += (1u << posExtra[s]);
        }
    }

    BitReader br{src, srcLen};
    uint8_t mainLens[kMainSyms]{};
    uint8_t lenLens[kLenSyms]{};
    uint32_t R0 = 1, R1 = 1, R2 = 1;
    size_t outPos = 0;

    while (outPos < dstLen) {
        uint32_t blockType = 0;
        if (!br.readBits(3, blockType)) return false;
        if (blockType < 1u || blockType > 3u) return false;

        // WIM/WOF LZX block length: 1-bit default (32768) or 0 + 16-bit explicit size.
        uint32_t defaultSz = 0;
        if (!br.readBits(1, defaultSz)) return false;
        uint32_t blockRem = 32768u;
        if (!defaultSz) {
            if (!br.readBits(16, blockRem)) return false;
        }
        if (blockRem == 0) return false;

        if (blockType == 3u) {
            // Uncompressed block: 16-bit align, then R0, R1, R2 (LE32), then raw bytes (+1 pad if odd).
            br.alignToWordForUncompressed();
            if (br.pos + 12u > br.len) return false;
            R0 = rdLe32(br.data + br.pos);
            R1 = rdLe32(br.data + br.pos + 4);
            R2 = rdLe32(br.data + br.pos + 8);
            br.pos += 12u;
            if (R0 == 0 || R1 == 0 || R2 == 0) return false;
            if (br.pos + blockRem > br.len) return false;
            const size_t copyLen = std::min<size_t>(blockRem, dstLen - outPos);
            std::memcpy(dst + outPos, br.data + br.pos, copyLen);
            outPos += copyLen;
            br.pos += blockRem;
            if ((blockRem & 1u) != 0 && br.pos < br.len) ++br.pos;
            continue;
        }

        HuffTable alignedTable;
        if (blockType == 2u) {
            uint8_t alignedLens[8]{};
            for (int i = 0; i < 8; ++i) {
                uint32_t v = 0;
                if (!br.readBits(3, v)) return false;
                alignedLens[i] = static_cast<uint8_t>(v);
            }
            if (!alignedTable.build(alignedLens, 8) || !alignedTable.valid) return false;
        }

        if (!readLengthRange(br, mainLens, 0, 256)) return false;
        if (!readLengthRange(br, mainLens, 256, kMainSyms)) return false;
        if (!readLengthRange(br, lenLens, 0, kLenSyms)) return false;

        HuffTable mainTable, lenTable;
        if (!mainTable.build(mainLens, kMainSyms) || !mainTable.valid) return false;
        if (!lenTable.build(lenLens, kLenSyms)) return false;

        while (blockRem > 0 && outPos < dstLen) {
            uint16_t sym = 0;
            if (!mainTable.decode(br, sym)) return false;
            if (sym < 256u) {
                dst[outPos++] = static_cast<uint8_t>(sym);
                --blockRem;
            } else {
                const uint32_t matchSym = sym - 256u;
                const uint32_t posSlot = matchSym >> 3;
                uint32_t matchLen = matchSym & 7u;
                if (posSlot >= kPosSlots) return false;
                if (matchLen == 7u) {
                    uint16_t extraLen = 0;
                    if (!lenTable.decode(br, extraLen)) return false;
                    matchLen = 7u + extraLen;
                }
                matchLen += 2u;

                uint32_t matchOff = 0;
                if (posSlot == 0u) {
                    matchOff = R0;
                } else if (posSlot == 1u) {
                    matchOff = R1;
                    R1 = R0;
                    R0 = matchOff;
                } else if (posSlot == 2u) {
                    matchOff = R2;
                    R2 = R0;
                    R0 = matchOff;
                } else {
                    const uint8_t eb = posExtra[posSlot];
                    uint32_t formatted = posBase[posSlot];
                    if (blockType == 2u && eb >= 3u) {
                        uint32_t hiBits = 0;
                        if (!br.readBits(eb - 3u, hiBits)) return false;
                        uint16_t loBits = 0;
                        if (!alignedTable.decode(br, loBits)) return false;
                        formatted += (hiBits << 3) | static_cast<uint32_t>(loBits);
                    } else if (eb > 0u) {
                        uint32_t extra = 0;
                        if (!br.readBits(eb, extra)) return false;
                        formatted += extra;
                    }
                    if (formatted < 3u) return false;
                    matchOff = formatted - 2u;
                    R2 = R1;
                    R1 = R0;
                    R0 = matchOff;
                }

                if (matchOff == 0 || matchOff > outPos) return false;
                if (matchLen > blockRem || outPos + matchLen > dstLen) return false;
                for (uint32_t k = 0; k < matchLen; ++k) {
                    dst[outPos] = dst[outPos - matchOff];
                    ++outPos;
                }
                blockRem -= matchLen;
            }
        }
    }
    return outPos == dstLen;
}

bool decompressWofStream(const uint8_t* wofData, size_t wofLen,
                         uint64_t uncompressedSize, WofAlgorithm alg,
                         std::vector<uint8_t>& out) {
    out.clear();
    const uint32_t chunkSz = wofChunkSize(alg);
    if (!wofData || chunkSz == 0 || uncompressedSize == 0 || uncompressedSize > (64ull << 30)) {
        return false;
    }

    const uint64_t numChunks = (uncompressedSize + chunkSz - 1ull) / chunkSz;
    const bool wideOffsets = (uncompressedSize >= (4ull << 30));
    const size_t entryBytes = wideOffsets ? 8u : 4u;
    const uint64_t tableEntries = numChunks > 0 ? (numChunks - 1ull) : 0ull;
    if (tableEntries > UINT64_MAX / entryBytes) return false;
    const uint64_t tableBytes = tableEntries * entryBytes;
    if (tableBytes > wofLen) return false;

    std::vector<uint64_t> chunkEnds(static_cast<size_t>(numChunks), 0);
    for (uint64_t i = 0; i < tableEntries; ++i) {
        const uint8_t* p = wofData + static_cast<size_t>(i * entryBytes);
        chunkEnds[static_cast<size_t>(i)] = wideOffsets ? rdLe64(p) : static_cast<uint64_t>(rdLe32(p));
    }
    chunkEnds[static_cast<size_t>(numChunks - 1)] = wofLen - tableBytes;

    out.resize(static_cast<size_t>(uncompressedSize), 0);
    uint64_t prevEnd = 0;
    for (uint64_t c = 0; c < numChunks; ++c) {
        const uint64_t endOff = chunkEnds[static_cast<size_t>(c)];
        if (endOff < prevEnd || tableBytes + endOff > wofLen) {
            out.clear();
            return false;
        }
        const uint8_t* cSrc = wofData + static_cast<size_t>(tableBytes + prevEnd);
        const size_t cLen = static_cast<size_t>(endOff - prevEnd);
        const uint64_t dstOff = c * chunkSz;
        const size_t wantLen = static_cast<size_t>(std::min<uint64_t>(chunkSz, uncompressedSize - dstOff));
        uint8_t* cDst = out.data() + static_cast<size_t>(dstOff);

        if (cLen == wantLen) {
            // Incompressible chunk stored verbatim by WOF.
            std::memcpy(cDst, cSrc, wantLen);
        } else if (alg == WofAlgorithm::Xpress4K || alg == WofAlgorithm::Xpress8K ||
                   alg == WofAlgorithm::Xpress16K) {
            bool ok = xpressHuffmanDecompress(cSrc, cLen, cDst, wantLen);
#ifdef _WIN32
            if (!ok) ok = winRtlDecompress(4u /* COMPRESSION_FORMAT_XPRESS_HUFF */, cSrc, cLen, cDst, wantLen);
#endif
            if (!ok) {
                out.clear();
                return false;
            }
        } else if (alg == WofAlgorithm::Lzx) {
            if (!lzx32kDecompress(cSrc, cLen, cDst, wantLen)) {
                out.clear();
                return false;
            }
        }
        prevEnd = endOff;
    }
    return true;
}

} // namespace ntfs
} // namespace byteback
