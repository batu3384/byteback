#include "../fuzz/fuzz_parsers_core.h"
#include "fixtures/volume_fixtures.h"
#include "imager/ewf_reader.h"
#include "io/aff4_source.h"

#include <gtest/gtest.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> prefixed(uint8_t selector, std::vector<uint8_t> body) {
    body.insert(body.begin(), selector);
    return body;
}

std::vector<uint8_t> mutateBytes(std::vector<uint8_t> base, std::mt19937& rng) {
    if (base.size() < 2) return base;
    const int flips = static_cast<int>(rng() % 8) + 1;
    for (int i = 0; i < flips; ++i) {
        const size_t pos = 1u + static_cast<size_t>(rng() % (base.size() - 1u));
        base[pos] ^= static_cast<uint8_t>(1u << (rng() & 7u));
    }
    if ((rng() & 3u) == 0 && base.size() > 64) {
        base.resize(1u + static_cast<size_t>(rng() % (base.size() - 1u)));
    }
    return base;
}

// Hostile mutation: bit flips, boundary byte overwrites (0x00/0xFF/0x7F/0x80),
// chunk splice, or truncation while keeping the selector byte intact.
std::vector<uint8_t> hostileMutate(std::vector<uint8_t> base, std::mt19937& rng) {
    if (base.size() < 2u) return base;
    const uint32_t mode = rng() % 4u;
    if (mode == 0u) {
        return mutateBytes(std::move(base), rng);
    }
    if (mode == 1u) {
        static constexpr uint8_t kEdges[] = {0x00u, 0x01u, 0x7Fu, 0x80u, 0xFEu, 0xFFu};
        const int edits = static_cast<int>(rng() % 6u) + 1;
        for (int i = 0; i < edits; ++i) {
            const size_t pos = 1u + static_cast<size_t>(rng() % (base.size() - 1u));
            base[pos] = kEdges[rng() % 6u];
        }
        return base;
    }
    if (mode == 2u && base.size() > 32u) {
        const size_t cut = 1u + static_cast<size_t>(rng() % (base.size() - 1u));
        base.resize(cut);
        return base;
    }
    // Insert a small random garbage gap inside the body to stress offset/BGC paths.
    if (base.size() < 65536u) {
        const size_t pos = 1u + static_cast<size_t>(rng() % (base.size() - 1u));
        const size_t gap = static_cast<size_t>(rng() % 64u) + 1u;
        std::vector<uint8_t> noise(gap);
        for (size_t i = 0; i < gap; ++i) noise[i] = static_cast<uint8_t>(rng() & 0xFFu);
        base.insert(base.begin() + static_cast<std::ptrdiff_t>(pos), noise.begin(), noise.end());
    }
    return base;
}

std::vector<uint8_t> randomBlob(uint8_t selector, size_t bodySize, std::mt19937& rng) {
    std::vector<uint8_t> out(1u + bodySize, 0);
    out[0] = selector;
    for (size_t i = 0; i < bodySize; ++i) {
        out[1u + i] = static_cast<uint8_t>(rng() & 0xFFu);
    }
    return out;
}

void putLe16(std::vector<uint8_t>& v, size_t off, uint16_t x) {
    if (off + 2u > v.size()) v.resize(off + 2u, 0);
    v[off] = static_cast<uint8_t>(x & 0xFFu);
    v[off + 1u] = static_cast<uint8_t>((x >> 8) & 0xFFu);
}

void putLe32(std::vector<uint8_t>& v, size_t off, uint32_t x) {
    if (off + 4u > v.size()) v.resize(off + 4u, 0);
    v[off] = static_cast<uint8_t>(x & 0xFFu);
    v[off + 1u] = static_cast<uint8_t>((x >> 8) & 0xFFu);
    v[off + 2u] = static_cast<uint8_t>((x >> 16) & 0xFFu);
    v[off + 3u] = static_cast<uint8_t>((x >> 24) & 0xFFu);
}

void putLe64(std::vector<uint8_t>& v, size_t off, uint64_t x) {
    if (off + 8u > v.size()) v.resize(off + 8u, 0);
    for (size_t i = 0; i < 8u; ++i) {
        v[off + i] = static_cast<uint8_t>((x >> (8u * i)) & 0xFFu);
    }
}

void putBe16(std::vector<uint8_t>& v, size_t off, uint16_t x) {
    if (off + 2u > v.size()) v.resize(off + 2u, 0);
    v[off] = static_cast<uint8_t>((x >> 8) & 0xFFu);
    v[off + 1u] = static_cast<uint8_t>(x & 0xFFu);
}

void putBe32(std::vector<uint8_t>& v, size_t off, uint32_t x) {
    if (off + 4u > v.size()) v.resize(off + 4u, 0);
    v[off] = static_cast<uint8_t>((x >> 24) & 0xFFu);
    v[off + 1u] = static_cast<uint8_t>((x >> 16) & 0xFFu);
    v[off + 2u] = static_cast<uint8_t>((x >> 8) & 0xFFu);
    v[off + 3u] = static_cast<uint8_t>(x & 0xFFu);
}

void putBe64(std::vector<uint8_t>& v, size_t off, uint64_t x) {
    if (off + 8u > v.size()) v.resize(off + 8u, 0);
    for (size_t i = 0; i < 8u; ++i) {
        v[off + i] = static_cast<uint8_t>((x >> (56u - 8u * i)) & 0xFFu);
    }
}

void putBytes(std::vector<uint8_t>& v, size_t off, const void* src, size_t n) {
    if (off + n > v.size()) v.resize(off + n, 0);
    std::memcpy(v.data() + off, src, n);
}

// --- Magic-anchored seed builders for FS & Volume Managers ---

std::vector<uint8_t> buildGptSeed() {
    std::vector<uint8_t> img(16384u, 0);
    img[510] = 0x55u;
    img[511] = 0xAAu;
    img[446 + 4] = 0xEEu; // protective MBR
    putBytes(img, 512u, "EFI PART", 8u);
    putLe32(img, 512u + 8u, 0x00010000u);
    putLe32(img, 512u + 12u, 92u);
    putLe64(img, 512u + 72u, 2u);
    putLe32(img, 512u + 80u, 4u);
    putLe32(img, 512u + 84u, 128u);
    return img;
}

std::vector<uint8_t> buildLfsRestartSeed() {
    std::vector<uint8_t> img(8192u, 0);
    putBytes(img, 0u, "RSTR", 4u);
    putLe16(img, 4u, 0x30u);
    putLe16(img, 6u, 9u);
    putLe32(img, 24u, 4096u);
    putLe32(img, 28u, 4096u);
    putLe16(img, 32u, 0x30u);
    putLe16(img, 34u, 1u);
    putLe16(img, 36u, 1u);
    return img;
}

std::vector<uint8_t> buildXfsSeed() {
    std::vector<uint8_t> img(32768u, 0);
    putBytes(img, 0u, "XFSB", 4u);
    putBe32(img, 4u, 4096u);   // sb_blocksize
    putBe64(img, 8u, 8u);      // sb_dblocks
    putBe32(img, 84u, 8u);     // sb_agblocks
    putBe32(img, 88u, 1u);     // sb_agcount
    putBe16(img, 100u, 0xB4A5u); // v5 versionnum
    putBe16(img, 102u, 512u);  // sb_sectsize
    putBe16(img, 104u, 512u);  // sb_inodesize
    putBe16(img, 106u, 8u);    // sb_inopblock
    putBytes(img, 108u, "FUZZXFS", 7u);
    img[120] = 12u; // blocklog
    img[121] = 9u;  // sectlog
    img[122] = 9u;  // inodelog
    img[123] = 3u;  // inopblog
    img[124] = 3u;  // agblklog
    putBe64(img, 56u, 64u);    // sb_rootino
    return img;
}

std::vector<uint8_t> buildBtrfsSeed() {
    std::vector<uint8_t> img(81920u, 0);
    const size_t sb = 0x10000u;
    putBytes(img, sb + 0x40u, "_BHRfS_M", 8u);
    putLe32(img, sb + 0x90u, 4096u); // sectorsize
    putLe32(img, sb + 0x94u, 4096u); // nodesize
    putLe32(img, sb + 0x98u, 4096u); // leafsize
    putLe32(img, sb + 0x9Cu, 4096u); // stripesize
    putLe32(img, sb + 0xA0u, 64u);   // sys_chunk_array_size
    return img;
}

std::vector<uint8_t> buildApfsSeed() {
    std::vector<uint8_t> img(32768u, 0);
    putBytes(img, 32u, "NXSB", 4u);
    putLe32(img, 36u, 4096u); // nx_block_size
    putLe64(img, 40u, 8u);    // nx_block_count
    putBytes(img, 4096u + 32u, "APSB", 4u);
    putLe64(img, 4096u + 264u, 0x08u); // APFS_FS_ONEKEY
    return img;
}

std::vector<uint8_t> buildHfsPlusSeed() {
    std::vector<uint8_t> img(16384u, 0);
    putBytes(img, 1024u, "H+", 2u);
    putBe16(img, 1024u + 2u, 4u);
    putBe32(img, 1024u + 40u, 4096u); // blockSize
    putBe32(img, 1024u + 44u, 4u);    // totalBlocks
    return img;
}

std::vector<uint8_t> buildRefsSeed() {
    std::vector<uint8_t> img(131072u, 0);
    putBytes(img, 3u, "ReFS", 4u);
    putLe32(img, 32u, 512u); // bytesPerSector
    putLe32(img, 36u, 8u);   // sectorsPerCluster
    putBytes(img, 30u * 4096u, "SUPB", 4u);
    return img;
}

std::vector<uint8_t> buildZfsSeed() {
    std::vector<uint8_t> img(140u * 1024u, 0);
    // XDR nvlist header at label + 16 KiB
    putBe32(img, 16384u, 0x00000001u);
    putBe32(img, 16384u + 4u, 0x00000000u);
    // Uberblock slot 0 at label + 128 KiB
    const size_t ub = 128u * 1024u;
    putLe64(img, ub, 0x00BAB10Cull);
    putLe64(img, ub + 8u, 5000ull);
    putLe64(img, ub + 16u, 42ull);
    return img;
}

std::vector<uint8_t> buildF2fsSeed() {
    std::vector<uint8_t> img(32768u, 0);
    putLe32(img, 1024u, 0xF2F52010u);
    putLe16(img, 1024u + 4u, 1u);
    putLe16(img, 1024u + 6u, 16u);
    putLe32(img, 1024u + 8u, 9u);  // log_sectorsize
    putLe32(img, 1024u + 12u, 3u); // log_sectors_per_block
    putLe32(img, 1024u + 16u, 9u); // log_blocks_per_seg
    putLe32(img, 1024u + 44u, 1u); // segment_count_nat
    putLe32(img, 1024u + 60u, 2u); // cp_blkaddr
    putLe32(img, 1024u + 68u, 3u); // nat_blkaddr
    putLe32(img, 1024u + 76u, 4u); // main_blkaddr
    putLe32(img, 1024u + 80u, 3u); // root_ino
    return img;
}

std::vector<uint8_t> buildVmfsSeed() {
    std::vector<uint8_t> img(131072u, 0);
    putLe32(img, 0u, 0xC001D00Du);
    putLe32(img, 4096u, 0x2FABF15Eu);
    return img;
}

std::vector<uint8_t> buildUfsSeed(bool ufs2) {
    std::vector<uint8_t> img(ufs2 ? 73728u : 16384u, 0);
    const size_t sb = ufs2 ? 65536u : 8192u;
    putLe32(img, sb + 0x55Cu, ufs2 ? 0x19540119u : 0x00011954u);
    putLe32(img, sb + 48u, 8192u); // fs_bsize
    putLe32(img, sb + 52u, 1024u); // fs_fsize
    putLe32(img, sb + 56u, 8u);    // fs_frag
    putLe32(img, sb + 44u, 1u);    // fs_ncg
    putLe32(img, sb + 184u, 64u);  // fs_ipg
    putLe32(img, sb + 188u, 64u);  // fs_fpg
    return img;
}

std::vector<uint8_t> buildIso9660Seed() {
    std::vector<uint8_t> img(40960u, 0);
    const size_t pvd = 16u * 2048u;
    img[pvd] = 0x01u;
    putBytes(img, pvd + 1u, "CD001", 5u);
    img[pvd + 6u] = 0x01u;
    putLe16(img, pvd + 128u, 2048u);
    putBe16(img, pvd + 130u, 2048u);
    img[pvd + 156u] = 34u;
    return img;
}

std::vector<uint8_t> buildUdfSeed() {
    std::vector<uint8_t> img(40960u, 0);
    putBytes(img, 16u * 2048u + 1u, "BEA01", 5u);
    putBytes(img, 17u * 2048u + 1u, "NSR03", 5u);
    putBytes(img, 18u * 2048u + 1u, "TEA01", 5u);
    return img;
}

std::vector<uint8_t> buildVolumeManagerSeed(uint8_t variant) {
    std::vector<uint8_t> img(8192u, 0);
    switch (variant % 5u) {
        case 0:
            putBytes(img, 0u, "LABELONE", 8u);
            putBytes(img, 512u, "LABELONE", 8u);
            putLe64(img, 512u + 8u, 1u);
            putBytes(img, 512u + 24u, "LVM2 001", 8u);
            break;
        case 1:
            putBytes(img, 0u, "PRIVHEAD", 8u);
            putBe16(img, 12u, 2u);
            putBe16(img, 14u, 12u);
            break;
        case 2:
            putBytes(img, 0u, "SPACEDB ", 8u);
            putBe16(img, 16u, 3u);
            putBytes(img, 512u, "SJRN", 4u);
            break;
        case 3:
            putLe32(img, 0u, 0xA92B4EFCu);
            putLe32(img, 4096u, 0xA92B4EFCu);
            break;
        default:
            putBytes(img, 0u, "Intel Raid ISM Cfg Sig. ", 24u);
            putBe32(img, 512u, 0xDE11DE11u);
            break;
    }
    return img;
}

// --- Magic-anchored seeds for Containers, Carvers, Extended/Pro, Repair, BGC ---

std::vector<uint8_t> buildBifragmentedJpegSeed() {
    auto jpg = byteback::testfix::minimalValidJpeg(0x42u, 1024u);
    // Inject a 512-byte non-stuffed 0xFF garbage gap mid-scan.
    std::vector<uint8_t> gap(512u, 0xFFu);
    gap[1] = 0xAAu;
    jpg.insert(jpg.begin() + 256, gap.begin(), gap.end());
    return jpg;
}

std::vector<uint8_t> buildClassicXrefPdfSeed() {
    const char* doc =
        "%PDF-1.4\n"
        "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        "2 0 obj\n<< /Type /Pages /Count 0 >>\nendobj\n"
        "xref\n0 3\n"
        "0000000000 65535 f \n"
        "0000000009 00000 n \n"
        "0000000058 00000 n \n"
        "trailer\n<< /Size 3 /Root 1 0 R >>\n"
        "startxref\n103\n%%EOF\n";
    return std::vector<uint8_t>(doc, doc + std::strlen(doc));
}

std::vector<uint8_t> buildExtendedFormatSeed(uint8_t kind) {
    std::vector<uint8_t> b;
    switch (kind % 10u) {
        case 0: // KDBX 4
            b.resize(128u, 0);
            putLe32(b, 0u, 0x9AA2D903u);
            putLe32(b, 4u, 0xB54BFB67u);
            putLe16(b, 8u, 0u);
            putLe16(b, 10u, 4u);
            break;
        case 1: { // ASAR pickle
            const std::string json = "{\"files\":{\"a.txt\":{\"size\":4,\"offset\":\"0\"}}}";
            b.resize(16u + json.size() + 4u, 0);
            putLe32(b, 0u, 4u);
            putLe32(b, 4u, static_cast<uint32_t>(json.size() + 8u));
            putLe32(b, 8u, static_cast<uint32_t>(json.size() + 4u));
            putLe32(b, 12u, static_cast<uint32_t>(json.size()));
            putBytes(b, 16u, json.data(), json.size());
            break;
        }
        case 2: // Avro
            b.resize(96u, 0);
            putBytes(b, 0u, "Obj\x01", 4u);
            break;
        case 3: // GGUF v3
            b.resize(128u, 0);
            putBytes(b, 0u, "GGUF", 4u);
            putLe32(b, 4u, 3u);
            putLe64(b, 8u, 1u);
            putLe64(b, 16u, 0u);
            break;
        case 4: { // Safetensors
            const std::string hdr = "{\"t\":{\"dtype\":\"F32\",\"shape\":[2],\"data_offsets\":[0,8]}}";
            b.resize(8u + hdr.size() + 8u, 0);
            putLe64(b, 0u, hdr.size());
            putBytes(b, 8u, hdr.data(), hdr.size());
            break;
        }
        case 5: { // RTF
            const char* rtf = "{\\rtf1\\ansi{\\fonttbl\\f0 Helvetica;}\\bin4 ABCD Hello}";
            b.assign(rtf, rtf + std::strlen(rtf));
            break;
        }
        case 6: // MPEG-TS (6 packets)
            b.resize(188u * 6u, 0);
            for (size_t i = 0; i < 6u; ++i) b[i * 188u] = 0x47u;
            break;
        case 7: { // 7-Zip
            static constexpr uint8_t k7z[] = {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04};
            b.resize(64u, 0);
            putBytes(b, 0u, k7z, sizeof(k7z));
            break;
        }
        case 8: // TIFF LE
            b.resize(128u, 0);
            putBytes(b, 0u, "II", 2u);
            putLe16(b, 2u, 42u);
            putLe32(b, 4u, 8u);
            putLe16(b, 8u, 2u);
            putLe16(b, 10u, 273u); // StripOffsets
            putLe16(b, 12u, 4u);
            putLe32(b, 14u, 1u);
            putLe32(b, 18u, 64u);
            putLe16(b, 22u, 279u); // StripByteCounts
            putLe16(b, 24u, 4u);
            putLe32(b, 26u, 1u);
            putLe32(b, 30u, 32u);
            break;
        default: // EWF-E01 header
            b.resize(256u, 0);
            static constexpr uint8_t kEvf[] = {'E', 'V', 'F', 0x09, 0x0D, 0x0A, 0xFF, 0x00};
            putBytes(b, 0u, kEvf, sizeof(kEvf));
            putLe16(b, 9u, 1u);
            putBytes(b, 13u, "header", 6u);
            break;
    }
    return b;
}

// --- Magic-anchored seeds for ACR 2.0 & Video Codecs ---

std::vector<uint8_t> buildUnfinalizedMp4Seed(bool wide64) {
    std::vector<uint8_t> b;
    // ftyp box (20 bytes)
    putBe32(b, 0u, 20u);
    putBytes(b, 4u, "ftyp", 4u);
    putBytes(b, 8u, "mp42", 4u);
    putBe32(b, 12u, 0u);
    putBytes(b, 16u, "isom", 4u);
    if (!wide64) {
        putBe32(b, 20u, 0u); // atomSize == 0 (unfinalized)
        putBytes(b, 24u, "mdat", 4u);
    } else {
        putBe32(b, 20u, 1u); // 64-bit largesize == 0 (unfinalized)
        putBytes(b, 24u, "mdat", 4u);
        putBe64(b, 28u, 0u);
    }
    // Length-prefixed H.264 SPS + PPS + IDR NALs inside mdat
    const size_t base = b.size();
    static constexpr uint8_t kSps[] = {0x67, 0x42, 0xC0, 0x1E, 0xD9, 0x00, 0xA0, 0x47, 0xFE, 0x88};
    static constexpr uint8_t kPps[] = {0x68, 0xCE, 0x3C, 0x80};
    static constexpr uint8_t kIdr[] = {0x65, 0x88, 0x84, 0x21, 0xA0, 0x00, 0x11, 0x22, 0x33, 0x44};
    putBe32(b, base, sizeof(kSps));
    putBytes(b, base + 4u, kSps, sizeof(kSps));
    const size_t ppsOff = b.size();
    putBe32(b, ppsOff, sizeof(kPps));
    putBytes(b, ppsOff + 4u, kPps, sizeof(kPps));
    const size_t idrOff = b.size();
    putBe32(b, idrOff, sizeof(kIdr));
    putBytes(b, idrOff + 4u, kIdr, sizeof(kIdr));
    return b;
}

std::vector<uint8_t> buildAv1ObuSeed() {
    // OBU_TEMPORAL_DELIMITER (type=2, has_size=1, size=0) +
    // OBU_SEQUENCE_HEADER (type=1, has_size=1, size=4) +
    // OBU_FRAME (type=6, has_size=1, size=8, keyframe=0x00)
    return {
        0x12u, 0x00u,
        0x0Au, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u,
        0x32u, 0x08u, 0x00u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u,
    };
}

std::vector<uint8_t> buildHevcAndInsta360Seed() {
    std::vector<uint8_t> b;
    static constexpr uint8_t kVps[] = {0x40, 0x01, 0x0C, 0x01, 0xFF, 0xFF, 0x01, 0x60};
    static constexpr uint8_t kSps[] = {
        0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03,
        0x00, 0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
        0x00, 0x5D, 0xA0, 0x02, 0x80, 0x80, 0x2D, 0x16,
    };
    static constexpr uint8_t kPps[] = {0x44, 0x01, 0xC1, 0x72, 0xB4, 0x62, 0x40};
    static constexpr uint8_t kIdr[] = {0x26, 0x01, 0xAF, 0x08, 0x44, 0x55, 0x66, 0x77};
    auto pushNal = [&](const uint8_t* p, size_t n) {
        const size_t o = b.size();
        putBe32(b, o, static_cast<uint32_t>(n));
        putBytes(b, o + 4u, p, n);
    };
    pushNal(kVps, sizeof(kVps));
    pushNal(kSps, sizeof(kSps));
    pushNal(kPps, sizeof(kPps));
    pushNal(kIdr, sizeof(kIdr));
    // Insta360 trailing gyro UUID
    static constexpr uint8_t kInstaUuid[16] = {
        0x8D, 0xB4, 0x2D, 0x69, 0x4C, 0xCC, 0x41, 0x87,
        0x90, 0xED, 0xFF, 0x43, 0x9F, 0xE0, 0x26, 0xBF,
    };
    const size_t uOff = b.size();
    putBytes(b, uOff, kInstaUuid, sizeof(kInstaUuid));
    return b;
}

// --- Magic-anchored seeds for Crypto & Forensics ---

std::vector<uint8_t> buildBitLockerFveSeed() {
    std::vector<uint8_t> img(4096u, 0);
    putBytes(img, 3u, "-FVE-FS-", 8u);
    putLe64(img, 0xB0u, 512u);
    putBytes(img, 512u, "-FVE-FS-", 8u);
    putLe32(img, 512u + 64u + 0x24u, 0x8005u); // AES-256-XTS
    return img;
}

std::vector<uint8_t> buildLuksSeed(uint16_t version) {
    std::vector<uint8_t> img(4096u, 0);
    static constexpr uint8_t kMagic[6] = {'L', 'U', 'K', 'S', 0xBA, 0xBE};
    putBytes(img, 0u, kMagic, 6u);
    putBe16(img, 6u, version);
    if (version == 2u) {
        putBe64(img, 8u, 16384u);
        const char* json = "{\"keyslots\":{},\"segments\":{}}";
        putBytes(img, 4096u - 64u, json, std::strlen(json));
    }
    return img;
}

std::vector<uint8_t> buildWdBridgeSeed(byteback::wd_bridge::Chip chip) {
    std::vector<uint8_t> img(4096u, 0);
    const uint8_t salt[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    const uint8_t dek[32] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
        0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89,
        0x9A, 0xAB, 0xBC, 0xCD, 0xDE, 0xEF, 0xF0, 0x02,
    };
    uint8_t sec[512]{};
    // iterations = 1 keeps seed generation instantaneous while preserving real CRC32/format.
    (void)byteback::wd_bridge::buildWdKeyblock(chip, "", salt, 1u, dek, sizeof(dek), sec);
    std::memcpy(img.data() + img.size() - 512u, sec, sizeof(sec));
    return img;
}

std::vector<uint8_t> buildEcryptFsHeaderSeed() {
    std::vector<uint8_t> hdr(4096u, 0);
    putBe64(hdr, 0u, 1024u);
    putBe32(hdr, 8u, 0x3C81B7F5u);
    putBe32(hdr, 12u, 0x00000000u); // (m1 ^ m2) == 0x3C81B7F5
    putBe32(hdr, 16u, 0x03000002u); // v3 | ECRYPTFS_ENCRYPTED
    putBe32(hdr, 20u, 4096u);       // extent_size
    putBe16(hdr, 24u, 1u);          // num_header_extents
    hdr[26] = byteback::ecryptfs::kTag3Packet;
    hdr[27] = 13u;
    hdr[28] = 4u;                                  // RFC2440 v4
    hdr[29] = byteback::ecryptfs::kCipherAes128;   // AES-128
    hdr[30] = 3u;                                  // iterated+salted S2K
    hdr[31] = 10u;                                 // SHA-512
    return hdr;
}

std::vector<uint8_t> buildAppleTypedstreamSeed() {
    std::vector<uint8_t> b = {0x04u, 0x0Bu};
    static constexpr char kHead[] =
        "streamtyped\x81\xE8\x03\x84\x01@\x84\x84\x84\x12NSAttributedString\x00"
        "\x84\x84\x08NSObject\x00\x85\x92\x84\x84\x84\x08NSString\x01\x94\x84\x01+";
    b.insert(b.end(), kHead, kHead + (sizeof(kHead) - 1u));
    static constexpr char kMsg[] = "Hello World";
    b.push_back(static_cast<uint8_t>(sizeof(kMsg) - 1u));
    b.insert(b.end(), kMsg, kMsg + (sizeof(kMsg) - 1u));
    return b;
}

std::vector<uint8_t> buildSqliteWalSeed() {
    std::vector<uint8_t> wal(4128u, 0);
    putBe32(wal, 0u, 0x377F0682u); // SQLite WAL magic
    putBe32(wal, 4u, 3007000u);    // format version
    putBe32(wal, 8u, 4096u);       // page size
    return wal;
}

struct ScopedTempFile {
    std::filesystem::path path;
    explicit ScopedTempFile(const std::string& suffix) {
        static std::atomic<uint64_t> counter{0};
        const uint64_t tick = static_cast<uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        const uint64_t id = counter.fetch_add(1u, std::memory_order_relaxed);
        path = std::filesystem::temp_directory_path() /
               ("bb_fuzz_" + std::to_string(tick) + "_" + std::to_string(id) + suffix);
    }
    ~ScopedTempFile() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
    void write(const std::vector<uint8_t>& bytes) const {
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        if (!bytes.empty()) {
            f.write(reinterpret_cast<const char*>(bytes.data()),
                    static_cast<std::streamsize>(bytes.size()));
        }
    }
};

} // namespace

// ---- Preserved baseline tests ----

TEST(ParserFuzz, MutatedFsSeedsNeverCrashOrThrow) {
    const auto fat = byteback::testfix::buildFat16Volume();
    std::vector<std::vector<uint8_t>> seeds = {
        prefixed(0, byteback::testfix::buildMbrDiskWithFatPartition(fat)),
        prefixed(1, byteback::testfix::buildNtfsDeletedResidentVolume()),
        prefixed(2, fat),
        prefixed(2, byteback::testfix::buildExFatUnallocatedVolume()),
        prefixed(3, byteback::testfix::buildExt4SlackPathVolume()),
    };

    std::mt19937 rng(0x5EED1234u);
    for (int i = 0; i < 80; ++i) {
        const auto& seed = seeds[static_cast<size_t>(i) % seeds.size()];
        const auto blob = mutateBytes(seed, rng);
        EXPECT_NO_THROW(byteback::fuzz::runFsParserFuzz(blob.data(), blob.size()));
    }
}

TEST(ParserFuzz, MutatedPreviewAndContainerSeedsNeverCrashOrThrow) {
    std::vector<std::vector<uint8_t>> seeds = {
        prefixed(1, byteback::testfix::buildMinimalValidPng()),
        prefixed(2, byteback::testfix::buildMinimalPdf()),
        prefixed(3, std::vector<uint8_t>{0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p', 'm', 'p', '4', '2'}),
        prefixed(5, byteback::wrapFixedVhd({0x55, 0xAA, 0x01, 0x02})),
        prefixed(5, byteback::wrapVhdx({0x01, 0x02, 0x03}, false)),
    };

    std::mt19937 rng(0xF00DCAFEu);
    for (int i = 0; i < 160; ++i) {
        const auto& seed = seeds[static_cast<size_t>(i) % seeds.size()];
        const auto blob = mutateBytes(seed, rng);
        EXPECT_NO_THROW(byteback::fuzz::runPreviewAndContainerFuzz(blob.data(), blob.size()));
    }
}

// ---- Wave 7 expanded deterministic hostile corpus tests ----

TEST(ParserFuzz, DegenerateAndBoundaryInputsNeverCrashOrThrow) {
    const std::vector<std::vector<uint8_t>> edges = {
        {},
        {0x00u},
        {0xFFu},
        {0x00u, 0x00u},
        {0xFFu, 0xFFu},
        std::vector<uint8_t>(4096u, 0x00u),
        std::vector<uint8_t>(4096u, 0xFFu),
    };

    EXPECT_NO_THROW(byteback::fuzz::fuzzFsParsers(nullptr, 0u));
    EXPECT_NO_THROW(byteback::fuzz::fuzzPreviewAndContainers(nullptr, 0u));
    EXPECT_NO_THROW(byteback::fuzz::fuzzVideoAndBgc(nullptr, 0u));
    EXPECT_NO_THROW(byteback::fuzz::fuzzCryptoAndForensics(nullptr, 0u));

    for (const auto& edge : edges) {
        const uint8_t* ptr = edge.empty() ? nullptr : edge.data();
        EXPECT_NO_THROW(byteback::fuzz::fuzzFsParsers(ptr, edge.size()));
        EXPECT_NO_THROW(byteback::fuzz::fuzzPreviewAndContainers(ptr, edge.size()));
        EXPECT_NO_THROW(byteback::fuzz::fuzzVideoAndBgc(ptr, edge.size()));
        EXPECT_NO_THROW(byteback::fuzz::fuzzCryptoAndForensics(ptr, edge.size()));
    }
}

TEST(ParserFuzz, AllFilesystemAndVolumeParsersHostileCorpusNeverCrashOrThrow) {
    const auto fat = byteback::testfix::buildFat16Volume();
    std::vector<std::vector<uint8_t>> seeds = {
        prefixed(0, byteback::testfix::buildMbrDiskWithFatPartition(fat)),
        prefixed(0, byteback::testfix::buildApmDiskWithFatPartition(fat)),
        prefixed(0, buildGptSeed()),
        prefixed(1, byteback::testfix::buildNtfsDeletedResidentVolume()),
        prefixed(1, byteback::testfix::buildNtfsIndexAllocationVolume()),
        prefixed(1, buildLfsRestartSeed()),
        prefixed(2, fat),
        prefixed(2, byteback::testfix::buildExFatUnallocatedVolume()),
        prefixed(3, byteback::testfix::buildExt4SlackPathVolume()),
        prefixed(3, byteback::testfix::buildExt4JournalReplayVolume()),
        prefixed(4, buildXfsSeed()),
        prefixed(5, buildBtrfsSeed()),
        prefixed(6, buildApfsSeed()),
        prefixed(7, buildHfsPlusSeed()),
        prefixed(8, buildRefsSeed()),
        prefixed(9, buildZfsSeed()),
        prefixed(10, buildF2fsSeed()),
        prefixed(11, buildVmfsSeed()),
        prefixed(12, buildUfsSeed(false)),
        prefixed(12, buildUfsSeed(true)),
        prefixed(13, buildIso9660Seed()),
        prefixed(14, buildUdfSeed()),
        prefixed(15, buildVolumeManagerSeed(0)),
        prefixed(15, buildVolumeManagerSeed(1)),
        prefixed(15, buildVolumeManagerSeed(2)),
        prefixed(15, buildVolumeManagerSeed(3)),
        prefixed(15, buildVolumeManagerSeed(4)),
    };

    std::mt19937 rng(0x2026F501u);
    for (int i = 0; i < 120; ++i) {
        const auto& seed = seeds[static_cast<size_t>(i) % seeds.size()];
        const auto blob = (i < static_cast<int>(seeds.size())) ? seed : hostileMutate(seed, rng);
        EXPECT_NO_THROW(byteback::fuzz::fuzzFsParsers(blob.data(), blob.size()));
    }
    for (int i = 0; i < 32; ++i) {
        const uint8_t sel = static_cast<uint8_t>(i & 15u);
        const size_t sz = 512u + static_cast<size_t>(rng() % 8192u);
        const auto blob = randomBlob(sel, sz, rng);
        EXPECT_NO_THROW(byteback::fuzz::fuzzFsParsers(blob.data(), blob.size()));
    }
}

TEST(ParserFuzz, ExtendedCarversContainersRepairAndBgcHostileCorpusNeverCrashOrThrow) {
    const std::vector<uint8_t> smallPayload(1024u, 0x5Au);
    std::vector<std::vector<uint8_t>> seeds = {
        prefixed(0, byteback::testfix::minimalValidJpeg(0x33u, 600u)),
        prefixed(0, buildBifragmentedJpegSeed()),
        prefixed(1, byteback::testfix::buildMinimalValidPng()),
        prefixed(2, buildClassicXrefPdfSeed()),
        prefixed(2, byteback::testfix::buildMinimalZip()),
        prefixed(3, buildUnfinalizedMp4Seed(false)),
        prefixed(4, byteback::wrapFixedVhd(smallPayload)),
        prefixed(4, byteback::wrapDynamicVhd(smallPayload)),
        prefixed(5, byteback::wrapVhdx(smallPayload, false)),
        prefixed(5, byteback::wrapVmdk(smallPayload, false, false)),
        prefixed(5, byteback::wrapVdi(smallPayload, false)),
        prefixed(6, byteback::wrapQcow2(smallPayload, false, false)),
        prefixed(6, byteback::wrapDmg(smallPayload, 1u, false)),
        prefixed(7, buildExtendedFormatSeed(0)), // kdbx
        prefixed(7, buildExtendedFormatSeed(1)), // asar
        prefixed(7, buildExtendedFormatSeed(2)), // avro
        prefixed(7, buildExtendedFormatSeed(3)), // gguf
        prefixed(7, buildExtendedFormatSeed(4)), // safetensors
        prefixed(4, buildExtendedFormatSeed(5)), // rtf
        prefixed(3, buildExtendedFormatSeed(6)), // mpeg-ts
        prefixed(5, buildExtendedFormatSeed(7)), // 7z
        prefixed(7, buildExtendedFormatSeed(8)), // tiff
        prefixed(5, buildExtendedFormatSeed(9)), // e01
    };

    std::mt19937 rng(0xCA57E202u);
    for (int i = 0; i < 120; ++i) {
        const auto& seed = seeds[static_cast<size_t>(i) % seeds.size()];
        const auto blob = (i < static_cast<int>(seeds.size())) ? seed : hostileMutate(seed, rng);
        EXPECT_NO_THROW(byteback::fuzz::fuzzPreviewAndContainers(blob.data(), blob.size()));
    }
    for (int i = 0; i < 32; ++i) {
        const uint8_t sel = static_cast<uint8_t>(i & 7u);
        const size_t sz = 64u + static_cast<size_t>(rng() % 4096u);
        const auto blob = randomBlob(sel, sz, rng);
        EXPECT_NO_THROW(byteback::fuzz::fuzzPreviewAndContainers(blob.data(), blob.size()));
    }
}

TEST(ParserFuzz, VideoReconstructorAcr2AndBgcHostileCorpusNeverCrashOrThrow) {
    std::vector<uint8_t> proResSeed(128u, 0);
    putBe32(proResSeed, 0u, 128u);
    putBytes(proResSeed, 4u, "icpf", 4u);
    putBe16(proResSeed, 8u, 148u);
    putBytes(proResSeed, 16u, "apcn", 4u);

    std::vector<std::vector<uint8_t>> seeds = {
        prefixed(0, buildUnfinalizedMp4Seed(false)),
        prefixed(1, buildUnfinalizedMp4Seed(true)),
        prefixed(2, buildHevcAndInsta360Seed()),
        prefixed(3, buildAv1ObuSeed()),
        prefixed(0, proResSeed),
        prefixed(0, buildBifragmentedJpegSeed()),
        prefixed(1, byteback::testfix::buildMinimalValidPng()),
        prefixed(2, byteback::testfix::buildMinimalZip()),
        prefixed(3, buildClassicXrefPdfSeed()),
    };

    std::mt19937 rng(0xAC202026u);
    for (int i = 0; i < 90; ++i) {
        const auto& seed = seeds[static_cast<size_t>(i) % seeds.size()];
        const auto blob = (i < static_cast<int>(seeds.size())) ? seed : hostileMutate(seed, rng);
        EXPECT_NO_THROW(byteback::fuzz::fuzzVideoAndBgc(blob.data(), blob.size()));
    }
    for (int i = 0; i < 24; ++i) {
        const size_t sz = 64u + static_cast<size_t>(rng() % 2048u);
        const auto blob = randomBlob(static_cast<uint8_t>(i), sz, rng);
        EXPECT_NO_THROW(byteback::fuzz::fuzzVideoAndBgc(blob.data(), blob.size()));
    }
}

TEST(ParserFuzz, CryptoAndForensicsHostileCorpusNeverCrashOrThrow) {
    byteback::apfs::KekBlob kb{};
    kb.iterations = 1000u;
    kb.wrappedKek.assign(40u, 0xA5u);
    byteback::apfs::VekBlob vb{};
    vb.wrappedVek.assign(40u, 0x5Au);

    std::vector<uint8_t> encDmgSeed(512u, 0);
    putBytes(encDmgSeed, 0u, "encrcdsa", 8u);

    std::vector<uint8_t> peSeed(256u, 0);
    putBytes(peSeed, 0u, "MZ", 2u);
    putLe32(peSeed, 0x3Cu, 0x80u);
    putBytes(peSeed, 0x80u, "PE\0\0", 4u);

    std::vector<uint8_t> elfSeed(128u, 0);
    putBytes(elfSeed, 0u, "\x7F""ELF", 4u);
    elfSeed[4] = 2u;
    elfSeed[5] = 1u;

    std::vector<std::vector<uint8_t>> seeds = {
        prefixed(10, buildBitLockerFveSeed()),
        prefixed(11, buildLuksSeed(1u)),
        prefixed(11, buildLuksSeed(2u)),
        prefixed(0, buildWdBridgeSeed(byteback::wd_bridge::Chip::JMicron538)),
        prefixed(1, buildWdBridgeSeed(byteback::wd_bridge::Chip::Symwave6316)),
        prefixed(2, buildWdBridgeSeed(byteback::wd_bridge::Chip::Initio1607)),
        prefixed(3, buildWdBridgeSeed(byteback::wd_bridge::Chip::Oxford943)),
        prefixed(4, buildEcryptFsHeaderSeed()),
        prefixed(9, byteback::apfs::encodeKekBlob(kb)),
        prefixed(9, byteback::apfs::encodeVekBlob(vb)),
        prefixed(9, buildApfsSeed()),
        prefixed(5, encDmgSeed),
        prefixed(6, buildZfsSeed()),
        prefixed(7, buildAppleTypedstreamSeed()),
        prefixed(8, buildSqliteWalSeed()),
        prefixed(12, peSeed),
        prefixed(13, elfSeed),
    };

    std::mt19937 rng(0xC27970F0u);
    for (int i = 0; i < 110; ++i) {
        const auto& seed = seeds[static_cast<size_t>(i) % seeds.size()];
        const auto blob = (i < static_cast<int>(seeds.size())) ? seed : hostileMutate(seed, rng);
        EXPECT_NO_THROW(byteback::fuzz::fuzzCryptoAndForensics(blob.data(), blob.size()));
    }
    for (int i = 0; i < 24; ++i) {
        const size_t sz = 64u + static_cast<size_t>(rng() % 4096u);
        const auto blob = randomBlob(static_cast<uint8_t>(i), sz, rng);
        EXPECT_NO_THROW(byteback::fuzz::fuzzCryptoAndForensics(blob.data(), blob.size()));
    }
}

TEST(ParserFuzz, TempFileForensicContainersAndSqliteCarveNeverCrashOrThrow) {
    std::mt19937 rng(0xE01AFF40u);
    auto mutateRaw = [&](const std::vector<uint8_t>& seed) {
        auto m = mutateBytes(prefixed(0u, seed), rng);
        if (!m.empty()) m.erase(m.begin());
        return m;
    };

    // 1. EwfReader on mutated EVF/E01 headers.
    {
        const auto e01Seed = buildExtendedFormatSeed(9);
        ScopedTempFile tmp(".E01");
        for (int i = 0; i < 12; ++i) {
            auto blob = (i == 0) ? e01Seed : mutateRaw(e01Seed);
            tmp.write(blob);
            byteback::EwfReader reader;
            std::string err;
            if (reader.open(tmp.path.u8string(), err)) {
                uint8_t buf[512]{};
                (void)reader.read(0u, buf, sizeof(buf), err);
            }
        }
    }

    // 2. AFF4 container probe & opener on mutated ZIP/AFF4 blobs.
    {
        const auto zipSeed = byteback::testfix::buildMinimalZip();
        ScopedTempFile tmp(".aff4");
        for (int i = 0; i < 12; ++i) {
            auto blob = (i == 0) ? zipSeed : mutateRaw(zipSeed);
            tmp.write(blob);
            (void)byteback::aff4::isAff4File(tmp.path.u8string());
            std::string err;
            auto src = byteback::aff4::openAff4ByteSource(tmp.path.u8string(), err);
            if (src) {
                uint8_t buf[512]{};
                const size_t want = static_cast<size_t>(
                    std::min<uint64_t>(sizeof(buf), src->size()));
                (void)src->read(0u, buf, want);
            }
        }
    }

    // 3. SQLite deleted-record carver on mutated SQLite 3 pages.
    {
        std::vector<uint8_t> sqSeed(8192u, 0);
        putBytes(sqSeed, 0u, "SQLite format 3\0", 16u);
        putBe16(sqSeed, 16u, 4096u); // page size
        putBe32(sqSeed, 28u, 2u);    // page count
        putBe32(sqSeed, 56u, 1u);    // UTF-8
        sqSeed[4096u] = 0x0Du;       // leaf table b-tree page
        putBe16(sqSeed, 4096u + 1u, 100u); // first freeblock
        putBe16(sqSeed, 4096u + 5u, 200u); // cell content area
        ScopedTempFile tmp(".sqlite");
        for (int i = 0; i < 12; ++i) {
            auto blob = (i == 0) ? sqSeed : mutateRaw(sqSeed);
            tmp.write(blob);
            EXPECT_NO_THROW((void)byteback::forensic::carveSqliteDeletedRecords(
                tmp.path.u8string(), 32u));
        }
    }
}
