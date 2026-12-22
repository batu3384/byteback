#include "byteback_carver.h"
#include "byteback_api.h"
#include "byteback_io.h"
#include "carver/file_validators.h"
#include "carver/structural_parsers.h"
#include "zlib.h"
#include "crypto/byteback_md5.h"
#include "fixtures/volume_fixtures.h"
#include "recovery/path_util.h"
#include "test_temp_path.h"
#include <gtest/gtest.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

using namespace byteback;

namespace {
std::string md5Of(const uint8_t* p, size_t n) {
    crypto::Md5 m;
    m.update(p, n);
    return m.finalHex();
}
}

TEST(SignatureCarve, ResourceSignaturesRequireAnExplicitDirectory) {
    namespace fs = std::filesystem;
    const auto dir = bytebackTestTemp("bb_signature_resources");
    ASSERT_TRUE(fs::create_directory(dir));
    struct Cleanup {
        fs::path cwd;
        fs::path dir;
        ~Cleanup() {
            CarvingEngine::setResourceSignatureDir("");
            std::error_code ec;
            fs::current_path(cwd, ec);
            fs::remove(dir / "signatures-extended.json", ec);
            fs::remove(dir / "signatures-supplement.json", ec);
            fs::remove(dir, ec);
        }
    } cleanup{fs::current_path(), dir};
    for (const char* file : {"signatures-extended.json", "signatures-supplement.json"}) {
        std::ofstream(dir / file) << R"([{"format":"Resource-only test","extension":".bbtest","category":"Other","header":"a1b2c3d4","footer":"","maxSize":1024}])";
    }
    fs::current_path(dir);
    const auto loadedResources = [] {
        CarvingEngine carver;
        EXPECT_TRUE(carver.loadSignatures(""));
        int found = 0;
        for (const auto& signature : carver.getSignatures()) {
            if (signature.extension == ".bbtest") ++found;
        }
        return found;
    };
    EXPECT_EQ(loadedResources(), 0);
    EXPECT_EQ(bb_set_resource_dir(pathToUtf8(dir).c_str()), 2);
    EXPECT_EQ(bb_set_resource_dir("."), -1);
    EXPECT_EQ(loadedResources(), 2);
}

// P0-6 content dedup (Lane E sweep): contentHash must exist for footer-matched
// carves of EVERY format — not only the bounded-parse probe list — and must
// cover exactly the file bytes: two identical objects at different offsets with
// different trailing junk must hash identically (no post-file padding, no
// intra-sector offset leakage).
TEST(SignatureCarve, ContentHashCoversOnlyFileBytes) {
    const auto png = byteback::testfix::buildMinimalValidPng();
    std::vector<uint8_t> disk(64 * 1024, 0);
    std::memcpy(disk.data() + 4100, png.data(), png.size()); // mid-sector start
    std::memset(disk.data() + 4100 + png.size(), 0xAA, 512);
    std::memcpy(disk.data() + 30000, png.data(), png.size());
    std::memset(disk.data() + 30000 + png.size(), 0x55, 512);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::vector<FileRecord> pngs;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1 && fr.extension == "png") pngs.push_back(fr);
    }, &running));

    ASSERT_EQ(pngs.size(), 2u);
    const std::string expected = md5Of(png.data(), png.size());
    for (const auto& fr : pngs) {
        EXPECT_FALSE(fr.contentHash.empty());
        EXPECT_EQ(fr.contentHash, expected);
    }
}

// Same invariant on the expire path, where the size arrives from a structural
// parser (7z StartHeader) long after the 1 MiB probe was filled with trailing
// junk: the hash must clamp to the refined actualSize.
TEST(SignatureCarve, ExpiredCarveHashClampedToRefinedSize) {
    auto build7z = [] {
        std::vector<uint8_t> sz(32 + 64 + 128, 0x00);
        static const uint8_t magic[6] = {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C};
        std::memcpy(sz.data(), magic, 6);
        const uint64_t nho = 64, nhs = 128;
        for (int i = 0; i < 8; ++i) sz[12 + i] = static_cast<uint8_t>(nho >> (8 * i));
        for (int i = 0; i < 8; ++i) sz[20 + i] = static_cast<uint8_t>(nhs >> (8 * i));
        return sz;
    };
    const auto sz = build7z();

    std::vector<uint8_t> disk(256 * 1024, 0);
    std::memcpy(disk.data() + 3000, sz.data(), sz.size());
    std::memset(disk.data() + 3000 + sz.size(), 0x77, 2048);
    std::memcpy(disk.data() + 100000, sz.data(), sz.size());
    std::memset(disk.data() + 100000 + sz.size(), 0x11, 2048);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::vector<FileRecord> szs;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1 && fr.extension == "7z") szs.push_back(fr);
    }, &running));

    ASSERT_EQ(szs.size(), 2u);
    ASSERT_EQ(szs[0].sizeBytes, sz.size());
    const std::string expected = md5Of(sz.data(), sz.size());
    for (const auto& fr : szs) EXPECT_EQ(fr.contentHash, expected);
}

TEST(SignatureCarve, FindsPngByHeaderFooter) {
    auto img = byteback::testfix::buildPngCarveDisk();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::vector<std::string> exts;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1) exts.push_back(fr.extension);
    }, &running));

    bool png = false;
    for (const auto& e : exts) {
        if (e.find("png") != std::string::npos) png = true;
    }
    EXPECT_TRUE(png);
}

TEST(SignatureCarve, RejectsFooterlessRiffWithoutSubtype) {
    std::vector<uint8_t> disk(4096, 0);
    disk[512] = 'R';
    disk[513] = 'I';
    disk[514] = 'F';
    disk[515] = 'F';

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::vector<std::string> exts;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1) exts.push_back(fr.extension);
    }, &running));

    for (const auto& e : exts) {
        EXPECT_NE(e, "riff");
        EXPECT_NE(e, "avi");
        EXPECT_NE(e, "webp");
        EXPECT_NE(e, "wav");
    }
}

TEST(SignatureCarve, RejectsFakeBmpAtExpire) {
    std::vector<uint8_t> disk(8192, 0);
    // Weak BM magic without valid BMP header fields — expire-path refineBmpCarve drops it.
    disk[4096] = 'B';
    disk[4097] = 'M';

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::vector<std::string> exts;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1) exts.push_back(fr.extension);
    }, &running));

    for (const auto& e : exts) {
        EXPECT_NE(e, "bmp");
    }
}

// BGC-rescued records are an emit site too: the P0-6 content-hash invariant
// applies. The hash covers the first sector-rounded chunk of the carved span
// (frag1 + gap prefix here), clamped to sizeBytes.
TEST(SignatureCarve, BgcRescuedCarveCarriesContentHash) {
    auto appendBe32 = [](std::vector<uint8_t>& v, uint32_t x) {
        v.push_back(static_cast<uint8_t>(x >> 24));
        v.push_back(static_cast<uint8_t>(x >> 16));
        v.push_back(static_cast<uint8_t>(x >> 8));
        v.push_back(static_cast<uint8_t>(x));
    };
    auto chunk = [&](const char* type, const std::vector<uint8_t>& data) {
        std::vector<uint8_t> c;
        appendBe32(c, static_cast<uint32_t>(data.size()));
        const size_t typeOff = c.size();
        c.insert(c.end(), type, type + 4);
        c.insert(c.end(), data.begin(), data.end());
        appendBe32(c, carver::crc32(c.data() + typeOff, 4 + data.size()));
        return c;
    };

    // frag1 (512B): PNG sig + IHDR + a 467-byte side-data chunk.
    std::vector<uint8_t> png;
    const uint8_t sig[] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    png.insert(png.end(), sig, sig + 8);
    for (const uint8_t b : chunk("IHDR", std::vector<uint8_t>(13, 0))) png.push_back(b);
    for (const uint8_t b : chunk("teST", std::vector<uint8_t>(467, 0x41))) png.push_back(b);
    ASSERT_EQ(png.size(), 512u);

    // gap (512B): a fake chunk whose CRC is wrong -> contiguous span scores 40
    // (BGC window) while the reassembly below scores 98 (rescued).
    std::vector<uint8_t> gap;
    gap.reserve(512);
    appendBe32(gap, 500);
    const uint8_t ztype[] = {'z', 'z', 'z', 'z'};
    gap.insert(gap.end(), ztype, ztype + 4);
    gap.insert(gap.end(), 500, 0xEE);
    gap.push_back(0xDE); gap.push_back(0xAD); gap.push_back(0xBE); gap.push_back(0xEF);
    ASSERT_EQ(gap.size(), 512u);

    // frag2: 4 KiB IDAT + IEND.
    std::vector<uint8_t> frag2;
    for (const uint8_t b : chunk("IDAT", std::vector<uint8_t>(4096, 0))) frag2.push_back(b);
    const uint8_t iend[] = {0x00, 0x00, 0x00, 0x00, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82};
    frag2.insert(frag2.end(), iend, iend + sizeof(iend));

    const size_t spanLen = png.size() + gap.size() + frag2.size();
    ASSERT_EQ(spanLen, 5144u);

    std::vector<uint8_t> disk(64 * 1024, 0);
    constexpr size_t kOff = 8192; // sector-aligned carve start
    std::memcpy(disk.data() + kOff, png.data(), png.size());
    std::memcpy(disk.data() + kOff + png.size(), gap.data(), gap.size());
    std::memcpy(disk.data() + kOff + png.size() + gap.size(), frag2.data(), frag2.size());

    // Hash = md5 over exactly the first min(64KB, sizeBytes) carved bytes —
    // byte-exact, no sector rounding, no padding past the file end.
    const size_t hashLen = std::min<size_t>(spanLen - gap.size(), 64 * 1024);
    const std::vector<uint8_t> prefix(disk.begin() + kOff, disk.begin() + kOff + hashLen);
    const std::string expectedHash = md5Of(prefix.data(), prefix.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::vector<FileRecord> bgc;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1 && fr.source == "carver_bgc") bgc.push_back(fr);
    }, &running));

    ASSERT_EQ(bgc.size(), 1u);
    EXPECT_EQ(bgc[0].sizeBytes, spanLen - gap.size()); // reassembled size
    ASSERT_EQ(bgc[0].runs.size(), 2u);                 // frag1 + frag2 runs
    EXPECT_FALSE(bgc[0].contentHash.empty());
    EXPECT_EQ(bgc[0].contentHash, expectedHash);
}

// CA-034: OLE2 magic every sector — each header hit used to rescan the whole
// activeCarve vector, quadratic in the carve count. The indexed engine must
// complete the scan in bounded time and keep emission bounded (header-only
// OLE2 candidates without a size bound are dropped, not emitted).
TEST(SignatureCarve, HostileOle2DensityCompletesBounded) {
    constexpr size_t kSectors = 2048; // 1 MB, magic per sector = 2048 hits
    std::vector<uint8_t> disk(kSectors * 512, 0);
    static const uint8_t ole2[8] = {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1};
    for (size_t s = 0; s < kSectors; ++s) {
        std::memcpy(disk.data() + s * 512, ole2, sizeof(ole2));
    }

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::atomic<bool> running{true};
    size_t carved = 0;
    const auto t0 = std::chrono::steady_clock::now();
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.source == "carver" || fr.source == "carver_bgc") ++carved;
    }, &running));
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0).count();

    EXPECT_LT(ms, 60000); // generous bound: the O(n^2) scans did not finish at all
    EXPECT_LE(carved, kSectors); // duplicate suppression keeps emission bounded
}

// CA-038: Olympus ORF — TIFF-IFD structure with the "IIRO" variant magic.
// parseTiff must bound the carve via StripOffsets/StripByteCounts and the
// candidate must emit exactly once with the bounded size.
TEST(SignatureCarve, OlympusOrfRawCarvesWithBoundedSize) {
    std::vector<uint8_t> disk(64 * 1024, 0);
    const size_t off = 8; // file-relative; TIFF offsets are file-relative too
    disk[off + 0] = 'I'; disk[off + 1] = 'I'; disk[off + 2] = 'R'; disk[off + 3] = 'O';
    const auto le32 = [&](size_t p, uint32_t v) {
        disk[p] = static_cast<uint8_t>(v);
        disk[p + 1] = static_cast<uint8_t>(v >> 8);
        disk[p + 2] = static_cast<uint8_t>(v >> 16);
        disk[p + 3] = static_cast<uint8_t>(v >> 24);
    };
    const auto le16 = [&](size_t p, uint16_t v) {
        disk[p] = static_cast<uint8_t>(v);
        disk[p + 1] = static_cast<uint8_t>(v >> 8);
    };
    le32(off + 4, 8);  // IFD0 at 8
    le16(off + 8, 2);  // 2 entries
    // entry 1: StripOffsets (273), LONG (4), count 1, value 100
    le16(off + 10, 273); le16(off + 12, 4); le32(off + 14, 1); le32(off + 18, 100);
    // entry 2: StripByteCounts (279), LONG (4), count 1, value 300
    le16(off + 22, 279); le16(off + 24, 4); le32(off + 26, 1); le32(off + 30, 300);
    le32(off + 34, 0);  // no next IFD
    std::memset(disk.data() + off + 100, 0xAB, 300); // strip payload 100..400

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::vector<FileRecord> orfs;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1 && fr.extension == "orf") orfs.push_back(fr);
    }, &running));

    // Exactly one candidate, bounded by the strip extent (100 + 300 = 400).
    ASSERT_EQ(orfs.size(), 1u);
    EXPECT_EQ(orfs[0].sizeBytes, 400u);
}

TEST(StructuralParsers, ExactSizeBoundingForRevivedFormats) {
    // 1. GZIP via real zlib deflate + trailing junk bytes.
    {
        std::string src = "Byteback gzip exact structural size test payload 1234567890!";
        std::vector<uint8_t> gz(256, 0);
        z_stream zs{};
        ASSERT_EQ(deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY), Z_OK);
        zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(src.data()));
        zs.avail_in = static_cast<uInt>(src.size());
        zs.next_out = gz.data();
        zs.avail_out = static_cast<uInt>(gz.size());
        ASSERT_EQ(deflate(&zs, Z_FINISH), Z_STREAM_END);
        const uint64_t exactGz = zs.total_out;
        deflateEnd(&zs);
        gz.resize(exactGz + 64, 0xCC);

        auto res = byteback::carver::parseGzip(gz.data(), gz.size());
        EXPECT_TRUE(res.valid);
        EXPECT_EQ(res.size, exactGz);
    }

    // 2. ELF 64-bit LE with section header table bounding size.
    {
        std::vector<uint8_t> elf(512, 0);
        elf[0] = 0x7F; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
        elf[4] = 2; // 64-bit
        elf[5] = 1; // LE
        elf[6] = 1; // version
        // e_shoff = 128, e_shentsize = 64, e_shnum = 3 -> 128 + 192 = 320
        elf[40] = 128;
        elf[58] = 64;
        elf[60] = 3;
        auto res = byteback::carver::parseElf(elf.data(), elf.size());
        EXPECT_TRUE(res.valid);
        EXPECT_EQ(res.size, 320u);
    }

    // 3. PCAP (LE microsecond) with 2 packets (24B global + 2 * (16B hdr + 32B data) = 120B).
    {
        std::vector<uint8_t> pcap(512, 0);
        pcap[0] = 0xD4; pcap[1] = 0xC3; pcap[2] = 0xB2; pcap[3] = 0xA1;
        pcap[4] = 2; pcap[6] = 4; // v2.4
        pcap[16] = 0xFF; pcap[17] = 0xFF; // snaplen 65535
        size_t pos = 24;
        for (int i = 0; i < 2; ++i) {
            pcap[pos + 8] = 32; // incl_len = 32
            pcap[pos + 12] = 32; // orig_len = 32
            pos += 16 + 32;
        }
        auto res = byteback::carver::parsePcap(pcap.data(), pcap.size());
        EXPECT_TRUE(res.valid);
        EXPECT_EQ(res.size, 120u);
    }

    // 4. MIDI (MThd + 1 MTrk of 12 bytes = 14 + 8 + 12 = 34B).
    {
        std::vector<uint8_t> mid(128, 0);
        std::memcpy(mid.data(), "MThd\x00\x00\x00\x06\x00\x00\x00\x01\x00\x60", 14);
        std::memcpy(mid.data() + 14, "MTrk\x00\x00\x00\x0C", 8);
        auto res = byteback::carver::parseMidi(mid.data(), mid.size());
        EXPECT_TRUE(res.valid);
        EXPECT_EQ(res.size, 34u);
    }

    // 5. WOFF header exact length field.
    {
        std::vector<uint8_t> woff(256, 0);
        std::memcpy(woff.data(), "wOFF", 4);
        woff[8] = 0; woff[9] = 0; woff[10] = 0; woff[11] = 180; // BE length = 180
        auto res = byteback::carver::parseWoff(woff.data(), woff.size());
        EXPECT_TRUE(res.valid);
        EXPECT_EQ(res.size, 180u);
    }
}

// ---- Nonzero-offset magic carving ------------------------------------------

namespace {
// Explicit-VR LE DICOM: 128-byte preamble + "DICM" + meta + dataset elements.
std::vector<uint8_t> buildCarveDicom() {
    std::vector<uint8_t> b(128, 0);
    b.insert(b.end(), {'D', 'I', 'C', 'M'});
    auto le16 = [](std::vector<uint8_t>& v, uint16_t x) {
        v.push_back(x & 0xFF); v.push_back((x >> 8) & 0xFF);
    };
    auto le32 = [](std::vector<uint8_t>& v, uint32_t x) {
        v.push_back(x & 0xFF); v.push_back((x >> 8) & 0xFF);
        v.push_back((x >> 16) & 0xFF); v.push_back((x >> 24) & 0xFF);
    };
    auto elem = [&](uint16_t group, uint16_t el, const char* vr, const std::vector<uint8_t>& val) {
        le16(b, group); le16(b, el);
        b.push_back(static_cast<uint8_t>(vr[0])); b.push_back(static_cast<uint8_t>(vr[1]));
        if (std::string(vr) == "OW") {
            b.push_back(0); b.push_back(0);
            le32(b, static_cast<uint32_t>(val.size()));
        } else {
            le16(b, static_cast<uint16_t>(val.size()));
        }
        b.insert(b.end(), val.begin(), val.end());
    };
    elem(0x0002, 0x0000, "UL", {4, 0, 0, 0});
    elem(0x0002, 0x0010, "UI", {'1', '.', '2', '.', '8', '4', '0', 0});
    elem(0x0008, 0x0018, "CS", {'C', 'T', ' ', ' '});
    elem(0x7FE0, 0x0010, "OW", std::vector<uint8_t>(512, 0xAB));
    return b;
}

// Level-0 LHA member + terminator, as parseLha expects it at the file start.
std::vector<uint8_t> buildCarveLha() {
    std::vector<uint8_t> m;
    auto le32 = [](std::vector<uint8_t>& v, uint32_t x) {
        v.push_back(x & 0xFF); v.push_back((x >> 8) & 0xFF);
        v.push_back((x >> 16) & 0xFF); v.push_back((x >> 24) & 0xFF);
    };
    auto le16 = [](std::vector<uint8_t>& v, uint16_t x) {
        v.push_back(x & 0xFF); v.push_back((x >> 8) & 0xFF);
    };
    const uint8_t hdrLen = 1 + 5 + 4 + 4 + 4 + 1 + 1 + 1 + 5 + 2;
    const uint32_t packed = 300;
    m.push_back(hdrLen);
    m.push_back(0);
    m.insert(m.end(), {'-', 'l', 'h', '5', '-'});
    le32(m, packed);
    le32(m, 600);
    le32(m, 0);
    m.push_back(0x20); m.push_back(0);
    m.push_back(5);
    m.insert(m.end(), {'a', '.', 't', 'x', 't'});
    le16(m, 0);
    m.resize(1 + hdrLen + packed, 0xAA);
    m.push_back(0); // archive terminator
    return m;
}
} // namespace

// DICOM's "DICM" sits at file offset 128. The carve must start at the
// preamble, 128 bytes BEFORE the magic position — byte-exact, mid-sector.
TEST(SignatureCarve, DicomCarveStartsAtPreambleNotMagic) {
    const auto dcm = buildCarveDicom();
    constexpr size_t kOff = 5000; // mid-sector: 5000 % 512 = 392
    std::vector<uint8_t> disk(128 * 1024, 0);
    std::memcpy(disk.data() + kOff, dcm.data(), dcm.size());

    // .dcm only lives in the resource JSONs; load them like production does.
    const auto resources = std::filesystem::path(__FILE__).parent_path()
                               .parent_path().parent_path() / "resources";
    struct ResourceReset {
        ~ResourceReset() { CarvingEngine::setResourceSignatureDir(""); }
    } reset;
    ASSERT_GT(CarvingEngine::setResourceSignatureDir(resources.u8string()), 0);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1 && fr.extension == "dcm") hits.push_back(fr);
    }, &running));

    ASSERT_EQ(hits.size(), 1u);
    EXPECT_EQ(hits[0].startSector, kOff / 512u);
    EXPECT_EQ(hits[0].startByteOffset, kOff % 512u);
    EXPECT_EQ(hits[0].sizeBytes, dcm.size());
}

// LHA method ids sit at file offset 2 behind the header-size and checksum
// bytes. The carve must start at the size byte, not at the "-lh5-" magic.
TEST(SignatureCarve, LhaCarveStartsAtHeaderSizeByte) {
    const auto lha = buildCarveLha();
    constexpr size_t kOff = 3000; // mid-sector: 3000 % 512 = 440
    std::vector<uint8_t> disk(64 * 1024, 0);
    std::memcpy(disk.data() + kOff, lha.data(), lha.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1 && fr.extension == "lha") hits.push_back(fr);
    }, &running));

    ASSERT_EQ(hits.size(), 1u);
    EXPECT_EQ(hits[0].startSector, kOff / 512u);
    EXPECT_EQ(hits[0].startByteOffset, kOff % 512u);
    EXPECT_EQ(hits[0].sizeBytes, lha.size());
}

// The JSON schema's optional "offset" field must parse and back-calculate
// end-to-end: magic at file offset 16, carve starts 16 bytes before it.
TEST(SignatureCarve, OverlayOffsetFieldBackCalculatesFileStart) {
    const std::string dir = (std::filesystem::temp_directory_path() / "bb_offset_overlay").string();
    std::filesystem::create_directories(dir);
    const std::string file = dir + "/overlay.json";
    {
        std::ofstream f(file, std::ios::binary);
        f << R"([{"format":"Offset Probe","extension":".bboff","category":"Misc","header":"a1b2c3d4","footer":"e5","max_size":4096,"offset":16}])";
    }
    struct OverlayReset {
        ~OverlayReset() { CarvingEngine::setSignatureOverlay(""); }
    } reset;
    ASSERT_TRUE(CarvingEngine::setSignatureOverlay(file));

    constexpr size_t kFileStart = 984;
    std::vector<uint8_t> disk(64 * 1024, 0);
    disk[kFileStart + 16] = 0xA1;
    disk[kFileStart + 17] = 0xB2;
    disk[kFileStart + 18] = 0xC3;
    disk[kFileStart + 19] = 0xD4;
    disk[kFileStart + 100] = 0xE5; // footer

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1 && fr.extension == "bboff") hits.push_back(fr);
    }, &running));

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);

    ASSERT_EQ(hits.size(), 1u);
    EXPECT_EQ(hits[0].startSector, kFileStart / 512u);
    EXPECT_EQ(hits[0].startByteOffset, kFileStart % 512u);
    EXPECT_EQ(hits[0].sizeBytes, 101u); // footer byte ends the file
}

// A hit too close to byte 0 to fit the fixed offset cannot be a real file —
// the magic would straddle off-disk bytes — and must not carve. Here "-lh5-"
// ends at byte 5, but start = end + 1 - (magic 5 + offset 2) would be byte
// -1: skipped instead of underflowing the unsigned arithmetic.
TEST(SignatureCarve, OffsetMagicNearDiskStartDoesNotUnderflow) {
    std::vector<uint8_t> disk(64 * 1024, 0);
    disk[1] = '-'; disk[2] = 'l'; disk[3] = 'h'; disk[4] = '5'; disk[5] = '-';

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    int hits = 0;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1 && fr.extension == "lha") ++hits;
    }, &running));
    EXPECT_EQ(hits, 0);
}


TEST(SignatureCatalog, ActiveSignaturesAreStructurallyBoundedAndClean) {
    const auto resources = std::filesystem::path(__FILE__).parent_path()
                               .parent_path().parent_path() / "resources";
    struct ResourceReset {
        ~ResourceReset() {
            CarvingEngine::setResourceSignatureDir("");
            CarvingEngine::setSignatureOverlay("");
        }
    } reset;

    const int loaded = CarvingEngine::setResourceSignatureDir(pathToUtf8(resources));
    ASSERT_GT(loaded, 500);

    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));
    EXPECT_GE(carver.activeUniqueExtensionCount(), 400u);
    EXPECT_GE(carver.activeSignatureCount(), 800u);

    uint32_t total = 0, active = 0, uniqueExt = 0;
    EXPECT_EQ(bb_signature_stats(&total, &active, &uniqueExt), 0);
    EXPECT_GE(total, 900u);
    EXPECT_GE(active, 800u);
    EXPECT_GE(uniqueExt, 400u);

    // No plain-text XML magic may exist in the loaded catalog.
    const std::vector<uint8_t> xmlMagic = {'<', '?', 'x', 'm', 'l', ' '};
    for (const auto& sig : carver.getSignatures()) {
        EXPECT_NE(sig.header, xmlMagic) << "forbidden <?xml text magic in " << sig.format;
    }

    // Bogus/unimplemented extensions must fail closed (never return r.size = size).
    const std::vector<uint8_t> fakePayload(4096, 0xAB);
    EXPECT_FALSE(byteback::carver::hasExtendedStructuralParser("bmp2"));
    EXPECT_FALSE(byteback::carver::parseExtendedFormat("bmp2", fakePayload.data(), fakePayload.size()).valid);
}

TEST(ExtendedParsers, ExactSizeBoundingForNewProFormats) {
    // WebAssembly (.wasm): magic + version + Type section (id=1, size=4) + payload
    {
        std::vector<uint8_t> wasm = {
            0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
            0xAA, 0xBB, 0xCC, 0xDD
        };
        auto res = carver::parseExtendedFormat("wasm", wasm.data(), wasm.size());
        EXPECT_TRUE(res.valid);
        EXPECT_EQ(res.size, 14u);
    }

    // QOI image (.qoi): 14-byte header + 2 bytes payload + 8-byte end marker
    {
        std::vector<uint8_t> qoi(32, 0x55);
        qoi[0] = 'q'; qoi[1] = 'o'; qoi[2] = 'i'; qoi[3] = 'f';
        qoi[4] = 0; qoi[5] = 0; qoi[6] = 0; qoi[7] = 1; // width=1
        qoi[8] = 0; qoi[9] = 0; qoi[10] = 0; qoi[11] = 1; // height=1
        qoi[12] = 4; // RGBA
        qoi[13] = 0; // sRGB
        qoi[14] = 0xFE; qoi[15] = 0x11;
        for (int i = 0; i < 7; ++i) qoi[16 + i] = 0x00;
        qoi[23] = 0x01;
        auto res = carver::parseExtendedFormat("qoi", qoi.data(), qoi.size());
        EXPECT_TRUE(res.valid);
        EXPECT_EQ(res.size, 24u);
    }

    // ESRI Shapefile (.shp): magic 0x0000270A + big-endian length in 16-bit words at offset 24
    {
        std::vector<uint8_t> shp(256, 0);
        shp[0] = 0x00; shp[1] = 0x00; shp[2] = 0x27; shp[3] = 0x0A;
        shp[24] = 0x00; shp[25] = 0x00; shp[26] = 0x00; shp[27] = 60; // 60 words = 120 bytes
        shp[28] = 0xE8; shp[29] = 0x03; // version 1000 LE
        auto res = carver::parseExtendedFormat("shp", shp.data(), shp.size());
        EXPECT_TRUE(res.valid);
        EXPECT_EQ(res.size, 120u);
    }

    // Garmin FIT (.fit): 14-byte header + 32-byte data + 2-byte CRC = 48 bytes
    {
        std::vector<uint8_t> fit(64, 0);
        fit[0] = 14;
        fit[4] = 32; // dataSize = 32 LE
        fit[8] = '.'; fit[9] = 'F'; fit[10] = 'I'; fit[11] = 'T';
        auto res = carver::parseExtendedFormat("fit", fit.data(), fit.size());
        EXPECT_TRUE(res.valid);
        EXPECT_EQ(res.size, 48u);
    }

    // Doom WAD (.wad): "PWAD" + 2 lumps + directory at offset 64 -> 64 + 32 = 96 bytes
    {
        std::vector<uint8_t> wad(128, 0);
        wad[0] = 'P'; wad[1] = 'W'; wad[2] = 'A'; wad[3] = 'D';
        wad[4] = 2; // numlumps = 2
        wad[8] = 64; // infotableofs = 64
        auto res = carver::parseExtendedFormat("wad", wad.data(), wad.size());
        EXPECT_TRUE(res.valid);
        EXPECT_EQ(res.size, 96u);
    }
}

TEST(ExtendedParsers, PhaseJProFormatExactBoundsAndFailClosed) {
    // 1. Netpbm PPM ("P6\n2 2\n255\n" = 11 bytes + 12 RGB bytes = 23 bytes)
    {
        std::vector<uint8_t> ppm(64, 0xCC);
        const char* hdr = "P6\n2 2\n255\n";
        std::memcpy(ppm.data(), hdr, 11);
        auto r = carver::parseExtendedFormat("ppm", ppm.data(), ppm.size());
        EXPECT_TRUE(r.valid);
        EXPECT_EQ(r.size, 23u);
    }
    // 2. ASTC 4x4x1 texture 8x8x1 -> 16 + 4*16 = 80 bytes
    {
        std::vector<uint8_t> astc(128, 0);
        astc[0] = 0x13; astc[1] = 0xAB; astc[2] = 0xA1; astc[3] = 0x5C;
        astc[4] = 4; astc[5] = 4; astc[6] = 1;
        astc[7] = 8; astc[10] = 8; astc[13] = 1;
        auto r = carver::parseExtendedFormat("astc", astc.data(), astc.size());
        EXPECT_TRUE(r.valid);
        EXPECT_EQ(r.size, 80u);
    }
    // 3. Sun Raster (32B header + 0 map + 64B data = 96 bytes)
    {
        std::vector<uint8_t> ras(128, 0);
        ras[0] = 0x59; ras[1] = 0xA6; ras[2] = 0x6A; ras[3] = 0x95;
        ras[7] = 8; ras[11] = 8; ras[15] = 8; ras[19] = 64; ras[23] = 1;
        auto r = carver::parseExtendedFormat("ras", ras.data(), ras.size());
        EXPECT_TRUE(r.valid);
        EXPECT_EQ(r.size, 96u);
    }
    // 4. Autodesk 3DS (main chunk 0x4D4D + total 200 bytes + subchunk 0x0002)
    {
        std::vector<uint8_t> m3ds(256, 0);
        m3ds[0] = 0x4D; m3ds[1] = 0x4D; m3ds[2] = 200; m3ds[6] = 0x02;
        auto r = carver::parseExtendedFormat("3ds", m3ds.data(), m3ds.size());
        EXPECT_TRUE(r.valid);
        EXPECT_EQ(r.size, 200u);
    }
    // 5. SafeTensors (8 + headerLen + max data_offset end)
    {
        const std::string hdr = R"({"w":{"dtype":"F32","shape":[2],"data_offsets":[0,8]}})";
        std::vector<uint8_t> st(128, 0);
        st[0] = static_cast<uint8_t>(hdr.size());
        std::memcpy(st.data() + 8, hdr.data(), hdr.size());
        auto r = carver::parseExtendedFormat("safetensors", st.data(), st.size());
        EXPECT_TRUE(r.valid);
        EXPECT_EQ(r.size, 8u + hdr.size() + 8u);
    }
    // 6. NumPy .npy (10 + hdrLen + 2*3*4 = 24 bytes payload)
    {
        const std::string dict = "{'descr': '<f4', 'fortran_order': False, 'shape': (2, 3), }\n";
        std::vector<uint8_t> npy(256, 0);
        std::memcpy(npy.data(), "\x93NUMPY", 6);
        npy[6] = 1; npy[7] = 0;
        npy[8] = static_cast<uint8_t>(dict.size());
        std::memcpy(npy.data() + 10, dict.data(), dict.size());
        auto r = carver::parseExtendedFormat("npy", npy.data(), npy.size());
        EXPECT_TRUE(r.valid);
        EXPECT_EQ(r.size, 10u + dict.size() + 24u);
    }
    // 7. iNES ROM (16B header + 1*16KiB PRG + 1*8KiB CHR = 24592 bytes)
    {
        std::vector<uint8_t> nes(32768, 0);
        std::memcpy(nes.data(), "NES\x1A", 4);
        nes[4] = 1; nes[5] = 1;
        auto r = carver::parseExtendedFormat("nes", nes.data(), nes.size());
        EXPECT_TRUE(r.valid);
        EXPECT_EQ(r.size, 24592u);
    }
    // 8. Self-described CBOR (D9 D9 F7 + 1-element map {1: "ok"} = 3 + 1 + 1 + 3 = 8 bytes)
    {
        std::vector<uint8_t> cbor = {0xD9, 0xD9, 0xF7, 0xA1, 0x01, 0x62, 'o', 'k', 0xFF, 0xFF};
        auto r = carver::parseExtendedFormat("cbor", cbor.data(), cbor.size());
        EXPECT_TRUE(r.valid);
        EXPECT_EQ(r.size, 8u);
    }
    // 9. Fail-closed check: random garbage MUST be rejected by all new parsers
    std::vector<uint8_t> junk(4096, 0xA5);
    for (const char* ext : {"ppm", "astc", "ras", "3ds", "safetensors", "npy", "nes",
                            "cbor", "fits", "bpg", "pdb", "eot", "pfb", "dfont", "lz",
                            "lzo", "arj", "idx", "amr", "fsb", "e57", "las", "usdc"}) {
        EXPECT_FALSE(carver::parseExtendedFormat(ext, junk.data(), junk.size()).valid) << ext;
    }
}

namespace {

std::vector<uint8_t> buildUstarArchive(const char* name, size_t payloadBytes) {
    const size_t padded = ((payloadBytes + 511u) / 512u) * 512u;
    std::vector<uint8_t> tar(512u + padded + 1024u, 0);
    std::memcpy(tar.data(), name, std::strlen(name));
    std::memcpy(tar.data() + 100, "0000644\0", 8);
    std::memcpy(tar.data() + 108, "0000000\0", 8);
    std::memcpy(tar.data() + 116, "0000000\0", 8);
    char szBuf[16]{};
    std::snprintf(szBuf, sizeof(szBuf), "%011llo", static_cast<unsigned long long>(payloadBytes));
    std::memcpy(tar.data() + 124, szBuf, 11);
    std::memcpy(tar.data() + 136, "00000000000\0", 12);
    std::memset(tar.data() + 148, ' ', 8);
    tar[156] = '0';
    std::memcpy(tar.data() + 257, "ustar\0" "00", 8);
    uint32_t sum = 0;
    for (size_t i = 0; i < 512; ++i) sum += tar[i];
    char chkBuf[16]{};
    std::snprintf(chkBuf, sizeof(chkBuf), "%06o", static_cast<unsigned>(sum));
    std::memcpy(tar.data() + 148, chkBuf, 6);
    tar[154] = '\0';
    tar[155] = ' ';
    for (size_t i = 0; i < payloadBytes; ++i) {
        tar[512 + i] = static_cast<uint8_t>((i * 37u + 13u) & 0xFFu);
    }
    return tar;
}

std::vector<uint8_t> buildValidKdbx4(size_t blockPayloadBytes) {
    std::vector<uint8_t> b;
    auto le16 = [&](uint16_t v) {
        b.push_back(static_cast<uint8_t>(v & 0xFF));
        b.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    };
    auto le32 = [&](uint32_t v) {
        for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
    };
    // Official KeePass 2.x KDBX magic: 03 D9 A2 9A 67 FB 4B B5
    le32(0x9AA2D903u);
    le32(0xB54BFB67u);
    le16(0); // minor version
    le16(4); // major version 4 (KDBX 4.0)
    // Field 2: CipherID (16-byte AES-256 UUID)
    b.push_back(2); le32(16);
    static const uint8_t kAesUuid[16] = {
        0x31,0xC1,0xF2,0xE6,0xBF,0x71,0x43,0x50,0xBE,0x58,0x05,0x21,0x6A,0xFC,0x5A,0xFF
    };
    b.insert(b.end(), kAesUuid, kAesUuid + 16);
    // Field 4: MasterSeed (32 bytes)
    b.push_back(4); le32(32);
    b.insert(b.end(), 32, 0x5A);
    // Field 0: EndOfHeader (4 bytes)
    b.push_back(0); le32(4);
    b.insert(b.end(), {'\r', '\n', '\r', '\n'});
    // Header SHA-256 (32B) + Header HMAC-SHA256 (32B)
    b.insert(b.end(), 64, 0x22);
    // Payload HMAC block 0
    b.insert(b.end(), 32, 0x33); // HMAC
    le32(static_cast<uint32_t>(blockPayloadBytes));
    b.insert(b.end(), blockPayloadBytes, 0x44);
    // Terminal empty HMAC block (blockSize == 0)
    b.insert(b.end(), 32, 0x55);
    le32(0);
    return b;
}

std::vector<uint8_t> buildValidGguf(uint64_t f32Elems) {
    std::vector<uint8_t> b;
    auto le32 = [&](uint32_t v) {
        for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
    };
    auto le64 = [&](uint64_t v) {
        for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
    };
    b.insert(b.end(), {'G', 'G', 'U', 'F'});
    le32(3); // GGUF v3
    le64(1); // 1 tensor
    le64(1); // 1 KV entry
    // KV 0: "general.architecture" = "llama"
    const std::string k = "general.architecture";
    const std::string v = "llama";
    le64(k.size()); b.insert(b.end(), k.begin(), k.end());
    le32(8); // STRING
    le64(v.size()); b.insert(b.end(), v.begin(), v.end());
    // Tensor 0: "w.weight", 1D [f32Elems], F32 (type 0), offset 0
    const std::string tn = "w.weight";
    le64(tn.size()); b.insert(b.end(), tn.begin(), tn.end());
    le32(1); // ndims = 1
    le64(f32Elems);
    le32(0); // GGML_TYPE_F32 (4 bytes/elem)
    le64(0); // offset 0 in tensor data section
    while ((b.size() & 31u) != 0) b.push_back(0); // align to 32 bytes
    const size_t dataStart = b.size();
    b.resize(dataStart + static_cast<size_t>(f32Elems * 4ull), 0x3F);
    return b;
}

class CountingVirtualVolume final : public VirtualVolume {
public:
    explicit CountingVirtualVolume(std::vector<uint8_t> data) : data_(std::move(data)) {}
    std::vector<uint8_t> read(size_t offset, size_t length) const override {
        ++readCalls;
        totalBytesRead += length;
        if (offset >= data_.size()) return {};
        const size_t avail = std::min<size_t>(length, data_.size() - offset);
        return std::vector<uint8_t>(data_.begin() + offset, data_.begin() + offset + avail);
    }
    uint64_t capacity() const override { return data_.size(); }
    std::string resumeKey() const override { return "counting_test_vol"; }

    mutable std::atomic<uint64_t> readCalls{0};
    mutable std::atomic<uint64_t> totalBytesRead{0};

private:
    std::vector<uint8_t> data_;
};

} // namespace

// Wave 4 Track A: Streaming refinement abolishes the 1 MiB probe guillotine.
// Verify >1 MiB .tar, .gz, .ts, and .gguf files carve end-to-end with their
// exact >1 MiB byte sizes.
TEST(SignatureCarve, StreamingCarveExceedsOneMiBForTarGzTsAndGguf) {
    const auto resources = std::filesystem::path(__FILE__).parent_path()
                               .parent_path().parent_path() / "resources";
    struct ResourceReset {
        ~ResourceReset() { CarvingEngine::setResourceSignatureDir(""); }
    } reset;
    ASSERT_GT(CarvingEngine::setResourceSignatureDir(pathToUtf8(resources)), 0);

    // 1. 2.5 MiB POSIX USTAR .tar placed at exact offset 0 (magic @257)
    {
        const auto tar = buildUstarArchive("payload.bin", 2600000u);
        ASSERT_GT(tar.size(), 2500000u);
        std::vector<uint8_t> disk(4u * 1024u * 1024u, 0xCC);
        std::memcpy(disk.data(), tar.data(), tar.size());

        DiskReader reader;
        reader.attachMemoryVolume(std::move(disk));
        CarvingEngine carver;
        ASSERT_TRUE(carver.loadSignatures(""));
        std::vector<FileRecord> hits;
        std::atomic<bool> running{true};
        ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
            if (fr.id != -1 && fr.extension == "tar") hits.push_back(fr);
        }, &running));
        ASSERT_EQ(hits.size(), 1u);
        EXPECT_EQ(hits[0].startSector, 0u);
        EXPECT_EQ(hits[0].startByteOffset, 0u);
        EXPECT_EQ(hits[0].sizeBytes, tar.size());
    }

    // 2. >2 MiB GZIP (incompressible deterministic PRNG payload -> >2 MiB stream)
    {
        std::vector<uint8_t> raw(2200000u);
        uint64_t rng = 0x9E3779B97F4A7C15ull;
        for (size_t i = 0; i < raw.size(); ++i) {
            rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
            raw[i] = static_cast<uint8_t>((rng * 0x2545F4914F6CDD1Dull) >> 56);
        }
        std::vector<uint8_t> gz(raw.size() + 65536u, 0);
        z_stream zs{};
        ASSERT_EQ(deflateInit2(&zs, Z_BEST_SPEED, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY), Z_OK);
        zs.next_in = raw.data();
        zs.avail_in = static_cast<uInt>(raw.size());
        zs.next_out = gz.data();
        zs.avail_out = static_cast<uInt>(gz.size());
        ASSERT_EQ(deflate(&zs, Z_FINISH), Z_STREAM_END);
        const uint64_t exactGz = zs.total_out;
        deflateEnd(&zs);
        ASSERT_GT(exactGz, 2u * 1024u * 1024u);
        gz.resize(static_cast<size_t>(exactGz));

        std::vector<uint8_t> disk(4u * 1024u * 1024u, 0x55);
        constexpr size_t kOff = 4096;
        std::memcpy(disk.data() + kOff, gz.data(), gz.size());

        DiskReader reader;
        reader.attachMemoryVolume(std::move(disk));
        CarvingEngine carver;
        ASSERT_TRUE(carver.loadSignatures(""));
        std::vector<FileRecord> hits;
        std::atomic<bool> running{true};
        ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
            if (fr.id != -1 && fr.extension == "gz") hits.push_back(fr);
        }, &running));
        ASSERT_EQ(hits.size(), 1u);
        EXPECT_EQ(hits[0].startSector, kOff / 512u);
        EXPECT_EQ(hits[0].sizeBytes, exactGz);
    }

    // 3. >2 MiB MPEG-TS (11,200 consecutive 188-byte packets = 2,105,600 bytes)
    {
        constexpr size_t kPackets = 11200u;
        constexpr size_t kTsBytes = kPackets * 188u;
        ASSERT_GT(kTsBytes, 2u * 1024u * 1024u);
        std::vector<uint8_t> disk(4u * 1024u * 1024u, 0xAA);
        constexpr size_t kOff = 8192;
        for (size_t p = 0; p < kPackets; ++p) {
            uint8_t* pkt = disk.data() + kOff + p * 188u;
            std::memset(pkt, 0x11, 188);
            pkt[0] = 0x47;
            pkt[1] = (p == 0) ? 0x40 : 0x00;
            pkt[2] = (p == 0) ? 0x00 : 0x10;
            pkt[3] = static_cast<uint8_t>(0x10u | (p & 0x0Fu));
        }

        DiskReader reader;
        reader.attachMemoryVolume(std::move(disk));
        CarvingEngine carver;
        ASSERT_TRUE(carver.loadSignatures(""));
        std::vector<FileRecord> hits;
        std::atomic<bool> running{true};
        ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
            if (fr.id != -1 && fr.extension == "ts") hits.push_back(fr);
        }, &running));
        ASSERT_GE(hits.size(), 1u);
        EXPECT_EQ(hits[0].startSector, kOff / 512u);
        EXPECT_EQ(hits[0].sizeBytes, kTsBytes);
    }

    // 4. >2 MiB GGUF v3 header-declared-size file (524,288 F32 elems = 2 MiB tensor)
    {
        const auto gguf = buildValidGguf(524288ull);
        ASSERT_GT(gguf.size(), 2u * 1024u * 1024u);
        std::vector<uint8_t> disk(4u * 1024u * 1024u, 0);
        constexpr size_t kOff = 4096;
        std::memcpy(disk.data() + kOff, gguf.data(), gguf.size());

        DiskReader reader;
        reader.attachMemoryVolume(std::move(disk));
        CarvingEngine carver;
        ASSERT_TRUE(carver.loadSignatures(""));
        std::vector<FileRecord> hits;
        std::atomic<bool> running{true};
        ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
            if (fr.id != -1 && fr.extension == "gguf") hits.push_back(fr);
        }, &running));
        ASSERT_EQ(hits.size(), 1u);
        EXPECT_EQ(hits[0].startSector, kOff / 512u);
        EXPECT_EQ(hits[0].sizeBytes, gguf.size());
    }
}

// Nested-brace RTF must carve the complete document (not truncate at the first
// inner '}' in {\fonttbl{...}}), while honoring escaped \{ \} and \\ sequences.
TEST(SignatureCarve, NestedBraceRtfCarvesCompleteDocument) {
    const std::string rtf =
        "{\\rtf1\\ansi\\deff0"
        "{\\fonttbl{\\f0\\fswiss Helvetica;}{\\f1\\fmodern Courier;}}"
        "{\\colortbl;\\red0\\green0\\blue0;}"
        "\\pard Escaped \\{braces\\} and \\\\backslash\\\\ then real body text.\\par"
        "}";
    std::vector<uint8_t> disk(64 * 1024, 0);
    constexpr size_t kOff = 4096;
    std::memcpy(disk.data() + kOff, rtf.data(), rtf.size());
    const char* trailing = "TRAILING_JUNK_NOT_PART_OF_RTF}";
    std::memcpy(disk.data() + kOff + rtf.size(), trailing, std::strlen(trailing));

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1 && fr.extension == "rtf") hits.push_back(fr);
    }, &running));

    ASSERT_EQ(hits.size(), 1u);
    EXPECT_EQ(hits[0].startSector, kOff / 512u);
    EXPECT_EQ(hits[0].sizeBytes, rtf.size());
}

// Real KeePass KDBX 4.0 (03 D9 A2 9A 67 FB 4B B5) carves with exact HMAC stream size.
TEST(SignatureCarve, RealKeepassKdbxCarvesExactSize) {
    const auto kdbx = buildValidKdbx4(1024);
    std::vector<uint8_t> disk(64 * 1024, 0);
    constexpr size_t kOff = 8192;
    std::memcpy(disk.data() + kOff, kdbx.data(), kdbx.size());
    std::memset(disk.data() + kOff + kdbx.size(), 0xCC, 2048);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1 && fr.extension == "kdbx") hits.push_back(fr);
    }, &running));

    ASSERT_EQ(hits.size(), 1u);
    EXPECT_EQ(hits[0].startSector, kOff / 512u);
    EXPECT_EQ(hits[0].sizeBytes, kdbx.size());
}

// ESE EDB magic 0x89ABCDEF sits at file offset 4 (behind 4B checksum):
// carving an EDB placed at byte 0 must back-calculate startOffset = 0.
TEST(SignatureCarve, EdbOffsetMagicCarvesAtExactStartZero) {
    constexpr uint32_t kPageSz = 8192;
    constexpr uint32_t kPages = 4;
    std::vector<uint8_t> disk(128 * 1024, 0);
    auto putLe32 = [&](size_t at, uint32_t v) {
        for (int i = 0; i < 4; ++i) disk[at + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
    };
    // Page 0 (primary header) + Page 1 (shadow header)
    putLe32(4, 0x89ABCDEFu);
    putLe32(236, kPageSz);
    putLe32(kPageSz + 4, 0x89ABCDEFu);
    putLe32(kPageSz + 236, kPageSz);
    // Data pages 2 and 3 (non-zero flags/dbtime)
    putLe32(2u * kPageSz + 8, 1);
    putLe32(2u * kPageSz + 36, 0x00000002u);
    putLe32(3u * kPageSz + 8, 2);
    putLe32(3u * kPageSz + 36, 0x00000002u);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1 && fr.extension == "edb") hits.push_back(fr);
    }, &running));

    ASSERT_EQ(hits.size(), 1u);
    EXPECT_EQ(hits[0].startSector, 0u);
    EXPECT_EQ(hits[0].startByteOffset, 0u);
    EXPECT_EQ(hits[0].sizeBytes, static_cast<uint64_t>(kPageSz) * kPages);
}

// High-entropy buffer stuffed with hundreds of fake "BM" hits must cause ZERO
// redundant 1 MiB disk reads (eliminating the 15.5x I/O amplification bug).
TEST(SignatureCarve, HighEntropyBmBufferZeroExtraDiskReads) {
    constexpr size_t kDiskSize = 4u * 1024u * 1024u; // 1 sequential 4 MiB chunk
    std::vector<uint8_t> buf(kDiskSize);
    uint64_t rng = 0xD1B54A32D192ED03ull;
    for (size_t i = 0; i < kDiskSize; ++i) {
        rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
        uint8_t b = static_cast<uint8_t>((rng * 0x2545F4914F6CDD1Dull) >> 56);
        // Keep away from accidental footer-matched magics while remaining high-entropy.
        if (b == 0xFF || b == 0x89 || b == 0x25 || b == 0x50) b ^= 0x55;
        buf[i] = b;
    }
    // Inject 256 fake "BM" signatures with garbage headers across the 4 MiB buffer.
    for (size_t k = 0; k < 256; ++k) {
        const size_t pos = 1024u + k * 15000u;
        buf[pos] = 'B';
        buf[pos + 1] = 'M';
        buf[pos + 14] = 0xDE; // invalid DIB header size
    }

    auto vol = std::make_shared<CountingVirtualVolume>(std::move(buf));
    DiskReader reader;
    reader.setRaidBackend(vol);
    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    int bmpHits = 0;
    std::atomic<bool> running{true};
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1 && fr.extension == "bmp") ++bmpHits;
    }, &running));

    EXPECT_EQ(bmpHits, 0);
    // Exact 1.0x sequential scan: ZERO extra 1 MiB probe reads!
    EXPECT_EQ(vol->totalBytesRead.load(), static_cast<uint64_t>(kDiskSize));
    EXPECT_EQ(vol->readCalls.load(), 1u);
}

// Hostile signature overlays exceeding safety caps (>64B pattern or >2048 sigs)
// must be rejected so they cannot blow up the AC DFA.
TEST(SignatureCarve, HostileOverlayExceedingSafetyCapsIsRejected) {
    const auto dir = bytebackTestTemp("bb_hostile_overlay");
    std::filesystem::create_directories(dir);
    struct Cleanup {
        std::filesystem::path d;
        ~Cleanup() {
            CarvingEngine::setSignatureOverlay("");
            std::error_code ec;
            std::filesystem::remove_all(d, ec);
        }
    } cleanup{dir};

    // 1. Pattern > 64 bytes (130 hex chars = 65 bytes)
    const auto longPat = dir / "long_pattern.json";
    {
        std::ofstream f(longPat, std::ios::binary);
        f << R"([{"format":"Too Long","extension":".bad","category":"Misc","header":")"
          << std::string(130, 'a') << R"(","footer":"","max_size":4096}])";
    }
    EXPECT_FALSE(CarvingEngine::setSignatureOverlay(pathToUtf8(longPat)));

    // 2. More than 2048 signatures (2049 entries)
    const auto tooMany = dir / "too_many.json";
    {
        std::ofstream f(tooMany, std::ios::binary);
        f << "[";
        for (int i = 0; i < 2049; ++i) {
            if (i > 0) f << ",";
            char hex[16]{};
            std::snprintf(hex, sizeof(hex), "%08x", static_cast<unsigned>(0xA0000000u + i));
            f << R"({"format":"S)" << i << R"(","extension":".s","category":"Misc","header":")"
              << hex << R"(","footer":"","max_size":4096})";
        }
        f << "]";
    }
    EXPECT_FALSE(CarvingEngine::setSignatureOverlay(pathToUtf8(tooMany)));
}
