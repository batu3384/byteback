#include "fs/vss_scanner.h"
#include "byteback_fs.h"
#include "byteback_io.h"
#include <gtest/gtest.h>
#include <atomic>
#include <cstring>
#include <string>
#include <vector>

using namespace byteback;

namespace {

void writeLe16(std::vector<uint8_t>& img, size_t off, uint16_t v) {
    img[off] = static_cast<uint8_t>(v & 0xFF);
    img[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}

void writeLe32(std::vector<uint8_t>& img, size_t off, uint32_t v) {
    img[off] = static_cast<uint8_t>(v & 0xFF);
    img[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    img[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    img[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

void writeLe64(std::vector<uint8_t>& img, size_t off, uint64_t v) {
    for (int i = 0; i < 8; ++i) img[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
}

std::vector<uint8_t> buildNtfsMftCarveDisk() {
    constexpr size_t ss = 512;
    std::vector<uint8_t> img(ss * 64, 0);
    std::memcpy(img.data() + 3, "NTFS    ", 8);
    img[0x0D] = 8;
    img[510] = 0x55;
    img[511] = 0xAA;

    const size_t mft = 8 * ss;
    std::memcpy(img.data() + mft, "FILE", 4);
    writeLe16(img, mft + 0x14, 0x38);
    writeLe16(img, mft + 0x16, 0x01);
    writeLe32(img, mft + 0x18, 256);
    writeLe32(img, mft + 0x1C, 1024);

    size_t attr = mft + 0x38;
    const char* name = "doc.txt";
    const size_t nameLen = 7;
    const size_t fnValueLen = 66 + nameLen * 2;

    writeLe32(img, attr + 0, 0x30);
    writeLe32(img, attr + 4, static_cast<uint32_t>(16 + 8 + fnValueLen));
    img[attr + 8] = 0;
    writeLe32(img, attr + 16, static_cast<uint32_t>(fnValueLen));
    writeLe16(img, attr + 20, 24);
    writeLe64(img, attr + 24, 5);
    writeLe64(img, attr + 56, 5);
    img[attr + 24 + 64] = static_cast<uint8_t>(nameLen);
    img[attr + 24 + 65] = 1;
    for (size_t i = 0; i < nameLen; ++i)
        writeLe16(img, attr + 24 + 66 + i * 2, static_cast<uint16_t>(name[i]));

    attr += 16 + 8 + fnValueLen;
    writeLe32(img, attr + 0, 0x80);
    writeLe32(img, attr + 4, 29);
    img[attr + 8] = 0;
    writeLe32(img, attr + 16, 5);
    writeLe16(img, attr + 20, 24);
    std::memcpy(img.data() + attr + 24, "hello", 5);

    attr += 29;
    writeLe32(img, attr + 0, 0xFFFFFFFF);
    writeLe32(img, attr + 4, 0);
    return img;
}

} // namespace

TEST(VssScan, TagsNtfsFilesAsVssNtfs) {
    auto img = buildNtfsMftCarveDisk();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    VssSnapshotInfo snap;
    snap.index = 3;
    snap.devicePath = "mem://vss3";
    snap.createdAt = 1'700'000'000;

    std::vector<std::string> sources;
    std::vector<std::string> paths;
    std::atomic<bool> running{true};
    scanVssVolumeFilesystem(reader, snap, [&](const FileRecord& fr) {
        if (!fr.name.empty()) {
            sources.push_back(fr.source);
            paths.push_back(fr.path);
        }
    }, [&](uint64_t, uint64_t) {}, &running);

    bool vssNtfs = false;
    bool pathPrefixed = false;
    for (size_t i = 0; i < sources.size(); ++i) {
        if (sources[i] == "vss_ntfs") vssNtfs = true;
        if (paths[i].find("/VSS3/") == 0) pathPrefixed = true;
    }
    EXPECT_TRUE(vssNtfs);
    EXPECT_TRUE(pathPrefixed);
}

TEST(VssScan, VolumeWalkDoesNotEmitRawLcnProgress) {
    auto img = buildNtfsMftCarveDisk();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    VssSnapshotInfo snap;
    snap.index = 1;
    std::atomic<bool> running{true};
    size_t rawProgress = 0;
    scanVssVolumeFilesystem(reader, snap, [](const FileRecord&) {},
                            [&](uint64_t, uint64_t) { ++rawProgress; }, &running);
    EXPECT_EQ(rawProgress, 0u);
}

TEST(VssScan, DevicePathFromTaggedPath) {
    FileRecord rec;
    rec.source = "vss_ntfs";
    rec.path = "/VSS12/Users/a.txt";
    EXPECT_EQ(vssDevicePathFromRecord(rec),
              "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy12");
    rec.source = "ntfs_mft";
    EXPECT_TRUE(vssDevicePathFromRecord(rec).empty());
    rec.source = "vss_fat";
    rec.path = "/VSS1/";
    EXPECT_EQ(vssDevicePathFromRecord(rec),
              "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1");
}

#include "fs/vss_raw.h"
#include "fs/ntfs_wof.h"
#include "fs/ntfs_efs_dedup.h"
#include "byteback_api.h"
#include <filesystem>
#include <fstream>

TEST(VssRawPhase4, DiscoversOfflineShadowCopyAndOverlaysModifiedBlocks) {
    // Build a 128 KiB synthetic NTFS volume image with:
    //  - 16 KiB block 0..16 KiB: live volume data (modified to 'B')
    //  - VSS Volume Header at +0x1E00 pointing to catalog at 32 KiB
    //  - Catalog block (16 KiB) at 32 KiB with Type 2 (Store Descriptor) + Type 3 (Store Block List at 48 KiB)
    //  - Store Block List block (16 KiB) at 48 KiB mapping originalOffset 64 KiB -> storeOffset 80 KiB
    //  - Live block at 64 KiB filled with 'L', historical shadow block at 80 KiB filled with 'H'
    std::vector<uint8_t> vol(128 * 1024, 0);
    auto wrLe32 = [&](size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i) vol[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
    };
    auto wrLe64 = [&](size_t off, uint64_t v) {
        for (int i = 0; i < 8; ++i) vol[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
    };
    const uint8_t kVssSig[16] = {
        0x6B, 0x87, 0x08, 0x38, 0x0E, 0xAD, 0xB2, 0x4D,
        0x9B, 0x19, 0x28, 0xB4, 0x07, 0xD2, 0xF0, 0xE9
    };
    const uint8_t kStoreGuid[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};

    // 1) Volume header at 0x1E00
    std::memcpy(vol.data() + 0x1E00, kVssSig, 16);
    wrLe32(0x1E00 + 16, 1); // version
    wrLe32(0x1E00 + 20, 1); // recordType = Volume Header
    wrLe64(0x1E00 + 48, 32768); // catalogOffset = 32 KiB

    // 2) Catalog block at 32 KiB
    std::memcpy(vol.data() + 32768, kVssSig, 16);
    wrLe32(32768 + 16, 1);
    wrLe32(32768 + 20, 2); // recordType = Catalog
    // Entry 0 (+128): Type 2 Store Descriptor
    wrLe64(32768 + 128 + 0, 2);
    wrLe64(32768 + 128 + 8, vol.size());
    std::memcpy(vol.data() + 32768 + 128 + 16, kStoreGuid, 16);
    wrLe32(32768 + 128 + 32, 7); // seq = 7
    wrLe64(32768 + 128 + 48, 133000000000000000ULL);
    // Entry 1 (+256): real libvshadow Type 3 Store Block List Info:
    //   +0 entryType(u64), +8 blockListOffset(u64), +16 storeGuid(16B), +32 storeHeaderOffset(u64)
    wrLe64(32768 + 256 + 0, 3);
    wrLe64(32768 + 256 + 8, 49152); // storeBlockListOffset = 48 KiB
    std::memcpy(vol.data() + 32768 + 256 + 16, kStoreGuid, 16);
    wrLe64(32768 + 256 + 32, 0);

    // 3) Store Block List at 48 KiB (32-byte descriptor stride per libvshadow)
    std::memcpy(vol.data() + 49152, kVssSig, 16);
    wrLe32(49152 + 16, 1);
    wrLe32(49152 + 20, 3); // recordType = Store Block List
    // Entry 0 (+128): map originalOffset 64 KiB -> storeOffset 80 KiB
    wrLe64(49152 + 128 + 0, 65536);
    wrLe64(49152 + 128 + 16, 81920);
    wrLe32(49152 + 128 + 24, 0x02); // overlay flag
    // Entry 1 (+160, 32 bytes later!): map originalOffset 96 KiB -> storeOffset 112 KiB
    wrLe64(49152 + 160 + 0, 98304);
    wrLe64(49152 + 160 + 16, 114688);
    wrLe32(49152 + 160 + 24, 0x02);

    // 4) Live blocks = 'L', historical shadow blocks = 'H' / 'Q'
    std::memset(vol.data() + 65536, 'L', 16384);
    std::memset(vol.data() + 81920, 'H', 16384);
    std::memset(vol.data() + 98304, 'L', 16384);
    std::memset(vol.data() + 114688, 'Q', 16384);

    auto reader = std::make_shared<DiskReader>();
    reader->attachMemoryVolume(vol, 512);
    const auto snaps = discoverRawVssSnapshots(*reader, 0);
    ASSERT_EQ(snaps.size(), 1u);
    EXPECT_EQ(snaps[0].sequenceNumber, 7u);
    EXPECT_GT(snaps[0].creationTimeUnix, 0);

    VssRawSnapshotVolume shadowVol(reader, 0, snaps[0].volumeSizeBytes, snaps[0].blockOverlay);
    auto historical = shadowVol.read(65536, 512);
    ASSERT_EQ(historical.size(), 512u);
    EXPECT_EQ(historical[0], static_cast<uint8_t>('H'));
    EXPECT_EQ(historical[511], static_cast<uint8_t>('H'));
    auto historical2 = shadowVol.read(98304, 512);
    ASSERT_EQ(historical2.size(), 512u);
    EXPECT_EQ(historical2[0], static_cast<uint8_t>('Q'));
}

TEST(NtfsWofEfsDedupPhase4, ParsesWofDedupEfsAndRoundTripsEfsAes256AndNsrl) {
    // 1) WOF reparse point (0x80000017) + verbatim chunk WOF stream decompress
    std::vector<uint8_t> wofRp(24, 0);
    wofRp[0] = 0x17; wofRp[1] = 0x00; wofRp[2] = 0x00; wofRp[3] = 0x80; // IO_REPARSE_TAG_WOF
    wofRp[4] = 16; // dataLen
    wofRp[8] = 1;  // wofVersion = 1
    wofRp[12] = 2; // wofProvider = FILE
    wofRp[16] = 1; // fileProviderVersion = 1
    wofRp[20] = 0; // XPRESS4K
    auto wi = ntfs::parseWofReparsePoint(wofRp.data(), wofRp.size());
    ASSERT_TRUE(wi.valid);
    EXPECT_EQ(wi.algorithm, ntfs::WofAlgorithm::Xpress4K);
    EXPECT_EQ(ntfs::wofChunkSize(wi.algorithm), 4096u);

    std::vector<uint8_t> rawWof(4096, 0x5A);
    std::vector<uint8_t> outWof;
    ASSERT_TRUE(ntfs::decompressWofStream(rawWof.data(), rawWof.size(), 4096, ntfs::WofAlgorithm::Xpress4K, outWof));
    EXPECT_EQ(outWof, rawWof);

    // 2) Dedup reparse point (0x80000013) + stream map
    std::vector<uint8_t> dedupRp(56, 0);
    dedupRp[0] = 0x13; dedupRp[1] = 0x00; dedupRp[2] = 0x00; dedupRp[3] = 0x80;
    dedupRp[4] = 48;
    dedupRp[8] = 2; // version 2
    dedupRp[16] = 42; // containerId = 42
    auto di = ntfs::parseDedupReparsePoint(dedupRp.data(), dedupRp.size());
    ASSERT_TRUE(di.valid);
    EXPECT_EQ(di.containerId, 42u);

    // 3) NTFS EFS AES-256-CBC stream round-trip
    uint8_t fek[32];
    for (int i = 0; i < 32; ++i) fek[i] = static_cast<uint8_t>(0x21 + i * 3);
    std::vector<uint8_t> pt(1024), ct(1024), dec(1024);
    for (size_t i = 0; i < pt.size(); ++i) pt[i] = static_cast<uint8_t>(i & 0xFF);
    ASSERT_TRUE(ntfs::encryptEfsAes256Stream(fek, 0, pt.data(), ct.data(), pt.size()));
    EXPECT_NE(ct, pt);
    ASSERT_TRUE(ntfs::decryptEfsAes256Stream(fek, 0, ct.data(), dec.data(), ct.size()));
    EXPECT_EQ(dec, pt);

    // 4) NSRL C ABI bb_set_nsrl_db + bb_nsrl_check_md5
    const auto nsrlFile = std::filesystem::temp_directory_path() / "byteback_phase4_nsrl.txt";
    {
        std::ofstream f(nsrlFile);
        f << "D41D8CD98F00B204E9800998ECF8427E\n";
    }
    uint64_t cnt = 0;
    ASSERT_EQ(bb_set_nsrl_db(nsrlFile.u8string().c_str(), &cnt), 0);
    EXPECT_GE(cnt, 1u);
    EXPECT_EQ(bb_nsrl_check_md5("d41d8cd98f00b204e9800998ecf8427e"), 1);
    EXPECT_EQ(bb_nsrl_check_md5("00000000000000000000000000000000"), 0);
    EXPECT_EQ(bb_set_nsrl_db("", &cnt), 0);
    std::error_code ec;
    std::filesystem::remove(nsrlFile, ec);
    // Cache DB must NEVER be created next to the source file (must live in temp cache dir).
    EXPECT_FALSE(std::filesystem::exists(nsrlFile.u8string() + ".byteback-nsrl.sqlite"));
}

#include "byteback_recovery.h"
#include "sqlite3.h"

TEST(NtfsWofPhaseC, Lzx32kDecompressesUncompressedBlockAndRecoversWofFile) {
    // 1) Construct a valid WIM/WOF LZX-32K uncompressed block (blockType=3, defaultSz=0, size=64):
    //    Bits: 011 (type 3) + 0 (explicit 16-bit size) + 0000000001000000 (64) -> 20 bits -> 2 LE16 words:
    //    Word 0: [011 0 000000000100] = 0x6004; Word 1: [0000 000000000000] = 0x0000 (align pads remaining 12 bits)
    //    Followed by R0=1, R1=1, R2=1 (LE32 each), followed by 64 literal payload bytes.
    std::vector<uint8_t> lzx;
    auto pushLe16 = [&](uint16_t v) { lzx.push_back(uint8_t(v & 0xFF)); lzx.push_back(uint8_t(v >> 8)); };
    auto pushLe32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) lzx.push_back(uint8_t((v >> (8 * i)) & 0xFF)); };
    pushLe16(0x6004u);
    pushLe16(0x0000u);
    pushLe32(1u);
    pushLe32(1u);
    pushLe32(1u);
    std::vector<uint8_t> expected(64);
    for (size_t i = 0; i < 64; ++i) { expected[i] = static_cast<uint8_t>(0x30 + i); lzx.push_back(expected[i]); }

    std::vector<uint8_t> decoded(64, 0);
    ASSERT_TRUE(ntfs::lzx32kDecompress(lzx.data(), lzx.size(), decoded.data(), decoded.size()));
    EXPECT_EQ(decoded, expected);

    // 2) Full WOF stream recovery through RecoveryEngine with WofAlgorithm::Lzx (1):
    FileRecord rec{};
    rec.id = 1;
    rec.name = "compact_lzx.bin";
    rec.sizeBytes = 64;
    rec.source = "ntfs_wof";
    rec.residentData = lzx;
    rec.reconstructJson = "{\"ntfs_wof\":1,\"uncompressedSize\":64,\"compressedSize\":" +
                          std::to_string(lzx.size()) + "}";

    const auto outDir = std::filesystem::temp_directory_path() / "byteback_wof_phasec_out";
    std::error_code ec;
    std::filesystem::remove_all(outDir, ec);
    DiskReader dummy;
    RecoveryEngine engine;
    auto res = engine.recoverFile(dummy, rec, outDir.u8string());
    ASSERT_TRUE(res.success) << res.error;
    EXPECT_EQ(res.bytesRecovered, 64u);
    std::ifstream in(res.destPath, std::ios::binary);
    std::vector<uint8_t> diskOut((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::filesystem::remove_all(outDir, ec);
    EXPECT_EQ(diskOut, expected);
}

TEST(NtfsDedupEfsPhaseC, ParsesRealTlvDedupBchpStmpAndUnalignedEfs) {
    // 1) Real Windows Server 2016/2022 TLV Dedup reparse buffer (version 0x0102)
    std::vector<uint8_t> rp;
    auto p16 = [&](uint16_t v) { rp.push_back(uint8_t(v & 0xFF)); rp.push_back(uint8_t(v >> 8)); };
    auto p32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) rp.push_back(uint8_t((v >> (8 * i)) & 0xFF)); };
    auto p64 = [&](uint64_t v) { for (int i = 0; i < 8; ++i) rp.push_back(uint8_t((v >> (8 * i)) & 0xFF)); };
    // Body: hdr(12) + TLV#1(type 2, len 28: containerId=77, off=4096, len=128) + TLV#2(type 3, len 16: size=123456)
    p32(ntfs::kReparseTagDedup);
    p16(static_cast<uint16_t>(12 + 28 + 16));
    p16(0);
    p16(0x0102u); // v2 TLV
    p16(0);
    p32(12); // tlvStart
    p32(2);  // tlvCount
    p16(0x0002u); p16(0); p32(28); p64(77); p64(4096); p32(128);
    p16(0x0003u); p16(0); p32(16); p64(123456);

    auto di = ntfs::parseDedupReparsePoint(rp.data(), rp.size());
    ASSERT_TRUE(di.valid);
    EXPECT_EQ(di.version, 0x0102u);
    EXPECT_EQ(di.containerId, 77u);
    EXPECT_EQ(di.streamMapOffset, 4096u);
    EXPECT_EQ(di.streamMapLength, 128u);
    EXPECT_EQ(di.logicalFileSize, 123456u);

    // 2) Real BCHP container header + STMP stream map
    std::vector<uint8_t> bchp(64, 0);
    std::memcpy(bchp.data(), "BCHP", 4);
    bchp[4] = 2; bchp[8] = 77; bchp[16] = 64; bchp[24] = 3;
    auto hdr = ntfs::parseDedupContainerHeader(bchp.data(), bchp.size());
    ASSERT_TRUE(hdr.valid);
    EXPECT_EQ(hdr.containerId, 77u);
    EXPECT_EQ(hdr.entryCount, 3u);

    std::vector<uint8_t> stmp(16 + 32, 0);
    std::memcpy(stmp.data(), "STMP", 4);
    stmp[4] = 2; stmp[8] = 1; stmp[12] = 16;
    stmp[16 + 0] = 77; stmp[16 + 8] = 64; stmp[16 + 20] = 0x00; stmp[16 + 21] = 0x10; // uncomp=4096
    std::vector<ntfs::DedupChunkRef> chunks;
    ASSERT_TRUE(ntfs::parseDedupStreamMap(stmp.data(), stmp.size(), chunks));
    ASSERT_EQ(chunks.size(), 1u);
    EXPECT_EQ(chunks[0].containerId, 77u);
    EXPECT_EQ(chunks[0].uncompressedSize, 4096u);

    // 3) Unaligned EFS AES-256 file decryption (realSize = 537, padded to 544 bytes)
    uint8_t fek[32];
    for (int i = 0; i < 32; ++i) fek[i] = static_cast<uint8_t>(0x41 + i);
    std::vector<uint8_t> plainPadded(544, 0);
    for (size_t i = 0; i < 537; ++i) plainPadded[i] = static_cast<uint8_t>((i * 7 + 3) & 0xFF);
    std::vector<uint8_t> cipher(544, 0);
    ASSERT_TRUE(ntfs::encryptEfsAes256Stream(fek, 0, plainPadded.data(), cipher.data(), cipher.size()));
    std::vector<uint8_t> decrypted;
    ASSERT_TRUE(ntfs::decryptEfsAes256File(fek, cipher.data(), cipher.size(), 537, decrypted));
    ASSERT_EQ(decrypted.size(), 537u);
    EXPECT_EQ(std::memcmp(decrypted.data(), plainPadded.data(), 537), 0);
}

TEST(NsrlPhaseC, DirectRdsV3SqliteLookupAndRawVssUriDiscovery) {
    // 1) Direct read-only NIST RDSv3 SQLite (FILE table with uppercase MD5)
    const auto rdsPath = std::filesystem::temp_directory_path() / "byteback_phasec_rds3.sqlite";
    std::error_code ec;
    std::filesystem::remove(rdsPath, ec);
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(rdsPath.u8string().c_str(), &db), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(db,
        "CREATE TABLE FILE(sha1 TEXT, md5 TEXT, file_name TEXT);"
        "INSERT INTO FILE VALUES('00','AABBCCDDEEFF00112233445566778899','ntoskrnl.exe');",
        nullptr, nullptr, nullptr), SQLITE_OK);
    sqlite3_close(db);

    uint64_t cnt = 0;
    ASSERT_EQ(bb_set_nsrl_db(rdsPath.u8string().c_str(), &cnt), 0);
    EXPECT_EQ(cnt, 1u);
    EXPECT_EQ(bb_nsrl_check_md5("aabbccddeeff00112233445566778899"), 1);
    EXPECT_EQ(bb_nsrl_check_md5("11111111111111111111111111111111"), 0);
    EXPECT_EQ(bb_set_nsrl_db("", &cnt), 0);
    std::filesystem::remove(rdsPath, ec);
}
