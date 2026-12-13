#include "fs/refs_parser.h"
#include "fs/refs_integrity.h"
#include "fs/partition_scanner.h"
#include "byteback_io.h"
#include "byteback_recovery.h"
#include "recovery/validation.h"
#include <gtest/gtest.h>
#include <cstring>
#include <algorithm>
#include <fstream>
#include <filesystem>
#include <vector>

using namespace byteback;

namespace {

void writeLe16(std::vector<uint8_t>& img, size_t off, uint16_t v) {
    if (off + 2 > img.size()) img.resize(off + 2, 0);
    img[off] = static_cast<uint8_t>(v);
    img[off + 1] = static_cast<uint8_t>(v >> 8);
}

void writeLe32(std::vector<uint8_t>& img, size_t off, uint32_t v) {
    if (off + 4 > img.size()) img.resize(off + 4, 0);
    img[off] = static_cast<uint8_t>(v);
    img[off + 1] = static_cast<uint8_t>(v >> 8);
    img[off + 2] = static_cast<uint8_t>(v >> 16);
    img[off + 3] = static_cast<uint8_t>(v >> 24);
}

void writeLe64(std::vector<uint8_t>& img, size_t off, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        if (off + static_cast<size_t>(i) >= img.size()) img.resize(off + 8, 0);
        img[off + i] = static_cast<uint8_t>(v >> (8 * i));
    }
}

void writeRefsBoot(std::vector<uint8_t>& img) {
    std::memcpy(img.data() + 3, "ReFS\x00\x00\x00\x00", 8);
    std::memcpy(img.data() + 16, "FSRS", 4);
    writeLe32(img, 32, 512);
    writeLe32(img, 36, 8); // 4096-byte clusters
    img[510] = 0x55;
    img[511] = 0xAA;
}

void embedUtf16Name(uint8_t* page, size_t off, const char* ascii) {
    size_t i = 0;
    for (; ascii[i] != '\0'; ++i) {
        page[off + i * 2] = static_cast<uint8_t>(ascii[i]);
        page[off + i * 2 + 1] = 0;
    }
    page[off + i * 2] = 0;
    page[off + i * 2 + 1] = 0;
}

} // namespace

TEST(RefsParser, ProbeAndListFileFromMetadataPage) {
    constexpr uint32_t cluster = 4096;
    constexpr uint64_t superOff = 30ull * cluster;
    std::vector<uint8_t> img(superOff + cluster * 2, 0);
    writeRefsBoot(img);

    uint8_t* supb = img.data() + superOff;
    std::memcpy(supb, "SUPB", 4);
    writeLe32(img, superOff + 32, 0);

    uint8_t* page = img.data() + cluster;
    page[0] = 0x30;
    page[1] = 0x00;
    page[2] = 0x01;
    page[3] = 0x00;
    embedUtf16Name(page, 4, "report.docx");

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Refs);

    FileRecord found;
    bool sawFile = false;
    std::string volPath;
    std::atomic<bool> running{true};
    RefsParser refs;
    ASSERT_TRUE(refs.scan(reader, [&](const FileRecord& fr) {
        if (fr.source == "refs_volume") volPath = fr.path;
        if (fr.name == "report.docx") {
            sawFile = true;
            found = fr;
        }
    }, &running));
    EXPECT_TRUE(sawFile);
    EXPECT_EQ(volPath, "/refs-probe/");
    EXPECT_EQ(found.source, "refs_volume");
    EXPECT_TRUE(found.residentData.empty());

    const auto dest = (std::filesystem::temp_directory_path() / "byteback_refs_nameonly_out").string();
    std::filesystem::remove_all(dest);
    std::filesystem::create_directories(dest);
    RecoveryEngine engine;
    auto res = engine.recoverFile(reader, found, dest);
    EXPECT_FALSE(res.success);
    EXPECT_NE(res.error.find("discovery"), std::string::npos);
    std::filesystem::remove_all(dest);
}

TEST(RefsParser, RejectsNonRefsBoot) {
    std::vector<uint8_t> img(8192, 0);
    std::memcpy(img.data() + 3, "NTFS    ", 8);
    uint32_t bps = 0;
    uint32_t spc = 0;
    EXPECT_FALSE(probeRefsBoot(img.data(), img.size(), bps, spc));
}

TEST(RefsParser, DirentNamesAreDiscoveryOnlyNoResidentPayload) {
    constexpr uint32_t cluster = 4096;
    constexpr uint64_t superOff = 30ull * cluster;
    std::vector<uint8_t> img(superOff + cluster * 2, 0);
    writeRefsBoot(img);

    uint8_t* supb = img.data() + superOff;
    std::memcpy(supb, "SUPB", 4);
    writeLe32(img, superOff + 32, 0);
    const uint64_t supbCrc = refsCrc64Ecma(supb, 48);
    writeLe64(img, superOff + 48, supbCrc);

    uint8_t* page = img.data() + cluster;
    page[0] = 0x30;
    page[1] = 0x00;
    page[2] = 0x01;
    page[3] = 0x00;
    embedUtf16Name(page, 4, "integrity.txt");
    // Bytes past the name may look like the old fabricated trailer — the
    // parser must NOT turn them into recoverable resident data.
    const char payload[] = "refs integrity payload";
    const size_t payloadLen = sizeof(payload) - 1;
    writeLe64(img, cluster + 128, refsCrc64Ecma(reinterpret_cast<const uint8_t*>(payload), payloadLen));
    writeLe16(img, cluster + 136, static_cast<uint16_t>(payloadLen));
    std::memcpy(page + 144, payload, payloadLen);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord found;
    std::atomic<bool> running{true};
    RefsParser refs;
    ASSERT_TRUE(refs.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "integrity.txt") found = fr;
    }, &running));
    ASSERT_EQ(found.name, "integrity.txt");
    EXPECT_EQ(found.source, std::string("refs_volume"));
    EXPECT_TRUE(found.residentData.empty())
        << "ReFS dir names are discovery-only — no fabricated resident data";
    EXPECT_LE(found.confidence, 30);
    EXPECT_EQ(found.sizeBytes, 0u);
}

TEST(RefsParser, SupbChecksumFailureLowersVolumeConfidence) {
    constexpr uint32_t cluster = 4096;
    constexpr uint64_t superOff = 30ull * cluster;
    std::vector<uint8_t> img(superOff + cluster, 0);
    writeRefsBoot(img);
    uint8_t* supb = img.data() + superOff;
    std::memcpy(supb, "SUPB", 4);
    writeLe64(img, superOff + 48, 0xDEADBEEFCAFEBABEULL);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    int volConf = -1;
    std::atomic<bool> running{true};
    RefsParser refs;
    ASSERT_TRUE(refs.scan(reader, [&](const FileRecord& fr) {
        if (fr.source == "refs_volume") volConf = fr.confidence;
    }, &running));
    EXPECT_EQ(volConf, 35);
}

TEST(RefsParser, LinearProbeCapLabelsCappedPath) {
    g_refsLinearProbeClusters.store(2);
    struct Reset {
        ~Reset() { g_refsLinearProbeClusters.store(0); }
    } reset;

    constexpr uint32_t cluster = 4096;
    constexpr uint64_t superOff = 30ull * cluster;
    std::vector<uint8_t> img(superOff + cluster * 2, 0);
    writeRefsBoot(img);
    uint8_t* supb = img.data() + superOff;
    std::memcpy(supb, "SUPB", 4);
    writeLe32(img, superOff + 32, 0);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::string volPath;
    int volConf = -1;
    std::atomic<bool> running{true};
    RefsParser refs;
    ASSERT_TRUE(refs.scan(reader, [&](const FileRecord& fr) {
        if (fr.source == "refs_volume") {
            volPath = fr.path;
            volConf = fr.confidence;
        }
    }, &running));
    EXPECT_EQ(volPath, "/refs-probe-capped/");
    EXPECT_EQ(volConf, 35);
}

TEST(RefsParser, UnreadSupbIsSentinelNotMissingVolume) {
    constexpr uint32_t cluster = 4096;
    constexpr uint64_t superOff = 30ull * cluster;
    std::vector<uint8_t> img(superOff + cluster * 2, 0);
    writeRefsBoot(img);

    uint8_t* supb = img.data() + superOff;
    std::memcpy(supb, "SUPB", 4);
    writeLe32(img, superOff + 32, 0);

    uint8_t* page = img.data() + cluster;
    page[0] = 0x30;
    page[1] = 0x00;
    page[2] = 0x01;
    page[3] = 0x00;
    embedUtf16Name(page, 4, "report.docx");

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    // Cluster 30 = 30 * 4096 / 512 = sector 240, 8 sectors. Boot (sector 0)
    // stays readable so probeVolumeAt still says ReFS.
    reader.setMemoryFaultRange(240, 8);

    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Refs);

    bool sawFile = false;
    bool sawUnread = false;
    std::string volPath;
    std::atomic<bool> running{true};
    RefsParser refs;
    ASSERT_TRUE(refs.scan(reader, [&](const FileRecord& fr) {
        if (fr.source == "refs_volume") volPath = fr.path;
        if (fr.name == "report.docx") sawFile = true;
        if (fr.source == kRefsSupbUnreadSource) sawUnread = true;
    }, &running));
    EXPECT_TRUE(sawFile) << "unread ReFS SUPB must not hide a readable metadata page at cluster 1";
    EXPECT_TRUE(sawUnread);
    EXPECT_FALSE(volPath.empty());
}

TEST(RefsParser, BackupSupbUsedWhenPrimaryWiped) {
    constexpr uint32_t cluster = 4096;
    constexpr uint64_t superOff = 30ull * cluster;
    std::vector<uint8_t> img(superOff + cluster * 2, 0);
    writeRefsBoot(img);

    uint8_t* supb = img.data() + superOff;
    std::memcpy(supb, "SUPB", 4);
    writeLe32(img, superOff + 32, 0);

    const uint64_t backupOff = img.size() - cluster;
    std::memcpy(img.data() + backupOff, img.data() + superOff, cluster);
    std::memset(img.data() + superOff, 0, cluster);

    uint8_t* page = img.data() + cluster;
    page[0] = 0x30;
    page[1] = 0x00;
    page[2] = 0x01;
    page[3] = 0x00;
    embedUtf16Name(page, 4, "report.docx");

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    bool sawFile = false;
    std::atomic<bool> running{true};
    RefsParser refs;
    ASSERT_TRUE(refs.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "report.docx") sawFile = true;
    }, &running));
    EXPECT_TRUE(sawFile) << "ReFS backup SUPB at last cluster must restore listing";
}

TEST(RefsParser, BackupSupbUsedWhenPrimaryAndLastWiped) {
    constexpr uint32_t cluster = 4096;
    constexpr uint64_t superOff = 30ull * cluster;
    std::vector<uint8_t> img(superOff + cluster * 3, 0);
    writeRefsBoot(img);

    uint8_t* supb = img.data() + superOff;
    std::memcpy(supb, "SUPB", 4);
    writeLe32(img, superOff + 32, 0);

    const uint64_t lastOff = img.size() - cluster;
    const uint64_t last1Off = lastOff - cluster;
    std::memcpy(img.data() + last1Off, img.data() + superOff, cluster);
    std::memset(img.data() + superOff, 0, cluster);

    uint8_t* page = img.data() + cluster;
    page[0] = 0x30;
    page[1] = 0x00;
    page[2] = 0x01;
    page[3] = 0x00;
    embedUtf16Name(page, 4, "report.docx");

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    bool sawFile = false;
    std::atomic<bool> running{true};
    RefsParser refs;
    ASSERT_TRUE(refs.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "report.docx") sawFile = true;
    }, &running));
    EXPECT_TRUE(sawFile) << "ReFS backup SUPB at last-1 cluster must restore listing when last is empty";
}

TEST(RefsParser, UnreadMetadataPageIsSentinelNotEmptyListing) {
    constexpr uint32_t cluster = 4096;
    constexpr uint64_t superOff = 30ull * cluster;
    std::vector<uint8_t> img(superOff + cluster * 2, 0);
    writeRefsBoot(img);

    uint8_t* supb = img.data() + superOff;
    std::memcpy(supb, "SUPB", 4);
    writeLe32(img, superOff + 32, 0);

    uint8_t* page = img.data() + cluster;
    page[0] = 0x30;
    page[1] = 0x00;
    page[2] = 0x01;
    page[3] = 0x00;
    embedUtf16Name(page, 4, "report.docx");

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    // Cluster 1 = sector 8, 8 sectors. SUPB at cluster 30 stays readable.
    reader.setMemoryFaultRange(8, 8);

    bool sawFile = false;
    bool sawUnread = false;
    bool sawVolume = false;
    std::atomic<bool> running{true};
    RefsParser refs;
    ASSERT_TRUE(refs.scan(reader, [&](const FileRecord& fr) {
        if (fr.source == "refs_volume" && fr.name == "ReFS_Volume") sawVolume = true;
        if (fr.name == "report.docx") sawFile = true;
        if (fr.source == kRefsPageUnreadSource) sawUnread = true;
    }, &running));
    EXPECT_TRUE(sawVolume);
    EXPECT_FALSE(sawFile) << "unread ministore page must not parse zeros as a missing report.docx";
    EXPECT_TRUE(sawUnread);
}

TEST(RefsParser, UnreadProbeDataClusterIsNotSentinelWhenPageParsed) {
    constexpr uint32_t cluster = 4096;
    constexpr uint64_t superOff = 30ull * cluster;
    std::vector<uint8_t> img(superOff + cluster * 3, 0);
    writeRefsBoot(img);

    uint8_t* supb = img.data() + superOff;
    std::memcpy(supb, "SUPB", 4);
    writeLe32(img, superOff + 32, 0);

    uint8_t* page = img.data() + cluster;
    page[0] = 0x30;
    page[1] = 0x00;
    page[2] = 0x01;
    page[3] = 0x00;
    embedUtf16Name(page, 4, "report.docx");

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    // Cluster 2 = sector 16. Cluster 1 (report.docx) stays readable.
    reader.setMemoryFaultRange(16, 8);

    bool sawFile = false;
    bool sawUnread = false;
    std::atomic<bool> running{true};
    RefsParser refs;
    ASSERT_TRUE(refs.scan(reader, [&](const FileRecord& fr) {
        if (fr.name == "report.docx") sawFile = true;
        if (fr.source == kRefsPageUnreadSource) sawUnread = true;
    }, &running));
    EXPECT_TRUE(sawFile);
    EXPECT_FALSE(sawUnread) << "unread non-metadata cluster after a parsed page is not an empty listing";
}

// ---------------------------------------------------------------------------
// Checkpointed ministore walk (synthetic v3.4 image)
// ---------------------------------------------------------------------------

#include "refs_v3_fixture.h"

namespace {

struct RefsV3ScanResult {
    std::vector<FileRecord> files;
    std::string volPath;
};

RefsV3ScanResult scanV3Image(std::vector<uint8_t> img, DiskReader& out) {
    out.attachMemoryVolume(std::move(img));
    RefsV3ScanResult res;
    std::atomic<bool> running{true};
    RefsParser refs;
    refs.scan(out, [&](const FileRecord& fr) {
        if (fr.source == "refs_volume") {
            res.volPath = fr.path;
        } else if (fr.id >= 0 && !fr.name.empty()) {
            res.files.push_back(fr);
        }
    }, &running);
    return res;
}

const FileRecord* findFile(const RefsV3ScanResult& res, const std::string& path) {
    for (const auto& f : res.files) {
        if (f.path == path) return &f;
    }
    return nullptr;
}

std::vector<uint8_t> makePattern(size_t n, uint8_t seed) {
    std::vector<uint8_t> out(n);
    for (size_t i = 0; i < n; ++i) out[i] = static_cast<uint8_t>(seed + i * 7);
    return out;
}

} // namespace

TEST(RefsV3Tree, WalksCheckpointTreeAndListsFiles) {
    const char hello[] = "Hello, ReFS!";
    std::vector<uint8_t> helloPayload(hello, hello + sizeof(hello) - 1);
    std::vector<uint8_t> ext1 = makePattern(8192, 3);
    std::vector<uint8_t> ext2 = makePattern(4096, 91);
    std::vector<uint8_t> img = refsfixture::buildImage(helloPayload, ext1, ext2, 9000);

    DiskReader reader;
    RefsV3ScanResult res = scanV3Image(std::move(img), reader);

    EXPECT_EQ(res.volPath, "/refs-tree/");

    const FileRecord* hello_rec = findFile(res, "/hello.txt");
    ASSERT_NE(hello_rec, nullptr) << "resident file missing from tree walk";
    EXPECT_EQ(hello_rec->source, "refs_file");
    EXPECT_EQ(hello_rec->sizeBytes, sizeof(hello) - 1);
    ASSERT_EQ(hello_rec->residentData.size(), sizeof(hello) - 1);
    EXPECT_TRUE(std::equal(hello_rec->residentData.begin(), hello_rec->residentData.end(), hello));

    const FileRecord* nested = findFile(res, "/subdir/nested.bin");
    ASSERT_NE(nested, nullptr) << "nested non-resident file missing";
    EXPECT_EQ(nested->sizeBytes, 9000u);
    ASSERT_EQ(nested->runs.size(), 2u);
}

TEST(RefsV3Tree, ContainerTranslationResolvesDataRuns) {
    const char hello[] = "x";
    std::vector<uint8_t> helloPayload(hello, hello + 1);
    std::vector<uint8_t> ext1 = makePattern(8192, 3);
    std::vector<uint8_t> ext2 = makePattern(4096, 91);
    std::vector<uint8_t> img = refsfixture::buildImage(helloPayload, ext1, ext2, 9000);

    DiskReader reader;
    RefsV3ScanResult res = scanV3Image(std::move(img), reader);
    const FileRecord* nested = findFile(res, "/subdir/nested.bin");
    ASSERT_NE(nested, nullptr);
    ASSERT_EQ(nested->runs.size(), 2u);

    // Virtual band 1 block 0 -> physical cluster 100; block 3 -> cluster 103.
    using L = refsfixture::V3Layout;
    EXPECT_EQ(nested->runs[0].startSector, L::kDataPhysBase * refsfixture::kCluster / 512);
    EXPECT_EQ(nested->runs[0].sectorCount, 2u * refsfixture::kCluster / 512);
    EXPECT_EQ(nested->runs[1].startSector, (L::kDataPhysBase + 3) * refsfixture::kCluster / 512);
}

TEST(RefsV3Tree, RootDirNodeSpansMultipleFragments) {
    // 3900-byte resident payload pushes the root directory node body past the
    // first 4 KiB fragment — the parser must assemble fragments 50+51.
    std::vector<uint8_t> helloPayload = makePattern(3900, 11);
    std::vector<uint8_t> ext1 = makePattern(64, 3);
    std::vector<uint8_t> ext2 = makePattern(64, 91);
    std::vector<uint8_t> img = refsfixture::buildImage(helloPayload, ext1, ext2, 64);

    DiskReader reader;
    RefsV3ScanResult res = scanV3Image(std::move(img), reader);
    const FileRecord* hello_rec = findFile(res, "/hello.txt");
    ASSERT_NE(hello_rec, nullptr) << "multi-fragment directory node not assembled";
    EXPECT_EQ(hello_rec->residentData.size(), 3900u);
    EXPECT_TRUE(std::equal(hello_rec->residentData.begin(), hello_rec->residentData.end(),
                           helloPayload.begin()));

    // The second directory entry lives past the fragment boundary.
    const FileRecord* nested = findFile(res, "/subdir/nested.bin");
    EXPECT_NE(nested, nullptr);
}

TEST(RefsV3Tree, OlderCheckpointYieldsDeletedFilesAtLowerConfidence) {
    const char hello[] = "y";
    std::vector<uint8_t> helloPayload(hello, hello + 1);
    std::vector<uint8_t> ext1 = makePattern(64, 3);
    std::vector<uint8_t> ext2 = makePattern(64, 91);
    std::vector<uint8_t> img = refsfixture::buildImage(helloPayload, ext1, ext2, 64);

    DiskReader reader;
    RefsV3ScanResult res = scanV3Image(std::move(img), reader);

    const FileRecord* del = findFile(res, "/deleted.txt");
    ASSERT_NE(del, nullptr) << "deleted file from older checkpoint missing";
    EXPECT_EQ(del->source, "refs_file_stale");
    EXPECT_LE(del->confidence, 48);
    const char want[] = "I was deleted";
    ASSERT_EQ(del->residentData.size(), sizeof(want) - 1);
    EXPECT_TRUE(std::equal(del->residentData.begin(), del->residentData.end(), want));

    // Files present in both checkpoints must appear once, at primary confidence.
    int helloCount = 0;
    for (const auto& f : res.files) {
        if (f.path == "/hello.txt") {
            ++helloCount;
            EXPECT_EQ(f.confidence, 85);
        }
    }
    EXPECT_EQ(helloCount, 1);
}

TEST(RefsV3Tree, RecoversNestedFileByteExactAcrossContainers) {
    const char hello[] = "z";
    std::vector<uint8_t> helloPayload(hello, hello + 1);
    std::vector<uint8_t> ext1 = makePattern(8192, 3);
    std::vector<uint8_t> ext2 = makePattern(4096, 91);
    std::vector<uint8_t> img = refsfixture::buildImage(helloPayload, ext1, ext2, 9000);

    DiskReader reader;
    RefsV3ScanResult res = scanV3Image(std::move(img), reader);
    const FileRecord* nested = findFile(res, "/subdir/nested.bin");
    ASSERT_NE(nested, nullptr);

    const auto dest = (std::filesystem::temp_directory_path() / "byteback_refs_v3_out").string();
    std::error_code ec;
    std::filesystem::remove_all(dest, ec);
    std::filesystem::create_directories(dest);
    RecoveryEngine engine;
    auto rec = engine.recoverFile(reader, *nested, dest);
    ASSERT_TRUE(rec.success) << rec.error;

    const std::string outPath = dest + "/nested.bin";
    std::ifstream in(outPath, std::ios::binary);
    ASSERT_TRUE(in.good());
    std::vector<uint8_t> got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    ASSERT_EQ(got.size(), 9000u);
    // First 8192 bytes from extent 1, bytes 8192..9000 from extent 2.
    EXPECT_TRUE(std::equal(got.begin(), got.begin() + 8192, ext1.begin()));
    EXPECT_TRUE(std::equal(got.begin() + 8192, got.end(), ext2.begin()));
    in.close();
    std::filesystem::remove_all(dest, ec);
}

TEST(RefsV3Tree, BranchNodesRecurseToLeaves) {
    // Rebuild the objects tree as a two-level tree: root (level 1) with one
    // branch record pointing at the leaf. Everything else unchanged.
    const char hello[] = "q";
    std::vector<uint8_t> helloPayload(hello, hello + 1);
    std::vector<uint8_t> ext1 = makePattern(64, 3);
    std::vector<uint8_t> ext2 = makePattern(64, 91);
    std::vector<uint8_t> img = refsfixture::buildImage(helloPayload, ext1, ext2, 64);

    using namespace refsfixture;
    using L = V3Layout;

    // Leaf at cluster 45 holding both object records; branch root at 40.
    Rec objRoot;
    objRoot.key = objectKey(L::kObjRoot);
    objRoot.val = objectValue(L::kRootDirA, L::kRootDirB);
    Rec objSubdir;
    objSubdir.key = objectKey(L::kObjSubdir);
    objSubdir.val = objectValue(L::kSubDir);
    std::vector<uint8_t> leafBody = buildNodeBody(0, 0x02, {}, {objRoot, objSubdir});
    writeMetaBlock(img, 45, "MSB+", 45, leafBody);

    Rec branch;
    branch.key = objectKey(0); // branch keys are separators; content irrelevant
    branch.val = blockRef(45); // branch value = block reference at +0
    std::vector<uint8_t> branchBody = buildNodeBody(1, 0x03, {}, {branch});
    writeMetaBlock(img, L::kObjectsRoot, "MSB+", L::kObjectsRoot, branchBody);

    DiskReader reader;
    RefsV3ScanResult res = scanV3Image(std::move(img), reader);
    EXPECT_NE(findFile(res, "/hello.txt"), nullptr) << "branch recursion failed";
    EXPECT_NE(findFile(res, "/subdir/nested.bin"), nullptr);
}
