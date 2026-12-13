#include "byteback_recovery.h"
#include "byteback_io.h"
#include "byteback_db.h"
#include "carver/file_validators.h"
#include "recovery/validation.h"
#include "fs/virtual_raid.h"
#include "fixtures/volume_fixtures.h"
#include "test_temp_path.h"
#include <gtest/gtest.h>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <system_error>
#include <vector>

using namespace byteback;

class RecoveryEngineTest : public ::testing::Test {
protected:
    void SetUp() override {
        dest_ = bytebackTestTemp("byteback_test").string();
        std::filesystem::create_directories(dest_);
    }
    void TearDown() override {
        std::filesystem::remove_all(dest_);
    }

    std::string dest_;
};

namespace {

std::vector<uint8_t> minimalJpegBytes() {
    std::vector<uint8_t> jpeg;
    jpeg.push_back(0xFF);
    jpeg.push_back(0xD8);
    jpeg.push_back(0xFF);
    jpeg.push_back(0xDB);
    jpeg.push_back(0x00);
    jpeg.push_back(0x03);
    jpeg.push_back(0x00);
    // SOF0: 8x8 single-component — repair passes require a frame header.
    jpeg.push_back(0xFF);
    jpeg.push_back(0xC0);
    jpeg.push_back(0x00);
    jpeg.push_back(0x0B);
    jpeg.push_back(0x08);
    jpeg.push_back(0x00);
    jpeg.push_back(0x08);
    jpeg.push_back(0x00);
    jpeg.push_back(0x08);
    jpeg.push_back(0x01);
    jpeg.push_back(0x01);
    jpeg.push_back(0x11);
    jpeg.push_back(0x00);
    jpeg.push_back(0xFF);
    jpeg.push_back(0xDA);
    jpeg.push_back(0x00);
    jpeg.push_back(0x02);
    for (int i = 0; i < 20; ++i) jpeg.push_back(0x11);
    jpeg.push_back(0xFF);
    jpeg.push_back(0xD9);
    return jpeg;
}

} // namespace

TEST_F(RecoveryEngineTest, CarverSourceGetsValidationScore) {
    const auto jpeg = minimalJpegBytes();
    ASSERT_GE(carver::validateJpeg(jpeg.data(), jpeg.size()), 85);

    std::vector<uint8_t> img(512 * 4, 0);
    std::memcpy(img.data() + 512, jpeg.data(), jpeg.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "photo.jpg";
    rec.sizeBytes = static_cast<int64_t>(jpeg.size());
    rec.startSector = 1;
    rec.source = "carver";

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_);
    EXPECT_TRUE(result.success) << result.error;
    EXPECT_GE(result.validationScore, 85);
}

TEST_F(RecoveryEngineTest, TruncatedJpegRecoverAppendsEoi) {
    auto jpeg = minimalJpegBytes();
    ASSERT_GE(jpeg.size(), 4u);
    jpeg.resize(jpeg.size() - 2);
    ASSERT_LT(carver::validateJpeg(jpeg.data(), jpeg.size()), 90);

    std::vector<uint8_t> img(512 * 4, 0);
    std::memcpy(img.data() + 512, jpeg.data(), jpeg.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "photo.jpg";
    rec.sizeBytes = jpeg.size();
    rec.startSector = 1;
    rec.source = "carver";

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_, nullptr, nullptr, true);
    EXPECT_TRUE(result.success) << result.error;
    ASSERT_FALSE(result.destPath.empty());
    std::ifstream in(result.destPath, std::ios::binary);
    std::vector<uint8_t> out((std::istreambuf_iterator<char>(in)), {});
    ASSERT_GE(out.size(), 2u);
    EXPECT_TRUE(out[out.size() - 2] != 0xFF || out.back() != 0xD9)
        << "destPath must keep recovered bytes; repair is a sidecar";
    ASSERT_FALSE(result.repairedPath.empty());
    std::ifstream rin(result.repairedPath, std::ios::binary);
    std::vector<uint8_t> repaired((std::istreambuf_iterator<char>(rin)), {});
    ASSERT_GE(repaired.size(), 2u);
    EXPECT_EQ(repaired[repaired.size() - 2], 0xFF);
    EXPECT_EQ(repaired.back(), 0xD9);
    EXPECT_GE(result.validationScore, 90);
}

TEST_F(RecoveryEngineTest, TruncatedJpegBitExactWhenRepairDisabled) {
    // Honesty invariant: without the opt-in flag the recovered bytes are
    // written exactly as read and no _repaired sidecar appears.
    auto jpeg = minimalJpegBytes();
    jpeg.resize(jpeg.size() - 2); // drop EOI: repairable shape

    std::vector<uint8_t> img(512 * 4, 0);
    std::memcpy(img.data() + 512, jpeg.data(), jpeg.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "photo.jpg";
    rec.sizeBytes = jpeg.size();
    rec.startSector = 1;
    rec.source = "carver";

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_); // no repair flag
    ASSERT_FALSE(result.destPath.empty());
    EXPECT_TRUE(result.repairedPath.empty())
        << "repair must never run without the explicit opt-in";
    std::ifstream in(result.destPath, std::ios::binary);
    std::vector<uint8_t> out((std::istreambuf_iterator<char>(in)), {});
    ASSERT_EQ(out.size(), jpeg.size());
    EXPECT_EQ(std::memcmp(out.data(), jpeg.data(), jpeg.size()), 0)
        << "destPath bytes must match the source bit-for-bit";
}

TEST_F(RecoveryEngineTest, TruncatedPdfRecoverRebuildsXref) {
    const char* body = "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n";
    std::vector<uint8_t> pdf(body, body + std::strlen(body));
    ASSERT_LT(carver::validatePdf(pdf.data(), pdf.size()), 90);

    std::vector<uint8_t> img(512 * 4, 0);
    std::memcpy(img.data() + 512, pdf.data(), pdf.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "report.pdf";
    rec.sizeBytes = static_cast<int64_t>(pdf.size());
    rec.startSector = 1;
    rec.source = "carver";

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_, nullptr, nullptr, true);
    EXPECT_TRUE(result.success) << result.error;
    ASSERT_FALSE(result.destPath.empty());
    std::ifstream in(result.destPath, std::ios::binary);
    std::string out((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(out.find("%%EOF"), std::string::npos)
        << "destPath must keep recovered bytes; repair is a sidecar";
    ASSERT_FALSE(result.repairedPath.empty());
    std::ifstream rin(result.repairedPath, std::ios::binary);
    std::string repaired((std::istreambuf_iterator<char>(rin)), {});
    EXPECT_NE(repaired.find("xref"), std::string::npos);
    EXPECT_NE(repaired.find("startxref"), std::string::npos);
    EXPECT_NE(repaired.find("%%EOF"), std::string::npos);
    EXPECT_GE(result.validationScore, 90);
}

TEST_F(RecoveryEngineTest, TruncatedZipRecoverRebuildsDirectory) {
    std::vector<uint8_t> zip;
    zip.insert(zip.end(), {'P', 'K', 0x03, 0x04});
    auto put16 = [&](uint16_t x) {
        zip.push_back(static_cast<uint8_t>(x));
        zip.push_back(static_cast<uint8_t>(x >> 8));
    };
    auto put32 = [&](uint32_t x) {
        zip.push_back(static_cast<uint8_t>(x));
        zip.push_back(static_cast<uint8_t>(x >> 8));
        zip.push_back(static_cast<uint8_t>(x >> 16));
        zip.push_back(static_cast<uint8_t>(x >> 24));
    };
    put16(20); put16(0); put16(0); put16(0); put16(0);
    put32(0); put32(2); put32(2); put16(1); put16(0);
    zip.push_back('a');
    zip.push_back('h');
    zip.push_back('i');
    ASSERT_LT(carver::validateZip(zip.data(), zip.size()), 90);

    std::vector<uint8_t> img(512 * 4, 0);
    std::memcpy(img.data() + 512, zip.data(), zip.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "pack.zip";
    rec.sizeBytes = static_cast<int64_t>(zip.size());
    rec.startSector = 1;
    rec.source = "carver";

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_, nullptr, nullptr, true);
    EXPECT_TRUE(result.success) << result.error;
    ASSERT_FALSE(result.destPath.empty());
    std::ifstream in(result.destPath, std::ios::binary);
    std::string out((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(out.find(std::string("PK") + '\x05' + '\x06'), std::string::npos)
        << "destPath must keep recovered bytes; repair is a sidecar";
    ASSERT_FALSE(result.repairedPath.empty());
    std::ifstream rin(result.repairedPath, std::ios::binary);
    std::string repaired((std::istreambuf_iterator<char>(rin)), {});
    EXPECT_NE(repaired.find(std::string("PK") + '\x01' + '\x02'), std::string::npos);
    EXPECT_NE(repaired.find(std::string("PK") + '\x05' + '\x06'), std::string::npos);
    EXPECT_GE(result.validationScore, 90);
}

TEST_F(RecoveryEngineTest, CarvedContiguousFile) {
    std::vector<uint8_t> img(512 * 10);
    const char payload[] = "HELLO_BYTEBACK_RECOVERY";
    std::memcpy(img.data() + 512 * 2, payload, sizeof(payload));

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "hello.txt";
    rec.sizeBytes = sizeof(payload) - 1;
    rec.startSector = 2;
    rec.status = 0;

    RecoveryEngine engine;
    auto result = engine.recoverCarvedFile(reader, rec, dest_);
    EXPECT_TRUE(result.success);
    EXPECT_EQ(result.bytesRecovered, rec.sizeBytes);
    ASSERT_FALSE(result.destPath.empty());
    std::ifstream in(result.destPath, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "HELLO_BYTEBACK_RECOVERY");
}

TEST_F(RecoveryEngineTest, MultiRunRecovery) {
    std::vector<uint8_t> img(512 * 20, 0);
    img[512 * 1] = 'A';
    img[512 * 5] = 'B';

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "twopart.bin";
    rec.sizeBytes = 1024;
    rec.runs = {{1, 1}, {5, 1}};

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_);
    EXPECT_TRUE(result.success);
    EXPECT_EQ(result.bytesRecovered, 1024u);

    std::ifstream in(result.destPath, std::ios::binary);
    char a = 0, b = 0;
    in.seekg(0);
    in.read(&a, 1);
    in.seekg(512);
    in.read(&b, 1);
    EXPECT_EQ(a, 'A');
    EXPECT_EQ(b, 'B');
}

TEST_F(RecoveryEngineTest, PathTraversalNeutralized) {
    std::vector<uint8_t> img(512, 0x42);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "..\\..\\evil.bin";
    rec.sizeBytes = 4;
    rec.startSector = 0;

    RecoveryEngine engine;
    auto result = engine.recoverCarvedFile(reader, rec, dest_);
    EXPECT_TRUE(result.success);
    EXPECT_TRUE(result.destPath.find("evil.bin") != std::string::npos);
    EXPECT_TRUE(result.destPath.find("..") == std::string::npos);
}

TEST_F(RecoveryEngineTest, FailsWhenDiskClosed) {
    DiskReader reader;
    FileRecord rec;
    rec.name = "x.bin";
    rec.sizeBytes = 1;
    rec.startSector = 0;

    RecoveryEngine engine;
    auto result = engine.recoverCarvedFile(reader, rec, dest_);
    EXPECT_FALSE(result.success);
}

TEST_F(RecoveryEngineTest, RefusesEmptyRunsForMetadataSource) {
    std::vector<uint8_t> img(512, 0x41);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "resident.bin";
    rec.sizeBytes = 16;
    rec.startSector = 0;
    rec.source = "mft";

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_);
    EXPECT_FALSE(result.success);
    EXPECT_NE(result.error.find("resident"), std::string::npos);
}

TEST_F(RecoveryEngineTest, CarverEmptyRunsStillRecover) {
    std::vector<uint8_t> img(512, 0x42);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "carved.bin";
    rec.sizeBytes = 4;
    rec.startSector = 0;
    rec.source = "carver";

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_);
    EXPECT_TRUE(result.success);
}

TEST_F(RecoveryEngineTest, RecoversResidentPayloadWithoutOpeningDisk) {
    DiskReader reader;

    FileRecord rec;
    rec.name = "resident.txt";
    rec.sizeBytes = 5;
    rec.source = "ntfs_mft";
    rec.residentData = {'h', 'e', 'l', 'l', 'o'};

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_);
    EXPECT_TRUE(result.success) << result.error;
    EXPECT_EQ(result.bytesRecovered, 5u);
    std::ifstream in(result.destPath, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "hello");
}

TEST_F(RecoveryEngineTest, RecoversResidentPayloadWithoutRuns) {
    DiskReader reader;
    reader.attachMemoryVolume(std::vector<uint8_t>(512, 0x00));

    FileRecord rec;
    rec.name = "resident.txt";
    rec.sizeBytes = 5;
    rec.source = "ntfs_mft";
    rec.residentData = {'h', 'e', 'l', 'l', 'o'};

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_);
    EXPECT_TRUE(result.success) << result.error;
    EXPECT_EQ(result.bytesRecovered, 5u);
    EXPECT_FALSE(result.zeroFilled);
    std::ifstream in(result.destPath, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "hello");
}

TEST_F(RecoveryEngineTest, LoadRecoverRecordRejectsMissingIds) {
    MetadataStore store;
    auto path = bytebackTestTemp("byteback_recover_lookup", ".db").string();
    std::filesystem::remove(path);
    ASSERT_TRUE(store.open(path));
    FileRecord out;
    std::string err;
    EXPECT_FALSE(loadRecoverRecord(store, -1, 1, out, err));
    EXPECT_FALSE(loadRecoverRecord(store, 1, 0, out, err));
    int64_t scanId = store.createScan(0, "quick", 10);
    EXPECT_FALSE(loadRecoverRecord(store, scanId, 99999, out, err));
    FileRecord rec;
    rec.name = "a.bin";
    rec.sizeBytes = 1;
    rec.runs = {{4, 2}};
    rec.residentData = {1, 2, 3};
    int64_t id = store.insertFile(scanId, rec);
    ASSERT_GT(id, 0);
    ASSERT_TRUE(loadRecoverRecord(store, scanId, id, out, err)) << err;
    ASSERT_EQ(out.runs.size(), 1u);
    EXPECT_EQ(out.runs[0].startSector, 4u);
    ASSERT_EQ(out.residentData.size(), 3u);
    store.close();
    std::filesystem::remove(path);
}

TEST_F(RecoveryEngineTest, PaddedReadIsNotSuccess) {
    std::vector<uint8_t> img(512, 0x41);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "past_eof.bin";
    rec.sizeBytes = 512;
    rec.runs = {{8, 1}};
    rec.source = "ntfs_mft";

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_);
    EXPECT_FALSE(result.success);
    EXPECT_TRUE(result.zeroFilled);
}

TEST_F(RecoveryEngineTest, DiscoveryOnlySourcesRefuse) {
    DiskReader reader;
    reader.attachMemoryVolume(std::vector<uint8_t>(512, 0));
    FileRecord rec;
    rec.name = "vol";
    rec.source = "apfs_volume";
    rec.runs = {{1, 1}};
    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_);
    EXPECT_FALSE(result.success);
    EXPECT_NE(result.error.find("discovery"), std::string::npos);
}

TEST_F(RecoveryEngineTest, HfsCatalogWithRunsRecovers) {
    auto jpeg = minimalJpegBytes();
    jpeg.resize(512, 0);
    DiskReader reader;
    reader.attachMemoryVolume(jpeg);

    FileRecord rec;
    rec.name = "pic.bin";
    rec.sizeBytes = 512;
    rec.runs = {{0, 1}};
    rec.source = "hfs_catalog";

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_);
    EXPECT_TRUE(result.success) << result.error;
    EXPECT_GT(result.bytesRecovered, 0u);
}

TEST_F(RecoveryEngineTest, HfsCatalogWithoutRunsRefuses) {
    DiskReader reader;
    reader.attachMemoryVolume(std::vector<uint8_t>(512, 0));
    FileRecord rec;
    rec.name = "empty.hfs";
    rec.source = "hfs_catalog";
    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_);
    EXPECT_FALSE(result.success);
    EXPECT_NE(result.error.find("no data runs"), std::string::npos);
}

TEST(RecoveryHelpers, BindReaderRejectsVssWithoutVolume) {
    DiskReader reader;
    FileRecord rec;
    rec.source = "vss_ntfs";
    rec.path = "/VSS99/x";
    rec.runs = {{0, 1}};
    std::string err;
    EXPECT_FALSE(bindReaderForRecord(reader, rec, 0, nullptr, err));
    EXPECT_FALSE(err.empty());
}

TEST(RecoveryHelpers, BindRejectsPhysicalDriveAsVolumePath) {
    DiskReader reader;
    FileRecord rec;
    rec.source = "ntfs_mft";
    rec.runs = {{0, 1}};
    std::string err;
    EXPECT_FALSE(bindReaderForRecord(reader, rec, 0, nullptr, err, "\\\\.\\PhysicalDrive0"));
    EXPECT_EQ(err, "volume device not available");
}

TEST(RecoveryHelpers, BindIgnoresLiveRaidWhenRecordIsPhysicalVolume) {
    auto [d0, d1] = byteback::testfix::buildRaid0MemberDisks();
    auto raid = std::make_shared<VirtualRaid>(
        VirtualRaid::fromImages(RaidLevel::RAID0, {d0, d1}, 65536));
    DiskReader reader;
    FileRecord rec;
    rec.source = "ntfs_mft";
    rec.runs = {{0, 1}};
    std::string err;
    EXPECT_FALSE(bindReaderForRecord(reader, rec, 0, raid, err, "\\\\.\\PhysicalDrive0"));
    EXPECT_EQ(err, "volume device not available");
}

TEST(RecoveryHelpers, BindReaderAttachesRawImagePath) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    const auto path = bytebackTestTemp("byteback_bind", ".img").string();
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(fatVol.data()),
                              static_cast<std::streamsize>(fatVol.size())));
    }
    bool ok = false;
    uint64_t sz = 0;
    std::string err;
    {
        DiskReader reader;
        FileRecord rec;
        rec.source = "fat";
        rec.runs = {{0, 1}};
        ok = bindReaderForRecord(reader, rec, -2, nullptr, err, path);
        sz = reader.getDiskSize();
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);
    ASSERT_TRUE(ok) << err;
    EXPECT_TRUE(err.empty());
    EXPECT_EQ(sz, fatVol.size());
}

TEST_F(RecoveryEngineTest, RecoversFat16FromBoundImagePath) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    const auto path = bytebackTestTemp("byteback_recover_img", ".img").string();
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(fatVol.data()),
                              static_cast<std::streamsize>(fatVol.size())));
    }
    FileRecord rec;
    rec.name = "TEST.TXT";
    rec.sizeBytes = 11;
    rec.runs = {{34, 1}};
    rec.source = "fat";
    RecoveryResult result;
    {
        DiskReader reader;
        std::string err;
        ASSERT_TRUE(bindReaderForRecord(reader, rec, -2, nullptr, err, path)) << err;
        RecoveryEngine engine;
        result = engine.recoverFile(reader, rec, dest_);
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);
    ASSERT_TRUE(result.success) << result.error;
    std::ifstream in(result.destPath, std::ios::binary);
    std::string got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    EXPECT_EQ(got, "Hello FAT16");
}

TEST(RecoveryHelpers, ApplyBoundFvekSkipsVssCopiesPhysical) {
    DiskReader src, destVss, destPhys;
    uint8_t key[32] = {};
    key[0] = 0x11;
    ASSERT_TRUE(src.setXtsFvek128(key, 32));

    FileRecord vss;
    vss.source = "vss_ntfs";
    vss.path = "/VSS1/x";
    applyBoundFvek(destVss, src, vss);
    EXPECT_FALSE(destVss.hasXtsFvek());

    FileRecord phys;
    phys.source = "ntfs_mft";
    applyBoundFvek(destPhys, src, phys);
    EXPECT_TRUE(destPhys.hasXtsFvek());
}

TEST_F(RecoveryEngineTest, RejectsUnsafeDestDir) {
    std::vector<uint8_t> img(512, 0x42);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    FileRecord rec;
    rec.name = "x.bin";
    rec.sizeBytes = 1;
    rec.startSector = 0;
    rec.source = "carver";
    RecoveryEngine engine;
    auto result = engine.recoverCarvedFile(reader, rec, dest_ + "/../evil");
    EXPECT_FALSE(result.success);
}

TEST_F(RecoveryEngineTest, MetadataPartialRecoveryFailsValidation) {
    std::vector<uint8_t> img(512 * 4, 0);
    std::memcpy(img.data() + 512, "PART", 4);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "deleted.doc";
    rec.sizeBytes = 4096;
    rec.status = 0;
    rec.source = "fat";
    rec.runs = {{1, 1}};

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_);
    EXPECT_FALSE(result.success);
    EXPECT_FALSE(result.validationError.empty());
}

// Cancel honesty: a recovery cut short by StopRecovery must not report
// success — the partial file on disk is not the payload the record describes.
// Unknown extension (no structural validator) so nothing else demotes it.
TEST_F(RecoveryEngineTest, CancelMidRecoveryIsNotSuccess) {
    std::vector<uint8_t> disk(4u * 1024 * 1024, 0x5A);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    FileRecord rec{};
    rec.id = 1;
    rec.name = "big.bin";
    rec.source = "fat";
    rec.sizeBytes = 3u * 1024 * 1024;
    rec.runs.push_back({512, 6144}); // 3 MB — needs three 1 MiB chunk reads

    std::atomic<bool> running{true};
    RecoveryEngine engine;
    RecoveryResult res = engine.recoverFile(reader, rec, dest_, [&](uint64_t, uint64_t) {
        running = false; // cancel right after the first chunk lands
    }, &running);

    EXPECT_FALSE(res.success);
    EXPECT_NE(res.error.find("cancel"), std::string::npos);
    EXPECT_GT(res.bytesRecovered, 0u);
    EXPECT_LT(res.bytesRecovered, rec.sizeBytes);
}

// Upfront-cancel produces a zero-byte attempt: also not a success.
TEST_F(RecoveryEngineTest, CancelBeforeFirstReadIsNotSuccess) {
    std::vector<uint8_t> disk(1024 * 1024, 0x5A);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    FileRecord rec{};
    rec.id = 2;
    rec.name = "gone.bin";
    rec.source = "fat";
    rec.sizeBytes = 512 * 1024;
    rec.runs.push_back({512, 1024});

    std::atomic<bool> running{false};
    RecoveryEngine engine;
    RecoveryResult res = engine.recoverFile(reader, rec, dest_, nullptr, &running);

    EXPECT_FALSE(res.success);
    EXPECT_EQ(res.bytesRecovered, 0u);
}

// CA-031: a hostile compressed record (sizeBytes = 2^40, small runs) used to
// reach inflated.resize() and die on std::bad_alloc. The claimed size is now
// clamped to the runs span under a hard ceiling — the recovery must finish
// honestly instead of crashing.
TEST_F(RecoveryEngineTest, HostileCompressedSizeBytesDoesNotBadAlloc) {
    std::vector<uint8_t> img(512 * 8, 0x00);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "hostile.bin";
    rec.sizeBytes = 1ull << 40;
    rec.runs = {{4, 4}}; // 2048 compressed bytes on disk
    rec.compressed = true;
    rec.source = "ntfs_mft";

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_);
    // Bounded memory means we get here at all: decompression of the zeroed
    // stream yields nothing (LZNT1 error or empty output), the unbacked 2^40
    // claim is rejected, and no 2^40-byte allocation is ever attempted.
    EXPECT_FALSE(result.success);
    // Honest failure is reported either as an error or via validation.
    EXPECT_TRUE(!result.error.empty() || !result.validationError.empty());
    EXPECT_LE(result.bytesRecovered, 2048u);
}

// CA-031: the non-compressed path gets the same clamp — recovery writes the
// runs span and reports exactly that, not the unbacked 2^40 claim.
TEST_F(RecoveryEngineTest, HostileSizeBytesClampsToRunsSpan) {
    std::vector<uint8_t> img(512 * 8, 0x00);
    for (int s = 4; s < 8; ++s) std::memset(img.data() + s * 512, 'A', 512);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "huge.bin";
    rec.sizeBytes = 1ull << 40;
    rec.runs = {{4, 4}};
    rec.source = "ntfs_mft";

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_);
    // Exactly the runs span is written; the unbacked remainder of the claim
    // fails validation honestly ("partial recovery") instead of success.
    EXPECT_EQ(result.bytesRecovered, 4u * 512);
    EXPECT_FALSE(result.success);
    EXPECT_NE(result.error.find("partial recovery"), std::string::npos) << result.error;
}

// CA-031: carved records clamp to the medium — a footerless record claiming
// 2^40 bytes on a 512-byte volume must not stream terabytes of zeros to disk.
TEST_F(RecoveryEngineTest, HostileCarvedSizeClampsToMedium) {
    std::vector<uint8_t> img(512, 0x42);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "carved.bin";
    rec.sizeBytes = 1ull << 40;
    rec.startSector = 0;
    rec.startByteOffset = 0;
    rec.source = "carver";

    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, dest_);
    EXPECT_TRUE(result.success) << result.error;
    EXPECT_EQ(result.bytesRecovered, 512u);
}

TEST_F(RecoveryEngineTest, ZipFooterPastFirstMegabyteStillValidates) {
    const size_t kSize = (1u << 20) + 128;
    std::vector<uint8_t> data(kSize, 0);
    data[0] = 'P'; data[1] = 'K'; data[2] = 0x03; data[3] = 0x04;
    data[kSize - 8] = 'P'; data[kSize - 7] = 'K'; data[kSize - 6] = 0x01; data[kSize - 5] = 0x02;
    data[kSize - 4] = 'P'; data[kSize - 3] = 'K'; data[kSize - 2] = 0x05; data[kSize - 1] = 0x06;

    const auto path = (std::filesystem::path(dest_) / "big.zip").string();
    {
        std::ofstream out(path, std::ios::binary);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(data.data()),
                              static_cast<std::streamsize>(data.size())));
    }

    RecoveryResult result;
    result.success = true;
    result.destPath = path;
    result.bytesRecovered = data.size();

    FileRecord rec;
    rec.name = "big.zip";
    rec.source = "carver";
    rec.sizeBytes = data.size();
    applyPostRecoveryValidation(result, rec);
    EXPECT_TRUE(result.success);
    EXPECT_GE(result.validationScore, 70);
}

TEST_F(RecoveryEngineTest, RecoversIntoUtf8DestinationDir) {
    const auto dest = std::filesystem::temp_directory_path() /
                     std::filesystem::u8path(u8"byteback_\u6587") /
                     std::to_string(bytebackTestPid());
    std::error_code ec;
    std::filesystem::remove_all(dest, ec);
    std::filesystem::create_directories(dest);
    const std::string destUtf8 = dest.u8string();

    FileRecord rec;
    rec.name = "doc.txt";
    rec.residentData = {'h', 'i'};
    rec.sizeBytes = 2;
    rec.source = "ntfs_mft";

    DiskReader reader;
    RecoveryEngine engine;
    auto result = engine.recoverFile(reader, rec, destUtf8);
    EXPECT_TRUE(result.success) << result.error;
    const auto out = dest / "doc.txt";
    ASSERT_TRUE(std::filesystem::exists(out));
    std::string content;
    {
        std::ifstream in(out, std::ios::binary);
        content.assign((std::istreambuf_iterator<char>(in)), {});
    }
    EXPECT_EQ(content, "hi");
    std::filesystem::remove_all(dest, ec);
}
