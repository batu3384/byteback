#include "io/vhd_source.h"
#include "io/vhd_source_internal.h"
#include "byteback_fs.h"
#include "byteback_io.h"
#include "fixtures/volume_fixtures.h"
#include "fs/refs_integrity.h"
#include "recovery/path_util.h"
#include "test_temp_path.h"
#include "zlib.h"
#define NOMINMAX
#include "bzlib.h"
#include <mbedtls/aes.h>
#include <mbedtls/des.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <gtest/gtest.h>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

using namespace byteback;

namespace {

void wrLe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}
void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}
void wrLe64(uint8_t* p, uint64_t v) {
    wrLe32(p, static_cast<uint32_t>(v));
    wrLe32(p + 4, static_cast<uint32_t>(v >> 32));
}
void stampVhdxHeaderCrc(uint8_t* h) {
    std::memset(h + 4, 0, 4);
    wrLe32(h + 4, refsCrc32c(h, 4096));
}

} // namespace

TEST(VhdSource, FixedVhdFat16ListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto vhd = wrapFixedVhd(fat);
    ASSERT_GT(vhd.size(), fat.size());

    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdMemory(std::move(vhd), &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());

    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "fixed VHD mount must expose FAT16 TEST.TXT";
}

TEST(VhdSource, MissingCookieDoesNotMount) {
    auto fat = testfix::buildFat16Volume();
    DiskReader reader;
    std::string err;
    EXPECT_FALSE(reader.attachVhdMemory(fat, &err));
}

TEST(VhdSource, DynamicVhdFat16ListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto vhd = wrapDynamicVhd(fat);
    ASSERT_LT(vhd.size(), fat.size()) << "dynamic VHD must be sparse vs virtual size";

    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdMemory(std::move(vhd), &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());

    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "dynamic VHD BAT mount must expose FAT16 TEST.TXT";
}

TEST(VhdSource, DifferencingVhdDoesNotMount) {
    auto fat = testfix::buildFat16Volume();
    auto vhd = wrapFixedVhd(fat);
    ASSERT_GE(vhd.size(), 512u);
    uint8_t* f = vhd.data() + (vhd.size() - 512);
    f[0x3C] = 0;
    f[0x3D] = 0;
    f[0x3E] = 0;
    f[0x3F] = 4; // BE disk type 4 = differencing
    f[0x40] = f[0x41] = f[0x42] = f[0x43] = 0;
    uint32_t sum = 0;
    for (size_t i = 0; i < 512; ++i) {
        if (i >= 0x40 && i < 0x44) continue;
        sum += f[i];
    }
    const uint32_t chk = ~sum;
    f[0x40] = static_cast<uint8_t>(chk >> 24);
    f[0x41] = static_cast<uint8_t>(chk >> 16);
    f[0x42] = static_cast<uint8_t>(chk >> 8);
    f[0x43] = static_cast<uint8_t>(chk);
    DiskReader reader;
    std::string err;
    EXPECT_FALSE(reader.attachVhdMemory(std::move(vhd), &err));
}

TEST(VhdSource, DifferencingChildReadsParentFat16) {
    auto fat = testfix::buildFat16Volume();
    auto parent = wrapDynamicVhd(fat);
    std::vector<uint8_t> empty(fat.size(), 0);
    auto child = wrapDynamicVhd(empty, "vhd_diff_parent.vhd");
    const auto dir = bytebackTestTemp("byteback_vhd_diff");
    std::filesystem::create_directories(dir);
    const auto parentPath = (dir / "vhd_diff_parent.vhd").string();
    const auto childPath = (dir / "vhd_diff_child.vhd").string();
    {
        std::ofstream out(parentPath, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(parent.data()),
                              static_cast<std::streamsize>(parent.size())));
    }
    {
        std::ofstream out(childPath, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(child.data()),
                              static_cast<std::streamsize>(child.size())));
    }
    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdFile(childPath, &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());
    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "differencing VHD must read FAT16 TEST.TXT from parent";
    reader.closeDrive();
    std::filesystem::remove(childPath);
    std::filesystem::remove(parentPath);
    std::filesystem::remove_all(dir);
}

TEST(VhdxSource, Fat16ListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto vhdx = wrapVhdx(fat);
    ASSERT_GE(vhdx.size(), 8u);
    EXPECT_EQ(std::memcmp(vhdx.data(), "vhdxfile", 8), 0);

    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdMemory(std::move(vhdx), &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());

    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "VHDX mount must expose FAT16 TEST.TXT";
}

TEST(VhdxSource, ParentVhdxDoesNotMount) {
    auto fat = testfix::buildFat16Volume();
    auto vhdx = wrapVhdx(fat, true);
    DiskReader reader;
    std::string err;
    EXPECT_FALSE(reader.attachVhdMemory(std::move(vhdx), &err));
}

TEST(VhdxSource, EmptyLogGuidStillMountsFat16) {
    auto fat = testfix::buildFat16Volume();
    auto vhdx = wrapVhdx(fat);
    const size_t hdrOffs[2] = {64u * 1024u, 128u * 1024u};
    for (size_t off : hdrOffs) {
        ASSERT_GT(vhdx.size(), off + 4096u);
        uint8_t* h = vhdx.data() + off;
        ASSERT_EQ(std::memcmp(h, "head", 4), 0);
        std::memset(h + 48, 0xAB, 16);
        h[68] = h[69] = h[70] = h[71] = 0;
        std::memset(h + 4, 0, 4);
        const uint32_t crc = refsCrc32c(h, 4096);
        h[4] = static_cast<uint8_t>(crc);
        h[5] = static_cast<uint8_t>(crc >> 8);
        h[6] = static_cast<uint8_t>(crc >> 16);
        h[7] = static_cast<uint8_t>(crc >> 24);
    }
    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdMemory(std::move(vhdx), &err)) << err;
    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "flushed VHDX (LogGuid set, LogLength 0) must still mount";
}

TEST(VhdxSource, ReplaysLogRestoresFat16) {
    auto fat = testfix::buildFat16Volume();
    auto vhdx = wrapVhdx(fat);
    constexpr size_t k1MiB = 1024u * 1024u;
    constexpr size_t k4k = 4096;
    const size_t dataOff = 3 * k1MiB;
    ASSERT_GT(vhdx.size(), dataOff + k4k);
    uint8_t sector[4096];
    std::memcpy(sector, vhdx.data() + dataOff, k4k);
    std::memset(vhdx.data() + dataOff, 0, k4k);

    const uint64_t logOff = vhdx.size();
    ASSERT_EQ(logOff % k1MiB, 0u);
    vhdx.resize(vhdx.size() + k1MiB, 0);
    const uint64_t seq = 1;
    uint8_t guid[16];
    std::memset(guid, 0xAB, 16);
    uint8_t* e = vhdx.data() + static_cast<size_t>(logOff);
    std::memcpy(e, "loge", 4);
    wrLe32(e + 8, 8192);
    wrLe32(e + 12, 0);
    wrLe64(e + 16, seq);
    wrLe32(e + 24, 1);
    std::memcpy(e + 32, guid, 16);
    wrLe64(e + 48, vhdx.size());
    wrLe64(e + 56, vhdx.size());
    uint8_t* d = e + 64;
    std::memcpy(d, "desc", 4);
    std::memcpy(d + 4, sector + 4092, 4);
    std::memcpy(d + 8, sector, 8);
    wrLe64(d + 16, dataOff);
    wrLe64(d + 24, seq);
    uint8_t* ds = e + k4k;
    std::memcpy(ds, "data", 4);
    wrLe32(ds + 4, static_cast<uint32_t>(seq >> 32));
    std::memcpy(ds + 8, sector + 8, 4084);
    wrLe32(ds + 4092, static_cast<uint32_t>(seq));
    std::memset(e + 4, 0, 4);
    wrLe32(e + 4, refsCrc32c(e, 8192));

    const size_t hdrOffs[2] = {64u * 1024u, 128u * 1024u};
    for (size_t off : hdrOffs) {
        uint8_t* h = vhdx.data() + off;
        ASSERT_EQ(std::memcmp(h, "head", 4), 0);
        std::memcpy(h + 48, guid, 16);
        wrLe32(h + 68, static_cast<uint32_t>(k1MiB));
        wrLe64(h + 72, logOff);
        stampVhdxHeaderCrc(h);
    }

    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdMemory(std::move(vhdx), &err)) << err;
    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "VHDX log replay must restore FAT16 TEST.TXT";
}

TEST(VhdxSource, TruncatedLogDoesNotMount) {
    auto fat = testfix::buildFat16Volume();
    auto vhdx = wrapVhdx(fat);
    const size_t hdrOffs[2] = {64u * 1024u, 128u * 1024u};
    const uint64_t logOff = vhdx.size();
    ASSERT_EQ(logOff % (1024u * 1024u), 0u);
    for (size_t off : hdrOffs) {
        ASSERT_GT(vhdx.size(), off + 4096u);
        uint8_t* h = vhdx.data() + off;
        ASSERT_EQ(std::memcmp(h, "head", 4), 0);
        std::memset(h + 48, 0xAB, 16);
        wrLe32(h + 68, 1024u * 1024u);
        wrLe64(h + 72, logOff);
        stampVhdxHeaderCrc(h);
    }
    DiskReader reader;
    std::string err;
    EXPECT_FALSE(reader.attachVhdMemory(std::move(vhdx), &err));
}

TEST(VhdxSource, ReplaysLogZeroClearsSector) {
    auto fat = testfix::buildFat16Volume();
    auto vhdx = wrapVhdx(fat);
    constexpr size_t k1MiB = 1024u * 1024u;
    constexpr size_t k4k = 4096;
    const size_t dataOff = 3 * k1MiB;
    const size_t virtOff = 256u * 1024u;
    ASSERT_GT(fat.size(), virtOff + k4k);
    for (size_t i = 0; i < k4k; ++i) {
        ASSERT_EQ(fat[virtOff + i], 0) << "fixture slack must be zero so replay zero is observable";
    }
    ASSERT_GT(vhdx.size(), dataOff + virtOff + k4k);
    std::memset(vhdx.data() + dataOff + virtOff, 0xCC, k4k);

    const uint64_t logOff = vhdx.size();
    ASSERT_EQ(logOff % k1MiB, 0u);
    vhdx.resize(vhdx.size() + k1MiB, 0);
    const uint64_t seq = 1;
    uint8_t guid[16];
    std::memset(guid, 0xAB, 16);
    uint8_t* e = vhdx.data() + static_cast<size_t>(logOff);
    std::memcpy(e, "loge", 4);
    wrLe32(e + 8, 4096);
    wrLe64(e + 16, seq);
    wrLe32(e + 24, 1);
    std::memcpy(e + 32, guid, 16);
    wrLe64(e + 48, vhdx.size());
    wrLe64(e + 56, vhdx.size());
    uint8_t* d = e + 64;
    std::memcpy(d, "zero", 4);
    wrLe64(d + 8, k4k);
    wrLe64(d + 16, dataOff + virtOff);
    wrLe64(d + 24, seq);
    std::memset(e + 4, 0, 4);
    wrLe32(e + 4, refsCrc32c(e, 4096));

    const size_t hdrOffs[2] = {64u * 1024u, 128u * 1024u};
    for (size_t off : hdrOffs) {
        uint8_t* h = vhdx.data() + off;
        ASSERT_EQ(std::memcmp(h, "head", 4), 0);
        std::memcpy(h + 48, guid, 16);
        wrLe32(h + 68, static_cast<uint32_t>(k1MiB));
        wrLe64(h + 72, logOff);
        stampVhdxHeaderCrc(h);
    }

    std::vector<uint8_t> payload;
    std::string err;
    ASSERT_TRUE(extractVhdPayload(vhdx.data(), vhdx.size(), payload, err)) << err;
    ASSERT_EQ(payload.size(), fat.size());
    for (size_t i = 0; i < k4k; ++i) {
        EXPECT_EQ(payload[virtOff + i], 0) << i;
    }

    DiskReader reader;
    ASSERT_TRUE(reader.attachVhdMemory(std::move(vhdx), &err)) << err;
    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "VHDX log zero descriptor must not smash FAT16 TEST.TXT";
}

TEST(VhdxSource, DifferencingChildReadsParentFat16) {
    auto fat = testfix::buildFat16Volume();
    auto parent = wrapVhdx(fat);
    std::vector<uint8_t> empty(fat.size(), 0);
    auto child = wrapVhdx(empty, true, "vhdx_diff_parent.vhdx");
    const auto dir = bytebackTestTemp("byteback_vhdx_diff");
    std::filesystem::create_directories(dir);
    const auto parentPath = (dir / "vhdx_diff_parent.vhdx").string();
    const auto childPath = (dir / "vhdx_diff_child.vhdx").string();
    {
        std::ofstream out(parentPath, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(parent.data()),
                              static_cast<std::streamsize>(parent.size())));
    }
    {
        std::ofstream out(childPath, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(child.data()),
                              static_cast<std::streamsize>(child.size())));
    }
    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdFile(childPath, &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());
    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "differencing VHDX must read FAT16 TEST.TXT from parent";
    reader.closeDrive();
    std::filesystem::remove(childPath);
    std::filesystem::remove(parentPath);
    std::filesystem::remove_all(dir);
}

TEST(VmdkSource, Fat16ListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto vmdk = wrapVmdk(fat);
    ASSERT_GE(vmdk.size(), 4u);
    EXPECT_EQ(vmdk[0], 'K');
    EXPECT_EQ(vmdk[1], 'D');
    EXPECT_EQ(vmdk[2], 'M');
    EXPECT_EQ(vmdk[3], 'V');

    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdMemory(std::move(vmdk), &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());

    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "VMDK sparse mount must expose FAT16 TEST.TXT";
}

TEST(VmdkSource, ParentVmdkDoesNotMount) {
    auto fat = testfix::buildFat16Volume();
    auto vmdk = wrapVmdk(fat, true);
    DiskReader reader;
    std::string err;
    EXPECT_FALSE(reader.attachVhdMemory(std::move(vmdk), &err));
}

TEST(VmdkSource, DifferencingChildReadsParentFat16) {
    auto fat = testfix::buildFat16Volume();
    auto parent = wrapVmdk(fat);
    std::vector<uint8_t> empty(fat.size(), 0);
    auto child = wrapVmdk(empty, true, false, "vmdk_diff_parent.vmdk");
    const auto dir = bytebackTestTemp("byteback_vmdk_diff");
    std::filesystem::create_directories(dir);
    const auto parentPath = (dir / "vmdk_diff_parent.vmdk").string();
    const auto childPath = (dir / "vmdk_diff_child.vmdk").string();
    {
        std::ofstream out(parentPath, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(parent.data()),
                              static_cast<std::streamsize>(parent.size())));
    }
    {
        std::ofstream out(childPath, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(child.data()),
                              static_cast<std::streamsize>(child.size())));
    }
    bool found = false;
    {
        DiskReader reader;
        std::string err;
        ASSERT_TRUE(reader.attachVhdFile(childPath, &err)) << err;
        EXPECT_EQ(reader.getDiskSize(), fat.size());
        std::atomic<bool> running{true};
        FATParser parser;
        ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
            if (fr.name.find("TEST") != std::string::npos) found = true;
        }, &running));
    }
    EXPECT_TRUE(found) << "differencing VMDK must read FAT16 TEST.TXT from parent";
    std::filesystem::remove(childPath);
    std::filesystem::remove(parentPath);
    std::filesystem::remove_all(dir);
}

TEST(VmdkSource, CompressedVmdkFat16ListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto vmdk = wrapVmdk(fat, false, true);
    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdMemory(std::move(vmdk), &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());

    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "zlib-compressed VMDK grain must expose FAT16 TEST.TXT";
}

TEST(VdiSource, Fat16ListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto vdi = wrapVdi(fat);
    ASSERT_GE(vdi.size(), 68u);
    EXPECT_EQ(vdi[64], 0x7F);
    EXPECT_EQ(vdi[65], 0x10);
    EXPECT_EQ(vdi[66], 0xDA);
    EXPECT_EQ(vdi[67], 0xBE);

    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdMemory(std::move(vdi), &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());

    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "VDI mount must expose FAT16 TEST.TXT";
}

TEST(VdiSource, DifferencingVdiDoesNotMount) {
    auto fat = testfix::buildFat16Volume();
    auto vdi = wrapVdi(fat, true);
    DiskReader reader;
    std::string err;
    EXPECT_FALSE(reader.attachVhdMemory(std::move(vdi), &err));
}

TEST(VdiSource, DifferencingChildReadsParentFat16) {
    auto fat = testfix::buildFat16Volume();
    auto parent = wrapVdi(fat);
    std::vector<uint8_t> empty(fat.size(), 0);
    auto child = wrapVdi(empty, true);
    const auto dir = bytebackTestTemp("byteback_vdi_diff");
    std::filesystem::create_directories(dir);
    const auto parentPath = (dir / "vdi_diff_parent.vdi").string();
    const auto childPath = (dir / "vdi_diff_child.vdi").string();
    {
        std::ofstream out(parentPath, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(parent.data()),
                              static_cast<std::streamsize>(parent.size())));
    }
    {
        std::ofstream out(childPath, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(child.data()),
                              static_cast<std::streamsize>(child.size())));
    }
    bool found = false;
    {
        DiskReader reader;
        std::string err;
        ASSERT_TRUE(reader.attachVhdFile(childPath, &err)) << err;
        EXPECT_EQ(reader.getDiskSize(), fat.size());
        std::atomic<bool> running{true};
        FATParser parser;
        ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
            if (fr.name.find("TEST") != std::string::npos) found = true;
        }, &running));
    }
    EXPECT_TRUE(found) << "differencing VDI must read FAT16 TEST.TXT from parent";
    std::filesystem::remove(childPath);
    std::filesystem::remove(parentPath);
    std::filesystem::remove_all(dir);
}

TEST(VhdSource, AttachFileAndCloneListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto vhd = wrapFixedVhd(fat);
    const auto path = bytebackTestTemp("byteback_attach", ".vhd").string();
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(vhd.data()),
                              static_cast<std::streamsize>(vhd.size())));
    }
    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdFile(path, &err)) << err;
    auto clone = reader.clone();
    ASSERT_NE(clone, nullptr);
    EXPECT_EQ(clone->getDiskSize(), fat.size());
    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(*clone, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "attachVhdFile clone must expose FAT16 TEST.TXT";
    clone.reset();
    reader.closeDrive();
    std::filesystem::remove(path);
}

TEST(VhdSource, AttachFileUtf8PathListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto vhd = wrapFixedVhd(fat);
    auto dir = std::filesystem::temp_directory_path() /
               std::filesystem::u8path(u8"byteback_vhd_\u00fcye");
    dir += "_";
    dir += std::to_string(bytebackTestPid());
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const auto p = dir / std::filesystem::u8path(u8"disk.vhd");
    {
        std::ofstream out(p, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(vhd.data()),
                              static_cast<std::streamsize>(vhd.size())));
    }
    {
        DiskReader reader;
        std::string err;
        ASSERT_TRUE(reader.attachVhdFile(pathToUtf8(p), &err)) << err;
        EXPECT_EQ(reader.getDiskSize(), fat.size());
        bool found = false;
        std::atomic<bool> running{true};
        FATParser parser;
        ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
            if (fr.name.find("TEST") != std::string::npos) found = true;
        }, &running));
        EXPECT_TRUE(found) << "UTF-8 VHD path must expose FAT16 TEST.TXT";
    }
    std::filesystem::remove_all(dir);
}

TEST(Qcow2Source, Fat16ListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto qcow = wrapQcow2(fat);
    ASSERT_GE(qcow.size(), 4u);
    EXPECT_EQ(qcow[0], 'Q');
    EXPECT_EQ(qcow[1], 'F');
    EXPECT_EQ(qcow[2], 'I');
    EXPECT_EQ(qcow[3], 0xFB);

    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdMemory(std::move(qcow), &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());

    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "QCOW2 mount must expose FAT16 TEST.TXT";
}

TEST(Qcow2Source, BackingFileDoesNotMount) {
    auto fat = testfix::buildFat16Volume();
    auto qcow = wrapQcow2(fat, true);
    DiskReader reader;
    std::string err;
    EXPECT_FALSE(reader.attachVhdMemory(std::move(qcow), &err));
}

TEST(Qcow2Source, BackingChildReadsParentFat16) {
    auto fat = testfix::buildFat16Volume();
    auto parent = wrapQcow2(fat);
    std::vector<uint8_t> empty(fat.size(), 0);
    auto child = wrapQcow2(empty, true, false, "qcow2_diff_parent.qcow2");
    const auto dir = bytebackTestTemp("byteback_qcow2_diff");
    std::filesystem::create_directories(dir);
    const auto parentPath = (dir / "qcow2_diff_parent.qcow2").string();
    const auto childPath = (dir / "qcow2_diff_child.qcow2").string();
    {
        std::ofstream out(parentPath, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(parent.data()),
                              static_cast<std::streamsize>(parent.size())));
    }
    {
        std::ofstream out(childPath, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(child.data()),
                              static_cast<std::streamsize>(child.size())));
    }
    bool found = false;
    {
        DiskReader reader;
        std::string err;
        ASSERT_TRUE(reader.attachVhdFile(childPath, &err)) << err;
        EXPECT_EQ(reader.getDiskSize(), fat.size());
        std::atomic<bool> running{true};
        FATParser parser;
        ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
            if (fr.name.find("TEST") != std::string::npos) found = true;
        }, &running));
    }
    EXPECT_TRUE(found) << "QCOW2 backing must read FAT16 TEST.TXT from parent";
    std::filesystem::remove(childPath);
    std::filesystem::remove(parentPath);
    std::filesystem::remove_all(dir);
}

TEST(Qcow2Source, CompressedClusterDoesNotMount) {
    auto fat = testfix::buildFat16Volume();
    auto qcow = wrapQcow2(fat);
    constexpr uint64_t l2Off = 2ull << 16;
    ASSERT_GT(qcow.size(), l2Off + 8);
    qcow[static_cast<size_t>(l2Off) + 0] |= 0x40; // BE bit 62 of first L2 entry
    DiskReader reader;
    std::string err;
    EXPECT_FALSE(reader.attachVhdMemory(std::move(qcow), &err));
}

TEST(Qcow2Source, CompressedClusterListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto qcow = wrapQcow2(fat, false, true);
    ASSERT_FALSE(qcow.empty());
    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdMemory(std::move(qcow), &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());
    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "zlib-compressed QCOW2 cluster must expose FAT16 TEST.TXT";
}

TEST(Qcow2Source, AttachEvidenceImageListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto qcow = wrapQcow2(fat);
    const auto path = bytebackTestTemp("byteback_attach", ".qcow2").string();
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(qcow.data()),
                              static_cast<std::streamsize>(qcow.size())));
    }
    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachEvidenceImage(path, &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());
    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "attachEvidenceImage .qcow2 must expose FAT16 TEST.TXT";
    reader.detachImageBackend();
    std::filesystem::remove(path);
}

TEST(DmgSource, UdrwFat16ListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto dmg = wrapDmg(fat);
    ASSERT_GE(dmg.size(), 512u);
    EXPECT_EQ(std::memcmp(dmg.data() + dmg.size() - 512, "koly", 4), 0);

    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdMemory(std::move(dmg), &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());

    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "UDIF UDRW mount must expose FAT16 TEST.TXT";
}

TEST(DmgSource, UdzoFat16ListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto dmg = wrapDmg(fat, 0x80000005u);
    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdMemory(std::move(dmg), &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());
    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "UDIF UDZO mount must expose FAT16 TEST.TXT";
}

TEST(DmgSource, AdcFat16ListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto dmg = wrapDmg(fat, 0x80000004u);
    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachVhdMemory(std::move(dmg), &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());
    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "UDIF ADC mount must expose FAT16 TEST.TXT";
}

TEST(DmgSource, EncryptedDoesNotMount) {
    auto fat = testfix::buildFat16Volume();
    auto dmg = wrapDmg(fat, 1, true);
    DiskReader reader;
    std::string err;
    EXPECT_FALSE(reader.attachVhdMemory(std::move(dmg), &err));
}

TEST(DmgSource, LzfseDoesNotMount) {
    auto fat = testfix::buildFat16Volume();
    auto dmg = wrapDmg(fat, 0x80000007u);
    DiskReader reader;
    std::string err;
    EXPECT_FALSE(reader.attachVhdMemory(std::move(dmg), &err));
}

TEST(DmgSource, AttachEvidenceImageListsTestTxt) {
    auto fat = testfix::buildFat16Volume();
    auto dmg = wrapDmg(fat);
    const auto path = bytebackTestTemp("byteback_attach", ".dmg").string();
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.write(reinterpret_cast<const char*>(dmg.data()),
                              static_cast<std::streamsize>(dmg.size())));
    }
    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachEvidenceImage(path, &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), fat.size());
    bool found = false;
    std::atomic<bool> running{true};
    FATParser parser;
    ASSERT_TRUE(parser.scan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running));
    EXPECT_TRUE(found) << "attachEvidenceImage .dmg must expose FAT16 TEST.TXT";
    reader.detachImageBackend();
    std::filesystem::remove(path);
}

TEST(VhdFamilyLimits, MaxExpandBytesInSharedHeader) {
    EXPECT_EQ(kVhdFamilyMaxExpandBytes, 64ull << 20);
}

TEST(VhdSecurityAndStreaming, RejectsTruncatedDynamicVhdAndCycleAndStreamsOver64MiB) {
    auto fat = testfix::buildFat16Volume();
    auto fixed = wrapFixedVhd(fat);
    std::vector<uint8_t> tinyDyn(fixed.end() - 512, fixed.end());
    tinyDyn[0x3C] = 0; tinyDyn[0x3D] = 0; tinyDyn[0x3E] = 0; tinyDyn[0x3F] = 3;
    tinyDyn[0x40] = 0; tinyDyn[0x41] = 0; tinyDyn[0x42] = 0; tinyDyn[0x43] = 0;
    uint32_t sum = 0;
    for (uint8_t b : tinyDyn) sum += b;
    sum = ~sum;
    tinyDyn[0x40] = static_cast<uint8_t>(sum >> 24);
    tinyDyn[0x41] = static_cast<uint8_t>(sum >> 16);
    tinyDyn[0x42] = static_cast<uint8_t>(sum >> 8);
    tinyDyn[0x43] = static_cast<uint8_t>(sum);
    std::vector<uint8_t> payload;
    std::string err;
    EXPECT_FALSE(extractVhdPayload(tinyDyn.data(), tinyDyn.size(), payload, err));

    const auto dir = bytebackTestTemp("byteback_vhd_cycle", "");
    std::filesystem::create_directories(dir);
    const auto pA = dir / "a.vhd";
    const auto pB = dir / "b.vhd";
    auto dA = wrapDynamicVhd(fat, "b.vhd");
    auto dB = wrapDynamicVhd(fat, "a.vhd");
    {
        std::ofstream(pA, std::ios::binary).write(reinterpret_cast<const char*>(dA.data()),
                                                  static_cast<std::streamsize>(dA.size()));
        std::ofstream(pB, std::ios::binary).write(reinterpret_cast<const char*>(dB.data()),
                                                  static_cast<std::streamsize>(dB.size()));
    }
    EXPECT_FALSE(extractVhdFile(pathToUtf8(pA), payload, err));
    EXPECT_NE(err.find("cycle"), std::string::npos) << err;
    std::filesystem::remove_all(dir);

    const uint64_t bigVirtual = 80ull << 20;
    const uint32_t blkSize = 2u << 20;
    const uint32_t entries = static_cast<uint32_t>(bigVirtual / blkSize);
    const uint64_t batOff = 1536;
    const uint64_t dataSecOff = 4096;
    const uint32_t bitmapBytes = 512;
    std::vector<uint8_t> bigVhd(dataSecOff + bitmapBytes + blkSize + 512, 0);
    std::memcpy(bigVhd.data() + dataSecOff + bitmapBytes, fat.data(),
                std::min<size_t>(fat.size(), blkSize));
    std::memset(bigVhd.data() + dataSecOff, 0xFF, bitmapBytes);
    bigVhd[batOff + 0] = 0; bigVhd[batOff + 1] = 0; bigVhd[batOff + 2] = 0; bigVhd[batOff + 3] = 8;
    for (uint32_t i = 1; i < entries; ++i) {
        std::memset(bigVhd.data() + batOff + i * 4, 0xFF, 4);
    }
    uint8_t* dh = bigVhd.data() + 512;
    std::memcpy(dh, "cxsparse", 8);
    std::memset(dh + 8, 0xFF, 8);
    dh[22] = static_cast<uint8_t>((batOff >> 8) & 0xFF);
    dh[23] = static_cast<uint8_t>(batOff & 0xFF);
    dh[24] = 0; dh[25] = 1;
    dh[31] = static_cast<uint8_t>(entries);
    dh[33] = static_cast<uint8_t>((blkSize >> 16) & 0xFF);
    uint32_t dsum = 0;
    for (size_t i = 0; i < 1024; ++i) dsum += dh[i];
    dsum = ~dsum;
    dh[36] = static_cast<uint8_t>(dsum >> 24);
    dh[37] = static_cast<uint8_t>(dsum >> 16);
    dh[38] = static_cast<uint8_t>(dsum >> 8);
    dh[39] = static_cast<uint8_t>(dsum);
    uint8_t ftr[512]{};
    std::memcpy(ftr, "conectix", 8);
    ftr[11] = 2; ftr[13] = 1;
    ftr[22] = 2; ftr[23] = 0;
    for (int i = 0; i < 8; ++i) {
        ftr[0x28 + i] = static_cast<uint8_t>(bigVirtual >> (56 - 8 * i));
        ftr[0x30 + i] = static_cast<uint8_t>(bigVirtual >> (56 - 8 * i));
    }
    ftr[0x3F] = 3;
    uint32_t fsum = 0;
    for (size_t i = 0; i < 512; ++i) fsum += ftr[i];
    fsum = ~fsum;
    ftr[0x40] = static_cast<uint8_t>(fsum >> 24);
    ftr[0x41] = static_cast<uint8_t>(fsum >> 16);
    ftr[0x42] = static_cast<uint8_t>(fsum >> 8);
    ftr[0x43] = static_cast<uint8_t>(fsum);
    std::memcpy(bigVhd.data(), ftr, 512);
    std::memcpy(bigVhd.data() + bigVhd.size() - 512, ftr, 512);

    const auto bigPath = bytebackTestTemp("byteback_big_stream", ".vhd");
    {
        std::ofstream(bigPath, std::ios::binary).write(reinterpret_cast<const char*>(bigVhd.data()),
                                                       static_cast<std::streamsize>(bigVhd.size()));
    }
    {
        DiskReader r;
        ASSERT_TRUE(r.attachVhdFile(pathToUtf8(bigPath), &err)) << err;
        EXPECT_EQ(r.getDiskSize(), bigVirtual);
        uint8_t boot[512]{};
        auto rr = r.readSectors(0, 512, boot);
        ASSERT_TRUE(rr.success) << rr.error;
        EXPECT_EQ(boot[510], 0x55);
        EXPECT_EQ(boot[511], 0xAA);
        uint8_t tail[512]{};
        auto rt = r.readSectors(70ull << 20, 512, tail);
        ASSERT_TRUE(rt.success) << rt.error;
        EXPECT_EQ(tail[0], 0u);
    }
    std::filesystem::remove(bigPath);
}

// --- Phase 4F: streaming sparse readers over the 64 MiB extract cap ---------
// A successful attach of a >64 MiB virtual image proves the streaming path:
// the in-memory fallback refuses expansion past kVhdFamilyMaxExpandBytes.
// RAM stays O(1) because the fixture file itself is a few hundred KiB while
// the virtual disk is 128 MiB.

namespace {

void wrBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}
void wrBe64(uint8_t* p, uint64_t v) {
    wrBe32(p, static_cast<uint32_t>(v >> 32));
    wrBe32(p + 4, static_cast<uint32_t>(v));
}

std::string b64Encode(const uint8_t* p, size_t n) {
    static const char* tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < n; i += 3) {
        const uint32_t v = (static_cast<uint32_t>(p[i]) << 16) |
                           (i + 1 < n ? static_cast<uint32_t>(p[i + 1]) << 8 : 0u) |
                           (i + 2 < n ? static_cast<uint32_t>(p[i + 2]) : 0u);
        out.push_back(tbl[(v >> 18) & 63]);
        out.push_back(tbl[(v >> 12) & 63]);
        out.push_back(i + 1 < n ? tbl[(v >> 6) & 63] : '=');
        out.push_back(i + 2 < n ? tbl[v & 63] : '=');
    }
    return out;
}

void writeFileBytes(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

constexpr uint64_t kStreamVirt = 128ull << 20; // 128 MiB — double the extract cap

void expectMarker(DiskReader& r, uint64_t off, const char* marker, size_t len) {
    std::vector<uint8_t> buf(len, 0);
    auto rr = r.readBytes(off, static_cast<uint32_t>(len), buf.data());
    ASSERT_TRUE(rr.success) << rr.error;
    EXPECT_EQ(0, std::memcmp(buf.data(), marker, len)) << "marker mismatch at " << off;
}

void expectZeroRange(DiskReader& r, uint64_t off, uint32_t len) {
    std::vector<uint8_t> buf(len, 0xAB);
    auto rr = r.readBytes(off, len, buf.data());
    ASSERT_TRUE(rr.success) << rr.error;
    for (uint32_t i = 0; i < len; ++i) EXPECT_EQ(buf[i], 0u) << "nonzero at " << off + i;
}

// 128 MiB sparse VMDK: 64 KiB grains, data only in first and last grain.
std::vector<uint8_t> buildSparseVmdk() {
    constexpr uint64_t grainSecs = 128; // 64 KiB grains
    constexpr uint32_t gtesPerGt = 512;
    constexpr uint64_t grains = (kStreamVirt / 512) / grainSecs; // 2048
    constexpr uint64_t gts = grains / gtesPerGt; // 4 tables, 4 sectors each
    // layout: header@0, GT0..GT3 @ sectors 2,6,10,14; GD @ 18;
    // grain0 data @ sector 32, last-grain data @ sector 160.
    std::vector<uint8_t> img(288 * 512, 0);
    std::memcpy(img.data(), "KDMV", 4);
    wrLe32(img.data() + 4, 1);
    wrLe32(img.data() + 8, 0);
    wrLe64(img.data() + 12, kStreamVirt / 512);
    wrLe64(img.data() + 20, grainSecs);
    wrLe32(img.data() + 44, gtesPerGt);
    wrLe64(img.data() + 56, 18);
    for (uint64_t t = 0; t < gts; ++t) {
        wrLe32(img.data() + 18 * 512 + t * 4, static_cast<uint32_t>(2 + t * 4));
    }
    wrLe32(img.data() + 2 * 512, 32); // GT0[0] -> first grain data
    wrLe32(img.data() + 14 * 512 + 511 * 4, 160); // GT3[511] -> last grain data
    std::memcpy(img.data() + 32 * 512, "VMDKSTREAM0", 11);
    std::memcpy(img.data() + 160 * 512, "VMDKSTREAMEND", 13);
    return img;
}

// 128 MiB sparse QCOW2: 64 KiB clusters, one L2 table, data in clusters
// for virtual cluster 0 and virtual cluster 2047 only.
std::vector<uint8_t> buildSparseQcow2() {
    constexpr uint32_t clusterBits = 16;
    constexpr uint64_t cluster = 1ull << clusterBits;
    std::vector<uint8_t> img(static_cast<size_t>(5 * cluster), 0);
    std::memcpy(img.data(), "QFI\xFB", 4);
    wrBe32(img.data() + 4, 2);
    wrBe32(img.data() + 20, clusterBits);
    wrBe64(img.data() + 24, kStreamVirt);
    wrBe32(img.data() + 36, 1);
    wrBe64(img.data() + 40, cluster); // L1 at cluster 1
    wrBe64(img.data() + cluster, 2 * cluster); // L1[0] -> L2 at cluster 2
    wrBe64(img.data() + 2 * cluster, 3 * cluster); // L2[0] -> data cluster 3
    wrBe64(img.data() + 2 * cluster + 2047 * 8, 4 * cluster); // L2[2047] -> cluster 4
    std::memcpy(img.data() + 3 * cluster, "QCOW2STREAM0", 12);
    std::memcpy(img.data() + 4 * cluster, "QCOW2STREAMEND", 14);
    return img;
}

// 128 MiB sparse VDI: 1 MiB blocks, data only in block 0 and block 127.
std::vector<uint8_t> buildSparseVdi() {
    constexpr uint32_t blockSize = 1u << 20;
    constexpr uint32_t blocks = 128;
    constexpr uint32_t offData = 4096;
    std::vector<uint8_t> img(offData + 2 * blockSize, 0);
    wrLe32(img.data() + 64, 0xBEDA107Fu);
    wrLe32(img.data() + 76, 2); // dynamic
    wrLe32(img.data() + 340, 512); // offBmap
    wrLe32(img.data() + 344, offData);
    wrLe32(img.data() + 360, 512);
    wrLe64(img.data() + 368, kStreamVirt);
    wrLe32(img.data() + 376, blockSize);
    wrLe32(img.data() + 384, blocks);
    for (uint32_t i = 0; i < blocks; ++i) wrLe32(img.data() + 512 + i * 4, 0xFFFFFFFFu);
    wrLe32(img.data() + 512, 0); // virtual block 0 -> physical 0
    wrLe32(img.data() + 512 + 127 * 4, 1); // virtual block 127 -> physical 1
    std::memcpy(img.data() + offData, "VDISTREAM0", 10);
    std::memcpy(img.data() + offData + blockSize, "VDISTREAMEND", 12);
    return img;
}

// 128 MiB sparse DMG: two UDRW raw runs covering the first and final
// 1024 bytes of the volume.
std::vector<uint8_t> buildSparseDmg() {
    constexpr uint64_t sectors = kStreamVirt / 512;
    constexpr uint32_t koly = 512;
    constexpr uint32_t mishHdr = 204;
    constexpr uint32_t runSz = 40;
    std::vector<uint8_t> data(2048, 0);
    std::memcpy(data.data(), "DMGSTREAM0", 10);
    std::memcpy(data.data() + 1024, "DMGSTREAMEND", 12);
    std::vector<uint8_t> mish(mishHdr + 3 * runSz, 0);
    std::memcpy(mish.data(), "mish", 4);
    wrBe32(mish.data() + 4, 1);
    wrBe64(mish.data() + 16, sectors);
    wrBe32(mish.data() + 200, 3);
    uint8_t* r0 = mish.data() + mishHdr;
    wrBe32(r0, 1); // UDRW raw
    wrBe64(r0 + 8, 0);
    wrBe64(r0 + 16, 2);
    wrBe64(r0 + 24, 0);
    wrBe64(r0 + 32, 1024);
    uint8_t* r1 = r0 + runSz;
    wrBe32(r1, 1);
    wrBe64(r1 + 8, sectors - 2);
    wrBe64(r1 + 16, 2);
    wrBe64(r1 + 24, 1024);
    wrBe64(r1 + 32, 1024);
    wrBe32(r1 + runSz, 0xFFFFFFFFu); // terminator
    const std::string b64 = b64Encode(mish.data(), mish.size());
    std::string xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict><key>resource-fork</key><dict>"
        "<key>blkx</key><array><dict><key>Data</key><data>";
    xml += b64;
    xml += "</data></dict></array></dict></dict></plist>\n";
    std::vector<uint8_t> out(data.size() + xml.size() + koly, 0);
    std::memcpy(out.data(), data.data(), data.size());
    std::memcpy(out.data() + data.size(), xml.data(), xml.size());
    uint8_t* k = out.data() + data.size() + xml.size();
    std::memcpy(k, "koly", 4);
    wrBe32(k + 4, 4);
    wrBe32(k + 8, koly);
    wrBe64(k + 32, data.size());
    wrBe64(k + 216, data.size());
    wrBe64(k + 224, xml.size());
    wrBe64(k + 492, sectors);
    return out;
}

} // namespace

TEST(VmdkStreaming, SparseOver64MiBByteExact) {
    const auto img = buildSparseVmdk();
    ASSERT_LT(img.size(), kStreamVirt / 16) << "fixture must stay sparse on disk";
    const auto path = bytebackTestTemp("byteback_vmdk_stream", ".vmdk");
    writeFileBytes(pathToUtf8(path), img);
    {
        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachVhdFile(pathToUtf8(path), &err)) << err;
        ASSERT_EQ(r.getDiskSize(), kStreamVirt);
        expectMarker(r, 0, "VMDKSTREAM0", 11);
        expectMarker(r, 2047ull * 65536, "VMDKSTREAMEND", 13);
        expectZeroRange(r, 1024ull * 65536, 512); // unallocated middle grain
        expectZeroRange(r, 65536 - 32, 64); // straddles grain0/grain1 boundary
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);
}

TEST(Qcow2Streaming, SparseOver64MiBByteExact) {
    const auto img = buildSparseQcow2();
    ASSERT_LT(img.size(), kStreamVirt / 16) << "fixture must stay sparse on disk";
    const auto path = bytebackTestTemp("byteback_qcow2_stream", ".qcow2");
    writeFileBytes(pathToUtf8(path), img);
    {
        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachVhdFile(pathToUtf8(path), &err)) << err;
        ASSERT_EQ(r.getDiskSize(), kStreamVirt);
        expectMarker(r, 0, "QCOW2STREAM0", 12);
        expectMarker(r, 2047ull * 65536, "QCOW2STREAMEND", 14);
        expectZeroRange(r, 500ull * 65536, 512); // unallocated middle cluster
        expectZeroRange(r, 65536 - 32, 64); // straddles cluster boundary
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);
}

TEST(VdiStreaming, SparseOver64MiBByteExact) {
    const auto img = buildSparseVdi();
    ASSERT_LT(img.size(), kStreamVirt / 16) << "fixture must stay sparse on disk";
    const auto path = bytebackTestTemp("byteback_vdi_stream", ".vdi");
    writeFileBytes(pathToUtf8(path), img);
    {
        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachVhdFile(pathToUtf8(path), &err)) << err;
        ASSERT_EQ(r.getDiskSize(), kStreamVirt);
        expectMarker(r, 0, "VDISTREAM0", 10);
        expectMarker(r, 127ull << 20, "VDISTREAMEND", 12);
        expectZeroRange(r, 64ull << 20, 512); // unallocated middle block
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);
}

TEST(DmgStreaming, SparseOver64MiBByteExact) {
    const auto img = buildSparseDmg();
    ASSERT_LT(img.size(), kStreamVirt / 16) << "fixture must stay sparse on disk";
    const auto path = bytebackTestTemp("byteback_dmg_stream", ".dmg");
    writeFileBytes(pathToUtf8(path), img);
    {
        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachVhdFile(pathToUtf8(path), &err)) << err;
        ASSERT_EQ(r.getDiskSize(), kStreamVirt);
        expectMarker(r, 0, "DMGSTREAM0", 10);
        expectMarker(r, kStreamVirt - 1024, "DMGSTREAMEND", 12);
        expectZeroRange(r, 64ull << 20, 512); // gap between runs reads zero
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);
}

// Compressed-unit streaming coverage: same 128 MiB sparse layout as the raw
// variants, but every allocated unit is deflate-compressed. Proves both the
// streaming path (over the 64 MiB extract cap) and the decompressor wiring.

namespace {

bool deflateRawChunks(const uint8_t* in, size_t inLen, std::vector<uint8_t>& out, bool rawDeflate) {
    z_stream zs;
    std::memset(&zs, 0, sizeof(zs));
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, rawDeflate ? -15 : 15, 8,
                     Z_DEFAULT_STRATEGY) != Z_OK) {
        return false;
    }
    out.resize(compressBound(static_cast<uLong>(inLen)));
    zs.next_in = const_cast<Bytef*>(in);
    zs.avail_in = static_cast<uInt>(inLen);
    zs.next_out = out.data();
    zs.avail_out = static_cast<uInt>(out.size());
    const int rc = deflate(&zs, Z_FINISH);
    const size_t produced = zs.total_out;
    deflateEnd(&zs);
    if (rc != Z_STREAM_END) return false;
    out.resize(produced);
    return true;
}

// streamOptimized VMDK: both allocated grains stored as compressed blobs.
std::vector<uint8_t> buildSparseVmdkCompressed() {
    constexpr uint64_t grainSecs = 128;
    constexpr uint64_t grainBytes = grainSecs * 512;
    std::vector<uint8_t> g0(grainBytes, 0), g1(grainBytes, 0);
    std::memcpy(g0.data(), "VMDKSTREAM0", 11);
    std::memcpy(g1.data(), "VMDKSTREAMEND", 13);
    std::vector<uint8_t> z0, z1;
    if (!deflateRawChunks(g0.data(), g0.size(), z0, false)) return {};
    if (!deflateRawChunks(g1.data(), g1.size(), z1, false)) return {};
    // compressed blob: LE64 virtual grain sector @0, zlen @8, payload @12,
    // padded to whole sectors.
    auto blobSecs = [](size_t zlen) { return (12 + zlen + 511) / 512; };
    const uint64_t sec0 = 32;
    const uint64_t sec1 = sec0 + blobSecs(z0.size());
    // streamOptimized layout: header gdOff is GD_AT_END; the footer copy in
    // the last sector carries the real grain directory offset.
    const uint64_t totalSecs = sec1 + blobSecs(z1.size()) + 1;
    std::vector<uint8_t> img(static_cast<size_t>(totalSecs) * 512, 0);
    std::memcpy(img.data(), "KDMV", 4);
    wrLe32(img.data() + 4, 1);
    wrLe32(img.data() + 8, 1u << 16); // compressed flag
    wrLe64(img.data() + 12, kStreamVirt / 512);
    wrLe64(img.data() + 20, grainSecs);
    wrLe32(img.data() + 44, 512);
    wrLe64(img.data() + 56, 0xFFFFFFFFFFFFFFFFull); // GD_AT_END
    wrLe16(img.data() + 77, 1); // deflate compression algorithm
    // footer copy of the header with the real GD offset
    uint8_t* ftr = img.data() + (totalSecs - 1) * 512;
    std::memcpy(ftr, img.data(), 512);
    wrLe64(ftr + 56, 18);
    for (uint64_t t = 0; t < 4; ++t) {
        wrLe32(img.data() + 18 * 512 + t * 4, static_cast<uint32_t>(2 + t * 4));
    }
    wrLe32(img.data() + 2 * 512, static_cast<uint32_t>(sec0));
    wrLe32(img.data() + 14 * 512 + 511 * 4, static_cast<uint32_t>(sec1));
    wrLe64(img.data() + sec0 * 512, 0);
    wrLe32(img.data() + sec0 * 512 + 8, static_cast<uint32_t>(z0.size()));
    std::memcpy(img.data() + sec0 * 512 + 12, z0.data(), z0.size());
    wrLe64(img.data() + sec1 * 512, 2047 * grainSecs);
    wrLe32(img.data() + sec1 * 512 + 8, static_cast<uint32_t>(z1.size()));
    std::memcpy(img.data() + sec1 * 512 + 12, z1.data(), z1.size());
    return img;
}

// QCOW2 with raw-deflate compressed data clusters.
std::vector<uint8_t> buildSparseQcow2Compressed() {
    constexpr uint32_t clusterBits = 16;
    constexpr uint64_t cluster = 1ull << clusterBits;
    constexpr uint32_t cshift = 62u - (clusterBits - 8u);
    std::vector<uint8_t> c0(cluster, 0), c1(cluster, 0);
    std::memcpy(c0.data(), "QCOW2STREAM0", 12);
    std::memcpy(c1.data(), "QCOW2STREAMEND", 14);
    std::vector<uint8_t> z0, z1;
    if (!deflateRawChunks(c0.data(), c0.size(), z0, true)) return {};
    if (!deflateRawChunks(c1.data(), c1.size(), z1, true)) return {};
    std::vector<uint8_t> img(static_cast<size_t>(5 * cluster), 0);
    std::memcpy(img.data(), "QFI\xFB", 4);
    wrBe32(img.data() + 4, 2);
    wrBe32(img.data() + 20, clusterBits);
    wrBe64(img.data() + 24, kStreamVirt);
    wrBe32(img.data() + 36, 1);
    wrBe64(img.data() + 40, cluster);
    wrBe64(img.data() + cluster, 2 * cluster);
    // compressed L2 entries: bit62 | ((sectors-1) << cshift) | host offset.
    const uint64_t host0 = 3 * cluster;
    const uint64_t host1 = 4 * cluster;
    const uint64_t nb0 = (z0.size() + 511) / 512;
    const uint64_t nb1 = (z1.size() + 511) / 512;
    wrBe64(img.data() + 2 * cluster, (1ull << 62) | ((nb0 - 1) << cshift) | host0);
    wrBe64(img.data() + 2 * cluster + 2047 * 8, (1ull << 62) | ((nb1 - 1) << cshift) | host1);
    std::memcpy(img.data() + host0, z0.data(), z0.size());
    std::memcpy(img.data() + host1, z1.data(), z1.size());
    return img;
}

bool bz2CompressBlock(const uint8_t* in, size_t inLen, std::vector<uint8_t>& out) {
    unsigned int destLen = static_cast<unsigned int>(inLen + inLen / 100 + 601);
    out.resize(destLen);
    const int rc = BZ2_bzBuffToBuffCompress(reinterpret_cast<char*>(out.data()), &destLen,
                                            const_cast<char*>(reinterpret_cast<const char*>(in)),
                                            static_cast<unsigned int>(inLen), 1, 0, 0);
    if (rc != BZ_OK) return false;
    out.resize(destLen);
    return true;
}

// DMG with compressed runs — UDZO zlib or UDBZ bzip2 by run type.
std::vector<uint8_t> buildSparseDmgCompressed(uint32_t runType) {
    constexpr uint64_t sectors = kStreamVirt / 512;
    constexpr uint32_t koly = 512;
    constexpr uint32_t mishHdr = 204;
    constexpr uint32_t runSz = 40;
    std::vector<uint8_t> r0raw(1024, 0), r1raw(1024, 0);
    std::memcpy(r0raw.data(), "DMGSTREAM0", 10);
    std::memcpy(r1raw.data(), "DMGSTREAMEND", 12);
    std::vector<uint8_t> z0, z1;
    if (runType == 0x80000006u) {
        if (!bz2CompressBlock(r0raw.data(), r0raw.size(), z0)) return {};
        if (!bz2CompressBlock(r1raw.data(), r1raw.size(), z1)) return {};
    } else {
        if (!deflateRawChunks(r0raw.data(), r0raw.size(), z0, false)) return {};
        if (!deflateRawChunks(r1raw.data(), r1raw.size(), z1, false)) return {};
    }
    std::vector<uint8_t> data(z0.size() + z1.size());
    std::memcpy(data.data(), z0.data(), z0.size());
    std::memcpy(data.data() + z0.size(), z1.data(), z1.size());
    std::vector<uint8_t> mish(mishHdr + 3 * runSz, 0);
    std::memcpy(mish.data(), "mish", 4);
    wrBe32(mish.data() + 4, 1);
    wrBe64(mish.data() + 16, sectors);
    wrBe32(mish.data() + 200, 3);
    uint8_t* r0 = mish.data() + mishHdr;
    wrBe32(r0, runType);
    wrBe64(r0 + 8, 0);
    wrBe64(r0 + 16, 2);
    wrBe64(r0 + 24, 0);
    wrBe64(r0 + 32, z0.size());
    uint8_t* r1 = r0 + runSz;
    wrBe32(r1, runType);
    wrBe64(r1 + 8, sectors - 2);
    wrBe64(r1 + 16, 2);
    wrBe64(r1 + 24, z0.size());
    wrBe64(r1 + 32, z1.size());
    wrBe32(r1 + runSz, 0xFFFFFFFFu);
    const std::string b64 = b64Encode(mish.data(), mish.size());
    std::string xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict><key>resource-fork</key><dict>"
        "<key>blkx</key><array><dict><key>Data</key><data>";
    xml += b64;
    xml += "</data></dict></array></dict></dict></plist>\n";
    std::vector<uint8_t> out(data.size() + xml.size() + koly, 0);
    std::memcpy(out.data(), data.data(), data.size());
    std::memcpy(out.data() + data.size(), xml.data(), xml.size());
    uint8_t* k = out.data() + data.size() + xml.size();
    std::memcpy(k, "koly", 4);
    wrBe32(k + 4, 4);
    wrBe32(k + 8, koly);
    wrBe64(k + 32, data.size());
    wrBe64(k + 216, data.size());
    wrBe64(k + 224, xml.size());
    wrBe64(k + 492, sectors);
    return out;
}

} // namespace

TEST(VmdkStreaming, CompressedGrainByteExact) {
    const auto img = buildSparseVmdkCompressed();
    ASSERT_FALSE(img.empty());
    const auto path = bytebackTestTemp("byteback_vmdk_zstream", ".vmdk");
    writeFileBytes(pathToUtf8(path), img);
    {
        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachVhdFile(pathToUtf8(path), &err)) << err;
        ASSERT_EQ(r.getDiskSize(), kStreamVirt);
        expectMarker(r, 0, "VMDKSTREAM0", 11);
        expectMarker(r, 2047ull * 65536, "VMDKSTREAMEND", 13);
        expectZeroRange(r, 1024ull * 65536, 512);
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);
}

TEST(Qcow2Streaming, CompressedClusterByteExact) {
    const auto img = buildSparseQcow2Compressed();
    ASSERT_FALSE(img.empty());
    const auto path = bytebackTestTemp("byteback_qcow2_zstream", ".qcow2");
    writeFileBytes(pathToUtf8(path), img);
    {
        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachVhdFile(pathToUtf8(path), &err)) << err;
        ASSERT_EQ(r.getDiskSize(), kStreamVirt);
        expectMarker(r, 0, "QCOW2STREAM0", 12);
        expectMarker(r, 2047ull * 65536, "QCOW2STREAMEND", 14);
        expectZeroRange(r, 500ull * 65536, 512);
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);
}

TEST(DmgStreaming, UdzoOver64MiBByteExact) {
    const auto img = buildSparseDmgCompressed(0x80000005u);
    ASSERT_FALSE(img.empty());
    const auto path = bytebackTestTemp("byteback_dmg_zstream", ".dmg");
    writeFileBytes(pathToUtf8(path), img);
    {
        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachVhdFile(pathToUtf8(path), &err)) << err;
        ASSERT_EQ(r.getDiskSize(), kStreamVirt);
        expectMarker(r, 0, "DMGSTREAM0", 10);
        expectMarker(r, kStreamVirt - 1024, "DMGSTREAMEND", 12);
        expectZeroRange(r, 64ull << 20, 512);
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);
}

TEST(DmgStreaming, UdbzOver64MiBByteExact) {
    const auto img = buildSparseDmgCompressed(0x80000006u);
    ASSERT_FALSE(img.empty());
    const auto path = bytebackTestTemp("byteback_dmg_bzstream", ".dmg");
    writeFileBytes(pathToUtf8(path), img);
    {
        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachVhdFile(pathToUtf8(path), &err)) << err;
        ASSERT_EQ(r.getDiskSize(), kStreamVirt);
        expectMarker(r, 0, "DMGSTREAM0", 10);
        expectMarker(r, kStreamVirt - 1024, "DMGSTREAMEND", 12);
        expectZeroRange(r, 64ull << 20, 512);
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);
}

// --- Wave 1 Track B: >64 MiB streaming dirty-log VHDX, differencing VHDX/VHD/VDI,
//     4Kn VHDX sector propagation, VMware text-descriptor VMDK, and encrypted DMG v2 ---

namespace {

struct VhdxFixtureBlock {
    uint32_t blkIdx = 0;
    uint8_t state = 6; // 2=zero, 6=fully present, 7=partially present
    std::vector<uint8_t> data; // up to 1 MiB
    std::vector<uint8_t> sectorBitmap; // per-block sector bitmap bytes (for state 7)
};

std::vector<uint8_t> buildSparseVhdxFixture(uint64_t virtualSize, uint32_t logicalSector,
                                            bool hasParent, const std::string& parentRel,
                                            const std::string& parentAbs,
                                            const std::vector<VhdxFixtureBlock>& blocks) {
    constexpr uint64_t k1M = 1ull << 20;
    constexpr uint64_t k64K = 64ull << 10;
    constexpr uint32_t kBlkSize = 1u << 20;
    static const uint8_t kGuidBat[16] = {
        0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42,
        0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08};
    static const uint8_t kGuidMeta[16] = {
        0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B,
        0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E};
    static const uint8_t kGuidFileParams[16] = {
        0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D,
        0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B};
    static const uint8_t kGuidVirtSize[16] = {
        0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48,
        0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8};
    static const uint8_t kGuidDiskId[16] = {
        0xAB, 0x12, 0xCA, 0xBE, 0xE6, 0xB2, 0x23, 0x45,
        0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46};
    static const uint8_t kGuidLogiSec[16] = {
        0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47,
        0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F};
    static const uint8_t kGuidPhysSec[16] = {
        0xC7, 0x48, 0xA3, 0xCD, 0x5D, 0x44, 0x71, 0x44,
        0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56};
    static const uint8_t kGuidParentLocator[16] = {
        0x2D, 0x5F, 0xD3, 0xA8, 0x0B, 0xB3, 0x4D, 0x45,
        0xAB, 0xF7, 0xD3, 0xD8, 0x48, 0x34, 0xAB, 0x0C};
    static const uint8_t kGuidParentType[16] = {
        0x0B, 0x3E, 0xA8, 0xB7, 0xDA, 0x4D, 0xD4, 0x4D,
        0x95, 0x8D, 0x7C, 0x0C, 0xAD, 0xD0, 0x7C, 0x65};

    const uint64_t metaOff = k1M;
    const uint64_t batOff = 2ull * k1M;
    uint64_t nextData = 3ull * k1M;

    const uint64_t dataBlocks = (virtualSize + kBlkSize - 1) / kBlkSize;
    const uint64_t chunkRatio = (1ull << 23) * static_cast<uint64_t>(logicalSector) / kBlkSize;
    const uint64_t absent = hasParent ? 0ull : 2ull;

    std::vector<uint8_t> out(static_cast<size_t>(3ull * k1M), 0);
    std::memcpy(out.data(), "vhdxfile", 8);

    auto writeHdr = [&](uint8_t* h, uint64_t seq) {
        std::memcpy(h, "head", 4);
        wrLe64(h + 8, seq);
        std::memset(h + 16, 0x11, 16);
        std::memset(h + 32, 0x22, 16);
        wrLe16(h + 66, 1);
        stampVhdxHeaderCrc(h);
    };
    writeHdr(out.data() + k64K, 1);
    writeHdr(out.data() + 2 * k64K, 0);

    auto writeReg = [&](uint8_t* t) {
        std::memcpy(t, "regi", 4);
        wrLe32(t + 8, 2);
        std::memcpy(t + 16, kGuidBat, 16);
        wrLe64(t + 32, batOff);
        wrLe32(t + 40, static_cast<uint32_t>(k1M));
        wrLe32(t + 44, 1);
        std::memcpy(t + 48, kGuidMeta, 16);
        wrLe64(t + 64, metaOff);
        wrLe32(t + 72, static_cast<uint32_t>(k1M));
        wrLe32(t + 76, 1);
        std::memset(t + 4, 0, 4);
        wrLe32(t + 4, refsCrc32c(t, static_cast<size_t>(k64K)));
    };
    writeReg(out.data() + 3 * k64K);
    writeReg(out.data() + 4 * k64K);

    auto writeMetaEntry = [](uint8_t* e, const uint8_t* guid, uint32_t off, uint32_t len, uint32_t bits) {
        std::memcpy(e, guid, 16);
        wrLe32(e + 16, off);
        wrLe32(e + 20, len);
        wrLe32(e + 24, bits);
    };
    uint8_t* meta = out.data() + static_cast<size_t>(metaOff);
    std::memcpy(meta, "metadata", 8);
    const bool hasLoc = hasParent && (!parentRel.empty() || !parentAbs.empty());
    wrLe16(meta + 10, hasLoc ? 6 : 5);
    constexpr uint32_t kItemBase = static_cast<uint32_t>(k64K);
    writeMetaEntry(meta + 32, kGuidFileParams, kItemBase, 8, 4);
    writeMetaEntry(meta + 64, kGuidVirtSize, kItemBase + 8, 8, 6);
    writeMetaEntry(meta + 96, kGuidDiskId, kItemBase + 16, 16, 6);
    writeMetaEntry(meta + 128, kGuidLogiSec, kItemBase + 32, 4, 6);
    writeMetaEntry(meta + 160, kGuidPhysSec, kItemBase + 36, 4, 6);
    wrLe32(meta + kItemBase, kBlkSize);
    wrLe32(meta + kItemBase + 4, hasParent ? 2u : 0u);
    wrLe64(meta + kItemBase + 8, virtualSize);
    std::memset(meta + kItemBase + 16, 0xAB, 16);
    wrLe32(meta + kItemBase + 32, logicalSector);
    wrLe32(meta + kItemBase + 36, logicalSector);

    if (hasLoc) {
        const std::string keyStr = !parentRel.empty() ? "relative_win32_path" : "absolute_win32_path";
        const std::string& valStr = !parentRel.empty() ? parentRel : parentAbs;
        const uint32_t kLen = static_cast<uint32_t>(keyStr.size() * 2);
        const uint32_t vLen = static_cast<uint32_t>(valStr.size() * 2);
        const uint32_t kOff = 32;
        const uint32_t vOff = kOff + kLen;
        const uint32_t locLen = vOff + vLen;
        const uint32_t locOff = kItemBase + 40;
        writeMetaEntry(meta + 192, kGuidParentLocator, locOff, locLen, 4);
        uint8_t* pl = meta + locOff;
        std::memcpy(pl, kGuidParentType, 16);
        wrLe16(pl + 18, 1);
        wrLe32(pl + 20, kOff);
        wrLe32(pl + 24, vOff);
        wrLe16(pl + 28, static_cast<uint16_t>(kLen));
        wrLe16(pl + 30, static_cast<uint16_t>(vLen));
        for (size_t i = 0; i < keyStr.size(); ++i) pl[kOff + i * 2] = static_cast<uint8_t>(keyStr[i]);
        for (size_t i = 0; i < valStr.size(); ++i) pl[vOff + i * 2] = static_cast<uint8_t>(valStr[i]);
    }

    // Initialize payload BAT entries to absent (0 for differencing, 2 for dynamic).
    uint8_t* batp = out.data() + static_cast<size_t>(batOff);
    for (uint64_t b = 0; b < dataBlocks; ++b) {
        const uint64_t batIdx = b + (b / chunkRatio);
        wrLe64(batp + static_cast<size_t>(batIdx) * 8, absent);
    }

    bool needChunk0Sb = false;
    std::vector<uint8_t> chunk0Sb(static_cast<size_t>(k1M), 0);
    std::vector<uint8_t> blobs;

    for (const auto& spec : blocks) {
        const uint64_t batIdx = spec.blkIdx + (spec.blkIdx / chunkRatio);
        if (spec.state == 2) {
            wrLe64(batp + static_cast<size_t>(batIdx) * 8, 2ull);
            continue;
        }
        if (spec.state == 6 || spec.state == 7) {
            wrLe64(batp + static_cast<size_t>(batIdx) * 8, ((nextData / k1M) << 20) | spec.state);
            std::vector<uint8_t> blk(kBlkSize, 0);
            if (!spec.data.empty()) {
                std::memcpy(blk.data(), spec.data.data(),
                            std::min<size_t>(spec.data.size(), blk.size()));
            }
            blobs.insert(blobs.end(), blk.begin(), blk.end());
            nextData += k1M;
            if (spec.state == 7 && spec.blkIdx < chunkRatio) {
                needChunk0Sb = true;
                const uint64_t sectorsPerBlk = kBlkSize / logicalSector;
                const uint64_t byteOff = (static_cast<uint64_t>(spec.blkIdx) * sectorsPerBlk) / 8ull;
                if (!spec.sectorBitmap.empty() && byteOff + spec.sectorBitmap.size() <= chunk0Sb.size()) {
                    std::memcpy(chunk0Sb.data() + static_cast<size_t>(byteOff),
                                spec.sectorBitmap.data(), spec.sectorBitmap.size());
                }
            }
        }
    }
    if (needChunk0Sb) {
        const uint64_t sbBatIdx = chunkRatio;
        wrLe64(batp + static_cast<size_t>(sbBatIdx) * 8, ((nextData / k1M) << 20) | 6ull);
        blobs.insert(blobs.end(), chunk0Sb.begin(), chunk0Sb.end());
        nextData += k1M;
    }

    out.insert(out.end(), blobs.begin(), blobs.end());
    return out;
}

uint32_t vhdChecksum(const uint8_t* p, size_t n, size_t skipOff) {
    uint32_t sum = 0;
    for (size_t i = 0; i < n; ++i) {
        if (i >= skipOff && i < skipOff + 4) continue;
        sum += p[i];
    }
    return ~sum;
}

struct VhdFixtureBlock {
    uint32_t blkIdx = 0;
    std::vector<uint8_t> bitmap; // up to 512 bytes (MSB-first per MS VHD spec)
    std::vector<uint8_t> data;   // up to 2 MiB
};

std::vector<uint8_t> buildSparseDynamicVhdFixture(uint64_t virtualSize,
                                                  const std::string& parentRel,
                                                  const std::vector<VhdFixtureBlock>& blocks) {
    constexpr uint32_t kBlkSize = 2u << 20;
    constexpr uint32_t kBitmapBytes = 512;
    constexpr uint64_t kBatOff = 1536;
    const uint32_t entries = static_cast<uint32_t>((virtualSize + kBlkSize - 1) / kBlkSize);
    const uint32_t batBytes = std::max<uint32_t>(512u, ((entries * 4u + 511u) / 512u) * 512u);
    const uint64_t firstDataOff = ((kBatOff + batBytes + 4095ull) / 4096ull) * 4096ull;

    std::vector<uint32_t> bat(entries, 0xFFFFFFFFu);
    std::vector<uint8_t> dataBlobs;
    uint64_t curOff = firstDataOff;
    for (const auto& b : blocks) {
        bat[b.blkIdx] = static_cast<uint32_t>(curOff / 512ull);
        std::vector<uint8_t> raw(kBitmapBytes + kBlkSize, 0);
        if (b.bitmap.empty()) {
            std::memset(raw.data(), 0xFF, kBitmapBytes);
        } else {
            std::memcpy(raw.data(), b.bitmap.data(), std::min<size_t>(b.bitmap.size(), kBitmapBytes));
        }
        if (!b.data.empty()) {
            std::memcpy(raw.data() + kBitmapBytes, b.data.data(),
                        std::min<size_t>(b.data.size(), kBlkSize));
        }
        dataBlobs.insert(dataBlobs.end(), raw.begin(), raw.end());
        curOff += raw.size();
    }

    std::vector<uint8_t> out(static_cast<size_t>(firstDataOff), 0);
    uint8_t* dh = out.data() + 512;
    std::memcpy(dh, "cxsparse", 8);
    std::memset(dh + 8, 0xFF, 8);
    wrBe64(dh + 16, kBatOff);
    wrBe32(dh + 24, 0x00010000u);
    wrBe32(dh + 28, entries);
    wrBe32(dh + 32, kBlkSize);
    if (!parentRel.empty()) {
        // Real Microsoft VHD Dynamic Header +64 uses UTF-16BE.
        for (size_t i = 0; i < parentRel.size() && i < 255; ++i) {
            dh[64 + i * 2] = 0;
            dh[64 + i * 2 + 1] = static_cast<uint8_t>(parentRel[i]);
        }
    }
    wrBe32(dh + 36, vhdChecksum(dh, 1024, 36));

    for (uint32_t i = 0; i < entries; ++i) {
        wrBe32(out.data() + static_cast<size_t>(kBatOff) + static_cast<size_t>(i) * 4, bat[i]);
    }
    out.insert(out.end(), dataBlobs.begin(), dataBlobs.end());

    uint8_t ftr[512]{};
    std::memcpy(ftr, "conectix", 8);
    wrBe32(ftr + 8, 2);
    wrBe32(ftr + 0x0C, 0x00010000u);
    wrBe64(ftr + 0x10, 512);
    std::memcpy(ftr + 0x1C, "bytb", 4);
    wrBe64(ftr + 0x28, virtualSize);
    wrBe64(ftr + 0x30, virtualSize);
    wrBe32(ftr + 0x3C, parentRel.empty() ? 3u : 4u);
    wrBe32(ftr + 0x40, vhdChecksum(ftr, 512, 0x40));
    std::memcpy(out.data(), ftr, 512);
    out.insert(out.end(), ftr, ftr + 512);
    return out;
}

std::vector<uint8_t> buildSparseVdiFixture(uint64_t virtualSize, uint32_t type,
                                           uint8_t createUuidByte, uint8_t linkageUuidByte,
                                           const std::vector<std::pair<uint32_t, std::vector<uint8_t>>>& blocks) {
    constexpr uint32_t kBlkSize = 1u << 20;
    constexpr uint32_t kOffData = 4096;
    const uint32_t nBlocks = static_cast<uint32_t>((virtualSize + kBlkSize - 1) / kBlkSize);
    std::vector<uint8_t> img(kOffData + blocks.size() * kBlkSize, 0);
    const char* info = "<<< Oracle VM VirtualBox Disk Image >>>\n";
    std::memcpy(img.data(), info, std::strlen(info));
    wrLe32(img.data() + 64, 0xBEDA107Fu);
    wrLe32(img.data() + 68, 0x00010001u);
    wrLe32(img.data() + 72, 400);
    wrLe32(img.data() + 76, type);
    wrLe32(img.data() + 340, 512);
    wrLe32(img.data() + 344, kOffData);
    wrLe32(img.data() + 360, 512);
    wrLe64(img.data() + 368, virtualSize);
    wrLe32(img.data() + 376, kBlkSize);
    wrLe32(img.data() + 384, nBlocks);
    wrLe32(img.data() + 388, static_cast<uint32_t>(blocks.size()));
    std::memset(img.data() + 392, createUuidByte, 16);
    if (type == 4) std::memset(img.data() + 424, linkageUuidByte, 16); // real VDI 1.1 uuidLinkage
    for (uint32_t i = 0; i < nBlocks; ++i) wrLe32(img.data() + 512 + i * 4, 0xFFFFFFFFu);
    for (size_t i = 0; i < blocks.size(); ++i) {
        wrLe32(img.data() + 512 + static_cast<size_t>(blocks[i].first) * 4,
               static_cast<uint32_t>(i));
        std::memcpy(img.data() + kOffData + i * kBlkSize, blocks[i].second.data(),
                    std::min<size_t>(blocks[i].second.size(), kBlkSize));
    }
    return img;
}

// Sparse KDMV extent (no embedded descriptor) for twoGbMaxExtentSparse descriptors.
std::vector<uint8_t> buildSparseVmdkExtent(uint64_t extentBytes,
                                           const std::vector<std::pair<uint64_t, std::vector<uint8_t>>>& grainWrites) {
    constexpr uint64_t grainSecs = 128; // 64 KiB grains
    constexpr uint64_t grainBytes = grainSecs * 512;
    constexpr uint32_t gtesPerGt = 512;
    const uint64_t capacity = extentBytes / 512;
    const uint64_t grains = (capacity + grainSecs - 1) / grainSecs;
    const uint64_t gts = (grains + gtesPerGt - 1) / gtesPerGt;
    const uint64_t gtBaseSec = 2;
    const uint64_t gdSec = gtBaseSec + gts * 4;
    const uint64_t dataStartSec = ((gdSec + 1 + 31) / 32) * 32;
    const uint64_t totalSecs = dataStartSec + grainWrites.size() * grainSecs;

    std::vector<uint8_t> img(static_cast<size_t>(totalSecs * 512), 0);
    std::memcpy(img.data(), "KDMV", 4);
    wrLe32(img.data() + 4, 1);
    wrLe32(img.data() + 8, 1);
    wrLe64(img.data() + 12, capacity);
    wrLe64(img.data() + 20, grainSecs);
    wrLe32(img.data() + 44, gtesPerGt);
    wrLe64(img.data() + 56, gdSec);
    wrLe64(img.data() + 64, dataStartSec);
    for (uint64_t t = 0; t < gts; ++t) {
        wrLe32(img.data() + static_cast<size_t>(gdSec * 512 + t * 4),
               static_cast<uint32_t>(gtBaseSec + t * 4));
    }
    for (size_t i = 0; i < grainWrites.size(); ++i) {
        const uint64_t gIdx = grainWrites[i].first;
        const uint64_t gtIdx = gIdx / gtesPerGt;
        const uint64_t gteIdx = gIdx % gtesPerGt;
        const uint64_t sec = dataStartSec + static_cast<uint64_t>(i) * grainSecs;
        wrLe32(img.data() + static_cast<size_t>((gtBaseSec + gtIdx * 4) * 512 + gteIdx * 4),
               static_cast<uint32_t>(sec));
        std::memcpy(img.data() + static_cast<size_t>(sec * 512), grainWrites[i].second.data(),
                    std::min<size_t>(grainWrites[i].second.size(), static_cast<size_t>(grainBytes)));
    }
    return img;
}

} // namespace

TEST(VhdxStreaming, DirtyLogReplayAndZeroOver64MiB) {
    constexpr size_t k1M = 1u << 20;
    constexpr size_t k4k = 4096;

    std::vector<uint8_t> blk0(k4k, 0);
    std::memcpy(blk0.data(), "VHDXLOGSTREAM0", 14);
    std::vector<uint8_t> blk127(2 * k4k, 0);
    std::memcpy(blk127.data(), "VHDXLOGSTREAMEND", 16);
    std::memset(blk127.data() + k4k, 0xDD, k4k); // will be cleared by log zero descriptor

    auto vhdx = buildSparseVhdxFixture(kStreamVirt, 512, false, {}, {}, {
        {0, 6, blk0, {}},
        {127, 6, blk127, {}},
    });
    ASSERT_LT(vhdx.size(), kStreamVirt / 16) << "fixture must remain sparse on disk";

    const uint64_t blk0FileOff = 3ull * k1M;
    const uint64_t blk127FileOff = 4ull * k1M;
    // Save real sector 0, then zero it on disk so ONLY log replay can restore it.
    uint8_t savedSec0[k4k]{};
    std::memcpy(savedSec0, vhdx.data() + blk0FileOff, k4k);
    std::memset(vhdx.data() + blk0FileOff, 0, k4k);

    const uint64_t logOff = vhdx.size();
    ASSERT_EQ(logOff % k1M, 0u);
    vhdx.resize(vhdx.size() + k1M, 0);

    uint8_t guid[16];
    std::memset(guid, 0x5A, 16);

    // Log entry 1 (pos 0, seq 1, tail 0): "desc" restoring savedSec0 at blk0FileOff.
    {
        uint8_t* e = vhdx.data() + static_cast<size_t>(logOff);
        std::memcpy(e, "loge", 4);
        wrLe32(e + 8, 8192);
        wrLe32(e + 12, 0);
        wrLe64(e + 16, 1);
        wrLe32(e + 24, 1);
        std::memcpy(e + 32, guid, 16);
        wrLe64(e + 48, vhdx.size());
        wrLe64(e + 56, vhdx.size());
        uint8_t* d = e + 64;
        std::memcpy(d, "desc", 4);
        std::memcpy(d + 4, savedSec0 + 4092, 4);
        std::memcpy(d + 8, savedSec0, 8);
        wrLe64(d + 16, blk0FileOff);
        wrLe64(d + 24, 1);
        uint8_t* ds = e + k4k;
        std::memcpy(ds, "data", 4);
        wrLe32(ds + 4, 0);
        std::memcpy(ds + 8, savedSec0 + 8, 4084);
        wrLe32(ds + 4092, 1);
        std::memset(e + 4, 0, 4);
        wrLe32(e + 4, refsCrc32c(e, 8192));
    }
    // Log entry 2 (pos 8192, seq 2, tail 0): "zero" clearing blk127FileOff + 4096.
    {
        uint8_t* e = vhdx.data() + static_cast<size_t>(logOff) + 8192;
        std::memcpy(e, "loge", 4);
        wrLe32(e + 8, 4096);
        wrLe32(e + 12, 0);
        wrLe64(e + 16, 2);
        wrLe32(e + 24, 1);
        std::memcpy(e + 32, guid, 16);
        wrLe64(e + 48, vhdx.size());
        wrLe64(e + 56, vhdx.size());
        uint8_t* d = e + 64;
        std::memcpy(d, "zero", 4);
        wrLe64(d + 8, k4k);
        wrLe64(d + 16, blk127FileOff + k4k);
        wrLe64(d + 24, 2);
        std::memset(e + 4, 0, 4);
        wrLe32(e + 4, refsCrc32c(e, 4096));
    }

    for (size_t off : {64u * 1024u, 128u * 1024u}) {
        uint8_t* h = vhdx.data() + off;
        std::memcpy(h + 48, guid, 16);
        wrLe32(h + 68, static_cast<uint32_t>(k1M));
        wrLe64(h + 72, logOff);
        stampVhdxHeaderCrc(h);
    }

    const auto dir = bytebackTestTemp("byteback_vhdx_log_stream");
    std::filesystem::create_directories(dir);
    const auto goodPath = pathToUtf8(dir / "dirty_128m.vhdx");
    writeFileBytes(goodPath, vhdx);
    {
        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachVhdFile(goodPath, &err)) << err;
        EXPECT_EQ(r.getDiskSize(), kStreamVirt);
        EXPECT_EQ(r.getSectorSize(), 512u);
        expectMarker(r, 0, "VHDXLOGSTREAM0", 14);
        expectMarker(r, 127ull << 20, "VHDXLOGSTREAMEND", 16);
        expectZeroRange(r, (127ull << 20) + k4k, k4k);
        expectZeroRange(r, 64ull << 20, 512);
    }

    // Negative: truncated log region must fail cleanly on >64 MiB VHDX.
    auto truncVhdx = vhdx;
    truncVhdx.resize(static_cast<size_t>(logOff + k1M / 2));
    const auto truncPath = pathToUtf8(dir / "trunc_log_128m.vhdx");
    writeFileBytes(truncPath, truncVhdx);
    {
        DiskReader r;
        std::string err;
        EXPECT_FALSE(r.attachVhdFile(truncPath, &err));
        EXPECT_FALSE(err.empty());
    }

    // Negative: corrupt descriptor sequence inside CRC-valid log entry must fail cleanly.
    auto badSeqVhdx = vhdx;
    uint8_t* e1 = badSeqVhdx.data() + static_cast<size_t>(logOff);
    wrLe64(e1 + 64 + 24, 99); // mismatch against entry seq=1
    std::memset(e1 + 4, 0, 4);
    wrLe32(e1 + 4, refsCrc32c(e1, 8192));
    const auto badSeqPath = pathToUtf8(dir / "bad_seq_128m.vhdx");
    writeFileBytes(badSeqPath, badSeqVhdx);
    {
        DiskReader r;
        std::string err;
        EXPECT_FALSE(r.attachVhdFile(badSeqPath, &err));
        EXPECT_FALSE(err.empty());
    }

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(VhdxStreaming, DifferencingChainAndPartialBitmapOver64MiB) {
    std::vector<uint8_t> pBlk0(512, 0), pBlk1(1024, 0), pBlk2(512, 0), pBlk127(512, 0);
    std::memcpy(pBlk0.data(), "VHDX_PARENT_B0", 14);
    std::memcpy(pBlk1.data(), "VHDX_PARENT_B1S0", 16);
    std::memcpy(pBlk1.data() + 512, "VHDX_PARENT_B1S1", 16);
    std::memcpy(pBlk2.data(), "VHDX_PARENT_B2", 14);
    std::memcpy(pBlk127.data(), "VHDX_PARENT_B127", 16);
    auto parent = buildSparseVhdxFixture(kStreamVirt, 512, false, {}, {}, {
        {0, 6, pBlk0, {}},
        {1, 6, pBlk1, {}},
        {2, 6, pBlk2, {}},
        {127, 6, pBlk127, {}},
    });

    std::vector<uint8_t> cBlk1(1024, 0), cBlk127(512, 0);
    std::memcpy(cBlk1.data(), "VHDX_CHILD_B1S0!", 16);
    std::memcpy(cBlk1.data() + 512, "SHOULD_NOT_SHOW!", 16); // bitmap bit 1 is 0 -> must come from parent
    std::memcpy(cBlk127.data(), "VHDX_CHILD_B127!", 16);
    // Test Hyper-V ".\" relative prefix + state 0 (parent), state 7 (partial), state 2 (zero mask), state 6 (child).
    auto child = buildSparseVhdxFixture(kStreamVirt, 512, true, ".\\vhdx_base_128m.vhdx", {}, {
        {1, 7, cBlk1, {0x01}}, // LSB bit 0 = 1 (child sec0), bit 1 = 0 (parent sec1)
        {2, 2, {}, {}},        // PAYLOAD_BLOCK_ZERO must mask parent's block 2
        {127, 6, cBlk127, {}},
    });

    const auto dir = bytebackTestTemp("byteback_vhdx_diff_128m");
    std::filesystem::create_directories(dir);
    const auto parentPath = pathToUtf8(dir / "vhdx_base_128m.vhdx");
    const auto childPath = pathToUtf8(dir / "vhdx_child_128m.vhdx");
    writeFileBytes(parentPath, parent);
    writeFileBytes(childPath, child);

    {
        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachVhdFile(childPath, &err)) << err;
        EXPECT_EQ(r.getDiskSize(), kStreamVirt);
        expectMarker(r, 0, "VHDX_PARENT_B0", 14);
        expectMarker(r, 1ull << 20, "VHDX_CHILD_B1S0!", 16);
        expectMarker(r, (1ull << 20) + 512, "VHDX_PARENT_B1S1", 16);
        expectZeroRange(r, 2ull << 20, 512); // zero block masks parent
        expectMarker(r, 127ull << 20, "VHDX_CHILD_B127!", 16);
        expectZeroRange(r, 64ull << 20, 512);
    }

    // Negative: directory traversal and absolute-only parent locators must be rejected.
    auto travChild = buildSparseVhdxFixture(kStreamVirt, 512, true, "..\\vhdx_base_128m.vhdx", {}, {});
    const auto travPath = pathToUtf8(dir / "vhdx_trav.vhdx");
    writeFileBytes(travPath, travChild);
    {
        DiskReader r;
        std::string err;
        EXPECT_FALSE(r.attachVhdFile(travPath, &err));
        EXPECT_FALSE(err.empty());
    }

    auto absChild = buildSparseVhdxFixture(kStreamVirt, 512, true, {}, "C:\\temp\\vhdx_base_128m.vhdx", {});
    const auto absPath = pathToUtf8(dir / "vhdx_abs.vhdx");
    writeFileBytes(absPath, absChild);
    {
        DiskReader r;
        std::string err;
        EXPECT_FALSE(r.attachVhdFile(absPath, &err));
        EXPECT_FALSE(err.empty());
    }

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(VhdxStreaming, FourKnSectorSizePropagatedOver64MiB) {
    std::vector<uint8_t> blk0(4096, 0), blk127(8192, 0);
    std::memcpy(blk0.data(), "VHDX_4KN_SEC0", 13);
    std::memcpy(blk127.data() + 4096, "VHDX_4KN_END", 12);
    auto vhdx4k = buildSparseVhdxFixture(kStreamVirt, 4096, false, {}, {}, {
        {0, 6, blk0, {}},
        {127, 6, blk127, {}},
    });
    const auto path = bytebackTestTemp("byteback_vhdx_4kn", ".vhdx");
    writeFileBytes(pathToUtf8(path), vhdx4k);
    {
        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachVhdFile(pathToUtf8(path), &err)) << err;
        EXPECT_EQ(r.getDiskSize(), kStreamVirt);
        EXPECT_EQ(r.getSectorSize(), 4096u);

        std::vector<uint8_t> sec(4096, 0);
        auto rr = r.readSectors(0, 4096, sec.data());
        ASSERT_TRUE(rr.success) << rr.error;
        EXPECT_EQ(0, std::memcmp(sec.data(), "VHDX_4KN_SEC0", 13));

        // Unaligned 512-byte readSectors must fail on a 4Kn disk.
        std::vector<uint8_t> unaligned(512, 0);
        auto bad = r.readSectors(512, 512, unaligned.data());
        EXPECT_FALSE(bad.success);

        expectMarker(r, (127ull << 20) + 4096, "VHDX_4KN_END", 12);
        expectZeroRange(r, 64ull << 20, 4096);

        auto clone = r.clone();
        ASSERT_NE(clone, nullptr);
        EXPECT_EQ(clone->getSectorSize(), 4096u);
        expectMarker(*clone, 0, "VHDX_4KN_SEC0", 13);
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);
}

TEST(VhdStreaming, DifferencingVhdOver64MiBAndCycleRejection) {
    std::vector<uint8_t> pBlk0(1024, 0), pBlk63(512, 0);
    std::memcpy(pBlk0.data(), "VHD_PARENT_B0S0", 15);
    std::memcpy(pBlk0.data() + 512, "VHD_PARENT_B0S1", 15);
    std::memcpy(pBlk63.data(), "VHD_PARENT_B63", 14);
    auto parent = buildSparseDynamicVhdFixture(kStreamVirt, {}, {
        {0, {}, pBlk0},
        {63, {}, pBlk63},
    });

    std::vector<uint8_t> cBlk0(1024, 0);
    std::memcpy(cBlk0.data(), "VHD_CHILD_B0S0!", 15);
    std::memcpy(cBlk0.data() + 512, "MASKED_BY_BMAP!", 15);
    // MSB-first bitmap byte 0 = 0x80: sector 0 present in child, sector 1 falls back to parent!
    auto child = buildSparseDynamicVhdFixture(kStreamVirt, "vhd_parent_128m.vhd", {
        {0, {0x80}, cBlk0},
    });

    const auto dir = bytebackTestTemp("byteback_vhd_diff_128m");
    std::filesystem::create_directories(dir);
    const auto parentPath = pathToUtf8(dir / "vhd_parent_128m.vhd");
    const auto childPath = pathToUtf8(dir / "vhd_child_128m.vhd");
    writeFileBytes(parentPath, parent);
    writeFileBytes(childPath, child);

    {
        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachVhdFile(childPath, &err)) << err;
        EXPECT_EQ(r.getDiskSize(), kStreamVirt);
        EXPECT_EQ(r.getSectorSize(), 512u);
        expectMarker(r, 0, "VHD_CHILD_B0S0!", 15);
        expectMarker(r, 512, "VHD_PARENT_B0S1", 15);
        expectMarker(r, 63ull * (2ull << 20), "VHD_PARENT_B63", 14);
        expectZeroRange(r, 32ull * (2ull << 20), 512);
    }

    // Negative: >64 MiB streaming cycle detection.
    auto cycA = buildSparseDynamicVhdFixture(kStreamVirt, "cyc_b.vhd", {});
    auto cycB = buildSparseDynamicVhdFixture(kStreamVirt, "cyc_a.vhd", {});
    const auto pathA = pathToUtf8(dir / "cyc_a.vhd");
    const auto pathB = pathToUtf8(dir / "cyc_b.vhd");
    writeFileBytes(pathA, cycA);
    writeFileBytes(pathB, cycB);
    {
        DiskReader r;
        std::string err;
        EXPECT_FALSE(r.attachVhdFile(pathA, &err));
        EXPECT_NE(err.find("cycle"), std::string::npos) << err;
    }

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(VdiStreaming, DifferencingVdiOver64MiBByteExact) {
    std::vector<uint8_t> pBlk0(512, 0), pBlk127(512, 0), cBlk127(512, 0);
    std::memcpy(pBlk0.data(), "VDI_PARENT_BLK0", 15);
    std::memcpy(pBlk127.data(), "VDI_PARENT_B127", 15);
    std::memcpy(cBlk127.data(), "VDI_CHILD_B127!", 15);

    auto parent = buildSparseVdiFixture(kStreamVirt, 1, 0xAA, 0x00, {
        {0, pBlk0},
        {127, pBlk127},
    });
    auto child = buildSparseVdiFixture(kStreamVirt, 4, 0xBB, 0xAA, {
        {127, cBlk127},
    });

    const auto dir = bytebackTestTemp("byteback_vdi_diff_128m");
    std::filesystem::create_directories(dir);
    const auto parentPath = pathToUtf8(dir / "vdi_base_128m.vdi");
    const auto childPath = pathToUtf8(dir / "vdi_diff_128m.vdi");
    writeFileBytes(parentPath, parent);
    writeFileBytes(childPath, child);

    {
        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachVhdFile(childPath, &err)) << err;
        EXPECT_EQ(r.getDiskSize(), kStreamVirt);
        expectMarker(r, 0, "VDI_PARENT_BLK0", 15);
        expectMarker(r, 127ull << 20, "VDI_CHILD_B127!", 15);
        expectZeroRange(r, 64ull << 20, 512);
    }

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(VmdkDescriptorStreaming, MonolithicFlatAndTwoGbMaxExtentSparseOver64MiB) {
    const auto dir = bytebackTestTemp("byteback_vmdk_desc");
    std::filesystem::create_directories(dir);

    // 1) monolithicFlat descriptor (<512 bytes) with non-zero sector offset (8 sectors = 4096B)
    {
        auto fat = testfix::buildFat16Volume();
        std::vector<uint8_t> flat(4096 + fat.size(), 0);
        std::memcpy(flat.data() + 4096, fat.data(), fat.size());
        writeFileBytes(pathToUtf8(dir / "disk-flat.vmdk"), flat);

        const uint64_t fatSectors = fat.size() / 512;
        std::string desc =
            "# Disk DescriptorFile\n"
            "version=1\n"
            "CID=12345678\n"
            "parentCID=ffffffff\n"
            "createType=\"monolithicFlat\"\n"
            "RW " + std::to_string(fatSectors) + " FLAT \"disk-flat.vmdk\" 8\n";
        ASSERT_LT(desc.size(), 512u) << "must test descriptor smaller than 512B binary footer threshold";
        const auto descPath = pathToUtf8(dir / "disk.vmdk");
        writeFileBytes(descPath, std::vector<uint8_t>(desc.begin(), desc.end()));

        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachEvidenceImage(descPath, &err)) << err;
        EXPECT_EQ(r.getDiskSize(), fat.size());
        bool found = false;
        std::atomic<bool> running{true};
        FATParser parser;
        ASSERT_TRUE(parser.scan(r, [&](const FileRecord& fr) {
            if (fr.name.find("TEST") != std::string::npos) found = true;
        }, &running));
        EXPECT_TRUE(found) << "monolithicFlat VMDK descriptor must expose FAT16 TEST.TXT";
    }

    // 2) twoGbMaxExtentSparse totaling 128 MiB across two 64 MiB sparse KDMV extents
    {
        constexpr uint64_t kHalf = 64ull << 20;
        constexpr uint64_t kGrainBytes = 65536;
        constexpr uint64_t kLastGrain = (kHalf / kGrainBytes) - 1; // 1023

        std::vector<uint8_t> e1Start(kGrainBytes, 0), e1Tail(kGrainBytes, 0);
        std::memcpy(e1Start.data(), "VMDK_EXT1_START", 15);
        std::memcpy(e1Tail.data() + kGrainBytes - 16, "VMDK_EXT1_TAIL!!", 16);
        auto ext1 = buildSparseVmdkExtent(kHalf, {{0, e1Start}, {kLastGrain, e1Tail}});

        std::vector<uint8_t> e2Head(kGrainBytes, 0), e2End(kGrainBytes, 0);
        std::memcpy(e2Head.data(), "VMDK_EXT2_HEAD!!", 16);
        std::memcpy(e2End.data(), "VMDK_EXT2_END", 13);
        auto ext2 = buildSparseVmdkExtent(kHalf, {{0, e2Head}, {kLastGrain, e2End}});

        writeFileBytes(pathToUtf8(dir / "split-s001.vmdk"), ext1);
        writeFileBytes(pathToUtf8(dir / "split-s002.vmdk"), ext2);

        const uint64_t halfSectors = kHalf / 512;
        std::string desc =
            "# Disk DescriptorFile\n"
            "version=1\n"
            "CID=abcdef01\n"
            "parentCID=ffffffff\n"
            "createType=\"twoGbMaxExtentSparse\"\n"
            "RW " + std::to_string(halfSectors) + " SPARSE \"split-s001.vmdk\"\n"
            "RW " + std::to_string(halfSectors) + " SPARSE \"split-s002.vmdk\"\n";
        const auto descPath = pathToUtf8(dir / "split.vmdk");
        writeFileBytes(descPath, std::vector<uint8_t>(desc.begin(), desc.end()));

        DiskReader r;
        std::string err;
        ASSERT_TRUE(r.attachVhdFile(descPath, &err)) << err;
        EXPECT_EQ(r.getDiskSize(), kStreamVirt);
        expectMarker(r, 0, "VMDK_EXT1_START", 15);
        // Straddle the 64 MiB boundary between split-s001.vmdk and split-s002.vmdk!
        expectMarker(r, kHalf - 16, "VMDK_EXT1_TAIL!!VMDK_EXT2_HEAD!!", 32);
        expectMarker(r, kStreamVirt - kGrainBytes, "VMDK_EXT2_END", 13);
        expectZeroRange(r, 32ull << 20, 512);
    }

    // 3) Negative: traversal filenames and unsupported createType must be refused
    {
        const std::string travDesc =
            "# Disk DescriptorFile\n"
            "version=1\n"
            "CID=11111111\n"
            "parentCID=ffffffff\n"
            "createType=\"monolithicFlat\"\n"
            "RW 16 FLAT \"../escape.vmdk\" 0\n";
        const auto travPath = pathToUtf8(dir / "trav.vmdk");
        writeFileBytes(travPath, std::vector<uint8_t>(travDesc.begin(), travDesc.end()));
        DiskReader r;
        std::string err;
        EXPECT_FALSE(r.attachVhdFile(travPath, &err));
        EXPECT_FALSE(err.empty());

        const std::string absDesc =
            "# Disk DescriptorFile\n"
            "version=1\n"
            "CID=11111111\n"
            "parentCID=ffffffff\n"
            "createType=\"monolithicFlat\"\n"
            "RW 16 FLAT \"C:\\Windows\\win.ini\" 0\n";
        const auto absPath = pathToUtf8(dir / "abs.vmdk");
        writeFileBytes(absPath, std::vector<uint8_t>(absDesc.begin(), absDesc.end()));
        err.clear();
        EXPECT_FALSE(r.attachVhdFile(absPath, &err));
        EXPECT_FALSE(err.empty());
    }

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(DmgStreaming, EncryptedDmgV2StreamingByteExact) {
    // Build a real encrcdsa v2 file wrapping a UDIF koly DMG containing a FAT16 volume.
    auto fat = testfix::buildFat16Volume();
    auto innerDmg = wrapDmg(fat);
    // Pad innerDmg to a multiple of 4096? No — encrcdsa v2 supports any dataSize (final chunk tail).
    const std::string pass = "BytebackStreamDmg!";
    uint8_t salt[20]{};
    for (size_t i = 0; i < 20; ++i) salt[i] = static_cast<uint8_t>(0x30 + i);
    uint8_t blobIv[8]{1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t dataKey[16]{};
    uint8_t hmacKey[20]{};
    for (size_t i = 0; i < 16; ++i) dataKey[i] = static_cast<uint8_t>(0xA0 + i);
    for (size_t i = 0; i < 20; ++i) hmacKey[i] = static_cast<uint8_t>(0xC0 + i);

    uint8_t wrapKey[24]{};
    ASSERT_EQ(mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA1,
                                            reinterpret_cast<const unsigned char*>(pass.data()),
                                            pass.size(), salt, 20, 1000, 24, wrapKey), 0);
    uint8_t plainBlob[40]{}, encBlob[40]{};
    std::memcpy(plainBlob, dataKey, 16);
    std::memcpy(plainBlob + 16, hmacKey, 20);
    std::memset(plainBlob + 36, 4, 4);
    {
        mbedtls_des3_context des3;
        mbedtls_des3_init(&des3);
        uint8_t iv[8]{};
        std::memcpy(iv, blobIv, 8);
        mbedtls_des3_set3key_enc(&des3, wrapKey);
        mbedtls_des3_crypt_cbc(&des3, MBEDTLS_DES_ENCRYPT, 40, iv, plainBlob, encBlob);
        mbedtls_des3_free(&des3);
    }

    constexpr uint32_t kChunk = 4096;
    std::vector<uint8_t> encData(innerDmg.size(), 0);
    {
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        mbedtls_aes_setkey_enc(&aes, dataKey, 128);
        const mbedtls_md_info_t* sha1 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
        const uint64_t nChunks = (innerDmg.size() + kChunk - 1) / kChunk;
        for (uint64_t c = 0; c < nChunks; ++c) {
            const size_t off = static_cast<size_t>(c * kChunk);
            const size_t len = std::min<size_t>(kChunk, innerDmg.size() - off);
            const size_t aligned = (len / 16) * 16;
            uint8_t cBe[4] = {
                static_cast<uint8_t>((c >> 24) & 0xFF), static_cast<uint8_t>((c >> 16) & 0xFF),
                static_cast<uint8_t>((c >> 8) & 0xFF), static_cast<uint8_t>(c & 0xFF)
            };
            uint8_t hOut[20]{};
            mbedtls_md_hmac(sha1, hmacKey, 20, cBe, 4, hOut);
            uint8_t iv[16]{};
            std::memcpy(iv, hOut, 16);
            if (aligned > 0) {
                mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, aligned, iv,
                                      innerDmg.data() + off, encData.data() + off);
            }
            if (len > aligned) {
                std::memcpy(encData.data() + off + aligned, innerDmg.data() + off + aligned,
                            len - aligned);
            }
        }
        mbedtls_aes_free(&aes);
    }

    std::vector<uint8_t> file(512 + encData.size(), 0);
    std::memcpy(file.data(), "encrcdsa", 8);
    wrBe32(file.data() + 8, 2u);
    wrBe32(file.data() + 28, 128u);
    wrBe32(file.data() + 40, kChunk);
    wrBe64(file.data() + 48, encData.size());
    wrBe64(file.data() + 56, 512ull);
    wrBe32(file.data() + 88, 1000u);
    wrBe32(file.data() + 92, 20u);
    std::memcpy(file.data() + 96, salt, 20);
    wrBe32(file.data() + 128, 8u);
    std::memcpy(file.data() + 132, blobIv, 8);
    wrBe32(file.data() + 164, 192u);
    wrBe32(file.data() + 168, 17u);
    wrBe32(file.data() + 172, 40u);
    std::memcpy(file.data() + 176, encBlob, 40);
    std::memcpy(file.data() + 512, encData.data(), encData.size());

    const auto path = bytebackTestTemp("byteback_enc_dmg_stream", ".dmg");
    writeFileBytes(pathToUtf8(path), file);

    // Without password, openVirtualDiskByteSource / attachVhdFile must report password required.
    {
        DiskReader r;
        std::string err;
        EXPECT_FALSE(r.attachVhdFile(pathToUtf8(path), &err));
        EXPECT_NE(err.find("password"), std::string::npos) << err;
    }

    // With password, openEncryptedDmgByteSource streams the decrypted inner UDIF DMG byte-exact.
    {
        std::string err;
        auto src = openEncryptedDmgByteSource(pathToUtf8(path), pass, err);
        ASSERT_NE(src, nullptr) << err;
        EXPECT_EQ(src->size(), fat.size());
        std::vector<uint8_t> boot(512, 0);
        ASSERT_TRUE(src->read(0, boot.data(), boot.size()));
        EXPECT_EQ(0, std::memcmp(boot.data(), fat.data(), 512));
    }

    std::error_code ec;
    std::filesystem::remove(path, ec);
}
