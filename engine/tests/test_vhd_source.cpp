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
