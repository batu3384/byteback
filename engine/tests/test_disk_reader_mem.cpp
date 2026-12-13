#include "byteback_io.h"
#include "io/sector_mutation.h"
#include "recovery/path_util.h"
#include "test_temp_path.h"

#include <gtest/gtest.h>
#include <vector>
#include <cstring>
#include <string>
#include <filesystem>
#include <fstream>

using namespace byteback;

TEST(DiskReaderMem, ReadAlignedSlice) {
    std::vector<uint8_t> img(512 * 4);
    for (size_t i = 0; i < img.size(); ++i) img[i] = static_cast<uint8_t>(i & 0xFF);

    DiskReader reader;
    reader.attachMemoryVolume(img, 512);
    EXPECT_TRUE(reader.isOpen());
    EXPECT_EQ(reader.getDiskSize(), 512u * 4);
    EXPECT_EQ(reader.getSectorSize(), 512u);

    uint8_t buf[512] = {};
    auto res = reader.readSectors(512, 512, buf);
    EXPECT_TRUE(res.success);
    EXPECT_EQ(res.bytesRead, 512u);
    EXPECT_EQ(buf[0], static_cast<uint8_t>(512 & 0xFF));
}

TEST(DiskReaderMem, ShortReadZeroFillsAndRecordsBadSector) {
    std::vector<uint8_t> img(512);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    uint8_t buf[1024] = {0xFF};
    auto res = reader.readSectors(0, 1024, buf);
    EXPECT_TRUE(res.success);
    EXPECT_EQ(buf[0], 0);
    EXPECT_EQ(buf[512], 0);
    EXPECT_TRUE(res.paddedZeros);
    EXPECT_GT(reader.getBadSectorReads(), 0u);
}

TEST(DiskReaderMem, RejectsUnalignedRead) {
    DiskReader reader;
    reader.attachMemoryVolume(std::vector<uint8_t>(1024));
    uint8_t buf[512];
    auto res = reader.readSectors(1, 512, buf);
    EXPECT_FALSE(res.success);
}

TEST(DiskReaderMem, AttachEvidenceImageRejectsHttpAndDevice) {
    DiskReader reader;
    std::string err;
    EXPECT_FALSE(reader.attachEvidenceImage("http://host/disk.img", &err));
    EXPECT_FALSE(reader.attachEvidenceImage("\\\\.\\PhysicalDrive0", &err));
    EXPECT_FALSE(reader.attachEvidenceImage("\\\\.\\C:", &err));
}

TEST(DiskReaderMem, AttachEvidenceImageUtf8Path) {
    std::vector<uint8_t> img(512, 0x5A);
    auto dir = std::filesystem::temp_directory_path() /
               std::filesystem::u8path(u8"byteback_\u00fcye");
    dir += "_";
    dir += std::to_string(bytebackTestPid());
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const auto p = dir / std::filesystem::u8path(u8"kan\u0131t.img");
    {
        std::ofstream o(p, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(img.data()), static_cast<std::streamsize>(img.size()));
    }
    {
        DiskReader reader;
        std::string err;
        ASSERT_TRUE(reader.attachEvidenceImage(pathToUtf8(p), &err)) << err;
        EXPECT_EQ(reader.getDiskSize(), img.size());
        uint8_t buf[512] = {};
        auto res = reader.readSectors(0, 512, buf);
        EXPECT_TRUE(res.success);
        EXPECT_EQ(buf[0], 0x5A);
    }
    std::filesystem::remove_all(dir);
}

namespace {

uint8_t mutationDataPattern(uint64_t sector, uint64_t inSector) {
    return static_cast<uint8_t>((sector * 37 + inSector) & 0xFF);
}

std::vector<uint8_t> makeMutatedPhysicalImage(uint32_t physicalSectorSize, uint64_t sectorCount) {
    std::vector<uint8_t> image(static_cast<size_t>(physicalSectorSize * sectorCount), 0xEE);
    for (uint64_t sector = 0; sector < sectorCount; ++sector) {
        uint8_t* base = image.data() + static_cast<size_t>(sector * physicalSectorSize);
        for (uint64_t i = 0; i < 512; ++i) base[i] = mutationDataPattern(sector, i);
        for (uint32_t i = 512; i < physicalSectorSize; ++i) {
            base[i] = static_cast<uint8_t>(0xD0u + (i - 512));
        }
    }
    return image;
}

} // namespace

TEST(SectorMutation, DetectsOnlySupportedPhysicalSizes) {
    EXPECT_TRUE(isMutatedSectorSize(520));
    EXPECT_TRUE(isMutatedSectorSize(524));
    EXPECT_TRUE(isMutatedSectorSize(528));
    EXPECT_FALSE(isMutatedSectorSize(512));
    EXPECT_FALSE(isMutatedSectorSize(4096));
    EXPECT_EQ(mutatedLogicalSize(520ull * 10, 520), 512ull * 10);
    EXPECT_EQ(mutatedLogicalSize(524ull * 10, 524), 512ull * 10);
    EXPECT_EQ(mutatedLogicalSize(528ull * 10, 528), 512ull * 10);
    EXPECT_EQ(mutatedLogicalSize(4096, 4096), 4096ull);
}

TEST(SectorMutation, StripsMetadataAcrossAlignedWindows) {
    constexpr uint64_t sectorCount = 5;
    for (uint32_t physicalSectorSize : {520u, 524u, 528u}) {
        const std::vector<uint8_t> physical = makeMutatedPhysicalImage(physicalSectorSize, sectorCount);
        for (uint64_t firstSector = 0; firstSector < sectorCount; ++firstSector) {
            for (uint64_t sectorLen = 1; sectorLen <= sectorCount - firstSector; ++sectorLen) {
                const uint64_t logicalOffset = firstSector * 512ull;
                const uint64_t logicalSize = sectorLen * 512ull;
                MutatedSectorReadPlan plan;
                ASSERT_TRUE(planMutatedSectorRead(logicalOffset, logicalSize, physicalSectorSize, plan));
                ASSERT_EQ(plan.physicalOffset, firstSector * physicalSectorSize);
                ASSERT_EQ(plan.physicalSize, sectorLen * physicalSectorSize);

                std::vector<uint8_t> out(static_cast<size_t>(logicalSize), 0xAA);
                const uint64_t copied = copyMutatedSectorWindow(
                    physical.data() + plan.physicalOffset, plan.physicalSize,
                    logicalOffset, logicalSize, physicalSectorSize, out.data());
                ASSERT_EQ(copied, logicalSize);
                for (uint64_t i = 0; i < logicalSize; ++i) {
                    const uint64_t absolute = logicalOffset + i;
                    ASSERT_EQ(out[static_cast<size_t>(i)],
                              mutationDataPattern(absolute / 512, absolute % 512))
                        << "physical=" << physicalSectorSize << " offset=" << logicalOffset
                        << " size=" << logicalSize << " byte=" << i;
                }
            }
        }
    }
}

TEST(SectorMutation, OverreadsPhysicalSectorsAtPartialWindowEdges) {
    constexpr uint32_t physicalSectorSize = 520;
    const std::vector<uint8_t> physical = makeMutatedPhysicalImage(physicalSectorSize, 3);
    constexpr uint64_t logicalOffset = 100;
    constexpr uint64_t logicalSize = 900;

    MutatedSectorReadPlan plan;
    ASSERT_TRUE(planMutatedSectorRead(logicalOffset, logicalSize, physicalSectorSize, plan));
    EXPECT_EQ(plan.physicalOffset, 0u);
    EXPECT_EQ(plan.physicalSize, 2ull * physicalSectorSize);

    std::vector<uint8_t> out(logicalSize, 0xAA);
    const uint64_t copied = copyMutatedSectorWindow(
        physical.data(), plan.physicalSize, logicalOffset, logicalSize,
        physicalSectorSize, out.data());
    ASSERT_EQ(copied, logicalSize);
    for (uint64_t i = 0; i < logicalSize; ++i) {
        const uint64_t absolute = logicalOffset + i;
        EXPECT_EQ(out[static_cast<size_t>(i)], mutationDataPattern(absolute / 512, absolute % 512));
    }
}

TEST(SectorMutation, MetadataTailShortfallDoesNotReduceCompleteLogicalSector) {
    constexpr uint32_t physicalSectorSize = 520;
    const std::vector<uint8_t> physical = makeMutatedPhysicalImage(physicalSectorSize, 1);
    std::vector<uint8_t> out(512, 0xAA);
    const uint64_t copied = copyMutatedSectorWindow(
        physical.data(), 512, 0, 512, physicalSectorSize, out.data());
    EXPECT_EQ(copied, 512u);
    for (uint64_t i = 0; i < 512; ++i) {
        EXPECT_EQ(out[static_cast<size_t>(i)], mutationDataPattern(0, i));
    }
}
