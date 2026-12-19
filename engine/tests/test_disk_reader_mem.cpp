#include "byteback_io.h"
#include "io/io_error_policy.h"
#include "io/sector_mutation.h"
#include "recovery/path_util.h"
#include "test_temp_path.h"

#include <gtest/gtest.h>
#include <cstdint>
#include <limits>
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

namespace {

struct ScopedIoErrorPolicyReset {
    ~ScopedIoErrorPolicyReset() { io_policy::clearErrorPolicy(); }
};

uint8_t bounceTestPattern(uint64_t byteOffset) {
    return static_cast<uint8_t>(((byteOffset * 131ull) + 17ull) & 0xFFu);
}

} // namespace

TEST(ScsiRead16Cdb, EncodesZeroAnd32BitLbaWithZeroReservedFields) {
    uint8_t cdb[16];
    std::memset(cdb, 0xAA, sizeof(cdb));
    buildScsiRead16Cdb(0ull, 1u, cdb);
    const uint8_t expectedZero[16] = {
        0x88u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x01u,
        0x00u, 0x00u
    };
    EXPECT_EQ(std::memcmp(cdb, expectedZero, sizeof(cdb)), 0);

    std::memset(cdb, 0x55, sizeof(cdb));
    buildScsiRead16Cdb(0x12345678ull, 2048u, cdb);
    const uint8_t expected32[16] = {
        0x88u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x00u, 0x12u, 0x34u, 0x56u, 0x78u,
        0x00u, 0x00u, 0x08u, 0x00u,
        0x00u, 0x00u
    };
    EXPECT_EQ(std::memcmp(cdb, expected32, sizeof(cdb)), 0);
}

TEST(ScsiRead16Cdb, EncodesAbove2TiBAndFull64BitLba) {
    // 0x0000000100000000ull sectors * 512 bytes = exact 2 TiB boundary (> 32-bit LBA).
    uint8_t cdb[16];
    std::memset(cdb, 0xCC, sizeof(cdb));
    buildScsiRead16Cdb(0x0000000100000000ull, 128u, cdb);
    const uint8_t expected2TiB[16] = {
        0x88u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x80u,
        0x00u, 0x00u
    };
    EXPECT_EQ(std::memcmp(cdb, expected2TiB, sizeof(cdb)), 0);

    // Full 64-bit LBA (> 2 TiB) + multi-byte block count.
    std::memset(cdb, 0xFF, sizeof(cdb));
    buildScsiRead16Cdb(0x0123456789ABCDEFull, 0x00010203u, cdb);
    const uint8_t expected64[16] = {
        0x88u, 0x00u,
        0x01u, 0x23u, 0x45u, 0x67u, 0x89u, 0xABu, 0xCDu, 0xEFu,
        0x00u, 0x01u, 0x02u, 0x03u,
        0x00u, 0x00u
    };
    EXPECT_EQ(std::memcmp(cdb, expected64, sizeof(cdb)), 0);

    // Max LBA + Max transfer length boundary.
    buildScsiRead16Cdb((std::numeric_limits<uint64_t>::max)(),
                       (std::numeric_limits<uint32_t>::max)(), cdb);
    EXPECT_EQ(cdb[0], 0x88u);
    EXPECT_EQ(cdb[1], 0x00u);
    for (int i = 2; i <= 13; ++i) EXPECT_EQ(cdb[i], 0xFFu);
    EXPECT_EQ(cdb[14], 0x00u);
    EXPECT_EQ(cdb[15], 0x00u);
}

TEST(ScsiRead16Cdb, HandlesNullOutputSafely) {
    buildScsiRead16Cdb(0x100000001ull, 16u, nullptr);
    buildAtaSctErcReadPayload(2000u, nullptr);
}

TEST(AtaSctErcPayload, BuildsVolatileReadTimerPayloadInDeciseconds) {
    uint8_t payload[512];
    std::memset(payload, 0xEE, sizeof(payload));
    buildAtaSctErcReadPayload(2000u, payload);

    EXPECT_EQ(payload[0], 0x03u); // Action code 0x0003 (SCT ERC)
    EXPECT_EQ(payload[1], 0x00u);
    EXPECT_EQ(payload[2], 0x01u); // Function code 0x0001 (set volatile value)
    EXPECT_EQ(payload[3], 0x00u);
    EXPECT_EQ(payload[4], 0x01u); // Selection code 0x0001 (Read timer)
    EXPECT_EQ(payload[5], 0x00u);
    EXPECT_EQ(payload[6], 20u);   // 2000ms = 20 deciseconds (LE)
    EXPECT_EQ(payload[7], 0x00u);
    for (size_t i = 8; i < sizeof(payload); ++i) {
        EXPECT_EQ(payload[i], 0x00u);
    }

    // Sub-100ms rounds up to 1 decisecond (100ms); 0 disables timer.
    buildAtaSctErcReadPayload(50u, payload);
    EXPECT_EQ(payload[6], 1u);
    EXPECT_EQ(payload[7], 0u);

    buildAtaSctErcReadPayload(0u, payload);
    EXPECT_EQ(payload[6], 0u);
    EXPECT_EQ(payload[7], 0u);

    // 30000ms -> 300 deciseconds = 0x012C LE
    buildAtaSctErcReadPayload(30000u, payload);
    EXPECT_EQ(payload[6], 0x2Cu);
    EXPECT_EQ(payload[7], 0x01u);
}

TEST(AlignedBounceBufferTest, Allocates4096AlignedMemoryAndHandlesMoveAndOverflow) {
    AlignedBounceBuffer buf;
    EXPECT_EQ(buf.data(), nullptr);
    EXPECT_EQ(buf.capacity(), 0u);

    ASSERT_TRUE(buf.ensureCapacity(512u));
    ASSERT_NE(buf.data(), nullptr);
    EXPECT_EQ(reinterpret_cast<uintptr_t>(buf.data()) % 4096u, 0u);
    EXPECT_GE(buf.capacity(), 4096u);

    // Grow across multiple pages.
    ASSERT_TRUE(buf.ensureCapacity(65537u));
    ASSERT_NE(buf.data(), nullptr);
    EXPECT_EQ(reinterpret_cast<uintptr_t>(buf.data()) % 4096u, 0u);
    EXPECT_GE(buf.capacity(), 65537u);
    EXPECT_EQ(buf.capacity() % 4096u, 0u);

    // Move preserves pointer & alignment.
    uint8_t* rawPtr = buf.data();
    AlignedBounceBuffer moved(std::move(buf));
    EXPECT_EQ(buf.data(), nullptr);
    EXPECT_EQ(buf.capacity(), 0u);
    EXPECT_EQ(moved.data(), rawPtr);

    // Overflow request must fail cleanly without corrupting existing buffer.
    EXPECT_FALSE(moved.ensureCapacity((std::numeric_limits<size_t>::max)()));
    EXPECT_EQ(moved.data(), rawPtr);

    moved.reset();
    EXPECT_EQ(moved.data(), nullptr);
    EXPECT_EQ(moved.capacity(), 0u);
}

TEST(AlignedBounceBufferTest, Slices512BAnd4096BUnalignedCrossSectorAndTailReads) {
    constexpr uint64_t diskSize = 64ull * 1024ull;
    std::vector<uint8_t> backing(static_cast<size_t>(diskSize));
    for (uint64_t i = 0; i < diskSize; ++i) {
        backing[static_cast<size_t>(i)] = bounceTestPattern(i);
    }

    AlignedBounceBuffer bounce;
    for (uint32_t ss : {512u, 4096u}) {
        // 1) Exact single-sector aligned read: must NOT expand 512B to 4096B!
        {
            AlignedReadWindow win;
            ASSERT_TRUE(planAlignedBounceRead(ss, ss, ss, win));
            EXPECT_EQ(win.alignedOffset, ss);
            EXPECT_EQ(win.alignedLength, ss);
            EXPECT_EQ(win.sliceOffset, 0u);
            EXPECT_EQ(win.sliceLength, ss);
        }

        // 2) Unaligned intra-sector read.
        struct CaseSpec {
            uint64_t offset;
            uint64_t length;
        };
        const std::vector<CaseSpec> cases = {
            {73ull, 199ull},                                // intra-sector unaligned
            {ss - 17ull, static_cast<uint64_t>(ss) + 113ull}, // cross-sector span (3 sectors)
            {diskSize - 100ull, 100ull},                    // tail read ending at exact EOF
            {diskSize - ss - 37ull, static_cast<uint64_t>(ss) + 37ull}, // cross-sector tail to EOF
        };

        for (const auto& tc : cases) {
            AlignedReadWindow win;
            ASSERT_TRUE(planAlignedBounceRead(tc.offset, tc.length, ss, win));
            EXPECT_EQ(win.alignedOffset % ss, 0u);
            EXPECT_EQ(win.alignedLength % ss, 0u);
            EXPECT_LE(win.alignedOffset, tc.offset);
            EXPECT_GE(win.alignedOffset + win.alignedLength, tc.offset + tc.length);
            EXPECT_EQ(win.alignedOffset + win.sliceOffset, tc.offset);

            ASSERT_TRUE(bounce.ensureCapacity(static_cast<size_t>(win.alignedLength)));
            EXPECT_EQ(reinterpret_cast<uintptr_t>(bounce.data()) % 4096u, 0u);

            const uint64_t avail = (win.alignedOffset < diskSize)
                                       ? (std::min<uint64_t>)(win.alignedLength, diskSize - win.alignedOffset)
                                       : 0ull;
            std::memcpy(bounce.data(), backing.data() + win.alignedOffset, static_cast<size_t>(avail));

            std::vector<uint8_t> out(static_cast<size_t>(tc.length), 0xAAu);
            const uint64_t copied = copyAlignedBounceSlice(bounce.data(), avail, win, out.data());
            ASSERT_EQ(copied, tc.length);
            for (uint64_t i = 0; i < tc.length; ++i) {
                ASSERT_EQ(out[static_cast<size_t>(i)], bounceTestPattern(tc.offset + i))
                    << "ss=" << ss << " offset=" << tc.offset << " len=" << tc.length << " i=" << i;
            }
        }

        // 3) Short/truncated tail transfer where underlying read stops mid-slice.
        {
            const uint64_t reqOff = ss + 100ull;
            const uint64_t reqLen = 300ull;
            AlignedReadWindow win;
            ASSERT_TRUE(planAlignedBounceRead(reqOff, reqLen, ss, win));
            ASSERT_TRUE(bounce.ensureCapacity(static_cast<size_t>(win.alignedLength)));
            std::memcpy(bounce.data(), backing.data() + win.alignedOffset, static_cast<size_t>(win.alignedLength));

            // Only 220 bytes transferred from alignedOffset -> 120 bytes of requested slice available.
            std::vector<uint8_t> out(static_cast<size_t>(reqLen), 0xEEu);
            const uint64_t copied = copyAlignedBounceSlice(bounce.data(), 220ull, win, out.data());
            EXPECT_EQ(copied, 120ull);
            for (uint64_t i = 0; i < 120ull; ++i) {
                EXPECT_EQ(out[static_cast<size_t>(i)], bounceTestPattern(reqOff + i));
            }
            for (uint64_t i = 120ull; i < reqLen; ++i) {
                EXPECT_EQ(out[static_cast<size_t>(i)], 0xEEu);
            }

            // Transfer ends BEFORE sliceOffset -> must copy 0 bytes and keep destination untouched.
            std::vector<uint8_t> outEmpty(static_cast<size_t>(reqLen), 0xDDu);
            EXPECT_EQ(copyAlignedBounceSlice(bounce.data(), 50ull, win, outEmpty.data()), 0ull);
            EXPECT_EQ(outEmpty[0], 0xDDu);
        }

        // 4) End-to-end DiskReader::readBytes slicing on 512B and 4096B sector volumes.
        {
            DiskReader reader;
            reader.attachMemoryVolume(backing, ss);
            const uint64_t reqOff = ss - 19ull;
            const uint32_t reqLen = ss + 71u;
            std::vector<uint8_t> out(reqLen, 0u);
            auto res = reader.readBytes(reqOff, reqLen, out.data());
            ASSERT_TRUE(res.success);
            ASSERT_EQ(res.bytesRead, reqLen);
            for (uint32_t i = 0; i < reqLen; ++i) {
                ASSERT_EQ(out[i], bounceTestPattern(reqOff + i));
            }
        }
    }
}

TEST(AlignedBounceBufferTest, RejectsInvalidAlignmentAndOverflow) {
    AlignedReadWindow win;
    EXPECT_FALSE(planAlignedBounceRead(0u, 512u, 0u, win));
    EXPECT_FALSE(planAlignedBounceRead((std::numeric_limits<uint64_t>::max)() - 10u, 100u, 512u, win));
    EXPECT_FALSE(planAlignedBounceRead(10u, (std::numeric_limits<uint64_t>::max)() - 15u, 4096u, win));

    EXPECT_TRUE(planAlignedBounceRead(123u, 0u, 512u, win));
    EXPECT_EQ(win.alignedLength, 0u);
    EXPECT_EQ(win.sliceLength, 0u);

    uint8_t dummy[16]{};
    EXPECT_EQ(copyAlignedBounceSlice(nullptr, 16u, win, dummy), 0u);
    EXPECT_EQ(copyAlignedBounceSlice(dummy, 16u, win, nullptr), 0u);
}

TEST(IoErrorPolicyTest, PreservesCustomSkipCodesRetryBudgetAndIsolatedSnapshot) {
    ScopedIoErrorPolicyReset guard;
    io_policy::clearErrorPolicy();

    const uint32_t customCodes[] = {23u, 27u, 121u, 1117u, 5u};
    io_policy::setErrorPolicy(customCodes, 5u, 4);

    const auto snap = io_policy::getIoErrorPolicy();
    ASSERT_EQ(snap.skipCodes.size(), 5u);
    EXPECT_EQ(snap.maxRetries, 4);
    EXPECT_TRUE(snap.shouldSkip(23u));
    EXPECT_TRUE(snap.shouldSkip(27u));
    EXPECT_TRUE(snap.shouldSkip(121u));
    EXPECT_TRUE(snap.shouldSkip(1117u));
    EXPECT_TRUE(snap.shouldSkip(5u));
    EXPECT_FALSE(snap.shouldSkip(999u));

    EXPECT_EQ(io_policy::maxErrorRetries(), 4);
    EXPECT_TRUE(io_policy::shouldSkipErrorCode(121u));
    EXPECT_FALSE(io_policy::shouldSkipErrorCode(999u));

    // Snapshot remains isolated after clearing global policy.
    io_policy::clearErrorPolicy();
    EXPECT_EQ(io_policy::maxErrorRetries(), 0);
    EXPECT_FALSE(io_policy::shouldSkipErrorCode(121u));
    EXPECT_TRUE(snap.shouldSkip(121u));
    EXPECT_EQ(snap.maxRetries, 4);
}

TEST(IoErrorPolicyTest, ClampsRetryBudgetAndCapsSkipCodeList) {
    ScopedIoErrorPolicyReset guard;

    io_policy::setErrorPolicy(nullptr, 0u, -7);
    auto snap = io_policy::getIoErrorPolicy();
    EXPECT_EQ(snap.maxRetries, 0);
    EXPECT_TRUE(snap.skipCodes.empty());

    std::vector<uint32_t> oversized(80u);
    for (uint32_t i = 0; i < 80u; ++i) oversized[i] = 1000u + i;
    io_policy::setErrorPolicy(oversized.data(), static_cast<uint32_t>(oversized.size()), 99);
    snap = io_policy::getIoErrorPolicy();
    EXPECT_EQ(snap.maxRetries, 10);
    EXPECT_EQ(snap.skipCodes.size(), 64u);
    EXPECT_TRUE(snap.shouldSkip(1000u));
    EXPECT_TRUE(snap.shouldSkip(1063u));
    EXPECT_FALSE(snap.shouldSkip(1064u));
}
