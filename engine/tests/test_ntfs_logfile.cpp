#include "fs/ntfs_logfile.h"
#include "fs/ntfs_util.h"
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

void encodeUsa(std::vector<uint8_t>& page, uint16_t usaOffset, uint16_t seq) {
    const size_t sectors = page.size() / 512;
    writeLe16(page, usaOffset, seq);
    for (size_t i = 1; i <= sectors; ++i) {
        const size_t tail = i * 512 - 2;
        const uint16_t orig = static_cast<uint16_t>(page[tail]) |
                              (static_cast<uint16_t>(page[tail + 1]) << 8);
        writeLe16(page, usaOffset + i * 2, orig);
        writeLe16(page, tail, seq);
    }
}

std::vector<uint8_t> buildFileNameValue(uint64_t parentMft, const char* asciiName) {
    const size_t n = std::strlen(asciiName);
    std::vector<uint8_t> fn(66 + n * 2, 0);
    writeLe64(fn, 0, parentMft);
    fn[64] = static_cast<uint8_t>(n);
    fn[65] = 1; // Win32 long name
    for (size_t i = 0; i < n; ++i) {
        writeLe16(fn, 66 + i * 2, static_cast<uint16_t>(asciiName[i]));
    }
    return fn;
}

std::vector<uint8_t> buildIndexEntry(uint64_t mftRef, uint64_t parentMft, const char* asciiName) {
    const auto fn = buildFileNameValue(parentMft, asciiName);
    const uint16_t keyLen = static_cast<uint16_t>(fn.size());
    uint16_t entryLen = static_cast<uint16_t>(16 + keyLen);
    entryLen = static_cast<uint16_t>((entryLen + 7u) & ~7u);
    std::vector<uint8_t> entry(entryLen, 0);
    writeLe64(entry, 0, mftRef | (1ULL << 48)); // 48-bit MFT ref + sequence 1
    writeLe16(entry, 8, entryLen);
    writeLe16(entry, 10, keyLen);
    writeLe16(entry, 12, 0); // flags = 0 (not end)
    std::memcpy(entry.data() + 16, fn.data(), fn.size());
    return entry;
}

std::vector<uint8_t> buildResidentFileNameAttr(uint64_t parentMft, const char* asciiName) {
    const auto fn = buildFileNameValue(parentMft, asciiName);
    uint32_t attrLen = static_cast<uint32_t>(24 + fn.size());
    attrLen = (attrLen + 7u) & ~7u;
    std::vector<uint8_t> attr(attrLen, 0);
    writeLe32(attr, 0, ntfs::ATTR_FILE_NAME);
    writeLe32(attr, 4, attrLen);
    attr[8] = 0; // resident
    writeLe32(attr, 16, static_cast<uint32_t>(fn.size()));
    writeLe16(attr, 20, 24);
    std::memcpy(attr.data() + 24, fn.data(), fn.size());
    return attr;
}

std::vector<uint8_t> buildRealRstrPage(uint64_t currentLsn, uint16_t seq = 0x11) {
    std::vector<uint8_t> page(4096, 0);
    std::memcpy(page.data(), "RSTR", 4);
    writeLe16(page, 0x04, 0x1E); // UsaOffset = 30
    writeLe16(page, 0x06, 9);    // UsaCount = 1 + 4096/512
    writeLe64(page, 0x08, 0);    // ChkDskLsn
    writeLe32(page, 0x10, 4096); // SystemPageSize
    writeLe32(page, 0x14, 4096); // LogPageSize
    writeLe16(page, 0x18, 0x30); // RestartOffset = 48
    writeLe16(page, 0x1A, 1);    // MinorVersion
    writeLe16(page, 0x1C, 1);    // MajorVersion
    // LFS_RESTART_AREA at +0x30
    writeLe64(page, 0x30 + 0x00, currentLsn);
    writeLe16(page, 0x30 + 0x24, 48);   // RecordHeaderLength
    writeLe16(page, 0x30 + 0x26, 0x40); // LogPageDataOffset
    encodeUsa(page, 0x1E, seq);
    return page;
}

std::vector<uint8_t> buildRealRcrdPageWithClientRecord(uint64_t lsn,
                                                       uint16_t redoOp,
                                                       const std::vector<uint8_t>& redoPayload,
                                                       uint16_t undoOp,
                                                       const std::vector<uint8_t>& undoPayload,
                                                       uint64_t targetVcn,
                                                       uint16_t mftClusterIndex,
                                                       uint16_t usaSeq = 0x22) {
    std::vector<uint8_t> page(4096, 0);
    std::memcpy(page.data(), "RCRD", 4);
    writeLe16(page, 0x04, 0x28); // UsaOffset = 40
    writeLe16(page, 0x06, 9);    // UsaCount = 9
    writeLe64(page, 0x08, lsn);  // LastLsn
    writeLe32(page, 0x10, 0x01); // Flags = LOG_PAGE_LOG_RECORD_END
    writeLe16(page, 0x14, 1);    // PageCount
    writeLe16(page, 0x16, 1);    // PagePosition
    writeLe64(page, 0x20, lsn);  // LastEndLsn

    const uint16_t redoOff = 40;
    const uint16_t undoOff = static_cast<uint16_t>((40 + redoPayload.size() + 7u) & ~7u);
    const uint32_t clientLen = static_cast<uint32_t>(undoOff + undoPayload.size());

    const size_t recPos = 0x40;
    // 48-byte LFS_RECORD_HEADER
    writeLe64(page, recPos + 0x00, lsn);
    writeLe64(page, recPos + 0x08, lsn - 1);
    writeLe64(page, recPos + 0x10, 0);
    writeLe32(page, recPos + 0x18, clientLen);
    writeLe32(page, recPos + 0x1C, 0); // ClientId
    writeLe32(page, recPos + 0x20, 1); // RecordType = LfsClientRecord
    writeLe32(page, recPos + 0x24, 7); // TransactionId
    writeLe16(page, recPos + 0x28, 0); // Flags

    // 40-byte NTFS_LOG_RECORD_HEADER
    const size_t ntfsPos = recPos + 48;
    writeLe16(page, ntfsPos + 0x00, redoOp);
    writeLe16(page, ntfsPos + 0x02, undoOp);
    writeLe16(page, ntfsPos + 0x04, redoPayload.empty() ? 0 : redoOff);
    writeLe16(page, ntfsPos + 0x06, static_cast<uint16_t>(redoPayload.size()));
    writeLe16(page, ntfsPos + 0x08, undoPayload.empty() ? 0 : undoOff);
    writeLe16(page, ntfsPos + 0x0A, static_cast<uint16_t>(undoPayload.size()));
    writeLe16(page, ntfsPos + 0x0C, 0); // TargetAttribute
    writeLe16(page, ntfsPos + 0x0E, 1); // LcnsToFollow
    writeLe16(page, ntfsPos + 0x10, 0); // RecordOffset
    writeLe16(page, ntfsPos + 0x12, 0); // AttributeOffset
    writeLe16(page, ntfsPos + 0x14, mftClusterIndex);
    writeLe64(page, ntfsPos + 0x18, targetVcn);
    writeLe64(page, ntfsPos + 0x20, 1); // TargetLcn

    if (!redoPayload.empty()) {
        std::memcpy(page.data() + ntfsPos + redoOff, redoPayload.data(), redoPayload.size());
    }
    if (!undoPayload.empty()) {
        std::memcpy(page.data() + ntfsPos + undoOff, undoPayload.data(), undoPayload.size());
    }

    const uint16_t nextRecOff = static_cast<uint16_t>((recPos + 48 + clientLen + 7u) & ~7u);
    writeLe16(page, 0x18, nextRecOff);

    encodeUsa(page, 0x28, usaSeq);
    return page;
}

std::vector<uint8_t> buildNtfsDiskWithLogFileBytes(const std::vector<uint8_t>& logData,
                                                   uint64_t overrideRealSize = 0) {
    constexpr size_t ss = 512;
    constexpr uint32_t spc = 8;
    constexpr size_t clusterBytes = ss * spc; // 4096
    constexpr uint32_t mftSize = 1024;
    const size_t mftBase = clusterBytes;       // LCN 1
    const size_t logMft = mftBase + 2 * mftSize;
    const uint64_t logStartLcn = 4;
    const uint64_t logClusters = std::max<uint64_t>(1, (logData.size() + clusterBytes - 1) / clusterBytes);

    std::vector<uint8_t> img((logStartLcn + logClusters) * clusterBytes, 0);
    std::memcpy(img.data() + 3, "NTFS    ", 8);
    writeLe16(img, 0x0B, ss);
    img[0x0D] = static_cast<uint8_t>(spc);
    writeLe64(img, 0x30, 1); // $MFT LCN at spec offset 0x30
    img[0x40] = static_cast<uint8_t>(0xF6); // 1024-byte MFT records at 0x40
    img[510] = 0x55;
    img[511] = 0xAA;

    // Record 0 ($MFT) covering cluster 1
    std::memcpy(img.data() + mftBase, "FILE", 4);
    writeLe16(img, mftBase + 0x14, 0x38);
    writeLe16(img, mftBase + 0x16, 0x01);
    writeLe32(img, mftBase + 0x18, 256);
    writeLe32(img, mftBase + 0x1C, mftSize);
    size_t a0 = mftBase + 0x38;
    writeLe32(img, a0 + 0, 0x80);
    writeLe32(img, a0 + 4, 72);
    img[a0 + 8] = 1;
    writeLe16(img, a0 + 0x20, 0x40);
    writeLe64(img, a0 + 0x28, clusterBytes);
    writeLe64(img, a0 + 0x30, clusterBytes);
    img[a0 + 0x40] = 0x11;
    img[a0 + 0x41] = 0x01;
    img[a0 + 0x42] = 0x01;
    writeLe32(img, a0 + 72, 0xFFFFFFFF);

    // Record 2 ($LogFile): non-resident $DATA at logStartLcn
    std::memcpy(img.data() + logMft, "FILE", 4);
    writeLe16(img, logMft + 0x14, 0x38);
    writeLe16(img, logMft + 0x16, 0x01);
    writeLe32(img, logMft + 0x18, 256);
    writeLe32(img, logMft + 0x1C, mftSize);

    size_t attr = logMft + 0x38;
    writeLe32(img, attr + 0, 0x80);
    writeLe32(img, attr + 4, 72);
    img[attr + 8] = 1; // non-resident
    writeLe16(img, attr + 0x20, 0x40);
    writeLe64(img, attr + 0x28, logClusters * clusterBytes);
    writeLe64(img, attr + 0x30, overrideRealSize ? overrideRealSize : logData.size());
    img[attr + 0x40] = 0x11;
    img[attr + 0x41] = static_cast<uint8_t>(logClusters);
    img[attr + 0x42] = static_cast<uint8_t>(logStartLcn);
    img[attr + 0x43] = 0x00;
    writeLe32(img, attr + 72, 0xFFFFFFFF);

    if (!logData.empty()) {
        std::memcpy(img.data() + logStartLcn * clusterBytes, logData.data(), logData.size());
    }
    return img;
}

std::vector<uint8_t> buildLogfileHintDisk() {
    auto rstr0 = buildRealRstrPage(100, 0x11);
    auto rstr1 = buildRealRstrPage(100, 0x12);
    auto idxEntry = buildIndexEntry(5, 5, "lost.doc");
    auto rcrd = buildRealRcrdPageWithClientRecord(
        101,
        0x0E /* AddIndexEntryAllocation */, idxEntry,
        0, {},
        0, 0, 0x22);

    std::vector<uint8_t> logStream;
    logStream.insert(logStream.end(), rstr0.begin(), rstr0.end());
    logStream.insert(logStream.end(), rstr1.begin(), rstr1.end());
    logStream.insert(logStream.end(), rcrd.begin(), rcrd.end());
    return buildNtfsDiskWithLogFileBytes(logStream);
}

} // namespace

TEST(NtfsLogfile, RcrdClientDataFindsFilename) {
    auto disk = buildLogfileHintDisk();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    std::vector<std::string> names;
    std::atomic<bool> running{true};
    scanNtfsLogFileHints(reader, 0, [&](const FileRecord& fr) {
        if (fr.source == "ntfs_logfile" && !fr.name.empty()) names.push_back(fr.name);
    }, &running, nullptr);

    bool found = false;
    for (const auto& n : names) {
        if (n == "lost.doc") found = true;
    }
    EXPECT_TRUE(found);
}

TEST(NtfsLogfile, CollectorStoresHintsWithoutFileCallback) {
    auto disk = buildLogfileHintDisk();
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    NtfsLogHintCollector collector;
    int fileCallbacks = 0;
    std::atomic<bool> running{true};
    scanNtfsLogFileHints(reader, 0, [&](const FileRecord& fr) {
        if (fr.source == "ntfs_logfile") ++fileCallbacks;
    }, &running, &collector);

    EXPECT_EQ(fileCallbacks, 0);
    EXPECT_GE(collector.size(), 1u);
    EXPECT_TRUE(collector.findByName("lost.doc"));
    uint64_t mftRef = 0;
    ASSERT_TRUE(collector.findByName("lost.doc", &mftRef));
    EXPECT_EQ(mftRef, 5u);
    std::string name;
    EXPECT_TRUE(collector.findByMftRef(mftRef, &name));
    EXPECT_EQ(name, "lost.doc");
}

TEST(NtfsLogfile, DeleteAttributeUndoComputesMftRefFromTargetVcnAndClusterIndex) {
    // TargetVcn = 2 (cluster 2 = byte 8192), MftClusterIndex = 4 (4*512 = 2048)
    // => MFT byte offset = 10240 => MFT record number = 10240 / 1024 = 10.
    auto rstr0 = buildRealRstrPage(200, 0x31);
    auto rstr1 = buildRealRstrPage(200, 0x32);
    auto fnAttr = buildResidentFileNameAttr(5, "deleted_report.pdf");
    auto rcrd = buildRealRcrdPageWithClientRecord(
        201,
        0x06 /* DeleteAttribute */, {},
        0x05 /* CreateAttribute (undo holds removed $FILE_NAME) */, fnAttr,
        2 /* TargetVcn */, 4 /* MftClusterIndex */, 0x33);

    std::vector<uint8_t> logStream;
    logStream.insert(logStream.end(), rstr0.begin(), rstr0.end());
    logStream.insert(logStream.end(), rstr1.begin(), rstr1.end());
    logStream.insert(logStream.end(), rcrd.begin(), rcrd.end());

    auto disk = buildNtfsDiskWithLogFileBytes(logStream);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    NtfsLogHintCollector collector;
    std::atomic<bool> running{true};
    scanNtfsLogFileHints(reader, 0, [](const FileRecord&) {}, &running, &collector);

    uint64_t mftRef = UINT64_MAX;
    ASSERT_TRUE(collector.findByName("deleted_report.pdf", &mftRef));
    EXPECT_EQ(mftRef, 10u);
    std::string byRef;
    ASSERT_TRUE(collector.findByMftRef(10u, &byRef));
    EXPECT_EQ(byRef, "deleted_report.pdf");
}

TEST(NtfsLogfile, RestartPageEmitsLsn) {
    auto rstr0 = buildRealRstrPage(42, 0x15);
    auto rstr1 = buildRealRstrPage(40, 0x16);
    std::vector<uint8_t> logStream;
    logStream.insert(logStream.end(), rstr0.begin(), rstr0.end());
    logStream.insert(logStream.end(), rstr1.begin(), rstr1.end());

    auto disk = buildNtfsDiskWithLogFileBytes(logStream);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    bool saw = false;
    std::atomic<bool> running{true};
    scanNtfsLogFileHints(reader, 0, [&](const FileRecord& fr) {
        if (fr.source == "ntfs_logfile_restart" && fr.name.find("LSN=42") != std::string::npos) saw = true;
    }, &running);
    EXPECT_TRUE(saw);
}

TEST(NtfsLogfile, CorruptUsaRcrdPageIsRejected) {
    auto rstr0 = buildRealRstrPage(100, 0x11);
    auto rstr1 = buildRealRstrPage(100, 0x12);
    auto idxEntry = buildIndexEntry(7, 5, "corrupt_usa.doc");
    auto rcrd = buildRealRcrdPageWithClientRecord(
        101, 0x0E, idxEntry, 0, {}, 0, 0, 0x22);
    // Corrupt the USA sequence word at the end of sector 0 (offset 510).
    rcrd[510] ^= 0xFF;

    std::vector<uint8_t> logStream;
    logStream.insert(logStream.end(), rstr0.begin(), rstr0.end());
    logStream.insert(logStream.end(), rstr1.begin(), rstr1.end());
    logStream.insert(logStream.end(), rcrd.begin(), rcrd.end());

    auto disk = buildNtfsDiskWithLogFileBytes(logStream);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    NtfsLogHintCollector collector;
    std::atomic<bool> running{true};
    scanNtfsLogFileHints(reader, 0, [](const FileRecord&) {}, &running, &collector);
    EXPECT_FALSE(collector.findByName("corrupt_usa.doc"));
    EXPECT_EQ(collector.size(), 0u);
}

TEST(NtfsLogfile, CorruptUsaRstrPageIsRejected) {
    auto rstr = buildRealRstrPage(99, 0x44);
    rstr[1022] ^= 0xFF; // corrupt sector 1 USA marker
    LfsRestartInfo info;
    EXPECT_FALSE(parseLfsRestartPage(rstr.data(), rstr.size(), info));
}

TEST(NtfsLogfile, TruncatedRcrdPageIsRejected) {
    auto idxEntry = buildIndexEntry(8, 5, "truncated.doc");
    auto rcrd = buildRealRcrdPageWithClientRecord(101, 0x0E, idxEntry, 0, {}, 0, 0, 0x22);
    rcrd.resize(2048); // truncated half-page

    auto disk = buildNtfsDiskWithLogFileBytes(rcrd, 2048);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    NtfsLogHintCollector collector;
    std::atomic<bool> running{true};
    scanNtfsLogFileHints(reader, 0, [](const FileRecord&) {}, &running, &collector);
    EXPECT_EQ(collector.size(), 0u);
}

TEST(NtfsLogfile, RawUtf16OutsideValidLfsRecordIsNeverTreatedAsMftRef) {
    // Valid RCRD page with valid USA, but NO valid LFS_RECORD_HEADER:
    // just an arbitrary 8-byte integer followed by UTF-16 "bogus.doc".
    std::vector<uint8_t> rcrd(4096, 0);
    std::memcpy(rcrd.data(), "RCRD", 4);
    writeLe16(rcrd, 0x04, 0x28);
    writeLe16(rcrd, 0x06, 9);
    writeLe64(rcrd, 0x40 + 0x100, 99);
    const char* bogus = "bogus.doc";
    for (size_t i = 0; bogus[i] != '\0'; ++i) {
        writeLe16(rcrd, 0x40 + 0x108 + i * 2, static_cast<uint16_t>(bogus[i]));
    }
    encodeUsa(rcrd, 0x28, 0x55);

    auto disk = buildNtfsDiskWithLogFileBytes(rcrd);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    NtfsLogHintCollector collector;
    std::atomic<bool> running{true};
    scanNtfsLogFileHints(reader, 0, [](const FileRecord&) {}, &running, &collector);
    EXPECT_FALSE(collector.findByName("bogus.doc"));
    EXPECT_FALSE(collector.findByMftRef(99));
}

TEST(NtfsLogfile, PaddedLogfileRecordIsNotCleanJournal) {
    auto disk = buildLogfileHintDisk();
    constexpr size_t ss = 512;
    constexpr uint32_t spc = 8;
    constexpr uint32_t mftSize = 1024;
    const size_t logMft = spc * ss + 2 * mftSize;
    disk.resize(logMft);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    bool sawUnread = false;
    bool sawHint = false;
    std::atomic<bool> running{true};
    scanNtfsLogFileHints(reader, 0, [&](const FileRecord& fr) {
        if (fr.source == kNtfsLogfileUnreadSource) sawUnread = true;
        if (fr.name.find("lost.doc") != std::string::npos) sawHint = true;
    }, &running, nullptr);
    EXPECT_TRUE(sawUnread);
    EXPECT_FALSE(sawHint);
}

TEST(NtfsLogfile, FaultedLogfileRecordEmitsUnread) {
    auto disk = buildLogfileHintDisk();
    constexpr size_t ss = 512;
    constexpr uint32_t spc = 8;
    constexpr uint32_t mftSize = 1024;
    const size_t logMft = spc * ss + 2 * mftSize;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    reader.setMemoryFaultRange(logMft / ss, mftSize / ss);

    bool sawUnread = false;
    bool sawHint = false;
    std::atomic<bool> running{true};
    scanNtfsLogFileHints(reader, 0, [&](const FileRecord& fr) {
        if (fr.source == kNtfsLogfileUnreadSource) sawUnread = true;
        if (fr.name.find("lost.doc") != std::string::npos) sawHint = true;
    }, &running, nullptr);
    EXPECT_TRUE(sawUnread);
    EXPECT_FALSE(sawHint);
}

TEST(NtfsLogfile, ParserForwardsUnreadSentinel) {
    auto disk = buildLogfileHintDisk();
    constexpr size_t ss = 512;
    constexpr uint32_t spc = 8;
    constexpr uint32_t mftSize = 1024;
    disk.resize(spc * ss + 2 * mftSize);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    bool sawUnread = false;
    std::atomic<bool> running{true};
    NTFSParser ntfs;
    ASSERT_TRUE(ntfs.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.source == kNtfsLogfileUnreadSource) sawUnread = true;
    }, &running, 0, 0, false));
    EXPECT_TRUE(sawUnread);
}

TEST(MftConfidence, DeletedWithRunsScoresHigherThanMetadataOnly) {
    EXPECT_GT(ntfs::scoreMftConfidence(false, true, false, 4096, true, false),
              ntfs::scoreMftConfidence(false, true, false, 4096, false, false));
    EXPECT_EQ(ntfs::scoreMftConfidence(true, true, false, 0, false, false), 100);
    EXPECT_LT(ntfs::scoreMftConfidence(false, false, false, 100, true, false), 80);
}
