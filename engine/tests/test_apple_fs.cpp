#include "fs/apfs_container.h"
#include "fs/hfs_catalog.h"
#include "scan/discovery_sources.h"
#include "byteback_fs.h"
#include "byteback_io.h"
#include "apfs_fv2_fixture.h"
#include <zlib.h>
#include <gtest/gtest.h>
#include <algorithm>
#include <atomic>
#include <cstring>
#include <map>
#include <unordered_set>
#include <vector>

namespace byteback {
std::string lastApfsUnlockError();
bool unlockApfsContainerWithPassword(DiskReader& reader, uint64_t containerOffsetBytes,
                                     const char* password, uint8_t vekOut[32],
                                     std::string* errOut);
} // namespace byteback

using namespace byteback;

namespace {

void writeBe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}

uint16_t readBe16(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}

void writeBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

void writeBe64(uint8_t* p, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<uint8_t>(v & 0xFF);
        v >>= 8;
    }
}

void writeHfsLe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}

void writeHfsLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

void writeHfsLe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>(v & 0xFF);
        v >>= 8;
    }
}

void writeFork(uint8_t* dst, uint32_t startBlock, uint32_t blockCount, uint64_t logicalSize = 0) {
    writeBe64(dst, logicalSize);
    writeBe32(dst + 16, startBlock);
    writeBe32(dst + 20, blockCount);
}

size_t blockOffset(uint32_t blockIndex, uint32_t blockSize) {
    return static_cast<size_t>(blockIndex) * blockSize;
}

void writeHfsVolumeHeader(std::vector<uint8_t>& img, uint32_t catalogBlock, uint32_t extentsBlock,
                          uint32_t blockSize = 4096, uint32_t journalInfoBlock = 0) {
    const size_t hdrOff = 1024;
    if (img.size() < hdrOff + 512) img.resize(hdrOff + 512, 0);
    img[hdrOff] = 0x48;
    img[hdrOff + 1] = 0x2B;
    writeBe32(img.data() + hdrOff + 40, blockSize);
    writeFork(img.data() + hdrOff + 192, extentsBlock, 1);
    writeFork(img.data() + hdrOff + 272, catalogBlock, 1);
    if (journalInfoBlock != 0) {
        writeBe32(img.data() + hdrOff + 4, 0x00002000); // kHFSVolumeJournaledMask
        writeBe32(img.data() + hdrOff + 12, journalInfoBlock);
    }
}

// BTNodeDescriptor is 14 bytes: forwardLink(4) backLink(4) kind(1) height(1)
// numRecords(2) reserved(2). Leaf records start after it, at offset 14.
void writeNodeHeader(uint8_t* node, uint16_t numRecords) {
    node[8] = 0xFF; // kind = leaf
    node[10] = static_cast<uint8_t>(numRecords >> 8);
    node[11] = static_cast<uint8_t>(numRecords);
}

// HFSPlusCatalogFile: fileID u32 at value+12, dataFork (HFSPlusForkData, 80
// bytes) at value+92; fork extents are 8-byte descriptors.
const uint16_t kCatalogFileValueLen = 92 + 80;

// XNU journal.c style rolling checksum; checksum field must be 0 while hashing.
uint32_t appleJournalCksum(const uint8_t* p, int n) {
    uint32_t cksum = 0;
    for (int i = 0; i < n; ++i) {
        cksum = (cksum << 8) ^ (cksum + p[i]);
    }
    return ~cksum;
}

void writeCatalogLeafNamed(uint8_t* node, uint32_t blockSize, const uint8_t* nameUtf16,
                           uint16_t nameBytes, uint32_t fileId, uint64_t logicalSize,
                           uint32_t startBlock) {
    writeNodeHeader(node, 1);
    const uint16_t recStart = 14;
    uint8_t* rec = node + recStart;
    const uint16_t keyLen = static_cast<uint16_t>(4 + 2 + nameBytes);
    writeBe16(rec, keyLen);
    writeBe32(rec + 2, 2);
    writeBe16(rec + 6, nameBytes);
    std::memcpy(rec + 8, nameUtf16, nameBytes);
    uint8_t* val = rec + 2 + keyLen;
    writeBe16(val, 2);
    writeBe32(val + 12, fileId);
    writeBe64(val + 92, logicalSize);
    writeBe32(val + 92 + 16, startBlock);
    writeBe32(val + 92 + 20, 1);
    const uint16_t recEnd = static_cast<uint16_t>(recStart + 2 + keyLen + kCatalogFileValueLen);
    const size_t offTable = blockSize - 4;
    writeBe16(node + offTable, recStart);
    writeBe16(node + offTable + 2, recEnd);
}

// JournalInfoBlock in-FS + one committed txn whose data block is a catalog leaf
// for gone.dat (not present in the live B-tree).
void writeHfsJournalCatalogLeaf(std::vector<uint8_t>& img, uint32_t jibBlock, uint32_t journalBlock,
                                uint32_t blockSize, uint32_t fileId, const uint8_t* nameUtf16,
                                uint16_t nameBytes, uint32_t startBlock, bool emptyTxn = false,
                                bool littleEndian = false) {
    const uint64_t jOff = static_cast<uint64_t>(journalBlock) * blockSize;
    const uint32_t jhdr = 512;
    const uint32_t blhdr = 512;
    const uint64_t jSize = 8192;
    const size_t jibOff = blockOffset(jibBlock, blockSize);
    if (img.size() < jibOff + 512) img.resize(jibOff + 512, 0);
    writeBe32(img.data() + jibOff, 1); // kJIJournalInFSMask
    writeBe64(img.data() + jibOff + 36, jOff);
    writeBe64(img.data() + jibOff + 44, jSize);

    auto w16 = [&](uint8_t* p, uint16_t v) {
        if (littleEndian) writeHfsLe16(p, v);
        else writeBe16(p, v);
    };
    auto w32 = [&](uint8_t* p, uint32_t v) {
        if (littleEndian) writeHfsLe32(p, v);
        else writeBe32(p, v);
    };
    auto w64 = [&](uint8_t* p, uint64_t v) {
        if (littleEndian) writeHfsLe64(p, v);
        else writeBe64(p, v);
    };

    if (img.size() < static_cast<size_t>(jOff + jSize)) img.resize(static_cast<size_t>(jOff + jSize), 0);
    uint8_t* j = img.data() + jOff;
    w32(j + 0, 0x4A4E4C78);
    w32(j + 4, 0x12345678);
    w64(j + 8, jhdr);
    w64(j + 16, emptyTxn ? jhdr : jhdr + blhdr + blockSize);
    w64(j + 24, jSize);
    w32(j + 32, blhdr);
    w32(j + 36, 0);
    w32(j + 40, jhdr);
    w32(j + 36, appleJournalCksum(j, static_cast<int>(jhdr)));
    if (emptyTxn) return;

    uint8_t* bl = j + jhdr;
    w16(bl + 0, 2);
    w16(bl + 2, 2);
    w32(bl + 4, blhdr + blockSize);
    w32(bl + 8, 0);
    w32(bl + 12, 0);
    w64(bl + 16, 0);
    w32(bl + 24, blhdr);
    w32(bl + 28, 0);
    w64(bl + 32, 99);
    w32(bl + 40, blockSize);
    w32(bl + 44, 0);
    w32(bl + 8, appleJournalCksum(bl, static_cast<int>(blhdr)));
    writeCatalogLeafNamed(j + jhdr + blhdr, blockSize, nameUtf16, nameBytes, fileId,
                          blockSize, startBlock);
}

void writeHfsJournalWrappedCatalogLeaf(std::vector<uint8_t>& img, uint32_t jibBlock, uint32_t journalBlock,
                                       uint32_t blockSize, uint32_t fileId, const uint8_t* nameUtf16,
                                       uint16_t nameBytes, uint32_t startBlock) {
    const uint64_t jOff = static_cast<uint64_t>(journalBlock) * blockSize;
    const uint32_t jhdr = 512;
    const uint32_t blhdr = 512;
    const uint64_t jSize = 8192;
    const uint64_t start = jSize - blhdr;
    const uint64_t end = static_cast<uint64_t>(jhdr) + blockSize;
    const size_t jibOff = blockOffset(jibBlock, blockSize);
    if (img.size() < jibOff + 512) img.resize(jibOff + 512, 0);
    writeBe32(img.data() + jibOff, 1);
    writeBe64(img.data() + jibOff + 36, jOff);
    writeBe64(img.data() + jibOff + 44, jSize);
    if (img.size() < static_cast<size_t>(jOff + jSize)) img.resize(static_cast<size_t>(jOff + jSize), 0);
    uint8_t* j = img.data() + jOff;
    writeBe32(j + 0, 0x4A4E4C78);
    writeBe32(j + 4, 0x12345678);
    writeBe64(j + 8, start);
    writeBe64(j + 16, end);
    writeBe64(j + 24, jSize);
    writeBe32(j + 32, blhdr);
    writeBe32(j + 36, 0);
    writeBe32(j + 40, jhdr);
    writeBe32(j + 36, appleJournalCksum(j, static_cast<int>(jhdr)));
    uint8_t* bl = j + start;
    writeBe16(bl + 0, 2);
    writeBe16(bl + 2, 2);
    writeBe32(bl + 4, blhdr + blockSize);
    writeBe32(bl + 8, 0);
    writeBe32(bl + 12, 0);
    writeBe64(bl + 16, 0);
    writeBe32(bl + 24, blhdr);
    writeBe32(bl + 28, 0);
    writeBe64(bl + 32, 99);
    writeBe32(bl + 40, blockSize);
    writeBe32(bl + 44, 0);
    writeBe32(bl + 8, appleJournalCksum(bl, static_cast<int>(blhdr)));
    writeCatalogLeafNamed(j + jhdr, blockSize, nameUtf16, nameBytes, fileId, blockSize, startBlock);
}

void writeExtentOverflowLeaf(std::vector<uint8_t>& img, uint32_t blockIndex, uint32_t fileId,
                             uint32_t extraStart, uint32_t extraCount, uint32_t blockSize = 4096,
                             uint8_t forkType = 0) {
    const size_t off = blockOffset(blockIndex, blockSize);
    if (img.size() < off + blockSize) img.resize(off + blockSize, 0);
    uint8_t* node = img.data() + off;
    writeNodeHeader(node, 1);
    const uint16_t recStart = 14;
    uint8_t* rec = node + recStart;
    writeBe16(rec, 10);        // keyLength: forkType(1) pad(1) fileID(4) startBlock(4)
    rec[2] = forkType;
    rec[3] = 0;                // pad
    writeBe32(rec + 4, fileId);
    uint8_t* val = rec + 12;   // HFSPlusExtentRecord: 8 descriptors x 8 bytes
    writeBe32(val, extraStart);
    writeBe32(val + 4, extraCount);
    const uint16_t recEnd = static_cast<uint16_t>(recStart + 12 + 64);
    const size_t offTable = blockSize - 4;
    writeBe16(node + offTable, recStart);
    writeBe16(node + offTable + 2, recEnd);
}

void writeCatalogFileLeaf(std::vector<uint8_t>& img, uint32_t blockIndex, uint32_t fileId,
                          uint64_t logicalSize, uint32_t blockSize = 4096) {
    const size_t off = blockOffset(blockIndex, blockSize);
    if (img.size() < off + blockSize) img.resize(off + blockSize, 0);
    uint8_t* node = img.data() + off;
    writeNodeHeader(node, 1);
    const uint16_t recStart = 14;
    uint8_t* rec = node + recStart;
    const uint8_t nameUtf16[] = {
        0x00, 'b', 0x00, 'i', 0x00, 'g', 0x00, '.', 0x00, 'b', 0x00, 'i', 0x00, 'n',
    };
    const uint16_t nameBytes = sizeof(nameUtf16);
    const uint16_t keyLen = static_cast<uint16_t>(4 + 2 + nameBytes);
    writeBe16(rec, keyLen);
    writeBe32(rec + 2, 2);
    writeBe16(rec + 6, nameBytes);
    std::memcpy(rec + 8, nameUtf16, nameBytes);
    uint8_t* val = rec + 2 + keyLen;
    writeBe16(val, 2);
    writeBe32(val + 12, fileId);
    writeBe64(val + 92, logicalSize);
    for (int i = 0; i < 8; ++i) {
        writeBe32(val + 92 + 16 + i * 8, 10 + static_cast<uint32_t>(i));
        writeBe32(val + 92 + 16 + i * 8 + 4, 1);
    }
    const uint16_t recEnd = static_cast<uint16_t>(recStart + 2 + keyLen + kCatalogFileValueLen);
    const size_t offTable = blockSize - 4;
    writeBe16(node + offTable, recStart);
    writeBe16(node + offTable + 2, recEnd);
}

void writeCatalogFileLeafWithResource(std::vector<uint8_t>& img, uint32_t blockIndex,
                                      uint32_t fileId, uint64_t dataSize, uint32_t dataStart,
                                      uint64_t rsrcSize, uint32_t rsrcStart,
                                      uint32_t blockSize = 4096) {
    const size_t off = blockOffset(blockIndex, blockSize);
    if (img.size() < off + blockSize) img.resize(off + blockSize, 0);
    uint8_t* node = img.data() + off;
    writeNodeHeader(node, 1);
    const uint16_t recStart = 14;
    uint8_t* rec = node + recStart;
    const uint8_t nameUtf16[] = {
        0x00, 'b', 0x00, 'i', 0x00, 'g', 0x00, '.', 0x00, 'b', 0x00, 'i', 0x00, 'n',
    };
    const uint16_t nameBytes = sizeof(nameUtf16);
    const uint16_t keyLen = static_cast<uint16_t>(4 + 2 + nameBytes);
    writeBe16(rec, keyLen);
    writeBe32(rec + 2, 2);
    writeBe16(rec + 6, nameBytes);
    std::memcpy(rec + 8, nameUtf16, nameBytes);
    uint8_t* val = rec + 2 + keyLen;
    writeBe16(val, 2);
    writeBe32(val + 12, fileId);
    writeBe64(val + 92, dataSize);
    writeBe32(val + 92 + 16, dataStart);
    writeBe32(val + 92 + 20, 1);
    writeBe64(val + 172, rsrcSize);
    writeBe32(val + 172 + 16, rsrcStart);
    writeBe32(val + 172 + 20, 1);
    const uint16_t recEnd = static_cast<uint16_t>(recStart + 2 + keyLen + 92 + 80 + 80);
    const size_t offTable = blockSize - 4;
    writeBe16(node + offTable, recStart);
    writeBe16(node + offTable + 2, recEnd);
}

// Live offset table lists only big.bin; gone.dat bytes remain in node free space
// (HFS+ unused catalog slot after delete+compact of the B-tree record count).
void writeCatalogLeafWithUnusedGone(std::vector<uint8_t>& img, uint32_t blockIndex,
                                    uint32_t blockSize = 4096) {
    writeCatalogFileLeaf(img, blockIndex, 100, 12 * blockSize, blockSize);
    const size_t off = blockOffset(blockIndex, blockSize);
    uint8_t* node = img.data() + off;
    const uint16_t liveEnd = readBe16(node + blockSize - 2);
    const uint8_t goneName[] = {
        0x00, 'g', 0x00, 'o', 0x00, 'n', 0x00, 'e', 0x00, '.', 0x00, 'd', 0x00, 'a', 0x00, 't',
    };
    const uint16_t nameBytes = sizeof(goneName);
    const uint16_t keyLen = static_cast<uint16_t>(4 + 2 + nameBytes);
    uint8_t* rec = node + liveEnd;
    writeBe16(rec, keyLen);
    writeBe32(rec + 2, 2);
    writeBe16(rec + 6, nameBytes);
    std::memcpy(rec + 8, goneName, nameBytes);
    uint8_t* val = rec + 2 + keyLen;
    writeBe16(val, 2);
    writeBe32(val + 12, 200);
    writeBe64(val + 92, blockSize);
    writeBe32(val + 92 + 16, 30);
    writeBe32(val + 92 + 20, 1);
}

void writeCatalogEmptyLeafWithUnusedGone(std::vector<uint8_t>& img, uint32_t blockIndex,
                                         uint32_t blockSize = 4096) {
    const size_t off = blockOffset(blockIndex, blockSize);
    if (img.size() < off + blockSize) img.resize(off + blockSize, 0);
    uint8_t* node = img.data() + off;
    writeNodeHeader(node, 0);
    const uint16_t recStart = 14;
    uint8_t* rec = node + recStart;
    const uint8_t goneName[] = {
        0x00, 'g', 0x00, 'o', 0x00, 'n', 0x00, 'e', 0x00, '.', 0x00, 'd', 0x00, 'a', 0x00, 't',
    };
    const uint16_t nameBytes = sizeof(goneName);
    const uint16_t keyLen = static_cast<uint16_t>(4 + 2 + nameBytes);
    writeBe16(rec, keyLen);
    writeBe32(rec + 2, 2);
    writeBe16(rec + 6, nameBytes);
    std::memcpy(rec + 8, goneName, nameBytes);
    uint8_t* val = rec + 2 + keyLen;
    writeBe16(val, 2);
    writeBe32(val + 12, 200);
    writeBe64(val + 92, blockSize);
    writeBe32(val + 92 + 16, 30);
    writeBe32(val + 92 + 20, 1);
    writeBe16(node + blockSize - 2, recStart);
}

void writeCatalogFileLeafNoExtents(std::vector<uint8_t>& img, uint32_t blockIndex, uint32_t fileId,
                                   uint64_t logicalSize, uint32_t blockSize = 4096) {
    const size_t off = blockOffset(blockIndex, blockSize);
    if (img.size() < off + blockSize) img.resize(off + blockSize, 0);
    uint8_t* node = img.data() + off;
    writeNodeHeader(node, 1);
    const uint16_t recStart = 14;
    uint8_t* rec = node + recStart;
    const uint8_t nameUtf16[] = {
        0x00, 'g', 0x00, 'o', 0x00, 'n', 0x00, 'e', 0x00, '.', 0x00, 'd', 0x00, 'a', 0x00, 't',
    };
    const uint16_t nameBytes = sizeof(nameUtf16);
    const uint16_t keyLen = static_cast<uint16_t>(4 + 2 + nameBytes);
    writeBe16(rec, keyLen);
    writeBe32(rec + 2, 2);
    writeBe16(rec + 6, nameBytes);
    std::memcpy(rec + 8, nameUtf16, nameBytes);
    uint8_t* val = rec + 2 + keyLen;
    writeBe16(val, 2);
    writeBe32(val + 12, fileId);
    writeBe64(val + 92, logicalSize);
    const uint16_t recEnd = static_cast<uint16_t>(recStart + 2 + keyLen + kCatalogFileValueLen);
    const size_t offTable = blockSize - 4;
    writeBe16(node + offTable, recStart);
    writeBe16(node + offTable + 2, recEnd);
}

void writeCatalogRootFolderLeaf(std::vector<uint8_t>& img, uint32_t blockIndex,
                                uint32_t blockSize = 4096) {
    const size_t off = blockOffset(blockIndex, blockSize);
    if (img.size() < off + blockSize) img.resize(off + blockSize, 0);
    uint8_t* node = img.data() + off;
    writeNodeHeader(node, 1);
    const uint16_t recStart = 14;
    uint8_t* rec = node + recStart;
    const uint8_t nameUtf16[] = {
        0x00, 'B', 0x00, 'Y', 0x00, 'T', 0x00, 'E', 0x00, 'B', 0x00, 'A', 0x00, 'C', 0x00, 'K',
    };
    const uint16_t nameBytes = sizeof(nameUtf16);
    const uint16_t keyLen = static_cast<uint16_t>(4 + 2 + nameBytes);
    writeBe16(rec, keyLen);
    writeBe32(rec + 2, 1);
    writeBe16(rec + 6, nameBytes);
    std::memcpy(rec + 8, nameUtf16, nameBytes);
    uint8_t* val = rec + 2 + keyLen;
    writeBe16(val, 4);
    writeBe32(val + 12, 2);
    const uint16_t recEnd = static_cast<uint16_t>(recStart + 2 + keyLen + 16);
    const size_t offTable = blockSize - 4;
    writeBe16(node + offTable, recStart);
    writeBe16(node + offTable + 2, recEnd);
}

} // namespace

TEST(ApfsContainer, WalkFindsEmbeddedVolume) {
    std::vector<uint8_t> img(32 * 4096, 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeBe64(img.data() + 40, 4096);
    writeBe64(img.data() + 48, 32);
    std::memcpy(img.data() + 4096 + 32, "APSB", 4);
    std::memcpy(img.data() + 4096 + 72, "Macintosh HD", 12);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    bool sawContainer = false;
    bool sawVolume = false;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_container") sawContainer = true;
        if (fr.source == "apfs_volume" && fr.name == "Macintosh HD") sawVolume = true;
    }, &running);

    EXPECT_TRUE(sawContainer);
    EXPECT_TRUE(sawVolume);
}

TEST(ApfsContainer, BackupNxsbUsedWhenPrimaryWiped) {
    std::vector<uint8_t> img(32 * 4096, 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeBe64(img.data() + 40, 4096);
    writeBe64(img.data() + 48, 32);
    std::memcpy(img.data() + 4096 + 32, "APSB", 4);
    std::memcpy(img.data() + 4096 + 72, "Macintosh HD", 12);
    std::memcpy(img.data() + 31 * 4096, img.data(), 4096);
    std::memset(img.data() + 32, 0, 4);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    bool sawContainer = false;
    bool sawVolume = false;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_container") sawContainer = true;
        if (fr.source == "apfs_volume" && fr.name == "Macintosh HD") sawVolume = true;
    }, &running);
    EXPECT_TRUE(sawContainer) << "APFS backup NXSB at last block must restore container";
    EXPECT_TRUE(sawVolume);
}

TEST(ApfsContainer, UnreadNxsbTailIsSentinelNotMissingVolume) {
    std::vector<uint8_t> img(32 * 4096, 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeBe64(img.data() + 40, 4096);
    writeBe64(img.data() + 48, 32);
    std::memcpy(img.data() + 4096 + 32, "APSB", 4);
    std::memcpy(img.data() + 4096 + 72, "Macintosh HD", 12);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    // Probe reads 512 bytes (sector 0). Walk used a single 4096-byte NXSB read,
    // so a fault in sectors 1–7 dropped the whole container as “not APFS”.
    reader.setMemoryFaultRange(1, 7);

    bool sawVolume = false;
    bool sawUnread = false;
    std::atomic<bool> running{true};
    ASSERT_TRUE(walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_volume" && fr.name == "Macintosh HD") sawVolume = true;
        if (fr.source == kApfsNxsbUnreadSource) sawUnread = true;
    }, &running));

    EXPECT_TRUE(sawVolume) << "unread NXSB tail must not hide a readable APSB at block 1";
    EXPECT_TRUE(sawUnread);
}

TEST(ApfsContainer, UnreadApsbBlockIsSentinelNotEmptyContainer) {
    std::vector<uint8_t> img(32 * 4096, 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeBe64(img.data() + 40, 4096);
    writeBe64(img.data() + 48, 32);
    std::memcpy(img.data() + 4096 + 32, "APSB", 4);
    std::memcpy(img.data() + 4096 + 72, "Macintosh HD", 12);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    // APSB at block 1 = 4096/512 = sector 8, 8 sectors. NXSB at sector 0 stays readable.
    reader.setMemoryFaultRange(8, 8);

    bool sawContainer = false;
    bool sawVolume = false;
    bool sawUnread = false;
    std::atomic<bool> running{true};
    ASSERT_TRUE(walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_container") sawContainer = true;
        if (fr.source == "apfs_volume" && fr.name == "Macintosh HD") sawVolume = true;
        if (fr.source == kApfsBlockUnreadSource) sawUnread = true;
    }, &running));

    EXPECT_TRUE(sawContainer);
    EXPECT_FALSE(sawVolume) << "unread APSB must not parse zeros as a missing Macintosh HD";
    EXPECT_TRUE(sawUnread);
}

TEST(ApfsContainer, UnreadSprayDataBlockIsNotSentinelWhenVolumeFound) {
    std::vector<uint8_t> img(32 * 4096, 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeBe64(img.data() + 40, 4096);
    writeBe64(img.data() + 48, 32);
    std::memcpy(img.data() + 4096 + 32, "APSB", 4);
    std::memcpy(img.data() + 4096 + 72, "Macintosh HD", 12);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    reader.setMemoryFaultRange(10 * 8, 8);

    bool sawVolume = false;
    bool sawUnread = false;
    bool sawCatalogUnread = false;
    std::atomic<bool> running{true};
    ASSERT_TRUE(walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_volume" && fr.name == "Macintosh HD") sawVolume = true;
        if (fr.source == kApfsBlockUnreadSource) sawUnread = true;
        if (fr.source == kApfsCatalogUnreadSource) sawCatalogUnread = true;
    }, &running));
    EXPECT_TRUE(sawVolume);
    EXPECT_FALSE(sawUnread) << "unread non-APSB spray cluster is not a missing volume";
    EXPECT_TRUE(sawCatalogUnread);
}

TEST(HfsCatalog, OverflowExtentsMergedIntoRuns) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs);
    writeExtentOverflowLeaf(img, 5, 100, 40, 4, bs);
    writeCatalogFileLeaf(img, 4, 100, 12 * bs, bs);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) hits.push_back(fr);
    }, &running);

    ASSERT_EQ(hits.size(), 1u);
    EXPECT_EQ(hits[0].name, "big.bin");
    ASSERT_GE(hits[0].runs.size(), 2u);
    bool hasOverflow = false;
    for (const auto& r : hits[0].runs) {
        if (r.startSector == (40 * bs) / 512) hasOverflow = true;
    }
    EXPECT_TRUE(hasOverflow);
}

TEST(HfsCatalog, ResourceForkEmittedAsSibling) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs);
    writeCatalogFileLeafWithResource(img, 4, 100, bs, 12, bs, 20, bs);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) hits.push_back(fr);
    }, &running);

    bool sawData = false;
    bool sawRsrc = false;
    for (const auto& h : hits) {
        if (h.name == "big.bin") {
            sawData = true;
            EXPECT_EQ(h.sizeBytes, bs);
        }
        if (h.name == "big.bin.rsrc") {
            sawRsrc = true;
            EXPECT_EQ(h.sizeBytes, bs);
            ASSERT_FALSE(h.runs.empty());
            EXPECT_EQ(h.runs[0].startSector, (20ull * bs) / 512);
        }
    }
    EXPECT_TRUE(sawData);
    EXPECT_TRUE(sawRsrc) << "HFS+ resource fork must emit as recoverable sibling";
}

TEST(HfsCatalog, ResourceForkOverflowExtentsMergedIntoRuns) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs);
    writeExtentOverflowLeaf(img, 5, 100, 40, 1, bs, 0xFF);

    const size_t off = blockOffset(4, bs);
    if (img.size() < off + bs) img.resize(off + bs, 0);
    uint8_t* node = img.data() + off;
    writeNodeHeader(node, 1);
    const uint16_t recStart = 14;
    uint8_t* rec = node + recStart;
    const uint8_t nameUtf16[] = {
        0x00, 'b', 0x00, 'i', 0x00, 'g', 0x00, '.', 0x00, 'b', 0x00, 'i', 0x00, 'n',
    };
    const uint16_t nameBytes = sizeof(nameUtf16);
    const uint16_t keyLen = static_cast<uint16_t>(4 + 2 + nameBytes);
    writeBe16(rec, keyLen);
    writeBe32(rec + 2, 2);
    writeBe16(rec + 6, nameBytes);
    std::memcpy(rec + 8, nameUtf16, nameBytes);
    uint8_t* val = rec + 2 + keyLen;
    writeBe16(val, 2);
    writeBe32(val + 12, 100);
    writeBe64(val + 92, bs);
    writeBe32(val + 92 + 16, 12);
    writeBe32(val + 92 + 20, 1);
    writeBe64(val + 172, 9ull * bs);
    for (int i = 0; i < 8; ++i) {
        writeBe32(val + 172 + 16 + i * 8, 20 + static_cast<uint32_t>(i));
        writeBe32(val + 172 + 16 + i * 8 + 4, 1);
    }
    const uint16_t recEnd = static_cast<uint16_t>(recStart + 2 + keyLen + 92 + 80 + 80);
    const size_t offTable = bs - 4;
    writeBe16(node + offTable, recStart);
    writeBe16(node + offTable + 2, recEnd);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) hits.push_back(fr);
    }, &running);

    bool sawOverflow = false;
    for (const auto& h : hits) {
        if (h.name != "big.bin.rsrc") continue;
        EXPECT_EQ(h.sizeBytes, 9ull * bs);
        ASSERT_GE(h.runs.size(), 2u);
        for (const auto& r : h.runs) {
            if (r.startSector == (40ull * bs) / 512) sawOverflow = true;
        }
    }
    EXPECT_TRUE(sawOverflow) << "HFS+ resource fork overflow extents (forkType 0xFF) must merge into runs";
}

TEST(HfsCatalog, CatalogDatesSetModifiedAt) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs);
    writeCatalogFileLeaf(img, 4, 100, bs, bs);
    const size_t off = blockOffset(4, bs);
    uint8_t* rec = img.data() + off + 14;
    const uint16_t keyLen = static_cast<uint16_t>((rec[0] << 8) | rec[1]);
    uint8_t* val = rec + 2 + keyLen;
    writeBe32(val + 16, 3660768000u);
    writeBe32(val + 20, 3660768000u);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    int64_t got = 0;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.name == "big.bin") got = fr.modifiedAt;
    }, &running);
    EXPECT_EQ(got, 1577923200) << "HFS+ contentModDate (1904 epoch) must set modifiedAt";
}

TEST(HfsCatalog, RootFolderNameIsVolumeDiscovery) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs);
    writeCatalogRootFolderLeaf(img, 4, bs);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    bool found = false;
    std::atomic<bool> running{true};
    ASSERT_TRUE(scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "hfs_vol_name" && fr.name == "BYTEBACK") found = true;
    }, &running));
    EXPECT_TRUE(found) << "HFS+ root folder (parent CNID 1) is the volume name";
}

TEST(HfsCatalog, UnreadRootNodeIsSentinelNotEmptyCatalog) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs);
    writeCatalogFileLeaf(img, 4, 100, 12 * bs, bs);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    // Catalog root is allocation block 4 → 4*4096/512 = sector 32, 8 sectors.
    reader.setMemoryFaultRange(32, 8);

    std::vector<std::string> names;
    std::vector<std::string> sources;
    std::atomic<bool> running{true};
    ASSERT_TRUE(scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
        if (!fr.source.empty()) sources.push_back(fr.source);
    }, &running));

    bool sawFile = false;
    bool sawUnread = false;
    for (const auto& n : names) {
        if (n == "big.bin") sawFile = true;
    }
    for (const auto& s : sources) {
        if (s == kHfsCatalogUnreadSource) sawUnread = true;
    }
    EXPECT_FALSE(sawFile) << "unread HFS catalog node must not parse zeros as an empty listing of big.bin";
    EXPECT_TRUE(sawUnread);
}

TEST(HfsCatalog, EmptyRunsMarkedDeletedWithLowConfidence) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs);
    writeCatalogFileLeafNoExtents(img, 4, 200, 8192, bs);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord hit{};
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.name == "gone.dat") hit = fr;
    }, &running);

    EXPECT_EQ(hit.name, "gone.dat");
    EXPECT_EQ(hit.status, 0);
    EXPECT_EQ(hit.confidence, 30);
    EXPECT_TRUE(hit.runs.empty());
    EXPECT_GT(hit.sizeBytes, 0u);
}

void writeCatalogTwoFileLeaf(std::vector<uint8_t>& img, uint32_t blockIndex, uint32_t blockSize = 4096) {
    const size_t off = blockOffset(blockIndex, blockSize);
    if (img.size() < off + blockSize) img.resize(off + blockSize, 0);
    uint8_t* node = img.data() + off;
    writeNodeHeader(node, 2);

    auto writeFileRec = [&](uint8_t* rec, const uint8_t* nameUtf16, uint16_t nameBytes, uint32_t fileId) -> uint16_t {
        const uint16_t keyLen = static_cast<uint16_t>(4 + 2 + nameBytes);
        writeBe16(rec, keyLen);
        writeBe32(rec + 2, 2);
        writeBe16(rec + 6, nameBytes);
        std::memcpy(rec + 8, nameUtf16, nameBytes);
        uint8_t* val = rec + 2 + keyLen;
        writeBe16(val, 2);
        writeBe32(val + 12, fileId);
        writeBe64(val + 92, blockSize);
        writeBe32(val + 92 + 16, 20);
        writeBe32(val + 92 + 20, 1);
        return static_cast<uint16_t>(2 + keyLen + kCatalogFileValueLen);
    };

    const uint8_t nameA[] = { 0x00, 'a', 0x00, '.', 0x00, 'b', 0x00, 'i', 0x00, 'n' };
    const uint8_t nameB[] = { 0x00, 'b', 0x00, '.', 0x00, 't', 0x00, 'x', 0x00, 't' };
    const uint16_t recStart0 = 14;
    const uint16_t len0 = writeFileRec(node + recStart0, nameA, sizeof(nameA), 101);
    const uint16_t recStart1 = recStart0 + len0;
    const uint16_t len1 = writeFileRec(node + recStart1, nameB, sizeof(nameB), 102);
    const uint16_t recEnd1 = recStart1 + len1;
    const size_t offTable = blockSize - 6;
    writeBe16(node + offTable, recStart0);
    writeBe16(node + offTable + 2, recStart1);
    writeBe16(node + offTable + 4, recEnd1);
}

TEST(HfsCatalog, EmitsSentinelWhenHittingMaxFiles) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs);
    writeCatalogTwoFileLeaf(img, 4, bs);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) hits.push_back(fr);
    }, &running, 1);

    ASSERT_GE(hits.size(), 2u);
    EXPECT_EQ(hits[0].source, "hfs_catalog");
    bool sawLimit = false;
    for (const auto& h : hits) {
        if (h.source == "hfs_limit") sawLimit = true;
    }
    EXPECT_TRUE(sawLimit);
    EXPECT_EQ(std::count_if(hits.begin(), hits.end(),
                            [](const FileRecord& r) { return r.source == "hfs_catalog"; }), 1);
}

TEST(HfsCatalog, UnlimitedDefaultEmitsBothFiles) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs);
    writeCatalogTwoFileLeaf(img, 4, bs);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) hits.push_back(fr);
    }, &running);

    EXPECT_EQ(std::count_if(hits.begin(), hits.end(),
                            [](const FileRecord& r) { return r.source == "hfs_catalog"; }), 2);
    EXPECT_FALSE(std::any_of(hits.begin(), hits.end(),
                             [](const FileRecord& r) { return r.source == "hfs_limit"; }));
}

TEST(HfsCatalog, UnusedLeafSlotEmitsDeletedFile) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs);
    writeCatalogLeafWithUnusedGone(img, 4, bs);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) hits.push_back(fr);
    }, &running);

    auto gone = std::find_if(hits.begin(), hits.end(), [](const FileRecord& r) {
        return r.name == "gone.dat";
    });
    ASSERT_NE(gone, hits.end()) << "deleted leftover catalog file in leaf free space must emit";
    EXPECT_EQ(gone->source, "hfs_catalog_unused");
    EXPECT_EQ(gone->status, 0);
    EXPECT_GE(gone->confidence, 40);
    EXPECT_LE(gone->confidence, 55);
    EXPECT_FALSE(gone->runs.empty()) << "leftover extents stay recoverable, not discovery-only";
    EXPECT_TRUE(std::any_of(hits.begin(), hits.end(), [](const FileRecord& r) {
        return r.name == "big.bin" && r.source == "hfs_catalog";
    }));
}

TEST(HfsCatalog, JournalCatalogLeafEmitsDeletedFile) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs, 6);
    writeCatalogFileLeaf(img, 4, 100, 12 * bs, bs);
    const uint8_t goneName[] = {
        0x00, 'g', 0x00, 'o', 0x00, 'n', 0x00, 'e', 0x00, '.', 0x00, 'd', 0x00, 'a', 0x00, 't',
    };
    writeHfsJournalCatalogLeaf(img, 6, 7, bs, 200, goneName, sizeof(goneName), 30);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) hits.push_back(fr);
    }, &running);

    auto gone = std::find_if(hits.begin(), hits.end(), [](const FileRecord& r) {
        return r.name == "gone.dat";
    });
    ASSERT_NE(gone, hits.end()) << "committed HFS+ journal catalog leaf must emit";
    EXPECT_EQ(gone->source, "hfs_journal");
    EXPECT_EQ(gone->status, 0);
    EXPECT_GE(gone->confidence, 40);
    EXPECT_LE(gone->confidence, 55);
    EXPECT_FALSE(gone->runs.empty()) << "journal extents stay recoverable, not discovery-only";
    EXPECT_TRUE(std::any_of(hits.begin(), hits.end(), [](const FileRecord& r) {
        return r.name == "big.bin" && r.source == "hfs_catalog";
    }));
}

TEST(HfsCatalog, EmptyJournalDoesNotInventFiles) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs, 6);
    writeCatalogFileLeaf(img, 4, 100, 12 * bs, bs);
    const uint8_t goneName[] = {
        0x00, 'g', 0x00, 'o', 0x00, 'n', 0x00, 'e', 0x00, '.', 0x00, 'd', 0x00, 'a', 0x00, 't',
    };
    writeHfsJournalCatalogLeaf(img, 6, 7, bs, 200, goneName, sizeof(goneName), 30, true);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) hits.push_back(fr);
    }, &running);

    EXPECT_FALSE(std::any_of(hits.begin(), hits.end(), [](const FileRecord& r) {
        return r.source == "hfs_journal" || r.name == "gone.dat";
    }));
    EXPECT_TRUE(std::any_of(hits.begin(), hits.end(), [](const FileRecord& r) {
        return r.name == "big.bin" && r.source == "hfs_catalog";
    }));
}

TEST(HfsCatalog, JournalDoesNotDuplicateLiveFileId) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs, 6);
    writeCatalogFileLeaf(img, 4, 100, 12 * bs, bs);
    const uint8_t liveName[] = {
        0x00, 'b', 0x00, 'i', 0x00, 'g', 0x00, '.', 0x00, 'b', 0x00, 'i', 0x00, 'n',
    };
    writeHfsJournalCatalogLeaf(img, 6, 7, bs, 100, liveName, sizeof(liveName), 10);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) hits.push_back(fr);
    }, &running);

    EXPECT_EQ(std::count_if(hits.begin(), hits.end(), [](const FileRecord& r) {
        return r.name == "big.bin";
    }), 1);
    EXPECT_FALSE(std::any_of(hits.begin(), hits.end(), [](const FileRecord& r) {
        return r.source == "hfs_journal";
    }));
}

TEST(HfsCatalog, JournalLittleEndianCatalogLeafEmitsDeletedFile) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs, 6);
    writeCatalogFileLeaf(img, 4, 100, 12 * bs, bs);
    const uint8_t goneName[] = {
        0x00, 'g', 0x00, 'o', 0x00, 'n', 0x00, 'e', 0x00, '.', 0x00, 'd', 0x00, 'a', 0x00, 't',
    };
    writeHfsJournalCatalogLeaf(img, 6, 7, bs, 200, goneName, sizeof(goneName), 30, false, true);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) hits.push_back(fr);
    }, &running);

    auto gone = std::find_if(hits.begin(), hits.end(), [](const FileRecord& r) {
        return r.name == "gone.dat" && r.source == "hfs_journal";
    });
    ASSERT_NE(gone, hits.end()) << "Intel Mac LE journal catalog leaf must emit";
    EXPECT_FALSE(gone->runs.empty());
}

TEST(HfsCatalog, BadJournalChecksumDoesNotEmit) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs, 6);
    writeCatalogFileLeaf(img, 4, 100, 12 * bs, bs);
    const uint8_t goneName[] = {
        0x00, 'g', 0x00, 'o', 0x00, 'n', 0x00, 'e', 0x00, '.', 0x00, 'd', 0x00, 'a', 0x00, 't',
    };
    writeHfsJournalCatalogLeaf(img, 6, 7, bs, 200, goneName, sizeof(goneName), 30);
    const uint64_t jOff = static_cast<uint64_t>(7) * bs;
    writeBe32(img.data() + jOff + 36, 0xFFFFFFFFu);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) hits.push_back(fr);
    }, &running);

    EXPECT_FALSE(std::any_of(hits.begin(), hits.end(), [](const FileRecord& r) {
        return r.source == "hfs_journal" || r.name == "gone.dat";
    }));
}

TEST(HfsCatalog, JournalWrapAroundCatalogLeafEmitsDeletedFile) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs, 6);
    writeCatalogFileLeaf(img, 4, 100, 12 * bs, bs);
    const uint8_t goneName[] = {
        0x00, 'g', 0x00, 'o', 0x00, 'n', 0x00, 'e', 0x00, '.', 0x00, 'd', 0x00, 'a', 0x00, 't',
    };
    writeHfsJournalWrappedCatalogLeaf(img, 6, 7, bs, 200, goneName, sizeof(goneName), 30);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) hits.push_back(fr);
    }, &running);

    auto gone = std::find_if(hits.begin(), hits.end(), [](const FileRecord& r) {
        return r.name == "gone.dat" && r.source == "hfs_journal";
    });
    ASSERT_NE(gone, hits.end()) << "circular journal wrap must still emit catalog leaf";
}

TEST(HfsCatalog, BackupVolumeHeaderUsedWhenPrimaryWiped) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs);
    writeCatalogFileLeaf(img, 4, 100, 12 * bs, bs);
    std::memcpy(img.data() + img.size() - 1024, img.data() + 1024, 512);
    std::memset(img.data() + 1024, 0, 512);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) hits.push_back(fr);
    }, &running);

    EXPECT_TRUE(std::any_of(hits.begin(), hits.end(), [](const FileRecord& r) {
        return r.name == "big.bin" && r.source == "hfs_catalog";
    })) << "TN1150 backup volume header at volume-end-1024 must recover catalog";
}

TEST(HfsCatalog, EmptyLeafUnusedSlotEmitsDeletedFile) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs);
    writeCatalogEmptyLeafWithUnusedGone(img, 4, bs);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) hits.push_back(fr);
    }, &running);

    auto gone = std::find_if(hits.begin(), hits.end(), [](const FileRecord& r) {
        return r.name == "gone.dat" && r.source == "hfs_catalog_unused";
    });
    ASSERT_NE(gone, hits.end()) << "numRecords=0 leaf must still scan leftover catalog file bytes";
    EXPECT_EQ(gone->status, 0);
    EXPECT_GE(gone->confidence, 40);
    EXPECT_LE(gone->confidence, 55);
}

TEST(HfsCatalog, UnusedSlotSkipsDuplicateLiveFileId) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs);
    writeCatalogFileLeaf(img, 4, 100, 12 * bs, bs);
    const size_t off = blockOffset(4, bs);
    uint8_t* node = img.data() + off;
    const uint16_t liveEnd = readBe16(node + bs - 2);
    std::memcpy(node + liveEnd, node + 14, static_cast<size_t>(liveEnd - 14));

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<FileRecord> hits;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.name == "big.bin") hits.push_back(fr);
    }, &running);

    EXPECT_EQ(hits.size(), 1u);
    EXPECT_EQ(hits[0].source, "hfs_catalog");
}

void writeLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

void writeLe64At(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}

void writeLe16At(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}

static void writeLe32p(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}

// Real APFS catalog leaf: kvloc TOC at +56 (8 B per key {k.off,k.len,
// v.off,v.len}), keys forward from btn_data+table_space.len, values
// backward from node end.
struct ApfsLeaf {
    ApfsLeaf(uint8_t* node, uint32_t bs, uint32_t keyCount)
        : n(node), bs(bs), tableLen(keyCount * 8) {
        writeLe32p(n + 24, 3);        // APFS_OBJECT_TYPE_BTREE_NODE
        n[32] = 2;                    // BTNODE_LEAF (variable kv)
        n[34] = n[35] = 0;            // level 0
        writeLe32p(n + 36, keyCount); // btn_nkeys
        writeLe16At(n + 0x28, 0);                     // table_space.off
        writeLe16At(n + 0x2A, tableLen);              // table_space.len
    }
    void add(const uint8_t* key, uint32_t klen, const uint8_t* val, uint32_t vlen) {
        std::memcpy(n + 56 + tableLen + keyUsed, key, klen);
        valUsed += (vlen + 3) & ~3u;
        std::memcpy(n + bs - valUsed, val, vlen);
        uint8_t* e = n + 56 + nkeys * 8;
        writeLe16At(e + 0, static_cast<uint16_t>(keyUsed));
        writeLe16At(e + 2, static_cast<uint16_t>(klen));
        writeLe16At(e + 4, static_cast<uint16_t>(valUsed));
        writeLe16At(e + 6, static_cast<uint16_t>(vlen));
        keyUsed += (klen + 3) & ~3u;
        ++nkeys;
    }
    uint8_t* n;
    uint32_t bs;
    uint16_t tableLen;
    uint32_t nkeys = 0;
    uint32_t keyUsed = 0;
    uint32_t valUsed = 0;
};

// Real APFS omap leaf: fixed-KV → kvoff TOC (4 B {k,v}); omap_key 16 B
// {oid,xid} forward, omap_val 16 B {flags,size,paddr} backward.
struct ApfsOmapLeaf {
    ApfsOmapLeaf(uint8_t* node, uint32_t bs, uint32_t keyCount)
        : n(node), bs(bs), tableLen(keyCount * 4) {
        writeLe32p(n + 24, 3);
        n[32] = 6;                    // LEAF | FIXED_KV_SIZE
        n[34] = n[35] = 0;
        writeLe32p(n + 36, keyCount);
        writeLe16At(n + 0x28, 0);
        writeLe16At(n + 0x2A, tableLen);
    }
    void add(uint64_t oid, uint64_t paddr) {
        writeLe64At(n + 56 + tableLen + keyUsed, oid);      // ok_oid
        writeLe64At(n + 56 + tableLen + keyUsed + 8, 0);    // ok_xid
        uint8_t* v = n + bs - 16 - valUsed;
        writeLe32p(v, 0);                                   // ov_flags
        writeLe32p(v + 4, bs);                              // ov_size
        writeLe64At(v + 8, paddr);                          // ov_paddr
        uint8_t* e = n + 56 + nkeys * 4;
        writeLe16At(e + 0, static_cast<uint16_t>(keyUsed));
        writeLe16At(e + 2, static_cast<uint16_t>(valUsed + 16));
        keyUsed += 16;
        valUsed += 16;
        ++nkeys;
    }
    uint8_t* n;
    uint32_t bs;
    uint16_t tableLen;
    uint32_t nkeys = 0;
    uint32_t keyUsed = 0;
    uint32_t valUsed = 0;
};

// dir_rec hashed key: j_key (DIR_REC<<60 | parentOid) + name_len_and_hash
// u32 (len low 10 bits) + name.
static void apfsDirRecKey(uint8_t* key, uint64_t parentOid, const char* name, uint32_t nameLen) {
    writeLe64At(key, (9ull << 60) | parentOid);
    writeLe32p(key + 8, nameLen);
    std::memcpy(key + 12, name, nameLen);
}

TEST(ApfsContainer, CatalogEmitsHashedDirRec) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(8 * bs, 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, 8);

    uint8_t* node = img.data() + 2 * bs;
    ApfsLeaf leaf(node, bs, 1);
    uint8_t key[24]{};
    apfsDirRecKey(key, 2, "note.txt\0", 9); // 8 chars + NUL
    uint8_t val[24]{};
    writeLe64At(val, 7); // apfs_drec_val.file_id
    leaf.add(key, 21, val, 18);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    bool sawFile = false;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_file" && fr.name == "note.txt") sawFile = true;
    }, &running);
    EXPECT_TRUE(sawFile);
}

TEST(ApfsContainer, InodeModTimeSetsModifiedAt) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(8 * bs, 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, 8);

    uint8_t* node = img.data() + 2 * bs;
    ApfsLeaf leaf(node, bs, 2);
    uint8_t key[24]{};
    apfsDirRecKey(key, 2, "note.txt\0", 9);
    uint8_t val[96]{};
    writeLe64At(val, 7);
    leaf.add(key, 21, val, 18);
    uint8_t inoKey[8]{};
    writeLe64At(inoKey, (3ull << 60) | 7ull);
    uint8_t inoVal[96]{};
    writeLe64At(inoVal + 24, 1577923200ull * 1000000000ull); // apfs_inode_val.mod_time
    leaf.add(inoKey, 8, inoVal, 96);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    int64_t got = 0;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_file" && fr.name == "note.txt") got = fr.modifiedAt;
    }, &running);
    EXPECT_EQ(got, 1577923200) << "APFS j_inode_val mod_time ns must fill modifiedAt seconds";
}

TEST(ApfsContainer, InodeCreateTimeSetsCreatedAt) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(8 * bs, 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, 8);

    uint8_t* node = img.data() + 2 * bs;
    ApfsLeaf leaf(node, bs, 2);
    uint8_t key[24]{};
    apfsDirRecKey(key, 2, "note.txt\0", 9);
    uint8_t val[96]{};
    writeLe64At(val, 7);
    leaf.add(key, 21, val, 18);
    uint8_t inoKey[8]{};
    writeLe64At(inoKey, (3ull << 60) | 7ull);
    uint8_t inoVal[96]{};
    writeLe64At(inoVal + 16, 1577923200ull * 1000000000ull); // apfs_inode_val.create_time
    leaf.add(inoKey, 8, inoVal, 96);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    int64_t got = 0;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_file" && fr.name == "note.txt") got = fr.createdAt;
    }, &running);
    EXPECT_EQ(got, 1577923200) << "APFS j_inode_val create_time ns must fill createdAt seconds";
}

TEST(ApfsContainer, DirRecWithExtentAttachesRuns) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(8 * bs, 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, 8);

    uint8_t* node = img.data() + 2 * bs;
    ApfsLeaf leaf(node, bs, 2);
    uint8_t key[24]{};
    apfsDirRecKey(key, 2, "data.bin\0", 9);
    uint8_t val[24]{};
    writeLe64At(val, 42); // drec_val.file_id
    leaf.add(key, 21, val, 18);
    uint8_t extKey[16]{};
    writeLe64At(extKey, (8ull << 60) | 42ull); // FILE_EXTENT, inode 42
    writeLe64At(extKey + 8, 0);                // logical_addr
    uint8_t extVal[24]{};
    writeLe64At(extVal, 8192);                 // len_and_flags
    writeLe64At(extVal + 8, 4);                // phys_block_num
    leaf.add(extKey, 16, extVal, 24);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    FileRecord hit;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_file" && fr.name == "data.bin") hit = fr;
    }, &running);
    EXPECT_EQ(hit.source, "apfs_file");
    ASSERT_EQ(hit.runs.size(), 1u);
    EXPECT_EQ(hit.runs[0].startSector, (4ull * bs) / 512);
    EXPECT_GE(hit.confidence, 80);
}

TEST(ApfsContainer, FileExtentEmitsRecoverableRuns) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(8 * bs, 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, 8);

    uint8_t* node = img.data() + 2 * bs;
    ApfsLeaf leaf(node, bs, 1);
    uint8_t extKey[16]{};
    writeLe64At(extKey, (8ull << 60) | 1ull);
    writeLe64At(extKey + 8, 0);
    uint8_t extVal[24]{};
    writeLe64At(extVal, 4096);
    writeLe64At(extVal + 8, 3);
    leaf.add(extKey, 16, extVal, 24);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    FileRecord extent;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_extent") extent = fr;
    }, &running);
    EXPECT_EQ(extent.source, "apfs_extent");
    ASSERT_EQ(extent.runs.size(), 1u);
    EXPECT_EQ(extent.runs[0].startSector, (3ull * bs) / 512);
}

TEST(ApfsContainer, OmapFollowsPaddrPast256Probe) {
    const uint32_t bs = 4096;
    const uint64_t blocks = 320;
    std::vector<uint8_t> img(static_cast<size_t>(blocks * bs), 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, blocks);
    writeLe64At(img.data() + 0xA0, 5);

    uint8_t* omap = img.data() + 5 * bs;
    writeLe64At(omap + 48, 6); // om_tree_oid -> root paddr (physical omap)

    uint8_t* tree = img.data() + 6 * bs;
    ApfsOmapLeaf omapLeaf(tree, bs, 1);
    omapLeaf.add(100, 300); // catalog node oid 100 -> paddr 300

    uint8_t* node = img.data() + 300 * bs;
    ApfsLeaf leaf(node, bs, 1);
    uint8_t key[24]{};
    apfsDirRecKey(key, 2, "far.txt\0", 8);
    uint8_t val[24]{};
    writeLe64At(val, 7);
    leaf.add(key, 20, val, 18);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    bool sawFile = false;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_file" && fr.name == "far.txt") sawFile = true;
    }, &running);
    EXPECT_TRUE(sawFile);
}

TEST(HfsCatalog, OffsetTableFitsRejectsUnderflow) {
    EXPECT_TRUE(hfsOffsetTableFits(4096, 1));
    EXPECT_TRUE(hfsOffsetTableFits(14, 0));
    EXPECT_FALSE(hfsOffsetTableFits(13, 0));
    EXPECT_FALSE(hfsOffsetTableFits(4096, 65535));
    EXPECT_FALSE(hfsOffsetTableFits(16, 8));
}

// Regression: folder records (recType 4) were skipped entirely, so files
// key'd under a folder resolved their path against "/" instead of the folder.
TEST(HfsCatalog, FolderRecordBuildsNestedFilePath) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 5, bs);

    const size_t off = blockOffset(4, bs);
    uint8_t* node = img.data() + off;
    writeNodeHeader(node, 2);
    const uint16_t recStart0 = 14;

    // Folder record: key parent=2 (root), name "Sub"; value fileID = 20.
    const uint8_t dirName[] = { 0x00, 'S', 0x00, 'u', 0x00, 'b' };
    const uint16_t dirKeyLen = static_cast<uint16_t>(4 + 2 + sizeof(dirName));
    uint8_t* rec0 = node + recStart0;
    writeBe16(rec0, dirKeyLen);
    writeBe32(rec0 + 2, 2);
    writeBe16(rec0 + 6, static_cast<uint16_t>(sizeof(dirName)));
    std::memcpy(rec0 + 8, dirName, sizeof(dirName));
    uint8_t* val0 = rec0 + 2 + dirKeyLen;
    writeBe16(val0, 4); // folder record
    writeBe32(val0 + 12, 20);
    const uint16_t len0 = static_cast<uint16_t>(2 + dirKeyLen + 16);

    // File record: key parent=20, name "nested.txt"; fork extent 30..30.
    const uint8_t fileName[] = {
        0x00, 'n', 0x00, 'e', 0x00, 's', 0x00, 't', 0x00, 'e', 0x00, 'd',
        0x00, '.', 0x00, 't', 0x00, 'x', 0x00, 't',
    };
    const uint16_t fileKeyLen = static_cast<uint16_t>(4 + 2 + sizeof(fileName));
    const uint16_t recStart1 = static_cast<uint16_t>(recStart0 + len0);
    uint8_t* rec1 = node + recStart1;
    writeBe16(rec1, fileKeyLen);
    writeBe32(rec1 + 2, 20);
    writeBe16(rec1 + 6, static_cast<uint16_t>(sizeof(fileName)));
    std::memcpy(rec1 + 8, fileName, sizeof(fileName));
    uint8_t* val1 = rec1 + 2 + fileKeyLen;
    writeBe16(val1, 2); // file record
    writeBe32(val1 + 12, 21);
    writeBe64(val1 + 92, 16);
    writeBe32(val1 + 92 + 16, 30);
    writeBe32(val1 + 92 + 16 + 4, 1);
    const uint16_t len1 = static_cast<uint16_t>(2 + fileKeyLen + kCatalogFileValueLen);
    const uint16_t recEnd1 = static_cast<uint16_t>(recStart1 + len1);

    const size_t offTable = bs - 6;
    writeBe16(node + offTable, recStart0);
    writeBe16(node + offTable + 2, recStart1);
    writeBe16(node + offTable + 4, recEnd1);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::string path;
    std::atomic<bool> running{true};
    scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.name == "nested.txt") path = fr.path;
    }, &running);
    EXPECT_EQ(path, "/Sub/nested.txt");
}

// Regression: NXSB block count and omap oid must be read from their spec
// offsets (nx_max_file_system_blocks @48, nx_omap_oid @64), not the legacy
// probe offsets.
TEST(ApfsContainer, SpecOffsetsResolveOmapAndVolumes) {
    const uint32_t bs = 4096;
    const uint64_t blocks = 320;
    std::vector<uint8_t> img(static_cast<size_t>(blocks * bs), 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);       // nx_blocksize (valid, no legacy fallback)
    writeLe64At(img.data() + 48, blocks); // nx_max_file_system_blocks (spec)
    writeLe64At(img.data() + 0x40, 5);    // nx_omap_oid (spec)

    uint8_t* omap = img.data() + 5 * bs;
    writeLe64At(omap + 48, 6); // om_tree_oid

    uint8_t* tree = img.data() + 6 * bs;
    ApfsOmapLeaf omapLeaf(tree, bs, 1);
    omapLeaf.add(100, 300); // leaf paddr past the 256-block probe

    uint8_t* node = img.data() + 300 * bs;
    ApfsLeaf leaf(node, bs, 1);
    uint8_t key[24]{};
    apfsDirRecKey(key, 2, "far.txt\0", 8);
    uint8_t val[24]{};
    writeLe64At(val, 7);
    leaf.add(key, 20, val, 18);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    bool sawFile = false;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_file" && fr.name == "far.txt") sawFile = true;
    }, &running);
    EXPECT_TRUE(sawFile);
}

TEST(HFSParser, UnreadSiblingSectorDoesNotHideVolumeHeader) {
    std::vector<uint8_t> img(64 * 1024, 0);
    writeHfsVolumeHeader(img, 4, 3);
    std::memset(img.data() + 1024 + 272, 0, 80); // empty catalog fork → linear fallback
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    reader.setMemoryFaultRange(0, 1); // blinds a 4 MiB linear chunk; VH lives at sector 2
    HFSParser hfs;
    bool sawVh = false;
    bool sawUnread = false;
    std::atomic<bool> running{true};
    hfs.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.source == "hfs_vh") sawVh = true;
        if (fr.source == "hfs_linear_unread") sawUnread = true;
    }, &running, 0, 0);
    EXPECT_TRUE(sawVh) << "one unread sector must not hide a readable HFS volume header in the same 4 MiB window";
    EXPECT_TRUE(sawUnread);
}

TEST(HFSParser, UnreadLinearChunkIsSentinelNotEmptyVolume) {
    std::vector<uint8_t> img(64 * 1024, 0);
    writeHfsVolumeHeader(img, 4, 3);
    std::memset(img.data() + 1024 + 272, 0, 80);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    reader.setMemoryFaultRange(2, 1); // VH sector unread
    HFSParser hfs;
    bool sawVh = false;
    bool sawUnread = false;
    std::atomic<bool> running{true};
    hfs.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.source == "hfs_vh") sawVh = true;
        if (fr.source == "hfs_linear_unread") sawUnread = true;
    }, &running, 0, 0);
    EXPECT_FALSE(sawVh) << "unread VH must not parse as a volume";
    EXPECT_TRUE(sawUnread) << "empty HFS linear scan after unread I/O is not “no HFS”";
}

TEST(APFSParser, UnreadSiblingSectorDoesNotHideNxsb) {
    std::vector<uint8_t> img(32 * 1024, 0);
    std::memcpy(img.data() + 8192 + 32, "NXSB", 4); // after walk's 4096 prefix so linear runs
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    reader.setMemoryFaultRange(8, 1); // in the 4 MiB linear window; NXSB at sector 16
    APFSParser apfs;
    bool sawNxsb = false;
    bool sawUnread = false;
    std::atomic<bool> running{true};
    apfs.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.source == "apfs_nxsb") sawNxsb = true;
        if (fr.source == "apfs_linear_unread") sawUnread = true;
    }, &running, 0, 0);
    EXPECT_TRUE(sawNxsb) << "one unread sector must not hide a readable NXSB in the same 4 MiB window";
    EXPECT_TRUE(sawUnread);
}

TEST(ApfsContainer, CheckpointOmapEmitsDeletedFile) {
    const uint32_t bs = 4096;
    const uint64_t blocks = 320;
    std::vector<uint8_t> img(static_cast<size_t>(blocks * bs), 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, blocks);
    writeLe32(img.data() + 0x68, 1);     // nx_xp_desc_blocks
    writeLe64At(img.data() + 0x70, 8);   // nx_xp_desc_base
    writeLe64At(img.data() + 0xA0, 5);   // live nx_omap_oid

    uint8_t* liveOmap = img.data() + 5 * bs;
    writeLe64At(liveOmap + 48, 6);
    uint8_t* liveTree = img.data() + 6 * bs;
    ApfsOmapLeaf liveOmapLeaf(liveTree, bs, 1);
    liveOmapLeaf.add(100, 300);

    uint8_t* liveNode = img.data() + 300 * bs;
    ApfsLeaf liveLeaf(liveNode, bs, 1);
    uint8_t liveKey[24]{};
    apfsDirRecKey(liveKey, 2, "live.txt\0", 9);
    uint8_t liveVal[24]{};
    writeLe64At(liveVal, 7);
    liveLeaf.add(liveKey, 21, liveVal, 18);

    uint8_t* xp = img.data() + 8 * bs;
    std::memcpy(xp + 32, "NXSB", 4);
    writeLe32(xp + 36, bs);
    writeLe64At(xp + 40, blocks);
    writeLe64At(xp + 0xA0, 9);

    uint8_t* staleOmap = img.data() + 9 * bs;
    writeLe64At(staleOmap + 48, 11);
    uint8_t* staleTree = img.data() + 11 * bs;
    ApfsOmapLeaf staleOmapLeaf(staleTree, bs, 1);
    staleOmapLeaf.add(200, 301);

    uint8_t* staleNode = img.data() + 301 * bs;
    ApfsLeaf staleLeaf(staleNode, bs, 1);
    uint8_t staleKey[24]{};
    apfsDirRecKey(staleKey, 2, "gone.dat\0", 9);
    uint8_t staleVal[24]{};
    writeLe64At(staleVal, 8);
    staleLeaf.add(staleKey, 21, staleVal, 18);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    FileRecord gone{};
    bool sawLive = false;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.name == "live.txt") sawLive = true;
        if (fr.name == "gone.dat") gone = fr;
    }, &running);
    EXPECT_TRUE(sawLive);
    ASSERT_EQ(gone.name, "gone.dat") << "checkpoint omap catalog leftover must emit";
    EXPECT_EQ(gone.source, "apfs_omap_deleted");
    EXPECT_EQ(gone.status, 0);
    EXPECT_GE(gone.confidence, 40);
    EXPECT_LE(gone.confidence, 55);
}


// Snapshot walk: the live volume carries apfs_snap_meta_tree_oid -> tree with
// one SNAP_METADATA entry naming a snapshotted APSB copy; that copy's root
// tree is the file system at snapshot time and must emit with snapshot
// provenance, never as live files.
TEST(ApfsContainer, SnapshotTreeEmitsSnapshotProvenance) {
    const uint32_t bs = 4096;
    const uint64_t blocks = 320;
    std::vector<uint8_t> img(static_cast<size_t>(blocks * bs), 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, blocks);

    // block 1: live APSB — omap @0x80 = 2 (physical), root tree @0x88 = oid 16,
    // snap meta tree @0x98 = oid 20, volume uuid @240.
    uint8_t* apsb = img.data() + 1 * bs;
    std::memcpy(apsb + 32, "APSB", 4);
    writeLe64At(apsb + 0x80, 2);
    writeLe64At(apsb + 0x88, 16);
    writeLe64At(apsb + 0x98, 20);
    for (int i = 0; i < 16; ++i) apsb[240 + i] = static_cast<uint8_t>(0x50 + i);
    std::memcpy(apsb + 0x240, "TestVol", 8);

    // block 2: volume omap leaf (fixed-kv). oid 16 -> 4 (live catalog),
    // oid 20 -> 5 (snap meta tree), oid 30 -> 6 (snapshot catalog).
    uint8_t* om = img.data() + 2 * bs;
    ApfsOmapLeaf omapLeaf(om, bs, 3);
    omapLeaf.add(16, 4);
    omapLeaf.add(20, 5);
    omapLeaf.add(30, 300);

    // block 4: live catalog — live.txt only.
    uint8_t* liveNode = img.data() + 4 * bs;
    ApfsLeaf liveLeaf(liveNode, bs, 1);
    uint8_t liveKey[24]{};
    apfsDirRecKey(liveKey, 2, "live.txt\0", 9);
    uint8_t liveVal[24]{};
    writeLe64At(liveVal, 100);
    liveLeaf.add(liveKey, 21, liveVal, 18);

    // block 5: snapshot metadata tree leaf — one SNAP_METADATA entry.
    {
        uint8_t* snNode = img.data() + 5 * bs;
        ApfsLeaf snLeaf(snNode, bs, 1);
        uint8_t skey[8]{};
        writeLe64At(skey, (1ull << 60) | 40ull); // SNAP_METADATA, oid 40
        uint8_t sval[80]{};
        writeLe64At(sval + 8, 10);   // snapshotted volume superblock at block 10
        writeLe64At(sval + 16, 1700000000ull * 1000000000ull); // creation time ns
        const char* snapName = "snap1";
        writeLe16At(sval + 48, 6);   // name_len incl. NUL
        std::memcpy(sval + 50, snapName, 6);
        snLeaf.add(skey, 8, sval, 56);
    }

    // block 10: snapshotted APSB copy — same volume uuid, root tree oid 30.
    uint8_t* snapApsb = img.data() + 10 * bs;
    std::memcpy(snapApsb + 32, "APSB", 4);
    writeLe64At(snapApsb + 0x80, 2);
    writeLe64At(snapApsb + 0x88, 30);
    writeLe64At(snapApsb + 0x98, 20);
    for (int i = 0; i < 16; ++i) snapApsb[240 + i] = static_cast<uint8_t>(0x50 + i);

    // block 300: snapshot catalog — deleted.txt with extent at block 301.
    // (past the 256-block spray, which collects leaves without provenance)
    uint8_t* snCat = img.data() + 300 * bs;
    ApfsLeaf snCatLeaf(snCat, bs, 2);
    uint8_t dkey[24]{};
    apfsDirRecKey(dkey, 2, "deleted.txt\0", 12);
    uint8_t dval[24]{};
    writeLe64At(dval, 101);
    snCatLeaf.add(dkey, 24, dval, 18);
    uint8_t ekey[16]{};
    writeLe64At(ekey, (8ull << 60) | 101ull);
    writeLe64At(ekey + 8, 0);
    uint8_t eval[24]{};
    writeLe64At(eval, 4096);
    writeLe64At(eval + 8, 301);
    snCatLeaf.add(ekey, 16, eval, 24);

    // block 301: payload.
    const char* payload = "snapshot-payload-bytes!";
    std::memcpy(img.data() + 301 * bs, payload, 24);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    std::vector<FileRecord> recs;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) { recs.push_back(fr); }, &running);

    bool sawSnapEntry = false;
    bool sawLive = false;
    FileRecord deleted{};
    for (const auto& fr : recs) {
        if (fr.source == "apfs_snapshot_entry" && fr.name.find("snap1") != std::string::npos)
            sawSnapEntry = true;
        if (fr.name == "live.txt" && fr.source == "apfs_file") sawLive = true;
        if (fr.name == "deleted.txt") deleted = fr;
    }
    EXPECT_TRUE(sawSnapEntry) << "snapshot enumeration record must emit";
    EXPECT_TRUE(sawLive);
    ASSERT_EQ(deleted.name, "deleted.txt") << "snapshot-only file must emit";
    EXPECT_EQ(deleted.source, "apfs_snapshot");
    EXPECT_FALSE(byteback::isDiscoverySourceName(deleted.source))
        << "snapshot files must stay recoverable";
    ASSERT_FALSE(deleted.runs.empty());
    EXPECT_EQ(deleted.runs[0].startSector, (301ull * bs) / 512);
}

TEST(ApfsContainer, SnapshotApsbCopyIsNotALiveVolume) {
    // Same fixture shape: without uuid dedup the spray would treat the
    // snapshotted APSB copy as a second live volume and emit deleted.txt
    // with live provenance.
    const uint32_t bs = 4096;
    const uint64_t blocks = 64;
    std::vector<uint8_t> img(static_cast<size_t>(blocks * bs), 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, blocks);

    uint8_t* apsb = img.data() + 1 * bs;
    std::memcpy(apsb + 32, "APSB", 4);
    writeLe64At(apsb + 0x80, 2);
    writeLe64At(apsb + 0x88, 16);
    for (int i = 0; i < 16; ++i) apsb[240 + i] = static_cast<uint8_t>(0x50 + i);
    std::memcpy(apsb + 0x240, "TestVol", 8);

    uint8_t* om = img.data() + 2 * bs;
    ApfsOmapLeaf omapLeaf(om, bs, 1);
    omapLeaf.add(16, 4);

    uint8_t* liveNode = img.data() + 4 * bs;
    ApfsLeaf liveLeaf(liveNode, bs, 1);
    uint8_t liveKey[24]{};
    apfsDirRecKey(liveKey, 2, "live.txt\0", 9);
    uint8_t liveVal[24]{};
    writeLe64At(liveVal, 100);
    liveLeaf.add(liveKey, 21, liveVal, 18);

    // Snapshot copy of the same volume's superblock at block 10: it must be
    // deduplicated away even when no snapshot tree references it here.
    uint8_t* snapApsb = img.data() + 10 * bs;
    std::memcpy(snapApsb + 32, "APSB", 4);
    writeLe64At(snapApsb + 0x80, 2);
    writeLe64At(snapApsb + 0x88, 16);
    for (int i = 0; i < 16; ++i) snapApsb[240 + i] = static_cast<uint8_t>(0x50 + i);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    int volumeCount = 0;
    int liveCount = 0;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_volume") ++volumeCount;
        if (fr.name == "live.txt") ++liveCount;
    }, &running);
    EXPECT_EQ(volumeCount, 1) << "snapshot superblock copy must not surface as a volume";
    EXPECT_EQ(liveCount, 1) << "the shared catalog must emit exactly once";
}

// Same filename under two different parents must emit both records with
// distinct real paths — dir_rec keys carry the parent oid, values the
// child's inode id.
TEST(ApfsContainer, SameNameDifferentParentKeepsBothPaths) {
    const uint32_t bs = 4096;
    std::vector<uint8_t> img(8 * bs, 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, 8);

    uint8_t* node = img.data() + 2 * bs;
    ApfsLeaf leaf(node, bs, 3);
    // dir inode 20 named "Sub", parented at root dir oid 2.
    uint8_t dirKey[24]{};
    apfsDirRecKey(dirKey, 2, "Sub\0", 4);
    uint8_t dirVal[24]{};
    writeLe64At(dirVal, 20);
    leaf.add(dirKey, 16, dirVal, 18);
    // "dup.txt" at root (parent 2) -> inode 10.
    uint8_t k1[24]{};
    apfsDirRecKey(k1, 2, "dup.txt\0", 8);
    uint8_t v1[24]{};
    writeLe64At(v1, 10);
    leaf.add(k1, 20, v1, 18);
    // "dup.txt" inside Sub (parent 20) -> inode 11.
    uint8_t k2[24]{};
    apfsDirRecKey(k2, 20, "dup.txt\0", 8);
    uint8_t v2[24]{};
    writeLe64At(v2, 11);
    leaf.add(k2, 20, v2, 18);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    std::unordered_set<std::string> paths;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_file" && fr.name == "dup.txt") paths.insert(fr.path);
    }, &running);
    const size_t rootCnt = paths.count("/dup.txt");
    const size_t subCnt = paths.count("/Sub/dup.txt");
    EXPECT_EQ(rootCnt, 1u);
    EXPECT_EQ(subCnt, 1u);
}

// ---- Wave 3 Track D regression tests ---------------------------------------

TEST(ApfsContainer, FileVault2ApsbResolvedViaNxOmapPast256) {
    apfsfv2::EncContainer c = apfsfv2::buildEncryptedContainer();
    constexpr uint32_t bs = 4096;
    constexpr uint64_t totalBlocks = 320;
    c.img.resize(static_cast<size_t>(totalBlocks * bs), 0);
    // Update NXSB block count and move APSB from block 1 -> block 300 (past 256 probe).
    writeLe64At(c.img.data() + 40, totalBlocks);
    std::memcpy(c.img.data() + 300 * bs, c.img.data() + 1 * bs, bs);
    std::memset(c.img.data() + 1 * bs, 0, bs);
    // Container OMAP at block 20 -> omap leaf at block 21 mapping virtual fs_oid 500 -> paddr 300.
    writeLe64At(c.img.data() + 0xA0, 20);
    writeLe64At(c.img.data() + 184, 500);
    writeLe64At(c.img.data() + 20 * bs + 48, 21);
    ApfsOmapLeaf omapLeaf(c.img.data() + 21 * bs, bs, 1);
    omapLeaf.add(500, 300);

    DiskReader reader;
    reader.attachMemoryVolume(c.img);

    uint8_t vekOut[32]{};
    std::string err;
    ASSERT_TRUE(unlockApfsContainerWithPassword(reader, 0, c.password.c_str(), vekOut, &err)) << err;
    EXPECT_EQ(std::memcmp(vekOut, c.vek, 32), 0);

    uint8_t wrongVek[32]{};
    std::string wrongErr;
    EXPECT_FALSE(unlockApfsContainerWithPassword(reader, 0, "not-the-pass", wrongVek, &wrongErr));
    EXPECT_EQ(wrongErr.find("Secure Enclave"), std::string::npos);
}

TEST(ApfsContainer, CryptoSwIdWithoutIsTweakComputesPhysicalTweak) {
    constexpr uint32_t bs = 4096;
    std::vector<uint8_t> img(16 * bs, 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, 16);

    uint8_t* node = img.data() + 2 * bs;
    ApfsLeaf leaf(node, bs, 3);
    uint8_t dkey[24]{};
    apfsDirRecKey(dkey, 2, "enc.bin\0", 8);
    uint8_t dval[24]{};
    writeLe64At(dval, 42);
    leaf.add(dkey, 20, dval, 18);

    // Extent 0: crypto_id=4 (CRYPTO_SW_ID), flags=0x00 -> physical tweak = (10 * 4096) / 512 = 80
    uint8_t ek0[16]{};
    writeLe64At(ek0, (8ull << 60) | 42ull);
    writeLe64At(ek0 + 8, 0);
    uint8_t ev0[24]{};
    writeLe64At(ev0 + 0, bs);
    writeLe64At(ev0 + 8, 10);
    writeLe64At(ev0 + 16, 4);
    leaf.add(ek0, 16, ev0, 24);

    // Extent 1: crypto_id=4, flags=0x01 (FEXT_CRYPTO_ID_IS_TWEAK) -> literal tweak = 4
    uint8_t ek1[16]{};
    writeLe64At(ek1, (8ull << 60) | 42ull);
    writeLe64At(ek1 + 8, bs);
    uint8_t ev1[24]{};
    writeLe64At(ev1 + 0, (1ull << 56) | bs);
    writeLe64At(ev1 + 8, 12);
    writeLe64At(ev1 + 16, 4);
    leaf.add(ek1, 16, ev1, 24);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    FileRecord hit{};
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_file" && fr.name == "enc.bin") hit = fr;
    }, &running);
    ASSERT_EQ(hit.runs.size(), 2u);
    EXPECT_EQ(hit.runs[0].apfsCryptoId, (10ull * bs) / 512u);
    EXPECT_EQ(hit.runs[1].apfsCryptoId, 4ull);
}

TEST(ApfsContainer, AppleT2SepHardwareEncryptionReturnsClearDiagnostic) {
    constexpr uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    uint8_t cUuid[16]{}, vUuid[16]{};
    for (int i = 0; i < 16; ++i) {
        cUuid[i] = static_cast<uint8_t>(0xD0 + i);
        vUuid[i] = static_cast<uint8_t>(0xE0 + i);
    }
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, 64);
    std::memcpy(img.data() + 72, cUuid, 16);
    writeLe64At(img.data() + 184, 1);
    writeLe64At(img.data() + 1296, 50); // nx_keylocker base
    writeLe64At(img.data() + 1304, 1);  // nx_keylocker blocks

    uint8_t* apsb = img.data() + 1 * bs;
    std::memcpy(apsb + 32, "APSB", 4);
    writeLe64At(apsb + 0x80, 2);
    writeLe64At(apsb + 0x88, 16);
    std::memcpy(apsb + 240, vUuid, 16);
    writeLe64At(apsb + 264, 0x8); // APFS_FS_ONEKEY
    std::memcpy(apsb + 0x240, "Macintosh HD - Data", 19);

    // Container keybag containing Apple T2/Silicon SEP tag 0x05 (KB_TAG_WRAPPING_M_KEY)
    // and tag 0x01 without any PBKDF2 software unlock record.
    std::vector<uint8_t> hwPayload(32, 0xA5);
    auto kb = apfsfv2::buildKeybag('s', {
        {0x0005u, {vUuid, hwPayload}},
        {0x0001u, {cUuid, hwPayload}},
    }, bs);
    apfs::encryptKeybagBlocks(kb.data(), kb.size(), 50, bs, cUuid);
    std::memcpy(img.data() + 50 * bs, kb.data(), bs);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    uint8_t vek[32]{};
    std::string err;
    EXPECT_FALSE(unlockApfsContainerWithPassword(reader, 0, "any-password", vek, &err));
    const std::string expected = "APFS volume uses Apple T2/Silicon hardware Secure Enclave encryption";
    EXPECT_EQ(err, expected);
    EXPECT_EQ(lastApfsUnlockError(), expected);

    std::string lockedName;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_filevault_locked") lockedName = fr.name;
    }, &running);
    EXPECT_EQ(lockedName, expected);
}

TEST(ApfsContainer, DecmpfsInlineAndResourceForkZlibAndLzvnDecompress) {
    constexpr uint32_t bs = 4096;
    std::vector<uint8_t> img(16 * bs, 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, 16);

    auto makeXattrKey = [](uint64_t oid, const std::string& name) {
        std::vector<uint8_t> k(10 + name.size() + 1, 0);
        writeLe64At(k.data(), (4ull << 60) | oid);
        writeLe16At(k.data() + 8, static_cast<uint16_t>(name.size() + 1));
        std::memcpy(k.data() + 10, name.data(), name.size());
        return k;
    };
    auto makeEmbeddedXattrVal = [](const std::vector<uint8_t>& payload) {
        std::vector<uint8_t> v(4 + payload.size(), 0);
        writeLe16At(v.data(), 0x0002u); // XATTR_DATA_EMBEDDED
        writeLe16At(v.data() + 2, static_cast<uint16_t>(payload.size()));
        std::memcpy(v.data() + 4, payload.data(), payload.size());
        return v;
    };
    auto makeStreamXattrVal = [](uint64_t objId, uint64_t streamSize) {
        std::vector<uint8_t> v(4 + 48, 0);
        writeLe16At(v.data(), 0x0001u); // XATTR_DATA_STREAM
        writeLe16At(v.data() + 2, 48);
        writeLe64At(v.data() + 4, objId);
        writeLe64At(v.data() + 12, streamSize);
        return v;
    };
    auto makeDecmpfsHdr = [](uint32_t type, uint64_t uncompSize) {
        std::vector<uint8_t> h(16, 0);
        writeLe32(h.data() + 0, 0x636D7066u); // "fpmc"
        writeLe32(h.data() + 4, type);
        writeLe64At(h.data() + 8, uncompSize);
        return h;
    };
    auto zlibCompress = [](const std::string& s) {
        uLongf dstLen = compressBound(static_cast<uLong>(s.size()));
        std::vector<uint8_t> out(dstLen);
        int rc = compress2(out.data(), &dstLen,
                           reinterpret_cast<const Bytef*>(s.data()),
                           static_cast<uLong>(s.size()), Z_BEST_COMPRESSION);
        EXPECT_EQ(rc, Z_OK);
        out.resize(dstLen);
        return out;
    };

    const std::string zInlineText = "Hello APFS decmpfs inline zlib transparent compression!";
    auto zInlineAttr = makeDecmpfsHdr(3, zInlineText.size());
    {
        auto z = zlibCompress(zInlineText);
        zInlineAttr.insert(zInlineAttr.end(), z.begin(), z.end());
    }

    // Apple LZVN bitstream exercising sml_l, sml_d, nop, pre_d, sml_m, lrg_d, med_d, eos -> 23 bytes
    const std::string lzvnExpected = "ABCDABCDXBCDXBCD!BCD!BC";
    const std::vector<uint8_t> lzvnStream = {
        0xE4, 'A', 'B', 'C', 'D',
        0x08, 0x04,
        0x0E,
        0x46, 'X',
        0xF4,
        0x47, 0x08, 0x00, '!',
        0xA0, 0x10, 0x00,
        0x06
    };
    auto lzvnInlineAttr = makeDecmpfsHdr(7, lzvnExpected.size());
    lzvnInlineAttr.insert(lzvnInlineAttr.end(), lzvnStream.begin(), lzvnStream.end());

    // Type 4: resource-fork zlib stored in block 6 via XATTR_DATA_STREAM (objId=501)
    const std::string zRsrcText = "Resource-fork zlib compressed APFS payload bytes!";
    auto zRsrcComp = zlibCompress(zRsrcText);
    std::vector<uint8_t> rsrcFork4(256 + 4 + 4 + 8 + zRsrcComp.size(), 0);
    writeBe32(rsrcFork4.data() + 0, 256); // Mac Resource Fork dataOffset
    const uint32_t cmpfLen4 = static_cast<uint32_t>(4 + 8 + zRsrcComp.size());
    writeBe32(rsrcFork4.data() + 256, cmpfLen4);
    writeLe32(rsrcFork4.data() + 260, 1);  // numChunks = 1
    writeLe32(rsrcFork4.data() + 264, 12); // chunk 0 offset relative to base
    writeLe32(rsrcFork4.data() + 268, static_cast<uint32_t>(zRsrcComp.size()));
    std::memcpy(rsrcFork4.data() + 260 + 12, zRsrcComp.data(), zRsrcComp.size());
    std::memcpy(img.data() + 6 * bs, rsrcFork4.data(), rsrcFork4.size());
    auto zRsrcAttr = makeDecmpfsHdr(4, zRsrcText.size());

    // Type 8: resource-fork LZVN direct chunk offset table in block 7 (objId=502)
    std::vector<uint8_t> rsrcFork8(8 + lzvnStream.size(), 0);
    writeLe32(rsrcFork8.data() + 0, 8);
    writeLe32(rsrcFork8.data() + 4, static_cast<uint32_t>(8 + lzvnStream.size()));
    std::memcpy(rsrcFork8.data() + 8, lzvnStream.data(), lzvnStream.size());
    std::memcpy(img.data() + 7 * bs, rsrcFork8.data(), rsrcFork8.size());
    auto lzvnRsrcAttr = makeDecmpfsHdr(8, lzvnExpected.size());

    // Corrupt LZVN (udef opcode 0x70) — negative boundary test
    auto corruptAttr = makeDecmpfsHdr(7, 16);
    corruptAttr.push_back(0x70);

    ApfsLeaf leaf(img.data() + 2 * bs, bs, 14);
    auto addDir = [&](const char* nm, uint64_t ino) {
        uint8_t k[40]{};
        const uint32_t nl = static_cast<uint32_t>(std::strlen(nm) + 1);
        apfsDirRecKey(k, 2, nm, nl);
        uint8_t v[18]{};
        writeLe64At(v, ino);
        leaf.add(k, 12 + nl, v, 18);
    };
    addDir("zinline.txt", 101);
    addDir("lzvninline.txt", 102);
    addDir("zrsrc.txt", 103);
    addDir("lzvnrsrc.txt", 104);
    addDir("corrupt.bin", 105);

    auto addEmb = [&](uint64_t oid, const std::string& xname, const std::vector<uint8_t>& body) {
        auto k = makeXattrKey(oid, xname);
        auto v = makeEmbeddedXattrVal(body);
        leaf.add(k.data(), static_cast<uint32_t>(k.size()), v.data(), static_cast<uint32_t>(v.size()));
    };
    addEmb(101, "com.apple.decmpfs", zInlineAttr);
    addEmb(102, "com.apple.decmpfs", lzvnInlineAttr);
    addEmb(103, "com.apple.decmpfs", zRsrcAttr);
    addEmb(104, "com.apple.decmpfs", lzvnRsrcAttr);
    addEmb(105, "com.apple.decmpfs", corruptAttr);

    {
        auto k = makeXattrKey(103, "com.apple.ResourceFork");
        auto v = makeStreamXattrVal(501, rsrcFork4.size());
        leaf.add(k.data(), static_cast<uint32_t>(k.size()), v.data(), static_cast<uint32_t>(v.size()));
        uint8_t ek[16]{}, ev[24]{};
        writeLe64At(ek, (8ull << 60) | 501ull);
        writeLe64At(ev, bs);
        writeLe64At(ev + 8, 6);
        leaf.add(ek, 16, ev, 24);
    }
    {
        auto k = makeXattrKey(104, "com.apple.ResourceFork");
        auto v = makeStreamXattrVal(502, rsrcFork8.size());
        leaf.add(k.data(), static_cast<uint32_t>(k.size()), v.data(), static_cast<uint32_t>(v.size()));
        uint8_t ek[16]{}, ev[24]{};
        writeLe64At(ek, (8ull << 60) | 502ull);
        writeLe64At(ev, bs);
        writeLe64At(ev + 8, 7);
        leaf.add(ek, 16, ev, 24);
    }

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    std::map<std::string, FileRecord> got;
    bool leakedRsrcExtent = false;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source == "apfs_file") got[fr.name] = fr;
        if (fr.source == "apfs_extent" && (fr.name == "extent_501" || fr.name == "extent_502")) {
            leakedRsrcExtent = true;
        }
    }, &running);

    EXPECT_FALSE(leakedRsrcExtent) << "ResourceFork xattr stream extents must not leak as orphan extents";
    ASSERT_TRUE(got.count("zinline.txt"));
    EXPECT_EQ(std::string(got["zinline.txt"].residentData.begin(), got["zinline.txt"].residentData.end()),
              zInlineText);
    EXPECT_EQ(got["zinline.txt"].sizeBytes, zInlineText.size());

    ASSERT_TRUE(got.count("lzvninline.txt"));
    EXPECT_EQ(std::string(got["lzvninline.txt"].residentData.begin(), got["lzvninline.txt"].residentData.end()),
              lzvnExpected);

    ASSERT_TRUE(got.count("zrsrc.txt"));
    EXPECT_EQ(std::string(got["zrsrc.txt"].residentData.begin(), got["zrsrc.txt"].residentData.end()),
              zRsrcText);

    ASSERT_TRUE(got.count("lzvnrsrc.txt"));
    EXPECT_EQ(std::string(got["lzvnrsrc.txt"].residentData.begin(), got["lzvnrsrc.txt"].residentData.end()),
              lzvnExpected);

    ASSERT_TRUE(got.count("corrupt.bin"));
    EXPECT_TRUE(got["corrupt.bin"].residentData.empty());
}

TEST(ApfsContainer, SparseHolesAndLogicalGapsEmitUint64MaxRuns) {
    constexpr uint32_t bs = 4096;
    std::vector<uint8_t> img(16 * bs, 0);
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, 16);

    ApfsLeaf leaf(img.data() + 2 * bs, bs, 4);
    uint8_t dk[24]{}, dv[18]{};
    apfsDirRecKey(dk, 2, "sparse.img\0", 11);
    writeLe64At(dv, 77);
    leaf.add(dk, 23, dv, 18);

    auto addExt = [&](uint64_t logical, uint64_t len, uint64_t phys) {
        uint8_t ek[16]{}, ev[24]{};
        writeLe64At(ek, (8ull << 60) | 77ull);
        writeLe64At(ek + 8, logical);
        writeLe64At(ev, len);
        writeLe64At(ev + 8, phys);
        leaf.add(ek, 16, ev, 24);
    };
    addExt(0, bs, 0);         // explicit phys == 0 sparse hole
    addExt(bs, bs, 5);        // physical block 5
    addExt(3 * bs, bs, 6);    // 4096B logical gap at [2*bs, 3*bs) + physical block 6

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    FileRecord hit{};
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.name == "sparse.img") hit = fr;
    }, &running);
    ASSERT_EQ(hit.runs.size(), 4u);
    EXPECT_EQ(hit.runs[0].startSector, UINT64_MAX);
    EXPECT_EQ(hit.runs[0].byteCount, bs);
    EXPECT_EQ(hit.runs[1].startSector, (5ull * bs) / 512u);
    EXPECT_EQ(hit.runs[2].startSector, UINT64_MAX);
    EXPECT_EQ(hit.runs[2].byteCount, bs);
    EXPECT_EQ(hit.runs[3].startSector, (6ull * bs) / 512u);
}

TEST(ApfsContainer, HistoricalCheckpointHonorsOmapXidAndDedupesUnchangedLive) {
    constexpr uint32_t bs = 4096;
    constexpr uint64_t blocks = 320;
    std::vector<uint8_t> img(static_cast<size_t>(blocks * bs), 0);

    // Live NXSB at block 0 (o_xid = 20): container OMAP @5, fs_oid[0]=100, xp_desc @8 (1 block)
    std::memcpy(img.data() + 32, "NXSB", 4);
    writeLe64At(img.data() + 16, 20);
    writeLe32(img.data() + 36, bs);
    writeLe64At(img.data() + 40, blocks);
    writeLe32(img.data() + 0x68, 1);
    writeLe64At(img.data() + 0x70, 8);
    writeLe64At(img.data() + 0xA0, 5);
    writeLe64At(img.data() + 184, 100);

    // Historical checkpoint NXSB at block 8 (o_xid = 10): same container OMAP @5, fs_oid[0]=100
    uint8_t* cpNx = img.data() + 8 * bs;
    std::memcpy(cpNx + 32, "NXSB", 4);
    writeLe64At(cpNx + 16, 10);
    writeLe32(cpNx + 36, bs);
    writeLe64At(cpNx + 40, blocks);
    writeLe64At(cpNx + 0xA0, 5);
    writeLe64At(cpNx + 184, 100);

    // Container OMAP @5 -> leaf @6 with two xid versions of volume APSB oid 100
    writeLe64At(img.data() + 5 * bs + 48, 6);
    {
        uint8_t* n = img.data() + 6 * bs;
        writeLe32p(n + 24, 3);
        n[32] = 6;
        writeLe32p(n + 36, 2);
        writeLe16At(n + 0x2A, 8);
        auto putEntry = [&](uint32_t idx, uint64_t oid, uint64_t xid, uint64_t paddr) {
            writeLe64At(n + 56 + 8 + idx * 16, oid);
            writeLe64At(n + 56 + 8 + idx * 16 + 8, xid);
            uint8_t* v = n + bs - (idx + 1) * 16;
            writeLe32p(v + 4, bs);
            writeLe64At(v + 8, paddr);
            writeLe16At(n + 56 + idx * 4, static_cast<uint16_t>(idx * 16));
            writeLe16At(n + 56 + idx * 4 + 2, static_cast<uint16_t>((idx + 1) * 16));
        };
        putEntry(0, 100, 10, 290); // historical APSB at paddr 290
        putEntry(1, 100, 20, 291); // live APSB at paddr 291
    }

    // Both APSBs share volume OMAP at block 292 and root tree virtual oid 16
    for (uint64_t ap : {290ull, 291ull}) {
        uint8_t* sb = img.data() + ap * bs;
        std::memcpy(sb + 32, "APSB", 4);
        writeLe64At(sb + 0x80, 292);
        writeLe64At(sb + 0x88, 16);
        for (int i = 0; i < 16; ++i) sb[240 + i] = static_cast<uint8_t>(0x33 + i);
        std::memcpy(sb + 0x240, "MainVol", 7);
    }

    // Volume OMAP @292 (direct leaf) has two xid versions of catalog root oid 16:
    //   xid 10 -> block 301 (historical), xid 20 -> block 300 (live)
    {
        uint8_t* n = img.data() + 292 * bs;
        writeLe32p(n + 24, 3);
        n[32] = 6;
        writeLe32p(n + 36, 2);
        writeLe16At(n + 0x2A, 8);
        auto putEntry = [&](uint32_t idx, uint64_t oid, uint64_t xid, uint64_t paddr) {
            writeLe64At(n + 56 + 8 + idx * 16, oid);
            writeLe64At(n + 56 + 8 + idx * 16 + 8, xid);
            uint8_t* v = n + bs - (idx + 1) * 16;
            writeLe32p(v + 4, bs);
            writeLe64At(v + 8, paddr);
            writeLe16At(n + 56 + idx * 4, static_cast<uint16_t>(idx * 16));
            writeLe16At(n + 56 + idx * 4 + 2, static_cast<uint16_t>((idx + 1) * 16));
        };
        putEntry(0, 16, 10, 301);
        putEntry(1, 16, 20, 300);
    }

    auto addFileAndInode = [](ApfsLeaf& leaf, const char* nm, uint64_t ino, uint64_t sz, uint64_t modSec) {
        uint8_t dk[40]{}, dv[18]{};
        const uint32_t nl = static_cast<uint32_t>(std::strlen(nm) + 1);
        apfsDirRecKey(dk, 2, nm, nl);
        writeLe64At(dv, ino);
        leaf.add(dk, 12 + nl, dv, 18);
        uint8_t ik[8]{}, iv[92]{};
        writeLe64At(ik, (3ull << 60) | ino);
        writeLe64At(iv + 24, modSec * 1000000000ull);
        writeLe64At(iv + 84, sz);
        leaf.add(ik, 8, iv, 92);
    };

    // Block 300 (live, xid 20): unchanged.txt + modified.txt (new size 2048)
    {
        ApfsLeaf liveLeaf(img.data() + 300 * bs, bs, 4);
        addFileAndInode(liveLeaf, "unchanged.txt", 50, 4096, 1700000000ull);
        addFileAndInode(liveLeaf, "modified.txt", 51, 2048, 1700000200ull);
    }
    // Block 301 (checkpoint, xid 10): unchanged.txt (same), modified.txt (old 1024), deleted.txt
    {
        ApfsLeaf cpLeaf(img.data() + 301 * bs, bs, 6);
        addFileAndInode(cpLeaf, "unchanged.txt", 50, 4096, 1700000000ull);
        addFileAndInode(cpLeaf, "modified.txt", 51, 1024, 1700000100ull);
        addFileAndInode(cpLeaf, "deleted.txt", 52, 512, 1700000050ull);
    }

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    int unchangedCount = 0;
    bool sawDeleted = false;
    bool sawLiveMod = false;
    bool sawOldMod = false;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.name == "unchanged.txt") ++unchangedCount;
        if (fr.name == "deleted.txt" && fr.source == "apfs_omap_deleted" && fr.status == 0) sawDeleted = true;
        if (fr.name == "modified.txt" && fr.source == "apfs_file" && fr.sizeBytes == 2048) sawLiveMod = true;
        if (fr.name == "modified.txt" && fr.source == "apfs_omap_deleted" && fr.sizeBytes == 1024) sawOldMod = true;
    }, &running);

    EXPECT_EQ(unchangedCount, 1) << "unchanged live (inode,size,modTime) must be deduplicated";
    EXPECT_TRUE(sawDeleted) << "checkpoint volume OMAP + catalog walk must recover deleted.txt";
    EXPECT_TRUE(sawLiveMod);
    EXPECT_TRUE(sawOldMod) << "older checkpoint version with changed (size,modTime) must emit";
}

TEST(ApfsContainer, FusionDriveMultiLevelMiddleTreeAndTier2Bitmask) {
    constexpr uint32_t bs = 4096;
    constexpr uint64_t kTier2ByteBit = 0x4000000000000000ull;
    const uint64_t tier2BlkBit = kTier2ByteBit / bs;

    std::vector<uint8_t> ssdImg(16 * bs, 0);
    std::vector<uint8_t> hddImg(16 * bs, 0);

    std::memcpy(ssdImg.data() + 32, "NXSB", 4);
    writeLe32(ssdImg.data() + 36, bs);
    writeLe64At(ssdImg.data() + 40, 32);
    writeLe64At(ssdImg.data() + 1376, 2); // nx_fusion_mt_oid = internal root at block 2

    // Block 2: level=1 internal root pointing to leaf blocks 3 and 4
    {
        uint8_t* n = ssdImg.data() + 2 * bs;
        writeLe16At(n + 32, 0x0005u); // BTNODE_ROOT (1) | BTNODE_FIXED_KV_SIZE (4)
        writeLe16At(n + 34, 1);       // level = 1
        writeLe32p(n + 36, 2);        // 2 child pointers
        writeLe16At(n + 40, 0);
        writeLe16At(n + 42, 8);
        const size_t valEnd = bs - 40;
        writeLe16At(n + 56, 0); writeLe16At(n + 58, 8);
        writeLe16At(n + 60, 8); writeLe16At(n + 62, 16);
        writeLe64At(n + 64, 0);
        writeLe64At(n + 72, tier2BlkBit | 5ull);
        writeLe64At(n + valEnd - 8, 3);  // child leaf 0 at block 3
        writeLe64At(n + valEnd - 16, 4); // child leaf 1 at block 4
    }
    // Block 3: leaf 0 redirecting Tier-2 HDD block 2 (bitmask key) -> SSD block 10
    {
        uint8_t* n = ssdImg.data() + 3 * bs;
        writeLe16At(n + 32, 0x0006u); // LEAF | FIXED_KV
        writeLe16At(n + 34, 0);
        writeLe32p(n + 36, 1);
        writeLe16At(n + 40, 0);
        writeLe16At(n + 42, 4);
        writeLe16At(n + 56, 0); writeLe16At(n + 58, 16);
        writeLe64At(n + 60, tier2BlkBit | 2ull);
        writeLe64At(n + bs - 16, 10ull);
        writeLe32p(n + bs - 8, 1u);
    }
    // Block 4: leaf 1 redirecting Tier-2 HDD block 7 (bitmask key) -> SSD block 11
    {
        uint8_t* n = ssdImg.data() + 4 * bs;
        writeLe16At(n + 32, 0x0006u);
        writeLe16At(n + 34, 0);
        writeLe32p(n + 36, 1);
        writeLe16At(n + 40, 0);
        writeLe16At(n + 42, 4);
        writeLe16At(n + 56, 0); writeLe16At(n + 58, 16);
        writeLe64At(n + 60, tier2BlkBit | 7ull);
        writeLe64At(n + bs - 16, 11ull);
        writeLe32p(n + bs - 8, 1u);
    }

    const std::string hot2 = "PROMOTED_HDD2_ON_SSD10";
    const std::string hot7 = "PROMOTED_HDD7_ON_SSD11";
    const std::string cold3 = "COLD_HDD3_BYTES";
    std::memcpy(ssdImg.data() + 10 * bs, hot2.data(), hot2.size());
    std::memcpy(ssdImg.data() + 11 * bs, hot7.data(), hot7.size());
    std::memcpy(hddImg.data() + 2 * bs, "STALE_HDD2", 10);
    std::memcpy(hddImg.data() + 3 * bs, cold3.data(), cold3.size());
    std::memcpy(hddImg.data() + 7 * bs, "STALE_HDD7", 10);

    auto ssd = std::make_shared<DiskReader>();
    auto hdd = std::make_shared<DiskReader>();
    ssd->attachMemoryVolume(std::move(ssdImg));
    hdd->attachMemoryVolume(std::move(hddImg));

    std::string err;
    auto vol = assembleApfsFusionVolume(ssd, hdd, err);
    ASSERT_NE(vol, nullptr) << err;

    // Tier-2 bitmask reads (APFS_FUSION_TIER2_DEVICE_BYTE_ADDR)
    auto rHot2 = vol->read(static_cast<size_t>(kTier2ByteBit | (2ull * bs)), hot2.size());
    EXPECT_EQ(std::string(rHot2.begin(), rHot2.end()), hot2);
    auto rHot7 = vol->read(static_cast<size_t>(kTier2ByteBit | (7ull * bs)), hot7.size());
    EXPECT_EQ(std::string(rHot7.begin(), rHot7.end()), hot7);
    auto rCold3 = vol->read(static_cast<size_t>(kTier2ByteBit | (3ull * bs)), cold3.size());
    EXPECT_EQ(std::string(rCold3.begin(), rCold3.end()), cold3);

    // Flat address compatibility (blk >= ssdBlocks routes through Tier-2 MT too)
    auto rFlatHot7 = vol->read(static_cast<size_t>((16ull + 7ull) * bs), hot7.size());
    EXPECT_EQ(std::string(rFlatHot7.begin(), rFlatHot7.end()), hot7);
}

TEST(HfsCatalog, StreamingJournalOver16MiBRecoversDeletedFile) {
    // Sparse VirtualVolume presenting a 40 MiB HFS+ image with a 32 MiB journal
    // (> old 16 MiB cap) whose transaction sits at offset 20 MiB inside the journal.
    class SparsePageVol final : public VirtualVolume {
    public:
        explicit SparsePageVol(uint64_t cap) : cap_(cap) {}
        void write(uint64_t off, const void* src, size_t len) {
            const uint8_t* p = static_cast<const uint8_t*>(src);
            for (size_t i = 0; i < len; ++i) {
                const uint64_t pos = off + i;
                const uint64_t pg = pos / 4096;
                auto& buf = pages_[pg];
                if (buf.empty()) buf.assign(4096, 0);
                buf[static_cast<size_t>(pos % 4096)] = p[i];
            }
        }
        std::vector<uint8_t> read(size_t offset, size_t length) const override {
            if (length == 0 || offset >= cap_) return {};
            const size_t want = static_cast<size_t>(std::min<uint64_t>(length, cap_ - offset));
            std::vector<uint8_t> out(want, 0);
            size_t done = 0;
            while (done < want) {
                const uint64_t pos = static_cast<uint64_t>(offset) + done;
                const uint64_t pg = pos / 4096;
                const size_t inPg = static_cast<size_t>(pos % 4096);
                const size_t take = std::min<size_t>(want - done, 4096u - inPg);
                auto it = pages_.find(pg);
                if (it != pages_.end()) {
                    std::memcpy(out.data() + done, it->second.data() + inPg, take);
                }
                done += take;
            }
            return out;
        }
        uint64_t capacity() const override { return cap_; }
        std::string resumeKey() const override { return "hfs-sparse-32m-jnl"; }
    private:
        uint64_t cap_;
        std::map<uint64_t, std::vector<uint8_t>> pages_;
    };

    constexpr uint32_t bs = 4096;
    constexpr uint64_t jOff = 10ull * bs;
    constexpr uint64_t jSize = 32ull * 1024 * 1024; // 32 MiB journal
    constexpr uint32_t jhdr = 512;
    constexpr uint32_t blhdr = 512;
    constexpr uint64_t txnStart = 20ull * 1024 * 1024; // 20 MiB into journal
    auto vol = std::make_shared<SparsePageVol>(40ull * 1024 * 1024);

    std::vector<uint8_t> base(8 * bs, 0);
    writeHfsVolumeHeader(base, 4, 5, bs, 6);
    writeCatalogFileLeaf(base, 4, 100, bs, bs);
    // JournalInfoBlock at block 6
    writeBe32(base.data() + 6 * bs + 0, 1); // kJIJournalInFSMask
    writeBe64(base.data() + 6 * bs + 36, jOff);
    writeBe64(base.data() + 6 * bs + 44, jSize);
    vol->write(0, base.data(), base.size());

    // Journal header at jOff
    std::vector<uint8_t> jh(jhdr, 0);
    writeBe32(jh.data() + 0, 0x4A4E4C78u);
    writeBe32(jh.data() + 4, 0x12345678u);
    writeBe64(jh.data() + 8, txnStart);
    writeBe64(jh.data() + 16, txnStart + blhdr + bs);
    writeBe64(jh.data() + 24, jSize);
    writeBe32(jh.data() + 32, blhdr);
    writeBe32(jh.data() + 40, jhdr);
    writeBe32(jh.data() + 36, appleJournalCksum(jh.data(), static_cast<int>(jhdr)));
    vol->write(jOff, jh.data(), jh.size());

    // Transaction block list + catalog leaf at jOff + txnStart
    std::vector<uint8_t> bl(blhdr, 0);
    writeBe16(bl.data() + 0, 2);
    writeBe16(bl.data() + 2, 2);
    writeBe32(bl.data() + 4, blhdr + bs);
    writeBe32(bl.data() + 24, blhdr);
    writeBe64(bl.data() + 32, 99);
    writeBe32(bl.data() + 40, bs);
    writeBe32(bl.data() + 8, appleJournalCksum(bl.data(), static_cast<int>(blhdr)));
    vol->write(jOff + txnStart, bl.data(), bl.size());

    std::vector<uint8_t> jLeaf(bs, 0);
    const uint8_t deepName[] = {
        0x00, 'd', 0x00, 'e', 0x00, 'e', 0x00, 'p', 0x00, '.', 0x00, 'b', 0x00, 'i', 0x00, 'n',
    };
    writeCatalogLeafNamed(jLeaf.data(), bs, deepName, sizeof(deepName), 300, bs, 50);
    vol->write(jOff + txnStart + blhdr, jLeaf.data(), jLeaf.size());

    DiskReader reader;
    reader.setRaidBackend(vol);
    bool sawDeep = false;
    std::atomic<bool> running{true};
    ASSERT_TRUE(scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.name == "deep.bin" && fr.source == "hfs_journal" && fr.status == 0) sawDeep = true;
    }, &running));
    EXPECT_TRUE(sawDeep) << "32 MiB HFS+ journal must stream-scan past old 16 MiB cap";
}

TEST(HfsCatalog, UnusedLeafSlackParsesConsecutiveTn1150248ByteFiles) {
    constexpr uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 9, bs);
    // Catalog fork has 2 blocks: node 0 = kBTHeaderNode pointing to rootNode = 1
    writeFork(img.data() + 1024 + 272, 4, 2, 2 * bs);
    uint8_t* hdrNode = img.data() + 4 * bs;
    hdrNode[8] = 1; // kBTHeaderNode
    writeBe32(hdrNode + 16, 1); // rootNode = 1
    writeBe16(hdrNode + 32, static_cast<uint16_t>(bs));

    // Node 1 (block 5): 0 live records, TWO consecutive TN1150 248-byte deleted files in slack
    uint8_t* leaf = img.data() + 5 * bs;
    writeNodeHeader(leaf, 0);
    writeBe16(leaf + bs - 2, 14);

    auto writeTnFile = [](uint8_t* rec, const std::string& asciiName, uint32_t fileId,
                          uint32_t dataBlk, uint32_t rsrcBlk) -> size_t {
        const uint16_t chars = static_cast<uint16_t>(asciiName.size());
        const uint16_t keyLen = static_cast<uint16_t>(6 + chars * 2);
        writeBe16(rec, keyLen);
        writeBe32(rec + 2, 2);
        writeBe16(rec + 6, chars);
        for (uint16_t i = 0; i < chars; ++i) {
            rec[8 + i * 2] = 0;
            rec[8 + i * 2 + 1] = static_cast<uint8_t>(asciiName[i]);
        }
        uint8_t* val = rec + 2 + keyLen;
        writeBe16(val, 2);         // kHFSPlusFileRecord
        writeBe32(val + 8, fileId);
        writeBe64(val + 88, 4096); // dataFork @88
        writeBe32(val + 88 + 16, dataBlk);
        writeBe32(val + 88 + 20, 1);
        if (rsrcBlk != 0) {
            writeBe64(val + 168, 4096); // resourceFork @168
            writeBe32(val + 168 + 16, rsrcBlk);
            writeBe32(val + 168 + 20, 1);
        }
        return static_cast<size_t>(2) + keyLen + 248u;
    };

    size_t pos = 14;
    pos += writeTnFile(leaf + pos, "first.bin", 201, 20, 21);
    writeTnFile(leaf + pos, "second.bin", 202, 22, 0);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    bool sawFirst = false, sawFirstRsrc = false, sawSecond = false;
    std::atomic<bool> running{true};
    ASSERT_TRUE(scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (fr.source != "hfs_catalog_unused") return;
        if (fr.name == "first.bin") sawFirst = true;
        if (fr.name == "first.bin.rsrc") sawFirstRsrc = true;
        if (fr.name == "second.bin") sawSecond = true;
    }, &running));
    EXPECT_TRUE(sawFirst);
    EXPECT_TRUE(sawFirstRsrc) << "TN1150 248-byte slack record must include resourceFork at +168";
    EXPECT_TRUE(sawSecond) << "248-byte stride must align cleanly to the second deleted record";
}

TEST(HfsCatalog, AttributesDecmpfsAndPrivateDataHardLinkResolve) {
    constexpr uint32_t bs = 4096;
    std::vector<uint8_t> img(64 * bs, 0);
    writeHfsVolumeHeader(img, 4, 9, bs);
    // Catalog fork at blocks 4..5 (node 0 header -> rootNode 1 at block 5)
    writeFork(img.data() + 1024 + 272, 4, 2, 2 * bs);
    // Attributes fork at block 6 (direct leaf node)
    writeFork(img.data() + 1024 + 352, 6, 1, bs);

    uint8_t* hdrNode = img.data() + 4 * bs;
    hdrNode[8] = 1;
    writeBe32(hdrNode + 16, 1);
    writeBe16(hdrNode + 32, static_cast<uint16_t>(bs));

    // Build Attributes B-tree leaf at block 6 with inline zlib (fileId 101) and LZVN (fileId 102)
    const std::string zPlain = "HFS+ Attributes B-tree inline zlib decmpfs!";
    uLongf zLen = compressBound(static_cast<uLong>(zPlain.size()));
    std::vector<uint8_t> zComp(zLen);
    ASSERT_EQ(compress2(zComp.data(), &zLen,
                        reinterpret_cast<const Bytef*>(zPlain.data()),
                        static_cast<uLong>(zPlain.size()), Z_BEST_COMPRESSION), Z_OK);
    zComp.resize(zLen);

    std::vector<uint8_t> zDecmpfs(16 + zComp.size(), 0);
    writeLe32(zDecmpfs.data(), 0x636D7066u);
    writeLe32(zDecmpfs.data() + 4, 3);
    writeLe64At(zDecmpfs.data() + 8, zPlain.size());
    std::memcpy(zDecmpfs.data() + 16, zComp.data(), zComp.size());

    const std::string lPlain = "ABCDABCDXBCDXBCD!BCD!BC";
    const std::vector<uint8_t> lStream = {
        0xE4, 'A', 'B', 'C', 'D', 0x08, 0x04, 0x0E, 0x46, 'X', 0xF4,
        0x47, 0x08, 0x00, '!', 0xA0, 0x10, 0x00, 0x06
    };
    std::vector<uint8_t> lDecmpfs(16 + lStream.size(), 0);
    writeLe32(lDecmpfs.data(), 0x636D7066u);
    writeLe32(lDecmpfs.data() + 4, 7);
    writeLe64At(lDecmpfs.data() + 8, lPlain.size());
    std::memcpy(lDecmpfs.data() + 16, lStream.data(), lStream.size());

    {
        uint8_t* anode = img.data() + 6 * bs;
        writeNodeHeader(anode, 2);
        const std::string attrName = "com.apple.decmpfs";
        auto putAttr = [&](uint16_t startOff, uint32_t fid, const std::vector<uint8_t>& body) -> uint16_t {
            uint8_t* r = anode + startOff;
            const uint16_t klen = static_cast<uint16_t>(12 + attrName.size() * 2);
            writeBe16(r, klen);
            writeBe32(r + 4, fid);
            writeBe32(r + 8, 0);
            writeBe16(r + 12, static_cast<uint16_t>(attrName.size()));
            for (size_t i = 0; i < attrName.size(); ++i) {
                r[14 + i * 2] = 0;
                r[14 + i * 2 + 1] = static_cast<uint8_t>(attrName[i]);
            }
            uint8_t* v = r + 2 + klen;
            writeBe32(v, 0x10u); // kHFSPlusAttrInlineData
            writeBe32(v + 12, static_cast<uint32_t>(body.size()));
            std::memcpy(v + 16, body.data(), body.size());
            uint16_t endOff = static_cast<uint16_t>(startOff + 2 + klen + 16 + body.size());
            if (endOff & 1u) ++endOff;
            return endOff;
        };
        const uint16_t r0 = 14;
        const uint16_t r1 = putAttr(r0, 101, zDecmpfs);
        const uint16_t r2 = putAttr(r1, 102, lDecmpfs);
        writeBe16(anode + bs - 6, r0);
        writeBe16(anode + bs - 4, r1);
        writeBe16(anode + bs - 2, r2);
    }

    // Build Catalog leaf at node 1 (block 5):
    //   0: folder "\0\0\0\0HFS+ Private Data" (CNID 18, parent 2)
    //   1: decmpfs zlib file "zfile.txt" (CNID 101, parent 2, empty data fork)
    //   2: decmpfs LZVN file "lfile.txt" (CNID 102, parent 2, empty data fork)
    //   3: hard-link file "linked_doc.txt" (CNID 103, parent 2, 'hlnk'/'hfs+', iNodeNum=777)
    //   4: backing inode file "iNode777" (CNID 104, parent 18, dataFork at block 50, size 4096)
    {
        uint8_t* cnode = img.data() + 5 * bs;
        writeNodeHeader(cnode, 5);
        std::vector<uint16_t> offs;
        uint16_t cur = 14;

        auto putKey = [&](uint8_t* r, uint32_t parent, const std::string& nm) -> uint16_t {
            const uint16_t chars = static_cast<uint16_t>(nm.size());
            const uint16_t klen = static_cast<uint16_t>(6 + chars * 2);
            writeBe16(r, klen);
            writeBe32(r + 2, parent);
            writeBe16(r + 6, chars);
            for (size_t i = 0; i < nm.size(); ++i) {
                r[8 + i * 2] = 0;
                r[8 + i * 2 + 1] = static_cast<uint8_t>(nm[i]);
            }
            return klen;
        };

        // 0: Private Data folder
        offs.push_back(cur);
        {
            const std::string privName("\0\0\0\0HFS+ Private Data", 21);
            uint16_t klen = putKey(cnode + cur, 2, privName);
            uint8_t* v = cnode + cur + 2 + klen;
            writeBe16(v, 1); // kHFSPlusFolderRecord
            writeBe32(v + 8, 18);
            cur = static_cast<uint16_t>(cur + 2 + klen + 88);
        }
        // 1: zfile.txt (0-byte data fork, decmpfs in Attrs)
        offs.push_back(cur);
        {
            uint16_t klen = putKey(cnode + cur, 2, "zfile.txt");
            uint8_t* v = cnode + cur + 2 + klen;
            writeBe16(v, 2);
            writeBe32(v + 8, 101);
            cur = static_cast<uint16_t>(cur + 2 + klen + 248);
        }
        // 2: lfile.txt (0-byte data fork, decmpfs in Attrs)
        offs.push_back(cur);
        {
            uint16_t klen = putKey(cnode + cur, 2, "lfile.txt");
            uint8_t* v = cnode + cur + 2 + klen;
            writeBe16(v, 2);
            writeBe32(v + 8, 102);
            cur = static_cast<uint16_t>(cur + 2 + klen + 248);
        }
        // 3: linked_doc.txt (hard link to iNode777)
        offs.push_back(cur);
        {
            uint16_t klen = putKey(cnode + cur, 2, "linked_doc.txt");
            uint8_t* v = cnode + cur + 2 + klen;
            writeBe16(v, 2);
            writeBe32(v + 8, 103);
            writeBe32(v + 44, 777);         // permissions.special.iNodeNum
            writeBe32(v + 48, 0x686C6E6Bu); // 'hlnk'
            writeBe32(v + 52, 0x6866732Bu); // 'hfs+'
            cur = static_cast<uint16_t>(cur + 2 + klen + 248);
        }
        // 4: iNode777 inside Private Data folder (parent 18)
        offs.push_back(cur);
        {
            uint16_t klen = putKey(cnode + cur, 18, "iNode777");
            uint8_t* v = cnode + cur + 2 + klen;
            writeBe16(v, 2);
            writeBe32(v + 8, 104);
            writeBe64(v + 88, bs);
            writeBe32(v + 88 + 16, 50);
            writeBe32(v + 88 + 20, 1);
            cur = static_cast<uint16_t>(cur + 2 + klen + 248);
        }
        offs.push_back(cur);
        const size_t offTable = bs - offs.size() * 2;
        for (size_t i = 0; i < offs.size(); ++i) {
            writeBe16(cnode + offTable + i * 2, offs[i]);
        }
    }

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    std::map<std::string, FileRecord> got;
    std::atomic<bool> running{true};
    ASSERT_TRUE(scanHfsPlusCatalog(reader, 0, 0, [&](const FileRecord& fr) {
        if (!fr.name.empty()) got[fr.name] = fr;
    }, &running));

    ASSERT_TRUE(got.count("zfile.txt"));
    EXPECT_EQ(std::string(got["zfile.txt"].residentData.begin(), got["zfile.txt"].residentData.end()),
              zPlain);
    ASSERT_TRUE(got.count("lfile.txt"));
    EXPECT_EQ(std::string(got["lfile.txt"].residentData.begin(), got["lfile.txt"].residentData.end()),
              lPlain);
    ASSERT_TRUE(got.count("linked_doc.txt"));
    EXPECT_EQ(got["linked_doc.txt"].path, "/linked_doc.txt");
    EXPECT_EQ(got["linked_doc.txt"].sizeBytes, bs);
    ASSERT_FALSE(got["linked_doc.txt"].runs.empty());
    EXPECT_EQ(got["linked_doc.txt"].runs[0].startSector, (50ull * bs) / 512u);
}
