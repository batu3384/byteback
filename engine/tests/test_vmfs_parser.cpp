// VMFS-5 parser tests. Synthetic in-memory images only — fixtures are written
// byte-by-byte using the packed member order documented in vmfs-tools'
// vmfs_volume.h/vmfs_fs.h/vmfs_bitmap.h/vmfs_inode.h/vmfs_dirent.h. Several
// assertions use hand-computed offsets so an addressing slip fails loudly.
#include "byteback_io.h"
#include "fs/partition_scanner.h"
#include "fs/unallocated_map.h"
#include "fs/vmfs_parser.h"
#include "scan_coordinator.h"
#include <gtest/gtest.h>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <iterator>
#include <map>
#include <string>
#include <utility>
#include <vector>

using namespace byteback;

namespace {

constexpr uint64_t MiB = 1ull << 20;
constexpr uint64_t kImageBytes = 27 * MiB;
constexpr uint64_t kData = 0x1100000;
constexpr uint64_t kBlock = MiB;
constexpr uint64_t kFdcAbs = kData + 4 * MiB;
constexpr uint64_t kPbcAbs = kData + 5 * MiB;
constexpr uint64_t kSbcAbs = kData + 6 * MiB;
constexpr uint64_t kFbbAbs = kData + 7 * MiB;
constexpr uint64_t kRootAbs = kData + 8 * MiB;

void Wl32(std::vector<uint8_t>& v, size_t o, uint32_t x) {
    if (v.size() < o + 4) v.resize(o + 4);
    for (int i = 0; i < 4; ++i) v[o + i] = static_cast<uint8_t>((x >> (8 * i)) & 0xFF);
}
void Wl64(std::vector<uint8_t>& v, size_t o, uint64_t x) {
    if (v.size() < o + 8) v.resize(o + 8);
    for (int i = 0; i < 8; ++i) v[o + i] = static_cast<uint8_t>((x >> (8 * i)) & 0xFF);
}
void PutBytes(std::vector<uint8_t>& v, size_t o, const void* p, size_t n) {
    if (v.size() < o + n) v.resize(o + n);
    std::memcpy(v.data() + o, p, n);
}
void PutString(std::vector<uint8_t>& v, size_t o, const std::string& s) {
    PutBytes(v, o, s.data(), s.size());
}

uint32_t FbId(uint32_t item) { return (item << 6) | 1; }
uint32_t FdId(uint32_t entry, uint32_t item) {
    return ((entry << 6) & 0x003FFFC0u) | ((item << 22) & 0xFFC00000u) | 4;
}
uint32_t PbId(uint32_t entry, uint32_t item) {
    return ((entry << 6) & 0x0FFFFFC0u) | ((item << 28) & 0xF0000000u) | 3;
}
uint32_t SbId(uint32_t entry, uint32_t item) {
    return ((entry << 6) & 0x0FFFFFC0u) | ((item & 0xF) << 28) |
           (((item >> 4) & 0x3) << 3) | 2;
}

// FDC fixture geometry: itemsPerEntry=8, entriesPerArea=2, fdSize=2048.
uint64_t FdcItemPos(uint32_t entry, uint32_t item) {
    const uint32_t linear = entry * 8 + item;
    return kFdcAbs + 0x200 + 2 * 0x400 + static_cast<uint64_t>(linear) * 0x800;
}

void WriteBitmapHeader(std::vector<uint8_t>& img, uint64_t base,
                       uint32_t itemsPerEntry, uint32_t entriesPerArea,
                       uint32_t headerSize, uint32_t dataSize,
                       uint32_t areaSize, uint32_t totalItems, uint32_t areaCount) {
    Wl32(img, static_cast<size_t>(base), itemsPerEntry);
    Wl32(img, static_cast<size_t>(base + 4), entriesPerArea);
    Wl32(img, static_cast<size_t>(base + 8), headerSize);
    Wl32(img, static_cast<size_t>(base + 12), dataSize);
    Wl32(img, static_cast<size_t>(base + 16), areaSize);
    Wl32(img, static_cast<size_t>(base + 20), totalItems);
    Wl32(img, static_cast<size_t>(base + 24), areaCount);
}

uint32_t PopCount(const std::vector<uint8_t>& bits, uint32_t total) {
    uint32_t n = 0;
    for (uint32_t i = 0; i < total; ++i) {
        if ((bits[i / 8] & static_cast<uint8_t>(1u << (i % 8))) != 0) ++n;
    }
    return n;
}
uint32_t FirstFree(const std::vector<uint8_t>& bits, uint32_t total) {
    for (uint32_t i = 0; i < total; ++i) {
        if ((bits[i / 8] & static_cast<uint8_t>(1u << (i % 8))) != 0) return i;
    }
    return total;
}

void WriteBitmapEntry(std::vector<uint8_t>& img, uint64_t pos, uint32_t magic,
                      uint32_t id, uint32_t total, const std::vector<uint8_t>& bits) {
    Wl32(img, static_cast<size_t>(pos), magic);
    Wl32(img, static_cast<size_t>(pos + 512), id);
    Wl32(img, static_cast<size_t>(pos + 516), total);
    Wl32(img, static_cast<size_t>(pos + 520), PopCount(bits, total));
    Wl32(img, static_cast<size_t>(pos + 524), FirstFree(bits, total));
    std::vector<uint8_t> padded(0x1F0, 0);
    std::copy(bits.begin(), bits.end(), padded.begin());
    PutBytes(img, static_cast<size_t>(pos + 528), padded.data(), padded.size());
}

void WriteFd(std::vector<uint8_t>& img, uint64_t pos, uint32_t id, uint32_t type,
             uint32_t zla, uint64_t size, uint64_t blkSize, int64_t mtime,
             std::initializer_list<uint32_t> blocks,
             const std::vector<uint8_t>& inlineData = {}) {
    Wl32(img, static_cast<size_t>(pos), 0x10C00001);       // metadata magic
    Wl64(img, static_cast<size_t>(pos + 4), pos);          // mdh addr (unused by parser)
    Wl32(img, static_cast<size_t>(pos + 512), id);
    Wl32(img, static_cast<size_t>(pos + 516), 1);          // id2
    Wl32(img, static_cast<size_t>(pos + 520), type == 2 ? 2 : 1); // nlink
    Wl32(img, static_cast<size_t>(pos + 524), type);
    Wl32(img, static_cast<size_t>(pos + 528), 0);          // flags
    Wl64(img, static_cast<size_t>(pos + 532), size);
    Wl64(img, static_cast<size_t>(pos + 540), blkSize);
    Wl64(img, static_cast<size_t>(pos + 548), static_cast<uint64_t>(blocks.size()));
    Wl32(img, static_cast<size_t>(pos + 556), static_cast<uint32_t>(mtime));
    Wl32(img, static_cast<size_t>(pos + 580), zla);
    if (zla == 4305) {
        if (!inlineData.empty()) PutBytes(img, static_cast<size_t>(pos + 1024), inlineData.data(), inlineData.size());
    } else {
        size_t n = 0;
        for (uint32_t b : blocks) {
            Wl32(img, static_cast<size_t>(pos + 1024 + n * 4), b);
            ++n;
        }
    }
}

void WriteDirent(std::vector<uint8_t>& img, uint64_t pos, uint32_t type,
                 uint32_t blockId, const std::string& name) {
    Wl32(img, static_cast<size_t>(pos), type);
    Wl32(img, static_cast<size_t>(pos + 4), blockId);
    Wl32(img, static_cast<size_t>(pos + 8), 1);
    PutString(img, static_cast<size_t>(pos + 12), name);
}

void WriteFsInfo(std::vector<uint8_t>& img, uint64_t pos) {
    Wl32(img, static_cast<size_t>(pos), 0x2FABF15E);
    Wl32(img, static_cast<size_t>(pos + 4), 14);           // VMFS-5.81 raw major version
    img[static_cast<size_t>(pos + 8)] = 81;
    PutString(img, static_cast<size_t>(pos + 0x1D), "datastore1");
    Wl64(img, static_cast<size_t>(pos + 0xA1), kBlock);
    Wl32(img, static_cast<size_t>(pos + 0xD1), 0x200);     // FDC cluster-group offset
    Wl32(img, static_cast<size_t>(pos + 0xD5), 2);         // FDC clusters per group
    Wl32(img, static_cast<size_t>(pos + 0xD9), 8192);
}

std::vector<uint8_t> BuildVmfsImage() {
    std::vector<uint8_t> img(kImageBytes, 0);

    // VOLINFO + single-extent LVM header. vmfs_volume.h: name @0x12,
    // vmfs_lvminfo_raw starts at volinfo+0x200.
    Wl32(img, 0x100000, 0xC001D00D);
    Wl32(img, 0x100004, 5);
    PutString(img, 0x100012, "datastore1");
    Wl64(img, 0x100200, 64 * MiB);
    Wl32(img, 0x100200 + 0x78, 0); // first_segment
    Wl32(img, 0x100200 + 0x80, 0); // last_segment
    Wl32(img, 0x100200 + 0x90, 1); // num_extents

    WriteFsInfo(img, 0x200000);              // blkid-visible probe copy
    WriteFsInfo(img, kData + 0x200000);      // operational logical copy

    // Resource bitmap geometry. FDC/PBC/SBC item payloads are small enough to
    // stay in the first 1 MiB file block; FBB entries are bitmap-only here.
    WriteBitmapHeader(img, kFdcAbs, 8, 2, 0x200, 0x800, 0x8800, 16, 1);
    WriteBitmapHeader(img, kPbcAbs, 4, 1, 0x200, 0x1000, 0x4400, 4, 1);
    WriteBitmapHeader(img, kSbcAbs, 8, 1, 0x200, 0x2000, 0x10400, 8, 1);
    WriteBitmapHeader(img, kFbbAbs, 64, 1, 0x200, static_cast<uint32_t>(kBlock),
                      0x400 + 64 * static_cast<uint32_t>(kBlock), 64, 1);

    // FDC allocation bitmap: entry 0 fully allocated; in entry 1 item 0 is the
    // live pointer-block file while items 1..7 are free (stale FD candidates).
    WriteBitmapEntry(img, kFdcAbs + 0x200, 0x10C00005, 0, 8, {0x00});
    WriteBitmapEntry(img, kFdcAbs + 0x200 + 0x400, 0x10C00005, 1, 8, {0xFE});

    // PBC/SBC item 0 allocated; every other tested item is free.
    WriteBitmapEntry(img, kPbcAbs + 0x200, 0x10C00004, 0, 4, {0xFE});
    WriteBitmapEntry(img, kSbcAbs + 0x200, 0x10C00003, 0, 8, {0xFE});

    // FBB: bit set means free. Reserve blocks 0..10 and 12..14; block 16 is a
    // reallocated data block, so a stale FD pointing only at it must be hidden.
    std::vector<uint8_t> fbbBits(8, 0xFF);
    auto clearFbb = [&](uint32_t bit) { fbbBits[bit / 8] &= static_cast<uint8_t>(~(1u << (bit % 8))); };
    for (uint32_t i = 0; i <= 10; ++i) clearFbb(i);
    for (uint32_t i = 12; i <= 14; ++i) clearFbb(i);
    clearFbb(16);
    WriteBitmapEntry(img, kFbbAbs + 0x200, 0x10C00002, 0, 64, fbbBits);

    constexpr uint32_t kDir = 2;
    constexpr uint32_t kFile = 3;
    constexpr uint32_t kMeta = 5;
    const uint32_t rootId = FdId(0, 0);
    const uint32_t fdcId = FdId(0, 1);
    const uint32_t fbbId = FdId(0, 2);
    const uint32_t pbcId = FdId(0, 3);
    const uint32_t sbcId = FdId(0, 4);
    const uint32_t vmId = FdId(0, 5);
    const uint32_t inlineId = FdId(0, 6);
    const uint32_t directId = FdId(0, 7);
    const uint32_t largeId = FdId(1, 0);
    const uint32_t delFreeId = FdId(1, 1);
    const uint32_t delReusedId = FdId(1, 2);

    // Metafile FDs. All use direct 1 MiB file blocks in this compact fixture.
    WriteFd(img, FdcItemPos(0, 1), fdcId, kMeta, 1, kBlock, kBlock, 1700000001, {FbId(4)});
    WriteFd(img, FdcItemPos(0, 2), fbbId, kMeta, 1, kBlock, kBlock, 1700000002, {FbId(7)});
    WriteFd(img, FdcItemPos(0, 3), pbcId, kMeta, 1, kBlock, kBlock, 1700000003, {FbId(5)});
    WriteFd(img, FdcItemPos(0, 4), sbcId, kMeta, 1, kBlock, kBlock, 1700000004, {FbId(6)});

    // Root directory in file block 8. Hidden metafile dirents bootstrap the
    // real resource FDs; .pb2.sf is optional for this parser.
    const std::pair<const char*, uint32_t> rootEntries[] = {
        {".", rootId}, {"..", rootId},
        {".fbb.sf", fbbId}, {".fdc.sf", fdcId}, {".pbc.sf", pbcId}, {".sbc.sf", sbcId},
        {"vm", vmId}, {"small.txt", inlineId}
    };
    for (size_t i = 0; i < std::size(rootEntries); ++i) {
        const uint32_t type = (i >= 2 && i <= 5) ? kMeta : (std::string(rootEntries[i].first) == "vm" ? kDir : kFile);
        WriteDirent(img, kRootAbs + i * 0x8C, type, rootEntries[i].second, rootEntries[i].first);
    }
    WriteFd(img, FdcItemPos(0, 0), rootId, kDir, 1, std::size(rootEntries) * 0x8C,
            kBlock, 1700000000, {FbId(8)});

    // /vm itself is deliberately sub-block backed: item 0 of .sbc.sf at file
    // offset 0x600 (header 0x200 + one 1 KiB bitmap entry).
    const std::pair<const char*, uint32_t> vmEntries[] = {
        {".", vmId}, {"..", rootId}, {"direct.bin", directId}, {"large.bin", largeId}
    };
    for (size_t i = 0; i < std::size(vmEntries); ++i) {
        WriteDirent(img, kSbcAbs + 0x600 + i * 0x8C, i < 2 ? kDir : kFile,
                    vmEntries[i].second, vmEntries[i].first);
    }
    WriteFd(img, FdcItemPos(0, 5), vmId, kDir, 2, std::size(vmEntries) * 0x8C,
            8192, 1700000010, {SbId(0, 0)});

    // Inline small file: payload starts in the FD union at +1024.
    std::vector<uint8_t> inlinePayload(700);
    for (size_t i = 0; i < inlinePayload.size(); ++i) inlinePayload[i] = static_cast<uint8_t>(i & 0xFF);
    WriteFd(img, FdcItemPos(0, 6), inlineId, kFile, 4305, inlinePayload.size(),
            8192, 1700000011, {}, inlinePayload);

    // Direct two-block file (1.5 MiB) and pointer-indirect file (2.5 MiB).
    WriteFd(img, FdcItemPos(0, 7), directId, kFile, 1, 0x180000,
            kBlock, 1700000012, {FbId(9), FbId(10)});
    WriteFd(img, FdcItemPos(1, 0), largeId, kFile, 3, 0x280000,
            kBlock, 1700000013, {PbId(0, 0)});
    Wl32(img, static_cast<size_t>(kPbcAbs + 0x600), FbId(12));
    Wl32(img, static_cast<size_t>(kPbcAbs + 0x604), FbId(13));
    Wl32(img, static_cast<size_t>(kPbcAbs + 0x608), FbId(14));

    // Stale deleted FDs. The first is still wholly unallocated; the second
    // points only at reallocated file block 16 and must be suppressed.
    WriteFd(img, FdcItemPos(1, 1), delFreeId, kFile, 1, 1000,
            kBlock, 1700000014, {FbId(15)});
    WriteFd(img, FdcItemPos(1, 2), delReusedId, kFile, 1, 1000,
            kBlock, 1700000015, {FbId(16)});
    return img;
}

struct Hit {
    uint64_t id = 0;
    uint64_t size = 0;
    bool isDir = false;
    std::vector<std::pair<uint64_t, uint64_t>> runs;
    int confidence = 0;
    int64_t mtime = 0;
};

std::map<std::string, Hit> WalkHits(DiskReader& reader, uint64_t partOffset = 0) {
    VmfsParser parser;
    EXPECT_TRUE(parser.open(reader, partOffset));
    std::map<std::string, Hit> hits;
    EXPECT_TRUE(parser.walkTree([&](const std::string& path, uint64_t id, uint64_t size, bool isDir,
                                    const std::vector<std::pair<uint64_t, uint64_t>>& runs,
                                    int confidence, int64_t mtime) {
        Hit h;
        h.id = id;
        h.size = size;
        h.isDir = isDir;
        h.runs = runs;
        h.confidence = confidence;
        h.mtime = mtime;
        hits[path] = std::move(h);
    }));
    return hits;
}

} // namespace

TEST(VmfsParserTest, ProbeDetectsVmfsAndVmfsLButParserSkipsVmfsL) {
    DiskReader reader;
    reader.attachMemoryVolume(BuildVmfsImage(), 512);
    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Vmfs);

    std::vector<uint8_t> vmfsl = BuildVmfsImage();
    Wl32(vmfsl, 0x200000, 0x2FABF15F);
    DiskReader lreader;
    lreader.attachMemoryVolume(vmfsl, 512);
    EXPECT_EQ(probeVolumeAt(lreader, 0, 512), VolumeFsKind::Vmfs);
    VmfsParser parser;
    EXPECT_FALSE(parser.open(lreader, 0));

    std::vector<uint8_t> broken = BuildVmfsImage();
    Wl32(broken, 0x200000, 0);
    DiskReader breader;
    breader.attachMemoryVolume(broken, 512);
    EXPECT_EQ(probeVolumeAt(breader, 0, 512), VolumeFsKind::Unknown);
}

TEST(VmfsParserTest, OpenParsesFsInfoAndRejectsOutOfScopeVersions) {
    DiskReader reader;
    reader.attachMemoryVolume(BuildVmfsImage(), 512);
    VmfsParser parser;
    ASSERT_TRUE(parser.open(reader, 0));
    EXPECT_EQ(parser.volumeInfo().name, "datastore1");
    EXPECT_EQ(parser.volumeInfo().numExtents, 1u);
    EXPECT_EQ(parser.fsInfo().label, "datastore1");
    EXPECT_EQ(parser.fsInfo().volumeVersion, 14u);
    EXPECT_EQ(parser.fsInfo().version, 81u);
    EXPECT_EQ(parser.fsInfo().blockSize, kBlock);
    EXPECT_EQ(parser.fsInfo().subblockSize, 8192u);

    for (uint32_t version : {3u, 7u}) {
        std::vector<uint8_t> img = BuildVmfsImage();
        Wl32(img, 0x100004, version);
        DiskReader r;
        r.attachMemoryVolume(img, 512);
        VmfsParser p;
        EXPECT_FALSE(p.open(r, 0)) << "volinfo version " << version;
    }
    // VMFS-6 (volinfo version 6) and multi-extent extent-0 are now supported.
    {
        std::vector<uint8_t> v6 = BuildVmfsImage();
        Wl32(v6, 0x100004, 6u);
        DiskReader r6;
        r6.attachMemoryVolume(v6, 512);
        VmfsParser p6;
        EXPECT_TRUE(p6.open(r6, 0));
        EXPECT_EQ(p6.volumeInfo().version, 6u);
    }
    std::vector<uint8_t> multi = BuildVmfsImage();
    Wl32(multi, 0x100200 + 0x90, 2);
    DiskReader mr;
    mr.attachMemoryVolume(multi, 512);
    VmfsParser mp;
    EXPECT_TRUE(mp.open(mr, 0));
    EXPECT_EQ(mp.volumeInfo().numExtents, 2u);
}

TEST(VmfsParserTest, WalksFlatAndSubBlockDirectoriesAndAllBlockTypes) {
    DiskReader reader;
    reader.attachMemoryVolume(BuildVmfsImage(), 512);
    const auto hits = WalkHits(reader);

    ASSERT_TRUE(hits.count("/vmfs-vol-name/datastore1"));
    ASSERT_TRUE(hits.count("/"));
    ASSERT_TRUE(hits.count("/vm"));
    ASSERT_TRUE(hits.count("/small.txt"));
    ASSERT_TRUE(hits.count("/vm/direct.bin"));
    ASSERT_TRUE(hits.count("/vm/large.bin"));
    EXPECT_EQ(hits.count("/.fbb.sf"), 0u);
    EXPECT_EQ(hits.count("/vmfs-deleted/fd-00000044"), 0u);

    const Hit& small = hits.at("/small.txt");
    EXPECT_EQ(small.size, 700u);
    const std::vector<std::pair<uint64_t, uint64_t>> smallRuns = {
        {kData + 4 * MiB + 0x3E00, 700}
    };
    EXPECT_EQ(small.runs, smallRuns);

    const Hit& direct = hits.at("/vm/direct.bin");
    const std::vector<std::pair<uint64_t, uint64_t>> directRuns = {
        {kData + 9 * MiB, 0x180000}
    };
    EXPECT_EQ(direct.runs, directRuns);
    EXPECT_EQ(direct.mtime, 1700000012);

    const Hit& large = hits.at("/vm/large.bin");
    const std::vector<std::pair<uint64_t, uint64_t>> largeRuns = {
        {kData + 12 * MiB, 0x280000}
    };
    EXPECT_EQ(large.runs, largeRuns);
}

TEST(VmfsParserTest, DeletedSweepEmitsFreeFdAndSuppressesReusedBlocks) {
    DiskReader reader;
    reader.attachMemoryVolume(BuildVmfsImage(), 512);
    const auto hits = WalkHits(reader);
    ASSERT_TRUE(hits.count("/vmfs-deleted/fd-00400044"));
    EXPECT_EQ(hits.count("/vmfs-deleted/fd-00800044"), 0u);
    const Hit& del = hits.at("/vmfs-deleted/fd-00400044");
    EXPECT_EQ(del.size, 1000u);
    const std::vector<std::pair<uint64_t, uint64_t>> delRuns = {
        {kData + 15 * MiB, 1000}
    };
    EXPECT_EQ(del.runs, delRuns);
    EXPECT_GE(del.confidence, 55);
}

TEST(VmfsParserTest, DeletedSweepSuppressesFdStillPresentInNamespace) {
    std::vector<uint8_t> img = BuildVmfsImage();
    // Corrupt consistency on purpose: entry1/item0 is the live large.bin FD,
    // but mark it free. Namespace membership must win over the bitmap bit.
    const size_t bitPos = static_cast<size_t>(kFdcAbs + 0x200 + 0x400 + 528);
    img[bitPos] |= 0x01;
    DiskReader reader;
    reader.attachMemoryVolume(img, 512);
    const auto hits = WalkHits(reader);
    ASSERT_TRUE(hits.count("/vm/large.bin"));
    EXPECT_EQ(hits.count("/vmfs-deleted/fd-00000044"), 0u);
}

TEST(VmfsParserTest, UnreadableRootFdEmitsSentinelRatherThanEmptyTree) {
    DiskReader reader;
    reader.attachMemoryVolume(BuildVmfsImage(), 512);
    const uint64_t rootFdAbs = FdcItemPos(0, 0);
    reader.setMemoryFaultRange(rootFdAbs / 512, 4);
    const auto hits = WalkHits(reader);
    EXPECT_TRUE(hits.count("/vmfs-fd-unread/"));
    EXPECT_EQ(hits.count("/"), 0u);
}

TEST(VmfsParserTest, UnreadableSubBlockDirectoryEmitsDirSentinel) {
    DiskReader reader;
    reader.attachMemoryVolume(BuildVmfsImage(), 512);
    const uint64_t vmDirDataAbs = kSbcAbs + 0x600;
    reader.setMemoryFaultRange(vmDirDataAbs / 512, 1);
    const auto hits = WalkHits(reader);
    EXPECT_TRUE(hits.count("/vmfs-dir-unread/"));
    EXPECT_TRUE(hits.count("/vm"));
    EXPECT_EQ(hits.count("/vm/direct.bin"), 0u);
}

TEST(VmfsParserTest, NonZeroPartitionOffsetIsHonored) {
    constexpr uint64_t partOff = 512 * 1024;
    std::vector<uint8_t> inner = BuildVmfsImage();
    std::vector<uint8_t> disk(partOff + inner.size(), 0);
    std::copy(inner.begin(), inner.end(), disk.begin() + static_cast<size_t>(partOff));
    DiskReader reader;
    reader.attachMemoryVolume(disk, 512);
    EXPECT_EQ(probeVolumeAt(reader, partOff, 512), VolumeFsKind::Vmfs);
    VmfsParser parser;
    ASSERT_TRUE(parser.open(reader, partOff));
    const auto hits = WalkHits(reader, partOff);
    ASSERT_TRUE(hits.count("/vm/direct.bin"));
    EXPECT_EQ(hits.at("/vm/direct.bin").runs.front().first, kData + 9 * MiB);
}

TEST(VmfsParserTest, UnallocatedRangesComeFromFbbFreeBits) {
    DiskReader reader;
    reader.attachMemoryVolume(BuildVmfsImage(), 512);
    const auto ranges = buildUnallocatedRanges(reader, VolumeFsKind::Vmfs, 0, 64 * MiB);
    ASSERT_EQ(ranges.size(), 3u);
    auto expectRange = [&](size_t i, uint64_t firstBlock, uint64_t blocks) {
        const uint64_t start = (kData + firstBlock * MiB) / 512;
        EXPECT_EQ(ranges[i].start, start);
        EXPECT_EQ(ranges[i].count, blocks * MiB / 512);
    };
    expectRange(0, 11, 1);
    expectRange(1, 15, 1);
    expectRange(2, 17, 30); // 17..46, clipped at the 64 MiB volume end
}

TEST(VmfsParserTest, LostPartitionScannerFindsVmfsAndLvmSize) {
    DiskReader reader;
    reader.attachMemoryVolume(BuildVmfsImage(), 512);
    PartitionScanner scanner(&reader);
    const auto parts = scanner.scanForPartitions();
    ASSERT_FALSE(parts.empty());
    bool found = false;
    for (const auto& p : parts) {
        if (p.type == "VMFS" && p.startSector == 0) {
            found = true;
            EXPECT_EQ(p.sizeInSectors, 64 * MiB / 512);
        }
    }
    EXPECT_TRUE(found);
}

TEST(VmfsParserTest, ScanCoordinatorEmitsExactUnalignedRuns) {
    DiskReader reader;
    reader.attachMemoryVolume(BuildVmfsImage(), 512);
    std::vector<FileRecord> records;
    std::atomic<bool> running{true};
    runQuickScan(reader, [&](const FileRecord& fr) { records.push_back(fr); },
                 [](uint64_t, uint64_t) {}, &running);

    auto find = [&](const std::string& path) -> const FileRecord* {
        for (const auto& fr : records) if (fr.path == path) return &fr;
        return nullptr;
    };
    const FileRecord* small = find("/small.txt");
    ASSERT_NE(small, nullptr);
    EXPECT_EQ(small->source, "vmfs_fd");
    ASSERT_EQ(small->runs.size(), 1u);
    const uint64_t smallAbs = kData + 4 * MiB + 0x3E00;
    EXPECT_EQ(small->runs[0].startSector, smallAbs / 512);
    EXPECT_EQ(small->runs[0].byteOffset, smallAbs % 512);
    EXPECT_EQ(small->runs[0].byteCount, 700u);
    EXPECT_EQ(small->runs[0].sectorCount, (smallAbs % 512 + 700 + 511) / 512);

    const FileRecord* direct = find("/vm/direct.bin");
    ASSERT_NE(direct, nullptr);
    ASSERT_EQ(direct->runs.size(), 1u);
    EXPECT_EQ(direct->runs[0].byteOffset, 0u);
    EXPECT_EQ(direct->runs[0].byteCount, 0x180000u);
    EXPECT_EQ(direct->startSector, (kData + 9 * MiB) / 512);

    const FileRecord* deleted = find("/vmfs-deleted/fd-00400044");
    ASSERT_NE(deleted, nullptr);
    EXPECT_EQ(deleted->source, "vmfs_deleted");
    EXPECT_EQ(deleted->status, 0);
}

TEST(VmfsParserTest, Vmfs6SixtyFourBitPointersAnd512MibLfb) {
    // Full VMFS-6 datastore fixture:
    //   - volinfo version = 6, 4 KiB FDs (0x1000), 1 MiB SFB / 512 MiB LFB, 64 KiB sub-blocks
    //   - 64-bit Le64 block IDs in FD blocks[] (@+1024, 8B/slot) and .pbc.sf pointer blocks (8B/slot)
    //   - Direct 64-bit FB (>32-bit block ID), indirect 64-bit PB SFB, direct 512 MiB LFB,
    //     and indirect 64-bit PB thin VMDK mixing LFB + sparse hole.
    constexpr uint64_t kLfbSize = 512ull * MiB;
    constexpr uint32_t kVmfs6FdSize = 0x1000;
    std::vector<uint8_t> img(kImageBytes, 0);

    // VOLINFO version 6 + single-extent LVM header
    Wl32(img, 0x100000, 0xC001D00D);
    Wl32(img, 0x100004, 6); // VMFS-6!
    PutString(img, 0x100012, "datastore6");
    Wl64(img, 0x100200, 64 * MiB);
    Wl32(img, 0x100200 + 0x78, 0);
    Wl32(img, 0x100200 + 0x80, 0);
    Wl32(img, 0x100200 + 0x90, 1);

    auto writeFsInfo6 = [&](uint64_t pos) {
        Wl32(img, static_cast<size_t>(pos), 0x2FABF15E);
        Wl32(img, static_cast<size_t>(pos + 4), 24); // VMFS-6.82 raw major
        img[static_cast<size_t>(pos + 8)] = 82;
        PutString(img, static_cast<size_t>(pos + 0x1D), "datastore6");
        Wl64(img, static_cast<size_t>(pos + 0xA1), kBlock); // 1 MiB SFB
        Wl32(img, static_cast<size_t>(pos + 0xD1), 0x200);
        Wl32(img, static_cast<size_t>(pos + 0xD5), 2);
        Wl32(img, static_cast<size_t>(pos + 0xD9), 65536);  // 64 KiB sub-blocks
    };
    writeFsInfo6(0x200000);
    writeFsInfo6(kData + 0x200000);

    // FDC geometry for 4 KiB VMFS-6 FDs: itemsPerEntry=8, entriesPerArea=2, dataSize=0x1000
    auto fdc6Pos = [&](uint32_t entry, uint32_t item) -> uint64_t {
        const uint32_t linear = entry * 8u + item;
        return kFdcAbs + 0x200 + 2 * 0x400 + static_cast<uint64_t>(linear) * kVmfs6FdSize;
    };
    WriteBitmapHeader(img, kFdcAbs, 8, 2, 0x200, kVmfs6FdSize, 2 * 0x400 + 16 * kVmfs6FdSize, 16, 1);
    WriteBitmapHeader(img, kPbcAbs, 4, 1, 0x200, 0x1000, 0x4400, 4, 1);
    WriteBitmapHeader(img, kSbcAbs, 8, 1, 0x200, 65536, 0x400 + 8 * 65536, 8, 1);
    WriteBitmapHeader(img, kFbbAbs, 64, 1, 0x200, static_cast<uint32_t>(kBlock),
                      0x400 + 64 * static_cast<uint32_t>(kBlock), 64, 1);

    WriteBitmapEntry(img, kFdcAbs + 0x200, 0x10C00005, 0, 8, {0x00});
    WriteBitmapEntry(img, kFdcAbs + 0x200 + 0x400, 0x10C00005, 1, 8, {0xFE});
    WriteBitmapEntry(img, kPbcAbs + 0x200, 0x10C00004, 0, 4, {0xFC}); // PB items 0 and 1 allocated
    WriteBitmapEntry(img, kSbcAbs + 0x200, 0x10C00003, 0, 8, {0xFF});
    WriteBitmapEntry(img, kFbbAbs + 0x200, 0x10C00002, 0, 64, std::vector<uint8_t>(8, 0x00));

    auto fb64 = [](uint64_t item) -> uint64_t { return (item << 6) | 1ull; };
    auto lfb64 = [](uint64_t item) -> uint64_t { return (item << 6) | 6ull; };
    auto writeFd6 = [&](uint64_t pos, uint32_t id, uint32_t type, uint32_t zla,
                        uint64_t size, uint64_t blkSize, std::initializer_list<uint64_t> blocks64) {
        Wl32(img, static_cast<size_t>(pos), 0x10C00001);
        Wl64(img, static_cast<size_t>(pos + 4), pos);
        Wl32(img, static_cast<size_t>(pos + 512), id);
        Wl32(img, static_cast<size_t>(pos + 516), 1);
        Wl32(img, static_cast<size_t>(pos + 520), type == 2 ? 2 : 1);
        Wl32(img, static_cast<size_t>(pos + 524), type);
        Wl32(img, static_cast<size_t>(pos + 528), 0);
        Wl64(img, static_cast<size_t>(pos + 532), size);
        Wl64(img, static_cast<size_t>(pos + 540), blkSize);
        Wl64(img, static_cast<size_t>(pos + 548), static_cast<uint64_t>(blocks64.size()));
        Wl32(img, static_cast<size_t>(pos + 556), 1700000100u);
        Wl32(img, static_cast<size_t>(pos + 580), zla);
        size_t n = 0;
        for (uint64_t b : blocks64) {
            Wl64(img, static_cast<size_t>(pos + 1024 + n * 8), b); // 64-bit VMFS-6 block IDs!
            ++n;
        }
    };

    constexpr uint32_t kDir = 2;
    constexpr uint32_t kFile = 3;
    constexpr uint32_t kMeta = 5;
    const uint32_t rootId = FdId(0, 0);
    const uint32_t fdcId = FdId(0, 1);
    const uint32_t fbbId = FdId(0, 2);
    const uint32_t pbcId = FdId(0, 3);
    const uint32_t sbcId = FdId(0, 4);
    const uint32_t highFbId = FdId(0, 5);
    const uint32_t pbSfbId = FdId(0, 6);
    const uint32_t lfbDirectId = FdId(0, 7);
    const uint32_t lfbPbThinId = FdId(1, 0);

    writeFd6(fdc6Pos(0, 1), fdcId, kMeta, 1, kBlock, kBlock, {fb64(4)});
    writeFd6(fdc6Pos(0, 2), fbbId, kMeta, 1, kBlock, kBlock, {fb64(7)});
    writeFd6(fdc6Pos(0, 3), pbcId, kMeta, 1, kBlock, kBlock, {fb64(5)});
    writeFd6(fdc6Pos(0, 4), sbcId, kMeta, 1, kBlock, kBlock, {fb64(6)});

    const std::pair<const char*, uint32_t> rootEntries[] = {
        {".", rootId}, {"..", rootId},
        {".fbb.sf", fbbId}, {".fdc.sf", fdcId}, {".pbc.sf", pbcId}, {".sbc.sf", sbcId},
        {"high64.bin", highFbId}, {"pb64_sfb.bin", pbSfbId},
        {"disk_direct.vmdk", lfbDirectId}, {"disk_pb_thin.vmdk", lfbPbThinId}
    };
    for (size_t i = 0; i < std::size(rootEntries); ++i) {
        const uint32_t type = (i >= 2 && i <= 5) ? kMeta : (i < 2 ? kDir : kFile);
        WriteDirent(img, kRootAbs + i * 0x8C, type, rootEntries[i].second, rootEntries[i].first);
    }
    writeFd6(fdc6Pos(0, 0), rootId, kDir, 1, std::size(rootEntries) * 0x8C, kBlock, {fb64(8)});

    // 1. Direct 64-bit FB address exceeding 32-bit block ID range: item = (1 << 27) + 3
    const uint64_t highItem = (1ull << 27) + 3ull;
    writeFd6(fdc6Pos(0, 5), highFbId, kFile, 1, 2 * kBlock, kBlock, {fb64(highItem), fb64(highItem + 1)});

    // 2. Indirect 64-bit PB mapping two 1 MiB SFBs (8 bytes per entry in .pbc.sf item 0 at +0x600)
    writeFd6(fdc6Pos(0, 6), pbSfbId, kFile, 3, 0x180000, kBlock, {static_cast<uint64_t>(PbId(0, 0))});
    Wl64(img, static_cast<size_t>(kPbcAbs + 0x600 + 0), fb64(12));
    Wl64(img, static_cast<size_t>(kPbcAbs + 0x600 + 8), fb64(13));

    // 3. Direct 512 MiB LFB file (zla = 6, blkSize = 512 MiB, 2 non-contiguous LFBs: items 2 and 5)
    writeFd6(fdc6Pos(0, 7), lfbDirectId, kFile, 6, 2 * kLfbSize, kLfbSize, {lfb64(2), lfb64(5)});

    // 4. Indirect 64-bit PB thin VMDK mixing LFB + sparse zero slot + LFB (PB item 1 at +0x1600)
    writeFd6(fdc6Pos(1, 0), lfbPbThinId, kFile, 3, 3 * kLfbSize, kLfbSize, {static_cast<uint64_t>(PbId(0, 1))});
    Wl64(img, static_cast<size_t>(kPbcAbs + 0x600 + 0x1000 + 0), lfb64(4));
    Wl64(img, static_cast<size_t>(kPbcAbs + 0x600 + 0x1000 + 8), 0ull); // sparse 512 MiB hole
    Wl64(img, static_cast<size_t>(kPbcAbs + 0x600 + 0x1000 + 16), lfb64(7));

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    const auto hits = WalkHits(reader);

    ASSERT_TRUE(hits.count("/high64.bin"));
    const std::vector<std::pair<uint64_t, uint64_t>> expectHigh = {
        {kData + highItem * kBlock, 2 * kBlock}
    };
    EXPECT_EQ(hits.at("/high64.bin").runs, expectHigh)
        << "VMFS-6 64-bit FB block IDs must not truncate upper 32 bits";

    ASSERT_TRUE(hits.count("/pb64_sfb.bin"));
    const std::vector<std::pair<uint64_t, uint64_t>> expectPb = {
        {kData + 12 * kBlock, 0x180000}
    };
    EXPECT_EQ(hits.at("/pb64_sfb.bin").runs, expectPb)
        << "VMFS-6 pointer blocks must stride by 8 bytes (Le64)";

    ASSERT_TRUE(hits.count("/disk_direct.vmdk"));
    const std::vector<std::pair<uint64_t, uint64_t>> expectLfbDirect = {
        {kData + 2 * kLfbSize, kLfbSize},
        {kData + 5 * kLfbSize, kLfbSize}
    };
    EXPECT_EQ(hits.at("/disk_direct.vmdk").runs, expectLfbDirect)
        << "VMFS-6 direct 512 MiB LFB file must emit real 512 MiB data runs";

    ASSERT_TRUE(hits.count("/disk_pb_thin.vmdk"));
    const std::vector<std::pair<uint64_t, uint64_t>> expectLfbThin = {
        {kData + 4 * kLfbSize, kLfbSize},
        {UINT64_MAX, kLfbSize},
        {kData + 7 * kLfbSize, kLfbSize}
    };
    EXPECT_EQ(hits.at("/disk_pb_thin.vmdk").runs, expectLfbThin)
        << "VMFS-6 64-bit PB thin VMDK must map 512 MiB LFBs and preserve sparse holes";
}
