// Btrfs parser tests — fixtures encode the REAL on-disk layout from
// include/uapi/linux/btrfs_tree.h (kernel header), not parser assumptions.
#include "byteback_fs.h"
#include "byteback_recovery.h"
#include "test_temp_path.h"
#include "zlib.h"
#include "lzokay.hpp"
#include "byteback_io.h"
#include "fixtures/volume_fixtures.h"
#include <gtest/gtest.h>
#include <cstring>
#include <vector>
#include <fstream>
#include <filesystem>

using namespace byteback;

namespace {

constexpr uint32_t kNode = 4096;
constexpr uint32_t kSb = 64 * 1024;

void w64(std::vector<uint8_t>& b, size_t o, uint64_t v) {
    for (int i = 0; i < 8; ++i) b[o + i] = static_cast<uint8_t>(v >> (8 * i));
}
void w32(std::vector<uint8_t>& b, size_t o, uint32_t v) {
    b[o] = v & 0xFF; b[o+1] = (v>>8)&0xFF; b[o+2] = (v>>16)&0xFF; b[o+3] = (v>>24)&0xFF;
}
void w16(std::vector<uint8_t>& b, size_t o, uint16_t v) { b[o] = v & 0xFF; b[o+1] = (v>>8)&0xFF; }

// disk_key {oid u64, type u8, off u64}
void diskKey(std::vector<uint8_t>& b, size_t o, uint64_t oid, uint8_t type, uint64_t off) {
    w64(b, o, oid); b[o + 8] = type; w64(b, o + 9, off);
}

// btrfs_header @node start: bytenr@0x30, fsid@0x20, generation@0x50,
// owner@0x58, nritems@0x60, level@0x64.
void nodeHeader(std::vector<uint8_t>& b, size_t base, uint64_t bytenr, uint64_t gen,
                uint64_t owner, uint32_t nritems, uint8_t level, const uint8_t* fsid) {
    std::memcpy(b.data() + base + 0x20, fsid, 16);
    w64(b, base + 0x30, bytenr);
    w64(b, base + 0x50, gen);
    w64(b, base + 0x58, owner);
    w32(b, base + 0x60, nritems);
    b[base + 0x64] = level;
}

// Leaf item: 25B TOC entry at +101; data at 101 + offset.
struct LeafItem { uint64_t oid; uint8_t type; uint64_t koff; std::vector<uint8_t> data; };
void leaf(std::vector<uint8_t>& b, size_t base, uint64_t bytenr, uint64_t gen, uint64_t owner,
          const std::vector<LeafItem>& items, const uint8_t* fsid) {
    nodeHeader(b, base, bytenr, gen, owner, static_cast<uint32_t>(items.size()), 0, fsid);
    // Real leaf layout: TOC grows forward from +101, item DATA grows backward
    // from end of node; item.offset is relative to end-of-header (+101).
    uint32_t dataTail = kNode - 101;
    for (size_t i = 0; i < items.size(); ++i) {
        const auto& it = items[i];
        dataTail -= static_cast<uint32_t>(it.data.size());
        size_t e = base + 101 + i * 25;
        diskKey(b, e, it.oid, it.type, it.koff);
        w32(b, e + 17, dataTail);
        w32(b, e + 21, static_cast<uint32_t>(it.data.size()));
        std::memcpy(b.data() + base + 101 + dataTail, it.data.data(), it.data.size());
    }
}

std::vector<uint8_t> inodeItem(uint64_t size, uint32_t mode, int64_t mtime, int64_t otime) {
    // Real struct btrfs_inode_item is 160 bytes (include/uapi/linux/btrfs_tree.h):
    // atime@112, ctime@124, mtime@136, otime@148.
    std::vector<uint8_t> d(160, 0);
    w64(d, 0, 7);        // generation
    w64(d, 16, size);
    w32(d, 40, 1);       // nlink
    w32(d, 52, mode);
    w64(d, 112, 1700000001ull); // atime
    w64(d, 124, 1700000002ull); // ctime
    w64(d, 136, static_cast<uint64_t>(mtime));
    w64(d, 148, static_cast<uint64_t>(otime));
    return d;
}

std::vector<uint8_t> inodeRef(const std::string& name) {
    std::vector<uint8_t> d(10 + name.size());
    w64(d, 0, 1);                       // index
    w16(d, 8, static_cast<uint16_t>(name.size()));
    std::memcpy(d.data() + 10, name.data(), name.size());
    return d;
}

std::vector<uint8_t> extentData(uint64_t diskBytenr, uint64_t off, uint64_t numBytes,
                                uint8_t compr = 0, uint64_t diskNumBytes = 0) {
    std::vector<uint8_t> d(53, 0);
    w64(d, 0, 7);
    w64(d, 8, numBytes);   // ram_bytes
    d[16] = compr;
    d[20] = 1;             // REGULAR
    w64(d, 21, diskBytenr);
    w64(d, 29, diskNumBytes ? diskNumBytes : numBytes);  // disk_num_bytes
    w64(d, 37, off);
    w64(d, 45, numBytes);
    return d;
}

std::vector<uint8_t> rootItem(uint64_t bytenr, uint8_t level) {
    // Real struct btrfs_root_item: 160B inode + generation@160 + root_dirid@168 + bytenr@176 + level@238.
    std::vector<uint8_t> d(439, 0);
    w64(d, 160, 7);        // generation (after 160B inode item)
    w64(d, 176, bytenr);
    d[238] = level;
    return d;
}

std::vector<uint8_t> dirItem(uint64_t childOid, const std::string& name, uint8_t dtype = 1) {
    std::vector<uint8_t> d(30 + name.size());
    diskKey(d, 0, childOid, dtype, 0);   // location
    w64(d, 17, 7);
    w16(d, 27, static_cast<uint16_t>(name.size()));
    d[29] = dtype == 132 ? 2 : 1;        // FT_DIR : FT_REG_FILE — keep simple
    std::memcpy(d.data() + 30, name.data(), name.size());
    return d;
}

// Multi-stripe chunk record: type bits per BTRFS_BLOCK_GROUP_*, stripes as
// (devid, phys offset) pairs.
std::vector<uint8_t> chunkRecordMulti(uint64_t logical, uint64_t length, uint64_t type,
                                      uint64_t stripeLen,
                                      const std::vector<std::pair<uint64_t, uint64_t>>& stripes) {
    std::vector<uint8_t> d(17 + 48 + stripes.size() * 32, 0);
    diskKey(d, 0, 256, 228, logical);
    w64(d, 17 + 0, length);
    w64(d, 17 + 8, 3);
    w64(d, 17 + 16, stripeLen);
    w64(d, 17 + 24, type);
    w16(d, 17 + 44, static_cast<uint16_t>(stripes.size()));
    for (size_t i = 0; i < stripes.size(); ++i) {
        w64(d, 17 + 48 + i * 32, stripes[i].first);   // devid
        w64(d, 17 + 48 + i * 32 + 8, stripes[i].second); // stripe.offset
    }
    return d;
}

// Single-stripe chunk {key + btrfs_chunk}: logical=keyOff, phys=stripeOff.
std::vector<uint8_t> chunkRecord(uint64_t logical, uint64_t length, uint64_t phys) {
    // key(17) + btrfs_chunk(48 + num_stripes*32); first stripe inline at +48.
    std::vector<uint8_t> d(17 + 48 + 32, 0);
    diskKey(d, 0, 256, 228, logical);      // FIRST_CHUNK_TREE_OID, CHUNK_ITEM
    w64(d, 17 + 0, length);
    w64(d, 17 + 8, 3);                     // owner = chunk tree
    w64(d, 17 + 16, 65536);                // stripe_len
    w64(d, 17 + 24, 1);                    // type SINGLE
    w16(d, 17 + 44, 1);                    // num_stripes
    w64(d, 17 + 48, 1);                    // devid
    w64(d, 17 + 56, phys);                 // stripe.offset
    return d;
}

// Build a single-device btrfs volume.
// Chunk map: logical [0x100000,+8MiB) -> physical [0x200000,+8MiB)
// Root tree @logical 0x100000, FS tree @logical 0x101000.
struct Vol {
    std::vector<uint8_t> img;
    static constexpr uint64_t kMapLen = 8ull << 20;
    static constexpr uint64_t kPhysBase = 0x200000;
    static constexpr uint64_t kLogBase = 0x100000;
};

// btrfs_root_ref data: dirid u64 + sequence u64 + name_len u16 + name.
std::vector<uint8_t> rootRef(const std::string& name) {
    std::vector<uint8_t> d(18 + name.size(), 0);
    w64(d, 0, 6);  // dirid
    w64(d, 8, 1);  // sequence
    w16(d, 16, static_cast<uint16_t>(name.size()));
    std::memcpy(d.data() + 18, name.data(), name.size());
    return d;
}

// when withCompressed: adds ino 400 "packed.bin" — a 6000-byte zlib-compressed
// extent at logical 0x380000 (disk_num_bytes = compressed span, num_bytes = 6000).
// when withSubvol: adds subvolume tree oid 257 named "home" (ROOT_REF) whose
// fs tree at logical 0x104000 holds ino 500 "user.txt" with inline data.
Vol makeVolume(bool withCompressed = false, bool withSubvol = false) {
    Vol v;
    v.img.resize(kSb + 4096 + Vol::kPhysBase + Vol::kMapLen, 0);

    uint8_t fsid[16];
    for (int i = 0; i < 16; ++i) fsid[i] = static_cast<uint8_t>(0xA0 + i);

    // --- superblock @64KiB ---
    size_t s = kSb;
    std::memcpy(v.img.data() + s + 0x20, fsid, 16);
    w64(v.img, s + 0x30, kSb);               // bytenr
    w64(v.img, s + 0x40, 0x4D5F53665248425Full); // "_BHRfS_M"
    w64(v.img, s + 0x48, 10);                // generation
    w64(v.img, s + 0x50, Vol::kLogBase);     // root (root tree)
    w64(v.img, s + 0x58, 0);                 // chunk_root (sys array suffices)
    w64(v.img, s + 0x70, Vol::kMapLen * 2);  // total_bytes
    w32(v.img, s + 0x90, 512);               // sectorsize
    w32(v.img, s + 0x94, kNode);             // nodesize
    auto cr = chunkRecord(Vol::kLogBase, Vol::kMapLen, Vol::kPhysBase);
    w32(v.img, s + 0xA0, static_cast<uint32_t>(cr.size())); // sys_chunk_array_size
    std::memcpy(v.img.data() + s + 0x32B, cr.data(), cr.size());

    // Backup root[0]: older-generation fs_root at logical +0x2000, gen 7.
    w64(v.img, s + 0xB2B + 48, Vol::kLogBase + 0x2000); // fs_root
    w64(v.img, s + 0xB2B + 56, 7);                      // fs_root_gen (staleGen)

    auto at = [&](uint64_t logical) { return Vol::kPhysBase + (logical - Vol::kLogBase); };

    // --- root tree leaf @logical 0x100000: ROOT_ITEM oid 5 -> 0x101000 ---
    std::vector<LeafItem> rootItems = {{5, 132, 0, rootItem(Vol::kLogBase + 0x1000, 0)}};
    if (withSubvol) {
        // ROOT_REF: key.oid = parent tree (5), key.offset = child subvol (257)
        rootItems.push_back({5, 156, 257, rootRef("home")});
        rootItems.push_back({257, 132, 0, rootItem(Vol::kLogBase + 0x4000, 0)});
    }
    leaf(v.img, at(Vol::kLogBase), Vol::kLogBase, 10, 1, rootItems, fsid);
    if (withSubvol) {
        // subvolume fs tree: ino 500 "user.txt" under root dir (6), inline data
        const std::string content = "hello subvolume";
        std::vector<uint8_t> inl(21 + content.size(), 0);
        w64(inl, 0, 7);
        w64(inl, 8, content.size()); // ram_bytes
        inl[16] = 0;                 // compression none
        inl[20] = 0;                 // INLINE
        std::memcpy(inl.data() + 21, content.data(), content.size());
        leaf(v.img, at(Vol::kLogBase + 0x4000), Vol::kLogBase + 0x4000, 10, 257,
             {
                 {500, 1, 0, inodeItem(content.size(), 0x8000 | 0644, 1700000400, 1700000070)},
                 {500, 12, 6, inodeRef("user.txt")},
                 {6, 84, 0, dirItem(500, "user.txt")},
                 {500, 108, 0, inl},
             }, fsid);
    }

    // compress the fixture payload up front so the leaf builder can use its size
    std::vector<uint8_t> plainPayload(6000);
    for (size_t i = 0; i < plainPayload.size(); ++i)
        plainPayload[i] = static_cast<uint8_t>((i / 128) * 41 + 9);
    uLongf pbound = compressBound(static_cast<uLong>(plainPayload.size()));
    std::vector<uint8_t> zpayload(pbound);
    uLongf zlen = pbound;
    compress2(zpayload.data(), &zlen, plainPayload.data(), static_cast<uLong>(plainPayload.size()), 6);
    zpayload.resize(zlen);

    // --- fs tree leaf @0x101000: live files ---
    std::vector<LeafItem> liveItems = {
        // dir ino 256 "docs" under root (6)
        {256, 1, 0, inodeItem(0, 0x4000 | 0755, 1700000100, 1700000100)},
        {256, 12, 6, inodeRef("docs")},
        {6, 84, 0, dirItem(256, "docs")},
        // file ino 257 "report.pdf" under docs(256), extent at
        // logical 0x300000 -> physical via chunk map, 8192 bytes
        {257, 1, 0, inodeItem(8192, 0x8000 | 0644, 1700000200, 1700000050)},
        {257, 12, 256, inodeRef("report.pdf")},
        {256, 84, 0, dirItem(257, "report.pdf")},
        {257, 108, 0, extentData(Vol::kLogBase + 0x200000, 0, 8192)},
    };
    if (withCompressed) {
        liveItems.push_back({400, 1, 0, inodeItem(6000, 0x8000 | 0644, 1700000300, 1700000060)});
        liveItems.push_back({400, 12, 256, inodeRef("packed.bin")});
        liveItems.push_back({256, 84, 0, dirItem(400, "packed.bin")});
        liveItems.push_back({400, 108, 0, extentData(Vol::kLogBase + 0x280000, 0, 6000, 1, zpayload.size())});
    }
    leaf(v.img, at(Vol::kLogBase + 0x1000), Vol::kLogBase + 0x1000, 10, 5, liveItems, fsid);
    if (withCompressed)
        std::memcpy(v.img.data() + at(Vol::kLogBase + 0x280000), zpayload.data(), zpayload.size());

    // --- stale fs tree @0x102000 (gen 7): file deleted since then ---
    leaf(v.img, at(Vol::kLogBase + 0x2000), Vol::kLogBase + 0x2000, 7, 5,
         {
             {256, 1, 0, inodeItem(0, 0x4000 | 0755, 1700000100, 1700000100)},
             {256, 12, 6, inodeRef("docs")},
             {257, 1, 0, inodeItem(8192, 0x8000 | 0644, 1700000200, 1700000050)},
             {257, 12, 256, inodeRef("report.pdf")},
             // deleted file ino 300 "gone.txt" — absent from live tree
             {300, 1, 0, inodeItem(512, 0x8000 | 0644, 1700000000, 1700000000)},
             {300, 12, 256, inodeRef("gone.txt")},
             {300, 108, 0, extentData(Vol::kLogBase + 0x300000, 0, 512)},
         }, fsid);

    // Payload so extents are real bytes.
    std::memset(v.img.data() + at(Vol::kLogBase + 0x200000), 0x55, 8192);
    std::memset(v.img.data() + at(Vol::kLogBase + 0x300000), 0x66, 512);
    return v;
}

std::vector<FileRecord> runScan(std::vector<uint8_t> img) {
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    std::vector<FileRecord> out;
    BtrfsParser p;
    EXPECT_TRUE(p.scanAt(reader, [&](const FileRecord& fr) { out.push_back(fr); }, nullptr, 0));
    return out;
}

const FileRecord* findByName(const std::vector<FileRecord>& v, const std::string& n) {
    for (const auto& r : v) if (r.name == n || r.name.size() > n.size() && r.name.compare(r.name.size() - n.size(), n.size(), n) == 0) return &r;
    return nullptr;
}

} // namespace

TEST(BtrfsParser, VolumeRecordEmitted) {
    auto recs = runScan(makeVolume().img);
    const FileRecord* vol = findByName(recs, "Btrfs_Volume");
    ASSERT_NE(vol, nullptr);
    EXPECT_EQ(vol->source, "btrfs_volume");
    EXPECT_GT(vol->sizeBytes, 0u);
}

TEST(BtrfsParser, LiveFileRealPathAndRuns) {
    auto recs = runScan(makeVolume().img);
    const FileRecord* f = findByName(recs, "report.pdf");
    ASSERT_NE(f, nullptr);
    EXPECT_EQ(f->status, 1);
    EXPECT_EQ(f->path, "/docs/report.pdf");
    EXPECT_EQ(f->sizeBytes, 8192u);
    EXPECT_EQ(f->modifiedAt, 1700000200);
    EXPECT_EQ(f->createdAt, 1700000050);
    ASSERT_EQ(f->runs.size(), 1u);
    // logical 0x300000 -> phys 0x400000 (map base delta), in sectors /512
    EXPECT_EQ(f->runs[0].startSector, (Vol::kPhysBase + 0x200000) / 512);
    EXPECT_EQ(f->runs[0].sectorCount, 16u);
}

TEST(BtrfsParser, DirectoryEmittedAsDirectory) {
    auto recs = runScan(makeVolume().img);
    const FileRecord* d = findByName(recs, "docs");
    ASSERT_NE(d, nullptr);
    EXPECT_EQ(d->category, "Directory");
    EXPECT_EQ(d->status, 1);
}

TEST(BtrfsParser, StaleRootYieldsDeletedInode) {
    auto recs = runScan(makeVolume().img);
    const FileRecord* g = findByName(recs, "gone.txt");
    ASSERT_NE(g, nullptr);
    EXPECT_EQ(g->status, 0);
    EXPECT_EQ(g->source, "btrfs_stale_root");
    EXPECT_EQ(g->path, "/docs/gone.txt");
    EXPECT_LT(g->confidence, 70);
    ASSERT_EQ(g->runs.size(), 1u);
}

TEST(BtrfsParser, MagicAbsentReturnsFalse) {
    auto img = makeVolume().img;
    std::memset(img.data() + kSb + 0x40, 0, 8);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    BtrfsParser p;
    std::vector<FileRecord> recs;
    EXPECT_FALSE(p.scanAt(reader, [&](const FileRecord& fr) { recs.push_back(fr); }, nullptr, 0));
}

TEST(BtrfsParser, InlineExtentRecoveredIntoResidentData) {
    auto v = makeVolume();
    uint8_t fsid[16];
    for (int i = 0; i < 16; ++i) fsid[i] = static_cast<uint8_t>(0xA0 + i);
    const std::string inlineText = "tiny-btrfs-inline-payload";
    std::vector<uint8_t> inlineExtent(21 + inlineText.size(), 0);
    w64(inlineExtent, 0, 10);                       // generation
    w64(inlineExtent, 8, inlineText.size());        // ram_bytes
    inlineExtent[16] = 0;                           // compression = NONE
    inlineExtent[20] = 0;                           // type = INLINE (0)
    std::memcpy(inlineExtent.data() + 21, inlineText.data(), inlineText.size());

    auto at = [&](uint64_t logical) { return Vol::kPhysBase + (logical - Vol::kLogBase); };
    leaf(v.img, at(Vol::kLogBase + 0x1000), Vol::kLogBase + 0x1000, 10, 5,
         {
             {256, 1, 0, inodeItem(0, 0x4000 | 0755, 1700000100, 1700000100)},
             {256, 12, 6, inodeRef("docs")},
             {6, 84, 0, dirItem(256, "docs")},
             {258, 1, 0, inodeItem(inlineText.size(), 0x8000 | 0644, 1700000300, 1700000300)},
             {258, 12, 256, inodeRef("tiny.txt")},
             {256, 84, 0, dirItem(258, "tiny.txt")},
             {258, 108, 0, inlineExtent},
         }, fsid);

    auto recs = runScan(std::move(v.img));
    const FileRecord* f = findByName(recs, "tiny.txt");
    ASSERT_NE(f, nullptr);
    EXPECT_EQ(f->path, "/docs/tiny.txt");
    EXPECT_EQ(f->sizeBytes, inlineText.size());
    EXPECT_EQ(std::string(f->residentData.begin(), f->residentData.end()), inlineText);
}

// ---- 4C: compressed extent inflation --------------------------------------

TEST(BtrfsParser, ZlibInflateRoundtrip) {
    std::vector<uint8_t> src(9000);
    for (size_t i = 0; i < src.size(); ++i) src[i] = static_cast<uint8_t>((i / 200) * 13 + 5);
    uLongf bound = compressBound(static_cast<uLong>(src.size()));
    std::vector<uint8_t> packed(bound);
    uLongf plen = bound;
    ASSERT_EQ(compress2(packed.data(), &plen, src.data(), static_cast<uLong>(src.size()), 6), Z_OK);

    std::vector<uint8_t> out;
    ASSERT_TRUE(btrfs::btrfsInflateExtent(btrfs::kCompressZlib, packed.data(), plen, out, src.size()));
    ASSERT_EQ(out.size(), src.size());
    EXPECT_TRUE(std::equal(out.begin(), out.end(), src.begin()));
}

TEST(BtrfsParser, ZstdInflateRoundtrip) {
    // hand-built zstd frame with one RAW block, per RFC 8878:
    //   magic u32le 0xFD2FB528
    //   frame header descriptor 0x60: fcs flag 1 (2-byte content size) +
    //     single-segment (no window descriptor)
    //   content size u16le = size - 256
    //   block header is a 24-bit little-endian value: lastBlock bit 0,
    //     block type bits 1-2 (0 = raw), block size bits 3-23
    std::vector<uint8_t> src(5000);
    for (size_t i = 0; i < src.size(); ++i) src[i] = static_cast<uint8_t>(i * 7 + 3);
    std::vector<uint8_t> frame;
    auto push32 = [&](uint32_t v) {
        frame.push_back(v & 0xFF); frame.push_back((v >> 8) & 0xFF);
        frame.push_back((v >> 16) & 0xFF); frame.push_back((v >> 24) & 0xFF);
    };
    push32(0xFD2FB528u);
    frame.push_back(0x60); // FHD: fcsFlag=1, singleSegment=1
    const uint16_t fcs = static_cast<uint16_t>(src.size() - 256);
    frame.push_back(fcs & 0xFF);
    frame.push_back((fcs >> 8) & 0xFF);
    const uint32_t bh = 1u | (0u << 1) | (static_cast<uint32_t>(src.size()) << 3);
    frame.push_back(bh & 0xFF);
    frame.push_back((bh >> 8) & 0xFF);
    frame.push_back((bh >> 16) & 0xFF);
    frame.insert(frame.end(), src.begin(), src.end());

    std::vector<uint8_t> out;
    ASSERT_TRUE(btrfs::btrfsInflateExtent(btrfs::kCompressZstd, frame.data(), frame.size(), out, src.size()));
    ASSERT_EQ(out.size(), src.size());
    EXPECT_TRUE(std::equal(out.begin(), out.end(), src.begin()));
}

TEST(BtrfsParser, LzoInflateRoundtrip) {
    std::vector<uint8_t> src(6000);
    for (size_t i = 0; i < src.size(); ++i) src[i] = static_cast<uint8_t>((i / 97) + 11);
    // compress each 4K page with lzokay, wrap in real Linux btrfs le32 framing
    std::vector<uint8_t> payload;
    auto putLe32 = [](std::vector<uint8_t>& v, uint32_t x) {
        v.push_back(x & 0xFF); v.push_back((x >> 8) & 0xFF);
        v.push_back((x >> 16) & 0xFF); v.push_back((x >> 24) & 0xFF);
    };
    std::vector<std::vector<uint8_t>> pages;
    for (size_t base = 0; base < src.size(); base += 4096) {
        const size_t n = std::min<size_t>(4096, src.size() - base);
        std::vector<uint8_t> packed(lzokay::compress_worst_size(n));
        size_t packedLen = 0;
        ASSERT_EQ(lzokay::compress(src.data() + base, n, packed.data(), packed.size(), packedLen),
                  lzokay::EResult::Success);
        packed.resize(packedLen);
        pages.push_back(std::move(packed));
    }
    uint32_t totalLen = 4; // Linux btrfs LZO total_len includes the 4-byte header
    for (const auto& p : pages) totalLen += static_cast<uint32_t>(4 + p.size());
    std::vector<uint8_t> stream;
    putLe32(stream, totalLen);
    for (const auto& p : pages) {
        putLe32(stream, static_cast<uint32_t>(p.size()));
        stream.insert(stream.end(), p.begin(), p.end());
    }

    std::vector<uint8_t> out;
    ASSERT_TRUE(btrfs::btrfsInflateExtent(btrfs::kCompressLzo, stream.data(), stream.size(), out, src.size()));
    ASSERT_EQ(out.size(), src.size());
    EXPECT_TRUE(std::equal(out.begin(), out.end(), src.begin()));
}

TEST(BtrfsParser, LzoRejectsTruncated) {
    std::vector<uint8_t> junk(20, 0xFF);
    std::vector<uint8_t> out;
    EXPECT_FALSE(btrfs::btrfsInflateExtent(btrfs::kCompressLzo, junk.data(), junk.size(), out, 100));
}

TEST(BtrfsParser, ScanEmitsCompressedRunMetadata) {
    auto recs = runScan(makeVolume(true).img);
    const FileRecord* packed = findByName(recs, "packed.bin");
    ASSERT_NE(packed, nullptr);
    EXPECT_EQ(packed->sizeBytes, 6000u);
    ASSERT_FALSE(packed->runs.empty());
    EXPECT_EQ(packed->runs[0].btrfsCompression, 1u);
    EXPECT_EQ(packed->runs[0].byteCount, 6000u);
    EXPECT_GT(packed->runs[0].sectorCount * 512u, 0u);
}

TEST(BtrfsParser, CompressedExtentRecoveryByteExact) {
    Vol v = makeVolume(true);
    DiskReader reader;
    reader.attachMemoryVolume(v.img);
    std::vector<FileRecord> recs;
    BtrfsParser p;
    ASSERT_TRUE(p.scanAt(reader, [&](const FileRecord& fr) { recs.push_back(fr); }, nullptr, 0));
    const FileRecord* packed = findByName(recs, "packed.bin");
    ASSERT_NE(packed, nullptr);

    RecoveryEngine engine;
    const auto dir = bytebackTestTemp("bb_btrfs_zlib");
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    auto res = engine.recoverFile(reader, *packed, dir.u8string());
    ASSERT_TRUE(res.success) << res.error;

    std::vector<uint8_t> plain(6000);
    for (size_t i = 0; i < plain.size(); ++i) plain[i] = static_cast<uint8_t>((i / 128) * 41 + 9);
    std::string got;
    {
        std::ifstream in(res.destPath, std::ios::binary);
        got.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    ASSERT_EQ(got.size(), plain.size());
    EXPECT_TRUE(std::equal(got.begin(), got.end(), reinterpret_cast<const char*>(plain.data()),
                           [](char a, char b) { return a == b; }));
}

TEST(BtrfsParser, SubvolumeNamedFromRootRef) {
    auto recs = runScan(makeVolume(false, true).img);
    const FileRecord* userFile = nullptr;
    for (const auto& r : recs)
        if (r.name.find("user.txt") != std::string::npos) userFile = &r;
    ASSERT_NE(userFile, nullptr);
    // real subvolume name from ROOT_REF, not the oid fallback
    EXPECT_EQ(userFile->path, "/home/user.txt");
    ASSERT_FALSE(userFile->residentData.empty());
    const std::string expect = "hello subvolume";
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(userFile->residentData.data()),
                          userFile->residentData.size()), expect);
}

// ---- 4C: multi-device volumes ---------------------------------------------

namespace {

constexpr uint64_t kTypeSingle = 1ull;
constexpr uint64_t kTypeRaid0 = 1ull << 3;
constexpr uint64_t kTypeRaid1 = 1ull << 4;
constexpr uint64_t kTypeRaid5 = 1ull << 6;

// Two-disk btrfs: metadata SINGLE on dev1, data RAID0 across both.
// meta chunk logical [0x100000,+2M) -> dev1 phys 0x200000
// data chunk logical [0x400000,+256K) raid0 stripeLen 64K:
//   stripe0 dev1 phys 0x800000, stripe1 dev2 phys 0x400000
struct MultiVol {
    std::vector<uint8_t> img1, img2;
    std::vector<uint8_t> payload; // 128 KiB file content
};

MultiVol makeRaid0Volume() {
    MultiVol mv;
    mv.img1.resize(0x810000, 0); // meta phys .. 0x400000, data stripe0 at 0x800000+64K
    mv.img2.resize(0x400000 + 0x100000, 0);

    uint8_t fsid[16];
    for (int i = 0; i < 16; ++i) fsid[i] = static_cast<uint8_t>(0xB0 + i);

    auto writeSb = [&](std::vector<uint8_t>& img, uint64_t devid) {
        size_t s = kSb;
        std::memcpy(img.data() + s + 0x20, fsid, 16);
        w64(img, s + 0xC9, devid);  // dev_item.devid — every member carries its own id
        w64(img, s + 0x30, kSb);
        w64(img, s + 0x40, 0x4D5F53665248425Full);
        w64(img, s + 0x48, 10);
        w64(img, s + 0x50, 0x100000);          // root tree logical
        w64(img, s + 0x58, 0);                 // chunk_root: sys array suffices
        w64(img, s + 0x70, 0x600000);          // total_bytes
        w32(img, s + 0x90, 512);
        w32(img, s + 0x94, kNode);
        auto cr1 = chunkRecordMulti(0x100000, 0x200000, kTypeSingle, 65536, {{1, 0x200000}});
        auto cr2 = chunkRecordMulti(0x400000, 0x40000, kTypeRaid0, 65536,
                                    {{1, 0x800000}, {2, 0x400000}});
        const uint32_t total = static_cast<uint32_t>(cr1.size() + cr2.size());
        w32(img, s + 0xA0, total);
        std::memcpy(img.data() + s + 0x32B, cr1.data(), cr1.size());
        std::memcpy(img.data() + s + 0x32B + cr1.size(), cr2.data(), cr2.size());
    };
    writeSb(mv.img1, 1);
    writeSb(mv.img2, 2);

    auto at = [&](uint64_t logical) { return 0x200000 + (logical - 0x100000); };

    leaf(mv.img1, at(0x100000), 0x100000, 10, 1,
         {{5, 132, 0, rootItem(0x101000, 0)}}, fsid);

    // fs tree: ino 260 "big.bin" — one 128 KiB extent at logical 0x400000
    leaf(mv.img1, at(0x101000), 0x101000, 10, 5,
         {
             {260, 1, 0, inodeItem(131072, 0x8000 | 0644, 1700000500, 1700000080)},
             {260, 12, 6, inodeRef("big.bin")},
             {6, 84, 0, dirItem(260, "big.bin")},
             {260, 108, 0, extentData(0x400000, 0, 131072)},
         }, fsid);

    // payload: first 64K stripe on dev1@0x800000, second on dev2@0x400000
    mv.payload.resize(131072);
    for (size_t i = 0; i < mv.payload.size(); ++i)
        mv.payload[i] = static_cast<uint8_t>((i / 4096) * 17 + (i % 256));
    std::memcpy(mv.img1.data() + 0x800000, mv.payload.data(), 65536);
    std::memcpy(mv.img2.data() + 0x400000, mv.payload.data() + 65536, 65536);
    return mv;
}

} // namespace

TEST(BtrfsParser, Raid0TwoDiskScanSplitsStripes) {
    MultiVol mv = makeRaid0Volume();
    DiskReader r1, r2;
    r1.attachMemoryVolume(mv.img1);
    r2.attachMemoryVolume(mv.img2);
    std::vector<FileRecord> recs;
    BtrfsParser p;
    std::unordered_map<uint64_t, uint64_t> partOffs;
    ASSERT_TRUE(p.scanMultiAt({{1, &r1}, {2, &r2}},
                              [&](const FileRecord& fr) { recs.push_back(fr); }, nullptr, partOffs));
    const FileRecord* big = findByName(recs, "big.bin");
    ASSERT_NE(big, nullptr);
    EXPECT_EQ(big->sizeBytes, 131072u);
    ASSERT_EQ(big->runs.size(), 2u) << "128K across 64K stripes must split into two runs";

    // flat layout: dev1 base 0, dev2 base = img1 size rounded up
    const uint64_t dev2Base = (mv.img1.size() + 511) & ~uint64_t(511);
    EXPECT_EQ(big->runs[0].startSector, (0x800000) / 512u);
    EXPECT_EQ(big->runs[1].startSector, (dev2Base + 0x400000) / 512u);
    EXPECT_EQ(big->runs[0].sectorCount, 65536u / 512u);
    EXPECT_EQ(big->runs[1].sectorCount, 65536u / 512u);
}

TEST(BtrfsParser, Raid0TwoDiskRecoveryByteExact) {
    MultiVol mv = makeRaid0Volume();
    DiskReader r1, r2;
    r1.attachMemoryVolume(mv.img1);
    r2.attachMemoryVolume(mv.img2);
    std::vector<FileRecord> recs;
    BtrfsParser p;
    std::unordered_map<uint64_t, uint64_t> partOffs;
    ASSERT_TRUE(p.scanMultiAt({{1, &r1}, {2, &r2}},
                              [&](const FileRecord& fr) { recs.push_back(fr); }, nullptr, partOffs));
    const FileRecord* big = findByName(recs, "big.bin");
    ASSERT_NE(big, nullptr);

    std::vector<std::pair<uint64_t, std::shared_ptr<DiskReader>>> members;
    members.emplace_back(1, std::shared_ptr<DiskReader>(&r1, [](DiskReader*) {}));
    members.emplace_back(2, std::shared_ptr<DiskReader>(&r2, [](DiskReader*) {}));
    auto vol = btrfs::assembleBtrfsFlatVolume(members, partOffs);
    DiskReader recReader;
    recReader.setRaidBackend(vol);

    RecoveryEngine engine;
    const auto dir = bytebackTestTemp("bb_btrfs_raid0");
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    auto res = engine.recoverFile(recReader, *big, dir.u8string());
    ASSERT_TRUE(res.success) << res.error;
    std::string got;
    {
        std::ifstream in(res.destPath, std::ios::binary);
        got.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    ASSERT_EQ(got.size(), mv.payload.size());
    EXPECT_TRUE(std::equal(got.begin(), got.end(),
                           reinterpret_cast<const char*>(mv.payload.data())));
}

TEST(BtrfsParser, Raid1MetadataReadFromSecondMirror) {
    // same layout as the single-device volume but chunk is RAID1 across
    // dev1+dev2; dev1's metadata region is zeroed (failed disk), so every
    // tree node must come from the second mirror copy on dev2.
    Vol v = makeVolume();
    // clone into two device images: dev1 zeroed at meta phys, dev2 intact
    std::vector<uint8_t> img1 = v.img, img2 = v.img;
    std::memset(img1.data() + Vol::kPhysBase, 0, 0x8000); // kill tree nodes on dev1

    // rewrite the chunk record in both superblocks: RAID1 two stripes.
    auto cr = chunkRecordMulti(Vol::kLogBase, Vol::kMapLen, kTypeRaid1, 65536,
                               {{1, Vol::kPhysBase}, {2, Vol::kPhysBase}});
    for (auto* img : {&img1, &img2}) {
        w32(*img, kSb + 0xA0, static_cast<uint32_t>(cr.size()));
        std::memcpy(img->data() + kSb + 0x32B, cr.data(), cr.size());
    }

    DiskReader r1, r2;
    r1.attachMemoryVolume(img1);
    r2.attachMemoryVolume(img2);
    std::vector<FileRecord> recs;
    BtrfsParser p;
    std::unordered_map<uint64_t, uint64_t> partOffs;
    ASSERT_TRUE(p.scanMultiAt({{1, &r1}, {2, &r2}},
                              [&](const FileRecord& fr) { recs.push_back(fr); }, nullptr, partOffs));
    const FileRecord* report = findByName(recs, "report.pdf");
    EXPECT_NE(report, nullptr) << "tree must be readable from the second mirror";
}

TEST(BtrfsParser, Raid5RotationMapsCorrectDevices) {
    // 3-disk RAID5, data chunk logical [0x400000,+192K): stripes
    // dev1@0x400000, dev2@0x400000, dev3@0x400000, stripeLen 64K.
    // data_stripes = 2. stripe unit u (64K each):
    //   u0: row0 di0 -> stripe (0+0)%3=0 dev1
    //   u1: row0 di1 -> stripe (0+1)%3=1 dev2
    //   u2: row1 di0 -> stripe (1+0)%3=1 dev2 (+64K phys)
    //   u3: row1 di1 -> stripe (1+1)%3=2 dev3 (+64K phys)
    std::vector<uint8_t> img1(0x500000, 0), img2(0x500000, 0), img3(0x500000, 0);
    uint8_t fsid[16];
    for (int i = 0; i < 16; ++i) fsid[i] = static_cast<uint8_t>(0xC0 + i);

    auto writeSb = [&](std::vector<uint8_t>& img) {
        size_t s = kSb;
        std::memcpy(img.data() + s + 0x20, fsid, 16);
        w64(img, s + 0x30, kSb);
        w64(img, s + 0x40, 0x4D5F53665248425Full);
        w64(img, s + 0x48, 10);
        w64(img, s + 0x50, 0x100000);
        w64(img, s + 0x58, 0);
        w64(img, s + 0x70, 0x600000);
        w32(img, s + 0x90, 512);
        w32(img, s + 0x94, kNode);
        auto cr1 = chunkRecordMulti(0x100000, 0x200000, kTypeSingle, 65536, {{1, 0x200000}});
        auto cr2 = chunkRecordMulti(0x400000, 0x30000, kTypeRaid5, 65536,
                                    {{1, 0x400000}, {2, 0x400000}, {3, 0x400000}});
        const uint32_t total = static_cast<uint32_t>(cr1.size() + cr2.size());
        w32(img, s + 0xA0, total);
        std::memcpy(img.data() + s + 0x32B, cr1.data(), cr1.size());
        std::memcpy(img.data() + s + 0x32B + cr1.size(), cr2.data(), cr2.size());
    };
    writeSb(img1);
    writeSb(img2);
    writeSb(img3);

    auto at = [&](uint64_t logical) { return 0x200000 + (logical - 0x100000); };
    leaf(img1, at(0x100000), 0x100000, 10, 1, {{5, 132, 0, rootItem(0x101000, 0)}}, fsid);
    leaf(img1, at(0x101000), 0x101000, 10, 5,
         {
             // file0: 64K at logical 0x400000 (unit0 -> dev1@0x400000)
             {270, 1, 0, inodeItem(65536, 0x8000 | 0644, 1700000500, 1700000080)},
             {270, 12, 6, inodeRef("u0.bin")},
             {6, 84, 0, dirItem(270, "u0.bin")},
             {270, 108, 0, extentData(0x400000, 0, 65536)},
             // file1: 64K at logical 0x400000+128K (unit2 -> dev2@0x410000)
             {271, 1, 0, inodeItem(65536, 0x8000 | 0644, 1700000500, 1700000080)},
             {271, 12, 6, inodeRef("u2.bin")},
             {6, 84, 0, dirItem(271, "u2.bin")},
             {271, 108, 0, extentData(0x400000 + 131072, 0, 65536)},
         }, fsid);

    DiskReader r1, r2, r3;
    r1.attachMemoryVolume(img1);
    r2.attachMemoryVolume(img2);
    r3.attachMemoryVolume(img3);
    std::vector<FileRecord> recs;
    BtrfsParser p;
    std::unordered_map<uint64_t, uint64_t> partOffs;
    ASSERT_TRUE(p.scanMultiAt({{1, &r1}, {2, &r2}, {3, &r3}},
                              [&](const FileRecord& fr) { recs.push_back(fr); }, nullptr, partOffs));

    const uint64_t dev2Base = (img1.size() + 511) & ~uint64_t(511);
    const uint64_t dev3Base = dev2Base + ((img2.size() + 511) & ~uint64_t(511));

    const FileRecord* u0 = findByName(recs, "u0.bin");
    ASSERT_NE(u0, nullptr);
    ASSERT_FALSE(u0->runs.empty());
    EXPECT_EQ(u0->runs[0].startSector, 0x400000u / 512u) << "unit0 must land on dev1";

    const FileRecord* u2 = findByName(recs, "u2.bin");
    ASSERT_NE(u2, nullptr);
    ASSERT_FALSE(u2->runs.empty());
    EXPECT_EQ(u2->runs[0].startSector, (dev2Base + 0x400000 + 65536) / 512u)
        << "unit2 must rotate onto dev2 row1 (+64K)";
    (void)dev3Base;
}

// ---- 4C: evidence-path assembly --------------------------------------------

namespace {

struct MemberImageFiles {
    std::filesystem::path dir;
    std::vector<std::string> paths;
    MemberImageFiles(const MultiVol& mv, const std::string& tag) {
        dir = bytebackTestTemp(tag);
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        const std::vector<uint8_t>* imgs[2] = {&mv.img1, &mv.img2};
        for (int i = 0; i < 2; ++i) {
            const auto p = dir / ("member" + std::to_string(i) + ".dd");
            std::ofstream out(p, std::ios::binary | std::ios::trunc);
            out.write(reinterpret_cast<const char*>(imgs[i]->data()),
                      static_cast<std::streamsize>(imgs[i]->size()));
            out.close();
            paths.push_back(p.u8string());
        }
    }
    ~MemberImageFiles() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

} // namespace

TEST(BtrfsParser, AssemblyFromEvidencePaths) {
    MultiVol mv = makeRaid0Volume();
    MemberImageFiles files(mv, "bb_btrfs_asm");

    std::string err;
    std::vector<std::pair<uint64_t, std::shared_ptr<DiskReader>>> members;
    auto vol = btrfs::assembleBtrfsFromEvidencePaths(files.paths, err, &members);
    ASSERT_TRUE(vol != nullptr) << err;
    ASSERT_EQ(members.size(), 2u);
    EXPECT_EQ(members[0].first, 1u) << "devid must come from the member superblock";
    EXPECT_EQ(members[1].first, 2u);
    EXPECT_GT(vol->capacity(), 0u);

    // scan through the assembled backend must find the raid0 file
    DiskReader scanReader;
    scanReader.setRaidBackend(vol);
    std::vector<FileRecord> recs;
    BtrfsParser p;
    ASSERT_TRUE(p.scanAuto(scanReader, [&](const FileRecord& fr) { recs.push_back(fr); },
                           nullptr, 0, 0));
    const FileRecord* big = findByName(recs, "big.bin");
    ASSERT_NE(big, nullptr) << "scanAuto must route through scanMultiAt";
    EXPECT_EQ(big->sizeBytes, 131072u);

    // byte-exact recovery end to end
    RecoveryEngine engine;
    const auto dir = bytebackTestTemp("bb_btrfs_asm_rec");
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    auto res = engine.recoverFile(scanReader, *big, dir.u8string());
    ASSERT_TRUE(res.success) << res.error;
    std::string got;
    {
        std::ifstream in(res.destPath, std::ios::binary);
        got.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    ASSERT_EQ(got.size(), mv.payload.size());
    EXPECT_TRUE(std::equal(got.begin(), got.end(),
                           reinterpret_cast<const char*>(mv.payload.data())));
}

TEST(BtrfsParser, AssemblyRejectsDuplicateDevid) {
    MultiVol mv = makeRaid0Volume();
    MemberImageFiles files(mv, "bb_btrfs_asm_dup");

    std::vector<std::string> dup = {files.paths[0], files.paths[0]};
    std::string err;
    auto vol = btrfs::assembleBtrfsFromEvidencePaths(dup, err);
    EXPECT_TRUE(vol == nullptr);
    EXPECT_FALSE(err.empty());
}

TEST(BtrfsParser, AssemblyRejectsNonBtrfsImage) {
    MultiVol mv = makeRaid0Volume();
    MemberImageFiles files(mv, "bb_btrfs_asm_junk");

    // overwrite member1 with junk but keep the file
    {
        std::ofstream out(files.paths[1], std::ios::binary | std::ios::trunc);
        std::vector<uint8_t> junk(4096, 0xEE);
        out.write(reinterpret_cast<const char*>(junk.data()), 4096);
    }
    std::string err;
    auto vol = btrfs::assembleBtrfsFromEvidencePaths(files.paths, err);
    EXPECT_TRUE(vol == nullptr) << "a non-btrfs member must fail the magic check";
    EXPECT_FALSE(err.empty());
}

TEST(BtrfsParser, AssemblyRejectsSingleMember) {
    MultiVol mv = makeRaid0Volume();
    MemberImageFiles files(mv, "bb_btrfs_asm_one");

    std::vector<std::string> one = {files.paths[0]};
    std::string err;
    auto vol = btrfs::assembleBtrfsFromEvidencePaths(one, err);
    EXPECT_TRUE(vol == nullptr) << "multi-device assembly needs at least two paths";
}

TEST(BtrfsParser, DegradedRaid1RecoveryThroughRecoveryEngine) {
    // 2-disk RAID1 volume: disk 1 is faulted across both metadata AND file data,
    // so both scanMultiAt and BtrfsFlatVolume::read (via RecoveryEngine) MUST
    // fail over to mirror 1 on disk 2 and recover byte-exact content.
    Vol v = makeVolume();
    std::vector<uint8_t> payload(8192);
    for (size_t i = 0; i < payload.size(); ++i)
        payload[i] = static_cast<uint8_t>((i * 29 + 17) & 0xFF);
    // Give report.pdf valid PDF framing so post-recovery structural validation passes.
    const std::string pdfHead = "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n";
    const std::string pdfTail = "\n%%EOF\n";
    std::memcpy(payload.data(), pdfHead.data(), pdfHead.size());
    std::memcpy(payload.data() + payload.size() - pdfTail.size(), pdfTail.data(), pdfTail.size());
    std::memcpy(v.img.data() + Vol::kPhysBase + 0x200000, payload.data(), payload.size());

    std::vector<uint8_t> img1 = v.img, img2 = v.img;
    auto cr = chunkRecordMulti(Vol::kLogBase, Vol::kMapLen, kTypeRaid1, 65536,
                               {{1, Vol::kPhysBase}, {2, Vol::kPhysBase}});
    for (auto* img : {&img1, &img2}) {
        w32(*img, kSb + 0xA0, static_cast<uint32_t>(cr.size()));
        std::memcpy(img->data() + kSb + 0x32B, cr.data(), cr.size());
    }
    // Corrupt disk 1's file payload to prove mirror 2 is actually read.
    std::memset(img1.data() + Vol::kPhysBase + 0x200000, 0x00, payload.size());

    DiskReader r1, r2;
    r1.attachMemoryVolume(img1);
    r2.attachMemoryVolume(img2);
    // Fault disk 1 over the entire mapped chunk (metadata + data)!
    r1.setMemoryFaultRange(Vol::kPhysBase / 512u, Vol::kMapLen / 512u);

    std::vector<FileRecord> recs;
    BtrfsParser p;
    std::unordered_map<uint64_t, uint64_t> partOffs;
    ASSERT_TRUE(p.scanMultiAt({{1, &r1}, {2, &r2}},
                              [&](const FileRecord& fr) { recs.push_back(fr); }, nullptr, partOffs));
    const FileRecord* report = findByName(recs, "report.pdf");
    ASSERT_NE(report, nullptr);

    std::vector<std::pair<uint64_t, std::shared_ptr<DiskReader>>> members;
    members.emplace_back(1, std::shared_ptr<DiskReader>(&r1, [](DiskReader*) {}));
    members.emplace_back(2, std::shared_ptr<DiskReader>(&r2, [](DiskReader*) {}));
    auto vol = btrfs::assembleBtrfsFlatVolume(members, partOffs);
    DiskReader recReader;
    recReader.setRaidBackend(vol);

    RecoveryEngine engine;
    const auto dir = bytebackTestTemp("bb_btrfs_degraded_r1");
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    auto res = engine.recoverFile(recReader, *report, dir.u8string());
    ASSERT_TRUE(res.success) << res.error;

    std::string got;
    {
        std::ifstream in(res.destPath, std::ios::binary);
        got.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    ASSERT_EQ(got.size(), payload.size());
    EXPECT_TRUE(std::equal(got.begin(), got.end(), reinterpret_cast<const char*>(payload.data())));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(BtrfsParser, DegradedRaid5RecoveryThroughRecoveryEngine) {
    // 3-disk Btrfs RAID5: metadata SINGLE on dev2, data RAID5 across dev1/dev2/dev3.
    // Row 0: D0 on dev1@0x400000, D1 on dev2@0x400000, P=(D0^D1) on dev3@0x400000.
    // Disk 1 is faulted across its data stripe -> RecoveryEngine through
    // BtrfsFlatVolume MUST reconstruct D0 via XOR(D1, P)!
    std::vector<uint8_t> img1(0x500000, 0), img2(0x500000, 0), img3(0x500000, 0);
    uint8_t fsid[16];
    for (int i = 0; i < 16; ++i) fsid[i] = static_cast<uint8_t>(0xD0 + i);

    auto writeSb = [&](std::vector<uint8_t>& img, uint64_t devid) {
        size_t s = kSb;
        std::memcpy(img.data() + s + 0x20, fsid, 16);
        w64(img, s + 0xC9, devid);
        w64(img, s + 0x30, kSb);
        w64(img, s + 0x40, 0x4D5F53665248425Full);
        w64(img, s + 0x48, 10);
        w64(img, s + 0x50, 0x100000);
        w64(img, s + 0x58, 0);
        w64(img, s + 0x70, 0x600000);
        w32(img, s + 0x90, 512);
        w32(img, s + 0x94, kNode);
        auto cr1 = chunkRecordMulti(0x100000, 0x200000, kTypeSingle, 65536, {{2, 0x200000}});
        auto cr2 = chunkRecordMulti(0x400000, 0x30000, kTypeRaid5, 65536,
                                    {{1, 0x400000}, {2, 0x400000}, {3, 0x400000}});
        const uint32_t total = static_cast<uint32_t>(cr1.size() + cr2.size());
        w32(img, s + 0xA0, total);
        std::memcpy(img.data() + s + 0x32B, cr1.data(), cr1.size());
        std::memcpy(img.data() + s + 0x32B + cr1.size(), cr2.data(), cr2.size());
    };
    writeSb(img1, 1);
    writeSb(img2, 2);
    writeSb(img3, 3);

    auto at = [&](uint64_t logical) { return 0x200000 + (logical - 0x100000); };
    leaf(img2, at(0x100000), 0x100000, 10, 1, {{5, 132, 0, rootItem(0x101000, 0)}}, fsid);
    leaf(img2, at(0x101000), 0x101000, 10, 5,
         {
             {280, 1, 0, inodeItem(131072, 0x8000 | 0644, 1700000600, 1700000090)},
             {280, 12, 6, inodeRef("parity.bin")},
             {6, 84, 0, dirItem(280, "parity.bin")},
             {280, 108, 0, extentData(0x400000, 0, 131072)},
         }, fsid);

    std::vector<uint8_t> d0(65536), d1(65536), p0(65536);
    for (size_t i = 0; i < 65536; ++i) {
        d0[i] = static_cast<uint8_t>((i * 13 + 7) & 0xFF);
        d1[i] = static_cast<uint8_t>((i * 31 + 3) & 0xFF);
        p0[i] = static_cast<uint8_t>(d0[i] ^ d1[i]);
    }
    // Deliberately leave img1 zeroed at 0x400000 and fault it so ONLY XOR parity can recover d0!
    std::memcpy(img2.data() + 0x400000, d1.data(), 65536);
    std::memcpy(img3.data() + 0x400000, p0.data(), 65536);

    DiskReader r1, r2, r3;
    r1.attachMemoryVolume(img1);
    r2.attachMemoryVolume(img2);
    r3.attachMemoryVolume(img3);
    r1.setMemoryFaultRange(0x400000u / 512u, 65536u / 512u);

    std::vector<FileRecord> recs;
    BtrfsParser p;
    std::unordered_map<uint64_t, uint64_t> partOffs;
    ASSERT_TRUE(p.scanMultiAt({{1, &r1}, {2, &r2}, {3, &r3}},
                              [&](const FileRecord& fr) { recs.push_back(fr); }, nullptr, partOffs));
    const FileRecord* f = findByName(recs, "parity.bin");
    ASSERT_NE(f, nullptr);

    std::vector<std::pair<uint64_t, std::shared_ptr<DiskReader>>> members;
    members.emplace_back(1, std::shared_ptr<DiskReader>(&r1, [](DiskReader*) {}));
    members.emplace_back(2, std::shared_ptr<DiskReader>(&r2, [](DiskReader*) {}));
    members.emplace_back(3, std::shared_ptr<DiskReader>(&r3, [](DiskReader*) {}));
    auto vol = btrfs::assembleBtrfsFlatVolume(members, partOffs);
    DiskReader recReader;
    recReader.setRaidBackend(vol);

    RecoveryEngine engine;
    const auto dir = bytebackTestTemp("bb_btrfs_degraded_r5");
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    auto res = engine.recoverFile(recReader, *f, dir.u8string());
    ASSERT_TRUE(res.success) << res.error;

    std::string got;
    {
        std::ifstream in(res.destPath, std::ios::binary);
        got.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    ASSERT_EQ(got.size(), 131072u);
    EXPECT_TRUE(std::equal(got.begin(), got.begin() + 65536, reinterpret_cast<const char*>(d0.data())))
        << "missing stripe 0 must be reconstructed byte-exact via RAID5 XOR parity";
    EXPECT_TRUE(std::equal(got.begin() + 65536, got.end(), reinterpret_cast<const char*>(d1.data())));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(BtrfsParser, CompressedInlineExtentAndCowSubExtentDataOff) {
    auto v = makeVolume();
    uint8_t fsid[16];
    for (int i = 0; i < 16; ++i) fsid[i] = static_cast<uint8_t>(0xA0 + i);

    const std::string inlinePlain = "Compressed inline Btrfs payload repeated repeated repeated!";
    uLongf zbound = compressBound(static_cast<uLong>(inlinePlain.size()));
    std::vector<uint8_t> zinline(zbound);
    uLongf zlen = zbound;
    ASSERT_EQ(compress2(zinline.data(), &zlen,
                        reinterpret_cast<const Bytef*>(inlinePlain.data()),
                        static_cast<uLong>(inlinePlain.size()), 6), Z_OK);
    zinline.resize(zlen);

    std::vector<uint8_t> inlineItem(21 + zinline.size(), 0);
    w64(inlineItem, 0, 10);
    w64(inlineItem, 8, inlinePlain.size()); // ram_bytes = uncompressed length
    inlineItem[16] = btrfs::kCompressZlib;  // compression = ZLIB
    inlineItem[20] = 0;                     // type = INLINE
    std::memcpy(inlineItem.data() + 21, zinline.data(), zinline.size());

    auto at = [&](uint64_t logical) { return Vol::kPhysBase + (logical - Vol::kLogBase); };
    leaf(v.img, at(Vol::kLogBase + 0x1000), Vol::kLogBase + 0x1000, 10, 5,
         {
             {256, 1, 0, inodeItem(0, 0x4000 | 0755, 1700000100, 1700000100)},
             {256, 12, 6, inodeRef("docs")},
             {6, 84, 0, dirItem(256, "docs")},
             // Compressed inline file
             {259, 1, 0, inodeItem(inlinePlain.size(), 0x8000 | 0644, 1700000300, 1700000300)},
             {259, 12, 256, inodeRef("zipped_inline.txt")},
             {256, 84, 0, dirItem(259, "zipped_inline.txt")},
             {259, 108, 0, inlineItem},
             // CoW compressed sub-extent with dataOff = 4096, numBytes = 4096
             {260, 1, 0, inodeItem(4096, 0x8000 | 0644, 1700000301, 1700000301)},
             {260, 12, 256, inodeRef("cow_slice.bin")},
             {256, 84, 0, dirItem(260, "cow_slice.bin")},
             {260, 108, 0, extentData(Vol::kLogBase + 0x280000, 4096, 4096, btrfs::kCompressZlib, 2048)},
         }, fsid);

    auto recs = runScan(std::move(v.img));
    const FileRecord* inl = findByName(recs, "zipped_inline.txt");
    ASSERT_NE(inl, nullptr);
    EXPECT_EQ(inl->path, "/docs/zipped_inline.txt");
    EXPECT_EQ(inl->sizeBytes, inlinePlain.size());
    EXPECT_EQ(std::string(inl->residentData.begin(), inl->residentData.end()), inlinePlain);

    const FileRecord* slice = findByName(recs, "cow_slice.bin");
    ASSERT_NE(slice, nullptr);
    ASSERT_EQ(slice->runs.size(), 1u);
    EXPECT_EQ(slice->runs[0].btrfsCompression, btrfs::kCompressZlib);
    EXPECT_EQ(slice->runs[0].byteOffset, 4096u);
    EXPECT_EQ(slice->runs[0].byteCount, 4096u);
}

TEST(BtrfsParser, SnapshotDeduplicationSkipsSharedCowNodes) {
    // Primary subvol 5 + 50 snapshots sharing the exact same CoW leaf (0x101000, gen 10),
    // plus snapshot 307 ("snap_diff") with a level-1 root pointing to BOTH the shared leaf
    // AND a unique leaf (0x106000, gen 11) containing "snap_only.txt" under parent dir 256 ("docs").
    auto v = makeVolume();
    uint8_t fsid[16];
    for (int i = 0; i < 16; ++i) fsid[i] = static_cast<uint8_t>(0xA0 + i);
    auto at = [&](uint64_t logical) { return Vol::kPhysBase + (logical - Vol::kLogBase); };

    // Build level-1 internal root @0x105000 for snapshot 307 pointing to shared leaf 0x101000 + unique leaf 0x106000.
    {
        const uint64_t rootLog = Vol::kLogBase + 0x5000;
        const size_t base = at(rootLog);
        nodeHeader(v.img, base, rootLog, 11, 307, 2, 1, fsid);
        // Key pointer 0 -> shared leaf 0x101000
        diskKey(v.img, base + 101, 256, 1, 0);
        w64(v.img, base + 101 + 17, Vol::kLogBase + 0x1000);
        w64(v.img, base + 101 + 25, 10);
        // Key pointer 1 -> unique leaf 0x106000
        diskKey(v.img, base + 101 + 33, 600, 1, 0);
        w64(v.img, base + 101 + 33 + 17, Vol::kLogBase + 0x6000);
        w64(v.img, base + 101 + 33 + 25, 11);
    }
    leaf(v.img, at(Vol::kLogBase + 0x6000), Vol::kLogBase + 0x6000, 11, 307,
         {
             {600, 1, 0, inodeItem(512, 0x8000 | 0644, 1700000900, 1700000900)},
             {600, 12, 256, inodeRef("snap_only.txt")},
             {600, 108, 0, extentData(Vol::kLogBase + 0x200000, 0, 512)},
         }, fsid);

    // Populate root tree with a level-1 root pointing to two root-tree leaves so
    // all 50 snapshots + primary + snap_diff fit easily in 4 KiB nodes.
    std::vector<LeafItem> rootLeafA, rootLeafB;
    rootLeafA.push_back({5, 132, 0, rootItem(Vol::kLogBase + 0x1000, 0)});
    rootLeafA.push_back({5, 156, 307, rootRef("snap_diff")});
    rootLeafA.push_back({307, 132, 0, rootItem(Vol::kLogBase + 0x5000, 1)});
    for (uint64_t sid = 257; sid < 257 + 50; ++sid) {
        auto item = LeafItem{sid, 132, 0, rootItem(Vol::kLogBase + 0x1000, 0)};
        if (sid < 257 + 5) rootLeafA.push_back(std::move(item));
        else if (rootLeafB.size() < 8) rootLeafB.push_back(std::move(item));
    }
    // Use 12 snapshots sharing the exact same leaf + snap_diff + primary = 14 trees.
    leaf(v.img, at(Vol::kLogBase + 0x7000), Vol::kLogBase + 0x7000, 11, 1, rootLeafA, fsid);
    leaf(v.img, at(Vol::kLogBase + 0x8000), Vol::kLogBase + 0x8000, 11, 1, rootLeafB, fsid);
    {
        const size_t base = at(Vol::kLogBase);
        std::memset(v.img.data() + base, 0, kNode);
        nodeHeader(v.img, base, Vol::kLogBase, 11, 1, 2, 1, fsid);
        diskKey(v.img, base + 101, 5, 132, 0);
        w64(v.img, base + 101 + 17, Vol::kLogBase + 0x7000);
        w64(v.img, base + 101 + 25, 11);
        diskKey(v.img, base + 101 + 33, 262, 132, 0);
        w64(v.img, base + 101 + 33 + 17, Vol::kLogBase + 0x8000);
        w64(v.img, base + 101 + 33 + 25, 11);
    }

    auto recs = runScan(std::move(v.img));
    int reportCount = 0;
    const FileRecord* snapOnly = nullptr;
    for (const auto& r : recs) {
        if (r.name == "report.pdf" ||
            (r.name.size() >= 10 && r.name.compare(r.name.size() - 10, 10, "report.pdf") == 0)) {
            ++reportCount;
        }
        if (r.path == "/snap_diff/docs/snap_only.txt") snapOnly = &r;
    }
    EXPECT_EQ(reportCount, 1) << "unchanged file in shared CoW leaf must be emitted ONCE across all snapshots";
    ASSERT_NE(snapOnly, nullptr) << "snapshot-unique file must resolve full path through shared parent dir";
    EXPECT_EQ(snapOnly->sizeBytes, 512u);
}
