// XFS parser tests. Synthetic in-memory images only (ponytail: no mkfs.xfs on
// Windows) — fixtures are written byte-by-byte citing the kernel struct member
// at each offset (linux/fs/xfs/libxfs/xfs_format.h, xfs_da_format.h). Several
// assertions use hand-computed hex literals so an offset slip fails loudly.
#include "byteback_io.h"
#include "fs/refs_integrity.h"
#include "fs/xfs_parser.h"
#include "scan_coordinator.h"
#include <gtest/gtest.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

using namespace byteback;

namespace {

// ---- big-endian byte writers (explicit, no host-endian reinterpret casts) ----
// They grow the target buffer on demand so fork builders can append at will.

void Wb16(std::vector<uint8_t>& v, size_t o, uint16_t x) {
    if (v.size() < o + 2) v.resize(o + 2);
    v[o] = static_cast<uint8_t>(x >> 8);
    v[o + 1] = static_cast<uint8_t>(x & 0xFF);
}
void Wb32(std::vector<uint8_t>& v, size_t o, uint32_t x) {
    if (v.size() < o + 4) v.resize(o + 4);
    for (int i = 0; i < 4; ++i) v[o + i] = static_cast<uint8_t>((x >> (24 - 8 * i)) & 0xFF);
}
void Wb64(std::vector<uint8_t>& v, size_t o, uint64_t x) {
    if (v.size() < o + 8) v.resize(o + 8);
    for (int i = 0; i < 8; ++i) v[o + i] = static_cast<uint8_t>((x >> (56 - 8 * i)) & 0xFF);
}

// ---- fixture spec ------------------------------------------------------------
//
// 2 AGs x 64 blocks x 512 bytes = 65536-byte image; 256-byte inodes (2 per
// block; agblklog=6, inopblog=1 -> aginoBits=7 per xfs_format.h XFS_INO_TO_AGNO).
// Inode N lives at:
//   agOffset(N >> 7) + ((agino >> 1) << 9) + ((agino & 1) << 8)   [agino = N & 127]
// e.g. ino 0x85 (AG1, agino 5) -> 0x8000 + 0x400 + 0x100 = 0x8500.
struct Spec {
    uint32_t blocksize = 512;
    uint8_t blocklog = 9;
    uint16_t inodesize = 256;
    uint8_t inodelog = 8;
    uint8_t inopblog = 1;
    uint32_t agblocks = 64;
    uint8_t agblklog = 6;
    uint32_t agcount = 2;
    uint64_t rootino = 0x85;
    bool v3 = false;
    uint32_t agsInImage = 2;
};

uint64_t AgBytes(const Spec& s, uint64_t ag) { return ag * s.agblocks * s.blocksize; }

uint64_t InoOff(const Spec& s, uint64_t ino) {
    const uint32_t aginoBits = static_cast<uint32_t>(s.agblklog) + static_cast<uint32_t>(s.inopblog);
    const uint64_t agno = ino >> aginoBits;
    const uint64_t agino = ino & ((1ull << aginoBits) - 1);
    return AgBytes(s, agno) + ((agino >> s.inopblog) << s.blocklog) +
           ((agino & ((1u << s.inopblog) - 1)) << s.inodelog);
}

size_t ForkOff(const Spec& s) { return s.v3 ? 176 : 100; } // sizeof(xfs_dinode) vs offsetof(di_crc)

std::vector<uint8_t> BuildImage(const Spec& s) {
    std::vector<uint8_t> img(static_cast<size_t>(AgBytes(s, s.agsInImage)), 0);
    // struct xfs_dsb (BE):
    Wb32(img, 0, 0x58465342);                                    // sb_magicnum 'XFSB'
    Wb32(img, 4, s.blocksize);                                   // sb_blocksize
    Wb64(img, 8, static_cast<uint64_t>(s.agblocks) * s.agcount); // sb_dblocks
    Wb64(img, 56, s.rootino);                                    // sb_rootino
    Wb32(img, 84, s.agblocks);                                   // sb_agblocks
    Wb32(img, 88, s.agcount);                                    // sb_agcount
    Wb16(img, 100, s.v3 ? 0xA005 : 0x2004);                      // sb_versionnum
    Wb16(img, 102, 512);                                         // sb_sectsize
    Wb16(img, 104, s.inodesize);                                 // sb_inodesize
    Wb16(img, 106, static_cast<uint16_t>(s.blocksize / s.inodesize)); // sb_inopblock
    img[120] = s.blocklog;                                       // sb_blocklog
    img[121] = 9;                                                // sb_sectlog
    img[122] = s.inodelog;                                       // sb_inodelog
    img[123] = s.inopblog;                                       // sb_inopblog
    img[124] = s.agblklog;                                       // sb_agblklog
    img[192] = 0;                                                // sb_dirblklog
    if (s.agsInImage > 1) {
        std::memcpy(img.data() + AgBytes(s, 1), img.data(), 512); // per-AG secondary sb
    }
    return img;
}

// struct xfs_dinode: di_magic BE16@0 'IN', di_mode BE16@2, di_version u8@4,
// di_format u8@5, di_nlink BE32@16, di_size BE64@56, di_nextents BE32@76.
// Data fork (dir/file contents) starts at 100 (v2) / 176 (v3).
void WriteInode(std::vector<uint8_t>& img, const Spec& s, uint64_t ino, uint16_t mode,
                uint8_t format, uint64_t size, const std::vector<uint8_t>& fork) {
    const size_t o = static_cast<size_t>(InoOff(s, ino));
    Wb16(img, o, 0x494E);
    Wb16(img, o + 2, mode);
    img[o + 4] = s.v3 ? 3 : 2;
    img[o + 5] = format;
    Wb32(img, o + 16, 1);
    Wb64(img, o + 56, size);
    Wb32(img, o + 76, static_cast<uint32_t>(format == 2 ? fork.size() / 16 : 0)); // di_nextents
    if (!fork.empty()) {
        std::memcpy(img.data() + o + ForkOff(s), fork.data(), fork.size());
    }
}

// 16-byte struct xfs_bmbt_rec: l0:63 flag, l0:9-62 startoff,
// l0:0-8 + l1:21-63 startblock, l1:0-20 blockcount.
void AppendExtRec(std::vector<uint8_t>& fork, uint64_t flag, uint64_t startoff,
                  uint64_t startblock, uint64_t count) {
    const uint64_t l0 = (flag << 63) | (startoff << 9) | (startblock >> 43);
    const uint64_t l1 = ((startblock & ((1ull << 43) - 1)) << 21) | count;
    const size_t o = fork.size(); // capture once: the writers auto-resize
    Wb64(fork, o, l0);
    Wb64(fork, o + 8, l1);
    fork.resize(o + 16);
}

// One-extent data fork helper.
std::vector<uint8_t> OneExtentFork(uint64_t startblock, uint64_t count) {
    std::vector<uint8_t> f;
    AppendExtRec(f, 0, 0, startblock, count);
    return f;
}

// xfs_dir2_sf_hdr {count u8, i8count u8, parent BE64|BE32} then byte-packed
// xfs_dir2_sf_entry {namelen u8, offset BE16, name, [filetype u8 on v5],
// ino BE64|BE32}.
std::vector<uint8_t> SfFork(uint64_t parentIno,
                            const std::vector<std::pair<std::string, uint64_t>>& entries,
                            bool v3) {
    std::vector<uint8_t> f;
    f.push_back(static_cast<uint8_t>(entries.size()));   // count
    f.push_back(0);                                      // i8count (all inos < 4 GiB here)
    Wb32(f, f.size(), static_cast<uint32_t>(parentIno)); // parent (6-byte header)
    for (const auto& e : entries) {
        f.push_back(static_cast<uint8_t>(e.first.size())); // namelen
        Wb16(f, f.size(), 0x30);                           // saved offset (unused by parser)
        f.insert(f.end(), e.first.begin(), e.first.end());
        if (v3) f.push_back(1); // filetype XFS_DIR3_FT_REG_FILE (parser ignores it)
        Wb32(f, f.size(), static_cast<uint32_t>(e.second));
    }
    return f;
}

// Shortform dir inode: di_size of a LOCAL-format dir is the used fork length
// (xfs_dir2_sf_hdr + entries), which the walker trusts as the entry area end.
void WriteSfDir(std::vector<uint8_t>& img, const Spec& s, uint64_t ino, uint64_t parent,
                const std::vector<std::pair<std::string, uint64_t>>& entries, bool v3) {
    std::vector<uint8_t> f = SfFork(parent, entries, v3);
    WriteInode(img, s, ino, 0x41ED /*S_IFDIR|0755*/, 1 /*FMT_LOCAL*/, f.size(), f);
}

// xfs_agi at AG+1024 (XFS_AGI_DADDR=2 * 512-byte BB). Magic 'XAGI' BE32@0,
// agi_unlinked[64] BE32 starts at offset 40 (xfs_format.h).
void WriteAgiUnlinked0(std::vector<uint8_t>& img, const Spec& s, uint32_t ag, uint32_t agino) {
    const size_t o = static_cast<size_t>(AgBytes(s, ag) + 1024);
    Wb32(img, o, 0x58414749); // 'XAGI'
    Wb32(img, o + 4, 1);      // agi_versionnum
    Wb32(img, o + 8, ag);     // agi_seqno
    Wb32(img, o + 12, s.agblocks);
    Wb32(img, o + 40, agino); // agi_unlinked[0]
}

// One xfs_dir2_data_entry at `off`: inumber BE64@0, namelen u8@8, name@9,
// tag BE16 in the last 2 bytes of the 8-byte-aligned record.
void WriteDataEntry(std::vector<uint8_t>& img, size_t off, uint64_t ino, const char* name) {
    const size_t nlen = std::strlen(name);
    Wb64(img, off, ino);
    img[off + 8] = static_cast<uint8_t>(nlen);
    std::memcpy(img.data() + off + 9, name, nlen);
    const size_t entsize = ((9 + nlen + 2u) + 7u) & ~size_t(7u);
    Wb16(img, off + entsize - 2, static_cast<uint16_t>(off)); // tag = own offset
}

struct Hit {
    std::string path;
    uint64_t ino = 0;
    uint64_t size = 0;
    bool isDir = false;
    std::vector<std::pair<uint64_t, uint64_t>> runs;
    int64_t mtime = 0;
};

std::vector<Hit> Walk(XfsParser* p) {
    std::vector<Hit> hits;
    p->walkTree([&](const std::string& path, uint64_t ino, uint64_t size, bool isDir,
                    const std::vector<std::pair<uint64_t, uint64_t>>& runs, int, int64_t mtime) {
        hits.push_back({path, ino, size, isDir, runs, mtime});
    });
    return hits;
}

const Hit* FindHit(const std::vector<Hit>& hits, const std::string& path) {
    for (const auto& h : hits) {
        if (h.path == path) return &h;
    }
    return nullptr;
}

int CountHit(const std::vector<Hit>& hits, const std::string& path) {
    int n = 0;
    for (const auto& h : hits) {
        if (h.path == path) ++n;
    }
    return n;
}

} // namespace

// ---- superblock ---------------------------------------------------------------

TEST(XfsParser, SuperblockAcceptAndFields) {
    for (bool v3 : {false, true}) {
        Spec s;
        s.v3 = v3;
        DiskReader reader;
        reader.attachMemoryVolume(BuildImage(s), 512);
        XfsParser p;
        ASSERT_TRUE(p.open(reader, 0)) << "v3=" << v3;
        const XfsSuperblock& sb = p.superblock();
        EXPECT_EQ(sb.blocksize, 512u);
        EXPECT_EQ(sb.dblocks, 128u);
        EXPECT_EQ(sb.rootino, 0x85u);
        EXPECT_EQ(sb.agblocks, 64u);
        EXPECT_EQ(sb.agcount, 2u);
        EXPECT_EQ(sb.versionnum, v3 ? 0xA005 : 0x2004);
        EXPECT_EQ(sb.inodesize, 256u);
        EXPECT_EQ(sb.blocklog, 9u);
        EXPECT_EQ(sb.inodelog, 8u);
        EXPECT_EQ(sb.inopblog, 1u);
        EXPECT_EQ(sb.agblklog, 6u);
        EXPECT_EQ(sb.hasV3Inodes(), v3);
    }
}

TEST(XfsParser, VolumeNameFromSbFname) {
    Spec s;
    auto img = BuildImage(s);
    std::memcpy(img.data() + 108, "BYTEBACK", 8);
    std::memcpy(img.data() + static_cast<size_t>(AgBytes(s, 1)) + 108, "BYTEBACK", 8);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    EXPECT_EQ(p.superblock().fname, "BYTEBACK");
    const auto hits = Walk(&p);
    ASSERT_NE(FindHit(hits, std::string(kXfsVolNamePathPrefix) + "BYTEBACK"), nullptr)
        << "sb_fname[12] @108 must emit xfs volume-name path";
}

TEST(XfsParser, SuperblockRejectsBadMagic) {
    auto img = BuildImage(Spec{});
    img[0] = 'X'; // "XFSA": sb_magicnum != XFSB (also covers all-zero garbage)
    img[3] = 'A';
    std::memset(img.data() + static_cast<size_t>(AgBytes(Spec{}, 1)), 0, 512);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    EXPECT_FALSE(p.open(reader, 0));
}

TEST(XfsParser, BackupAg1SuperblockUsedWhenPrimaryWiped) {
    Spec s;
    auto img = BuildImage(s);
    WriteInode(img, s, 7, 0x81A4, 2, 4096, OneExtentFork(60, 1));
    WriteSfDir(img, s, 0x85, 0x85, {{"alfa", 7}}, false);
    img[0] = 'X';
    img[3] = 'A';
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0)) << "AG1 XFSB copy must mount when AG0 magic is wiped";
    const auto hits = Walk(&p);
    ASSERT_NE(FindHit(hits, "/alfa"), nullptr);
}

TEST(XfsParser, SuperblockRejectsBadBlocklog) {
    auto img = BuildImage(Spec{});
    img[120] = 7; // sb_blocklog != log2(sb_blocksize=512)=9
    std::memset(img.data() + static_cast<size_t>(AgBytes(Spec{}, 1)), 0, 512);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    EXPECT_FALSE(p.open(reader, 0));
}

TEST(XfsParser, SuperblockRejectsNonPow2Blocksize) {
    auto img = BuildImage(Spec{});
    Wb32(img, 4, 1000); // sb_blocksize not a power of two
    std::memset(img.data() + static_cast<size_t>(AgBytes(Spec{}, 1)), 0, 512);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    EXPECT_FALSE(p.open(reader, 0));
}

TEST(XfsParser, SuperblockRejectsSecondaryMismatch) {
    auto img = BuildImage(Spec{});
    std::memset(img.data() + static_cast<size_t>(AgBytes(Spec{}, 1)), 0, 512); // AG 1 sb wiped
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    EXPECT_FALSE(p.open(reader, 0));
}

TEST(XfsParser, UnreadSecondarySbIsNotMissingFilesystem) {
    Spec s;
    auto img = BuildImage(s);
    WriteInode(img, s, 7, 0x81A4, 2, 4096, OneExtentFork(60, 1));
    WriteSfDir(img, s, 0x85, 0x85, {{"alfa", 7}}, false);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    // AG 1 copy of the superblock starts at agblocks*blocksize → sector 64.
    reader.setMemoryFaultRange(64, 1);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);
    ASSERT_NE(FindHit(hits, "/alfa"), nullptr)
        << "unread AG1 superblock copy must not skip the XFS walk as “not XFS”";
    ASSERT_NE(FindHit(hits, kXfsSbUnreadPath), nullptr);
}

TEST(XfsParser, UnreadRootInodeIsSentinelNotEmptyTree) {
    Spec s;
    auto img = BuildImage(s);
    WriteInode(img, s, 7, 0x81A4, 2, 4096, OneExtentFork(60, 1));
    WriteSfDir(img, s, 0x85, 0x85, {{"alfa", 7}}, false);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    // rootino 0x85 lives at 0x8500 → sector 66. SB + AG1 copy stay readable.
    reader.setMemoryFaultRange(66, 1);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    ASSERT_TRUE(p.walkTree([](const std::string&, uint64_t, uint64_t, bool,
                              const std::vector<std::pair<uint64_t, uint64_t>>&, int, int64_t) {}));
    const auto hits = Walk(&p);
    EXPECT_EQ(FindHit(hits, "/alfa"), nullptr)
        << "unread root inode must not parse zeros as an empty successful tree of /alfa";
    ASSERT_NE(FindHit(hits, kXfsInodeUnreadPath), nullptr);
}

TEST(XfsParser, UnopenedParserFails) {
    XfsParser p;
    std::vector<uint8_t> raw;
    EXPECT_FALSE(p.readInode(0, raw));
    EXPECT_FALSE(p.walkTree([](const std::string&, uint64_t, uint64_t, bool,
                              const std::vector<std::pair<uint64_t, uint64_t>>&, int, int64_t) {}));
}

// ---- inode location (golden offsets) ------------------------------------------

TEST(XfsParser, ReadInodeV2GoldenOffset) {
    // ino 0x85 = AG1, agino 5 -> byte 0x8000 + (5>>1)<<9 + (5&1)<<8 = 0x8500.
    auto img = BuildImage(Spec{});
    const size_t off = static_cast<size_t>(InoOff(Spec{}, 0x85));
    ASSERT_EQ(off, 0x8500u); // hand-computed hex literal
    Wb16(img, off, 0x494E);  // di_magic 'IN' — placed ONLY at the golden offset
    Wb64(img, off + 56, 0x1122334455667788ull); // di_size sentinel

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    std::vector<uint8_t> raw;
    ASSERT_TRUE(p.readInode(0x85, raw));
    EXPECT_EQ(raw.size(), 256u);
    EXPECT_EQ(raw[0], 0x49u);
    EXPECT_EQ(raw[1], 0x4Eu);
    uint64_t sz = 0; // di_size BE64 @56 read back through the parser's IO path
    for (int i = 0; i < 8; ++i) sz = (sz << 8) | raw[56 + i];
    EXPECT_EQ(sz, 0x1122334455667788ull);
    // ino 0x84 maps to 0x8400, which has no 'IN' magic -> honest failure.
    std::vector<uint8_t> raw2;
    EXPECT_FALSE(p.readInode(0x84, raw2));
    // Out-of-range AG -> rejected before IO.
    EXPECT_FALSE(p.readInode(0x85 + (1ull << 7) * 2, raw2));
}

TEST(XfsParser, ReadInodeV3GoldenOffset) {
    Spec s;
    s.v3 = true;
    s.rootino = 0x84; // AG1, agino 4 -> 0x8000 + (4>>1)<<9 + 0 = 0x8400
    auto img = BuildImage(s);
    const size_t off = static_cast<size_t>(InoOff(s, 0x84));
    ASSERT_EQ(off, 0x8400u); // hand-computed hex literal
    Wb16(img, off, 0x494E);
    img[off + 4] = 3; // di_version = 3

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    std::vector<uint8_t> raw;
    ASSERT_TRUE(p.readInode(0x84, raw));
    EXPECT_EQ(raw[4], 3u);
}

// ---- extent decode (hex-literal record, unwritten flag, multi-extent) ---------

TEST(XfsParser, ExtentDecodeFlagAndMultiExtent) {
    auto img = BuildImage(Spec{});
    // File at ino 7 (AG0, agino 7 -> byte 0x700), two extent records in the fork:
    // rec0 hand-computed bytes: l0 = 0x0000000000000E00, l1 = 0x2468A00003
    //   [flag:1][startoff:54][startblock:52][count:21]
    //   flag=0 (written), startoff=(l0>>9)=7 (leaving a 7-block leading sparse hole!),
    //   startblock=((l0&0x1FF)<<43)|(l1>>21) = 0x12345, count = 3
    //   -> sparse hole (UINT64_MAX, 7*512=0xE00), then run (0x12345*512, 3*512) = (0x2468A00, 0x600)
    // rec1: flag=0, startoff=10, startblock=100, count=1 -> (51200, 512)
    std::vector<uint8_t> fork;
    Wb64(fork, 0, 0x0000000000000E00ull);
    Wb64(fork, 8, 0x2468A00003ull);
    fork.resize(16);
    AppendExtRec(fork, 0, 10, 100, 1);
    WriteInode(img, Spec{}, 7, 0x81A4 /*S_IFREG|0644*/, 2 /*FMT_EXTENTS*/, 0xCAFEBABE, fork);
    // Root dir (ino 0x85) shortform -> "note" -> 7.
    WriteSfDir(img, Spec{}, 0x85, 0x85, {{"note", 7}}, false);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);
    const Hit* note = FindHit(hits, "/note");
    ASSERT_NE(note, nullptr);
    EXPECT_FALSE(note->isDir);
    EXPECT_EQ(note->size, 0xCAFEBABEull);
    ASSERT_EQ(note->runs.size(), 3u);
    EXPECT_EQ(note->runs[0].first, UINT64_MAX);   // leading sparse hole [0..7)
    EXPECT_EQ(note->runs[0].second, 0xE00ull);    // 7 * 512
    EXPECT_EQ(note->runs[1].first, 0x2468A00ull); // hand-computed hex literal
    EXPECT_EQ(note->runs[1].second, 0x600ull);
    EXPECT_EQ(note->runs[2].first, 51200u);
    EXPECT_EQ(note->runs[2].second, 512u);
    const Hit* root = FindHit(hits, "/");
    ASSERT_NE(root, nullptr);
    EXPECT_TRUE(root->isDir);
    EXPECT_EQ(root->ino, 0x85u);
}

// ---- shortform dir walk --------------------------------------------------------

TEST(XfsParser, ShortformDirWalk) {
    auto img = BuildImage(Spec{});
    WriteInode(img, Spec{}, 7, 0x81A4, 2, 4096, OneExtentFork(60, 1)); // run (30720, 512)
    WriteInode(img, Spec{}, 8, 0x81A4, 2, 4096, OneExtentFork(61, 1));
    WriteSfDir(img, Spec{}, 0x85, 0x85, {{"alfa", 7}, {"beta.txt", 8}}, false);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);
    const Hit* a = FindHit(hits, "/alfa");
    ASSERT_NE(a, nullptr);
    EXPECT_FALSE(a->isDir);
    EXPECT_EQ(a->ino, 7u);
    ASSERT_EQ(a->runs.size(), 1u);
    EXPECT_EQ(a->runs[0].first, 30720u); // 60*512
    EXPECT_EQ(a->runs[0].second, 512u);
    const Hit* b = FindHit(hits, "/beta.txt");
    ASSERT_NE(b, nullptr);
    EXPECT_EQ(b->ino, 8u);
}

TEST(XfsParser, DiMtimeSetsHitMtime) {
    auto img = BuildImage(Spec{});
    WriteInode(img, Spec{}, 7, 0x81A4, 2, 4096, OneExtentFork(60, 1));
    WriteSfDir(img, Spec{}, 0x85, 0x85, {{"alfa", 7}}, false);
    Wb32(img, static_cast<size_t>(InoOff(Spec{}, 7)) + 40, 1577923200u);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);
    const Hit* a = FindHit(hits, "/alfa");
    ASSERT_NE(a, nullptr);
    EXPECT_EQ(a->mtime, 1577923200);
}

// ---- block dir walk ('XD2B', entries + unused region + leaf-table tail) --------

TEST(XfsParser, BlockDirWalk) {
    Spec s;
    auto img = BuildImage(s);
    // Root dir -> extent (startoff 0, startblock 20, count 1): dir block @0x2800.
    {
        std::vector<uint8_t> f;
        AppendExtRec(f, 0, 0, 20, 1);
        WriteInode(img, s, 0x85, 0x41ED, 2, 512, f);
    }
    const size_t blk = static_cast<size_t>(20 * 512);
    // xfs_dir2_data_hdr: magic 'XD2B' BE32@0, bestfree[3] @4..16.
    Wb32(img, blk, 0x58443242);
    WriteDataEntry(img, blk + 16, 0x85, ".");
    WriteDataEntry(img, blk + 32, 0x85, "..");
    WriteDataEntry(img, blk + 48, 7, "doc");
    // xfs_dir2_data_unused: freetag BE16@64=0xffff, length BE16@66, tag at its end.
    Wb16(img, blk + 64, 0xFFFF);
    Wb16(img, blk + 66, 496 - 64); // free region ends where the leaf table begins
    Wb16(img, blk + 494, 64);
    // xfs_dir2_block_tail {count BE32, stale BE32} in the last 8 bytes.
    Wb32(img, blk + 504, 1);
    Wb32(img, blk + 508, 0);
    // "doc" -> ino 7 regular file at fsb 50.
    WriteInode(img, s, 7, 0x81A4, 2, 1, OneExtentFork(50, 1));

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);
    const Hit* doc = FindHit(hits, "/doc");
    ASSERT_NE(doc, nullptr);
    EXPECT_FALSE(doc->isDir);
    EXPECT_EQ(doc->ino, 7u);
    ASSERT_EQ(doc->runs.size(), 1u);
    EXPECT_EQ(doc->runs[0].first, 25600u); // 50*512
    EXPECT_EQ(doc->runs[0].second, 512u);
    EXPECT_EQ(CountHit(hits, "/."), 0); // "." and ".." never emitted
    EXPECT_EQ(CountHit(hits, "/.."), 0);
    EXPECT_NE(FindHit(hits, "/"), nullptr);
}

TEST(XfsParser, UnreadBlockDirIsSentinelNotEmptyDirectory) {
    Spec s;
    auto img = BuildImage(s);
    {
        std::vector<uint8_t> f;
        AppendExtRec(f, 0, 0, 20, 1);
        WriteInode(img, s, 0x85, 0x41ED, 2, 512, f);
    }
    const size_t blk = static_cast<size_t>(20 * 512);
    Wb32(img, blk, 0x58443242);
    WriteDataEntry(img, blk + 16, 0x85, ".");
    WriteDataEntry(img, blk + 32, 0x85, "..");
    WriteDataEntry(img, blk + 48, 7, "doc");
    WriteInode(img, s, 7, 0x81A4, 2, 1, OneExtentFork(50, 1));

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    reader.setMemoryFaultRange(20, 1);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);
    EXPECT_EQ(FindHit(hits, "/doc"), nullptr)
        << "unread XFS dir must not parse zeros as an empty listing of /doc";
    ASSERT_NE(FindHit(hits, kXfsDirUnreadPath), nullptr);
}

TEST(XfsScan, UnreadDirSurfacesDiscoverySource) {
    Spec s;
    auto img = BuildImage(s);
    {
        std::vector<uint8_t> f;
        AppendExtRec(f, 0, 0, 20, 1);
        WriteInode(img, s, 0x85, 0x41ED, 2, 512, f);
    }
    const size_t blk = static_cast<size_t>(20 * 512);
    Wb32(img, blk, 0x58443242);
    WriteDataEntry(img, blk + 16, 0x85, ".");
    WriteDataEntry(img, blk + 32, 0x85, "..");
    WriteDataEntry(img, blk + 48, 7, "doc");
    WriteInode(img, s, 7, 0x81A4, 2, 1, OneExtentFork(50, 1));

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    reader.setMemoryFaultRange(20, 1);
    std::atomic<bool> running{true};
    bool sawDoc = false;
    bool sawUnread = false;
    runQuickScan(reader, [&](const FileRecord& fr) {
        if (fr.name == "doc") sawDoc = true;
        if (fr.source == "xfs_dir_unread") sawUnread = true;
    }, [](uint64_t, uint64_t) {}, &running);
    EXPECT_FALSE(sawDoc);
    EXPECT_TRUE(sawUnread);
}

// ---- leaf dir walk (XD2D data block + skipped index leaf block) -----------------

TEST(XfsParser, LeafDirWalkSkipsIndexBlocks) {
    Spec s;
    auto img = BuildImage(s);
    // Root dir extents: (startoff 0, startblock 20) data block, (1, 21) leaf1 index.
    {
        std::vector<uint8_t> f;
        AppendExtRec(f, 0, 0, 20, 1);
        AppendExtRec(f, 1, 1, 21, 1);
        WriteInode(img, s, 0x85, 0x41ED, 2, 1024, f);
    }
    const size_t data = static_cast<size_t>(20 * 512);
    Wb32(img, data, 0x58443244); // 'XD2D' xfs_dir2_data_hdr.magic
    WriteDataEntry(img, data + 16, 8, "one");
    WriteDataEntry(img, data + 32, 9, "two");
    Wb16(img, data + 48, 0xFFFF);
    Wb16(img, data + 50, 512 - 48);
    Wb16(img, data + 510, 48);
    // Leaf1 block: xfs_da_blkinfo {forw BE32@0, back BE32@4, magic BE16@8=0xd2f1},
    // count BE16@12, stale BE16@14, then xfs_dir2_leaf_entry {hash BE32, addr BE32}.
    // Holds NO entries itself — the walker must skip it (else dupes/garbage).
    const size_t leaf = static_cast<size_t>(21 * 512);
    Wb16(img, leaf + 8, 0xd2f1);
    Wb16(img, leaf + 12, 2);
    Wb32(img, leaf + 16, 0x1234);
    Wb32(img, leaf + 20, 8);
    Wb32(img, leaf + 24, 0x5678);
    Wb32(img, leaf + 28, 16);
    WriteInode(img, s, 8, 0x81A4, 2, 1, OneExtentFork(60, 1));
    WriteInode(img, s, 9, 0x81A4, 2, 1, OneExtentFork(61, 1));

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);
    EXPECT_EQ(CountHit(hits, "/one"), 1);
    EXPECT_EQ(CountHit(hits, "/two"), 1);
    const Hit* one = FindHit(hits, "/one");
    const Hit* two = FindHit(hits, "/two");
    ASSERT_NE(one, nullptr);
    ASSERT_NE(two, nullptr);
    EXPECT_EQ(one->ino, 8u);
    EXPECT_EQ(two->ino, 9u);
}

// ---- B+tree data fork (in-inode internal root -> on-disk leaf) ------------------

namespace {

// Assemble a btree-format file inode: in-inode root level 1 with one pointer to
// an on-disk leaf block at fsb `leafFsb` holding one extent record.
void WriteBtreeFile(std::vector<uint8_t>& img, const Spec& s, uint64_t ino,
                    uint64_t leafFsb, uint32_t leafMagic) {
    const size_t inoOff = static_cast<size_t>(InoOff(s, ino));
    const size_t fo = inoOff + ForkOff(s);
    const size_t forkLen = s.inodesize - ForkOff(s);           // XFS_LITINO
    const size_t maxrecs = (forkLen - 4) / 16;                 // xfs_bmdr_maxrecs, internal
    Wb16(img, fo, 1);                                          // xfs_bmdr_block.bb_level
    Wb16(img, fo + 2, 1);                                      // .bb_numrecs
    Wb64(img, fo + 4, 0);                                      // xfs_bmbt_key.br_startoff
    Wb64(img, fo + 4 + maxrecs * 8, leafFsb);                  // xfs_bmdr_ptr_addr(0)
    img[inoOff + 4] = s.v3 ? 3 : 2;                            // di_version
    img[inoOff + 5] = 3;                                       // di_format = BTREE
    Wb16(img, inoOff, 0x494E);                                 // di_magic
    Wb16(img, inoOff + 2, 0x81A4);                             // di_mode S_IFREG|0644
    Wb32(img, inoOff + 16, 1);                                 // di_nlink
    Wb64(img, inoOff + 56, 2048);                              // di_size
    // On-disk leaf: 'BMAP' 24-byte (v4) or 'BMA3' 72-byte (v5, CRC) header,
    // then one xfs_bmbt_rec (startoff 0, startblock 40, count 2).
    const size_t lb = static_cast<size_t>(leafFsb * s.blocksize);
    Wb32(img, lb, leafMagic);
    Wb16(img, lb + 4, 0); // bb_level
    Wb16(img, lb + 6, 1); // bb_numrecs
    Wb64(img, lb + 8, 0xFFFFFFFFFFFFFFFFull);  // bb_leftsib NULLFSBLOCK
    Wb64(img, lb + 16, 0xFFFFFFFFFFFFFFFFull); // bb_rightsib NULLFSBLOCK
    std::vector<uint8_t> rec;
    AppendExtRec(rec, 0, 0, 40, 2);
    const size_t recOff = (leafMagic == 0x424D4133) ? 72 : 24; // LBLOCK_CRC_LEN vs LBLOCK_LEN
    std::memcpy(img.data() + lb + recOff, rec.data(), 16);
}

} // namespace

TEST(XfsParser, BtreeFileWalkV2) {
    auto img = BuildImage(Spec{});
    WriteBtreeFile(img, Spec{}, 7, 30, 0x424D4150 /*'BMAP'*/);
    WriteSfDir(img, Spec{}, 0x85, 0x85, {{"big", 7}}, false);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);
    const Hit* big = FindHit(hits, "/big");
    ASSERT_NE(big, nullptr);
    EXPECT_FALSE(big->isDir);
    EXPECT_EQ(big->size, 2048u);
    ASSERT_EQ(big->runs.size(), 1u);
    EXPECT_EQ(big->runs[0].first, 20480u); // 40*512
    EXPECT_EQ(big->runs[0].second, 1024u); // 2*512
}

TEST(XfsParser, UnreadBmapLeafIsSentinelNotEmptyRuns) {
    auto img = BuildImage(Spec{});
    WriteBtreeFile(img, Spec{}, 7, 30, 0x424D4150 /*'BMAP'*/);
    WriteSfDir(img, Spec{}, 0x85, 0x85, {{"big", 7}}, false);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    // BMAP leaf at fsb 30 * 512 → sector 30. Inode + dir stay readable.
    reader.setMemoryFaultRange(30, 1);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);
    const Hit* big = FindHit(hits, "/big");
    ASSERT_NE(big, nullptr);
    EXPECT_TRUE(big->runs.empty())
        << "unread BMAP leaf must not decode zeros as a live extent";
    ASSERT_NE(FindHit(hits, kXfsBmapUnreadPath), nullptr);
}

TEST(XfsParser, BtreeFileWalkV3) {
    // v5 filesystem: fork @176, maxrecs = (256-176-4)/16 = 4 -> ptr0 @ fork+36;
    // 'BMA3' leaf with the 72-byte CRC header. Proves all three v3 offsets at once.
    Spec s;
    s.v3 = true;
    s.rootino = 0x84;
    auto img = BuildImage(s);
    WriteBtreeFile(img, s, 7, 30, 0x424D4133 /*'BMA3'*/);
    WriteSfDir(img, s, 0x84, 0x84, {{"big", 7}}, true); // dir3 sf entry (filetype byte)

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);
    const Hit* big = FindHit(hits, "/big");
    ASSERT_NE(big, nullptr) << "v3 fork offset (176) or 'BMA3' header (72) slipped";
    ASSERT_EQ(big->runs.size(), 1u);
    EXPECT_EQ(big->runs[0].first, 20480u);
    EXPECT_EQ(big->runs[0].second, 1024u);
}

// ---- cycle guard ---------------------------------------------------------------

TEST(XfsParser, CycleGuardTerminates) {
    auto img = BuildImage(Spec{});
    // Root 0x85 -> "b" -> 0x86; 0x86 -> "a" -> 0x85 (back edge) and "s" -> itself.
    WriteSfDir(img, Spec{}, 0x85, 0x85, {{"b", 0x86}}, false);
    WriteSfDir(img, Spec{}, 0x86, 0x85, {{"a", 0x85}, {"s", 0x86}}, false);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);
    EXPECT_TRUE(p.walkTree([](const std::string&, uint64_t, uint64_t, bool,
                              const std::vector<std::pair<uint64_t, uint64_t>>&, int, int64_t) {}));
    ASSERT_EQ(hits.size(), 2u); // "/" and "/b" — visited set breaks the cycle
    EXPECT_EQ(hits[0].path, "/");
    EXPECT_EQ(hits[1].path, "/b");
}

// ---- depth cap ------------------------------------------------------------------

TEST(XfsParser, DepthCapBounded) {
    Spec s;
    s.rootino = 2;      // chain of 70 dirs: ino 2 -> "d" -> 3 -> ... -> 71
    s.agblocks = 128;   // bigger AG so the whole chain stays inside AG 0 —
    s.agblklog = 7;     // inodes must never sit at agino 0 (the AG sb slot)
    auto img = BuildImage(s);
    for (uint64_t ino = 2; ino < 71; ++ino) {
        WriteSfDir(img, s, ino, ino, {{"d", ino + 1}}, false);
    }
    WriteSfDir(img, s, 71, 71, {}, false);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);
    // Depth cap 64: root (depth 0) through depth 64 -> exactly 65 dirs visited;
    // the chain is longer, so the cap (not the data) ended the walk.
    EXPECT_EQ(hits.size(), 65u);
    for (const auto& h : hits) EXPECT_TRUE(h.isDir);
    ASSERT_NE(FindHit(hits, "/d"), nullptr);
    EXPECT_EQ(FindHit(hits, "/d")->ino, 3u); // first child
}

TEST(XfsParser, V3InodeCrcOkAndMismatch) {
    Spec s;
    s.v3 = true;
    auto img = BuildImage(s);
    WriteInode(img, s, 7, 0x81A4, 2, 4096, OneExtentFork(60, 1));
    const size_t o = static_cast<size_t>(InoOff(s, 7));
    ASSERT_EQ(o, 0x700u);
    EXPECT_FALSE(xfsDinodeCrcOk(img.data() + o, s.inodesize))
        << "unstamped v3 inode (di_crc=0) must not verify";
    std::vector<uint8_t> zeroed(img.begin() + static_cast<std::ptrdiff_t>(o),
                                img.begin() + static_cast<std::ptrdiff_t>(o + s.inodesize));
    zeroed[100] = zeroed[101] = zeroed[102] = zeroed[103] = 0;
    const uint32_t crc = refsCrc32c(zeroed.data(), zeroed.size());
    Wb32(img, o + 100, crc);
    EXPECT_TRUE(xfsDinodeCrcOk(img.data() + o, s.inodesize));
    img[o + 56] ^= 1; // di_size
    EXPECT_FALSE(xfsDinodeCrcOk(img.data() + o, s.inodesize));
}

TEST(XfsScan, V3CrcMismatchLowersConfidenceKeepsFile) {
    Spec s;
    s.v3 = true;
    s.rootino = 0x84;
    auto img = BuildImage(s);
    WriteInode(img, s, 7, 0x81A4, 2, 4096, OneExtentFork(60, 1));
    WriteSfDir(img, s, 0x84, 0x84, {{"note", 7}}, true);
    const size_t o = static_cast<size_t>(InoOff(s, 7));
    img[o + 2] ^= 0; // keep mode
    img[o + 56] ^= 0;
    // Leave di_crc zero so skip-4 CRC fails against ITU-style Castagnoli.

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    std::atomic<bool> running{true};
    FileRecord note{};
    bool saw = false;
    runQuickScan(reader, [&](const FileRecord& fr) {
        if (fr.name == "note") {
            note = fr;
            saw = true;
        }
    }, [](uint64_t, uint64_t) {}, &running);
    ASSERT_TRUE(saw) << "CRC mismatch must not drop the file";
    EXPECT_EQ(note.source, "xfs_inode");
    EXPECT_GE(note.confidence, 40);
    EXPECT_LE(note.confidence, 55);
}

TEST(XfsScan, UnlinkedInodeEmitsDeletedFile) {
    Spec s;
    auto img = BuildImage(s);
    ASSERT_EQ(AgBytes(s, 0) + 1024, 0x400u); // XFS_AGI_DADDR golden
    WriteInode(img, s, 7, 0x81A4, 2, 4096, OneExtentFork(60, 1));
    Wb32(img, static_cast<size_t>(InoOff(s, 7)) + 16, 0); // di_nlink = 0
    WriteAgiUnlinked0(img, s, 0, 7);
    WriteSfDir(img, s, 0x85, 0x85, {}, false); // not in the live namespace

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    std::atomic<bool> running{true};
    FileRecord hit{};
    bool saw = false;
    runQuickScan(reader, [&](const FileRecord& fr) {
        if (fr.source == "xfs_unlinked") {
            hit = fr;
            saw = true;
        }
    }, [](uint64_t, uint64_t) {}, &running);
    ASSERT_TRUE(saw) << "AGI iunlinked inode with nlink=0 must emit even if absent from dirs";
    EXPECT_EQ(hit.name, "inode-7");
    EXPECT_EQ(hit.status, 0);
    EXPECT_GE(hit.confidence, 40);
    EXPECT_LE(hit.confidence, 55);
    EXPECT_FALSE(hit.runs.empty());
}

TEST(XfsScan, TreeFileOnUnlinkedListIsNotDuplicated) {
    Spec s;
    auto img = BuildImage(s);
    WriteInode(img, s, 7, 0x81A4, 2, 4096, OneExtentFork(60, 1));
    WriteAgiUnlinked0(img, s, 0, 7);
    WriteSfDir(img, s, 0x85, 0x85, {{"note", 7}}, false);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    std::atomic<bool> running{true};
    int notes = 0;
    int unlinked = 0;
    runQuickScan(reader, [&](const FileRecord& fr) {
        if (fr.name == "note") ++notes;
        if (fr.source == "xfs_unlinked") ++unlinked;
    }, [](uint64_t, uint64_t) {}, &running);
    EXPECT_EQ(notes, 1);
    EXPECT_EQ(unlinked, 0);
}

TEST(XfsParser, SparseHolesAndUnwrittenExtentsEmitSentinel) {
    Spec s;
    auto img = BuildImage(s);
    // Out-of-order extents on disk:
    //   [0..1)  written @ fsb 40
    //   [1..4)  sparse hole (3 blocks = 1536 B) -> UINT64_MAX
    //   [4..5)  written @ fsb 44
    //   [5..8)  unwritten preallocated (flag=1, fsb 45, 3 blocks = 1536 B) -> UINT64_MAX (must NOT expose fsb 45!)
    //   [8..9)  written @ fsb 50
    std::vector<uint8_t> fork;
    AppendExtRec(fork, 0, 8, 50, 1);
    AppendExtRec(fork, 1, 5, 45, 3); // unwritten!
    AppendExtRec(fork, 0, 0, 40, 1);
    AppendExtRec(fork, 0, 4, 44, 1);
    WriteInode(img, s, 7, 0x81A4, 2, 9 * 512, fork);
    WriteSfDir(img, s, 0x85, 0x85, {{"sparse.bin", 7}}, false);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);
    const Hit* sp = FindHit(hits, "/sparse.bin");
    ASSERT_NE(sp, nullptr);
    ASSERT_EQ(sp->runs.size(), 5u);
    EXPECT_EQ(sp->runs[0].first, 40u * 512u);
    EXPECT_EQ(sp->runs[0].second, 512u);
    EXPECT_EQ(sp->runs[1].first, UINT64_MAX);
    EXPECT_EQ(sp->runs[1].second, 3u * 512u);
    EXPECT_EQ(sp->runs[2].first, 44u * 512u);
    EXPECT_EQ(sp->runs[2].second, 512u);
    EXPECT_EQ(sp->runs[3].first, UINT64_MAX);
    EXPECT_EQ(sp->runs[3].second, 3u * 512u);
    EXPECT_EQ(sp->runs[4].first, 50u * 512u);
    EXPECT_EQ(sp->runs[4].second, 512u);
}

TEST(XfsParser, DeletedDirentSlackCarvedFromUnusedRegion) {
    Spec s;
    auto img = BuildImage(s);
    // Root dir in block-dir format ('XD2B') at fsb 20.
    WriteInode(img, s, 0x85, 0x41ED, 2, 512, OneExtentFork(20, 1));
    const size_t blk = 20 * 512;
    Wb32(img, blk, 0x58443242); // 'XD2B'
    WriteDataEntry(img, blk + 16, 0x85, ".");
    WriteDataEntry(img, blk + 32, 0x85, "..");
    WriteDataEntry(img, blk + 48, 7, "live.txt"); // entsize = Round8(9+8+2) = 24 -> ends at 72

    // 0xFFFF unused region [72 .. 496) (length 424):
    //   1) At offset 72: single deleted entry "del1.txt" -> ino 8 where XFS overwrote
    //      bytes 0..3 with {0xFFFF, 424}, leaving low-32 ino=8 @+4, namelen=8 @+8, name @+9.
    //   2) At offset 96 (72 + 24): coalesced intact deleted entry "del2.dat" -> ino 9
    //      with full be64 ino @+0, namelen=8 @+8, name @+9.
    //   3) At offset 120: stale slack shadow of live ino 7 ("old_live") -> must NOT duplicate live ino 7.
    //   4) At offset 144: invalid garbage (bad AG ino 0x999999 + non-UTF8 bytes) -> must be ignored.
    WriteDataEntry(img, blk + 72, 8, "del1.txt");
    Wb16(img, blk + 72, 0xFFFF);         // overwrite freetag
    Wb16(img, blk + 74, 496 - 72);       // overwrite length
    WriteDataEntry(img, blk + 96, 9, "del2.dat");
    WriteDataEntry(img, blk + 120, 7, "old_live");
    Wb64(img, blk + 144, 0x0000000000999999ull);
    img[blk + 152] = 4;
    img[blk + 153] = 0xFF;
    img[blk + 154] = 0xFE;
    Wb16(img, blk + 494, 72);            // unused tail tag
    Wb32(img, blk + 504, 1);             // xfs_dir2_block_tail.count
    Wb32(img, blk + 508, 0);

    WriteInode(img, s, 7, 0x81A4, 2, 100, OneExtentFork(50, 1));
    WriteInode(img, s, 8, 0x81A4, 2, 200, OneExtentFork(51, 1));
    WriteInode(img, s, 9, 0x81A4, 2, 300, OneExtentFork(52, 1));

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);

    ASSERT_NE(FindHit(hits, "/live.txt"), nullptr);
    const Hit* d1 = FindHit(hits, std::string(kXfsUnlinkedPathPrefix) + "del1.txt");
    const Hit* d2 = FindHit(hits, std::string(kXfsUnlinkedPathPrefix) + "del2.dat");
    ASSERT_NE(d1, nullptr) << "first deleted entry in 0xFFFF region must be carved";
    ASSERT_NE(d2, nullptr) << "coalesced deleted entry inside 0xFFFF slack must be carved";
    EXPECT_EQ(d1->ino, 8u);
    EXPECT_EQ(d1->size, 200u);
    ASSERT_EQ(d1->runs.size(), 1u);
    EXPECT_EQ(d1->runs[0].first, 51u * 512u);
    EXPECT_EQ(d2->ino, 9u);
    EXPECT_EQ(d2->size, 300u);
    ASSERT_EQ(d2->runs.size(), 1u);
    EXPECT_EQ(d2->runs[0].first, 52u * 512u);
    EXPECT_EQ(FindHit(hits, std::string(kXfsUnlinkedPathPrefix) + "old_live"), nullptr)
        << "slack shadow pointing to a live visited inode must not emit as deleted";
}

TEST(XfsParser, XlogJournalRecoversDeletedInode) {
    Spec s;
    auto img = BuildImage(s);
    // Place internal journal at AG0 fsb 32 (4 blocks = 2048 bytes).
    Wb64(img, 48, 32ull); // sb_logstart
    Wb32(img, 96, 4u);    // sb_logblocks
    Wb64(img, static_cast<size_t>(AgBytes(s, 1)) + 48, 32ull);
    Wb32(img, static_cast<size_t>(AgBytes(s, 1)) + 96, 4u);

    // Empty root dir; inode 10 on disk is wiped (all zeros), surviving ONLY in xlog!
    WriteSfDir(img, s, 0x85, 0x85, {}, false);

    // Build payload containing 3 xlog_op_header ops for transaction tid=0x11223344:
    //   op0: XFS_LI_INODE (0x123B) xfs_inode_log_format_64 (56 bytes, host-LE)
    //   op1: xfs_log_dinode core (100 bytes, host-LE: magic='IN', mode=S_IFREG, fmt=EXTENTS, size=512, nextents=1)
    //   op2: XFS_ILOG_DEXT (16 bytes, on-disk BE xfs_bmbt_rec: startoff=0, startblock=55, count=1)
    std::vector<uint8_t> payload(512, 0);
    auto writeLe16Buf = [](std::vector<uint8_t>& b, size_t o, uint16_t v) {
        b[o] = static_cast<uint8_t>(v & 0xFF);
        b[o + 1] = static_cast<uint8_t>(v >> 8);
    };
    auto writeLe32Buf = [](std::vector<uint8_t>& b, size_t o, uint32_t v) {
        for (int i = 0; i < 4; ++i) b[o + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
    };
    auto writeLe64Buf = [](std::vector<uint8_t>& b, size_t o, uint64_t v) {
        for (int i = 0; i < 8; ++i) b[o + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
    };

    size_t op = 0;
    const uint32_t tid = 0x11223344u;
    // op0 header + 56B xfs_inode_log_format_64
    Wb32(payload, op + 0, tid);
    Wb32(payload, op + 4, 56);
    payload[op + 8] = 0x69; // XFS_TRANSACTION
    op += 12;
    writeLe16Buf(payload, op + 0, 0x123Bu); // XFS_LI_INODE
    writeLe16Buf(payload, op + 2, 3);       // ilf_size
    writeLe32Buf(payload, op + 4, 0x001u | 0x004u); // XFS_ILOG_CORE | XFS_ILOG_DEXT
    writeLe16Buf(payload, op + 10, 16);     // ilf_dsize = 16
    writeLe64Buf(payload, op + 16, 10ull);  // ilf_ino = 10
    op += 56;

    // op1 header + 100B xfs_log_dinode (host-LE)
    Wb32(payload, op + 0, tid);
    Wb32(payload, op + 4, 100);
    payload[op + 8] = 0x69;
    op += 12;
    writeLe16Buf(payload, op + 0, 0x494Eu); // di_magic 'IN'
    writeLe16Buf(payload, op + 2, 0x81A4u); // di_mode S_IFREG
    payload[op + 4] = 2;                    // di_version
    payload[op + 5] = 2;                    // di_format = EXTENTS
    writeLe32Buf(payload, op + 40, 1700001234u); // di_mtime
    writeLe64Buf(payload, op + 56, 512ull); // di_size
    writeLe32Buf(payload, op + 76, 1u);     // di_nextents
    op += 100;

    // op2 header + 16B xfs_bmbt_rec (BE) -> fsb 55, count 1
    Wb32(payload, op + 0, tid);
    Wb32(payload, op + 4, 16);
    payload[op + 8] = 0x69;
    op += 12;
    std::vector<uint8_t> ext = OneExtentFork(55, 1);
    std::memcpy(payload.data() + op, ext.data(), ext.size());

    // Stamp sector 0's first 4 bytes with h_cycle = 7 and save original 4 bytes in h_cycle_data[0]!
    const size_t logHdrOff = 32 * 512;
    const uint32_t cycle = 7u;
    Wb32(img, logHdrOff + 0, 0xFEEDBABEu); // h_magicno
    Wb32(img, logHdrOff + 4, cycle);       // h_cycle
    Wb32(img, logHdrOff + 8, 2);           // h_version = 2
    Wb32(img, logHdrOff + 12, 512);        // h_len = 512
    std::memcpy(img.data() + logHdrOff + 44, payload.data(), 4); // h_cycle_data[0] = original first 4 bytes
    Wb32(payload, 0, cycle);               // cycle-stamp on-disk payload sector 0
    std::memcpy(img.data() + logHdrOff + 512, payload.data(), 512);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    XfsParser p;
    ASSERT_TRUE(p.open(reader, 0));
    const auto hits = Walk(&p);

    const Hit* h = FindHit(hits, std::string(kXfsUnlinkedPathPrefix) + "xlog-inode-10");
    ASSERT_NE(h, nullptr) << "XFS_LI_INODE inside xlog must recover wiped inode 10";
    EXPECT_EQ(h->ino, 10u);
    EXPECT_EQ(h->size, 512u);
    EXPECT_EQ(h->mtime, 1700001234);
    ASSERT_EQ(h->runs.size(), 1u);
    EXPECT_EQ(h->runs[0].first, 55u * 512u);
    EXPECT_EQ(h->runs[0].second, 512u);
}
