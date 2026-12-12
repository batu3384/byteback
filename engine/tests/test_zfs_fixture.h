#pragma once

// Synthetic single-vdev ZFS pool image builder for tests. Writes real
// on-disk structures per the OpenZFS 2.2.x layout: vdev labels, uberblock
// ring, MOS chain (object directory -> dsl_dir -> dsl_dataset -> ZPL objset),
// micro/fat ZAP directories, SA bonus attributes, direct/indirect data
// blkptrs, lz4-compressed blocks. All multi-byte blkptr/dnode/ZAP fields are
// little-endian; nvlist is XDR big-endian.

#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "lz4.h"

namespace byteback {
namespace zfsfix {

inline void le16w(uint8_t* p, uint16_t v) { p[0] = static_cast<uint8_t>(v); p[1] = static_cast<uint8_t>(v >> 8); }
inline void le32w(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; ++i) { p[i] = static_cast<uint8_t>(v); v >>= 8; }
}
inline void le64w(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) { p[i] = static_cast<uint8_t>(v); v >>= 8; }
}
inline void be32w(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24); p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8); p[3] = static_cast<uint8_t>(v);
}

// ---- in-memory image: sparse-ish flat vector -----------------------------

struct Image {
    std::vector<uint8_t> bytes;
    explicit Image(size_t size) : bytes(size, 0) {}
    void put(uint64_t off, const uint8_t* data, size_t len) {
        std::memcpy(bytes.data() + off, data, len);
    }
    void put(uint64_t off, const std::vector<uint8_t>& v) { put(off, v.data(), v.size()); }
};

// ---- allocator: bump-allocate blocks in the data area ---------------------

struct Alloc {
    uint64_t next = 4 * 1024 * 1024; // after labels+boot
    uint64_t alloc(size_t bytes) {
        const uint64_t r = next;
        next += (bytes + 511) & ~static_cast<size_t>(511);
        return r;
    }
};

// ---- blkptr encode ---------------------------------------------------------

inline void encodeBlkptr(uint8_t raw[128], uint64_t vdev, uint64_t offSectors,
                         uint64_t asizeBytes, uint64_t lsize, uint64_t psize,
                         uint8_t compress, uint8_t checksum, uint8_t type,
                         uint8_t level, uint64_t birth = 5) {
    std::memset(raw, 0, 128);
    uint64_t w0 = ((asizeBytes >> 9) & 0xFFFFFF) | ((vdev & 0xFFFFFF) << 32);
    uint64_t w1 = offSectors & 0x7FFFFFFFFFFFFFFFULL;
    le64w(raw, w0);
    le64w(raw + 8, w1);
    uint64_t prop = ((lsize >> 9) - 1) & 0xFFFF;
    prop |= (((psize >> 9) - 1) & 0xFFFF) << 16;
    prop |= static_cast<uint64_t>(compress & 0x7F) << 32;
    prop |= static_cast<uint64_t>(checksum) << 40;
    prop |= static_cast<uint64_t>(type) << 48;
    prop |= static_cast<uint64_t>(level & 0x1F) << 56;
    le64w(raw + 48, prop);
    le64w(raw + 64, birth); // phys birth
    le64w(raw + 72, birth); // logical birth
    le64w(raw + 80, 1);     // fill count
}

// fletcher4 matching the parser (little-endian words)
inline void fletcher4enc(uint8_t* data, size_t len, uint64_t out[4]) {
    uint64_t a = 0, b = 0, c = 0, d = 0;
    for (size_t off = 0; off + 8 <= len; off += 8) {
        uint64_t w = 0;
        for (int i = 7; i >= 0; --i) w = (w << 8) | data[off + i];
        a += w; b += a; c += b; d += c;
    }
    out[0] = a; out[1] = b; out[2] = c; out[3] = d;
}

// ---- micro-ZAP builder -----------------------------------------------------

inline std::vector<uint8_t> buildMicroZap(size_t blockSize,
                                          const std::vector<std::pair<std::string, uint64_t>>& entries) {
    std::vector<uint8_t> zap(blockSize, 0);
    uint64_t zbtMicro = (1ULL << 63) + 3;
    le64w(zap.data(), zbtMicro);
    le64w(zap.data() + 8, 42); // salt
    size_t off = 64;
    for (const auto& e : entries) {
        if (off + 64 > blockSize) break;
        le64w(zap.data() + off, e.second);
        std::memcpy(zap.data() + off + 14, e.first.data(), std::min<size_t>(e.first.size(), 49));
        off += 64;
    }
    return zap;
}

// ---- dnode slot builder -----------------------------------------------------

// type/dn fields + up to 3 blkptrs + bonus content copied at byte 192.
inline void buildDnode(uint8_t slot[512], uint8_t type, uint8_t nlevels, uint8_t nblkptr,
                       uint8_t bonustype, uint16_t datablkszsec, uint8_t indblkshift,
                       uint64_t maxblkid, const uint8_t blkptrs[][128], int nbps,
                       const uint8_t* bonus, uint16_t bonuslen) {
    std::memset(slot, 0, 512);
    slot[0] = type;
    slot[1] = indblkshift;
    slot[2] = nlevels;
    slot[3] = nblkptr;
    slot[4] = bonustype;
    slot[8] = static_cast<uint8_t>(datablkszsec);
    slot[9] = static_cast<uint8_t>(datablkszsec >> 8);
    le16w(slot + 10, bonuslen);
    le64w(slot + 16, maxblkid);
    for (int i = 0; i < nbps && i < 3; ++i)
        std::memcpy(slot + 64 + i * 128, blkptrs[i], 128);
    if (bonus && bonuslen) {
        // bonus sits after the blkptr array: 64-byte core + nblkptr * 128
        const size_t off = 64 + static_cast<size_t>(nblkptr) * 128;
        if (off + bonuslen <= 512)
            std::memcpy(slot + off, bonus, bonuslen);
        else
            le16w(slot + 10, 0);
    }
}

// SA bonus for znodes in legacy layout order (attrs 0..15 fixed sequence).
inline uint16_t buildSaBonus(uint8_t* bonus, uint64_t size, uint64_t mode, uint64_t links,
                             uint64_t parent, uint64_t mtimeSec, uint64_t crtimeSec) {
    std::memset(bonus, 0, 320);
    le32w(bonus, 0x2F505A);
    // layout 2, hdrsize 1 (8 bytes): bits 0-9 layout, bits 10-15 hdrsize/8
    const uint16_t info = static_cast<uint16_t>(2 | (1 << 10));
    le16w(bonus + 4, info);
    uint8_t* p = bonus + 8;
    // legacy order: ATIME MTIME CTIME CRTIME(4x16) GEN MODE SIZE PARENT LINKS
    // XATTR RDEV FLAGS UID GID(9x8) PAD(32) ZNODE_ACL(88)
    auto put64 = [&](uint64_t v) { le64w(p, v); p += 8; };
    put64(0); put64(0);                 // atime sec,nsec
    le64w(p, mtimeSec); p += 8; put64(0); // mtime
    put64(0); put64(0);                 // ctime
    le64w(p, crtimeSec); p += 8; put64(0); // crtime
    put64(1);        // gen
    put64(mode);
    put64(size);
    put64(parent);
    put64(links);
    put64(0);        // xattr
    put64(0);        // rdev
    put64(0);        // flags
    put64(0);        // uid
    put64(0);        // gid
    return static_cast<uint16_t>(8 + 4 * 16 + 10 * 8 + 32 + 88);
}

} // namespace zfsfix
} // namespace byteback

namespace byteback {
namespace zfsfix {

// blkptr encode variant carrying a fletcher4 checksum.
inline void encodeBlkptrCksum(uint8_t raw[128], uint64_t vdev, uint64_t offSectors,
                              uint64_t asizeBytes, uint64_t lsize, uint64_t psize,
                              uint8_t compress, uint8_t type, uint8_t level,
                              const uint64_t cksum[4]) {
    encodeBlkptr(raw, vdev, offSectors, asizeBytes, lsize, psize, compress, 7 /*fletcher4*/,
                 type, level);
    for (int i = 0; i < 4; ++i) le64w(raw + 80 + i * 8, cksum[i]);
}

// fat-ZAP directory object image: block 0 header + leaf blocks with entries.
// Names must fit one array chunk (<= 20 chars + nul); values are uint64.
inline std::vector<std::vector<uint8_t>> buildFatZapBlocks(
    size_t blockSize, const std::vector<std::pair<std::string, uint64_t>>& entries) {
    unsigned shift = 0;
    while ((1ULL << shift) < blockSize) ++shift;
    const size_t hashEntries = 1ULL << (shift - 5);
    const size_t numChunks = (blockSize - hashEntries * 2) / 24 - 2;

    // layout chunks per entry: 1 entry chunk + 1 name array + 1 value array
    const size_t perEntry = 3;
    const size_t entriesPerLeaf = numChunks / perEntry;
    const size_t numLeafs = (entries.size() + entriesPerLeaf - 1) / entriesPerLeaf;

    std::vector<std::vector<uint8_t>> blocks;
    // block 0: header — zap_phys then zeros; embedded ptrtbl unused by the
    // linear-scanning enumerator but fill it for realism.
    std::vector<uint8_t> hdr(blockSize, 0);
    const uint64_t zbtHeader = (1ULL << 63) + 1;
    le64w(hdr.data(), zbtHeader);
    le64w(hdr.data() + 8, 0x2F52AB2ABULL); // ZAP_MAGIC
    le64w(hdr.data() + 16, 1);             // zt_blk
    le64w(hdr.data() + 24, numLeafs);      // zt_numblks
    le64w(hdr.data() + 32, 10);            // zt_shift
    le64w(hdr.data() + 56, 1 + numLeafs);  // freeblk
    le64w(hdr.data() + 64, numLeafs);      // num_leafs
    le64w(hdr.data() + 72, entries.size());
    le64w(hdr.data() + 80, 42);            // salt
    blocks.push_back(hdr);

    for (size_t li = 0; li < numLeafs; ++li) {
        std::vector<uint8_t> leaf(blockSize, 0);
        const uint64_t zbtLeaf = (1ULL << 63) + 0;
        le64w(leaf.data(), zbtLeaf);
        le32w(leaf.data() + 24, 0x2AB1EAF); // lh_magic
        const size_t chunkBase = 48 + hashEntries * 2;
        size_t ci = 0;
        const size_t lo = li * entriesPerLeaf;
        const size_t hi = std::min(lo + entriesPerLeaf, entries.size());
        uint16_t nent = 0;
        for (size_t ei = lo; ei < hi; ++ei) {
            const auto& e = entries[ei];
            const size_t ec = chunkBase + ci * 24;
            // entry chunk
            leaf[ec] = 252;
            leaf[ec + 1] = 8;   // value intlen
            le16w(leaf.data() + ec + 2, 0xFFFF); // next: end of chain
            const uint16_t nameChunk = static_cast<uint16_t>(ci + 1);
            const uint16_t valChunk = static_cast<uint16_t>(ci + 2);
            le16w(leaf.data() + ec + 4, nameChunk);
            le16w(leaf.data() + ec + 6, static_cast<uint16_t>(e.first.size() + 1));
            le16w(leaf.data() + ec + 8, valChunk);
            le16w(leaf.data() + ec + 10, 1); // one uint64
            // name array chunk
            const size_t nc = chunkBase + (ci + 1) * 24;
            leaf[nc] = 251;
            le16w(leaf.data() + nc + 1, 0xFFFF);
            std::memcpy(leaf.data() + nc + 3, e.first.data(), e.first.size());
            // value array chunk
            const size_t vc = chunkBase + (ci + 2) * 24;
            leaf[vc] = 251;
            le16w(leaf.data() + vc + 1, 0xFFFF);
            le64w(leaf.data() + vc + 3, e.second);
            ci += perEntry;
            ++nent;
        }
        le16w(leaf.data() + 28, static_cast<uint16_t>(numChunks - ci)); // nfree
        le16w(leaf.data() + 30, nent);
        blocks.push_back(leaf);
    }
    return blocks;
}

} // namespace zfsfix
} // namespace byteback

// ---- XDR nvlist builder (fixture side) ---------------------------------------

namespace byteback {
namespace zfsfix {

inline void be32w(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x >> 24));
    v.push_back(static_cast<uint8_t>(x >> 16));
    v.push_back(static_cast<uint8_t>(x >> 8));
    v.push_back(static_cast<uint8_t>(x));
}

inline std::vector<uint8_t> nvStart() {
    std::vector<uint8_t> nv(16, 0);
    nv[3] = 1; // encoding XDR
    nv[7] = 1; // little endian payload
    return nv;
}

inline void nvFinish(std::vector<uint8_t>& nv) {
    for (int i = 0; i < 8; ++i) nv.push_back(0);
}

inline void nvPairRaw(std::vector<uint8_t>& nv, const std::string& name,
                      uint32_t type, uint32_t nelem, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> body;
    be32w(body, static_cast<uint32_t>(name.size() + 1));
    body.insert(body.end(), name.begin(), name.end());
    body.push_back(0);
    while (body.size() % 4) body.push_back(0);
    be32w(body, type);
    be32w(body, nelem);
    body.insert(body.end(), payload.begin(), payload.end());
    be32w(nv, static_cast<uint32_t>(body.size() + 8)); // encSize: header + body
    be32w(nv, static_cast<uint32_t>(body.size() + 8)); // decSize unused by parser
    nv.insert(nv.end(), body.begin(), body.end());
}

inline void nvAddU64(std::vector<uint8_t>& nv, const std::string& name, uint64_t val) {
    std::vector<uint8_t> payload;
    be32w(payload, static_cast<uint32_t>(val >> 32));
    be32w(payload, static_cast<uint32_t>(val));
    nvPairRaw(nv, name, 8, 1, payload);
}

inline void nvAddStr(std::vector<uint8_t>& nv, const std::string& name, const std::string& val) {
    std::vector<uint8_t> payload;
    be32w(payload, static_cast<uint32_t>(val.size() + 1));
    payload.insert(payload.end(), val.begin(), val.end());
    payload.push_back(0);
    while (payload.size() % 4) payload.push_back(0);
    nvPairRaw(nv, name, 9, 1, payload);
}

inline void nvAddNvlist(std::vector<uint8_t>& nv, const std::string& name,
                        const std::vector<uint8_t>& nested) {
    nvPairRaw(nv, name, 19, 1, nested);
}

inline void nvAddArray(std::vector<uint8_t>& nv, const std::string& name,
                       const std::vector<std::vector<uint8_t>>& elements) {
    std::vector<uint8_t> payload;
    for (const auto& e : elements) payload.insert(payload.end(), e.begin(), e.end());
    nvPairRaw(nv, name, 20, static_cast<uint32_t>(elements.size()), payload);
}

// ---- raidz stripe writer (inverse of raidzReadPhysical) -----------------------

// Write `bytes` (the physical compressed image of one block, psize) into the
// stripe columns of the child images at the logical raidz offset, computing
// XOR (P) and GF (Q) parity. Mirrors the reader's geometry math exactly.
inline void raidzStripeWrite(std::vector<std::vector<uint8_t>>& imgs, uint32_t nparity,
                             uint32_t dcols, uint32_t ashift, uint64_t partStart,
                             uint64_t logicalOffSectors, const std::vector<uint8_t>& bytes) {
    const uint64_t secSize = 1ULL << ashift;
    const uint64_t byteOff = logicalOffSectors << 9;
    const uint64_t b = byteOff >> ashift;
    const uint64_t s = (bytes.size() + secSize - 1) / secSize;
    const uint64_t f = b % dcols;
    const uint64_t o = (b / dcols) << ashift;
    const uint64_t q = s / (dcols - nparity);
    const uint64_t r = s - q * (dcols - nparity);
    const uint64_t bc = (r == 0 ? 0 : r + nparity);
    const uint64_t acols = (q == 0) ? bc : dcols;

    struct Col {
        uint32_t child;
        uint64_t byteOff;
        uint64_t bytes;
    };
    std::vector<Col> cols(acols);
    for (uint64_t c = 0; c < acols; ++c) {
        uint64_t col = f + c;
        uint64_t coff = o;
        if (col >= dcols) {
            col -= dcols;
            coff += secSize;
        }
        cols[c].child = static_cast<uint32_t>(col);
        cols[c].byteOff = coff;
        cols[c].bytes = (c < bc ? (q + 1) : q) << ashift;
    }
    const bool swap01 = (nparity == 1) && ((byteOff >> 20) & 1);
    if (swap01 && acols >= 2) std::swap(cols[0], cols[1]);

    const uint64_t ndata = acols - nparity;
    size_t maxCol = 0;
    for (const auto& c : cols) maxCol = std::max<size_t>(maxCol, static_cast<size_t>(c.bytes));

    // distribute payload across data columns in row order, zero-padding short
    std::vector<std::vector<uint8_t>> cold(acols);
    size_t pos = 0;
    for (uint64_t c = nparity; c < acols; ++c) {
        const size_t take = static_cast<size_t>(cols[c].bytes);
        cold[c].assign(maxCol, 0);
        const size_t avail = pos < bytes.size() ? std::min<size_t>(take, bytes.size() - pos) : 0;
        if (avail) std::memcpy(cold[c].data(), bytes.data() + pos, avail);
        pos += take;
    }
    // parity columns sized by the same formula
    for (uint64_t c = 0; c < nparity; ++c) cold[c].assign(maxCol, 0);

    // P = XOR of data columns; Q = sum of 2^(ndata-1-i) * D_i
    for (uint64_t c = nparity; c < acols; ++c) {
        const uint64_t di = c - nparity;
        const uint8_t coef = zfs::zfsGfPow2(static_cast<unsigned>(ndata - 1 - di));
        for (size_t i = 0; i < maxCol; ++i) {
            cold[0][i] ^= cold[c][i];
            if (nparity >= 2) cold[1][i] ^= zfs::zfsGfMul(coef, cold[c][i]);
        }
    }

    for (uint64_t c = 0; c < acols; ++c) {
        const uint64_t at = partStart + zfs::kDataStart + cols[c].byteOff;
        auto& img = imgs[cols[c].child];
        if (at + cols[c].bytes > img.size()) return; // fixture too small — bug
        std::memcpy(img.data() + at, cold[c].data(), static_cast<size_t>(cols[c].bytes));
    }
}

} // namespace zfsfix
} // namespace byteback
