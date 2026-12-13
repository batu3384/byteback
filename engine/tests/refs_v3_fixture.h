// Synthetic ReFS v3.4 image builder — exercises the checkpointed ministore
// walk: SUPB -> dual CHKP -> objects tree -> directory trees -> embedded
// file-values nodes -> resident and non-resident $DATA with container-table
// translated data runs. Layout follows the libfsrefs format specification.
#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace refsfixture {

constexpr uint32_t kCluster = 4096;

inline void w16(std::vector<uint8_t>& img, size_t off, uint16_t v) {
    if (off + 2 > img.size()) img.resize(off + 2, 0);
    img[off] = static_cast<uint8_t>(v);
    img[off + 1] = static_cast<uint8_t>(v >> 8);
}

inline void w32(std::vector<uint8_t>& img, size_t off, uint32_t v) {
    if (off + 4 > img.size()) img.resize(off + 4, 0);
    img[off] = static_cast<uint8_t>(v);
    img[off + 1] = static_cast<uint8_t>(v >> 8);
    img[off + 2] = static_cast<uint8_t>(v >> 16);
    img[off + 3] = static_cast<uint8_t>(v >> 24);
}

inline void w64(std::vector<uint8_t>& img, size_t off, uint64_t v) {
    if (off + 8 > img.size()) img.resize(off + 8, 0);
    for (int i = 0; i < 8; ++i) img[off + i] = static_cast<uint8_t>(v >> (8 * i));
}

inline void put(std::vector<uint8_t>& img, size_t off, const void* data, size_t len) {
    if (off + len > img.size()) img.resize(off + len, 0);
    std::memcpy(img.data() + off, data, len);
}

inline void w16buf(std::vector<uint8_t>& buf, size_t off, uint16_t v) {
    if (off + 2 > buf.size()) buf.resize(off + 2, 0);
    buf[off] = static_cast<uint8_t>(v);
    buf[off + 1] = static_cast<uint8_t>(v >> 8);
}

inline void w32buf(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
    if (off + 4 > buf.size()) buf.resize(off + 4, 0);
    buf[off] = static_cast<uint8_t>(v);
    buf[off + 1] = static_cast<uint8_t>(v >> 8);
    buf[off + 2] = static_cast<uint8_t>(v >> 16);
    buf[off + 3] = static_cast<uint8_t>(v >> 24);
}

inline void putUtf16(std::vector<uint8_t>& out, const char* ascii) {
    for (size_t i = 0; ascii[i] != '\0'; ++i) {
        out.push_back(static_cast<uint8_t>(ascii[i]));
        out.push_back(0);
    }
}

struct Rec {
    std::vector<uint8_t> key;
    std::vector<uint8_t> val;
    uint16_t flags = 0;
};

// Serialize one ministore node body (without the 80-byte metadata header):
//   +0 node header offset | +4 tree header (36, zeroed) | header data |
//   node header (32) | records | uint32 record offsets array
// Record offsets carry the v3 upper-16-bit 0xffff marker.
inline std::vector<uint8_t> buildNodeBody(int level, uint8_t typeFlags,
                                          const std::vector<uint8_t>& headerData,
                                          const std::vector<Rec>& recs) {
    const uint32_t nodeHdrOff = static_cast<uint32_t>(4 + 36 + headerData.size());
    std::vector<uint8_t> out(4 + 36, 0);
    w32buf(out, 0, nodeHdrOff);
    out.insert(out.end(), headerData.begin(), headerData.end());
    const size_t nhPos = out.size(); // == nodeHdrOff
    out.resize(out.size() + 32, 0);

    std::vector<uint32_t> offsets;
    for (const auto& r : recs) {
        const uint32_t recOff = static_cast<uint32_t>(out.size() - nhPos);
        offsets.push_back(recOff);
        const uint16_t keyLen = static_cast<uint16_t>(r.key.size());
        const uint16_t valLen = static_cast<uint16_t>(r.val.size());
        const uint32_t recSize = 14u + keyLen + valLen;
        const size_t recPos = out.size();
        out.resize(out.size() + recSize, 0);
        w32buf(out, recPos + 0, recSize);
        w16buf(out, recPos + 4, 14);                       // key offset rel record
        w16buf(out, recPos + 6, keyLen);
        w16buf(out, recPos + 8, r.flags);
        w16buf(out, recPos + 10, static_cast<uint16_t>(14 + keyLen)); // value offset
        w16buf(out, recPos + 12, valLen);
        if (keyLen) std::memcpy(out.data() + recPos + 14, r.key.data(), keyLen);
        if (valLen) std::memcpy(out.data() + recPos + 14 + keyLen, r.val.data(), valLen);
    }
    const uint32_t dataAreaEnd = static_cast<uint32_t>(out.size() - nhPos);
    const uint32_t recOffStart = dataAreaEnd;
    for (uint32_t o : offsets) {
        const size_t p = out.size();
        out.resize(out.size() + 4, 0);
        w32buf(out, p, o | 0xffff0000u); // v3 upper-16 marker
    }
    // Node header fields (offsets relative to node header start).
    w32buf(out, nhPos + 0, 32);           // data area start
    w32buf(out, nhPos + 4, dataAreaEnd);  // data area end
    out[nhPos + 12] = static_cast<uint8_t>(level);
    out[nhPos + 13] = typeFlags;
    w32buf(out, nhPos + 16, recOffStart); // record offsets array start
    w32buf(out, nhPos + 20, static_cast<uint32_t>(recs.size()));
    w32buf(out, nhPos + 24, recOffStart + static_cast<uint32_t>(recs.size()) * 4);
    return out;
}

// Write one on-disk metadata block: 80-byte v3 header + node body at cluster.
// blk0 fills the first self-reference slot for realism.
inline void writeMetaBlock(std::vector<uint8_t>& img, uint64_t cluster, const char sig[4],
                           uint64_t blk0, const std::vector<uint8_t>& body) {
    const size_t off = static_cast<size_t>(cluster) * kCluster;
    if (off + kCluster > img.size()) img.resize(off + kCluster, 0);
    put(img, off, sig, 4);
    w32(img, off + 4, 2);
    w64(img, off + 32, blk0);
    put(img, off + 80, body.data(), body.size());
}

// 48-byte v3 block reference value fragment: up to two fragment block numbers.
inline std::vector<uint8_t> blockRef(uint64_t b0, uint64_t b1 = 0) {
    std::vector<uint8_t> out(48, 0);
    auto s64 = [&](size_t at, uint64_t v) {
        for (int i = 0; i < 8; ++i) out[at + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    s64(0, b0);
    if (b1) s64(8, b1);
    return out;
}

// Objects-tree leaf record value: 32 bytes of zeros then the 48-byte reference.
inline std::vector<uint8_t> objectValue(uint64_t b0, uint64_t b1 = 0) {
    std::vector<uint8_t> out(32, 0);
    std::vector<uint8_t> ref = blockRef(b0, b1);
    out.insert(out.end(), ref.begin(), ref.end());
    return out;
}

inline std::vector<uint8_t> objectKey(uint64_t objId) {
    std::vector<uint8_t> out(16, 0);
    for (int i = 0; i < 8; ++i) out[8 + i] = static_cast<uint8_t>(objId >> (8 * i));
    return out;
}

// Directory entry record key: type 0x0030, entry type, UTF-16 name.
inline std::vector<uint8_t> entryKey(uint16_t entryType, const char* name) {
    std::vector<uint8_t> out;
    out.push_back(0x30);
    out.push_back(0x00);
    out.push_back(static_cast<uint8_t>(entryType));
    out.push_back(0x00);
    putUtf16(out, name);
    return out;
}

// Directory (type 2) entry value: 72 bytes, child object identifier @0.
inline std::vector<uint8_t> dirEntryValue(uint64_t childObjId) {
    std::vector<uint8_t> out(72, 0);
    for (int i = 0; i < 8; ++i) out[i] = static_cast<uint8_t>(childObjId >> (8 * i));
    return out;
}

// File-values embedded node: 128-byte header (data size @64) plus one nameless
// $DATA attribute record carrying the given value bytes and record flags.
inline std::vector<uint8_t> fileValuesNode(uint64_t dataSize, uint16_t attrRecFlags,
                                           const std::vector<uint8_t>& attrValue) {
    std::vector<uint8_t> hdr(128, 0);
    for (int i = 0; i < 8; ++i) {
        hdr[64 + i] = static_cast<uint8_t>(dataSize >> (8 * i));
        hdr[72 + i] = static_cast<uint8_t>(dataSize >> (8 * i));
    }
    Rec attr;
    attr.key.assign(14, 0);
    attr.key[8] = 0x80; // $DATA
    attr.val = attrValue;
    attr.flags = attrRecFlags;
    return buildNodeBody(0, 0x02, hdr, {attr});
}

// Resident $DATA attribute value: data offset @4, size @8, payload at +44.
inline std::vector<uint8_t> residentAttrValue(const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> out(44, 0);
    auto s32 = [&](size_t at, uint32_t v) {
        for (int i = 0; i < 4; ++i) out[at + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    s32(4, 44);
    s32(8, static_cast<uint32_t>(payload.size()));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

// Non-resident $DATA attribute value: embedded node whose header data is the
// 96-byte allocation info and whose records are 32-byte data runs.
inline std::vector<uint8_t> nonResidentAttrValue(uint64_t allocBytes, uint64_t dataBytes,
                                                 const std::vector<std::vector<uint8_t>>& runVals) {
    std::vector<uint8_t> hdr(96, 0);
    for (int i = 0; i < 8; ++i) {
        hdr[12 + i] = static_cast<uint8_t>(allocBytes >> (8 * i));
        hdr[20 + i] = static_cast<uint8_t>(dataBytes >> (8 * i));
        hdr[28 + i] = static_cast<uint8_t>(dataBytes >> (8 * i));
    }
    std::vector<Rec> recs;
    for (const auto& rv : runVals) {
        Rec r;
        r.key.assign(rv.begin(), rv.begin() + 16); // key = first 16 bytes of value
        r.val = rv;
        r.flags = 0;
        recs.push_back(r);
    }
    return buildNodeBody(0, 0x02, hdr, recs);
}

inline std::vector<uint8_t> dataRunValue(uint64_t logical, uint64_t numBlocks, uint64_t phys) {
    std::vector<uint8_t> out(32, 0);
    auto s64 = [&](size_t at, uint64_t v) {
        for (int i = 0; i < 8; ++i) out[at + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    s64(0, logical);
    s64(8, numBlocks);
    s64(16, phys);
    return out;
}

// Container tree leaf record value: 160 bytes, band id @0, physical start
// block @144, length in blocks @152.
inline std::vector<uint8_t> containerValue(uint64_t bandId, uint64_t physStart, uint64_t len) {
    std::vector<uint8_t> out(160, 0);
    auto s64 = [&](size_t at, uint64_t v) {
        for (int i = 0; i < 8; ++i) out[at + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    s64(0, bandId);
    s64(144, physStart);
    s64(152, len);
    return out;
}

struct V3Layout {
    // Cluster assignments in the fixture image.
    static constexpr uint64_t kChkPrimary = 31;
    static constexpr uint64_t kChkOlder = 32;
    static constexpr uint64_t kObjectsRoot = 40;
    static constexpr uint64_t kObjectsRootOld = 42;
    static constexpr uint64_t kContainerRoot = 44;
    static constexpr uint64_t kRootDirA = 50; // fragments 50+51 (spans 4 KiB)
    static constexpr uint64_t kRootDirB = 51;
    static constexpr uint64_t kSubDir = 54;
    static constexpr uint64_t kRootDirOld = 56;
    static constexpr uint64_t kDataPhysBase = 100; // band 1 physical start
    static constexpr uint64_t kBandBlocks = 0x4000; // default band size in blocks

    static constexpr uint64_t kObjRoot = 0x600;
    static constexpr uint64_t kObjSubdir = 0x701;
};

// Build the full synthetic v3.4 image. helloPayload bytes become hello.txt's
// resident data; make it large to push the root directory node across the
// 4 KiB fragment boundary (exercising fragment assembly).
inline std::vector<uint8_t> buildImage(const std::vector<uint8_t>& helloPayload,
                                       const std::vector<uint8_t>& nestedExtent1,
                                       const std::vector<uint8_t>& nestedExtent2,
                                       uint64_t nestedSize) {
    std::vector<uint8_t> img(128 * kCluster, 0);

    // Boot sector.
    put(img, 3, "ReFS\x00\x00\x00\x00", 8);
    put(img, 16, "FSRS", 4);
    w32(img, 32, 512);
    w32(img, 36, 8); // 4 KiB clusters
    img[40] = 3;     // major version
    img[41] = 4;     // minor version
    img[510] = 0x55;
    img[511] = 0xAA;

    using L = V3Layout;

    // --- file values for hello.txt (resident) ---
    std::vector<uint8_t> helloVals = fileValuesNode(
        helloPayload.size(), 0, residentAttrValue(helloPayload));

    // --- file values for nested.bin (non-resident, two translated runs) ---
    std::vector<std::vector<uint8_t>> runs = {
        dataRunValue(0, 2, L::kBandBlocks + 0),     // virtual band 1 blocks 0-1
        dataRunValue(2, 1, L::kBandBlocks + 3),     // virtual band 1 block 3
    };
    std::vector<uint8_t> nestedVals = fileValuesNode(
        nestedSize, 0x0008, nonResidentAttrValue(3ull * kCluster, nestedSize, runs));

    // --- deleted.txt (older checkpoint only, resident) ---
    const char delStr[] = "I was deleted";
    std::vector<uint8_t> delPayload(delStr, delStr + sizeof(delStr) - 1);
    std::vector<uint8_t> delVals = fileValuesNode(delPayload.size(), 0, residentAttrValue(delPayload));

    // --- directory object trees ---
    auto buildRootDir = [&](bool withDeleted) {
        std::vector<Rec> recs;
        Rec subdir;
        subdir.key = entryKey(2, "subdir");
        subdir.val = dirEntryValue(L::kObjSubdir);
        recs.push_back(subdir);
        Rec hello;
        hello.key = entryKey(1, "hello.txt");
        hello.val = helloVals;
        recs.push_back(hello);
        if (withDeleted) {
            Rec del;
            del.key = entryKey(1, "deleted.txt");
            del.val = delVals;
            recs.push_back(del);
        }
        return buildNodeBody(0, 0x02, {}, recs);
    };

    std::vector<uint8_t> rootDirBody = buildRootDir(false);
    std::vector<uint8_t> rootDirOldBody = buildRootDir(true);

    Rec nestedEntry;
    nestedEntry.key = entryKey(1, "nested.bin");
    nestedEntry.val = nestedVals;
    std::vector<uint8_t> subDirBody = buildNodeBody(0, 0x02, {}, {nestedEntry});

    // --- objects trees ---
    Rec objRoot;
    objRoot.key = objectKey(L::kObjRoot);
    objRoot.val = objectValue(L::kRootDirA, L::kRootDirB); // two fragments!
    Rec objSubdir;
    objSubdir.key = objectKey(L::kObjSubdir);
    objSubdir.val = objectValue(L::kSubDir);
    std::vector<uint8_t> objectsBody = buildNodeBody(0, 0x02, {}, {objRoot, objSubdir});

    Rec objRootOld;
    objRootOld.key = objectKey(L::kObjRoot);
    objRootOld.val = objectValue(L::kRootDirOld);
    std::vector<uint8_t> objectsOldBody = buildNodeBody(0, 0x02, {}, {objRootOld, objSubdir});

    // --- container tree: band 0 identity, band 1 remapped to kDataPhysBase ---
    Rec band0;
    band0.key.assign(16, 0); // key = first 16 bytes of value (band id 0)
    band0.val = containerValue(0, 0, L::kBandBlocks);
    Rec band1;
    band1.key.assign(16, 0);
    band1.key[0] = 1;
    band1.val = containerValue(1, L::kDataPhysBase, 64);
    std::vector<uint8_t> containerBody = buildNodeBody(0, 0x02, {}, {band0, band1});

    // --- on-disk metadata blocks ---
    writeMetaBlock(img, L::kObjectsRoot, "MSB+", L::kObjectsRoot, objectsBody);
    writeMetaBlock(img, L::kObjectsRootOld, "MSB+", L::kObjectsRootOld, objectsOldBody);
    writeMetaBlock(img, L::kContainerRoot, "MSB+", L::kContainerRoot, containerBody);
    writeMetaBlock(img, L::kSubDir, "MSB+", L::kSubDir, subDirBody);
    writeMetaBlock(img, L::kRootDirOld, "MSB+", L::kRootDirOld, rootDirOldBody);

    // Root directory node spans fragments 50+51: split the assembled logical
    // image manually — first fragment carries the header plus body prefix.
    {
        std::vector<uint8_t> logical(2 * kCluster, 0);
        put(logical, 0, "MSB+", 4);
        logical[4] = 2;
        for (int i = 0; i < 8; ++i) logical[32 + i] = static_cast<uint8_t>(L::kRootDirA >> (8 * i));
        for (int i = 0; i < 8; ++i) logical[40 + i] = static_cast<uint8_t>(L::kRootDirB >> (8 * i));
        put(logical, 80, rootDirBody.data(), rootDirBody.size());
        put(img, L::kRootDirA * kCluster, logical.data(), kCluster);
        put(img, L::kRootDirB * kCluster, logical.data() + kCluster, kCluster);
    }

    // --- checkpoints ---
    auto writeCheckpoint = [&](uint64_t cluster, uint64_t seq, uint64_t objectsAt) {
        const size_t off = static_cast<size_t>(cluster) * kCluster;
        if (off + kCluster > img.size()) img.resize(off + kCluster, 0);
        put(img, off, "CHKP", 4);
        w32(img, off + 4, 2);
        w64(img, off + 32, cluster);
        // checkpoint header at +80: version 3.4
        img[off + 84] = 3;
        img[off + 86] = 4;
        // trailer at +96: sequence @0, number of offsets @+48, array @+52
        w64(img, off + 96, seq);
        const uint32_t numRefs = 8;
        w32(img, off + 96 + 48, numRefs);
        // block references stored from +320, each 48 bytes
        const size_t refBase = off + 320;
        for (uint32_t i = 0; i < numRefs; ++i) {
            w32(img, off + 96 + 52 + i * 4, static_cast<uint32_t>(320 + i * 48));
        }
        std::vector<uint8_t> objRef = blockRef(objectsAt);
        put(img, refBase, objRef.data(), objRef.size());
        // indices 1..6 stay zeroed; index 7 = container tree
        std::vector<uint8_t> contRef = blockRef(L::kContainerRoot);
        put(img, refBase + 7 * 48, contRef.data(), contRef.size());
    };
    writeCheckpoint(L::kChkPrimary, 200, L::kObjectsRoot);
    writeCheckpoint(L::kChkOlder, 100, L::kObjectsRootOld);

    // --- superblock ---
    {
        const size_t off = 30ull * kCluster;
        put(img, off, "SUPB", 4);
        w32(img, off + 4, 2);
        // superblock struct at +80: checkpoint references offset @+32 (value
        // relative to metadata block start), count @+36.
        w32(img, off + 80 + 32, 160);
        w32(img, off + 80 + 36, 2);
        w64(img, off + 160, L::kChkPrimary);
        w64(img, off + 168, L::kChkOlder);
    }

    // --- file data: band 1 physical base ---
    put(img, L::kDataPhysBase * kCluster, nestedExtent1.data(), nestedExtent1.size());
    put(img, (L::kDataPhysBase + 3) * kCluster, nestedExtent2.data(), nestedExtent2.size());
    return img;
}

} // namespace refsfixture
