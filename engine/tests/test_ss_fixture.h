#pragma once

// Synthetic Windows Storage Spaces member images for tests. The writer is
// the inverse of the parser: big-endian fields, valid CRC-32 headers, slot
// fragments, and data placed at the format's physical offsets. Member images
// are sparse-friendly files (only metadata and payload runs are written;
// NTFS/ext4 do not allocate the unwritten gaps).
//
// Record wire positions (letter index after the implicit record-ID varint):
//   pool v13   "VGSS2 1LL11 11V11 11VVB"  tail 3 x "1VVVVL"
//   drive v5   "VGSS2 11VV"               sizes in 256 MiB units
//   space v9   "VGSS2 1VV1V 111V1 VVVVL VVBV"  tail guidCount x "G"
//   extent v5  "V2VVV VVVVV"              record ID always 0

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace byteback {
namespace ssfix {

constexpr uint64_t kUnit = 256ULL << 20;
constexpr uint64_t kDataArea = 512ULL << 20;
constexpr uint32_t kSlotSize = 64;
constexpr uint32_t kSlotData = 48;

inline void be16w(uint8_t* p, uint16_t v) { p[0] = static_cast<uint8_t>(v >> 8); p[1] = static_cast<uint8_t>(v); }
inline void be32w(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24); p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8); p[3] = static_cast<uint8_t>(v);
}
inline void be64w(uint8_t* p, uint64_t v) {
    be32w(p, static_cast<uint32_t>(v >> 32));
    be32w(p + 4, static_cast<uint32_t>(v));
}

inline uint32_t crc32ieee(const uint8_t* data, size_t len) {
    struct Table {
        uint32_t v[256];
        Table() {
            for (uint32_t i = 0; i < 256; ++i) {
                uint32_t c = i;
                for (int k = 0; k < 8; ++k)
                    c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
                v[i] = c;
            }
        }
    };
    static const Table t;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i)
        crc = t.v[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

inline void crcSeal(uint8_t* buf512) {
    std::memset(buf512 + 0x0C, 0, 4);
    be32w(buf512 + 0x0C, crc32ieee(buf512, 512));
}

inline void putVarint(std::vector<uint8_t>& out, uint64_t v) {
    uint8_t tmp[8];
    uint8_t n = 0;
    uint64_t x = v;
    do {
        tmp[7 - (n++)] = static_cast<uint8_t>(x);
        x >>= 8;
    } while (x);
    out.push_back(n);
    for (uint8_t i = 0; i < n; ++i) out.push_back(tmp[8 - n + i]);
}

inline void putFixed(std::vector<uint8_t>& out, uint64_t v, int bytes) {
    for (int i = bytes - 1; i >= 0; --i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

inline void putGuid(std::vector<uint8_t>& out, const uint8_t g[16]) {
    out.insert(out.end(), g, g + 16);
}

inline void putStr(std::vector<uint8_t>& out, const std::string& ascii) {
    const uint16_t units = static_cast<uint16_t>(ascii.size());
    out.push_back(static_cast<uint8_t>(units >> 8));
    out.push_back(static_cast<uint8_t>(units));
    for (char c : ascii) {
        out.push_back(0);
        out.push_back(static_cast<uint8_t>(c));
    }
}

inline void putBytes(std::vector<uint8_t>& out, const std::vector<uint8_t>& b) {
    const uint16_t n = static_cast<uint16_t>(b.size());
    out.push_back(static_cast<uint8_t>(n >> 8));
    out.push_back(static_cast<uint8_t>(n));
    out.insert(out.end(), b.begin(), b.end());
}

inline void putL(std::vector<uint8_t>& out, uint64_t v) {
    if (v == 0) {
        out.push_back(0xFF);
        return;
    }
    for (int b = 0; b < 64; ++b) {
        if (v == (1ULL << b)) {
            out.push_back(static_cast<uint8_t>(b));
            return;
        }
    }
    out.push_back(0xFF);
}

inline std::vector<uint8_t> encodeRecord(uint8_t type, uint8_t version, uint64_t id,
                                         const std::vector<uint8_t>& fieldsAndTail) {
    std::vector<uint8_t> full;
    putVarint(full, id);
    full.insert(full.end(), fieldsAndTail.begin(), fieldsAndTail.end());
    if (full.size() > 65535) return {};
    std::vector<uint8_t> rec(8, 0);
    rec[0] = type;
    rec[1] = version;
    be16w(rec.data() + 6, static_cast<uint16_t>(full.size()));
    rec.insert(rec.end(), full.begin(), full.end());
    return rec;
}

struct FixtureDrive {
    uint8_t guid[16]{};
    std::string name;
    uint64_t size = 0;     // bytes; written in 256 MiB units
    uint64_t dataSize = 0;
};

struct FixtureSpace {
    uint64_t id = 0;
    uint8_t guid[16]{};
    std::string name;
    uint32_t kind = 2;
    uint64_t size = 0;
    bool thin = false;
    uint64_t colExtent = kUnit;
    uint32_t resiliency = 1; // 1 simple, 2 mirror, 3 parity
    uint32_t redundancy = 0;
    uint32_t copies = 1;
    uint32_t columns = 1;
    uint64_t interleave = 256 * 1024;
};

struct FixtureExtent {
    uint64_t ownerId = 0;
    uint64_t vunit = 0;
    uint32_t column = 0;
    uint32_t copy = 0;
    uint32_t driveIndex = 0;
    uint64_t dunit = 0;
};

struct FixturePool {
    uint8_t guid[16]{};
    std::string name = "testpool";
    std::vector<FixtureDrive> drives;
    std::vector<FixtureSpace> spaces;
    std::vector<FixtureExtent> extents;
};

inline std::vector<uint8_t> poolRecordBody(const FixturePool& pool) {
    // letters: 0=V 1=G 2=S 3=S 4=2 5=1 6=L 7=L 8=1 9=1 10=1 11=V 12=1 13=1
    //          14=V 15=V 16=B  + tail 3 x "1VVVVL"
    std::vector<uint8_t> body;
    putVarint(body, 0);         // 0 leading varint position (unnamed, on the wire)
    putGuid(body, pool.guid);   // 1
    putStr(body, pool.name);    // 2
    putStr(body, "");           // 3
    putFixed(body, 1, 2);       // 4
    putFixed(body, 13, 1);      // 5 pool version
    putL(body, 512);            // 6 logical sector
    putL(body, 4096);           // 7 physical sector
    putFixed(body, 0, 1);       // 8
    putFixed(body, 0, 1);       // 9
    putFixed(body, 0, 1);       // 10
    putVarint(body, 0);         // 11
    putFixed(body, 0, 1);       // 12
    putFixed(body, 0, 1);       // 13
    putVarint(body, 0);         // 14
    putVarint(body, 0);         // 15
    putBytes(body, {});         // 16
    for (int i = 0; i < 3; ++i) {
        putFixed(body, 0, 1);
        putVarint(body, 0);
        putVarint(body, 0);
        putVarint(body, 0);
        putVarint(body, 0);
        putL(body, 0);
    }
    return body;
}

inline std::vector<uint8_t> driveRecordBody(const FixtureDrive& d) {
    // letters: 0=V 1=G 2=S 3=S 4=2 5=1 6=1 7=V 8=V  (sizes in 256 MiB units)
    std::vector<uint8_t> body;
    putVarint(body, 0);                 // 0 leading varint position
    putGuid(body, d.guid);              // 1
    putStr(body, d.name);               // 2
    putStr(body, "");                   // 3
    putFixed(body, 1, 2);               // 4 flags (named at pos4, fixed2)
    putFixed(body, 0, 1);               // 5
    putFixed(body, 0, 1);               // 6
    putVarint(body, d.size >> 28);      // 7 size
    putVarint(body, d.dataSize >> 28);  // 8 data size
    return body;
}

inline std::vector<uint8_t> spaceRecordBody(const FixtureSpace& s) {
    // letters: 0=V 1=G 2=S 3=S 4=2 5=1 6=V 7=V 8=1 9=V 10=1 11=1 12=1 13=V
    //          14=1 15=V 16=V 17=V 18=V 19=L 20=V 21=V 22=B 23=V
    std::vector<uint8_t> body;
    putVarint(body, 0);                       // 0 leading varint position
    putGuid(body, s.guid);                    // 1 guid
    putStr(body, s.name);                     // 2 name
    putStr(body, "");                         // 3 desc
    putFixed(body, 1, 2);                     // 4
    putFixed(body, s.kind, 1);                // 5 kind
    putVarint(body, s.size >> 28);            // 6 size in 256 MiB units
    putVarint(body, 0);                       // 7 store index
    putFixed(body, s.thin ? 1 : 2, 1);        // 8 provisioning
    putVarint(body, s.colExtent);             // 9 column extent in bytes
    putFixed(body, 0, 1);                     // 10
    putFixed(body, 0, 1);                     // 11
    putFixed(body, 0, 1);                     // 12
    putVarint(body, 0);                       // 13 guid count (tail count)
    putFixed(body, s.resiliency, 1);          // 14 resiliency (fixed1)
    putVarint(body, s.redundancy);            // 15 redundancy
    putVarint(body, s.copies);                // 16 copies
    putVarint(body, 1);                       // 17 parity groups
    putVarint(body, s.columns);               // 18 columns
    putL(body, s.interleave);                 // 19 interleave log2
    putVarint(body, 0);                       // 20
    putVarint(body, 0);                       // 21
    putBytes(body, {});                       // 22
    putVarint(body, 0);                       // 23 parent
    // tail: guidCount is 0 — nothing
    return body;
}

inline std::vector<uint8_t> extentRecordBody(const FixtureExtent& e) {
    // letters: 0=V 1=2 2=V 3=V 4=V 5=V 6=V 7=V 8=V 9=V
    // named: owner@3 vunit@4 column@5 copy@6 drive@8 dunit@9
    std::vector<uint8_t> body;
    putVarint(body, 0);                    // 0 leading varint position
    putFixed(body, 0, 2);                  // 1
    putVarint(body, 0);                    // 2
    putVarint(body, e.ownerId);            // 3 owner space record id
    putVarint(body, e.vunit);              // 4 vunit
    putVarint(body, e.column);             // 5 column
    putVarint(body, e.copy);               // 6 copy
    putVarint(body, 0);                    // 7
    putVarint(body, e.driveIndex + 100);   // 8 drive record id (100 + index)
    putVarint(body, e.dunit);              // 9 dunit
    return body;
}

// Serialize one member's metadata (drive header + store header + slots).
// Every member carries the full record set.
inline void writeMemberImage(const std::string& path, const FixturePool& pool,
                             uint32_t memberIndex, uint64_t memberBytes) {
    {
        // size the file without writing the gap
        std::ofstream sz(path, std::ios::binary | std::ios::trunc);
        sz.seekp(static_cast<std::streamoff>(memberBytes) - 1);
        sz.put('\0');
    }
    std::fstream f(path, std::ios::binary | std::ios::in | std::ios::out);
    auto writeAt = [&](uint64_t off, const uint8_t* data, size_t len) {
        f.seekp(static_cast<std::streamoff>(off));
        f.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
    };

    uint8_t hdr[512] = {};
    std::memcpy(hdr, "SPACEDB ", 8);
    be16w(hdr + 0x08, 2);
    be16w(hdr + 0x0A, 512);
    std::memcpy(hdr + 0x20, pool.guid, 16);
    std::memcpy(hdr + 0x30, pool.drives[memberIndex].guid, 16);
    be16w(hdr + 0x40, 1);
    crcSeal(hdr);
    writeAt(0, hdr, 512);

    constexpr uint32_t kSlots = 4096;
    uint8_t store[512] = {};
    std::memcpy(store, "SDBC    ", 8);
    be16w(store + 0x08, 1);
    be16w(store + 0x0A, 512);
    std::memcpy(store + 0x10, pool.guid, 16);
    be32w(store + 0x20, kSlots);
    be32w(store + 0x24, kSlotSize);
    be32w(store + 0x28, kSlots);
    be16w(store + 0x30, 1); // committed
    be64w(store + 0x38, 7);
    be64w(store + 0x40, 7);
    be64w(store + 0x48, 0);
    crcSeal(store);
    writeAt(0x1000, store, 512);

    std::vector<std::vector<uint8_t>> records;
    records.push_back(encodeRecord(1, 13, 1, poolRecordBody(pool)));
    for (size_t i = 0; i < pool.drives.size(); ++i)
        records.push_back(encodeRecord(2, 5, 100 + i, driveRecordBody(pool.drives[i])));
    for (const FixtureSpace& s : pool.spaces)
        records.push_back(encodeRecord(3, 9, 200 + s.id, spaceRecordBody(s)));
    for (const FixtureExtent& e : pool.extents)
        records.push_back(encodeRecord(4, 5, 0, extentRecordBody(e)));

    uint32_t slot = 8;
    for (const auto& rec : records) {
        const uint16_t count = static_cast<uint16_t>((rec.size() + kSlotData - 1) / kSlotData);
        const uint32_t first = slot;
        for (uint16_t idx = 0; idx < count; ++idx, ++slot) {
            uint8_t sbuf[kSlotSize] = {};
            std::memcpy(sbuf, "SDBB", 4);
            be32w(sbuf + 4, slot);
            be32w(sbuf + 8, first);
            be16w(sbuf + 12, idx);
            be16w(sbuf + 14, count);
            const size_t off = static_cast<size_t>(idx) * kSlotData;
            const size_t n = std::min<size_t>(kSlotData, rec.size() > off ? rec.size() - off : 0);
            if (n) std::memcpy(sbuf + 16, rec.data() + off, n);
            writeAt(0x1000 + static_cast<uint64_t>(slot) * kSlotSize, sbuf, kSlotSize);
        }
    }
    for (; slot < kSlots; ++slot) {
        uint8_t sbuf[kSlotSize] = {};
        std::memcpy(sbuf, "SDBB", 4);
        be32w(sbuf + 4, slot);
        writeAt(0x1000 + static_cast<uint64_t>(slot) * kSlotSize, sbuf, kSlotSize);
    }
}

// Write payload bytes at a physical offset of a member image.
inline void writePayload(const std::string& path, uint64_t off, const uint8_t* data, size_t len) {
    std::fstream f(path, std::ios::binary | std::ios::in | std::ios::out);
    f.seekp(static_cast<std::streamoff>(off));
    f.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
}

// Physical byte offset inside a member for an extent row.
inline uint64_t extentPhys(uint64_t dunit, uint64_t rowBytes) {
    return kDataArea + dunit * kUnit + rowBytes;
}

} // namespace ssfix
} // namespace byteback
