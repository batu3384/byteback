#include "fs/storage_spaces.h"
#include "fs/raid6_math.h"
#include "fs/virtual_raid.h"
#include "byteback_io.h"
#include "io/volume_mapper_win.h"

#include <algorithm>
#include <cstring>

namespace byteback {
namespace sspaces {

namespace {

uint16_t be16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
uint32_t be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}
uint64_t be64(const uint8_t* p) {
    return (static_cast<uint64_t>(be32(p)) << 32) | be32(p + 4);
}

uint32_t crc32ieee(const uint8_t* data, size_t len) {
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

bool guidZero(const uint8_t* g) {
    for (int i = 0; i < 16; ++i)
        if (g[i]) return false;
    return true;
}

bool crcOk(const uint8_t* buf) {
    uint8_t tmp[512];
    std::memcpy(tmp, buf, 512);
    std::memset(tmp + 0x0C, 0, 4);
    return crc32ieee(tmp, 512) == be32(buf + 0x0C);
}

// UTF-16BE field bytes -> UTF-8 (BMP only; non-BMP units become '?').
std::string utf16beToUtf8(const uint8_t* p, uint32_t len) {
    std::string out;
    for (uint32_t i = 0; i + 1 < len; i += 2) {
        const uint32_t cp = (static_cast<uint32_t>(p[i]) << 8) | p[i + 1];
        if (cp == 0) break;
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0xD800 || cp >= 0xE000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back('?'); // surrogate half: non-BMP, rare in pool names
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// record field decoding
//
// A record body has no tags: the record ID as a varint, then fields in a
// fixed order per type/version, then a tail. Encoding letters:
//   V varint: one length byte n (0..8), then n bytes big-endian
//   1/2/4/8 fixed big-endian integers
//   G 16-byte GUID
//   S string: u16be count of UTF-16 code units, then 2*n bytes UTF-16BE
//   B bytes: u16be length, then bytes
//   L log2 byte: value 1<<b, 0xFF means 0
struct FieldCursor {
    const uint8_t* p = nullptr;
    size_t left = 0;
};

bool take(FieldCursor& c, size_t n, const uint8_t** out) {
    if (n > c.left) return false;
    *out = c.p;
    c.p += n;
    c.left -= n;
    return true;
}

bool getVarint(FieldCursor& c, uint64_t& v) {
    const uint8_t* p;
    if (!take(c, 1, &p)) return false;
    const uint8_t n = p[0];
    if (n > 8) return false;
    if (!take(c, n, &p)) return false;
    v = 0;
    for (uint8_t i = 0; i < n; ++i) v = (v << 8) | p[i];
    return true;
}

bool getField(FieldCursor& c, char enc, Field& f) {
    const uint8_t* p;
    f = Field{};
    switch (enc) {
    case 'V':
        return getVarint(c, f.v);
    case '1':
    case '2':
    case '4':
    case '8': {
        const size_t n = static_cast<size_t>(enc - '0');
        if (!take(c, n, &p)) return false;
        f.v = n == 1 ? p[0] : n == 2 ? be16(p) : n == 4 ? be32(p) : be64(p);
        return true;
    }
    case 'L':
        if (!take(c, 1, &p)) return false;
        if (p[0] == 0xFF) {
            f.v = 0;
        } else if (p[0] < 64) {
            f.v = 1ULL << p[0];
        } else {
            return false;
        }
        return true;
    case 'G':
        if (!take(c, 16, &f.p)) return false;
        f.len = 16;
        return true;
    case 'S':
    case 'B': {
        if (!take(c, 2, &p)) return false;
        const uint16_t n = be16(p);
        f.len = enc == 'S' ? 2U * n : n;
        f.v = n;
        return take(c, f.len, &f.p);
    }
    default:
        return false;
    }
}

enum class Tail { None, Pool, Space, Tier, Guids };

struct NamedPos {
    uint8_t pos;
    uint8_t key;
};

struct Table {
    uint8_t type;
    uint8_t version;
    const char* enc;
    const NamedPos* named;
    Tail tail;
    uint8_t sizeShift; // sizes are units of 2^shift bytes (old versions)
};

// Field keys (index into Decoded::f).
enum Key {
    K_None = 0, K_Guid, K_Name, K_PoolVersion, K_Lss, K_Pss, K_Unit,
    K_Model, K_Serial, K_Size, K_DataSize, K_Kind, K_ColExtent,
    K_Resiliency, K_Redundancy, K_Copies, K_Columns, K_Interleave,
    K_Parent, K_Owner, K_Vunit, K_Column, K_Copy, K_Drive, K_Dunit,
    K_Provisioning, K_ParityGroups, K_GuidCount, K_PairCount,
    K_StoreIndex, K_Group, K_State, K_DriveFlags, K_Max
};

struct Decoded {
    uint64_t id = 0;
    uint64_t set = 0;
    Field f[K_Max];
};

constexpr NamedPos pool13n[] = {
    {1, K_Guid}, {2, K_Name}, {5, K_PoolVersion}, {6, K_Lss}, {7, K_Pss}, {0, 0}};
constexpr NamedPos pool14n[] = {
    {1, K_Guid}, {2, K_Name}, {5, K_PoolVersion}, {6, K_Lss}, {7, K_Pss}, {11, K_Unit}, {0, 0}};
constexpr NamedPos drive5n[] = {
    {1, K_Guid}, {2, K_Name}, {4, K_DriveFlags}, {7, K_Size}, {8, K_DataSize}, {0, 0}};
constexpr NamedPos drive7n[] = {
    {1, K_Guid}, {2, K_Name}, {4, K_DriveFlags}, {7, K_Model}, {8, K_Serial},
    {14, K_Size}, {15, K_DataSize}, {0, 0}};
constexpr NamedPos space9n[] = {
    {1, K_Guid}, {2, K_Name}, {5, K_Kind}, {6, K_Size}, {7, K_StoreIndex}, {8, K_Provisioning},
    {9, K_ColExtent}, {13, K_GuidCount}, {14, K_Resiliency}, {15, K_Redundancy}, {16, K_Copies},
    {17, K_ParityGroups}, {18, K_Columns}, {19, K_Interleave}, {23, K_Parent}, {0, 0}};
constexpr NamedPos space11n[] = {
    {1, K_Guid}, {2, K_Name}, {5, K_Kind}, {6, K_Size}, {7, K_StoreIndex}, {8, K_Provisioning},
    {9, K_ColExtent}, {14, K_GuidCount}, {15, K_Resiliency}, {16, K_Redundancy}, {17, K_Copies},
    {18, K_ParityGroups}, {19, K_Columns}, {20, K_Interleave}, {24, K_Parent}, {0, 0}};
constexpr NamedPos space16n[] = {
    {1, K_Guid}, {2, K_Name}, {5, K_Kind}, {6, K_Size}, {7, K_StoreIndex}, {8, K_Provisioning},
    {9, K_ColExtent}, {14, K_GuidCount}, {15, K_Resiliency}, {16, K_Redundancy}, {17, K_Copies},
    {18, K_ParityGroups}, {19, K_Columns}, {20, K_Interleave}, {26, K_Parent}, {0, 0}};
constexpr NamedPos space17n[] = {
    {1, K_Guid}, {2, K_Name}, {5, K_Kind}, {6, K_Size}, {7, K_StoreIndex}, {8, K_Provisioning},
    {9, K_ColExtent}, {15, K_GuidCount}, {16, K_Resiliency}, {17, K_Redundancy}, {18, K_Copies},
    {19, K_ParityGroups}, {20, K_Columns}, {21, K_Interleave}, {27, K_Parent}, {0, 0}};
constexpr NamedPos extentN[] = {
    {3, K_Owner}, {4, K_Vunit}, {5, K_Column}, {6, K_Copy}, {8, K_Drive}, {9, K_Dunit}, {0, 0}};
constexpr NamedPos meta1n[] = {{1, K_GuidCount}, {0, 0}};
constexpr NamedPos column5n[] = {{1, K_Group}, {2, K_Column}, {3, K_Copy}, {6, K_State}, {0, 0}};
constexpr NamedPos tier4n[] = {{12, K_GuidCount}, {20, K_Parent}, {21, K_PairCount}, {0, 0}};
constexpr NamedPos tier5n[] = {{13, K_GuidCount}, {21, K_Parent}, {22, K_PairCount}, {0, 0}};

constexpr Table kTables[] = {
    {1, 13, "VGSS2 1LL11 11V11 11VVB", pool13n, Tail::Pool, 0},
    {1, 14, "VGSS2 1LL11 181V1 111VV B", pool14n, Tail::Pool, 0},
    {1, 15, "VGSS2 1LL11 181V1 111VV VB", pool14n, Tail::Pool, 0},
    {1, 16, "VGSS2 1LL11 181V1 1111V VVB", pool14n, Tail::Pool, 0},
    {2, 5, "VGSS2 11VV", drive5n, Tail::None, 28},
    {2, 7, "VGSS2 1SSSS 11GGV V", drive7n, Tail::None, 0},
    {2, 8, "VGSS2 1SSSS 11GGV VV", drive7n, Tail::None, 0},
    {3, 9, "VGSS2 1VV1V 111V1 VVVVL VVBV", space9n, Tail::Space, 28},
    {3, 11, "VGSS2 1VV1V 1111V 1VVVV LVVBV", space11n, Tail::Space, 0},
    {3, 13, "VGSS2 1VV1V 1111V 1VVVV LVVBV V", space11n, Tail::Space, 0},
    {3, 15, "VGSS2 1VV1V 1111V 1VVVV LVVBV VVVV", space11n, Tail::Space, 0},
    {3, 16, "VGSS2 1VV1V 1111V 1VVVV LVVVB VVVVV V", space16n, Tail::Space, 0},
    {3, 17, "VGSS2 1VV1V 11111 V1VVV VLVVV BVVVV VV", space17n, Tail::Space, 0},
    {4, 5, "V2VVV VVVVV", extentN, Tail::None, 0},
    {4, 6, "V2VVV VVVVV", extentN, Tail::None, 0},
    {7, 1, "VV", meta1n, Tail::Guids, 0},
    {5, 5, "VVVVV 11", column5n, Tail::None, 0},
    {6, 4, "VGSS2 11V11 11V1V VVVLV V4", tier4n, Tail::Tier, 0},
    {6, 5, "VGSS2 11V11 111V1 VVVVL VV4", tier5n, Tail::Tier, 0},
};

const Table* findTable(uint8_t type, uint8_t version) {
    for (const Table& t : kTables)
        if (t.type == type && t.version == version) return &t;
    return nullptr;
}

bool skipItems(FieldCursor& c, uint64_t count, const char* enc) {
    Field f;
    while (count--) {
        for (const char* e = enc; *e; ++e)
            if (!getField(c, *e, f)) return false;
    }
    return true;
}

// Decode one record body. False when type/version unknown, a field runs past
// the body, or bytes remain after the tail (damage Windows would refuse).
bool decodeRecord(const Record& r, Decoded& out, std::string& err) {
    const Table* t = findTable(r.type, r.version);
    if (!t) {
        err = "record type " + std::to_string(r.type) + " version " + std::to_string(r.version) +
              " (slot " + std::to_string(r.firstSlot) + ") is not supported";
        return false;
    }
    FieldCursor c{r.body.data(), r.body.size()};
    if (!getVarint(c, out.id)) {
        err = "record at slot " + std::to_string(r.firstSlot) + ": truncated record ID";
        return false;
    }
    const NamedPos* nm = t->named;
    unsigned pos = 0;
    for (const char* e = t->enc; *e; ++e) {
        if (*e == ' ') continue;
        Field f;
        if (!getField(c, *e, f)) {
            err = "record at slot " + std::to_string(r.firstSlot) + ": field " + std::to_string(pos) +
                  " runs past the body or is outside the facts";
            return false;
        }
        if (nm->key != K_None && nm->pos == pos) {
            out.f[nm->key] = f;
            out.set |= (1ULL << nm->key);
            ++nm;
        }
        ++pos;
    }
    bool tailOk = true;
    switch (t->tail) {
    case Tail::Pool:
        tailOk = skipItems(c, 3, "1VVVVL");
        break;
    case Tail::Space:
    case Tail::Guids:
        tailOk = skipItems(c, out.f[K_GuidCount].v, "G");
        break;
    case Tail::Tier:
        tailOk = skipItems(c, out.f[K_GuidCount].v, "G") &&
                 skipItems(c, out.f[K_PairCount].v, "88");
        break;
    case Tail::None:
        break;
    }
    if (!tailOk || c.left != 0) {
        err = "record at slot " + std::to_string(r.firstSlot) + ": fields do not fill the body exactly";
        return false;
    }
    if (t->sizeShift) {
        for (Key k : {K_Size, K_DataSize}) {
            if (!(out.set & (1ULL << k))) continue;
            if (out.f[k].v > (UINT64_MAX >> t->sizeShift)) {
                err = "record at slot " + std::to_string(r.firstSlot) + ": size too large";
                return false;
            }
            out.f[k].v <<= t->sizeShift;
        }
    }
    return true;
}

} // namespace

bool parseDriveHeader(const uint8_t* buf, size_t n, DriveHeader& out) {
    if (!buf || n < 512) return false;
    if (std::memcmp(buf, "SPACEDB ", 8) != 0) return false;
    if (be16(buf + 0x0A) != 512) return false;
    if (!crcOk(buf)) return false;
    const uint16_t version = be16(buf + 0x08);
    if (version < 2 || version > 3) return false; // v1 layout only seen in the driver
    std::memcpy(out.poolGuid, buf + 0x20, 16);
    std::memcpy(out.driveGuid, buf + 0x30, 16);
    out.version = version;
    out.flags = be16(buf + 0x40);
    if (guidZero(out.poolGuid) || guidZero(out.driveGuid)) return false;
    if (out.flags & ~1u) return false;
    return true;
}

bool readDatabase(DiskReader& reader, uint64_t partitionStart, uint64_t partitionSize,
                  const uint8_t poolGuid[16], Database& out, std::string& err) {
    out = Database{};
    if (partitionSize < kStoreOffset + kStoreSlots * kSlotSize) {
        err = "partition too small for a database";
        return false;
    }
    uint8_t hdr[512];
    if (!readComplete(reader.readBytes(partitionStart + kStoreOffset, 512, hdr), 512)) {
        err = "store header unreadable";
        return false;
    }
    if (std::memcmp(hdr, "SDBC    ", 8) != 0) {
        err = "no store header at 0x1000";
        return false;
    }
    if (be16(hdr + 0x08) != 1 || be16(hdr + 0x0A) != 512) {
        err = "store header version/size unsupported";
        return false;
    }
    if (!crcOk(hdr)) {
        err = "store header CRC mismatch";
        return false;
    }
    if (std::memcmp(hdr + 0x10, poolGuid, 16) != 0) {
        err = "store header names another pool";
        return false;
    }
    // state: 1 committed (sequences equal); 2 interrupted commit (+0x40 = +0x38 + 1)
    const uint16_t state = be16(hdr + 0x30);
    const uint64_t seqLo = be64(hdr + 0x38);
    const uint64_t seqHi = be64(hdr + 0x40);
    if (state == 1) {
        if (seqLo != seqHi) {
            err = "store header sequences differ";
            return false;
        }
    } else if (state == 2) {
        if (seqHi != seqLo + 1) {
            err = "store header state 2 sequences inconsistent";
            return false;
        }
    } else {
        err = "store state unsupported";
        return false;
    }
    if (be32(hdr + 0x24) != kSlotSize) {
        err = "store slot size unsupported";
        return false;
    }
    const uint32_t capacity = be32(hdr + 0x20);
    const uint32_t count = be32(hdr + 0x28);
    if (count < kStoreSlots || count > capacity) {
        err = "store slot count outside capacity";
        return false;
    }
    out.seq = seqLo;
    out.time = be64(hdr + 0x48);
    out.headerOk = true;

    const uint64_t dbEnd = std::min<uint64_t>(partitionSize, kDataArea);
    if (kStoreOffset + static_cast<uint64_t>(count) * kSlotSize > dbEnd) {
        err = "store slots run past the database area";
        return false;
    }
    // Read the slot run; collect used fragments.
    struct Frag {
        uint32_t slot;
        uint32_t first;
        uint16_t index;
        uint16_t count;
        uint8_t data[kSlotData];
    };
    std::vector<Frag> frags;
    std::vector<uint8_t> run((static_cast<size_t>(count) - kStoreSlots) * kSlotSize);
    if (!run.empty()) {
        size_t got = 0;
        uint64_t pos = partitionStart + kStoreOffset + kStoreSlots * kSlotSize;
        while (got < run.size()) {
            const size_t chunk = static_cast<size_t>(std::min<uint64_t>(run.size() - got, 1u << 20));
            if (!readComplete(reader.readBytes(pos + got, static_cast<uint32_t>(chunk), run.data() + got), chunk)) {
                err = "database slots unreadable";
                return false;
            }
            got += chunk;
        }
    }
    for (uint32_t i = 0; i < count - kStoreSlots; ++i) {
        const uint8_t* s = run.data() + static_cast<size_t>(i) * kSlotSize;
        const uint32_t slot = kStoreSlots + i;
        if (std::memcmp(s, "SDBB", 4) != 0) {
            err = "database slot missing its signature";
            return false;
        }
        if (be32(s + 4) != slot) {
            err = "database slot number mismatch";
            return false;
        }
        const uint32_t first = be32(s + 8);
        if (first == 0) continue; // free slot
        const uint16_t index = be16(s + 12);
        const uint16_t fcount = be16(s + 14);
        if (first > slot || index >= fcount) {
            err = "database fragment reference inconsistent";
            return false;
        }
        if (frags.size() >= (1u << 20)) {
            err = "too many used database slots";
            return false;
        }
        Frag f;
        f.slot = slot;
        f.first = first;
        f.index = index;
        f.count = fcount;
        std::memcpy(f.data, s + 16, kSlotData);
        frags.push_back(f);
    }
    std::sort(frags.begin(), frags.end(), [](const Frag& a, const Frag& b) {
        if (a.first != b.first) return a.first < b.first;
        return a.index < b.index;
    });
    // Assemble records: exact fragment count 0..count-1, first fragment in
    // the named first slot.
    constexpr uint32_t kMaxFragments = (8 + 65535 + kSlotData - 1) / kSlotData;
    for (size_t i = 0; i < frags.size();) {
        const uint16_t fcount = frags[i].count;
        if (frags[i].first < kStoreSlots || fcount == 0 || fcount > kMaxFragments) {
            err = "record fragment count outside the facts";
            return false;
        }
        size_t j = i;
        for (; j < frags.size() && frags[j].first == frags[i].first; ++j) {
            if (frags[j].count != fcount || frags[j].index != j - i) {
                err = "record fragments inconsistent";
                return false;
            }
        }
        if (j - i != fcount || frags[i].slot != frags[i].first) {
            err = "record fragments incomplete";
            return false;
        }
        std::vector<uint8_t> bytes;
        bytes.reserve(static_cast<size_t>(fcount) * kSlotData);
        for (size_t k = i; k < j; ++k)
            bytes.insert(bytes.end(), frags[k].data, frags[k].data + kSlotData);
        if (bytes.size() < 8) {
            err = "record too short for its header";
            return false;
        }
        Record r;
        r.type = bytes[0];
        r.version = bytes[1];
        const uint16_t bodyLen = be16(bytes.data() + 6);
        r.firstSlot = frags[i].first;
        if (8 + static_cast<uint32_t>(bodyLen) > bytes.size()) {
            err = "record body larger than its fragments";
            return false;
        }
        r.body.assign(bytes.begin() + 8, bytes.begin() + 8 + bodyLen);
        out.records.push_back(std::move(r));
        i = j;
    }
    // Every record must decode exactly by its table.
    for (const Record& r : out.records) {
        Decoded d;
        if (!decodeRecord(r, d, err)) return false;
    }
    return true;
}

bool buildPool(const Database& db, Pool& out, std::string& err) {
    out = Pool{};
    for (const Record& r : db.records) {
        Decoded d;
        if (!decodeRecord(r, d, err)) return false;
        switch (r.type) {
        case 1: { // pool
            PoolRec p;
            p.id = d.id;
            if (d.f[K_Guid].p) std::memcpy(p.guid, d.f[K_Guid].p, 16);
            if (d.f[K_Name].p) p.name = utf16beToUtf8(d.f[K_Name].p, d.f[K_Name].len);
            p.version = static_cast<uint32_t>(d.f[K_PoolVersion].v);
            p.logicalSector = d.f[K_Lss].v;
            p.physicalSector = d.f[K_Pss].v;
            p.unit = d.f[K_Unit].v;
            if (out.pools.empty()) {
                std::memcpy(out.guid, p.guid, 16);
                out.name = p.name;
            }
            out.pools.push_back(std::move(p));
            break;
        }
        case 2: { // drive
            DriveRec dr;
            dr.id = d.id;
            if (d.f[K_Guid].p) std::memcpy(dr.guid, d.f[K_Guid].p, 16);
            if (d.f[K_Name].p) dr.name = utf16beToUtf8(d.f[K_Name].p, d.f[K_Name].len);
            dr.size = d.f[K_Size].v;
            dr.dataSize = d.f[K_DataSize].v;
            dr.flags = static_cast<uint32_t>(d.f[K_DriveFlags].v);
            if (dr.dataSize > dr.size) {
                err = "drive data area larger than the disk";
                return false;
            }
            out.drives.push_back(std::move(dr));
            break;
        }
        case 3: { // space
            SpaceRec s;
            s.id = d.id;
            if (d.f[K_Guid].p) std::memcpy(s.guid, d.f[K_Guid].p, 16);
            if (d.f[K_Name].p) s.name = utf16beToUtf8(d.f[K_Name].p, d.f[K_Name].len);
            s.kind = static_cast<uint32_t>(d.f[K_Kind].v);
            s.size = d.f[K_Size].v;
            s.thin = d.f[K_Provisioning].v == 1;
            s.colExtent = d.f[K_ColExtent].v;
            s.resiliency = static_cast<Resiliency>(d.f[K_Resiliency].v);
            s.redundancy = static_cast<uint32_t>(d.f[K_Redundancy].v);
            s.copies = static_cast<uint32_t>(d.f[K_Copies].v);
            s.columns = static_cast<uint32_t>(d.f[K_Columns].v);
            s.interleave = d.f[K_Interleave].v;
            s.storeIndex = d.f[K_StoreIndex].v;
            s.parentId = d.f[K_Parent].v;
            // sanity per the facts
            const bool layoutOk =
                (s.resiliency == Resiliency::Simple && s.redundancy == 0 && s.copies == 1) ||
                (s.resiliency == Resiliency::Mirror && s.copies >= 2 && s.copies <= 3 &&
                 s.redundancy == s.copies - 1) ||
                (s.resiliency == Resiliency::Parity && (s.redundancy == 1 || s.redundancy == 2) &&
                 s.copies == 1);
            if (!layoutOk) {
                err = "space layout outside the facts";
                return false;
            }
            if (s.columns == 0 || s.columns > 64 ||
                (s.resiliency == Resiliency::Parity && s.columns <= s.redundancy)) {
                err = "space column count outside the facts";
                return false;
            }
            if (s.interleave < 512 || s.interleave > (16u << 20) ||
                (s.interleave & (s.interleave - 1)) != 0 || s.colExtent == 0 ||
                s.colExtent % kUnit != 0 || (s.colExtent % s.interleave) != 0) {
                err = "space interleave or column extent outside the facts";
                return false;
            }
            const uint64_t pg = d.f[K_ParityGroups].v ? d.f[K_ParityGroups].v : 1ull;
            if (s.resiliency == Resiliency::Parity) {
                if (pg == 0 || pg > 16 || (s.columns % pg) != 0 || (s.columns / pg) <= s.redundancy) {
                    err = "spaces parity group geometry outside valid bounds";
                    return false;
                }
                s.parityGroups = static_cast<uint32_t>(pg);
            } else {
                s.parityGroups = 1;
            }
            out.spaces.push_back(std::move(s));
            break;
        }
        case 4: { // extent
            if (d.id != 0) {
                err = "extent with a record ID";
                return false;
            }
            ExtentRec e;
            e.ownerId = d.f[K_Owner].v;
            e.vunit = d.f[K_Vunit].v;
            e.column = static_cast<uint32_t>(d.f[K_Column].v);
            e.copy = static_cast<uint32_t>(d.f[K_Copy].v);
            e.driveId = d.f[K_Drive].v;
            e.dunit = d.f[K_Dunit].v;
            out.extents.push_back(std::move(e));
            break;
        }
        case 5: // column health records: not needed for reading in-step extents
        case 6: // tiers: unsupported layout pieces are refused at assembly
        case 7: // metadata store indexes
            break;
        default:
            err = "unexpected record type in the model";
            return false;
        }
    }
    return true;
}

bool findPartition(DiskReader& reader, uint64_t& startOut, uint64_t& sizeOut) {
    // Bare partition image: SPACEDB at offset 0.
    uint8_t head[512];
    if (readComplete(reader.readBytes(0, 512, head), 512) && std::memcmp(head, "SPACEDB ", 8) == 0) {
        startOut = 0;
        sizeOut = reader.getDiskSize();
        return true;
    }
    // GPT scan: probe both 512-byte (512e/legacy) and 4096-byte (4Kn enterprise)
    // logical block sizes so 4Kn SAS/NVMe Storage Spaces members are discovered.
    for (uint64_t lbaBytes : {uint64_t{512}, uint64_t{4096}}) {
        uint8_t sector[512];
        if (!readComplete(reader.readBytes(lbaBytes, 512, sector), 512) ||
            std::memcmp(sector, "EFI PART", 8) != 0) {
            continue;
        }
        uint64_t entriesLba = 0;
        uint32_t numEntries = 0, entrySize = 0;
        std::memcpy(&entriesLba, sector + 0x48, 8);
        std::memcpy(&numEntries, sector + 0x50, 4);
        std::memcpy(&entrySize, sector + 0x54, 4);
        if (entrySize < 48 || entrySize > 128 || numEntries == 0 || numEntries > 4096) continue;
        for (uint32_t i = 0; i < numEntries; ++i) {
            if (entriesLba > UINT64_MAX / lbaBytes) break;
            const uint64_t off = entriesLba * lbaBytes + static_cast<uint64_t>(i) * entrySize;
            uint8_t ent[128];
            if (entrySize > sizeof(ent)) break;
            if (!readComplete(reader.readBytes(off, entrySize, ent), entrySize)) break;
            if (std::memcmp(ent, kPartitionTypeGuid, 16) != 0) continue;
            uint64_t firstLba = 0, lastLba = 0;
            std::memcpy(&firstLba, ent + 0x20, 8);
            std::memcpy(&lastLba, ent + 0x28, 8);
            if (lastLba < firstLba || firstLba > UINT64_MAX / lbaBytes) return false;
            startOut = firstLba * lbaBytes;
            sizeOut = (lastLba - firstLba + 1) * lbaBytes;
            return true;
        }
    }
    return false;
}

bool parseParityJournalRecords(const uint8_t* buf, size_t len,
                               std::vector<JournalOverlayEntry>& out) {
    if (!buf || len < 32) return false;
    auto rd32 = [](const uint8_t* p) -> uint32_t {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    };
    auto rd64 = [&](const uint8_t* p) -> uint64_t {
        return static_cast<uint64_t>(rd32(p)) | (static_cast<uint64_t>(rd32(p + 4)) << 32);
    };
    auto crc32Calc = [](const uint8_t* a, size_t alen, const uint8_t* b, size_t blen) -> uint32_t {
        uint32_t c = 0xFFFFFFFFu;
        auto feed = [&](const uint8_t* d, size_t n) {
            for (size_t i = 0; i < n; ++i) {
                c ^= d[i];
                for (int k = 0; k < 8; ++k) c = (c & 1u) ? ((c >> 1) ^ 0xEDB88320u) : (c >> 1);
            }
        };
        feed(a, alen);
        feed(b, blen);
        return ~c;
    };
    size_t pos = 0;
    bool found = false;
    while (pos + 32 <= len) {
        if (std::memcmp(buf + pos, "SJRN", 4) != 0) {
            pos += 512;
            continue;
        }
        const uint32_t ver = rd32(buf + pos + 4);
        const uint64_t seq = rd64(buf + pos + 8);
        const uint64_t voff = rd64(buf + pos + 16);
        const uint32_t dlen = rd32(buf + pos + 24);
        const uint32_t storedCrc = rd32(buf + pos + 28);
        if (ver != 1 || dlen == 0 || dlen > (4u << 20) || 32ull + dlen > len - pos) {
            pos += 512;
            continue;
        }
        const uint32_t calc = crc32Calc(buf + pos, 28, buf + pos + 32, dlen);
        if (calc != storedCrc) {
            pos += 512;
            continue;
        }
        JournalOverlayEntry e;
        e.virtualOffset = voff;
        e.seq = seq;
        e.data.assign(buf + pos + 32, buf + pos + 32 + dlen);
        out.push_back(std::move(e));
        found = true;
        const size_t step = ((32u + dlen + 511u) / 512u) * 512u;
        pos += step;
    }
    if (found) {
        std::sort(out.begin(), out.end(), [](const JournalOverlayEntry& a, const JournalOverlayEntry& b) {
            return a.seq < b.seq;
        });
    }
    return found;
}

} // namespace sspaces
} // namespace byteback

// ---------------------------------------------------------------------------
// assembly + read engine
// ---------------------------------------------------------------------------

namespace byteback {
namespace {

uint8_t gf16Mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    while (b) {
        if (b & 1) r ^= a;
        b >>= 1;
        a <<= 1;
        if (a & 0x10) a ^= 0x13; // x^4 + x + 1
    }
    return r & 0xF;
}

uint8_t gf16Inv(uint8_t a) {
    for (uint8_t x = 1; x < 16; ++x)
        if (gf16Mul(a, x) == 1) return x;
    return 0;
}

unsigned hweight8(uint8_t v) {
    unsigned w = 0;
    while (v) { w += v & 1; v >>= 1; }
    return w;
}

unsigned gf16Weight(uint8_t c) {
    unsigned w = 0;
    uint8_t m = c;
    for (int b = 0; b < 4; ++b) {
        w += hweight8(m);
        m = gf16Mul(m, 2);
    }
    return w;
}

// Q coefficients c_j = (j+1)/t for the lowest-weight candidate t.
bool gf16Coeffs(uint32_t k, uint8_t c[15]) {
    if (k == 0 || k > 15) return false;
    unsigned best = ~0u;
    uint8_t bestT = 1;
    for (uint32_t cand = 0; cand <= k; ++cand) {
        const uint8_t t = cand == 0 ? 1 : static_cast<uint8_t>(cand);
        unsigned w = 0;
        for (uint32_t j = 0; j < k; ++j)
            w += gf16Weight(gf16Mul(static_cast<uint8_t>(j + 1), gf16Inv(t)));
        if (w < best) {
            best = w;
            bestT = t;
        }
    }
    for (uint32_t j = 0; j < k; ++j)
        c[j] = gf16Mul(static_cast<uint8_t>(j + 1), gf16Inv(bestT));
    return true;
}

// Bit-sliced GF(16) multiplication of a piece by coefficient c, in the
// bit-plane layout the on-disk parity uses: each 512-byte chunk is four
// planes of 128 bytes; bit b of every nibble lives in plane b.
void gf16MulPiece(uint8_t* dst, const uint8_t* src, uint8_t c, size_t len, bool add) {
    uint8_t m[4];
    for (int b = 0; b < 4; ++b) m[b] = gf16Mul(c, static_cast<uint8_t>(1 << b));
    for (size_t off = 0; off + 512 <= len; off += 512) {
        const uint8_t* in = src + off;
        uint8_t* out = dst + off;
        uint8_t tmp[512] = {};
        for (int o = 0; o < 4; ++o)
            for (int b = 0; b < 4; ++b) {
                if (!(m[b] & (1 << o))) continue;
                for (int i = 0; i < 128; ++i)
                    tmp[o * 128 + i] ^= in[b * 128 + i];
            }
        if (add) {
            for (int i = 0; i < 512; ++i) out[i] ^= tmp[i];
        } else {
            std::memcpy(out, tmp, 512);
        }
    }
}

struct MemberBinding {
    std::shared_ptr<DiskReader> reader;
    uint64_t partStart = 0;
    uint64_t partSize = 0;
    uint8_t driveGuid[16]{};
    uint64_t driveRecId = 0;
    bool present = false;
};

struct ExtentKey {
    uint64_t vunit = 0;
    uint32_t column = 0;
    uint32_t copy = 0;
    size_t member = 0;   // index into members
    uint64_t dunit = 0;
    size_t tierIdx = 0;  // index into StorageSpacesVolume::tiers_ (0 = root, 1.. = child tiers)
};

struct TierGeom {
    sspaces::SpaceRec space;
    uint32_t dataCols = 1;
    uint32_t parityGroups = 1;
    uint32_t groupTotalCols = 1;
    uint32_t groupDataCols = 1;
    uint64_t groupBytes = 0;
    bool useGf256 = false;
    uint8_t coeffs[32]{};
};

class StorageSpacesVolume final : public VirtualVolume {
public:
    StorageSpacesVolume(std::vector<MemberBinding> members, std::vector<sspaces::SpaceRec> spaces,
                        std::vector<ExtentKey> extents,
                        std::vector<sspaces::JournalOverlayEntry> journalOverlays = {})
        : members_(std::move(members)), extents_(std::move(extents)),
          journalOverlays_(std::move(journalOverlays)) {
        tiers_.reserve(spaces.size());
        for (auto& sp : spaces) {
            TierGeom tg;
            tg.space = std::move(sp);
            tg.parityGroups = (tg.space.resiliency == sspaces::Resiliency::Parity && tg.space.parityGroups >= 1)
                                  ? tg.space.parityGroups : 1u;
            tg.groupTotalCols = tg.space.columns / tg.parityGroups;
            tg.groupDataCols = tg.space.resiliency == sspaces::Resiliency::Parity
                                   ? (tg.groupTotalCols - tg.space.redundancy)
                                   : tg.groupTotalCols;
            tg.dataCols = tg.groupDataCols * tg.parityGroups;
            tg.groupBytes = static_cast<uint64_t>(tg.dataCols) * tg.space.colExtent;
            if (tg.space.resiliency == sspaces::Resiliency::Parity && tg.space.redundancy == 2) {
                if (tg.groupDataCols <= 15) {
                    tg.useGf256 = false;
                    gf16Coeffs(tg.groupDataCols, tg.coeffs);
                } else {
                    tg.useGf256 = true;
                    for (uint32_t j = 0; j < tg.groupDataCols && j < 32; ++j) {
                        tg.coeffs[j] = raid6_math::gfPow(static_cast<int>(j));
                    }
                }
            }
            tiers_.push_back(std::move(tg));
        }
    }

    uint64_t capacity() const override { return tiers_[0].space.size; }

    std::string resumeKey() const override {
        const auto& sp = tiers_[0].space;
        std::string k = "ss:col=" + std::to_string(sp.columns);
        k += ":il=" + std::to_string(sp.interleave);
        k += ":ce=" + std::to_string(sp.colExtent);
        k += ":sz=" + std::to_string(sp.size);
        k += ":res=" + std::to_string(static_cast<uint32_t>(sp.resiliency));
        k += ":tiers=" + std::to_string(tiers_.size());
        return k;
    }

    std::vector<uint8_t> read(size_t offset, size_t length) const override {
        const auto& rootSp = tiers_[0].space;
        if (offset >= rootSp.size) return {};
        const uint64_t len64 = std::min<uint64_t>(length, rootSp.size - offset);
        std::vector<uint8_t> out(static_cast<size_t>(len64));
        uint64_t done = 0;
        while (done < len64) {
            const uint64_t pos = offset + done;
            // Find the slab/extent group covering `pos` (preserving per-tier geometry
            // for mixed SSD-Mirror + HDD-Parity tiered virtual disks).
            const size_t extIdx = findCoveringExtent(pos);
            if (extIdx >= extents_.size()) {
                if (!rootSp.thin) throw std::runtime_error("storage spaces: unallocated group in a fixed space");
                const uint64_t nextEnd = ((pos / tiers_[0].groupBytes) + 1) * tiers_[0].groupBytes;
                const size_t n = static_cast<size_t>(std::min<uint64_t>(len64 - done, nextEnd - pos));
                std::memset(out.data() + done, 0, n);
                done += n;
                continue;
            }
            const ExtentKey& firstExt = extents_[extIdx];
            const TierGeom& tg = tiers_[firstExt.tierIdx];
            const uint64_t slabStart = firstExt.vunit * sspaces::kUnit;
            const uint64_t x = pos - slabStart;
            const uint64_t k = x / tg.space.interleave;
            const uint64_t in = x % tg.space.interleave;
            size_t n = static_cast<size_t>(tg.space.interleave - in);
            if (n > len64 - done) n = static_cast<size_t>(len64 - done);
            if (tg.space.resiliency == sspaces::Resiliency::Parity) {
                if (journalFullyCovers(pos, n)) {
                    std::memset(out.data() + done, 0, n);
                } else {
                    readParity(tg, firstExt.vunit, k / tg.dataCols, k % tg.dataCols, in, out.data() + done, n);
                }
            } else {
                const uint32_t col = static_cast<uint32_t>(k % tg.space.columns);
                const uint64_t extOff = (k / tg.space.columns) * tg.space.interleave + in;
                readMirrorPiece(firstExt.vunit, col, extOff, out.data() + done, n);
            }
            done += n;
        }
        applyJournalOverlays(offset, out.data(), out.size());
        return out;
    }

private:
    bool journalFullyCovers(uint64_t pos, size_t n) const {
        for (const auto& j : journalOverlays_) {
            if (j.virtualOffset <= pos && pos + n <= j.virtualOffset + j.data.size()) return true;
        }
        return false;
    }

    void applyJournalOverlays(uint64_t readStart, uint8_t* dst, size_t len) const {
        if (journalOverlays_.empty() || !dst || len == 0) return;
        const uint64_t readEnd = readStart + len;
        for (const auto& j : journalOverlays_) {
            const uint64_t jStart = j.virtualOffset;
            const uint64_t jEnd = jStart + j.data.size();
            if (jEnd <= readStart || jStart >= readEnd) continue;
            const uint64_t lo = std::max<uint64_t>(readStart, jStart);
            const uint64_t hi = std::min<uint64_t>(readEnd, jEnd);
            if (hi > lo) {
                std::memcpy(dst + static_cast<size_t>(lo - readStart),
                            j.data.data() + static_cast<size_t>(lo - jStart),
                            static_cast<size_t>(hi - lo));
            }
        }
    }
    // Locate the first extent whose [vunit*kUnit, vunit*kUnit + tier.groupBytes) covers `pos`.
    size_t findCoveringExtent(uint64_t pos) const {
        if (extents_.empty()) return extents_.size();
        const uint64_t posUnit = pos / sspaces::kUnit;
        // Upper bound on vunit > posUnit
        size_t lo = 0, hi = extents_.size();
        while (lo < hi) {
            const size_t mid = lo + (hi - lo) / 2;
            if (extents_[mid].vunit <= posUnit) lo = mid + 1;
            else hi = mid;
        }
        if (lo == 0) return extents_.size();
        const uint64_t candVunit = extents_[lo - 1].vunit;
        const size_t first = groupFirst(candVunit);
        const TierGeom& tg = tiers_[extents_[first].tierIdx];
        const uint64_t slabStart = candVunit * sspaces::kUnit;
        if (pos >= slabStart && pos - slabStart < tg.groupBytes) return first;
        return extents_.size();
    }

    // First extent index of the group, or extents_.size() when absent.
    size_t groupFirst(uint64_t vunit) const {
        size_t lo = 0, hi = extents_.size();
        while (lo < hi) {
            const size_t mid = lo + (hi - lo) / 2;
            if (extents_[mid].vunit < vunit) lo = mid + 1;
            else hi = mid;
        }
        return lo;
    }

    // Read len bytes of one (vunit, column) extent piece. Copies are tried in
    // order and the first readable one wins, matching VirtualRaid RAID1
    // practice: a recovery tool must not refuse data just because a degraded
    // mirror fell out of sync.
    void readMirrorPiece(uint64_t vunit, uint32_t column, uint64_t extOff, uint8_t* dst, size_t len) const {
        const size_t first = groupFirst(vunit);
        bool got = false;
        for (size_t i = first; i < extents_.size() && extents_[i].vunit == vunit && !got; ++i) {
            const ExtentKey& e = extents_[i];
            if (e.column != column) continue;
            const MemberBinding& m = members_[e.member];
            if (!m.present) continue;
            const uint64_t phys = m.partStart + sspaces::kDataArea + e.dunit * sspaces::kUnit + extOff;
            got = readComplete(m.reader->readBytes(phys, static_cast<uint32_t>(len), dst), len);
        }
        if (!got)
            throw std::runtime_error("storage spaces: no readable copy of an extent piece");
    }

    // Read one column piece raw; false when no copy is readable.
    bool readColumnRaw(uint64_t vunit, uint32_t column, uint64_t extOff, uint8_t* dst, size_t len) const {
        const size_t first = groupFirst(vunit);
        for (size_t i = first; i < extents_.size() && extents_[i].vunit == vunit; ++i) {
            const ExtentKey& e = extents_[i];
            if (e.column != column) continue;
            const MemberBinding& m = members_[e.member];
            if (!m.present) continue;
            const uint64_t phys = m.partStart + sspaces::kDataArea + e.dunit * sspaces::kUnit + extOff;
            if (readComplete(m.reader->readBytes(phys, static_cast<uint32_t>(len), dst), len))
                return true;
        }
        return false;
    }

    // Load one parity row (or sub-group when parityGroups > 1), rebuild missing
    // pieces from P/Q (bit-sliced GF(16) for <=15 data cols, GF(256) for 16..32),
    // then copy len bytes of the wanted data piece.
    void readParity(const TierGeom& tg, uint64_t vunit, uint64_t rowNum, uint64_t pieceInRow, uint64_t in,
                    uint8_t* dst, size_t len) const {
        const size_t il = static_cast<size_t>(tg.space.interleave);
        const uint32_t n = tg.groupTotalCols;
        const uint32_t dataCols = tg.groupDataCols;
        const uint32_t pgIdx = static_cast<uint32_t>(pieceInRow / dataCols);
        const uint32_t localPiece = static_cast<uint32_t>(pieceInRow % dataCols);
        const uint32_t colBase = pgIdx * n;
        std::vector<uint8_t> row(static_cast<size_t>(n) * il);
        uint64_t missing = 0;
        unsigned nmiss = 0;
        for (uint32_t i = 0; i < n; ++i) {
            const uint32_t col = colBase + static_cast<uint32_t>((dataCols * rowNum + i) % n);
            if (!readColumnRaw(vunit, col, rowNum * tg.space.interleave,
                               row.data() + static_cast<size_t>(i) * il, il)) {
                missing |= (1ULL << i);
                ++nmiss;
            }
        }
        if (nmiss > tg.space.redundancy)
            throw std::runtime_error("storage spaces: too many pieces of a parity row missing");

        unsigned nd = 0;
        uint32_t a = 0, b = 0;
        for (uint32_t j = 0; j < dataCols; ++j) {
            if ((missing >> j) & 1) {
                if (nd++) b = j;
                else a = j;
            }
        }
        // When all data columns read cleanly (nd == 0), return the data directly:
        // uncleanly detached parity spaces often carry stale/dirty P or Q stripes
        // whose data columns are completely intact, and rejecting them would cause
        // DiskReader to zero-fill healthy files.
        if (nd == 0) {
            std::memcpy(dst, row.data() + static_cast<size_t>(localPiece) * il + in, len);
            return;
        }

        auto mulPiece = [&](uint8_t* outP, const uint8_t* inP, uint8_t c, bool add) {
            if (!tg.useGf256) {
                gf16MulPiece(outP, inP, c, il, add);
            } else if (add) {
                raid6_math::gfMulXorRegion(outP, inP, c, il);
            } else {
                raid6_math::gfMulRegion(outP, inP, c, il);
            }
        };
        auto invCoeff = [&](uint8_t c) -> uint8_t {
            return tg.useGf256 ? raid6_math::gfDiv(1, c) : gf16Inv(c);
        };

        const bool dual = tg.space.redundancy == 2;
        std::vector<uint8_t> pacc(il), qacc(il);
        std::memcpy(pacc.data(), row.data() + static_cast<size_t>(dataCols) * il, il);
        if (dual)
            std::memcpy(qacc.data(), row.data() + static_cast<size_t>(dataCols + 1) * il, il);
        const bool pGone = ((missing >> dataCols) & 1) != 0;
        const bool qGone = dual && (((missing >> (dataCols + 1)) & 1) != 0);
        if (pGone) std::memset(pacc.data(), 0, il);
        if (qGone) std::memset(qacc.data(), 0, il);
        for (uint32_t j = 0; j < dataCols; ++j) {
            if ((missing >> j) & 1) continue;
            const uint8_t* piece = row.data() + static_cast<size_t>(j) * il;
            raid6_math::xorRegion(pacc.data(), piece, il);
            if (dual) mulPiece(qacc.data(), piece, tg.coeffs[j], true);
        }
        auto zero = [](const uint8_t* p, size_t z) {
            for (size_t x = 0; x < z; ++x)
                if (p[x]) return false;
            return true;
        };
        if (nd == 1 && !pGone) {
            uint8_t* pieceA = row.data() + static_cast<size_t>(a) * il;
            std::memcpy(pieceA, pacc.data(), il);
            if (dual && !qGone) {
                mulPiece(qacc.data(), pieceA, tg.coeffs[a], true);
                if (!zero(qacc.data(), il))
                    throw std::runtime_error("storage spaces: rebuilt piece fails Q");
            }
        } else if (nd == 1 && pGone && dual && !qGone) {
            uint8_t* pieceA = row.data() + static_cast<size_t>(a) * il;
            mulPiece(pieceA, qacc.data(), invCoeff(tg.coeffs[a]), false);
        } else if (nd == 2 && dual && !pGone && !qGone) {
            uint8_t* pieceA = row.data() + static_cast<size_t>(a) * il;
            uint8_t* pieceB = row.data() + static_cast<size_t>(b) * il;
            std::vector<uint8_t> t1(il);
            mulPiece(t1.data(), pacc.data(), tg.coeffs[a], false);
            raid6_math::xorRegion(t1.data(), qacc.data(), il);
            mulPiece(pieceB, t1.data(), invCoeff(static_cast<uint8_t>(tg.coeffs[a] ^ tg.coeffs[b])), false);
            std::memcpy(pieceA, pacc.data(), il);
            raid6_math::xorRegion(pieceA, pieceB, il);
        } else {
            throw std::runtime_error("storage spaces: parity row cannot be rebuilt");
        }
        std::memcpy(dst, row.data() + static_cast<size_t>(localPiece) * il + in, len);
    }

    std::vector<MemberBinding> members_;
    std::vector<TierGeom> tiers_;
    std::vector<ExtentKey> extents_; // sorted by vunit, column, copy
    std::vector<sspaces::JournalOverlayEntry> journalOverlays_;
};

} // namespace

std::shared_ptr<VirtualVolume> assembleStorageSpaces(
    const std::vector<std::pair<std::shared_ptr<DiskReader>, uint64_t>>& membersIn,
    std::string& err) {
    if (membersIn.empty() || membersIn.size() > 64) {
        err = "a Storage Spaces set needs 1 to 64 members";
        return nullptr;
    }
    struct Probed {
        std::shared_ptr<DiskReader> reader;
        uint64_t partStart = 0;
        uint64_t partSize = 0;
        sspaces::DriveHeader hdr;
        sspaces::Database db;
        bool hasDb = false;
    };
    std::vector<Probed> probed;
    uint8_t poolGuid[16]{};
    bool havePool = false;
    for (const auto& member : membersIn) {
        Probed p;
        p.reader = member.first;
        uint64_t start = 0, size = 0;
        if (!sspaces::findPartition(*p.reader, start, size)) continue;
        uint8_t head[512];
        if (!readComplete(p.reader->readBytes(start, 512, head), 512)) continue;
        if (!sspaces::parseDriveHeader(head, sizeof(head), p.hdr)) continue;
        if (!havePool) {
            std::memcpy(poolGuid, p.hdr.poolGuid, 16);
            havePool = true;
        }
        if (std::memcmp(p.hdr.poolGuid, poolGuid, 16) != 0) continue; // another pool's member
        p.partStart = start;
        p.partSize = size;
        std::string dberr;
        p.hasDb = sspaces::readDatabase(*p.reader, start, size, poolGuid, p.db, dberr);
        probed.push_back(std::move(p));
    }
    if (probed.empty()) {
        err = "no member carries a Storage Spaces drive header of one pool";
        return nullptr;
    }
    // The highest-sequence database copy wins.
    const Probed* best = nullptr;
    for (const Probed& p : probed)
        if (p.hasDb && (!best || p.db.seq > best->db.seq)) best = &p;
    if (!best) {
        err = "no member holds a readable pool database";
        return nullptr;
    }
    sspaces::Pool pool;
    if (!sspaces::buildPool(best->db, pool, err)) return nullptr;

    // The user data space: kind 2 (prefer root virtual disk space; support tiered
    // SSD+HDD spaces by collecting extents from both the space and its child tiers).
    const sspaces::SpaceRec* space = nullptr;
    for (const sspaces::SpaceRec& s : pool.spaces) {
        if (s.kind != 2) continue;
        if (!space || (s.parentId == 0 && space->parentId != 0) ||
            ((s.parentId == 0) == (space->parentId == 0) && s.size > space->size)) {
            space = &s;
        }
    }
    if (!space) {
        err = "the pool has no user data space";
        return nullptr;
    }
    // Preserve root space at index 0 plus every child tier SpaceRec with its
    // own resiliency/columns/interleave (SSD Mirror + HDD Parity tiered spaces).
    std::vector<sspaces::SpaceRec> tierSpaces;
    tierSpaces.push_back(*space);
    for (const sspaces::SpaceRec& s : pool.spaces) {
        if (s.parentId == space->id && s.id != space->id) {
            tierSpaces.push_back(s);
        }
    }
    auto tierIndexForOwner = [&](uint64_t ownerId) -> size_t {
        for (size_t ti = 0; ti < tierSpaces.size(); ++ti) {
            if (tierSpaces[ti].id == ownerId) return ti;
        }
        return SIZE_MAX;
    };

    // Bind drive records to present members by drive GUID.
    std::vector<MemberBinding> bindings(pool.drives.size());
    for (size_t i = 0; i < pool.drives.size(); ++i) {
        bindings[i].driveRecId = pool.drives[i].id;
        std::memcpy(bindings[i].driveGuid, pool.drives[i].guid, 16);
        for (const Probed& p : probed) {
            if (std::memcmp(p.hdr.driveGuid, pool.drives[i].guid, 16) == 0) {
                bindings[i].reader = p.reader;
                bindings[i].partStart = p.partStart;
                bindings[i].partSize = p.partSize;
                bindings[i].present = true;
                break;
            }
        }
    }
    auto driveIndexOf = [&](uint64_t driveId) -> size_t {
        for (size_t i = 0; i < pool.drives.size(); ++i)
            if (pool.drives[i].id == driveId) return i;
        return SIZE_MAX;
    };

    // Collect extents for the root space and all child tiers, validating each
    // extent against its OWN tier SpaceRec geometry.
    std::vector<ExtentKey> extents;
    for (const sspaces::ExtentRec& e : pool.extents) {
        const size_t ti = tierIndexForOwner(e.ownerId);
        if (ti == SIZE_MAX) continue;
        const sspaces::SpaceRec& ownerSp = tierSpaces[ti];
        if (e.column >= ownerSp.columns) {
            err = "extent column outside its space";
            return nullptr;
        }
        const size_t di = driveIndexOf(e.driveId);
        if (di == SIZE_MAX) {
            err = "extent on an unknown drive";
            return nullptr;
        }
        ExtentKey k;
        k.vunit = e.vunit;
        k.column = e.column;
        k.copy = e.copy;
        k.member = di;
        k.dunit = e.dunit;
        k.tierIdx = ti;
        extents.push_back(k);
    }
    std::sort(extents.begin(), extents.end(), [](const ExtentKey& a, const ExtentKey& b) {
        if (a.vunit != b.vunit) return a.vunit < b.vunit;
        if (a.column != b.column) return a.column < b.column;
        return a.copy < b.copy;
    });
    if (extents.empty()) {
        err = "the space has no extents";
        return nullptr;
    }
    // Validate each tier's geometry and extent bounds against its own tier space.
    for (size_t ti = 0; ti < tierSpaces.size(); ++ti) {
        const auto& sp = tierSpaces[ti];
        const uint32_t pg = (sp.resiliency == sspaces::Resiliency::Parity && sp.parityGroups >= 1) ? sp.parityGroups : 1u;
        const uint32_t colsPerGroup = sp.columns / pg;
        const uint32_t groupDc = sp.resiliency == sspaces::Resiliency::Parity
                                     ? (colsPerGroup - sp.redundancy)
                                     : colsPerGroup;
        if (sp.resiliency == sspaces::Resiliency::Parity && sp.redundancy == 2 && groupDc > 32) {
            err = "dual parity with more than 32 data columns per group unsupported";
            return nullptr;
        }
    }
    for (const ExtentKey& k : extents) {
        const auto& sp = tierSpaces[k.tierIdx];
        const uint32_t pg = (sp.resiliency == sspaces::Resiliency::Parity && sp.parityGroups >= 1) ? sp.parityGroups : 1u;
        const uint32_t dc = sp.resiliency == sspaces::Resiliency::Parity
                                ? (sp.columns - sp.redundancy * pg)
                                : sp.columns;
        const uint64_t gBytes = static_cast<uint64_t>(dc) * sp.colExtent;
        const uint64_t gUnits = gBytes / sspaces::kUnit;
        if ((gUnits > 0 && (k.vunit % gUnits != 0)) || k.vunit * sspaces::kUnit >= space->size) {
            err = "extent group outside its space";
            return nullptr;
        }
    }
    // Collect any committed dirty-parity journal records from journal spaces (kind 3/4)
    // so uncleanly detached parity spaces replay exact latest dirty stripes.
    std::vector<sspaces::JournalOverlayEntry> journalOverlays;
    std::vector<uint64_t> journalSpaceIds;
    for (const sspaces::SpaceRec& s : pool.spaces) {
        if (s.kind == 3 || s.kind == 4) journalSpaceIds.push_back(s.id);
    }
    if (!journalSpaceIds.empty()) {
        std::vector<uint8_t> jbuf(std::min<size_t>(1024u * 1024u, static_cast<size_t>(sspaces::kUnit)));
        for (const sspaces::ExtentRec& e : pool.extents) {
            if (std::find(journalSpaceIds.begin(), journalSpaceIds.end(), e.ownerId) == journalSpaceIds.end()) continue;
            const size_t di = driveIndexOf(e.driveId);
            if (di == SIZE_MAX || !bindings[di].present || !bindings[di].reader) continue;
            const uint64_t phys = bindings[di].partStart + sspaces::kDataArea + e.dunit * sspaces::kUnit;
            if (readComplete(bindings[di].reader->readBytes(phys, static_cast<uint32_t>(jbuf.size()), jbuf.data()), jbuf.size())) {
                sspaces::parseParityJournalRecords(jbuf.data(), jbuf.size(), journalOverlays);
            }
        }
    }
    return std::make_shared<StorageSpacesVolume>(std::move(bindings), std::move(tierSpaces),
                                                 std::move(extents), std::move(journalOverlays));
}

std::shared_ptr<VirtualVolume> assembleStorageSpacesFromEvidencePaths(
    const std::vector<std::string>& paths, std::string& err) {
    if (paths.empty() || paths.size() > 64) {
        err = "a Storage Spaces set needs 1 to 64 member images";
        return nullptr;
    }
    std::vector<std::pair<std::shared_ptr<DiskReader>, uint64_t>> members;
    for (const std::string& path : paths) {
        if (path.size() > 4096 || !isEvidenceImagePath(path)) {
            err = "Storage Spaces members must be local image files: " + path;
            return nullptr;
        }
        auto reader = std::make_shared<DiskReader>();
        std::string openErr;
        if (!reader->attachEvidenceImage(path, &openErr)) {
            err = "cannot open Storage Spaces member: " + path;
            return nullptr;
        }
        members.push_back({std::move(reader), 0});
    }
    return assembleStorageSpaces(members, err);
}

} // namespace byteback
