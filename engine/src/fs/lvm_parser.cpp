#include "fs/lvm_parser.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>

#include "byteback_io.h"
#include "fs/partition_scanner.h"
#include "fs/virtual_raid.h"
#include "io/volume_mapper_win.h"

namespace byteback {
namespace {

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t readLe64(const uint8_t* p) {
    return static_cast<uint64_t>(readLe32(p)) | (static_cast<uint64_t>(readLe32(p + 4)) << 32);
}

uint32_t lvmCrc(const uint8_t* p, size_t n) {
    struct CrcTable {
        uint32_t tab[256];
        CrcTable() {
            for (uint32_t i = 0; i < 256; ++i) {
                uint32_t c = i;
                for (int k = 0; k < 8; ++k)
                    c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
                tab[i] = c;
            }
        }
    };
    static const CrcTable kTable;
    uint32_t crc = 0xF597A6CFu;
    for (size_t i = 0; i < n; ++i)
        crc = kTable.tab[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
    return crc;
}

bool parseQuotedAfter(const std::string& s, const char* key, std::string& out) {
    const size_t k = s.find(key);
    if (k == std::string::npos) return false;
    size_t p = k + std::strlen(key);
    while (p < s.size() && (s[p] == ' ' || s[p] == '\t')) ++p;
    if (p >= s.size() || s[p] != '"') return false;
    const size_t q = s.find('"', p + 1);
    if (q == std::string::npos || q - p > 33) return false;
    out.assign(s, p + 1, q - p - 1);
    return !out.empty();
}

bool parseU64After(const std::string& s, const char* key, uint64_t& out) {
    const size_t k = s.find(key);
    if (k == std::string::npos) return false;
    size_t p = k + std::strlen(key);
    while (p < s.size() && (s[p] == ' ' || s[p] == '\t')) ++p;
    if (p >= s.size() || !std::isdigit(static_cast<unsigned char>(s[p]))) return false;
    uint64_t v = 0;
    while (p < s.size() && std::isdigit(static_cast<unsigned char>(s[p]))) {
        v = v * 10 + static_cast<uint64_t>(s[p] - '0');
        ++p;
    }
    out = v;
    return true;
}

std::string parseIdentBefore(const std::string& s, size_t brace) {
    size_t i = brace;
    while (i > 0 && std::isspace(static_cast<unsigned char>(s[i - 1]))) --i;
    const size_t e = i;
    while (i > 0 && (std::isalnum(static_cast<unsigned char>(s[i - 1])) || s[i - 1] == '_' ||
                     s[i - 1] == '.' || s[i - 1] == '+' || s[i - 1] == '-'))
        --i;
    if (e <= i || e - i >= 128) return {};
    return s.substr(i, e - i);
}

bool parseLvmUuid(const std::string& s, size_t begin, size_t end, uint8_t out[32]) {
    size_t used = 0;
    for (size_t i = begin; i < end; ++i) {
        if (s[i] == '-') continue; // metadata prints the 32 label bytes in dashed groups
        if (used >= 32) return false;
        out[used++] = static_cast<uint8_t>(s[i]);
    }
    return used == 32;
}

bool parsePvIds(const std::string& s, std::vector<Lvm2StripeCol>& pvs) {
    pvs.clear();
    const size_t phys = s.find("physical_volumes");
    if (phys == std::string::npos) return false;
    const size_t logi = s.find("logical_volumes");
    const size_t end = logi == std::string::npos ? s.size() : logi;
    size_t p = phys;
    while (p < end) {
        const size_t idp = s.find("id = \"", p);
        if (idp == std::string::npos || idp >= end) break;
        const size_t value = idp + 6;
        const size_t quote = s.find('"', value);
        if (quote == std::string::npos || quote >= end) break;
        size_t brace = s.rfind('{', idp);
        if (brace == std::string::npos || brace < phys) {
            p = quote + 1;
            continue;
        }
        Lvm2StripeCol col;
        col.pvName = parseIdentBefore(s, brace);
        if (col.pvName.empty() || !parseLvmUuid(s, value, quote, col.pvUuid)) {
            p = quote + 1;
            continue;
        }
        pvs.push_back(std::move(col));
        p = quote + 1;
    }
    return !pvs.empty();
}

bool parseStripeCols(const std::string& s, const char* listKey, std::vector<Lvm2StripeCol>& cols) {
    cols.clear();
    const size_t a = s.find(listKey);
    if (a == std::string::npos) return false;
    const size_t b = s.find(']', a);
    if (b == std::string::npos) return false;
    size_t p = a;
    while (p < b) {
        const size_t q = s.find('"', p);
        if (q == std::string::npos || q >= b) break;
        const size_t r = s.find('"', q + 1);
        if (r == std::string::npos || r >= b) return false;
        Lvm2StripeCol col;
        col.pvName.assign(s, q + 1, r - q - 1);
        size_t n = r + 1;
        while (n < b && (s[n] == ',' || std::isspace(static_cast<unsigned char>(s[n])))) ++n;
        if (n >= b || !std::isdigit(static_cast<unsigned char>(s[n]))) return false;
        uint64_t pe = 0;
        while (n < b && std::isdigit(static_cast<unsigned char>(s[n]))) {
            pe = pe * 10 + static_cast<uint64_t>(s[n] - '0');
            ++n;
        }
        col.startPe = pe;
        cols.push_back(std::move(col));
        p = n;
    }
    return !cols.empty();
}

const Lvm2StripeCol* findPvByName(const std::vector<Lvm2StripeCol>& pvs, const std::string& name) {
    for (const auto& p : pvs)
        if (p.pvName == name) return &p;
    return nullptr;
}

bool lvmIdentChar(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '.' || c == '+' || c == '-';
}

size_t matchingBrace(const std::string& s, size_t open) {
    if (open >= s.size() || s[open] != '{') return std::string::npos;
    size_t depth = 0;
    bool quoted = false;
    for (size_t i = open; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '"') quoted = !quoted;
        if (quoted) continue;
        if (c == '{') {
            ++depth;
        } else if (c == '}') {
            --depth;
            if (depth == 0) return i;
        }
    }
    return std::string::npos;
}

bool nextChildBlock(const std::string& s, size_t parentClose, size_t& cursor,
                    std::string& name, size_t& open, size_t& close) {
    bool quoted = false;
    while (cursor < parentClose) {
        const char c = s[cursor];
        if (c == '"') quoted = !quoted;
        if (quoted || !lvmIdentChar(c)) {
            ++cursor;
            continue;
        }
        const size_t begin = cursor;
        while (cursor < parentClose && lvmIdentChar(s[cursor])) ++cursor;
        size_t q = cursor;
        while (q < parentClose && std::isspace(static_cast<unsigned char>(s[q]))) ++q;
        if (q >= parentClose || s[q] != '{') continue;
        const size_t end = matchingBrace(s, q);
        if (end == std::string::npos || end > parentClose) return false;
        name = s.substr(begin, cursor - begin);
        open = q;
        close = end;
        cursor = end + 1;
        return true;
    }
    return false;
}

bool findNamedBlock(const std::string& s, const char* name, size_t& open, size_t& close) {
    const size_t nameLen = std::strlen(name);
    size_t pos = 0;
    while ((pos = s.find(name, pos)) != std::string::npos) {
        const bool leftIdent = pos > 0 && lvmIdentChar(s[pos - 1]);
        size_t q = pos + nameLen;
        const bool rightIdent = q < s.size() && lvmIdentChar(s[q]);
        while (q < s.size() && std::isspace(static_cast<unsigned char>(s[q]))) ++q;
        if (!leftIdent && !rightIdent && q < s.size() && s[q] == '{') {
            const size_t end = matchingBrace(s, q);
            if (end == std::string::npos) return false;
            open = q;
            close = end;
            return true;
        }
        pos += nameLen;
    }
    return false;
}

bool parseU64At(const std::string& s, size_t pos, uint64_t& out) {
    while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t')) ++pos;
    if (pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[pos]))) return false;
    uint64_t value = 0;
    while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
        const uint64_t digit = static_cast<uint64_t>(s[pos] - '0');
        if (value > (UINT64_MAX - digit) / 10) return false;
        value = value * 10 + digit;
        ++pos;
    }
    out = value;
    return true;
}

bool hasMultiSegmentLv(const std::string& s) {
    const char* key = "segment_count =";
    size_t pos = 0;
    while ((pos = s.find(key, pos)) != std::string::npos) {
        uint64_t count = 0;
        if (parseU64At(s, pos + std::strlen(key), count) && count > 1) return true;
        ++pos;
    }
    return false;
}

bool parseLinearSegment(const std::string& seg, Lvm2LinearSegment& out) {
    out = Lvm2LinearSegment{};
    std::string type;
    if (!parseQuotedAfter(seg, "type =", type)) return false;
    uint64_t stripeCount = 1;
    if (type == "striped") {
        if (!parseU64After(seg, "stripe_count =", stripeCount)) return false;
    } else if (type == "linear") {
        if (seg.find("stripe_count =") != std::string::npos &&
            !parseU64After(seg, "stripe_count =", stripeCount))
            return false;
    } else {
        return false;
    }
    if (stripeCount != 1) return false;
    if (!parseU64After(seg, "start_extent =", out.startExtent)) return false;
    if (!parseU64After(seg, "extent_count =", out.extentCount) || out.extentCount == 0) return false;
    std::vector<Lvm2StripeCol> cols;
    if (!parseStripeCols(seg, "stripes = [", cols) || cols.size() != 1) return false;
    out.stripe = std::move(cols.front());
    return true;
}

bool parseMultiSegmentLinearLvs(const std::string& s, uint64_t extentSec,
                                std::vector<Lvm2LinearLv>& out) {
    out.clear();
    size_t logicalOpen = 0, logicalClose = 0;
    if (!findNamedBlock(s, "logical_volumes", logicalOpen, logicalClose)) return false;
    std::vector<Lvm2StripeCol> pvs;
    if (!parsePvIds(s, pvs)) return false;

    size_t lvCursor = logicalOpen + 1;
    std::string lvName;
    size_t lvOpen = 0, lvClose = 0;
    while (nextChildBlock(s, logicalClose, lvCursor, lvName, lvOpen, lvClose)) {
        std::vector<Lvm2LinearSegment> segments;
        bool valid = true;
        size_t segCursor = lvOpen + 1;
        std::string segName;
        size_t segOpen = 0, segClose = 0;
        while (nextChildBlock(s, lvClose, segCursor, segName, segOpen, segClose)) {
            if (segName.compare(0, 7, "segment") != 0) continue;
            Lvm2LinearSegment seg;
            const std::string body = s.substr(segOpen + 1, segClose - segOpen - 1);
            if (!parseLinearSegment(body, seg)) {
                valid = false;
                break;
            }
            const Lvm2StripeCol* meta = findPvByName(pvs, seg.stripe.pvName);
            if (!meta) {
                valid = false;
                break;
            }
            std::memcpy(seg.stripe.pvUuid, meta->pvUuid, 32);
            segments.push_back(std::move(seg));
        }
        if (!valid || segments.empty()) continue;
        std::sort(segments.begin(), segments.end(), [](const Lvm2LinearSegment& a,
                                                        const Lvm2LinearSegment& b) {
            return a.startExtent < b.startExtent;
        });
        uint64_t expected = 0;
        uint64_t totalExtents = 0;
        for (const auto& seg : segments) {
            if (seg.startExtent != expected || totalExtents > UINT64_MAX - seg.extentCount) {
                valid = false;
                break;
            }
            expected += seg.extentCount;
            totalExtents += seg.extentCount;
        }
        if (!valid || extentSec > UINT64_MAX / 512 ||
            totalExtents > UINT64_MAX / (extentSec * 512))
            continue;

        Lvm2LinearLv lv;
        lv.name = std::move(lvName);
        lv.stripeCount = 1;
        lv.extentSizeSectors = extentSec;
        lv.sizeBytes = totalExtents * extentSec * 512;
        if (lv.sizeBytes < 512) continue;
        lv.linearSegments = std::move(segments);
        out.push_back(std::move(lv));
    }
    return !out.empty();
}

} // namespace

bool parseLvm2PvLabel(const uint8_t* sector, size_t n, uint64_t expectedSector, Lvm2Pv& out) {
    out = Lvm2Pv{};
    if (!sector || n < 512) return false;
    if (std::memcmp(sector, "LABELONE", 8) != 0) return false;
    if (std::memcmp(sector + 24, "LVM2 001", 8) != 0) return false;
    if (readLe64(sector + 8) != expectedSector) return false;
    const uint32_t hdrOff = readLe32(sector + 20);
    if (hdrOff < 32 || hdrOff > 128 || hdrOff + 56 > 512) return false;
    if (lvmCrc(sector + 20, 492) != readLe32(sector + 16)) return false;

    const uint8_t* pv = sector + hdrOff;
    size_t off = 40; // uuid[32] + device_size[8]
    uint64_t peOff = 0, peSize = 0;
    bool sawData = false;
    while (hdrOff + off + 16 <= 512) {
        const uint64_t a = readLe64(pv + off);
        const uint64_t b = readLe64(pv + off + 8);
        off += 16;
        if (a == 0 && b == 0) break;
        if (!sawData) {
            peOff = a;
            peSize = b;
            sawData = true;
        }
    }
    uint64_t metaOff = 0, metaSize = 0;
    bool sawMeta = false;
    while (hdrOff + off + 16 <= 512) {
        const uint64_t a = readLe64(pv + off);
        const uint64_t b = readLe64(pv + off + 8);
        off += 16;
        if (a == 0 && b == 0) break;
        if (!sawMeta) {
            metaOff = a;
            metaSize = b;
            sawMeta = true;
        }
    }
    if (!sawData || !sawMeta || peOff == 0 || metaOff == 0 || metaSize == 0 || metaSize > 1024 * 1024)
        return false;
    (void)peSize;
    std::memcpy(out.uuid, sector + hdrOff, 32);
    out.labelSector = expectedSector;
    out.peStartBytes = peOff;
    out.metaOffsetBytes = metaOff;
    out.metaSizeBytes = metaSize;
    return true;
}

bool readLvm2Pv(DiskReader& reader, uint64_t pvOffsetBytes, Lvm2Pv& out) {
    out = Lvm2Pv{};
    uint8_t buf[2048];
    const ReadResult res = reader.readSectors(pvOffsetBytes, 2048, buf);
    if (!res.success || res.bytesRead < 2048) return false;
    for (uint64_t i = 0; i < 4; ++i) {
        if (parseLvm2PvLabel(buf + i * 512, 512, i, out)) return true;
    }
    return false;
}

bool parseLvm2LinearLvs(const char* text, size_t n, const Lvm2Pv& pv, std::vector<Lvm2LinearLv>& out) {
    out.clear();
    if (!text || n == 0 || pv.peStartBytes == 0) return false;
    const std::string s(text, n);
    if (s.find("contents = \"Text Format Volume Group\"") == std::string::npos) return false;
    uint64_t extentSec = 0, stripe = 0, startExt = 0, extCount = 0;
    if (!parseU64After(s, "extent_size =", extentSec) || extentSec == 0 || extentSec > 65536)
        return false;
    if (hasMultiSegmentLv(s)) return parseMultiSegmentLinearLvs(s, extentSec, out);
    const bool isRaidSeg = s.find("type = \"raid\"") != std::string::npos;
    const bool isMirror = s.find("type = \"mirror\"") != std::string::npos;
    const bool isStriped = s.find("type = \"striped\"") != std::string::npos;
    std::string raidType;
    if (isRaidSeg) {
        if (!parseQuotedAfter(s, "raid_type =", raidType)) return false;
        if (raidType == "raid1") {
            if (!parseU64After(s, "raid_disks =", stripe) || stripe < 2 || stripe > 8) return false;
        } else if (raidType == "raid0") {
            if (!parseU64After(s, "raid_disks =", stripe) || stripe < 2 || stripe > 8) return false;
        } else if (raidType == "raid5" || raidType == "raid5_ls" || raidType == "raid5_la" ||
                   raidType == "raid5_ra" || raidType == "raid5_rs") {
            if (!parseU64After(s, "raid_disks =", stripe) || stripe < 3 || stripe > 8) return false;
        } else if (raidType == "raid6" || raidType == "raid6_zr" || raidType == "raid6_nr" ||
                   raidType == "raid6_nc") {
            if (!parseU64After(s, "raid_disks =", stripe) || stripe < 4 || stripe > 8) return false;
        } else if (raidType == "raid10" || raidType == "raid10_near") {
            if (!parseU64After(s, "raid_disks =", stripe) || stripe < 4 || stripe > 8 ||
                (stripe % 2) != 0)
                return false;
        } else {
            return false;
        }
    } else if (isMirror) {
        if (!parseU64After(s, "mirror_count =", stripe) || stripe < 2 || stripe > 8) return false;
    } else if (isStriped) {
        if (!parseU64After(s, "stripe_count =", stripe) || stripe == 0 || stripe > 8) return false;
    } else {
        return false;
    }
    const bool asMirror = isMirror || raidType == "raid1";
    const bool asRaid5 = raidType == "raid5" || raidType == "raid5_ls" || raidType == "raid5_la" ||
                         raidType == "raid5_ra" || raidType == "raid5_rs";
    const bool asRaid6 = raidType == "raid6" || raidType == "raid6_zr" || raidType == "raid6_nr" ||
                         raidType == "raid6_nc";
    const bool asRaid10 = raidType == "raid10" || raidType == "raid10_near";
    if (!parseU64After(s, "start_extent =", startExt)) return false;
    if (!parseU64After(s, "extent_count =", extCount) || extCount == 0) return false;

    std::string name = "lv";
    const size_t lvKey = s.find("logical_volumes");
    if (lvKey != std::string::npos) {
        size_t brace = s.find('{', lvKey);
        if (brace != std::string::npos) {
            name = parseIdentBefore(s, s.find('{', brace + 1) == std::string::npos
                                           ? brace
                                           : /* inner lv name */ brace);
            size_t inner = brace + 1;
            while (inner < s.size() && std::isspace(static_cast<unsigned char>(s[inner]))) ++inner;
            size_t e = inner;
            while (e < s.size() && (std::isalnum(static_cast<unsigned char>(s[e])) || s[e] == '_' ||
                                    s[e] == '.' || s[e] == '+' || s[e] == '-'))
                ++e;
            if (e > inner && e - inner < 128) name.assign(s, inner, e - inner);
        }
    }

    Lvm2LinearLv lv;
    lv.name = std::move(name);
    lv.stripeCount = static_cast<uint32_t>(stripe);
    lv.mirror = asMirror;
    lv.raid5 = asRaid5;
    lv.raid6 = asRaid6;
    lv.raid10 = asRaid10;
    if (raidType == "raid5_la")
        lv.raid5Algorithm = raid_layout::Raid5Algorithm::LeftAsymmetric;
    else if (raidType == "raid5_ra")
        lv.raid5Algorithm = raid_layout::Raid5Algorithm::RightAsymmetric;
    else if (raidType == "raid5_rs")
        lv.raid5Algorithm = raid_layout::Raid5Algorithm::RightSymmetric;
    else if (asRaid5)
        lv.raid5Algorithm = raid_layout::Raid5Algorithm::LeftSymmetric;
    lv.extentSizeSectors = extentSec;
    if (extentSec > (UINT64_MAX / 512) || extCount > (UINT64_MAX / (extentSec * 512))) return false;
    lv.sizeBytes = extCount * extentSec * 512;
    if (lv.sizeBytes < 512) return false;

    if (!asMirror && stripe == 1) {
        // In LVM2 text metadata, start_extent is logical within the LV;
        // the physical starting PE on the PV lives in `stripes = [ "pv0", <pe> ]`.
        uint64_t physStartPe = startExt;
        std::vector<Lvm2StripeCol> linCols;
        if (parseStripeCols(s, "stripes = [", linCols) && !linCols.empty()) {
            physStartPe = linCols[0].startPe;
            std::vector<Lvm2StripeCol> pvIds;
            if (linCols.size() == 1 && parsePvIds(s, pvIds)) {
                if (const Lvm2StripeCol* meta = findPvByName(pvIds, linCols[0].pvName)) {
                    Lvm2LinearSegment seg;
                    seg.startExtent = startExt;
                    seg.extentCount = extCount;
                    seg.stripe = linCols[0];
                    std::memcpy(seg.stripe.pvUuid, meta->pvUuid, 32);
                    lv.linearSegments.push_back(std::move(seg));
                }
            }
        }
        if (physStartPe > (UINT64_MAX / (extentSec * 512)) ||
            pv.peStartBytes > UINT64_MAX - physStartPe * extentSec * 512)
            return false;
        lv.dataStartBytes = pv.peStartBytes + physStartPe * extentSec * 512;
        if (lv.dataStartBytes < 512) return false;
        out.push_back(std::move(lv));
        return true;
    }

    uint64_t stripeSec = 0;
    if (!asMirror) {
        if (!parseU64After(s, "stripe_size =", stripeSec) || stripeSec == 0 || stripeSec > 2048)
            return false;
    }
    std::vector<Lvm2StripeCol> pvs;
    std::vector<Lvm2StripeCol> cols;
    const char* listKey = (isMirror && !isRaidSeg) ? "mirrors = [" : "stripes = [";
    if (!parsePvIds(s, pvs) || !parseStripeCols(s, listKey, cols) || cols.size() != stripe) return false;
    for (auto& col : cols) {
        const Lvm2StripeCol* meta = findPvByName(pvs, col.pvName);
        if (!meta) return false;
        std::memcpy(col.pvUuid, meta->pvUuid, 32);
    }
    lv.stripeSizeSectors = stripeSec;
    lv.stripes = std::move(cols);
    out.push_back(std::move(lv));
    return true;
}

bool listLvm2LinearLvs(DiskReader& reader, uint64_t pvOffsetBytes, std::vector<Lvm2LinearLv>& out) {
    out.clear();
    Lvm2Pv pv;
    if (!readLvm2Pv(reader, pvOffsetBytes, pv)) return false;
    if (pv.metaSizeBytes < 32 || pv.metaSizeBytes > 1024 * 1024) return false;
    std::vector<uint8_t> meta(static_cast<size_t>(pv.metaSizeBytes), 0);
    const ReadResult res =
        reader.readBytes(pvOffsetBytes + pv.metaOffsetBytes, static_cast<uint32_t>(pv.metaSizeBytes),
                         meta.data());
    if (!res.success || res.bytesRead < 32) return false;
    const size_t n = static_cast<size_t>(res.bytesRead);
    // Real LVM2 MDA header (" LVM2 x[5A%r0N*>" at offset 4..19): read the active
    // raw_locns[0] (offset @40, size @48, flags @60) and unwrap ring-buffer wrap.
    static const char kMdaMagic[16] = {' ', 'L', 'V', 'M', '2', ' ', 'x', '[',
                                       '5', 'A', '%', 'r', '0', 'N', '*', '>'};
    if (n >= 512 && std::memcmp(meta.data() + 4, kMdaMagic, 16) == 0) {
        auto rd64 = [&](size_t off) -> uint64_t {
            uint64_t v = 0;
            for (int i = 7; i >= 0; --i) v = (v << 8) | meta[off + static_cast<size_t>(i)];
            return v;
        };
        const uint64_t mdaSize = std::min<uint64_t>(rd64(32), static_cast<uint64_t>(n));
        const uint64_t locOff = rd64(40);
        const uint64_t locSize = rd64(48);
        if (mdaSize > 512 && locOff >= 512 && locOff < mdaSize &&
            locSize >= 32 && locSize <= mdaSize - 512) {
            std::string active;
            active.resize(static_cast<size_t>(locSize));
            const uint64_t firstPart = std::min<uint64_t>(locSize, mdaSize - locOff);
            std::memcpy(active.data(), meta.data() + locOff, static_cast<size_t>(firstPart));
            if (firstPart < locSize) {
                std::memcpy(active.data() + firstPart, meta.data() + 512,
                            static_cast<size_t>(locSize - firstPart));
            }
            if (parseLvm2LinearLvs(active.data(), active.size(), pv, out)) return true;
        }
    }
    // Fallback for fixtures without an MDA header: take the latest commit in buffer.
    const char* key = "contents = \"Text Format Volume Group\"";
    const size_t keyLen = std::strlen(key);
    size_t hit = static_cast<size_t>(-1);
    if (n >= keyLen) {
        for (size_t i = 0; i + keyLen <= n; ++i) {
            if (std::memcmp(meta.data() + i, key, keyLen) == 0) {
                hit = i;
            }
        }
    }
    if (hit == static_cast<size_t>(-1)) return false;
    return parseLvm2LinearLvs(reinterpret_cast<const char*>(meta.data() + hit), n - hit, pv, out);
}

namespace {

template <typename Source, typename MakeMember>
std::shared_ptr<VirtualRaid> assembleLvmLinearLvImpl(const std::vector<Source>& pvs,
                                                     const Lvm2LinearLv& lv,
                                                     MakeMember makeMember) {
    if (lv.linearSegments.empty() || lv.extentSizeSectors == 0 ||
        lv.extentSizeSectors > UINT64_MAX / 512)
        return nullptr;
    const uint64_t extentBytes = lv.extentSizeSectors * 512;
    std::vector<Lvm2LinearSegment> segments = lv.linearSegments;
    std::sort(segments.begin(), segments.end(), [](const Lvm2LinearSegment& a,
                                                    const Lvm2LinearSegment& b) {
        return a.startExtent < b.startExtent;
    });
    uint64_t expectedExtent = 0;
    for (const auto& seg : segments) {
        if (seg.startExtent != expectedExtent || seg.extentCount == 0 ||
            seg.extentCount > UINT64_MAX / extentBytes ||
            expectedExtent > UINT64_MAX - seg.extentCount)
            return nullptr;
        expectedExtent += seg.extentCount;
    }

    std::vector<std::shared_ptr<DiskReader>> members;
    std::vector<uint64_t> offs;
    std::vector<uint64_t> lens;
    members.reserve(segments.size());
    offs.reserve(segments.size());
    lens.reserve(segments.size());
    for (const auto& seg : segments) {
        bool hit = false;
        for (const auto& src : pvs) {
            if (!src.disk || !src.disk->isOpen()) continue;
            Lvm2Pv pv;
            if (!readLvm2Pv(*src.disk, src.offsetBytes, pv)) continue;
            if (std::memcmp(pv.uuid, seg.stripe.pvUuid, 32) != 0) continue;
            if (seg.stripe.startPe > UINT64_MAX / extentBytes) return nullptr;
            const uint64_t peOff = seg.stripe.startPe * extentBytes;
            if (src.offsetBytes > UINT64_MAX - pv.peStartBytes ||
                src.offsetBytes + pv.peStartBytes > UINT64_MAX - peOff)
                return nullptr;
            const uint64_t off = src.offsetBytes + pv.peStartBytes + peOff;
            const uint64_t len = seg.extentCount * extentBytes;
            if (off > UINT64_MAX - len) return nullptr;
            const uint64_t diskSize = src.disk->getDiskSize();
            if (off > diskSize || len > diskSize - off) return nullptr;
            auto member = makeMember(src.disk);
            if (!member) return nullptr;
            members.push_back(std::move(member));
            offs.push_back(off);
            lens.push_back(len);
            hit = true;
            break;
        }
        if (!hit) return nullptr;
    }
    try {
        return std::make_shared<VirtualRaid>(RaidLevel::JBOD, std::move(members), 0, 0,
                                             raid_layout::Raid5Algorithm::LeftAsymmetric,
                                             std::move(offs), std::move(lens));
    } catch (...) {
        return nullptr;
    }
}

} // namespace

std::shared_ptr<VirtualRaid> assembleLvmLinearLv(const std::vector<Lvm2PvDevice>& pvs,
                                                 const Lvm2LinearLv& lv) {
    return assembleLvmLinearLvImpl(pvs, lv, [](const std::shared_ptr<DiskReader>& disk) {
        return disk;
    });
}

static std::shared_ptr<VirtualRaid> assembleLvmLinearLvCloned(const std::vector<Lvm2PvExtent>& pvs,
                                                              const Lvm2LinearLv& lv) {
    return assembleLvmLinearLvImpl(pvs, lv, [](DiskReader* disk) -> std::shared_ptr<DiskReader> {
        if (!disk) return nullptr;
        auto cloned = disk->clone();
        if (!cloned) return nullptr;
        return std::shared_ptr<DiskReader>(std::move(cloned));
    });
}

std::shared_ptr<VirtualRaid> assembleLvmStripedLv(const std::vector<Lvm2PvExtent>& pvs, const Lvm2LinearLv& lv) {
    if (lv.stripeCount < 2 || lv.stripeCount > 8) return nullptr;
    if (lv.stripes.size() != lv.stripeCount || lv.extentSizeSectors == 0) return nullptr;
    if (lv.raid5 && lv.stripeCount < 3) return nullptr;
    if (lv.raid6 && lv.stripeCount < 4) return nullptr;
    if (lv.raid10 && (lv.stripeCount < 4 || (lv.stripeCount % 2) != 0)) return nullptr;
    if (!lv.mirror && lv.stripeSizeSectors == 0) return nullptr;
    const size_t stripeBytes = lv.mirror ? 0 : static_cast<size_t>(lv.stripeSizeSectors) * 512u;
    if (!lv.mirror && stripeBytes == 0) return nullptr;
    std::vector<std::shared_ptr<DiskReader>> members;
    std::vector<uint64_t> offs;
    members.reserve(lv.stripes.size());
    offs.reserve(lv.stripes.size());
    for (const auto& col : lv.stripes) {
        bool hit = false;
        for (const auto& src : pvs) {
            if (!src.disk) continue;
            Lvm2Pv p;
            if (!readLvm2Pv(*src.disk, src.offsetBytes, p)) continue;
            if (std::memcmp(p.uuid, col.pvUuid, 32) != 0) continue;
            auto cloned = src.disk->clone();
            if (!cloned) return nullptr;
            if (lv.extentSizeSectors > (UINT64_MAX / 512) ||
                col.startPe > (UINT64_MAX / (lv.extentSizeSectors * 512)))
                return nullptr;
            const uint64_t peOff = col.startPe * lv.extentSizeSectors * 512;
            if (src.offsetBytes > UINT64_MAX - p.peStartBytes ||
                src.offsetBytes + p.peStartBytes > UINT64_MAX - peOff)
                return nullptr;
            members.push_back(std::shared_ptr<DiskReader>(std::move(cloned)));
            offs.push_back(src.offsetBytes + p.peStartBytes + peOff);
            hit = true;
            break;
        }
        if (!hit) return nullptr;
    }
    try {
        RaidLevel level = RaidLevel::RAID0;
        if (lv.raid6)
            level = RaidLevel::RAID6;
        else if (lv.raid10)
            level = RaidLevel::RAID10;
        else if (lv.raid5)
            level = RaidLevel::RAID5;
        else if (lv.mirror)
            level = RaidLevel::RAID1;
        return std::make_shared<VirtualRaid>(level, std::move(members), stripeBytes, 0,
                                             lv.raid5Algorithm, std::move(offs));
    } catch (...) {
        return nullptr;
    }
}

std::shared_ptr<VirtualRaid> assembleLvmStripedLv(DiskReader& disk, const std::vector<uint64_t>& pvOffsets,
                                                 const Lvm2LinearLv& lv) {
    std::vector<Lvm2PvExtent> srcs;
    srcs.reserve(pvOffsets.size());
    for (uint64_t off : pvOffsets) srcs.push_back({&disk, off});
    return assembleLvmStripedLv(srcs, lv);
}

void collectLvm2PvExtents(DiskReader& disk, std::vector<Lvm2PvExtent>& out) {
    Lvm2Pv p;
    if (readLvm2Pv(disk, 0, p)) {
        out.push_back({&disk, 0});
        return;
    }
    PartitionScanner scan(&disk);
    const auto gpt = scan.parseGPT();
    uint32_t sec = disk.getSectorSize();
    if (sec == 0) sec = 512;
    for (const auto& part : gpt) {
        if (part.type != "Linux LVM") continue;
        const uint64_t off = part.startSector * static_cast<uint64_t>(sec);
        if (readLvm2Pv(disk, off, p)) out.push_back({&disk, off});
    }
}

std::shared_ptr<VirtualRaid> assembleLvmFromOpenDisks(const std::vector<DiskReader*>& disks) {
    if (disks.empty() || disks.size() > 16) return nullptr;
    std::vector<Lvm2PvExtent> extents;
    for (DiskReader* d : disks) {
        if (!d) return nullptr;
        collectLvm2PvExtents(*d, extents);
    }
    if (extents.empty()) return nullptr;
    std::vector<Lvm2LinearLv> lvs;
    size_t lvSourceIdx = 0;
    bool got = false;
    for (size_t i = 0; i < extents.size(); ++i) {
        const auto& ext = extents[i];
        if (!ext.disk) continue;
        if (listLvm2LinearLvs(*ext.disk, ext.offsetBytes, lvs)) {
            lvSourceIdx = i;
            got = true;
            break;
        }
    }
    if (!got) return nullptr;
    for (const auto& lv : lvs) {
        if (!lv.linearSegments.empty()) {
            auto raid = assembleLvmLinearLvCloned(extents, lv);
            if (raid) return raid;
            continue;
        }
        if (!lv.mirror && lv.stripeCount < 2) {
            if (lv.stripeCount == 1 && lv.dataStartBytes > 0 && lv.sizeBytes >= 512) {
                const auto& ext = extents[lvSourceIdx];
                auto cloned = ext.disk->clone();
                if (!cloned) continue;
                std::vector<std::shared_ptr<DiskReader>> members{std::shared_ptr<DiskReader>(std::move(cloned))};
                std::vector<uint64_t> offs{ext.offsetBytes + lv.dataStartBytes};
                std::vector<uint64_t> lens{lv.sizeBytes};
                try {
                    return std::make_shared<VirtualRaid>(RaidLevel::JBOD, std::move(members), 0, 0,
                                                         raid_layout::Raid5Algorithm::LeftAsymmetric,
                                                         std::move(offs), std::move(lens));
                } catch (...) {
                    continue;
                }
            }
            continue;
        }
        auto raid = assembleLvmStripedLv(extents, lv);
        if (raid) return raid;
    }
    return nullptr;
}

std::shared_ptr<VirtualRaid> assembleLvmFromEvidencePaths(const std::vector<std::string>& paths) {
    if (paths.empty() || paths.size() > 16) return nullptr;
    std::vector<std::shared_ptr<DiskReader>> owned;
    std::vector<DiskReader*> raw;
    owned.reserve(paths.size());
    raw.reserve(paths.size());
    for (const auto& p : paths) {
        if (p.size() > 4096 || !isEvidenceImagePath(p)) return nullptr;
        auto r = std::make_shared<DiskReader>();
        std::string err;
        if (!r->attachEvidenceImage(p, &err)) return nullptr;
        raw.push_back(r.get());
        owned.push_back(std::move(r));
    }
    return assembleLvmFromOpenDisks(raw);
}

// ---------------------------------------------------------------------------
// Linux dm-thin (LVM2 Thin Provisioning) metadata B-tree & virtual volume
// ---------------------------------------------------------------------------

namespace {

constexpr uint64_t kDmThinMagic = 27022010ull; // 0x019C595A
constexpr uint32_t kBtreeInternal = 1u;
constexpr uint32_t kBtreeLeaf = 2u;

bool btreeLookupU64(DiskReader& meta, uint32_t metaBlockBytes, uint64_t rootBlock,
                    uint64_t key, uint64_t& valOut) {
    if (metaBlockBytes < 4096 || rootBlock == 0) return false;
    std::vector<uint8_t> node(metaBlockBytes);
    uint64_t cur = rootBlock;
    for (int depth = 0; depth < 16; ++depth) {
        if (!meta.readBytes(cur * metaBlockBytes, metaBlockBytes, node.data()).success) return false;
        const uint32_t flags = readLe32(node.data() + 4);
        const uint32_t nrEntries = readLe32(node.data() + 16);
        const uint32_t maxEntries = readLe32(node.data() + 20);
        const uint32_t valSize = readLe32(node.data() + 24);
        if (nrEntries == 0 || nrEntries > maxEntries || valSize < 8) return false;
        const size_t keysOff = 32;
        const size_t valsOff = keysOff + static_cast<size_t>(maxEntries) * 8;
        if (valsOff + static_cast<size_t>(maxEntries) * valSize > metaBlockBytes) return false;

        if ((flags & kBtreeLeaf) != 0) {
            // Exact binary search on sorted uint64_t keys
            uint32_t lo = 0, hi = nrEntries;
            while (lo < hi) {
                const uint32_t mid = lo + (hi - lo) / 2;
                const uint64_t k = readLe64(node.data() + keysOff + static_cast<size_t>(mid) * 8);
                if (k == key) {
                    valOut = readLe64(node.data() + valsOff + static_cast<size_t>(mid) * valSize);
                    return true;
                }
                if (k < key) lo = mid + 1;
                else hi = mid;
            }
            return false;
        }
        if ((flags & kBtreeInternal) != 0) {
            // Lower-bound child selection: largest key <= target
            uint32_t childIdx = 0;
            for (uint32_t i = 0; i < nrEntries; ++i) {
                const uint64_t k = readLe64(node.data() + keysOff + static_cast<size_t>(i) * 8);
                if (k <= key) childIdx = i;
                else break;
            }
            cur = readLe64(node.data() + valsOff + static_cast<size_t>(childIdx) * valSize);
            if (cur == 0) return false;
            continue;
        }
        return false;
    }
    return false;
}

class LvmThinVolume final : public VirtualVolume {
public:
    LvmThinVolume(std::shared_ptr<DiskReader> meta, std::shared_ptr<DiskReader> data,
                  uint32_t metaBlockBytes, uint64_t dataBlockBytes,
                  uint64_t devMappingRoot, uint64_t virtualSizeBytes)
        : meta_(std::move(meta)), data_(std::move(data)),
          metaBlockBytes_(metaBlockBytes), dataBlockBytes_(dataBlockBytes),
          devMappingRoot_(devMappingRoot), capacity_(virtualSizeBytes) {}

    uint64_t capacity() const override { return capacity_; }
    std::string resumeKey() const override {
        return "lvm-thin:root=" + std::to_string(devMappingRoot_) + ":sz=" + std::to_string(capacity_);
    }

    std::vector<uint8_t> read(size_t offset, size_t length) const override {
        if (length == 0 || offset >= capacity_) return {};
        const size_t want = static_cast<size_t>(std::min<uint64_t>(length, capacity_ - offset));
        std::vector<uint8_t> out(want, 0);
        size_t done = 0;
        while (done < want) {
            const uint64_t cur = static_cast<uint64_t>(offset) + done;
            const uint64_t vBlock = cur / dataBlockBytes_;
            const uint64_t inBlk = cur % dataBlockBytes_;
            const size_t take = static_cast<size_t>(std::min<uint64_t>(want - done, dataBlockBytes_ - inBlk));
            uint64_t rawVal = 0;
            if (btreeLookupU64(*meta_, metaBlockBytes_, devMappingRoot_, vBlock, rawVal)) {
                const uint64_t physBlock = rawVal >> 24; // dm-thin packs (phys_block << 24) | time_24
                const uint64_t physOff = physBlock * dataBlockBytes_ + inBlk;
                (void)data_->readBytes(physOff, static_cast<uint32_t>(take), out.data() + done);
            }
            done += take;
        }
        return out;
    }

private:
    std::shared_ptr<DiskReader> meta_;
    std::shared_ptr<DiskReader> data_;
    uint32_t metaBlockBytes_ = 4096;
    uint64_t dataBlockBytes_ = 65536;
    uint64_t devMappingRoot_ = 0;
    uint64_t capacity_ = 0;
};

} // namespace

bool parseLvm2ThinSuperblock(const uint8_t* block, size_t len, Lvm2ThinSuperblock& out) {
    out = Lvm2ThinSuperblock{};
    if (!block || len < 344) return false;
    const uint64_t magic = readLe64(block + 32);
    const uint32_t ver = readLe32(block + 40);
    if (magic != kDmThinMagic || ver == 0 || ver > 2) return false;
    const uint32_t dataBlkSectors = readLe32(block + 336);
    const uint32_t metaBlkSectors = readLe32(block + 340);
    if (dataBlkSectors == 0 || dataBlkSectors > 2097152u) return false;
    if (metaBlkSectors != 8u && metaBlkSectors != 16u && metaBlkSectors != 64u) return false;
    out.magic = magic;
    out.version = ver;
    out.transId = readLe64(block + 48);
    out.dataMappingRoot = readLe64(block + 320);
    out.deviceDetailsRoot = readLe64(block + 328);
    out.dataBlockSizeSectors = dataBlkSectors;
    out.metadataBlockSizeSectors = metaBlkSectors;
    return out.dataMappingRoot != 0;
}

std::shared_ptr<VirtualVolume> assembleLvmThinVolume(
    std::shared_ptr<DiskReader> metaReader,
    std::shared_ptr<DiskReader> dataReader,
    uint64_t deviceId, uint64_t virtualSizeBytes, std::string& errOut) {
    if (!metaReader || !dataReader || !metaReader->isOpen() || !dataReader->isOpen()) {
        errOut = "dm-thin metadata and data readers must be open";
        return nullptr;
    }
    uint8_t sbBuf[4096]{};
    if (!metaReader->readBytes(0, sizeof(sbBuf), sbBuf).success) {
        errOut = "cannot read dm-thin metadata superblock";
        return nullptr;
    }
    Lvm2ThinSuperblock sb;
    if (!parseLvm2ThinSuperblock(sbBuf, sizeof(sbBuf), sb)) {
        errOut = "invalid dm-thin metadata superblock";
        return nullptr;
    }
    const uint32_t metaBlkBytes = sb.metadataBlockSizeSectors * 512u;
    const uint64_t dataBlkBytes = static_cast<uint64_t>(sb.dataBlockSizeSectors) * 512ull;
    uint64_t devRoot = 0;
    if (!btreeLookupU64(*metaReader, metaBlkBytes, sb.dataMappingRoot, deviceId, devRoot) || devRoot == 0) {
        errOut = "dm-thin device id not found in data mapping tree";
        return nullptr;
    }
    const uint64_t cap = virtualSizeBytes > 0 ? virtualSizeBytes : dataReader->getDiskSize();
    return std::make_shared<LvmThinVolume>(std::move(metaReader), std::move(dataReader),
                                           metaBlkBytes, dataBlkBytes, devRoot, cap);
}

} // namespace byteback
