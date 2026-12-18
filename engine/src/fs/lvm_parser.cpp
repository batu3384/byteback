#include "fs/lvm_parser.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <map>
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
    if (q == std::string::npos || q - p > 129) return false;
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
    size_t pvOpen = 0, pvClose = 0;
    if (!findNamedBlock(s, "physical_volumes", pvOpen, pvClose)) return false;
    size_t cursor = pvOpen + 1;
    std::string pvName;
    size_t open = 0, close = 0;
    while (nextChildBlock(s, pvClose, cursor, pvName, open, close)) {
        const std::string body = s.substr(open + 1, close - open - 1);
        const size_t idp = body.find("id = \"");
        if (idp == std::string::npos) continue;
        const size_t value = idp + 6;
        const size_t quote = body.find('"', value);
        if (quote == std::string::npos) continue;
        Lvm2StripeCol col;
        col.pvName = std::move(pvName);
        if (!parseLvmUuid(body, value, quote, col.pvUuid)) continue;
        pvs.push_back(std::move(col));
    }
    return !pvs.empty();
}

bool parseStripeCols(const std::string& s, const char* listKey, std::vector<Lvm2StripeCol>& cols) {
    cols.clear();
    const size_t a = s.find(listKey);
    if (a == std::string::npos) return false;
    const size_t b = s.find(']', a);
    if (b == std::string::npos) return false;
    size_t p = a + std::strlen(listKey);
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
            const uint64_t digit = static_cast<uint64_t>(s[n] - '0');
            if (pe > (UINT64_MAX - digit) / 10) return false;
            pe = pe * 10 + digit;
            ++n;
        }
        col.startPe = pe;
        cols.push_back(std::move(col));
        p = n;
    }
    return !cols.empty();
}

bool parseQuotedList(const std::string& s, const char* listKey, std::vector<std::string>& items) {
    items.clear();
    const size_t a = s.find(listKey);
    if (a == std::string::npos) return false;
    const size_t b = s.find(']', a);
    if (b == std::string::npos) return false;
    size_t p = a + std::strlen(listKey);
    while (p < b) {
        const size_t q = s.find('"', p);
        if (q == std::string::npos || q >= b) break;
        const size_t r = s.find('"', q + 1);
        if (r == std::string::npos || r >= b) return false;
        items.emplace_back(s, q + 1, r - q - 1);
        p = r + 1;
    }
    return !items.empty();
}

const Lvm2StripeCol* findPvByName(const std::vector<Lvm2StripeCol>& pvs, const std::string& name) {
    for (const auto& p : pvs)
        if (p.pvName == name) return &p;
    return nullptr;
}

bool endsWith(const std::string& s, const char* suffix) {
    const size_t n = std::strlen(suffix);
    return s.size() >= n && s.compare(s.size() - n, n, suffix) == 0;
}

bool isInternalSubLvName(const std::string& name) {
    if (name.find("_rimage_") != std::string::npos) return true;
    if (name.find("_rmeta_") != std::string::npos) return true;
    if (name.find("_mimage_") != std::string::npos) return true;
    if (endsWith(name, "_mlog") || endsWith(name, "_tmeta") || endsWith(name, "_tdata") ||
        endsWith(name, "_pmspare") || endsWith(name, "_corig") || endsWith(name, "_cdata") ||
        endsWith(name, "_cmeta")) {
        return true;
    }
    return false;
}

bool isSwapLvName(const std::string& name) {
    std::string lo;
    lo.reserve(name.size());
    for (unsigned char c : name) lo.push_back(static_cast<char>(std::tolower(c)));
    return lo == "swap" || lo == "lv_swap" || endsWith(lo, "_swap") || endsWith(lo, "-swap");
}

bool isDirectRaidSegmentType(const std::string& t) {
    return t == "raid0" || t == "raid1" ||
           t == "raid5" || t == "raid5_ls" || t == "raid5_la" || t == "raid5_ra" || t == "raid5_rs" ||
           t == "raid6" || t == "raid6_zr" || t == "raid6_nr" || t == "raid6_nc" ||
           t == "raid6_ls" || t == "raid6_la" || t == "raid6_ra" || t == "raid6_rs" ||
           t == "raid10" || t == "raid10_near";
}

bool resolveColToPv(Lvm2StripeCol& col, const std::vector<Lvm2StripeCol>& pvs,
                    const std::map<std::string, Lvm2LinearLv>& subLvs) {
    if (const Lvm2StripeCol* meta = findPvByName(pvs, col.pvName)) {
        std::memcpy(col.pvUuid, meta->pvUuid, 32);
        return true;
    }
    // Resolve real Linux dm-raid / mirror sub-LV references (e.g. "<lv>_rimage_N",
    // "<lv>_mimage_N") back to their underlying PV + PE extent mapping.
    const auto it = subLvs.find(col.pvName);
    if (it == subLvs.end() || it->second.linearSegments.empty()) return false;
    const auto& segs = it->second.linearSegments;
    for (const auto& seg : segs) {
        if (col.startPe >= seg.startExtent && col.startPe - seg.startExtent < seg.extentCount) {
            const uint64_t relPe = col.startPe - seg.startExtent;
            if (seg.stripe.startPe > UINT64_MAX - relPe) return false;
            col.pvName = seg.stripe.pvName;
            col.startPe = seg.stripe.startPe + relPe;
            std::memcpy(col.pvUuid, seg.stripe.pvUuid, 32);
            return true;
        }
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

bool parseLinearLvBlock(const std::string& lvName, const std::string& lvBody,
                        uint64_t extentSec, const Lvm2Pv& pv,
                        const std::vector<Lvm2StripeCol>& pvs, Lvm2LinearLv& out) {
    out = Lvm2LinearLv{};
    std::vector<Lvm2LinearSegment> segments;
    size_t segCursor = 0;
    std::string segName;
    size_t segOpen = 0, segClose = 0;
    while (nextChildBlock(lvBody, lvBody.size(), segCursor, segName, segOpen, segClose)) {
        if (segName.compare(0, 7, "segment") != 0) continue;
        Lvm2LinearSegment seg;
        const std::string body = lvBody.substr(segOpen + 1, segClose - segOpen - 1);
        if (!parseLinearSegment(body, seg)) return false;
        if (const Lvm2StripeCol* meta = findPvByName(pvs, seg.stripe.pvName)) {
            std::memcpy(seg.stripe.pvUuid, meta->pvUuid, 32);
        } else if (segments.size() > 0 || !pvs.empty()) {
            return false;
        }
        segments.push_back(std::move(seg));
    }
    if (segments.empty()) return false;

    std::sort(segments.begin(), segments.end(), [](const Lvm2LinearSegment& a,
                                                    const Lvm2LinearSegment& b) {
        return a.startExtent < b.startExtent;
    });
    uint64_t expected = 0;
    uint64_t totalExtents = 0;
    for (const auto& seg : segments) {
        if (seg.startExtent != expected || totalExtents > UINT64_MAX - seg.extentCount) return false;
        expected += seg.extentCount;
        totalExtents += seg.extentCount;
    }
    if (extentSec > UINT64_MAX / 512 || totalExtents > UINT64_MAX / (extentSec * 512)) return false;
    const uint64_t extentBytes = extentSec * 512;

    out.name = lvName;
    out.stripeCount = 1;
    out.extentSizeSectors = extentSec;
    out.sizeBytes = totalExtents * extentBytes;
    if (out.sizeBytes < 512) return false;
    if (segments.size() == 1) {
        const uint64_t physStartPe = segments[0].stripe.startPe;
        if (physStartPe > UINT64_MAX / extentBytes ||
            pv.peStartBytes > UINT64_MAX - physStartPe * extentBytes) {
            return false;
        }
        out.dataStartBytes = pv.peStartBytes + physStartPe * extentBytes;
        if (out.dataStartBytes < 512) return false;
    }
    if (!pvs.empty()) {
        out.linearSegments = std::move(segments);
    }
    return true;
}

bool parseNonLinearLvBlock(const std::string& lvName, const std::string& lvBody,
                           uint64_t extentSec, const std::vector<Lvm2StripeCol>& pvs,
                           const std::map<std::string, Lvm2LinearLv>& subLvs,
                           Lvm2LinearLv& out) {
    out = Lvm2LinearLv{};
    std::string segBody;
    size_t segCount = 0;
    size_t segCursor = 0;
    std::string segName;
    size_t segOpen = 0, segClose = 0;
    while (nextChildBlock(lvBody, lvBody.size(), segCursor, segName, segOpen, segClose)) {
        if (segName.compare(0, 7, "segment") != 0) continue;
        ++segCount;
        if (segCount > 1) return false;
        segBody = lvBody.substr(segOpen + 1, segClose - segOpen - 1);
    }
    if (segCount != 1) return false;

    std::string segType;
    if (!parseQuotedAfter(segBody, "type =", segType)) return false;

    const bool isRaidSeg = (segType == "raid") || isDirectRaidSegmentType(segType);
    const bool isMirror = (segType == "mirror");
    const bool isStriped = (segType == "striped");

    uint64_t stripe = 0;
    std::string raidType;
    if (isRaidSeg) {
        if (segType == "raid") {
            if (!parseQuotedAfter(segBody, "raid_type =", raidType)) return false;
        } else {
            raidType = segType;
        }
        if (!parseU64After(segBody, "raid_disks =", stripe) &&
            !parseU64After(segBody, "device_count =", stripe)) {
            return false;
        }
        if (raidType == "raid1" || raidType == "raid0") {
            if (stripe < 2 || stripe > 8) return false;
        } else if (raidType == "raid5" || raidType == "raid5_ls" || raidType == "raid5_la" ||
                   raidType == "raid5_ra" || raidType == "raid5_rs") {
            if (stripe < 3 || stripe > 8) return false;
        } else if (raidType == "raid6" || raidType == "raid6_zr" || raidType == "raid6_nr" ||
                   raidType == "raid6_nc" || raidType == "raid6_ls" || raidType == "raid6_la" ||
                   raidType == "raid6_ra" || raidType == "raid6_rs") {
            if (stripe < 4 || stripe > 8) return false;
        } else if (raidType == "raid10" || raidType == "raid10_near") {
            if (stripe < 4 || stripe > 8 || (stripe % 2) != 0) return false;
        } else {
            return false;
        }
    } else if (isMirror) {
        if (!parseU64After(segBody, "mirror_count =", stripe) || stripe < 2 || stripe > 8) return false;
    } else if (isStriped) {
        if (!parseU64After(segBody, "stripe_count =", stripe) || stripe < 2 || stripe > 8) return false;
    } else {
        return false;
    }

    uint64_t startExt = 0, extCount = 0;
    if (!parseU64After(segBody, "start_extent =", startExt)) return false;
    if (!parseU64After(segBody, "extent_count =", extCount) || extCount == 0) return false;
    if (extentSec > UINT64_MAX / 512 || extCount > UINT64_MAX / (extentSec * 512)) return false;

    const bool asMirror = isMirror || raidType == "raid1";
    const bool asRaid5 = raidType == "raid5" || raidType == "raid5_ls" || raidType == "raid5_la" ||
                         raidType == "raid5_ra" || raidType == "raid5_rs";
    const bool asRaid6 = raidType == "raid6" || raidType == "raid6_zr" || raidType == "raid6_nr" ||
                         raidType == "raid6_nc" || raidType == "raid6_ls" || raidType == "raid6_la" ||
                         raidType == "raid6_ra" || raidType == "raid6_rs";
    const bool asRaid10 = raidType == "raid10" || raidType == "raid10_near";

    uint64_t stripeSec = 0;
    if (!asMirror) {
        if (!parseU64After(segBody, "stripe_size =", stripeSec) || stripeSec == 0 || stripeSec > 2048)
            return false;
    }

    std::vector<Lvm2StripeCol> cols;
    const char* listKey = (isMirror && !isRaidSeg) ? "mirrors = [" : "stripes = [";
    bool gotCols = parseStripeCols(segBody, listKey, cols);
    if (!gotCols && isRaidSeg) {
        // Real Linux LVM2 dm-raid metadata uses `raids = [ "lv_rmeta_0", "lv_rimage_0", ... ]`
        // (paired meta+image sub-LVs, or image-only for raid0).
        std::vector<std::string> items;
        if (parseQuotedList(segBody, "raids = [", items)) {
            if (items.size() == stripe * 2) {
                for (uint64_t i = 0; i < stripe; ++i) {
                    Lvm2StripeCol c;
                    c.pvName = items[static_cast<size_t>(i * 2 + 1)];
                    c.startPe = 0;
                    cols.push_back(std::move(c));
                }
                gotCols = true;
            } else if (items.size() == stripe) {
                for (uint64_t i = 0; i < stripe; ++i) {
                    Lvm2StripeCol c;
                    c.pvName = items[static_cast<size_t>(i)];
                    c.startPe = 0;
                    cols.push_back(std::move(c));
                }
                gotCols = true;
            }
        }
    }
    if (!gotCols || cols.size() != stripe) return false;
    for (auto& col : cols) {
        if (!resolveColToPv(col, pvs, subLvs)) return false;
    }

    out.name = lvName;
    out.stripeCount = static_cast<uint32_t>(stripe);
    out.mirror = asMirror;
    out.raid5 = asRaid5;
    out.raid6 = asRaid6;
    out.raid10 = asRaid10;
    if (raidType == "raid5_la" || raidType == "raid6" || raidType == "raid6_zr" || raidType == "raid6_la") {
        out.raid5Algorithm = raid_layout::Raid5Algorithm::LeftAsymmetric;
    } else if (raidType == "raid5_ra" || raidType == "raid6_nr" || raidType == "raid6_ra") {
        out.raid5Algorithm = raid_layout::Raid5Algorithm::RightAsymmetric;
    } else if (raidType == "raid5_rs" || raidType == "raid6_rs") {
        out.raid5Algorithm = raid_layout::Raid5Algorithm::RightSymmetric;
    } else if (asRaid5 || raidType == "raid6_nc" || raidType == "raid6_ls") {
        out.raid5Algorithm = raid_layout::Raid5Algorithm::LeftSymmetric;
    }
    out.extentSizeSectors = extentSec;
    out.sizeBytes = extCount * extentSec * 512;
    if (out.sizeBytes < 512) return false;
    out.stripeSizeSectors = stripeSec;
    out.stripes = std::move(cols);
    return true;
}

struct ParsedLvmThinPool {
    std::string name;
    std::string metadataLv;
    std::string dataLv;
};

struct ParsedLvmThinLv {
    std::string name;
    std::string thinPool;
    uint64_t deviceId = 0;
    uint64_t virtualSizeBytes = 0;
};

struct ParsedVgLvs {
    uint64_t extentSec = 0;
    std::vector<Lvm2StripeCol> pvs;
    std::map<std::string, Lvm2LinearLv> allLvsByName;
    std::vector<Lvm2LinearLv> userLvs;
    std::map<std::string, ParsedLvmThinPool> thinPools;
    std::vector<ParsedLvmThinLv> thinLvs;
};

bool parseVgLvsStructured(const std::string& s, const Lvm2Pv& pv, ParsedVgLvs& parsed) {
    parsed = ParsedVgLvs{};
    if (s.find("contents = \"Text Format Volume Group\"") == std::string::npos) return false;
    if (!parseU64After(s, "extent_size =", parsed.extentSec) ||
        parsed.extentSec == 0 || parsed.extentSec > 65536) {
        return false;
    }
    size_t logicalOpen = 0, logicalClose = 0;
    if (!findNamedBlock(s, "logical_volumes", logicalOpen, logicalClose)) return false;

    (void)parsePvIds(s, parsed.pvs);

    struct RawLvBlock {
        std::string name;
        std::string body;
    };
    std::vector<RawLvBlock> rawLvs;
    size_t lvCursor = logicalOpen + 1;
    std::string lvName;
    size_t lvOpen = 0, lvClose = 0;
    while (nextChildBlock(s, logicalClose, lvCursor, lvName, lvOpen, lvClose)) {
        rawLvs.push_back({lvName, s.substr(lvOpen + 1, lvClose - lvOpen - 1)});
    }
    if (rawLvs.empty()) return false;

    // Pass 1: parse all linear LVs (including hidden *_rimage_N / *_mimage_N / *_tmeta / *_tdata
    // sub-LVs) so pass 2 can resolve sub-LV references regardless of block order in the VG text.
    for (const auto& raw : rawLvs) {
        Lvm2LinearLv lv;
        if (parseLinearLvBlock(raw.name, raw.body, parsed.extentSec, pv, parsed.pvs, lv)) {
            parsed.allLvsByName[raw.name] = lv;
        }
    }

    // Pass 2: parse striped / mirror / dm-raid / thin-pool / thin LVs in original order.
    for (const auto& raw : rawLvs) {
        if (auto it = parsed.allLvsByName.find(raw.name); it != parsed.allLvsByName.end()) {
            if (!isInternalSubLvName(raw.name)) {
                parsed.userLvs.push_back(it->second);
            }
            continue;
        }

        // Check for thin-pool or thin LV segments.
        size_t segCursor = 0;
        std::string segName;
        size_t segOpen = 0, segClose = 0;
        bool handledThin = false;
        if (nextChildBlock(raw.body, raw.body.size(), segCursor, segName, segOpen, segClose) &&
            segName.compare(0, 7, "segment") == 0) {
            const std::string segBody = raw.body.substr(segOpen + 1, segClose - segOpen - 1);
            std::string segType;
            if (parseQuotedAfter(segBody, "type =", segType)) {
                if (segType == "thin-pool") {
                    ParsedLvmThinPool tp;
                    tp.name = raw.name;
                    if (parseQuotedAfter(segBody, "metadata =", tp.metadataLv) &&
                        parseQuotedAfter(segBody, "pool =", tp.dataLv)) {
                        parsed.thinPools[tp.name] = std::move(tp);
                    }
                    handledThin = true;
                } else if (segType == "thin") {
                    ParsedLvmThinLv tl;
                    tl.name = raw.name;
                    uint64_t extCount = 0;
                    if (parseQuotedAfter(segBody, "thin_pool =", tl.thinPool) &&
                        parseU64After(segBody, "device_id =", tl.deviceId) &&
                        parseU64After(segBody, "extent_count =", extCount) &&
                        extCount > 0 && parsed.extentSec <= UINT64_MAX / 512 &&
                        extCount <= UINT64_MAX / (parsed.extentSec * 512)) {
                        tl.virtualSizeBytes = extCount * parsed.extentSec * 512;
                        parsed.thinLvs.push_back(std::move(tl));
                    }
                    handledThin = true;
                }
            }
        }
        if (handledThin) continue;

        Lvm2LinearLv lv;
        if (parseNonLinearLvBlock(raw.name, raw.body, parsed.extentSec, parsed.pvs,
                                  parsed.allLvsByName, lv)) {
            parsed.allLvsByName[raw.name] = lv;
            if (!isInternalSubLvName(raw.name)) {
                parsed.userLvs.push_back(std::move(lv));
            }
        }
    }

    return !parsed.userLvs.empty() || !parsed.thinLvs.empty();
}

bool readLvm2VgText(DiskReader& reader, uint64_t pvOffsetBytes, Lvm2Pv& pvOut, std::string& textOut) {
    pvOut = Lvm2Pv{};
    textOut.clear();
    if (!readLvm2Pv(reader, pvOffsetBytes, pvOut)) return false;
    if (pvOut.metaSizeBytes < 32 || pvOut.metaSizeBytes > 1024 * 1024) return false;
    std::vector<uint8_t> meta(static_cast<size_t>(pvOut.metaSizeBytes), 0);
    const ReadResult res = reader.readBytes(
        pvOffsetBytes + pvOut.metaOffsetBytes, static_cast<uint32_t>(pvOut.metaSizeBytes), meta.data());
    if (!res.success || res.bytesRead < 32) return false;
    const size_t n = static_cast<size_t>(res.bytesRead);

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
            if (active.find("contents = \"Text Format Volume Group\"") != std::string::npos) {
                textOut = std::move(active);
                return true;
            }
        }
    }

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
    textOut.assign(reinterpret_cast<const char*>(meta.data() + hit), n - hit);
    return true;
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
    ParsedVgLvs parsed;
    if (!parseVgLvsStructured(s, pv, parsed)) return false;
    out = std::move(parsed.userLvs);
    return !out.empty();
}

bool listLvm2LinearLvs(DiskReader& reader, uint64_t pvOffsetBytes, std::vector<Lvm2LinearLv>& out) {
    out.clear();
    Lvm2Pv pv;
    std::string text;
    if (!readLvm2VgText(reader, pvOffsetBytes, pv, text)) return false;
    return parseLvm2LinearLvs(text.data(), text.size(), pv, out);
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
    uint32_t sec = disk.getSectorSize();
    if (sec == 0) sec = 512;

    auto addPartitions = [&](const std::vector<PartitionInfo>& parts) {
        for (const auto& part : parts) {
            if (part.type != "Linux LVM") continue;
            if (part.startSector > UINT64_MAX / static_cast<uint64_t>(sec)) continue;
            const uint64_t off = part.startSector * static_cast<uint64_t>(sec);
            bool dup = false;
            for (const auto& existing : out) {
                if (existing.disk == &disk && existing.offsetBytes == off) {
                    dup = true;
                    break;
                }
            }
            if (!dup && readLvm2Pv(disk, off, p)) out.push_back({&disk, off});
        }
    };

    const auto gpt = scan.parseGPT();
    addPartitions(gpt);
    // Also probe MBR 0x8E Linux LVM partitions (primary and EBR logical).
    const auto mbr = scan.parseMBR();
    addPartitions(mbr);
}

namespace {

std::shared_ptr<VirtualRaid> assembleSingleLvmLv(const std::vector<Lvm2PvExtent>& extents,
                                                 const Lvm2PvExtent& fallbackExt,
                                                 const Lvm2LinearLv& lv) {
    if (!lv.linearSegments.empty()) {
        return assembleLvmLinearLvCloned(extents, lv);
    }
    if (!lv.mirror && lv.stripeCount < 2) {
        if (lv.stripeCount == 1 && lv.dataStartBytes > 0 && lv.sizeBytes >= 512 && fallbackExt.disk) {
            if (fallbackExt.offsetBytes > UINT64_MAX - lv.dataStartBytes) return nullptr;
            auto cloned = fallbackExt.disk->clone();
            if (!cloned) return nullptr;
            std::vector<std::shared_ptr<DiskReader>> members{std::shared_ptr<DiskReader>(std::move(cloned))};
            std::vector<uint64_t> offs{fallbackExt.offsetBytes + lv.dataStartBytes};
            std::vector<uint64_t> lens{lv.sizeBytes};
            try {
                return std::make_shared<VirtualRaid>(RaidLevel::JBOD, std::move(members), 0, 0,
                                                     raid_layout::Raid5Algorithm::LeftAsymmetric,
                                                     std::move(offs), std::move(lens));
            } catch (...) {
                return nullptr;
            }
        }
        return nullptr;
    }
    return assembleLvmStripedLv(extents, lv);
}

std::shared_ptr<VirtualRaid> assembleThinLvFromParsed(const ParsedVgLvs& parsed,
                                                      const std::vector<Lvm2PvExtent>& extents,
                                                      const Lvm2PvExtent& fallbackExt) {
    if (parsed.thinLvs.empty() || parsed.thinPools.empty()) return nullptr;
    auto tryThin = [&](const ParsedLvmThinLv& thin) -> std::shared_ptr<VirtualRaid> {
        const auto poolIt = parsed.thinPools.find(thin.thinPool);
        if (poolIt == parsed.thinPools.end()) return nullptr;
        const auto metaLvIt = parsed.allLvsByName.find(poolIt->second.metadataLv);
        const auto dataLvIt = parsed.allLvsByName.find(poolIt->second.dataLv);
        if (metaLvIt == parsed.allLvsByName.end() || dataLvIt == parsed.allLvsByName.end()) return nullptr;

        auto metaVol = assembleSingleLvmLv(extents, fallbackExt, metaLvIt->second);
        auto dataVol = assembleSingleLvmLv(extents, fallbackExt, dataLvIt->second);
        if (!metaVol || !dataVol) return nullptr;

        auto metaReader = std::make_shared<DiskReader>();
        auto dataReader = std::make_shared<DiskReader>();
        metaReader->setRaidBackend(std::move(metaVol));
        dataReader->setRaidBackend(std::move(dataVol));

        std::string err;
        auto thinVol = assembleLvmThinVolume(std::move(metaReader), std::move(dataReader),
                                             thin.deviceId, thin.virtualSizeBytes, err);
        if (!thinVol || thinVol->capacity() == 0) return nullptr;

        auto thinReader = std::make_shared<DiskReader>();
        thinReader->setRaidBackend(std::move(thinVol));
        try {
            std::vector<std::shared_ptr<DiskReader>> single{std::move(thinReader)};
            return std::make_shared<VirtualRaid>(RaidLevel::JBOD, std::move(single), 0, 0);
        } catch (...) {
            return nullptr;
        }
    };

    for (const auto& thin : parsed.thinLvs) {
        if (isSwapLvName(thin.name)) continue;
        if (auto raid = tryThin(thin)) return raid;
    }
    for (const auto& thin : parsed.thinLvs) {
        if (!isSwapLvName(thin.name)) continue;
        if (auto raid = tryThin(thin)) return raid;
    }
    return nullptr;
}

} // namespace

std::shared_ptr<VirtualRaid> assembleLvmFromOpenDisks(const std::vector<DiskReader*>& disks) {
    if (disks.empty() || disks.size() > 16) return nullptr;
    std::vector<Lvm2PvExtent> extents;
    for (DiskReader* d : disks) {
        if (!d) return nullptr;
        collectLvm2PvExtents(*d, extents);
    }
    if (extents.empty()) return nullptr;

    ParsedVgLvs parsed;
    size_t lvSourceIdx = 0;
    bool got = false;
    for (size_t i = 0; i < extents.size(); ++i) {
        const auto& ext = extents[i];
        if (!ext.disk) continue;
        Lvm2Pv pv;
        std::string text;
        if (!readLvm2VgText(*ext.disk, ext.offsetBytes, pv, text)) continue;
        if (parseVgLvsStructured(text, pv, parsed)) {
            lvSourceIdx = i;
            got = true;
            break;
        }
    }
    if (!got) return nullptr;

    const Lvm2PvExtent& fallbackExt = extents[lvSourceIdx];

    // 1. Prefer non-swap standard LVs (linear, multi-segment, striped, mirror, dm-raid).
    for (const auto& lv : parsed.userLvs) {
        if (isSwapLvName(lv.name)) continue;
        if (auto raid = assembleSingleLvmLv(extents, fallbackExt, lv)) return raid;
    }
    // 2. Mount dm-thin LVs backed by a thin-pool (_tmeta + _tdata).
    if (auto thinRaid = assembleThinLvFromParsed(parsed, extents, fallbackExt)) {
        return thinRaid;
    }
    // 3. Fallback: if only swap LVs exist, assemble the first one.
    for (const auto& lv : parsed.userLvs) {
        if (!isSwapLvName(lv.name)) continue;
        if (auto raid = assembleSingleLvmLv(extents, fallbackExt, lv)) return raid;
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
