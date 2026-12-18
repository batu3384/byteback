// RAID-Z stripe translation and parity reconstruction for the ZFS recovery
// parser. Implements the deterministic on-disk mapping documented in
// OpenZFS vdev_raidz.c (vdev_raidz_map_alloc) — no heuristics: given the
// logical offset, psize, geometry and ashift the physical layout is fixed.

#include "fs/zfs_parser.h"
#include "fs/raid6_math.h"
#include "byteback_io.h"
#include "io/volume_mapper_win.h"

#include <algorithm>
#include <cstring>

namespace byteback {
namespace zfs {

// ---- GF(2^8) O(1) log/exp/inv tables (x^8 + x^4 + x^3 + x^2 + 1, poly 0x1d) ---

namespace {

struct ZfsGfTables {
    uint8_t exp[512]{};
    uint8_t log[256]{};
    uint8_t inv[256]{};

    ZfsGfTables() {
        uint8_t v = 1;
        for (int i = 0; i < 255; ++i) {
            exp[i] = v;
            exp[i + 255] = v;
            log[v] = static_cast<uint8_t>(i);
            v = static_cast<uint8_t>((v << 1) ^ ((v & 0x80) ? 0x1d : 0));
        }
        exp[510] = exp[0];
        exp[511] = exp[1];
        inv[0] = 0;
        for (int a = 1; a < 256; ++a) {
            inv[a] = exp[255 - log[a]];
        }
    }
};

const ZfsGfTables& gfTables() {
    static const ZfsGfTables kTbl;
    return kTbl;
}

} // namespace

uint8_t zfsGfMul(uint8_t a, uint8_t b) {
    if (a == 0 || b == 0) return 0;
    const auto& t = gfTables();
    return t.exp[static_cast<unsigned>(t.log[a]) + static_cast<unsigned>(t.log[b])];
}

uint8_t zfsGfPow2(unsigned exp) {
    return gfTables().exp[exp % 255u];
}

static uint8_t gfDiv(uint8_t a, uint8_t b) {
    if (a == 0 || b == 0) return 0;
    const auto& t = gfTables();
    return t.exp[static_cast<unsigned>(t.log[a]) + 255u - static_cast<unsigned>(t.log[b])];
}

// ---- nvlist vdev_tree parse -------------------------------------------------

namespace {

// Split an XDR nvlist ARRAY blob into its element nvlist byte ranges.
// Array elements are concatenated complete nvlists (each with its own
// 16-byte XDR header), not length-prefixed — walk them by parsing.
std::vector<std::vector<uint8_t>> splitNvlistArray(const std::vector<uint8_t>& blob) {
    std::vector<std::vector<uint8_t>> out;
    size_t pos = 0;
    while (pos + 16 <= blob.size()) {
        // element starts with encoding(1)/endianness(1) be32 pair
        if ((blob[pos] | blob[pos + 1] | blob[pos + 2]) != 0 || blob[pos + 3] != 1) break;
        // find the end of this nvlist: scan nvpairs to the zero terminator
        size_t p = pos + 16;
        bool closed = false;
        while (p + 8 <= blob.size()) {
            const uint32_t encSize = (static_cast<uint32_t>(blob[p]) << 24) |
                                     (static_cast<uint32_t>(blob[p + 1]) << 16) |
                                     (static_cast<uint32_t>(blob[p + 2]) << 8) |
                                     static_cast<uint32_t>(blob[p + 3]);
            if (encSize == 0) {
                p += 8;
                closed = true;
                break;
            }
            if (encSize < 12 || p + encSize > blob.size() || encSize > (1u << 22)) break;
            p += encSize;
        }
        if (!closed) break;
        out.emplace_back(blob.begin() + pos, blob.begin() + p);
        pos = p;
    }
    return out;
}

const NvValue* nvFind(const std::vector<std::pair<std::string, NvValue>>& nv,
                      const char* key) {
    for (const auto& kv : nv)
        if (kv.first == key) return &kv.second;
    return nullptr;
}

} // namespace

// vdev_tree nvlist shape (zpool/vdev label):
//   Either top-level raidz directly (real OpenZFS per-disk label):
//     vdev_tree = { type="raidz", nparity=N, id=T, ashift=A, children=[ {type="disk", guid=..}, ... ] }
//   Or root-wrapped (zpool config cache / fixtures):
//     vdev_tree = { type="root", children=[ {type="raidz", nparity=N, id=T, children=[...]} ] }
namespace {

bool parseRaidzNode(const std::vector<std::pair<std::string, NvValue>>& top,
                    ZfsRaidzGeometry& out, std::vector<uint64_t>& leafGuidsOut,
                    std::string& err) {
    const NvValue* type = nvFind(top, "type");
    if (!type || type->kind != NvValue::kStr || type->str != "raidz") return false;
    const NvValue* np = nvFind(top, "nparity");
    const NvValue* id = nvFind(top, "id");
    const NvValue* kids = nvFind(top, "children");
    if (!np || np->kind != NvValue::kU64 || !kids || kids->kind != NvValue::kNvlistArray) {
        err = "raidz vdev missing nparity or children";
        return false;
    }
    out = ZfsRaidzGeometry{};
    out.nparity = static_cast<uint32_t>(np->u64);
    if (id && id->kind == NvValue::kU64) out.vdevId = id->u64;
    auto leaves = splitNvlistArray(kids->nvlistBytes);
    out.dcols = static_cast<uint32_t>(leaves.size());
    out.ashift = 9;
    const NvValue* topAs = nvFind(top, "ashift");
    if (topAs && topAs->kind == NvValue::kU64 && topAs->u64 >= 9 && topAs->u64 <= 16) {
        out.ashift = static_cast<uint32_t>(topAs->u64);
    }
    leafGuidsOut.assign(leaves.size(), 0);
    for (size_t i = 0; i < leaves.size(); ++i) {
        std::vector<std::pair<std::string, NvValue>> leaf;
        std::string leafErr;
        if (!parseNvlist(leaves[i].data(), leaves[i].size(), leaf, leafErr)) continue;
        if (i == 0 && (!topAs || topAs->kind != NvValue::kU64)) {
            const NvValue* as = nvFind(leaf, "ashift");
            if (as && as->kind == NvValue::kU64 && as->u64 >= 9 && as->u64 <= 16) {
                out.ashift = static_cast<uint32_t>(as->u64);
            }
        }
        const NvValue* g = nvFind(leaf, "guid");
        if (g && g->kind == NvValue::kU64) leafGuidsOut[i] = g->u64;
    }
    if (out.nparity < 1 || out.nparity > 3 || out.dcols <= out.nparity) {
        err = "implausible raidz geometry";
        return false;
    }
    return true;
}

bool parseRaidzGeometryAndLeafGuids(const std::vector<uint8_t>& vdevTreeNvlist,
                                    ZfsRaidzGeometry& out,
                                    std::vector<uint64_t>& leafGuidsOut,
                                    std::string& err) {
    leafGuidsOut.clear();
    std::vector<std::pair<std::string, NvValue>> root;
    if (!parseNvlist(vdevTreeNvlist.data(), vdevTreeNvlist.size(), root, err))
        return false;
    const NvValue* rootType = nvFind(root, "type");
    if (rootType && rootType->kind == NvValue::kStr && rootType->str == "raidz") {
        return parseRaidzNode(root, out, leafGuidsOut, err);
    }
    const NvValue* children = nvFind(root, "children");
    if (!children || children->kind != NvValue::kNvlistArray) {
        err = "vdev_tree has no children array";
        return false;
    }
    for (const auto& topBytes : splitNvlistArray(children->nvlistBytes)) {
        std::vector<std::pair<std::string, NvValue>> top;
        std::string childErr;
        if (!parseNvlist(topBytes.data(), topBytes.size(), top, childErr)) continue;
        const NvValue* type = nvFind(top, "type");
        if (!type || type->kind != NvValue::kStr || type->str != "raidz") continue;
        return parseRaidzNode(top, out, leafGuidsOut, err);
    }
    err = "no raidz vdev in tree";
    return false;
}

} // namespace

bool parseRaidzGeometry(const std::vector<uint8_t>& vdevTreeNvlist,
                        ZfsRaidzGeometry& out, std::string& err) {
    std::vector<uint64_t> ignoredGuids;
    return parseRaidzGeometryAndLeafGuids(vdevTreeNvlist, out, ignoredGuids, err);
}

// ---- stripe translation + parity reconstruction ------------------------------

namespace {

struct ColMap {
    uint32_t child = 0;    // stripe column position -> child index
    uint64_t byteOff = 0;  // offset inside the child data area
    uint64_t bytes = 0;    // sector count on this column
    bool parity = false;
};

} // namespace

bool raidzReadPhysical(const std::vector<DiskReader*>& children,
                       const std::vector<uint64_t>& childPartStart,
                       const ZfsRaidzGeometry& g, uint64_t logicalOffSectors,
                       uint64_t psizeBytes, std::vector<uint8_t>& out) {
    out.clear();
    if (g.nparity < 1 || g.dcols <= g.nparity || g.ashift < 9 || g.ashift > 16) return false;
    const uint64_t secSize = 1ULL << g.ashift;
    const uint64_t byteOff = logicalOffSectors << 9; // dva offsets are 512-byte units
    const uint64_t b = byteOff >> g.ashift;
    const uint64_t s = (psizeBytes + secSize - 1) >> g.ashift;
    if (s == 0 || s > (1u << 24)) return false;
    const uint64_t dcols = g.dcols;
    const uint64_t nparity = g.nparity;
    uint64_t f = b % dcols;
    const uint64_t o = (b / dcols) << g.ashift;
    const uint64_t q = s / (dcols - nparity);
    const uint64_t r = s - q * (dcols - nparity);
    const uint64_t bc = (r == 0 ? 0 : r + nparity);
    const uint64_t acols = (q == 0) ? bc : dcols;
    if (acols == 0 || acols > dcols) return false;

    // RAID-Z1 on-disk rotation: swap the first two columns when the logical
    // offset carries bit 20 (part of the format, not an implementation quirk).
    const bool swap01 = (nparity == 1) && ((byteOff >> 20) & 1);

    std::vector<ColMap> cols(acols);
    for (uint64_t c = 0; c < acols; ++c) {
        uint64_t col = f + c;
        uint64_t coff = o;
        if (col >= dcols) {
            col -= dcols;
            coff += secSize;
        }
        cols[c].child = static_cast<uint32_t>(col);
        cols[c].byteOff = coff;
        cols[c].bytes = (c < bc ? (q + 1) : q) << g.ashift;
        cols[c].parity = c < nparity;
    }
    if (swap01 && acols >= 2) {
        std::swap(cols[0].child, cols[1].child);
        std::swap(cols[0].byteOff, cols[1].byteOff);
    }

    // read every column; a null/unreadable child yields an empty image
    struct ColData {
        std::vector<uint8_t> bytes;
        bool ok = false;
        bool parity = false;
    };
    std::vector<ColData> data(acols);
    size_t maxCol = 0;
    unsigned missing = 0;
    for (uint64_t c = 0; c < acols; ++c) {
        data[c].parity = cols[c].parity;
        if (cols[c].bytes > maxCol) maxCol = static_cast<size_t>(cols[c].bytes);
    }
    for (uint64_t c = 0; c < acols; ++c) {
        const uint32_t child = cols[c].child;
        if (child >= children.size() || child >= childPartStart.size() || !children[child]) {
            ++missing;
            continue;
        }
        data[c].bytes.resize(static_cast<size_t>(cols[c].bytes));
        const uint64_t phys = childPartStart[child] + kDataStart + cols[c].byteOff;
        auto res = children[child]->readBytes(phys, static_cast<uint32_t>(cols[c].bytes),
                                              data[c].bytes.data());
        if (!res.success || res.bytesRead < cols[c].bytes) {
            data[c].bytes.clear();
            ++missing;
        } else {
            data[c].ok = true;
        }
    }
    if (missing > nparity) return false;
    // Count missing DATA columns strictly (c >= nparity). Missing parity columns
    // alone never require reconstruction when all data columns are intact.
    std::vector<unsigned> missingData;
    for (uint64_t c = nparity; c < acols; ++c) {
        if (!data[c].ok) missingData.push_back(static_cast<unsigned>(c));
    }
    if (missingData.empty()) {
        std::vector<uint8_t> blob;
        for (uint64_t c = nparity; c < acols; ++c)
            blob.insert(blob.end(), data[c].bytes.begin(), data[c].bytes.end());
        if (blob.size() < psizeBytes) return false;
        blob.resize(static_cast<size_t>(psizeBytes));
        out = std::move(blob);
        return true;
    }
    if (missingData.size() > nparity || missingData.size() > 3) return false;

    // Reconstruction per OpenZFS vdev_raidz.c / vdev_raidz_math_scalar.c:
    // Parity generation runs Horner's rule across ALL `ndata = acols - nparity`
    // data columns up to `pcnt = maxCol` bytes, multiplying Q by 2 and R by 4
    // even past the end of short columns [nparity + r .. acols - 1]. Thus short
    // columns behave identically to zero-padded full rows: column `di = c - nparity`
    // ALWAYS carries Q coefficient 2^(ndata - 1 - di) and R coefficient
    // 4^(ndata - 1 - di) across all [0, maxCol) bytes, including partial tail rows!
    const uint64_t ndata = acols - nparity;
    if (ndata == 0 || ndata > 255) return false;
    for (uint64_t c = 0; c < acols; ++c) {
        if (!data[c].ok) data[c].bytes.assign(maxCol, 0);
        else if (data[c].bytes.size() < maxCol)
            data[c].bytes.resize(maxCol, 0);
    }

    auto qCoeffOf = [&](uint64_t c) -> uint8_t {
        const uint64_t di = c - nparity;
        return zfsGfPow2(static_cast<unsigned>(ndata - 1 - di));
    };
    auto rCoeffOf = [&](uint64_t c) -> uint8_t {
        const uint8_t cq = qCoeffOf(c);
        return zfsGfMul(cq, cq);
    };

    if (missingData.size() == 1) {
        const unsigned x = missingData[0];
        if (data[0].ok && data[0].parity) {
            std::memcpy(data[x].bytes.data(), data[0].bytes.data(), maxCol);
            for (uint64_t c = nparity; c < acols; ++c) {
                if (c != x) raid6_math::xorRegion(data[x].bytes.data(), data[c].bytes.data(), maxCol);
            }
        } else if (nparity >= 2 && data[1].ok && data[1].parity) {
            const uint8_t cx = qCoeffOf(x);
            if (cx == 0) return false;
            std::memcpy(data[x].bytes.data(), data[1].bytes.data(), maxCol);
            for (uint64_t c = nparity; c < acols; ++c) {
                if (c != x) {
                    raid6_math::gfMulXorRegion(data[x].bytes.data(), data[c].bytes.data(),
                                               qCoeffOf(c), maxCol);
                }
            }
            const uint8_t invCx = gfDiv(1, cx);
            raid6_math::gfMulRegion(data[x].bytes.data(), data[x].bytes.data(), invCx, maxCol);
        } else if (nparity >= 3 && data[2].ok && data[2].parity) {
            const uint8_t crx = rCoeffOf(x);
            if (crx == 0) return false;
            std::memcpy(data[x].bytes.data(), data[2].bytes.data(), maxCol);
            for (uint64_t c = nparity; c < acols; ++c) {
                if (c != x) {
                    raid6_math::gfMulXorRegion(data[x].bytes.data(), data[c].bytes.data(),
                                               rCoeffOf(c), maxCol);
                }
            }
            const uint8_t invCrx = gfDiv(1, crx);
            raid6_math::gfMulRegion(data[x].bytes.data(), data[x].bytes.data(), invCrx, maxCol);
        } else {
            return false;
        }
    } else if (missingData.size() == 2) {
        const unsigned x = missingData[0], y = missingData[1];
        const uint8_t cx = qCoeffOf(x), cy = qCoeffOf(y);
        const uint8_t rxCoefX = rCoeffOf(x), rxCoefY = rCoeffOf(y);
        if (data[0].ok && nparity >= 2 && data[1].ok) {
            const uint8_t denom = static_cast<uint8_t>(cx ^ cy);
            if (denom == 0) return false;
            std::vector<uint8_t> px = data[0].bytes;
            std::vector<uint8_t> qx = data[1].bytes;
            for (uint64_t c = nparity; c < acols; ++c) {
                if (c == x || c == y) continue;
                raid6_math::xorRegion(px.data(), data[c].bytes.data(), maxCol);
                raid6_math::gfMulXorRegion(qx.data(), data[c].bytes.data(), qCoeffOf(c), maxCol);
            }
            const uint8_t invD = gfDiv(1, denom);
            raid6_math::gfMulRegion(data[x].bytes.data(), px.data(), zfsGfMul(cy, invD), maxCol);
            raid6_math::gfMulXorRegion(data[x].bytes.data(), qx.data(), invD, maxCol);
            std::memcpy(data[y].bytes.data(), px.data(), maxCol);
            raid6_math::xorRegion(data[y].bytes.data(), data[x].bytes.data(), maxCol);
        } else if (data[0].ok && nparity >= 3 && data[2].ok) {
            const uint8_t denom = static_cast<uint8_t>(rxCoefX ^ rxCoefY);
            if (denom == 0) return false;
            std::vector<uint8_t> px = data[0].bytes;
            std::vector<uint8_t> rx = data[2].bytes;
            for (uint64_t c = nparity; c < acols; ++c) {
                if (c == x || c == y) continue;
                raid6_math::xorRegion(px.data(), data[c].bytes.data(), maxCol);
                raid6_math::gfMulXorRegion(rx.data(), data[c].bytes.data(), rCoeffOf(c), maxCol);
            }
            const uint8_t invD = gfDiv(1, denom);
            raid6_math::gfMulRegion(data[x].bytes.data(), px.data(), zfsGfMul(rxCoefY, invD), maxCol);
            raid6_math::gfMulXorRegion(data[x].bytes.data(), rx.data(), invD, maxCol);
            std::memcpy(data[y].bytes.data(), px.data(), maxCol);
            raid6_math::xorRegion(data[y].bytes.data(), data[x].bytes.data(), maxCol);
        } else if (nparity >= 3 && data[1].ok && data[2].ok) {
            const uint8_t denom = zfsGfMul(cx, static_cast<uint8_t>(cx ^ cy));
            if (denom == 0 || cy == 0) return false;
            std::vector<uint8_t> qx = data[1].bytes;
            std::vector<uint8_t> rx = data[2].bytes;
            for (uint64_t c = nparity; c < acols; ++c) {
                if (c == x || c == y) continue;
                raid6_math::gfMulXorRegion(qx.data(), data[c].bytes.data(), qCoeffOf(c), maxCol);
                raid6_math::gfMulXorRegion(rx.data(), data[c].bytes.data(), rCoeffOf(c), maxCol);
            }
            const uint8_t invD = gfDiv(1, denom);
            raid6_math::gfMulRegion(data[x].bytes.data(), qx.data(), zfsGfMul(cy, invD), maxCol);
            raid6_math::gfMulXorRegion(data[x].bytes.data(), rx.data(), invD, maxCol);
            std::memcpy(data[y].bytes.data(), qx.data(), maxCol);
            raid6_math::gfMulXorRegion(data[y].bytes.data(), data[x].bytes.data(), cx, maxCol);
            raid6_math::gfMulRegion(data[y].bytes.data(), data[y].bytes.data(), gfDiv(1, cy), maxCol);
        } else {
            return false;
        }
    } else {
        if (nparity < 3 || !data[0].ok || !data[1].ok || !data[2].ok) return false;
        const unsigned x = missingData[0], y = missingData[1], z = missingData[2];
        const uint8_t a = qCoeffOf(x), b = qCoeffOf(y), c3 = qCoeffOf(z);
        const uint8_t denomX = zfsGfMul(static_cast<uint8_t>(a ^ b), static_cast<uint8_t>(a ^ c3));
        const uint8_t denomY = zfsGfMul(static_cast<uint8_t>(b ^ a), static_cast<uint8_t>(b ^ c3));
        if (denomX == 0 || denomY == 0) return false;
        std::vector<uint8_t> px = data[0].bytes;
        std::vector<uint8_t> qx = data[1].bytes;
        std::vector<uint8_t> rx = data[2].bytes;
        for (uint64_t col = nparity; col < acols; ++col) {
            if (col == x || col == y || col == z) continue;
            raid6_math::xorRegion(px.data(), data[col].bytes.data(), maxCol);
            raid6_math::gfMulXorRegion(qx.data(), data[col].bytes.data(), qCoeffOf(col), maxCol);
            raid6_math::gfMulXorRegion(rx.data(), data[col].bytes.data(), rCoeffOf(col), maxCol);
        }
        const uint8_t invDX = gfDiv(1, denomX);
        const uint8_t invDY = gfDiv(1, denomY);
        const uint8_t bc = zfsGfMul(b, c3);
        const uint8_t bXorC = static_cast<uint8_t>(b ^ c3);
        const uint8_t ac = zfsGfMul(a, c3);
        const uint8_t aXorC = static_cast<uint8_t>(a ^ c3);

        raid6_math::gfMulRegion(data[x].bytes.data(), px.data(), zfsGfMul(bc, invDX), maxCol);
        raid6_math::gfMulXorRegion(data[x].bytes.data(), qx.data(), zfsGfMul(bXorC, invDX), maxCol);
        raid6_math::gfMulXorRegion(data[x].bytes.data(), rx.data(), invDX, maxCol);

        raid6_math::gfMulRegion(data[y].bytes.data(), px.data(), zfsGfMul(ac, invDY), maxCol);
        raid6_math::gfMulXorRegion(data[y].bytes.data(), qx.data(), zfsGfMul(aXorC, invDY), maxCol);
        raid6_math::gfMulXorRegion(data[y].bytes.data(), rx.data(), invDY, maxCol);

        std::memcpy(data[z].bytes.data(), px.data(), maxCol);
        raid6_math::xorRegion(data[z].bytes.data(), data[x].bytes.data(), maxCol);
        raid6_math::xorRegion(data[z].bytes.data(), data[y].bytes.data(), maxCol);
    }
    for (unsigned x : missingData) data[x].ok = true;

    std::vector<uint8_t> blob;
    for (uint64_t c = nparity; c < acols; ++c) {
        const size_t take = static_cast<size_t>(cols[c].bytes);
        blob.insert(blob.end(), data[c].bytes.begin(),
                    data[c].bytes.begin() + std::min<size_t>(take, data[c].bytes.size()));
    }
    if (blob.size() < psizeBytes) return false;
    blob.resize(static_cast<size_t>(psizeBytes));
    out = std::move(blob);
    return true;
}

// ---- vdev label nvlist -----------------------------------------------------

// vdev label layout: 8 KiB pad + 8 KiB boot environment, then the 112 KiB
// vdev_phys area whose head is the XDR nvlist (pool config). Trailing
// zeros terminate the parse naturally.
bool readVdevLabelNvlist(DiskReader& reader, uint64_t partStart,
                         std::vector<std::pair<std::string, NvValue>>& out,
                         std::string& err) {
    const uint64_t phys = partStart + 16 * 1024;
    std::vector<uint8_t> blob(64 * 1024);
    auto res = reader.readBytes(phys, static_cast<uint32_t>(blob.size()), blob.data());
    if (!res.success || res.bytesRead < 1024) {
        err = "vdev label unreadable";
        return false;
    }
    return parseNvlist(blob.data(), res.bytesRead, out, err);
}

// Geometry pipeline used by the multi-disk scan path: read the label of
// child 0, descend into vdev_tree, extract raidz geometry.
bool probeRaidzGeometry(DiskReader& reader, uint64_t partStart,
                        ZfsRaidzGeometry& geom) {
    std::vector<std::pair<std::string, NvValue>> nv;
    std::string err;
    if (!readVdevLabelNvlist(reader, partStart, nv, err)) return false;
    const NvValue* tree = nullptr;
    for (const auto& kv : nv)
        if (kv.first == "vdev_tree") tree = &kv.second;
    if (!tree || tree->kind != NvValue::kNvlist) return false;
    return parseRaidzGeometry(tree->nvlistBytes, geom, err);
}

// ---- VirtualVolume assembly ------------------------------------------------

// The whole raidz pool presented as one synthetic single vdev: the label
// window below 4 MiB is served from child 0 verbatim (labels are replicated
// across children, so any present child would do), and everything at or
// above the data start is a stripe-translated raidz block read. Reads are
// always whole-blkptr-sized in the ZFS scan and recovery paths, so the
// geometry of every request is fully determined by (offset, length).
ZfsRaidzVolume::ZfsRaidzVolume(std::vector<std::shared_ptr<DiskReader>> children,
                               std::vector<uint64_t> partStarts,
                               const ZfsRaidzGeometry& geom)
    : children_(std::move(children)), partStarts_(std::move(partStarts)), geom_(geom) {
    for (const auto& c : children_) rawChildren_.push_back(c.get());
    uint64_t minChild = 0;
    for (size_t i = 0; i < children_.size(); ++i) {
        const auto& c = children_[i];
        if (!c) continue;
        const uint64_t rawSz = c->getDiskSize();
        const uint64_t pStart = i < partStarts_.size() ? partStarts_[i] : 0;
        const uint64_t sz = rawSz > pStart ? rawSz - pStart : 0;
        if (!minChild || (sz && sz < minChild)) minChild = sz;
    }
    const uint64_t dataCols = geom_.dcols > geom_.nparity
                                  ? geom_.dcols - geom_.nparity : 1;
    capacity_ = minChild > kDataStart
                    ? kDataStart + (minChild - kDataStart) * dataCols
                    : 0;
}

std::vector<uint8_t> ZfsRaidzVolume::read(size_t offset, size_t length) const {
    if (length == 0) return {};
    if (offset < kDataStart) {
        // Label/uberblock window: child 0 holds the authoritative copy and
        // every healthy child mirrors it. Reads never cross into the data
        // area in practice (labels end at 256 KiB).
        for (size_t i = 0; i < rawChildren_.size(); ++i) {
            auto* c = rawChildren_[i];
            if (!c) continue;
            const uint64_t pStart = i < partStarts_.size() ? partStarts_[i] : 0;
            std::vector<uint8_t> buf(length);
            auto res = c->readBytes(pStart + offset, static_cast<uint32_t>(length), buf.data());
            if (res.success && res.bytesRead == length) return buf;
        }
        return {};
    }
    const uint64_t byteOff = static_cast<uint64_t>(offset) - kDataStart;
    if (byteOff % 512 != 0) return {};
    std::vector<uint8_t> out;
    if (!raidzReadPhysical(rawChildren_, partStarts_, geom_, byteOff >> 9, length, out))
        return {};
    return out;
}

std::shared_ptr<VirtualVolume> assembleZfsRaidzVolume(
    std::vector<std::shared_ptr<DiskReader>> children, std::vector<uint64_t> partStarts,
    const ZfsRaidzGeometry& geom) {
    if (children.empty() || geom.nparity == 0 || geom.dcols == 0) return nullptr;
    return std::make_shared<ZfsRaidzVolume>(std::move(children),
                                            std::move(partStarts), geom);
}

namespace {

// Probe where a ZFS vdev label begins on a disk image: check offset 0 first
// (bare partition image), then scan GPT partitions (512B and 4096B LBA sizes),
// prioritizing Solaris/Linux/macOS ZFS (6A898CC3-...) and FreeBSD ZFS
// (516E7CBA-...) partition type GUIDs before checking any other GPT partition.
bool probeZfsPartitionStart(DiskReader& reader, uint64_t& partStartOut) {
    partStartOut = 0;
    std::vector<std::pair<std::string, NvValue>> nv;
    std::string nvErr;
    if (readVdevLabelNvlist(reader, 0, nv, nvErr)) {
        partStartOut = 0;
        return true;
    }

    static const uint8_t kZfsSolarisLinuxGuid[16] = {
        0xC3, 0x8C, 0x89, 0x6A, 0xD2, 0x1D, 0xB2, 0x11,
        0x99, 0xA6, 0x08, 0x00, 0x20, 0x73, 0x66, 0x31,
    };
    static const uint8_t kZfsFreeBsdGuid[16] = {
        0xBA, 0x7C, 0x6E, 0x51, 0xCF, 0x6E, 0xD6, 0x11,
        0x8F, 0xF8, 0x00, 0x02, 0x2D, 0x09, 0x71, 0x2B,
    };

    const uint64_t diskSize = reader.getDiskSize();
    std::vector<std::pair<uint64_t, uint64_t>> zfsTyped;
    std::vector<std::pair<uint64_t, uint64_t>> otherParts;

    for (uint64_t lbaBytes : {uint64_t{512}, uint64_t{4096}}) {
        uint8_t hdr[512]{};
        if (diskSize < lbaBytes + 512) continue;
        auto hRes = reader.readBytes(lbaBytes, 512, hdr);
        if (!hRes.success || hRes.bytesRead < 512 || std::memcmp(hdr, "EFI PART", 8) != 0) {
            continue;
        }
        uint64_t entryLba = 0;
        uint32_t numEntries = 0, entrySize = 0;
        std::memcpy(&entryLba, hdr + 72, 8);
        std::memcpy(&numEntries, hdr + 80, 4);
        std::memcpy(&entrySize, hdr + 84, 4);
        if (entrySize < 128 || entrySize > 512 || numEntries == 0) continue;
        if (numEntries > 4096) numEntries = 4096;
        if (entryLba > UINT64_MAX / lbaBytes) continue;
        const uint64_t tableOff = entryLba * lbaBytes;
        for (uint32_t i = 0; i < numEntries; ++i) {
            const uint64_t entOff = tableOff + static_cast<uint64_t>(i) * entrySize;
            if (entOff >= diskSize || entrySize > diskSize - entOff) break;
            uint8_t ent[512]{};
            auto eRes = reader.readBytes(entOff, entrySize, ent);
            if (!eRes.success || eRes.bytesRead < 128) break;
            bool empty = true;
            for (int k = 0; k < 16; ++k) {
                if (ent[k] != 0) {
                    empty = false;
                    break;
                }
            }
            if (empty) continue;
            uint64_t firstLba = 0, lastLba = 0;
            std::memcpy(&firstLba, ent + 32, 8);
            std::memcpy(&lastLba, ent + 40, 8);
            if (lastLba < firstLba || firstLba > UINT64_MAX / lbaBytes) continue;
            const uint64_t startOff = firstLba * lbaBytes;
            const uint64_t sectors = lastLba - firstLba + 1;
            if (sectors > UINT64_MAX / lbaBytes) continue;
            const uint64_t partBytes = sectors * lbaBytes;
            if (startOff >= diskSize || partBytes < kLabelSize || startOff > diskSize - kLabelSize) continue;
            const bool isZfsGuid =
                std::memcmp(ent, kZfsSolarisLinuxGuid, 16) == 0 ||
                std::memcmp(ent, kZfsFreeBsdGuid, 16) == 0;
            if (isZfsGuid) zfsTyped.push_back({startOff, std::min<uint64_t>(partBytes, diskSize - startOff)});
            else otherParts.push_back({startOff, std::min<uint64_t>(partBytes, diskSize - startOff)});
        }
        if (!zfsTyped.empty() || !otherParts.empty()) break;
    }

    auto tryList = [&](const std::vector<std::pair<uint64_t, uint64_t>>& parts) -> bool {
        for (const auto& pr : parts) {
            nv.clear();
            if (readVdevLabelNvlist(reader, pr.first, nv, nvErr)) {
                partStartOut = pr.first;
                return true;
            }
            if (scanUberblocks(reader, pr.first, pr.second).found) {
                partStartOut = pr.first;
                return true;
            }
        }
        return false;
    };
    if (tryList(zfsTyped) || tryList(otherParts)) return true;
    if (scanUberblocks(reader, 0, diskSize).found) {
        partStartOut = 0;
        return true;
    }
    return false;
}

} // namespace

// Evidence-file entry mirroring the Storage Spaces one: open every child
// image, probe GPT partitions (or raw offset 0), read each member's vdev label,
// and order children using their label `guid` matched against `vdev_tree` leaf
// `children` GUID order (falling back to positional order for fixtures without
// per-disk top-level GUIDs).
std::shared_ptr<VirtualVolume> assembleZfsRaidzFromEvidencePaths(
    const std::vector<std::string>& paths, std::string& err) {
    if (paths.size() < 2 || paths.size() > 32) {
        err = "a raidz set needs 2 to 32 member images";
        return nullptr;
    }
    struct ProbedMember {
        std::shared_ptr<DiskReader> reader;
        uint64_t partStart = 0;
        uint64_t diskGuid = 0;
    };
    std::vector<ProbedMember> probed(paths.size());
    size_t firstPresent = std::string::npos;
    bool haveGeom = false;
    ZfsRaidzGeometry geom;
    std::vector<uint64_t> leafGuids;

    for (size_t i = 0; i < paths.size(); ++i) {
        const std::string& path = paths[i];
        if (path.empty() || path == "missing" || path == "missing-" + std::to_string(i)) {
            continue;
        }
        if (path.size() > 4096 || !isEvidenceImagePath(path)) {
            err = "raidz members must be local image files: " + path;
            return nullptr;
        }
        auto reader = std::make_shared<DiskReader>();
        std::string openErr;
        if (!reader->attachEvidenceImage(path, &openErr)) {
            err = "cannot open raidz member: " + path;
            return nullptr;
        }
        if (firstPresent == std::string::npos) firstPresent = i;

        uint64_t partStart = 0;
        (void)probeZfsPartitionStart(*reader, partStart);
        probed[i].partStart = partStart;

        std::vector<std::pair<std::string, NvValue>> nv;
        std::string nvErr;
        if (readVdevLabelNvlist(*reader, partStart, nv, nvErr)) {
            if (const NvValue* g = nvFind(nv, "guid"); g && g->kind == NvValue::kU64) {
                probed[i].diskGuid = g->u64;
            }
            if (!haveGeom) {
                const NvValue* tree = nvFind(nv, "vdev_tree");
                if (tree && tree->kind == NvValue::kNvlist) {
                    std::string gErr;
                    ZfsRaidzGeometry candGeom;
                    std::vector<uint64_t> candLeafGuids;
                    if (parseRaidzGeometryAndLeafGuids(tree->nvlistBytes, candGeom, candLeafGuids, gErr)) {
                        geom = candGeom;
                        leafGuids = std::move(candLeafGuids);
                        haveGeom = true;
                    }
                }
            }
        }
        probed[i].reader = std::move(reader);
    }
    if (firstPresent == std::string::npos) {
        err = "every raidz member is missing";
        return nullptr;
    }
    if (!haveGeom) {
        err = "no raidz vdev_tree in the member ZFS labels";
        return nullptr;
    }

    // Check if leaf child GUIDs are fully populated and unique, and at least
    // one present disk advertises a matching top-level label `guid`.
    bool canOrderByGuid = (leafGuids.size() == geom.dcols);
    if (canOrderByGuid) {
        for (size_t i = 0; i < leafGuids.size(); ++i) {
            if (leafGuids[i] == 0) {
                canOrderByGuid = false;
                break;
            }
            for (size_t j = i + 1; j < leafGuids.size(); ++j) {
                if (leafGuids[i] == leafGuids[j]) {
                    canOrderByGuid = false;
                    break;
                }
            }
        }
    }
    bool anyDiskHasGuid = false;
    if (canOrderByGuid) {
        for (const auto& m : probed) {
            if (m.reader && m.diskGuid != 0) {
                anyDiskHasGuid = true;
                break;
            }
        }
    }

    std::vector<std::shared_ptr<DiskReader>> orderedReaders;
    std::vector<uint64_t> orderedPartStarts;

    if (canOrderByGuid && anyDiskHasGuid) {
        if (paths.size() > geom.dcols) {
            err = "raidz member count exceeds vdev_tree child count (" + std::to_string(geom.dcols) + ")";
            return nullptr;
        }
        orderedReaders.assign(geom.dcols, nullptr);
        orderedPartStarts.assign(geom.dcols, 0);
        for (size_t i = 0; i < probed.size(); ++i) {
            if (!probed[i].reader) continue;
            if (probed[i].diskGuid == 0) {
                err = "raidz member missing label guid while ordering by vdev_tree guid";
                return nullptr;
            }
            size_t targetSlot = std::string::npos;
            for (size_t s = 0; s < leafGuids.size(); ++s) {
                if (leafGuids[s] == probed[i].diskGuid) {
                    targetSlot = s;
                    break;
                }
            }
            if (targetSlot == std::string::npos) {
                err = "raidz member guid not found in vdev_tree children";
                return nullptr;
            }
            if (orderedReaders[targetSlot]) {
                err = "duplicate raidz member guid";
                return nullptr;
            }
            orderedReaders[targetSlot] = probed[i].reader;
            orderedPartStarts[targetSlot] = probed[i].partStart;
        }
    } else {
        if (geom.dcols != probed.size()) {
            err = "raidz child count (" + std::to_string(geom.dcols) +
                  ") does not match the member count — use the missing token for absent children";
            return nullptr;
        }
        orderedReaders.reserve(probed.size());
        orderedPartStarts.reserve(probed.size());
        for (auto& m : probed) {
            orderedReaders.push_back(std::move(m.reader));
            orderedPartStarts.push_back(m.partStart);
        }
    }

    // parity can rebuild at most nparity gaps
    size_t gaps = 0;
    for (const auto& r : orderedReaders)
        if (!r) ++gaps;
    if (gaps > geom.nparity) {
        err = "too many missing children for raidz" + std::to_string(geom.nparity);
        return nullptr;
    }
    return assembleZfsRaidzVolume(std::move(orderedReaders), std::move(orderedPartStarts), geom);
}

ZfsPoolVolume::ZfsPoolVolume(std::vector<std::shared_ptr<DiskReader>> readers,
                             std::vector<uint64_t> vdevIds,
                             std::vector<uint64_t> partStarts)
    : owned_(std::move(readers)) {
    uint64_t cursor = 0;
    for (size_t i = 0; i < owned_.size(); ++i) {
        if (!owned_[i]) continue;
        const uint64_t sz = owned_[i]->getDiskSize();
        const uint64_t ps = (i < partStarts.size()) ? partStarts[i] : 0;
        const uint64_t vid = (i < vdevIds.size()) ? vdevIds[i] : static_cast<uint64_t>(i);
        if (sources_.empty()) primaryPartSize_ = sz > ps ? (sz - ps) : sz;
        sources_.push_back({vid, owned_[i].get(), ps});
        linearBases_.push_back(cursor);
        vdevSizes_.push_back(sz);
        cursor += ((sz + 511ull) / 512ull) * 512ull;
    }
    totalCapacity_ = cursor;
}

uint64_t ZfsPoolVolume::vdevLinearBase(uint64_t vdevId) const {
    for (size_t i = 0; i < sources_.size(); ++i) {
        if (sources_[i].vdevId == vdevId) return linearBases_[i];
    }
    return 0;
}

std::vector<uint8_t> ZfsPoolVolume::read(size_t offset, size_t length) const {
    if (length == 0 || offset >= totalCapacity_) return {};
    const size_t want = static_cast<size_t>(std::min<uint64_t>(length, totalCapacity_ - offset));
    std::vector<uint8_t> out(want, 0);
    size_t done = 0;
    while (done < want) {
        const uint64_t cur = static_cast<uint64_t>(offset) + done;
        bool matched = false;
        for (size_t i = 0; i < sources_.size(); ++i) {
            if (cur >= linearBases_[i] && cur < linearBases_[i] + vdevSizes_[i]) {
                const uint64_t localOff = cur - linearBases_[i];
                const size_t take = static_cast<size_t>(
                    std::min<uint64_t>(want - done, vdevSizes_[i] - localOff));
                if (sources_[i].reader) {
                    auto res = sources_[i].reader->readBytes(localOff, static_cast<uint32_t>(take),
                                                             out.data() + done);
                    if (!res.success) return {};
                }
                done += take;
                matched = true;
                break;
            }
        }
        if (!matched) break;
    }
    return out;
}

std::shared_ptr<VirtualVolume> assembleZfsPoolFromEvidencePaths(
    const std::vector<std::string>& paths, std::string& err) {
    // 1. Prefer RAID-Z assembly when labels declare a raidz vdev_tree.
    std::string raidzErr;
    if (auto rz = assembleZfsRaidzFromEvidencePaths(paths, raidzErr)) {
        return rz;
    }
    // 2. Otherwise assemble a multi-vdev striped/concat ZfsPoolVolume.
    if (paths.empty() || paths.size() > 32) {
        err = "a ZFS pool requires 1 to 32 member images";
        return nullptr;
    }
    std::vector<std::shared_ptr<DiskReader>> readers;
    std::vector<uint64_t> vdevIds;
    std::vector<uint64_t> partStarts;
    bool anyValidZfs = false;
    for (size_t i = 0; i < paths.size(); ++i) {
        const std::string& path = paths[i];
        if (path.empty() || path == "missing") continue;
        if (path.size() > 4096 || !isEvidenceImagePath(path)) {
            err = "ZFS pool members must be local image files: " + path;
            return nullptr;
        }
        auto r = std::make_shared<DiskReader>();
        std::string openErr;
        if (!r->attachEvidenceImage(path, &openErr)) {
            err = "cannot open ZFS member: " + path;
            return nullptr;
        }
        uint64_t partStart = 0;
        (void)probeZfsPartitionStart(*r, partStart);
        uint64_t vid = static_cast<uint64_t>(i);
        std::vector<std::pair<std::string, NvValue>> nv;
        std::string nvErr;
        if (readVdevLabelNvlist(*r, partStart, nv, nvErr)) {
            anyValidZfs = true;
            for (const auto& kv : nv) {
                if (kv.first == "vdev_tree" && kv.second.kind == NvValue::kNvlist) {
                    std::vector<std::pair<std::string, NvValue>> vt;
                    if (parseNvlist(kv.second.nvlistBytes.data(), kv.second.nvlistBytes.size(), vt, nvErr)) {
                        for (const auto& tk : vt) {
                            if (tk.first == "id" && tk.second.kind == NvValue::kU64) vid = tk.second.u64;
                        }
                    }
                }
            }
        } else {
            const uint64_t pSize = r->getDiskSize() > partStart ? r->getDiskSize() - partStart : 0;
            UberScan ub = scanUberblocks(*r, partStart, pSize);
            if (ub.found) anyValidZfs = true;
        }
        readers.push_back(std::move(r));
        vdevIds.push_back(vid);
        partStarts.push_back(partStart);
    }
    if (readers.empty() || !anyValidZfs) {
        err = raidzErr.empty() ? "no valid ZFS vdev labels or uberblocks found" : raidzErr;
        return nullptr;
    }
    return std::make_shared<ZfsPoolVolume>(std::move(readers), std::move(vdevIds), std::move(partStarts));
}

} // namespace zfs
} // namespace byteback
