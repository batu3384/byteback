// RAID-Z stripe translation and parity reconstruction for the ZFS recovery
// parser. Implements the deterministic on-disk mapping documented in
// OpenZFS vdev_raidz.c (vdev_raidz_map_alloc) — no heuristics: given the
// logical offset, psize, geometry and ashift the physical layout is fixed.

#include "fs/zfs_parser.h"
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
//   vdev_tree = { type="root", children=[ {type="raidz", nparity=N, id=T,
//                 children=[ {type="disk", guid=.., ashift=..}, ... ]} ] }
bool parseRaidzGeometry(const std::vector<uint8_t>& vdevTreeNvlist,
                        ZfsRaidzGeometry& out, std::string& err) {
    std::vector<std::pair<std::string, NvValue>> root;
    if (!parseNvlist(vdevTreeNvlist.data(), vdevTreeNvlist.size(), root, err))
        return false;
    const NvValue* children = nvFind(root, "children");
    if (!children || children->kind != NvValue::kNvlistArray) {
        err = "vdev_tree has no children array";
        return false;
    }
    for (const auto& topBytes : splitNvlistArray(children->nvlistBytes)) {
        std::vector<std::pair<std::string, NvValue>> top;
        if (!parseNvlist(topBytes.data(), topBytes.size(), top, err)) continue;
        const NvValue* type = nvFind(top, "type");
        if (!type || type->kind != NvValue::kStr) continue;
        if (type->str == "raidz") {
            const NvValue* np = nvFind(top, "nparity");
            const NvValue* id = nvFind(top, "id");
            const NvValue* kids = nvFind(top, "children");
            if (!np || np->kind != NvValue::kU64 || !kids ||
                kids->kind != NvValue::kNvlistArray) {
                err = "raidz vdev missing nparity or children";
                return false;
            }
            out.nparity = static_cast<uint32_t>(np->u64);
            if (id && id->kind == NvValue::kU64) out.vdevId = id->u64;
            auto leaves = splitNvlistArray(kids->nvlistBytes);
            out.dcols = static_cast<uint32_t>(leaves.size());
            // ashift from the first leaf (children share it on real pools)
            out.ashift = 9;
            if (!leaves.empty()) {
                std::vector<std::pair<std::string, NvValue>> leaf;
                if (parseNvlist(leaves[0].data(), leaves[0].size(), leaf, err)) {
                    const NvValue* as = nvFind(leaf, "ashift");
                    if (as && as->kind == NvValue::kU64 && as->u64 >= 9 && as->u64 <= 16)
                        out.ashift = static_cast<uint32_t>(as->u64);
                }
            }
            if (out.nparity < 1 || out.nparity > 3 || out.dcols <= out.nparity) {
                err = "implausible raidz geometry";
                return false;
            }
            return true;
        }
    }
    err = "no raidz vdev in tree";
    return false;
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

    // Reconstruction per OpenZFS vdev_raidz.c:
    // Full rows [0, fullBytes) span all `ndata = acols - nparity` data columns
    // with Q Horner exponent `ndata - 1 - di`. When q > 0 && r > 0, the final
    // partial row [fullBytes, maxCol) spans ONLY the first `r` data columns
    // (c = nparity .. nparity + r - 1), so its Horner exponent is `r - 1 - di`!
    const uint64_t ndata = acols - nparity;
    for (uint64_t c = 0; c < acols; ++c) {
        if (!data[c].ok) data[c].bytes.assign(maxCol, 0);
        else if (data[c].bytes.size() < maxCol)
            data[c].bytes.resize(maxCol, 0);
    }

    struct RowSegment {
        size_t start;
        size_t end;
        uint64_t segDataCols;
    };
    std::vector<RowSegment> segments;
    const size_t fullBytes = static_cast<size_t>(q * secSize);
    if (q > 0 && r > 0 && fullBytes < maxCol) {
        segments.push_back({0, fullBytes, ndata});
        segments.push_back({fullBytes, maxCol, r});
    } else {
        segments.push_back({0, maxCol, ndata});
    }

    for (const RowSegment& seg : segments) {
        const uint64_t segAcols = nparity + seg.segDataCols;
        std::vector<unsigned> segMissing;
        for (unsigned x : missingData) {
            if (x < segAcols) segMissing.push_back(x);
        }
        if (segMissing.empty()) continue;

        auto coeffOf = [&](uint64_t c) -> uint8_t {
            const uint64_t di = c - nparity;
            return zfsGfPow2(static_cast<unsigned>(seg.segDataCols - 1 - di));
        };

        if (segMissing.size() == 1) {
            const unsigned x = segMissing[0];
            if (data[0].ok && data[0].parity) {
                for (size_t i = seg.start; i < seg.end; ++i) {
                    uint8_t acc = data[0].bytes[i];
                    for (uint64_t c = nparity; c < segAcols; ++c) {
                        if (c != x) acc ^= data[c].bytes[i];
                    }
                    data[x].bytes[i] = acc;
                }
            } else if (nparity >= 2 && data[1].ok && data[1].parity) {
                const uint8_t cx = coeffOf(x);
                if (cx == 0) return false;
                for (size_t i = seg.start; i < seg.end; ++i) {
                    uint8_t qx = data[1].bytes[i];
                    for (uint64_t c = nparity; c < segAcols; ++c) {
                        if (c != x) qx ^= zfsGfMul(coeffOf(c), data[c].bytes[i]);
                    }
                    data[x].bytes[i] = gfDiv(qx, cx);
                }
            } else if (nparity >= 3 && data[2].ok && data[2].parity) {
                const uint8_t cx = coeffOf(x);
                const uint8_t crx = zfsGfMul(cx, cx);
                if (crx == 0) return false;
                for (size_t i = seg.start; i < seg.end; ++i) {
                    uint8_t rx = data[2].bytes[i];
                    for (uint64_t c = nparity; c < segAcols; ++c) {
                        if (c == x) continue;
                        const uint8_t cq = coeffOf(c);
                        rx ^= zfsGfMul(zfsGfMul(cq, cq), data[c].bytes[i]);
                    }
                    data[x].bytes[i] = gfDiv(rx, crx);
                }
            } else {
                return false;
            }
        } else if (segMissing.size() == 2) {
            const unsigned x = segMissing[0], y = segMissing[1];
            const uint8_t cx = coeffOf(x), cy = coeffOf(y);
            const uint8_t rxCoefX = zfsGfMul(cx, cx), rxCoefY = zfsGfMul(cy, cy);
            if (data[0].ok && nparity >= 2 && data[1].ok) {
                const uint8_t denom = cx ^ cy;
                if (denom == 0) return false;
                for (size_t i = seg.start; i < seg.end; ++i) {
                    uint8_t px = data[0].bytes[i], qx = data[1].bytes[i];
                    for (uint64_t c = nparity; c < segAcols; ++c) {
                        if (c == x || c == y) continue;
                        px ^= data[c].bytes[i];
                        qx ^= zfsGfMul(coeffOf(c), data[c].bytes[i]);
                    }
                    const uint8_t ox = gfDiv(static_cast<uint8_t>(qx ^ zfsGfMul(cy, px)), denom);
                    data[x].bytes[i] = ox;
                    data[y].bytes[i] = static_cast<uint8_t>(px ^ ox);
                }
            } else if (data[0].ok && nparity >= 3 && data[2].ok) {
                const uint8_t denom = rxCoefX ^ rxCoefY;
                if (denom == 0) return false;
                for (size_t i = seg.start; i < seg.end; ++i) {
                    uint8_t px = data[0].bytes[i], rx = data[2].bytes[i];
                    for (uint64_t c = nparity; c < segAcols; ++c) {
                        if (c == x || c == y) continue;
                        const uint8_t cq = coeffOf(c);
                        px ^= data[c].bytes[i];
                        rx ^= zfsGfMul(zfsGfMul(cq, cq), data[c].bytes[i]);
                    }
                    const uint8_t ox = gfDiv(static_cast<uint8_t>(rx ^ zfsGfMul(rxCoefY, px)), denom);
                    data[x].bytes[i] = ox;
                    data[y].bytes[i] = static_cast<uint8_t>(px ^ ox);
                }
            } else if (nparity >= 3 && data[1].ok && data[2].ok) {
                const uint8_t denom = zfsGfMul(cx, static_cast<uint8_t>(cx ^ cy));
                if (denom == 0 || cy == 0) return false;
                for (size_t i = seg.start; i < seg.end; ++i) {
                    uint8_t qx = data[1].bytes[i], rx = data[2].bytes[i];
                    for (uint64_t c = nparity; c < segAcols; ++c) {
                        if (c == x || c == y) continue;
                        const uint8_t cq = coeffOf(c);
                        qx ^= zfsGfMul(cq, data[c].bytes[i]);
                        rx ^= zfsGfMul(zfsGfMul(cq, cq), data[c].bytes[i]);
                    }
                    const uint8_t ox = gfDiv(static_cast<uint8_t>(rx ^ zfsGfMul(cy, qx)), denom);
                    data[x].bytes[i] = ox;
                    data[y].bytes[i] = gfDiv(static_cast<uint8_t>(qx ^ zfsGfMul(cx, ox)), cy);
                }
            } else {
                return false;
            }
        } else {
            if (nparity < 3 || !data[0].ok || !data[1].ok || !data[2].ok) return false;
            const unsigned x = segMissing[0], y = segMissing[1], z = segMissing[2];
            const uint8_t a = coeffOf(x), b = coeffOf(y), c3 = coeffOf(z);
            const uint8_t denomX = zfsGfMul(static_cast<uint8_t>(a ^ b), static_cast<uint8_t>(a ^ c3));
            const uint8_t denomY = zfsGfMul(static_cast<uint8_t>(b ^ a), static_cast<uint8_t>(b ^ c3));
            if (denomX == 0 || denomY == 0) return false;
            const uint8_t bc = zfsGfMul(b, c3);
            const uint8_t bXorC = static_cast<uint8_t>(b ^ c3);
            const uint8_t ac = zfsGfMul(a, c3);
            const uint8_t aXorC = static_cast<uint8_t>(a ^ c3);
            for (size_t i = seg.start; i < seg.end; ++i) {
                uint8_t px = data[0].bytes[i], qx = data[1].bytes[i], rx = data[2].bytes[i];
                for (uint64_t col = nparity; col < segAcols; ++col) {
                    if (col == x || col == y || col == z) continue;
                    const uint8_t d = data[col].bytes[i];
                    const uint8_t cq = coeffOf(col);
                    px ^= d;
                    qx ^= zfsGfMul(cq, d);
                    rx ^= zfsGfMul(zfsGfMul(cq, cq), d);
                }
                const uint8_t numX = static_cast<uint8_t>(rx ^ zfsGfMul(bXorC, qx) ^ zfsGfMul(bc, px));
                const uint8_t numY = static_cast<uint8_t>(rx ^ zfsGfMul(aXorC, qx) ^ zfsGfMul(ac, px));
                const uint8_t ox = gfDiv(numX, denomX);
                const uint8_t oy = gfDiv(numY, denomY);
                data[x].bytes[i] = ox;
                data[y].bytes[i] = oy;
                data[z].bytes[i] = static_cast<uint8_t>(px ^ ox ^ oy);
            }
        }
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

// Evidence-file entry mirroring the Storage Spaces one: open every child
// image, probe the raidz geometry off the first readable label, assemble.
// Children are matched by stripe position, so the caller passes images in
// any order — position comes from the vdev_tree child order, and a missing
// or unreadable member simply becomes a parity-rebuilt gap.
std::shared_ptr<VirtualVolume> assembleZfsRaidzFromEvidencePaths(
    const std::vector<std::string>& paths, std::string& err) {
    if (paths.size() < 2 || paths.size() > 32) {
        err = "a raidz set needs 2 to 32 member images";
        return nullptr;
    }
    // Members are positional in stripe order; the token "missing" marks a
    // degraded child rebuilt from parity. Geometry comes from the first
    // PRESENT member's label.
    std::vector<std::shared_ptr<DiskReader>> readers;
    size_t firstPresent = std::string::npos;
    for (size_t i = 0; i < paths.size(); ++i) {
        const std::string& path = paths[i];
        if (path.empty() || path == "missing" || path == "missing-" + std::to_string(i)) {
            readers.push_back(nullptr);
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
        readers.push_back(std::move(reader));
    }
    if (firstPresent == std::string::npos) {
        err = "every raidz member is missing";
        return nullptr;
    }
    ZfsRaidzGeometry geom;
    if (!probeRaidzGeometry(*readers[firstPresent], 0, geom)) {
        err = "no raidz vdev_tree in the member ZFS labels";
        return nullptr;
    }
    if (geom.dcols != readers.size()) {
        err = "raidz child count (" + std::to_string(geom.dcols) +
              ") does not match the member count — use the missing token for absent children";
        return nullptr;
    }
    // parity can rebuild at most nparity gaps
    size_t gaps = 0;
    for (const auto& r : readers)
        if (!r) ++gaps;
    if (gaps > geom.nparity) {
        err = "too many missing children for raidz" + std::to_string(geom.nparity);
        return nullptr;
    }
    std::vector<uint64_t> partStarts(readers.size(), 0);
    return assembleZfsRaidzVolume(readers, partStarts, geom);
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
        uint64_t vid = static_cast<uint64_t>(i);
        std::vector<std::pair<std::string, NvValue>> nv;
        std::string nvErr;
        if (readVdevLabelNvlist(*r, 0, nv, nvErr)) {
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
            UberScan ub = scanUberblocks(*r, 0, r->getDiskSize());
            if (ub.found) anyValidZfs = true;
        }
        readers.push_back(std::move(r));
        vdevIds.push_back(vid);
        partStarts.push_back(0);
    }
    if (readers.empty() || !anyValidZfs) {
        err = raidzErr.empty() ? "no valid ZFS vdev labels or uberblocks found" : raidzErr;
        return nullptr;
    }
    return std::make_shared<ZfsPoolVolume>(std::move(readers), std::move(vdevIds), std::move(partStarts));
}

} // namespace zfs
} // namespace byteback
