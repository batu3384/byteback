#include "scan/dedup_index.h"
#include <algorithm>

namespace byteback {

void DedupIndex::IntervalTree::clear() {
    nodes_.clear();
    root_ = kNull;
}

uint8_t DedupIndex::IntervalTree::nodeHeight(uint32_t idx) const {
    return idx == kNull ? 0u : nodes_[idx].height;
}

int DedupIndex::IntervalTree::balanceFactor(uint32_t idx) const {
    if (idx == kNull) return 0;
    return static_cast<int>(nodeHeight(nodes_[idx].left)) -
           static_cast<int>(nodeHeight(nodes_[idx].right));
}

void DedupIndex::IntervalTree::update(uint32_t idx) {
    Node& n = nodes_[idx];
    const uint8_t lh = nodeHeight(n.left);
    const uint8_t rh = nodeHeight(n.right);
    n.height = static_cast<uint8_t>(1u + (lh > rh ? lh : rh));
    uint64_t maxEnd = n.endSector;
    if (n.left != kNull && nodes_[n.left].subtreeMaxEnd > maxEnd) {
        maxEnd = nodes_[n.left].subtreeMaxEnd;
    }
    if (n.right != kNull && nodes_[n.right].subtreeMaxEnd > maxEnd) {
        maxEnd = nodes_[n.right].subtreeMaxEnd;
    }
    n.subtreeMaxEnd = maxEnd;
}

uint32_t DedupIndex::IntervalTree::rotateRight(uint32_t y) {
    const uint32_t x = nodes_[y].left;
    const uint32_t t2 = nodes_[x].right;
    nodes_[x].right = y;
    nodes_[y].left = t2;
    update(y);
    update(x);
    return x;
}

uint32_t DedupIndex::IntervalTree::rotateLeft(uint32_t x) {
    const uint32_t y = nodes_[x].right;
    const uint32_t t2 = nodes_[y].left;
    nodes_[y].left = x;
    nodes_[x].right = t2;
    update(x);
    update(y);
    return y;
}

uint32_t DedupIndex::IntervalTree::rebalance(uint32_t idx) {
    update(idx);
    const int bf = balanceFactor(idx);
    if (bf > 1) {
        if (balanceFactor(nodes_[idx].left) < 0) {
            nodes_[idx].left = rotateLeft(nodes_[idx].left);
        }
        return rotateRight(idx);
    }
    if (bf < -1) {
        if (balanceFactor(nodes_[idx].right) > 0) {
            nodes_[idx].right = rotateRight(nodes_[idx].right);
        }
        return rotateLeft(idx);
    }
    return idx;
}

uint32_t DedupIndex::IntervalTree::insertAt(uint32_t root, uint32_t newIdx) {
    if (root == kNull) return newIdx;
    const uint64_t newStart = nodes_[newIdx].startSector;
    const uint64_t newEnd = nodes_[newIdx].endSector;

    // Max AVL height for 2^32 nodes is <= 46; 128 gives ample margin.
    uint32_t path[128];
    uint8_t dir[128]; // 0 = left, 1 = right
    uint32_t depth = 0;

    uint32_t cur = root;
    while (cur != kNull) {
        path[depth] = cur;
        const Node& cn = nodes_[cur];
        const bool goLeft = (newStart < cn.startSector) ||
                            (newStart == cn.startSector && newEnd < cn.endSector);
        dir[depth] = goLeft ? 0u : 1u;
        ++depth;
        cur = goLeft ? cn.left : cn.right;
    }

    uint32_t child = newIdx;
    for (uint32_t i = depth; i > 0u; --i) {
        const uint32_t p = path[i - 1u];
        if (dir[i - 1u] == 0u) nodes_[p].left = child;
        else nodes_[p].right = child;
        child = rebalance(p);
    }
    return child;
}

void DedupIndex::IntervalTree::insert(uint64_t startSector, uint64_t endSector,
                                      std::string dupTarget) {
    if (endSector < startSector) endSector = startSector;
    if (nodes_.size() >= static_cast<size_t>(kNull)) return;
    const uint32_t idx = static_cast<uint32_t>(nodes_.size());
    Node n;
    n.startSector = startSector;
    n.endSector = endSector;
    n.subtreeMaxEnd = endSector;
    n.left = kNull;
    n.right = kNull;
    n.height = 1u;
    n.dupTarget = std::move(dupTarget);
    nodes_.push_back(std::move(n));
    root_ = insertAt(root_, idx);
}

void DedupIndex::clear() {
    metaTree_.clear();
    carveTree_.clear();
    storedCarves_.clear();
    contentHashes_.clear();
}

bool DedupIndex::isMetadataSource(const std::string& source) {
    if (source.empty()) return false;
    if (isCarveSource(source) || source == "carver_duplicate") return false;
    if (source == "usn_journal" || source == "usn_unread" || source == "ntfs_logfile" ||
        source == "ntfs_logfile_restart" || source == "ntfs_logfile_unread" ||
        source == "ntfs_mft_unread" || source == "probe_unread" ||
        source == "xfs_sb_unread" || source == "hfs_catalog_unread" ||
        source == "hfs_linear_unread" ||
        source == "apfs_nxsb_unread" || source == "apfs_block_unread" ||
        source == "apfs_linear_unread" ||
        source == "refs_supb_unread" ||
        source == "refs_page_unread" || source == "xfs_inode_unread" ||
        source == "xfs_bmap_unread" || source == "carver_unread") {
        return false;
    }
    return true;
}

bool DedupIndex::isCarveSource(const std::string& source) {
    return source == "carver" || source == "carver_bgc";
}

bool DedupIndex::isCarveFamilySource(const std::string& source) {
    return source.rfind("carver", 0) == 0 || source.rfind("raid_carver", 0) == 0;
}

bool DedupIndex::isStoredCarve(const FileRecord& fr) const {
    if (!isCarveFamilySource(fr.source)) return false;
    return storedCarves_.count(StoredCarveKey{fr.startSector, fr.startByteOffset, fr.sizeBytes}) != 0;
}

bool DedupIndex::sectorsOverlap(uint64_t aStart, uint64_t aEnd, uint64_t bStart, uint64_t bEnd) {
    if (aEnd < aStart) aEnd = aStart;
    if (bEnd < bStart) bEnd = bStart;
    return aStart <= bEnd && bStart <= aEnd;
}

uint64_t DedupIndex::overlapSectorCount(uint64_t aStart, uint64_t aEnd, uint64_t bStart, uint64_t bEnd) {
    if (!sectorsOverlap(aStart, aEnd, bStart, bEnd)) return 0;
    const uint64_t start = std::max<uint64_t>(aStart, bStart);
    const uint64_t end = std::min<uint64_t>(aEnd, bEnd);
    if (end < start) return 0ull;
    const uint64_t diff = end - start;
    return diff < UINT64_MAX ? (diff + 1ull) : UINT64_MAX;
}

bool DedupIndex::hasSubstantialOverlap(uint64_t aStart, uint64_t aEnd, uint64_t bStart, uint64_t bEnd) {
    if (aEnd < aStart) aEnd = aStart;
    if (bEnd < bStart) bEnd = bStart;
    if (aStart > bEnd || bStart > aEnd) return false;
    const uint64_t overlap = overlapSectorCount(aStart, aEnd, bStart, bEnd);
    const uint64_t diffA = aEnd - aStart;
    const uint64_t diffB = bEnd - bStart;
    const uint64_t spanA = diffA < UINT64_MAX ? (diffA + 1ull) : UINT64_MAX;
    const uint64_t spanB = diffB < UINT64_MAX ? (diffB + 1ull) : UINT64_MAX;
    const uint64_t minSpan = std::max<uint64_t>(1ull, std::min<uint64_t>(spanA, spanB));
    const uint64_t halfUp = (minSpan >> 1u) + (minSpan & 1ull);
    return overlap >= halfUp;
}

void DedupIndex::observe(const FileRecord& fr) {
    if (!isMetadataSource(fr.source)) return;
    if (fr.startSector == 0 && fr.endSector == 0 && fr.sizeBytes == 0) return;
    const uint64_t effEnd = fr.endSector > fr.startSector ? fr.endSector : fr.startSector;
    metaTree_.insert(fr.startSector, effEnd, fr.path.empty() ? fr.name : fr.path);
}

void DedupIndex::observeHydrationRow(uint64_t startSector, uint64_t endSector,
                                     uint64_t startByteOffset, uint64_t sizeBytes,
                                     int confidence, const std::string& source,
                                     const std::string& path, const std::string& name,
                                     const std::string& contentHash) {
    (void)confidence;
    if (isCarveFamilySource(source)) {
        storedCarves_.insert(StoredCarveKey{startSector, startByteOffset, sizeBytes});
    }
    if (isCarveSource(source)) {
        const uint64_t effEnd = endSector > startSector ? endSector : startSector;
        carveTree_.insert(startSector, effEnd);
        // Rehydrate exact-content dedup too: without the persisted hashes a
        // re-carved identical payload at disjoint sectors is stored twice.
        if (!contentHash.empty()) {
            contentHashes_.insert(ContentHashKey{contentHash, sizeBytes});
        }
    } else {
        if (!isMetadataSource(source)) return;
        if (startSector == 0 && endSector == 0 && sizeBytes == 0) return;
        const uint64_t effEnd = endSector > startSector ? endSector : startSector;
        metaTree_.insert(startSector, effEnd, path.empty() ? name : path);
    }
}

void DedupIndex::loadFromRecords(const std::vector<FileRecord>& records) {
    for (const auto& fr : records) {
        observeHydrationRow(fr.startSector, fr.endSector, fr.startByteOffset,
                            fr.sizeBytes, fr.confidence, fr.source,
                            fr.path, fr.name, fr.contentHash);
    }
}

void DedupIndex::ensureSorted() {
    // No-op: the augmented AVL interval trees stay balanced on every insert.
}

bool DedupIndex::overlapsExistingCarve(const FileRecord& fr) const {
    const uint64_t carveEnd = fr.endSector > fr.startSector ? fr.endSector : fr.startSector;
    const uint64_t carveDiff = carveEnd - fr.startSector;
    const uint64_t carveSpan = carveDiff < UINT64_MAX ? (carveDiff + 1ull) : UINT64_MAX;

    // Inspect all overlapping carve intervals via the interval tree: a small
    // embedded thumbnail wholly enclosed by this larger container must NOT
    // suppress it, while any other substantially overlapping carve DOES.
    const IntervalTree::Node* hit = carveTree_.findFirstOverlap(
        fr.startSector, carveEnd,
        [&](const IntervalTree::Node& prior) -> bool {
            if (!hasSubstantialOverlap(prior.startSector, prior.endSector,
                                       fr.startSector, carveEnd)) {
                return false;
            }
            const uint64_t priorDiff = prior.endSector - prior.startSector;
            const uint64_t priorSpan = priorDiff < UINT64_MAX ? (priorDiff + 1ull) : UINT64_MAX;
            const bool enclosedThumbnail =
                fr.startSector <= prior.startSector &&
                carveEnd >= prior.endSector &&
                priorSpan <= UINT64_MAX / 2ull &&
                carveSpan > priorSpan * 2ull;
            return !enclosedThumbnail;
        });
    return hit != nullptr;
}

bool DedupIndex::markDuplicate(FileRecord& fr) {
    if (!isCarveSource(fr.source)) return false;

    // P0-6: exact-content dedup beats sector-overlap heuristics — identical
    // payloads at different sectors are duplicates regardless of layout.
    // Hash AND size must match: the hash covers the first min(64KB, size)
    // bytes, so a prefix collision between two different-sized files (shared
    // EXIF headers, zero-padded DB pages) must not demote a distinct file.
    if (!fr.contentHash.empty()) {
        if (contentHashes_.find(ContentHashKey{fr.contentHash, fr.sizeBytes}) != contentHashes_.end()) {
            fr.source = "carver_duplicate";
            fr.path = "/dup_of/content";
            fr.confidence = std::min<int>(fr.confidence, 30);
            return true;
        }
    }
    if (overlapsExistingCarve(fr)) {
        fr.source = "carver_duplicate";
        fr.path = "/dup_of/carve";
        fr.confidence = std::min<int>(fr.confidence, 30);
        return true;
    }

    const uint64_t carveEnd = fr.endSector > fr.startSector ? fr.endSector : fr.startSector;
    const IntervalTree::Node* meta = metaTree_.findFirstOverlap(
        fr.startSector, carveEnd,
        [&](const IntervalTree::Node& prior) -> bool {
            return hasSubstantialOverlap(prior.startSector, prior.endSector,
                                         fr.startSector, carveEnd);
        });
    if (meta) {
        // Metadata wins on substantial sector overlap. Carve confidence can be
        // inflated (header-only / weak validators) and must not keep a second
        // "file" that is the same payload as an MFT/FAT hit.
        fr.source = "carver_duplicate";
        fr.path = "/dup_of" + meta->dupTarget;
        fr.confidence = std::min<int>(fr.confidence, 35);
        return true;
    }

    carveTree_.insert(fr.startSector, carveEnd);
    if (!fr.contentHash.empty()) {
        contentHashes_.insert(ContentHashKey{fr.contentHash, fr.sizeBytes});
    }
    return false;
}

} // namespace byteback
