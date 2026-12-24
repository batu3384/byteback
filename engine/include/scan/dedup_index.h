#pragma once

#include "byteback_db.h"
#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

namespace byteback {

class DedupIndex {
public:
    void clear();
    void observe(const FileRecord& fr);
    // Row-by-row streaming hydration for bb_scan_resume (O(1) temporary RAM).
    void observeHydrationRow(uint64_t startSector, uint64_t endSector,
                             uint64_t startByteOffset, uint64_t sizeBytes,
                             int confidence, const std::string& source,
                             const std::string& path, const std::string& name,
                             const std::string& contentHash);
    void loadFromRecords(const std::vector<FileRecord>& records);
    void ensureSorted();
    bool markDuplicate(FileRecord& fr);
    // True when hydration saw this exact carve (same start, offset, and size):
    // a resumed scan found a file it had already stored.
    bool isStoredCarve(const FileRecord& fr) const;
    // Every carve-family row: carver, carver_bgc, carver_duplicate and the
    // raid_ forms — the single definition shared by tagging and dedup.
    static bool isCarveFamilySource(const std::string& source);

private:
    // Pool-allocated AVL Augmented Interval Tree keyed by (startSector, endSector)
    // with subtreeMaxEnd augmentation. Guarantees O(log N) insertion and
    // O(log N + K) overlap search with zero per-node heap allocations and zero
    // window-scan blind spots.
    class IntervalTree {
    public:
        static constexpr uint32_t kNull = ~uint32_t{0};

        struct Node {
            uint64_t startSector = 0;
            uint64_t endSector = 0;
            uint64_t subtreeMaxEnd = 0;
            uint32_t left = kNull;
            uint32_t right = kNull;
            uint8_t height = 1;
            std::string dupTarget; // metadata path (or name fallback); empty for carve tree
        };

        void clear();
        bool empty() const { return root_ == kNull; }
        size_t size() const { return nodes_.size(); }
        void insert(uint64_t startSector, uint64_t endSector, std::string dupTarget = {});

        template <typename Pred>
        const Node* findFirstOverlap(uint64_t qStart, uint64_t qEnd, Pred&& pred) const {
            if (root_ == kNull) return nullptr;
            if (qEnd < qStart) qEnd = qStart;
            if (nodes_[root_].subtreeMaxEnd < qStart) return nullptr;

            // Iterative DFS: max AVL height for 2^32 nodes is <= 46, so the
            // fixed stack never overflows in practice; overflow vector keeps it
            // unbounded even for degenerate queries.
            uint32_t stackBuf[128];
            uint32_t sp = 0;
            std::vector<uint32_t> overflowStack;
            auto push = [&](uint32_t idx) {
                if (sp < 128u) stackBuf[sp++] = idx;
                else overflowStack.push_back(idx);
            };
            auto pop = [&]() -> uint32_t {
                if (!overflowStack.empty()) {
                    const uint32_t v = overflowStack.back();
                    overflowStack.pop_back();
                    return v;
                }
                return stackBuf[--sp];
            };

            push(root_);
            while (sp > 0u || !overflowStack.empty()) {
                const uint32_t u = pop();
                const Node& node = nodes_[u];
                if (node.subtreeMaxEnd < qStart) continue;

                if (node.startSector <= qEnd && node.endSector >= qStart) {
                    if (pred(node)) return &node;
                }

                // Right subtree only has startSector >= node.startSector; prune if > qEnd.
                if (node.right != kNull && node.startSector <= qEnd &&
                    nodes_[node.right].subtreeMaxEnd >= qStart) {
                    push(node.right);
                }
                // Left subtree can contain intervals ending >= qStart.
                if (node.left != kNull && nodes_[node.left].subtreeMaxEnd >= qStart) {
                    push(node.left);
                }
            }
            return nullptr;
        }

    private:
        uint8_t nodeHeight(uint32_t idx) const;
        int balanceFactor(uint32_t idx) const;
        void update(uint32_t idx);
        uint32_t rotateRight(uint32_t y);
        uint32_t rotateLeft(uint32_t x);
        uint32_t rebalance(uint32_t idx);
        uint32_t insertAt(uint32_t root, uint32_t newIdx);

        std::vector<Node> nodes_;
        uint32_t root_ = kNull;
    };

    struct ContentHashKey {
        std::string hash;
        uint64_t sizeBytes = 0;
        bool operator==(const ContentHashKey& o) const {
            return sizeBytes == o.sizeBytes && hash == o.hash;
        }
    };

    struct ContentHashKeyHash {
        size_t operator()(const ContentHashKey& k) const noexcept {
            const size_t h1 = std::hash<std::string>{}(k.hash);
            const size_t h2 = std::hash<uint64_t>{}(k.sizeBytes);
            return h1 ^ (h2 + static_cast<size_t>(0x9e3779b97f4a7c15ULL) + (h1 << 6) + (h1 >> 2));
        }
    };

    struct StoredCarveKey {
        uint64_t startSector = 0;
        uint64_t startByteOffset = 0;
        uint64_t sizeBytes = 0;
        bool operator==(const StoredCarveKey& o) const {
            return startSector == o.startSector &&
                   startByteOffset == o.startByteOffset &&
                   sizeBytes == o.sizeBytes;
        }
    };

    struct StoredCarveKeyHash {
        size_t operator()(const StoredCarveKey& k) const noexcept {
            uint64_t h = k.startSector * 0x9e3779b97f4a7c15ULL;
            h ^= (k.startByteOffset + 0x517cc1b727220a95ULL + (h << 6) + (h >> 2));
            h ^= (k.sizeBytes + 0x94d049bb133111ebULL + (h << 6) + (h >> 2));
            return static_cast<size_t>(h ^ (h >> 32));
        }
    };

    static bool isMetadataSource(const std::string& source);
    static bool isCarveSource(const std::string& source);
    static bool sectorsOverlap(uint64_t aStart, uint64_t aEnd, uint64_t bStart, uint64_t bEnd);
    static uint64_t overlapSectorCount(uint64_t aStart, uint64_t aEnd, uint64_t bStart, uint64_t bEnd);
    static bool hasSubstantialOverlap(uint64_t aStart, uint64_t aEnd, uint64_t bStart, uint64_t bEnd);
    bool overlapsExistingCarve(const FileRecord& fr) const;

    IntervalTree metaTree_;
    IntervalTree carveTree_;
    // Exact (contentHash, sizeBytes) set for accepted carve records. Storing
    // the pair ensures a 64 KiB prefix collision on a different-sized file
    // never overwrites or masks duplicates of either size.
    std::unordered_set<ContentHashKey, ContentHashKeyHash> contentHashes_;
    // (startSector, startByteOffset, sizeBytes) of carve rows loaded on resume.
    std::unordered_set<StoredCarveKey, StoredCarveKeyHash> storedCarves_;
};

} // namespace byteback
