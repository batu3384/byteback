#pragma once

#include "byteback_db.h"
#include "byteback_io.h"
#include <functional>
#include "byteback_fs.h"
#include <vector>
#include <string>
#include <atomic>

#include <queue>
#include <map>
#include <unordered_map>
#include <memory>

namespace byteback {

struct FileSignature {
    int id; // Used to uniquely identify signatures in the state machine
    std::string format;
    std::string extension;
    std::string category;
    std::vector<uint8_t> header;
    std::vector<uint8_t> footer;
    uint64_t maxSize;
    // File offset the header magic sits at (DICOM "DICM" at 128, LHA method
    // id at 2). 0 = magic at file start. The match position back-translates
    // by this many bytes to find the real file start.
    uint32_t headerOffset = 0;
};

struct ACTrieNode {
    std::map<uint8_t, int> children;
    int fail = 0;
    std::vector<int> headerMatches; // IDs of signatures where this node is the end of a header
    std::vector<int> footerMatches; // IDs of signatures where this node is the end of a footer
};

struct ActiveCarve {
    int sigId;
    uint64_t startOffset;
    uint64_t startSector;
    uint64_t endOffsetLimit;
    std::string filename;
    uint8_t jpegInnerEoiSkips = 0;
};

inline constexpr const char* kCarverUnreadPath = "/carver-unread/";
inline constexpr const char* kCarverUnreadSource = "carver_unread";

class CarvingEngine {
public:
    CarvingEngine();
    ~CarvingEngine();

    bool loadSignatures(const std::string& jsonPath);
    size_t signatureCount() const { return signatures.size(); }
    size_t activeSignatureCount() const;
    size_t activeUniqueExtensionCount() const;
    size_t dormantSignatureCount() const;
    const std::vector<FileSignature>& getSignatures() const { return signatures; }

    // Load all shipped signature files from an absolute path. Empty clears
    // the process-wide snapshot. Returns signature count or -1 on failure.
    static int setResourceSignatureDir(const std::string& dir);

    // P0-3: optional user signature overlay (resource-format JSON) loaded on
    // top of built-ins for every scan; empty path disables. Returns false if
    // the file is missing or has no parseable signature objects — do not
    // report success for a path that loadSignatures would ignore.
    static bool setSignatureOverlay(const std::string& path);

    // Loads embedded + resource JSON once; safe to call from UI before scan.
    static size_t globalSignatureCount();
    static void globalSignatureStats(size_t& totalOut, size_t& activeOut, size_t& uniqueExtOut);
    bool scan(DiskReader& reader, FileSystemParser::FileRecordCallback callback, std::atomic<bool>* isRunning = nullptr);
    bool scanRange(DiskReader& reader, uint64_t firstSector, uint64_t lastSector,
                   FileSystemParser::FileRecordCallback callback, std::atomic<bool>* isRunning = nullptr);

    // ponytail: test hook; 0 = auto (hardware, max 4)
    void setCarveWorkerCount(unsigned count) { carveWorkers_ = count; }
    unsigned carveWorkerCount() const { return carveWorkers_; }

    // ponytail: per-scan BGC budget test hook
    void setBgcBudget(int budget) { bgcBudget_ = budget; }

    // A2: single-range scan core. Public for the scan_coordinator parallel
    // carve phase: one engine is shared by all workers and is safe there
    // because every mutable member the hot path touches (the BGC budget) is
    // externalized — callers running workers concurrently MUST pass a shared,
    // non-null bgcBudget; passing nullptr mutates the engine's own counter and
    // is only safe on a single thread. signatures/acNodes/acNext_ are
    // immutable after loadSignatures().
    bool scanRangeSingle(DiskReader& reader, uint64_t firstSector, uint64_t lastSector,
                         FileSystemParser::FileRecordCallback callback,
                         std::atomic<bool>* isRunning,
                         uint64_t emitFirstSector, uint64_t emitLastSector,
                         std::atomic<int>* bgcBudget);

private:
    std::vector<FileSignature> signatures;
    std::vector<ACTrieNode> acNodes;
    std::vector<int> acNext_;      // compiled [state][256] transitions (fallback >=32k states)
    std::vector<uint16_t> acNext16_; // compact L2-resident table; bit 15 = hasMatch
    int zeroSinkState_ = -1;       // steady-state under repeated 0x00 with no matches
    uint32_t maxPatternBytes_ = 64;
    unsigned carveWorkers_ = 0;
    // CA-001: per-scan BGC budget — the rescue path is bounded so a stream of
    // partially-validated junk candidates can never dominate the scan time.
    int bgcBudget_ = 32;

    std::vector<uint8_t> hexToBytes(const std::string& hex);

    void buildAhoCorasick();
};

// Bifragmented Gap Carving (BGC).
//
// When a file is split into exactly two fragments on disk, header/footer
// carving finds the start and the end but cannot tell where the gap between
// the two fragments is. Garfinkel's BGC brute-forces every plausible gap
// position, reassembles the two fragments, and asks a type-specific validator
// whether the result is structurally sound. The first gap that validates wins.
//
// This is expensive (O(disk_size) candidate gaps per file) so it is reserved
// for the deep-scan path and capped by maxGapBytes. The validator is the same
// Fast Object Validation used elsewhere (carver/file_validators.h), so a JPEG
// with a correct marker stream or a ZIP with a valid central directory is
// accepted with high confidence.
//
// Result of a successful BGC search: the reassembly that validated consists
// of fragment 1 [headerOffset, headerOffset+frag1Len), a gap of gapLen
// bytes, then fragment 2 up to footerOffset.
struct BgcResult {
    bool found = false;
    size_t frag1Len = 0;
    size_t gapLen = 0;
    // ponytail: 3+ fragments — up to two internal gaps (three data spans).
    size_t frag2Len = 0;
    size_t gap2Len = 0;
};

BgcResult bifragmentedGapCarve(const uint8_t* disk, size_t diskSize,
                               size_t headerOffset, size_t footerOffset,
                               size_t maxGapBytes,
                               const std::function<int(const uint8_t*, size_t)>& validator,
                               size_t stepBytes = 1,
                               size_t attemptBudget = 8192,
                               std::atomic<bool>* isRunning = nullptr);

// ponytail: max two internal gaps (three fragments), bounded attempt budget.
BgcResult triFragmentedGapCarve(const uint8_t* disk, size_t diskSize,
                                size_t headerOffset, size_t footerOffset,
                                size_t maxGapBytes,
                                const std::function<int(const uint8_t*, size_t)>& validator,
                                size_t stepBytes = 1, size_t attemptBudget = 8192,
                                std::atomic<bool>* isRunning = nullptr);

// CA-053: atomically claim one unit of the shared parallel-carve BGC budget.
// The previous check-then-decrement (load() > 0 gate, later fetch_sub) let
// <=N-1 workers overshoot: with budget 1 and N workers, every worker that
// passed the gate also decremented, so N workers ran BGC on a 1-unit budget.
// Here the fetch_sub IS the commit: a worker whose decrement drives the
// counter below zero restores it and aborts its attempt, so at most `budget`
// attempts proceed and the counter never stays negative.
inline bool bgcBudgetTryAcquire(std::atomic<int>& budget) {
    if (budget.fetch_sub(1) <= 0) {
        budget.fetch_add(1); // restore: this attempt did not get the budget
        return false;
    }
    return true;
}

} // namespace byteback
