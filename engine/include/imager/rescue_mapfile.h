#pragma once

// GNU ddrescue-compatible persistent rescue map.
//
// The map tracks every byte range of the source in exactly one state:
//   '?' NonTried   — never attempted
//   '*' NonTrimmed — read failed in large blocks; edges not yet trimmed
//   '/' NonScraped — trimmed interior; sector-by-sector scrape pending
//   '-' BadSector  — confirmed unreadable
//   '+' Finished   — successfully copied
//
// The serialized form is the standard ddrescue ASCII mapfile, so a rescue
// started in Byteback can be continued by GNU ddrescue/ddrescueview and
// vice versa.

#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace byteback {

class RescueMap {
public:
    enum class Status : char {
        NonTried   = '?',
        NonTrimmed = '*',
        NonScraped = '/',
        BadSector  = '-',
        Finished   = '+',
    };

    struct Range {
        uint64_t pos;
        uint64_t size;
        Status   status;
    };

    using RescueStatus = Status;
    using RescueRange = Range;

    RescueMap() = default;

    // Full-domain constructor: one NonTried range covering [0, domainSize).
    explicit RescueMap(uint64_t domainSize);

    // Sets [pos, pos+size) to status, splitting existing ranges at the
    // boundaries and merging adjacent equal-status neighbours in O(log R)
    // amortized time. Out-of-domain or empty writes are ignored.
    void setRange(uint64_t pos, uint64_t size, Status status);

    // First range with the given status, or false. Used by the phase machine
    // to find the next work item.
    bool firstRangeWith(Status status, Range& out) const;

    // O(log R) directional range search: first range with status whose end > fromPos
    // (forward) or whose start < beforePos (reverse).
    bool nextRangeWith(Status status, uint64_t fromPos, Range& out) const;
    bool prevRangeWith(Status status, uint64_t beforePos, Range& out) const;

    // Contiguous status of the byte at pos; false when pos is out of domain.
    bool statusAt(uint64_t pos, Status& out) const;

    const std::vector<Range>& ranges() const;
    size_t rangeCount() const { return entries_.size(); }
    uint64_t domainSize() const { return domainSize_; }
    void setDomainSize(uint64_t bytes) { domainSize_ = bytes; }

    // Count of bytes per status in O(1), for progress reporting.
    uint64_t bytesWith(Status status) const;

    // GNU ddrescue mapfile header state (current_pos, current_status, current_pass).
    void setCurrentState(uint64_t pos, Status status, uint32_t pass);
    uint64_t currentPos() const { return currentPos_; }
    Status currentStatus() const { return currentStatus_; }
    uint32_t currentPass() const { return currentPass_; }

    // Serializes to the ddrescue text format using stored or explicit header state.
    std::string serialize() const;
    std::string serialize(uint64_t currentPos, int currentPass) const;
    std::string serialize(uint64_t currentPos, Status currentStatus, uint32_t currentPass) const;

    // Parses ddrescue text strictly: rejects overlap, unordered ranges,
    // hex overflow, and trailing garbage. Ranges may stop short of or exceed
    // the domain — the imager clamps/intersects at run time. Returns false
    // on any malformed input.
    static bool parse(const std::string& text, RescueMap& out, std::string* error = nullptr);

    // Atomic persistence: write <path>.tmp, flush, rename over <path>.
    bool save(const std::string& path) const { return saveAtomic(path); }
    bool saveAtomic(const std::string& path) const;
    bool saveAtomic(const std::string& path, uint64_t currentPos, int currentPass) const;
    bool saveAtomic(const std::string& path, uint64_t currentPos, Status currentStatus, uint32_t currentPass) const;
    static bool load(const std::string& path, RescueMap& out);

private:
    struct Entry {
        uint64_t size;
        Status   status;
    };

    void materializeRanges() const;

    std::map<uint64_t, Entry> entries_; // key = start pos; non-overlapping, coalesced
    std::array<uint64_t, 5> statusBytes_{};
    mutable std::vector<Range> cachedRanges_;
    mutable bool rangesDirty_ = false;
    uint64_t domainSize_ = 0;
    uint64_t currentPos_ = 0;
    Status   currentStatus_ = Status::NonTried;
    uint32_t currentPass_ = 1;
};

} // namespace byteback
