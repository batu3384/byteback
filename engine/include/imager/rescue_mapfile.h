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

#include <cstdint>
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

    RescueMap() = default;

    // Full-domain constructor: one NonTried range covering [0, domainSize).
    explicit RescueMap(uint64_t domainSize);

    // Sets [pos, pos+size) to status, splitting existing ranges at the
    // boundaries and merging adjacent equal-status neighbours. O(log N)+k.
    // Out-of-domain or empty writes are ignored.
    void setRange(uint64_t pos, uint64_t size, Status status);

    // First range with the given status, or false. Used by the phase machine
    // to find the next work item.
    bool firstRangeWith(Status status, Range& out) const;

    // Contiguous status of the byte at pos; false when pos is out of domain.
    bool statusAt(uint64_t pos, Status& out) const;

    const std::vector<Range>& ranges() const { return ranges_; }
    uint64_t domainSize() const { return domainSize_; }
    void setDomainSize(uint64_t bytes) { domainSize_ = bytes; }

    // Count of bytes per status, for progress reporting.
    uint64_t bytesWith(Status status) const;

    // Serializes to the ddrescue text format. currentPos/currentPass are
    // informational only (written to the header line).
    std::string serialize(uint64_t currentPos, int currentPass) const;

    // Parses ddrescue text strictly: rejects overlap, unordered ranges,
    // hex overflow, and trailing garbage. Ranges may stop short of or exceed
    // the domain — the imager clamps/intersects at run time. Returns false
    // on any malformed input.
    static bool parse(const std::string& text, RescueMap& out, std::string* error = nullptr);

    // Atomic persistence: write <path>.tmp, flush, rename over <path>.
    bool saveAtomic(const std::string& path, uint64_t currentPos, int currentPass) const;
    static bool load(const std::string& path, RescueMap& out);

private:
    std::vector<Range> ranges_; // sorted, non-overlapping, non-adjacent-equal
    uint64_t domainSize_ = 0;
};

} // namespace byteback
